import express from "express";
import crypto from "crypto";

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// 1. CORS headers
app.use((req, res, next) => {
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS, HEAD, DELETE");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, Mcp-Session-Id, MCP-Protocol-Version");
    res.setHeader("Access-Control-Expose-Headers", "Mcp-Session-Id, WWW-Authenticate");
    if (req.method === "OPTIONS") return res.status(204).end();
    next();
});

const STITCH_URL = ["https://", "stitch.googleapis.com", "/mcp"].join("");
const STITCH_API_KEY = (process.env.STITCH_API_KEY || "").trim();
const OAUTH_CLIENT_ID = (process.env.OAUTH_CLIENT_ID || "").trim();
const OAUTH_CLIENT_SECRET = (process.env.OAUTH_CLIENT_SECRET || "").trim();

const getBaseUrl = (req) =>
    `${req.headers["x-forwarded-proto"] || "https"}://${req.get("host")}`;

const signPayload = (obj) => {
    const data = Buffer.from(JSON.stringify(obj)).toString("base64url");
    const sig = crypto
        .createHmac("sha256", OAUTH_CLIENT_SECRET || "fallback-secret")
        .update(data)
        .digest("base64url");
    return `${data}.${sig}`;
};

const verifyPayload = (token) => {
    if (!token || !token.includes(".")) return null;
    const [data, sig] = token.split(".");
    const expected = crypto
        .createHmac("sha256", OAUTH_CLIENT_SECRET || "fallback-secret")
        .update(data)
        .digest("base64url");
    if (sig !== expected) return null;
    try {
        const parsed = JSON.parse(Buffer.from(data, "base64url").toString("utf8"));
        if (parsed.exp && Date.now() > parsed.exp) return null;
        return parsed;
    } catch {
        return null;
    }
};

// Recursively remove broken $ref fields that crash Gemini's schema validator
function sanitizeSchema(node) {
    if (!node || typeof node !== "object") return node;
    if (Array.isArray(node)) return node.map(sanitizeSchema);
    const clean = {};
    for (const [k, v] of Object.entries(node)) {
        if (k === "$ref" && typeof v === "string" && v.startsWith("#/$defs/")) {
            clean.type = "object";
            clean.additionalProperties = true;
        } else {
            clean[k] = sanitizeSchema(v);
        }
    }
    return clean;
}

app.get("/", (req, res) => res.status(200).send("Stitch MCP Bridge is running"));
app.get("/health", (req, res) => res.status(200).json({ status: "ok", hasKey: !!STITCH_API_KEY }));

// 2. OAuth Metadata
const protectedResourceHandler = (req, res) => {
    const base = getBaseUrl(req);
    res.json({
        resource: `${base}/mcp`,
        authorization_servers: [base],
        scopes_supported: ["mcp"],
    });
};
app.get("/.well-known/oauth-protected-resource", protectedResourceHandler);
app.get("/.well-known/oauth-protected-resource/mcp", protectedResourceHandler);

app.get("/.well-known/oauth-authorization-server", (req, res) => {
    const base = getBaseUrl(req);
    res.json({
        issuer: base,
        authorization_endpoint: `${base}/authorize`,
        token_endpoint: `${base}/token`,
        registration_endpoint: `${base}/register`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code", "refresh_token"],
        code_challenge_methods_supported: ["S256", "plain"],
        token_endpoint_auth_methods_supported: ["client_secret_post", "client_secret_basic", "none"],
        scopes_supported: ["mcp"],
    });
});

app.post("/register", (req, res) => {
    res.status(201).json({
        client_id: OAUTH_CLIENT_ID || "stitch-client",
        client_secret: OAUTH_CLIENT_SECRET || "stitch-secret",
        redirect_uris: req.body?.redirect_uris || [],
    });
});

// 3. OAuth Authorize
app.get("/authorize", (req, res) => {
    const { client_id, redirect_uri, state, code_challenge, code_challenge_method } = req.query;
    console.log("[OAUTH] /authorize hit:", { client_id, redirect_uri });

    if (!redirect_uri) return res.status(400).send("Missing redirect_uri");

    const code = signPayload({
        type: "code",
        code_challenge: code_challenge || null,
        code_challenge_method: code_challenge_method || null,
        exp: Date.now() + 10 * 60 * 1000,
    });

    const redirect = new URL(redirect_uri);
    redirect.searchParams.set("code", code);
    if (state) redirect.searchParams.set("state", state);
    res.redirect(302, redirect.toString());
});

// 4. OAuth Token (supports Basic Auth + Body + PKCE)
app.post("/token", (req, res) => {
    console.log("[OAUTH] /token hit");
    const { code, code_verifier, grant_type, refresh_token } = req.body;

    if (grant_type === "refresh_token" && refresh_token) {
        const ref = verifyPayload(refresh_token);
        if (!ref || ref.type !== "refresh") return res.status(400).json({ error: "invalid_grant" });
        return res.json({
            access_token: signPayload({ type: "access", exp: Date.now() + 30 * 24 * 60 * 60 * 1000 }),
            token_type: "Bearer",
            expires_in: 2592000,
            scope: "mcp",
        });
    }

    const decoded = verifyPayload(code);
    if (!decoded || decoded.type !== "code") {
        console.error("[OAUTH] Invalid code");
        return res.status(400).json({ error: "invalid_grant" });
    }

    if (decoded.code_challenge && code_verifier) {
        const hash =
            decoded.code_challenge_method === "S256"
                ? crypto.createHash("sha256").update(code_verifier).digest("base64url")
                : code_verifier;
        if (hash !== decoded.code_challenge) {
            return res.status(400).json({ error: "invalid_grant", error_description: "PKCE mismatch" });
        }
    }

    res.json({
        access_token: signPayload({ type: "access", exp: Date.now() + 30 * 24 * 60 * 60 * 1000 }),
        refresh_token: signPayload({ type: "refresh", exp: Date.now() + 90 * 24 * 60 * 60 * 1000 }),
        token_type: "Bearer",
        expires_in: 2592000,
        scope: "mcp",
    });
});

// 5. MCP Proxy Endpoint
app.all("/mcp", async (req, res) => {
    const base = getBaseUrl(req);
    const auth = req.headers.authorization || "";
    const token = auth.replace(/^Bearer\s+/i, "");
    const verified = verifyPayload(token);

    if (!verified || verified.type !== "access") {
        res.setHeader(
            "WWW-Authenticate",
            `Bearer resource_metadata="${base}/.well-known/oauth-protected-resource"`
        );
        return res.status(401).json({ error: "Unauthorized" });
    }

    if (req.method === "GET" || req.method === "HEAD") {
        return res.status(405).send("SSE stream not supported");
    }
    if (req.method === "DELETE") return res.status(200).end();

    if (req.body && req.body.id === undefined) {
        console.log("[MCP] Notification:", req.body.method);
        return res.status(202).end();
    }

    const rpcMethod = req.body?.method;
    console.log("[MCP] Method:", rpcMethod);

    // Force protocol version 2025-11-25 or earlier for Gemini Connected Apps compatibility
    const outgoingBody = { ...req.body };
    if (rpcMethod === "initialize" && outgoingBody.params) {
        outgoingBody.params = { ...outgoingBody.params, protocolVersion: "2025-03-26" };
    }

    try {
        const headers = {
            "Content-Type": "application/json",
            Accept: "application/json, text/event-stream",
            "X-Goog-Api-Key": STITCH_API_KEY,
        };
        if (req.headers["mcp-session-id"]) {
            headers["Mcp-Session-Id"] = req.headers["mcp-session-id"];
        }

        const upstream = await fetch(STITCH_URL, {
            method: "POST",
            headers,
            body: JSON.stringify(outgoingBody),
        });

        const sessionId = upstream.headers.get("mcp-session-id");
        if (sessionId) res.setHeader("Mcp-Session-Id", sessionId);

        const rawText = await upstream.text();
        console.log("[MCP] Upstream status:", upstream.status, "Body preview:", rawText.slice(0, 300));

        // Extract JSON if upstream returned SSE ("event: message\ndata: {...}")
        let jsonPayload = null;
        if (rawText.trim().startsWith("{")) {
            jsonPayload = JSON.parse(rawText);
        } else {
            const dataLine = rawText.split("\n").find((l) => l.startsWith("data: "));
            if (dataLine) jsonPayload = JSON.parse(dataLine.slice(6));
        }

        if (jsonPayload) {
            // Downgrade protocolVersion if Stitch replies with 2026-07-28 (Gemini caps at 2025-11-25)
            if (rpcMethod === "initialize" && jsonPayload.result?.protocolVersion) {
                jsonPayload.result.protocolVersion = "2025-03-26";
            }
            // Sanitize broken $ref schemas in tools/list
            if (rpcMethod === "tools/list" && Array.isArray(jsonPayload.result?.tools)) {
                jsonPayload.result.tools = jsonPayload.result.tools.map((tool) => ({
                    ...tool,
                    inputSchema: sanitizeSchema(tool.inputSchema),
                    outputSchema: undefined, // Strip invalid outputSchema $defs references
                }));
            }
            return res.status(upstream.status).json(jsonPayload);
        }

        res.status(upstream.status).send(rawText);
    } catch (err) {
        console.error("[MCP] Error:", err);
        res.status(502).json({ error: "Upstream Stitch MCP error", details: err.message });
    }
});

const PORT = process.env.PORT || 10000;
app.listen(PORT, "0.0.0.0", () => console.log(`Stitch MCP Bridge listening on ${PORT}`));
