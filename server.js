import express from "express";
import crypto from "crypto";

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const STITCH_URL = "https://googleapis.com";
const STITCH_API_KEY = process.env.STITCH_API_KEY;
const OAUTH_CLIENT_ID = process.env.OAUTH_CLIENT_ID;
const OAUTH_CLIENT_SECRET = process.env.OAUTH_CLIENT_SECRET;

const authCodes = new Map();
const accessTokens = new Set();

const getBaseUrl = (req) => `${req.headers["x-forwarded-proto"] || req.protocol}://${req.get("host")}`;

// 1. OAuth Protected Resource & Authorization Server Metadata (RFC 9728 / RFC 8414)
app.get("/.well-known/oauth-protected-resource", (req, res) => {
    const base = getBaseUrl(req);
    res.json({
        resource: `${base}/mcp`,
        authorization_servers: [base],
    });
});

app.get("/.well-known/oauth-authorization-server", (req, res) => {
    const base = getBaseUrl(req);
    res.json({
        issuer: base,
        authorization_endpoint: `${base}/authorize`,
        token_endpoint: `${base}/token`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code"],
        code_challenge_methods_supported: ["S256", "plain"],
        token_endpoint_auth_methods_supported: ["client_secret_post", "client_secret_basic"],
    });
});

// 2. OAuth Authorization Endpoint (Auto-approves for your personal client)
app.get("/authorize", (req, res) => {
    const { client_id, redirect_uri, state } = req.query;
    if (client_id !== OAUTH_CLIENT_ID) {
        return res.status(400).send("Invalid client_id");
    }
    const code = crypto.randomBytes(16).toString("hex");
    authCodes.set(code, true);

    const redirect = new URL(redirect_uri);
    redirect.searchParams.set("code", code);
    if (state) redirect.searchParams.set("state", state);
    res.redirect(redirect.toString());
});

// 3. OAuth Token Endpoint
app.post("/token", (req, res) => {
    const { code } = req.body;
    if (!authCodes.has(code)) {
        return res.status(400).json({ error: "invalid_grant" });
    }
    authCodes.delete(code);
    const token = crypto.randomBytes(24).toString("hex");
    accessTokens.add(token);
    res.json({
        access_token: token,
        token_type: "Bearer",
        expires_in: 86400,
    });
});

// 4. Streamable HTTP MCP Proxy Endpoint
app.all("/mcp", async (req, res) => {
    const base = getBaseUrl(req);
    const auth = req.headers.authorization || "";
    const token = auth.replace(/^Bearer\s+/i, "");

    if (!accessTokens.has(token)) {
        res.setHeader(
            "WWW-Authenticate",
            `Bearer resource_metadata="${base}/.well-known/oauth-protected-resource"`
        );
        return res.status(401).json({ error: "Unauthorized" });
    }

    if (req.method === "GET") {
        return res.status(405).send("SSE stream not needed for stateless proxy");
    }

    try {
        const upstream = await fetch(STITCH_URL, {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "X-Goog-Api-Key": STITCH_API_KEY,
            },
            body: JSON.stringify(req.body),
        });

        const contentType = upstream.headers.get("content-type") || "application/json";
        res.status(upstream.status).setHeader("Content-Type", contentType);
        const text = await upstream.text();
        res.send(text);
    } catch (err) {
        res.status(502).json({ error: "Upstream Stitch MCP error", details: err.message });
    }
});

const PORT = process.env.PORT || 8080;
app.listen(PORT, () => console.log(`Stitch MCP Bridge listening on ${PORT}`));
