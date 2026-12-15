# Pocket ID OIDC Provider

Create a new OIDC client in Pocket ID for the Web Console:

- **Name:** `lifecontext`
- **Callback URL:** `https://ctx.example.com/oauth/callback`
- **Logout Callback URL:** `https://ctx.example.com/`
- **Public Client:** enabled (no client secret needed)
- **PKCE:** enabled (`S256`)

Then configure `[auth.provider]` (or an entry under `[[auth.providers]]`) in `/etc/lifecontext/config.toml`:

```toml
[auth.provider]
id = "pocket-id"
display_name = "Pocket ID"
issuer = "https://id.example.com"
client_id = "<generated-client-id>"
client_auth = "none"
scopes = ["openid", "profile", "email", "groups"]
registration = "group"
allowed_groups = ["lifecontext"]

[auth.external_as]
provider = "pocket-id"
```

> **External MCP AS note:** Direct `/mcp` access requires the external Authorization Server to support RFC 8707 `resource` -> `aud` binding, MCP client registration (CIMD and/or RFC 7591 DCR), custom scopes (`context:read`, `context:write`, etc.), and access-token `groups` claims (when using `registration = "group"`). Verify these capabilities on your target Pocket ID release, or use [Rauthy](../rauthy-external-as/README.md) as the turnkey external AS.
