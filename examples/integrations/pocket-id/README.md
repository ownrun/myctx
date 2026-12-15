# Pocket ID OIDC Client

Create a new OIDC client in Pocket ID with these settings:

- **Name:** `lifecontext`
- **Callback URL:** `https://ctx.example.com/oauth/callback`
- **Logout Callback URL:** `https://ctx.example.com`
- **Public Client:** enabled (no client secret needed)
- **PKCE:** enabled (`S256`)

Then set `[auth.oidc]` in `/etc/lifecontext/config.toml` using the generated Client ID:

```toml
[auth.oidc]
issuer = "https://id.example.com"
client_id = "<generated-client-id>"
display_name = "Pocket ID"
```
