# Pocket ID OIDC provider

Web Console sign-in. MCP OAuth rules: [Register the OIDC client](../../../docs/setup.md#register-the-oidc-client).

<a name="register-the-browser-client"></a>

## 1. Register the browser client

Public client `myctx`, PKCE `S256`:

- **Callback URL:** `https://ctx.example.com/oauth/callback`
- **Logout Callback URL:** `https://ctx.example.com/`

<a name="configure-myctx"></a>

## 2. Configure myctx

In `config.toml`, replace issuer, client ID, and group. Multiple providers: `[[auth.providers]]`.

```toml
[auth.provider]
id = "pocket-id"
display_name = "Pocket ID"
issuer = "https://id.example.com"
client_id = "<generated-client-id>"
client_auth = "none"
scopes = ["openid", "profile", "email", "groups"]
registration = "group"
allowed_groups = ["myctx"]

[auth.external_as]
provider = "pocket-id"
```

<a name="verify-access"></a>

## 3. Verify access

[Sign in](../../../docs/setup.md#first-sign-in) as an allowed-group member. MCP: [`orient` check](../../../docs/agent-setup.md#check-the-connection); local test: [Local MCP agent demo](../rauthy-external-as/README.md).
