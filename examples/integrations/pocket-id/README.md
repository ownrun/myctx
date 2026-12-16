# Pocket ID OIDC Provider

Use this example for browser sign-in. Check [MCP requirements](../../../docs/setup.md#register-the-oidc-client) separately before connecting an agent.

<!-- contents -->
**Contents** &nbsp; [1. Register the browser client](#1-register-the-browser-client) | [2. Configure lifecontext](#2-configure-lifecontext) | [3. Verify access](#3-verify-access)
<!-- /contents -->

<a name="register-the-browser-client"></a>

## 1. Register the browser client

In Pocket ID, create a client with these settings.

- **Name:** `lifecontext`
- **Callback URL:** `https://ctx.example.com/oauth/callback`
- **Logout Callback URL:** `https://ctx.example.com/`
- **Public Client:** enabled (no client secret needed)
- **PKCE:** enabled (`S256`)

<a name="configure-lifecontext"></a>

## 2. Configure lifecontext

Edit the generated Compose `config.toml` or the host file at `/etc/lifecontext/config.toml`. Replace the example issuer, client ID and group. For multiple providers, use an entry under `[[auth.providers]]`.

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

<a name="verify-access"></a>

## 3. Verify access

Check [first sign-in](../../../docs/setup.md#first-sign-in) with a member of the allowed group. If the provider supports your MCP client, [verify an agent connection](../../../docs/agent-setup.md#3-check-the-connection). To try agent access locally with a separate issuer, use the [Rauthy sandbox](../rauthy-external-as/README.md).
