# Use Pocket ID for sign-in

Register one client for your lifecontext server. Everyone using that server signs in through the same client with their own Pocket ID identity.

## In Pocket ID

Create an OIDC client named `lifecontext`. Replace the example hostname with the public address of your installation.

| Field | Value |
| --- | --- |
| Callback URL | `https://ctx.example.com/oauth/callback` |
| Logout callback URL | `https://ctx.example.com` |
| Public client | Enabled |
| PKCE | Enabled with `S256` |

Copy the generated client ID. This public client does not need a client secret.

## In lifecontext

Edit the existing sections in [config.toml](../../config/config.toml). The issuer is the address of Pocket ID. The public base URL is the address of lifecontext.

```toml
[server]
public_base_url = "https://ctx.example.com"

[auth.oidc]
issuer = "https://id.example.com"
client_id = "<generated-client-id>"
display_name = "Pocket ID"
```

Keep the other server settings, including the bind address for your deployment. Continue with [installation](../../../docs/setup.md) or restart the existing service and [check sign-in](../../../docs/operations.md#check-the-service).
