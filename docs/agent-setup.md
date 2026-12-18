# Connect an AI assistant to myctx

[Documentation map](README.md) | [User guide](using.md) | [Sharing and access](sharing.md)

Requires an MCP client with remote HTTP transport and OAuth 2.1. No server? Run the [local Rauthy MCP demo](../examples/integrations/rauthy-external-as/README.md) or [install your own](setup.md).

Review [client permissions](#client-permissions) before connecting. The client may send retrieved content to its model provider. Use fictional data for your first test.

<!-- contents -->
**Contents**

- [1. Server URL](#1-server-url)
- [2. Connect](#2-connect)
  - [2.1 Web app](#21-web-app)
  - [2.2 Codex CLI](#22-codex-cli)
  - [2.3 Claude Code](#23-claude-code)
  - [2.4 `pi` CLI](#24-pi-cli)
- [3. Verify](#3-verify)
- [4. Two-client test](#4-two-client-test)
- [5. Attachments](#5-attachments)
- [6. Permissions](#6-permissions)
- [7. Troubleshooting](#7-troubleshooting)
- [8. Disconnect](#8-disconnect)
<!-- /contents -->

<a name="find-your-server-url"></a>

## 1. Server URL

Use the address of your myctx server with `/mcp` appended. If you received an invitation, open it first to link your account.

<a name="connect-one-client"></a>

## 2. Connect

Replace `https://ctx.example.com` with your server URL (`http://localhost:8090` for the demo).

<a name="web-app"></a>

### 2.1 Web app

In connector settings, add a remote MCP server with the `/mcp` URL and sign in. Hosted apps must reach the URL from their own servers.

<a name="codex-cli"></a>

### 2.2 Codex CLI

```sh
codex mcp add myctx --url https://ctx.example.com/mcp
```

If sign-in does not start, run `codex mcp login myctx`.

<a name="claude-code"></a>

### 2.3 Claude Code

```sh
claude mcp add --transport http myctx https://ctx.example.com/mcp
```

Then run `/mcp` and select `myctx` to sign in.

<a name="pi-cli"></a>

### 2.4 `pi` CLI

```sh
pi mcp add myctx --url https://ctx.example.com/mcp
pi mcp login myctx
```

<a name="check-the-connection"></a>

## 3. Verify

The connection check can return record titles and tags to the client even when the assistant displays only part of the result.

> Run `orient` in myctx. Show my username, spaces, circles, and `effective_scopes`.

Wrong username or circles? [Disconnect](#disconnect-a-client) and sign in again. The [server template](../examples/config/config.toml) requests read access by default. The [local MCP demo](../examples/integrations/rauthy-external-as/myctx.toml) also requests write access.

<a name="try-it-in-two-chats"></a>

## 4. Two-client test

For the [two-chat example](../README.md#try-it-in-two-chats), the first assistant needs `context:read` and `context:write`. With read access only, [try a document search](#read-only-search).

To test an edit, ask the first assistant to change the directions to the side entrance. Repeat the question in a fresh chat. Check that the answer changes and the citation points to the same note. **History** in the web console shows which client saved it.

To [share the note](../README.md#one-record-many-clients), the owner's assistant also needs `sharing:write`. The recipient connects with their own account and needs `context:read` to look it up. Your server may require additional scopes to connect.

<a name="read-only-search"></a>

**Try a read-only search.** Use the [private sample PDF](using.md#first-document) from setup. If you already uploaded it, skip straight to this prompt.

> Use `search_items` in myctx to find "home-policy.pdf". Give me the matching document title and space. Do not open the attachment.

Check that the title matches the filename and the document is in your personal space. Title search works without file access.

<a name="studio-vault"></a>

**Optional studio door code.** Everyone visiting the studio needs directions. If only a few people need the door code, store it on a separate record and share that record with them.

<details>
<summary>Try a fictional door code and compare two clients on Alex's account</summary>

The [local MCP sandbox](../examples/integrations/rauthy-external-as/myctx.toml) starts with secret tools disabled. For the vault example, use an isolated test server with `server.allow_secrets = true` and two eligible accounts. Check the [scope requirements](sharing.md#two-locks) for each client. The owner needs vault read and write access to store the code. The recipient can compare a notes-only client with one that also has `vault:read`.

**Never paste a real code into this demo.** Your chat provider may retain what you enter or retrieve.

```text
Create a separate private note called "Studio key" in myctx.
Use set_secret to store the fictional door_code DEMO-4826 on it.
Keep the code out of the note body and search terms.
```

[Anyone who can read this record](sharing.md#vault-access-and-attachments) and has vault access can retrieve the entire secret as soon as you share it. There is no time or location check.

```text
Give alex read-only access to "Studio key" in myctx.
Ask me to confirm before sharing the attached secret.
```

After you confirm, the agent can send `confirm_share_secret: true`. Alex can then ask a trusted assistant to retrieve the code.

```text
Use get_secret on "Studio key" in myctx to show me the fictional door code.
```

An ordinary note read shows that a secret exists. A notes-only client gets `INSUFFICIENT_SCOPE` when it requests the secret. A client with `vault:read` gets **DEMO-4826**. myctx audits the successful read.

The two shells below use demo helpers to summarize real MCP responses. Both use Alex's account.

![The first shell reads the note but cannot retrieve the code. The second has vault access and retrieves the fictional code.](assets/dist/studio-reveal.gif)

Archive the test notes when done.

</details>

<a name="work-with-an-attachment"></a>

## 5. Attachments

- **Read (`vault:read`):** `search_files`, `get_file`.
- **Write (`vault:read` + `vault:write`):** `upload_file` for small files, `create_upload_link` for larger ones (always needs `vault:write`).

> Find `home-policy.pdf` in myctx; report its size and parent record without a download link.

With [PDF text extraction and OCR](operations/search.md#index-pdf-text-and-scans), phrases inside PDFs are searchable. Links work for anyone holding them until expiry: [Vault access and attachments](sharing.md#vault-access-and-attachments).

<a name="client-permissions"></a>

## 6. Permissions

PostgreSQL enforces both [who you are and what the client may do](sharing.md#two-locks). Everyday assistants need only `context:read` and `context:write`; reserve vault and `sharing:write` scopes for trusted clients. Before giving a hosted model provider `vault:read`, review [trust boundaries](architecture.md#trust-boundaries) and [semantic search data flow](operations/search.md#optional-semantic-search).

<a name="if-sign-in-fails"></a>

## 7. Troubleshooting

| Problem | Check |
| --- | --- |
| Server unreachable | Hostname and `/mcp` path; operator [health check](operations.md#check-the-service). |
| Callback or registration rejected | For the console, check the [OIDC redirect](setup.md#register-the-oidc-client). For an assistant, check its own redirect URI and registration with the provider. |
| Account missing | Invitation link (request a new one if expired) or group membership. |
| `INSUFFICIENT_SCOPE` | Compare `required_scopes` in the error with `effective_scopes` from `orient`. Authorize only the permissions needed for the task, reconnect and recheck. |

<details>
<summary>Codex signed in, but I can only read notes</summary>

Check `effective_scopes` with `orient`. If your provider supports myctx scopes and write access is missing, request it for this login.

```sh
codex mcp login myctx --scopes context:read,context:write
```

Add `,sharing:write` only if you want this agent to manage access. After signing in, run `orient` again to verify what the provider granted.

</details>

<a name="disconnect-a-client"></a>

## 8. Disconnect

1. Revoke the client's session or grant at your authorization server.
2. To invalidate issued tokens for the whole account immediately, follow the [session guide](operations.md#manage-people-and-sessions).
3. Remove the MCP server entry from the client; existing chat history stays with that provider.
