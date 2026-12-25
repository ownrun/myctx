# Connect an AI assistant to myctx

Replace `ctx.example.com` with the hostname of your myctx server. Open any invitation first.

<a name="1-server-url"></a>
<a name="find-your-server-url"></a>
<a name="2-connect"></a>
<a name="connect-one-client"></a>

## 1. Connect and sign in

Paste this into an agent that supports remote MCP over HTTP and OAuth. Sign in through the browser. Your model provider may receive anything the agent retrieves.

```text
Connect to myctx at https://ctx.example.com/mcp and help me sign in.
Run orient and tell me my username and whether I can read and save notes.
If you can't add the server here, walk me through it.
```

<details>
<summary>Manual setup for a web app or CLI</summary>

Hosted apps must be able to reach the server from their own network.

<a name="21-web-app"></a>
<a name="web-app"></a>

**Web app**

In connector settings, add a remote MCP server with the `/mcp` URL and sign in.

<a name="22-codex-cli"></a>
<a name="codex-cli"></a>

**Codex CLI**

```sh
codex mcp add myctx --url https://ctx.example.com/mcp
```

If sign-in does not start, run `codex mcp login myctx`.

<a name="23-claude-code"></a>
<a name="claude-code"></a>

**Claude Code**

```sh
claude mcp add --transport http myctx https://ctx.example.com/mcp
```

Then run `/mcp` and select `myctx` to sign in.

<a name="24-pi-cli"></a>
<a name="pi-cli"></a>

**`pi` CLI**

```sh
pi mcp add myctx --url https://ctx.example.com/mcp
pi mcp login myctx
```

</details>

<a name="3-verify"></a>
<a name="check-the-connection"></a>
<a name="4-two-client-test"></a>
<a name="try-it-in-two-chats"></a>
<a name="read-only-search"></a>

## 2. Check access

Confirm that `orient` shows your account. It can return titles and tags. Check `effective_scopes` if a tool is unavailable.

- **Read only.** The [server template](../examples/config/config.toml) initially requests `context:read`. Try searching for the [sample document](using.md#first-document) after uploading it.

  > Search myctx for the note titled "home-policy.pdf". Show the title and space without opening the attachment.

- **Read and write.** With `context:write`, try [saving a note and finding it in another chat](using.md#save-a-note).
- **Sharing.** To [share a record](sharing.md#share-one-note), the owner also needs `sharing:write`. A recipient can read the note with `context:read`.

<a name="6-permissions"></a>
<a name="client-permissions"></a>
<a name="5-attachments"></a>
<a name="work-with-an-attachment"></a>

## 3. Files and secrets

Grant [vault access](sharing.md#vault-access-and-attachments) only to trusted clients. `vault:read` allows attachment searches and downloads. Uploading also requires `vault:write`. A download link opens only for someone who is signed in and can read the file. Assistants also get a private header for scripts. Treat it like a copy of the file until it expires, a few minutes later.

If the operator enables `server.allow_secrets`, an assistant with ordinary note access can ask you to [approve one field or file](sharing.md#vault-access-and-attachments). There is no separate secret permission to grant at sign-in. You can [turn off file access](sharing.md#agent-access) independently.

<a name="studio-vault"></a>

<details>
<summary>Try a fictional studio door code with a notes-only assistant</summary>

Keep the code on a separate record if fewer people need it than need the directions.

On an isolated test server, [enable secrets](operations/secrets.md#enable-secrets). Create a private note called **Studio key**. In the web console, add a secret field named `door_code` with the fictional value `DEMO-4826`. Keep it out of the note body. **Never use real credentials in this demo.**

Give Alex read access to the record. Alex can now reveal the secret in the console. Have Alex ask an assistant with only `context:read`.

```text
Find "Studio key" in myctx. Request the door_code field with get_secret.
Show me the approval link and wait for me to confirm before retrying.
```

Alex chooses **Allow once** in [Secrets](sharing.md#vault-access-and-attachments). The retry returns **DEMO-4826**. A second retry with the same request ID fails.

Archive the test notes when done.

</details>

<a name="7-troubleshooting"></a>
<a name="if-sign-in-fails"></a>

## 4. Troubleshooting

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

Add `,sharing:write` only if you want this agent to manage access or move records between spaces. After signing in, run `orient` again to verify what the provider granted.

</details>

<a name="8-disconnect"></a>
<a name="disconnect-a-client"></a>

## 5. Disconnect

1. Revoke the client's session or grant at your authorization server.
2. To invalidate issued tokens for the whole account immediately, follow the [session guide](operations.md#manage-people-and-sessions).
3. Remove the MCP server entry from the client; existing chat history stays with that provider.
