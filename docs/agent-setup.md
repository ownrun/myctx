# Connect an AI assistant to myctx

Ask the person who runs the server for:

- **The server address**, such as `ctx.example.com`. Use yours wherever this guide says `ctx.example.com`.
- **An invitation link**, if the server needs one. Open it first and sign in. This links your sign-in to your account.

The server has two addresses:

- `https://ctx.example.com` is the **web console**. Open it in your browser to read and share notes, store secrets and limit assistants.
- `https://ctx.example.com/mcp` is for assistants. Paste it into the assistant's settings.

<a name="1-server-url"></a>
<a name="find-your-server-url"></a>
<a name="2-connect"></a>
<a name="connect-one-client"></a>

## 1. Connect and sign in

Paste this into an agent that supports remote MCP over HTTP and OAuth. Sign in through the browser. Your model provider may receive anything the agent retrieves.

A new agent can read every note you can, and `orient` already shows it recent titles. If it should see only some notes, first turn on [**Limit new agents**](sharing.md#agent-access) in the web console.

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

- **Read only.** The assistant can find and read notes but cannot save them. The [server template](../examples/config/config.toml) starts this way. Try searching for the [sample document](using.md#first-document) after uploading it.

  > Search myctx for the note titled "home-policy.pdf". Show the title and space without opening the attachment.

- **Read and write.** With `context:write`, try [saving a note and finding it in another chat](using.md#save-a-note).
- **Sharing.** To [share a record](sharing.md#share-one-note), the owner also needs `sharing:write`. A recipient can read the note with `context:read`.

<a name="cannot-save-notes"></a>

**If the assistant cannot save notes**, first check its limits. An assistant [limited to selected documents](sharing.md#agent-access) cannot create notes, even with write access. If it has no such limit, its sign-in probably did not include write access.

1. If your app lets you choose permissions (scopes), request `context:read` and `context:write`, then sign in again.
2. If it does not, ask the person who runs the server to add `context:write` to `required_scopes` under `[auth.external_as]`. The sign-in provider must allow it too. This setting applies to every assistant: those without write access stop working until they sign in again with it. If the provider has no myctx scopes, see [alternatives to custom scopes](setup.md#register-the-oidc-client).
3. Ask the assistant to run `orient` and check `effective_scopes`.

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

On an isolated test server, [enable secrets](operations/secrets.md#enable-secrets). Ask an assistant that can save notes to create a private note called **Studio key**. In the web console, add a secret field named `door_code` with the fictional value `DEMO-4826`. Keep it out of the note body. **Never use real credentials in this demo.**

Give Alex read access to the record. Alex can now reveal the secret in the console. Have Alex ask an assistant with only `context:read`.

```text
Find "Studio key" in myctx. Request the door_code field with get_secret.
Show me the approval link and wait for me to confirm before retrying.
```

Alex chooses **Allow once** in [Secret access](sharing.md#vault-access-and-attachments). The retry returns **DEMO-4826**. A second retry with the same request ID fails.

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
| `INSUFFICIENT_SCOPE` | Compare `required_scopes` in the error with `effective_scopes` from `orient`. Authorize only the permissions needed for the task, reconnect and recheck. To add write access, see [If the assistant cannot save notes](#cannot-save-notes). |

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

To stop one assistant now:

1. In the web console, open **Agents** and choose the assistant.
2. Choose **Edit access**, then **Only selected documents and circles**. Leave every document and circle unticked.
3. Choose **Save access**. The page should say **No documents selected.** The assistant can no longer read your notes, files or secrets.
4. Remove myctx from the assistant's own settings.

The limit stays if the assistant connects again with the same registration. To cover new registrations too, turn on [**Limit new agents**](sharing.md#agent-access). Existing chat history stays with the assistant's provider.

To end the sign-in as well, revoke the assistant's session or grant at your sign-in provider, or ask the person who runs the server to do it. Tokens already issued usually work until they expire, unless [all sessions for the account are ended](operations.md#manage-people-and-sessions).
