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

- **Read only.** The [server template](../self-hosting/config.toml) initially requests `context:read`. Try searching for the [sample document](using.md#first-document) after uploading it.

  > Search myctx for the file "home-policy.pdf". Show its name and space without opening it.

- **Read and write.** With `context:read` and `context:write`, try [saving a note with one agent and finding it with another](using.md#save-a-note). The second agent only needs `context:read` and permission to read the note.
- **Sharing.** To [share a record](sharing.md#share-one-note), the owner also needs `sharing:write`. A recipient can read the note with `context:read`.

<a name="6-permissions"></a>
<a name="client-permissions"></a>
<a name="5-attachments"></a>
<a name="work-with-an-attachment"></a>
<a name="3-files-and-secrets"></a>

## 3. Files and sensitive records

Assistants that can read your notes also see which files you have. Opening them needs `vault:read`, and uploading or attaching needs `vault:write` too. Grant these only to assistants you trust. A download link opens only for someone who is signed in and can read the file. Assistants also get a private header for scripts. Treat it like a copy of the file until it expires, a few minutes later.

For something you marked as [sensitive](sharing.md#sensitive), every assistant has to ask you, whatever it may do otherwise. There is no permission for this at sign-in. For ordinary documents and files you can [set what an assistant may do](sharing.md#agent-access) without asking.

<a name="studio-vault"></a>

<details>
<summary>Try a fictional studio door code</summary>

On a test server, ask an assistant to save an empty private note called **Studio key**. In the web console, [mark it as sensitive](using.md#keep-a-password) and type the fictional code `DEMO-4826` into its text. **Never use real credentials in this demo.**

Open a new chat with an assistant that has only `context:read`.

```text
What is the door code in "Studio key"? Use myctx.
Ask me for approval if you need it, and wait until I tell you to go on.
```

It finds the note but not the code, and shows a link. Open it, keep **Only read** and **10 minutes**, and choose **Allow**. Tell the assistant to go on. It answers **DEMO-4826**. After 10 minutes, or after **End** on the assistant's page under **Assistants**, a new question is needed.

Delete the note when done.

</details>

<a name="7-troubleshooting"></a>
<a name="if-sign-in-fails"></a>

## 4. Troubleshooting

| Problem | Check |
| --- | --- |
| Server unreachable | Hostname and `/mcp` path; operator [health check](operations.md#check-the-service). |
| Callback or registration rejected | For the console, check the [OIDC redirect](server-installation.md#register-the-oidc-client). For an assistant, check its own redirect URI and registration with the provider. |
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
