# Connect an AI assistant to myctx

Running the [local demo](../examples/integrations/rauthy-external-as/README.md#connect-a-client)? Use its address and test accounts. For your own server, replace `ctx.example.com` below with its hostname. Open any invitation first.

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

For the local demo, substitute `http://localhost:8090/mcp`. Hosted apps must be able to reach the server from their own network.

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

- **Read and write.** The [demo](../examples/integrations/rauthy-external-as/myctx.toml) also requests `context:write`. Try [saving a note and finding it in another chat](using.md#save-a-note).
- **Sharing.** To [share a record](sharing.md#share-one-note), the owner also needs `sharing:write`. A recipient can read the note with `context:read`.

<a name="6-permissions"></a>
<a name="client-permissions"></a>
<a name="5-attachments"></a>
<a name="work-with-an-attachment"></a>

## 3. Files and secrets

Grant [vault access](sharing.md#vault-access-and-attachments) only to trusted clients. `vault:read` allows attachment searches and downloads. Uploading also requires `vault:write`. Treat a download link like a copy of the file. Anyone holding it can use it until it expires.

The demo and server template disable secret tools. Enabling them requires a server configuration change as well as the appropriate vault permissions.

<a name="studio-vault"></a>

<details>
<summary>Try a fictional studio door code with two clients</summary>

Keep the code on a separate record if fewer people need it than need the directions.

For the vault example, use an isolated test server with `server.allow_secrets = true` and two eligible accounts. Check the [scope requirements](sharing.md#two-locks) for each client. The owner needs vault read and write access to store the code. The recipient can compare a notes-only client with one that also has `vault:read`.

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

Add `,sharing:write` only if you want this agent to manage access. After signing in, run `orient` again to verify what the provider granted.

</details>

<a name="8-disconnect"></a>
<a name="disconnect-a-client"></a>

## 5. Disconnect

1. Revoke the client's session or grant at your authorization server.
2. To invalidate issued tokens for the whole account immediately, follow the [session guide](operations.md#manage-people-and-sessions).
3. Remove the MCP server entry from the client; existing chat history stays with that provider.
