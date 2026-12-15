# Connect an AI assistant to lifecontext

You'll need a [running server](setup.md) and a client that supports remote MCP and OAuth. The client uses [your account's permissions](#client-permissions).

## 1. Find your server URL

Sign in to the [web console](setup.md#first-sign-in). Add `/mcp` to the site's base address.

| For | Example URL |
| --- | --- |
| Your browser | `https://ctx.example.com` |
| Your AI assistant | `https://ctx.example.com/mcp` |

## 2. Connect one client

Choose one option below. Replace `ctx.example.com` with your hostname and use the account from step 1.

### Web app

In the app's connector settings, add a remote MCP server named `lifecontext`. Paste the URL ending in `/mcp` and complete sign-in. A hosted app must be able to reach that URL from its servers.

### Codex CLI

Run in your terminal and follow the browser prompt.

```sh
codex mcp add lifecontext --url https://ctx.example.com/mcp
```

If sign-in doesn't start, run `codex mcp login lifecontext`.

### Claude Code

Run in your terminal.

```sh
claude mcp add --transport http lifecontext https://ctx.example.com/mcp
```

Open Claude Code, enter `/mcp`, and select `lifecontext` to sign in.

## 3. Check the connection

Open a chat with lifecontext enabled and send this prompt.

> Run `orient` in lifecontext. Show only my username, spaces, and circles.

The username and circles should match the web console. If the account is wrong, [disconnect](#disconnect-a-client) and repeat step 2 before saving anything.

## 4. Try it in two chats

**Chat 1.** Save a fictional note.

> Save a private note in my personal space in lifecontext. Title it "Kitchen filter test". The kitchen sink uses a Blue Creek BC-42 cartridge.

Check that the note appears in your personal space in the web console.

**Chat 2.** Start a fresh chat. To try a different assistant, repeat steps 2 and 3 in the second client with the same lifecontext account. Then ask without pasting the first conversation.

> Search lifecontext for my kitchen filter. Which cartridge do I need? Name the source note.

You should get **Blue Creek BC-42** from **Kitchen filter test**. Check that the assistant searched lifecontext, then archive the test note in the console.

## Client permissions

Your assistant can read what you can read and edit what you can edit. Filtering a search by circle only narrows that search.

The client can send retrieved files and [vault values](architecture.md#vault-access-and-attachments) to its model provider. When secret reads are enabled, an authorized client can request a value with `get_secret`. The server logs the read without logging the value.

## If sign-in fails

| Problem | What to check |
| --- | --- |
| Server unreachable | Verify the hostname and `/mcp` path. Ask the operator to [check server health](operations.md#check-the-service). |
| Callback rejected | Compare the registered callback URL with the [OIDC configuration](setup.md#register-the-oidc-client). |
| Account missing | Open your invitation link to finish signing in. Ask an administrator for a new link if it expired. |

## Disconnect a client

1. In the console, open **Settings > AI Clients**.
2. Choose **Revoke** for that session or **Revoke all** for every session.
3. Remove the connector from the client. Previously copied chat content remains there.
