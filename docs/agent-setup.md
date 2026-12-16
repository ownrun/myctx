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

### `pi` CLI

Run in your terminal and complete sign-in in your browser:

```sh
pi mcp add lifecontext --url https://ctx.example.com/mcp
pi mcp login lifecontext
```

## 3. Check the connection

Open a chat with lifecontext enabled and send this prompt.

> Run `orient` in lifecontext. Show only my username, spaces, and circles.

The username and circles should match the web console. If the account is wrong, [disconnect](#disconnect-a-client) and repeat step 2 before saving anything.

## 4. Try it in two chats

Follow the [two-chat example](../README.md#try-it-in-two-chats). The first client needs `context:read` and `context:write`. For a second assistant, repeat steps 2 and 3 with the same account. Reading the note only requires `context:read`.

Check the saved note in the web console and verify that the second assistant searched lifecontext and cited it. Archive the test note when done. See [how aliases are saved](operations.md#add-multilingual-search-terms) and [when queries leave the server](operations.md#optional-semantic-search).

## Work with an attachment

With `vault:read`, ask the assistant to use `search_files` even if you only know the filename. Try this with a [fictional attachment](../examples/demo/README.md#try-a-shared-pdf) saved on your own installation.

> Find home-policy.pdf in lifecontext. Tell me its size and the parent document if available. Do not generate a download link.

With [PDF indexing](operations.md#index-pdf-text-and-scans) enabled, try searching for a phrase inside the PDF and ask for the page number. Verify excerpts against the original before relying on OCR.

For a copy, ask the assistant for a download link. To add a file, ask for an upload link for that same record. Check the destination and its **Access** panel before uploading. Treat the link as private. See [how file links work](architecture.md#vault-access-and-attachments).

## Client permissions

PostgreSQL enforces both [record permissions](architecture.md#how-access-works) and [OAuth scopes](architecture.md#oauth-scopes). Filtering a search by circle only narrows that search.

Review the permissions a client requests. A client with `vault:read` can send retrieved files and permitted [vault values](architecture.md#vault-access-and-attachments) to its model provider.

## If sign-in fails

| Problem | What to check |
| --- | --- |
| Server unreachable | Verify the hostname and `/mcp` path. Ask the operator to [check server health](operations.md#check-the-service). |
| Callback rejected | Compare the registered callback URL with the [OIDC configuration](setup.md#register-the-oidc-client). |
| Account missing | Open your invitation link to finish signing in. Ask an administrator for a new link if it expired. |

## Disconnect a client

1. Revoke the client session/grant in your external Authorization Server (e.g. Rauthy Sessions UI).
2. To invalidate already-issued Bearer tokens and browser sessions immediately, open **Settings > Account** in the console and choose **Sign out all browsers** (or run `lifecontext users revoke-sessions <username>` offline).
3. Remove the connector from the client. Previously copied chat content remains there.
