# Connect an AI assistant to lifecontext

[Component map](README.md) | [User guide](using.md)

Ask the person who runs lifecontext for the server address. Choose a client that supports remote MCP and OAuth. If you don't have a server, [try the local MCP sandbox](../examples/integrations/rauthy-external-as/README.md) or [install your own](setup.md).

<!-- contents -->
**Contents**

- [1. Find your server URL](#1-find-your-server-url)
- [2. Connect one client](#2-connect-one-client)
  - [2.1 Web app](#21-web-app)
  - [2.2 Codex CLI](#22-codex-cli)
  - [2.3 Claude Code](#23-claude-code)
  - [2.4 `pi` CLI](#24-pi-cli)
- [3. Check the connection](#3-check-the-connection)
- [4. Try it in two chats](#4-try-it-in-two-chats)
- [5. Work with an attachment](#5-work-with-an-attachment)
- [6. Client permissions](#6-client-permissions)
- [7. If sign-in fails](#7-if-sign-in-fails)
- [8. Disconnect a client](#8-disconnect-a-client)
<!-- /contents -->

## 1. Find your server URL

Sign in to the web console with your browser. If you received an invitation link, open it first. Add `/mcp` to the site's base address.

| For | Example URL |
| --- | --- |
| Your browser | `https://ctx.example.com` |
| Your AI assistant | `https://ctx.example.com/mcp` |

## 2. Connect one client

Choose one option below. Replace `ctx.example.com` with your hostname and use the account from step 1.

<a name="web-app"></a>

### 2.1 Web app

In the app's connector settings, add a remote MCP server named `lifecontext`. Paste the URL ending in `/mcp` and complete sign-in. A hosted app must be able to reach that URL from its servers.

<a name="codex-cli"></a>

### 2.2 Codex CLI

Run in your terminal and follow the browser prompt.

```sh
codex mcp add lifecontext --url https://ctx.example.com/mcp
```

If sign-in doesn't start, run `codex mcp login lifecontext`.

<a name="claude-code"></a>

### 2.3 Claude Code

Run in your terminal.

```sh
claude mcp add --transport http lifecontext https://ctx.example.com/mcp
```

Open Claude Code, enter `/mcp`, and select `lifecontext` to sign in.

<a name="pi-cli"></a>

### 2.4 `pi` CLI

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

[Check the source and its history in the web console](using.md#find-a-source). Archive the test note when done.

<a name="work-with-an-attachment"></a>

## 5. Work with an attachment

With `vault:read`, ask the assistant to use `search_files` even if you only know the filename. Try this with a [fictional attachment](../examples/demo/README.md#try-a-shared-pdf) saved on your own installation.

> Find home-policy.pdf in lifecontext. Tell me its size and the parent document if available. Do not generate a download link.

With [PDF indexing](operations.md#index-pdf-text-and-scans) enabled, try searching for a phrase inside the PDF and ask for the page number. Verify excerpts against the original before relying on OCR.

For a copy, ask the assistant for a download link. To add a file, ask for an upload link for that same record. Check the destination and its **Access** panel before uploading. Treat the link as private. See [how file links work](architecture.md#vault-access-and-attachments).

<a name="client-permissions"></a>

## 6. Client permissions

Your agent can only act within the permissions you grant it at sign-in. A client needs `context:read` to search notes and `context:write` to save them. File access uses separate vault permissions. Review [when search text goes to an embedding provider](operations.md#optional-semantic-search).

PostgreSQL enforces both [record permissions](architecture.md#how-access-works) and [OAuth scopes](architecture.md#oauth-scopes). Filtering a search by circle only narrows that search.

Review the permissions a client requests. A client with `vault:read` can send retrieved files and permitted [vault values](architecture.md#vault-access-and-attachments) to its model provider.

<a name="if-sign-in-fails"></a>

## 7. If sign-in fails

| Problem | What to check |
| --- | --- |
| Server unreachable | Verify the hostname and `/mcp` path. Ask the operator to [check server health](operations.md#check-the-service). |
| Callback rejected | Send the error to your operator so they can [check the registered callback](setup.md#register-the-oidc-client). |
| Account missing | Open your invitation link to finish signing in. Ask an administrator for a new link if it expired. |

<a name="disconnect-a-client"></a>

## 8. Disconnect a client

1. Revoke the client session/grant in your external Authorization Server (e.g. Rauthy Sessions UI).
2. To invalidate already-issued Bearer tokens and browser sessions immediately, open **Settings > Account** in the console and choose **Sign out all browsers** (or run `lifecontext users revoke-sessions <username>` offline).
3. Remove the connector from the client. Previously copied chat content remains there.
