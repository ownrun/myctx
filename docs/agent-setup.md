# Connect an AI client

Sign in to the [web console](setup.md#first-sign-in) first. Each person should connect with their own account. The server uses that identity to decide which records the client can read and edit.

## Add the server

In a client with remote MCP and OAuth support, add a server named `lifecontext`. Use `https://ctx.example.com/mcp` with your own hostname. The site root opens the web console, and `/oauth/callback` is for the identity provider.

For Codex CLI, register the server and start sign-in if prompted.

```sh
codex mcp add lifecontext --url https://ctx.example.com/mcp
```

For Claude Code, run the command below, then open `/mcp` in Claude Code to authenticate.

```sh
claude mcp add --transport http lifecontext https://ctx.example.com/mcp
```

For a hosted client such as ChatGPT or Claude on the web, use its custom connector settings. The service making the request must be able to reach your HTTPS address. Being able to open the console on your home network only confirms access from your browser.

## Check the connection

Try this prompt in a chat with the connector enabled.

> Run orient in lifecontext. Which spaces and circles can I access? Do not open any records.

Compare the result with the console. An empty account can have no recent records. If you see the wrong spaces, check which account you used to sign in before saving anything.

The server sends instructions when the client connects. Clients discover the available tools and their input schemas directly from the server. A client can send retrieved content to its model provider. Review [what a client can access](../README.md#what-a-connected-client-can-see-and-change) before asking it to open a file or read a vault value.

## Try it in two chats

This example creates one private test record. It works without connecting an inbox or uploading a file.

> In lifecontext, create a note called "Kitchen sink filter (test)" in my personal space. We installed a Blue Creek BC-42 under the kitchen sink. The upstairs tap uses a different cartridge. Tag it "maintenance" and keep it private.

Check the note in the web console. Then open a fresh chat, ideally in a different connected app signed in with the same account. Leave out the brand and part number.

> Search lifecontext for the kitchen sink filter. Which cartridge should I order? Tell me which record you used.

The answer should identify **Blue Creek BC-42** and name the test note. Check that the client searched lifecontext. The saved note supplies the details you left out of the second question.

When you're done, archive the test note in the console. Archived records are excluded from ordinary searches.

## If sign-in fails

- **The client cannot connect.** Check the hostname and `/mcp` path. Ask the operator to check [server health](operations.md#check-the-service).
- **The provider rejects the callback.** Compare the registered redirect URI with the [server configuration](setup.md#register-the-oidc-client). Check the scheme, hostname, and path.
- **Sign-in succeeds but the account is missing.** Open your invitation in a browser and finish linking the intended identity. Ask an administrator for a fresh link if it expired.

## Disconnect a client

Open **Settings > AI Clients** in the web console. Choose **Revoke** for the relevant session or **Revoke all** to disconnect all sessions. Remove the connector from the client as well. Revocation cannot remove content already copied into a chat.
