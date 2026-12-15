# Agent Setup Guide

Connect phone, web, and CLI AI clients to `lifecontext` over HTTPS (`https://<host>/mcp`) via OAuth 2.1 + PKCE and your OIDC login - no database passwords or `psql` needed.

## 1. Name the Connector

Name the MCP server **`lifecontext`** (or a short alias like **`ctx`**). Short, consistent names keep tool prefixes clean (e.g. `mcp__lifecontext__orient`) and prevent models from confusing connectors.

## 2. Connect Your Clients

- **Claude (iOS / Web):** Settings -> Connectors -> Add custom connector -> `https://ctx.example.com/mcp`
- **Claude Code:** `claude mcp add --transport http lifecontext https://ctx.example.com/mcp` (then run `/mcp` to sign in).
- **ChatGPT (OpenAI):** Settings -> Apps / Connectors -> Create custom MCP connector -> `https://ctx.example.com/mcp`
- **Codex CLI:** `codex mcp add lifecontext --url https://ctx.example.com/mcp`
- **Gemini and other remote MCP clients:** Add a custom remote MCP server pointing to `https://ctx.example.com/mcp` and sign in via your OIDC provider.

> **OAuth callback tip:** If a web client fails on the OAuth redirect, disable cross-site cookie or shield blocking for that app (e.g. Brave Shields on `chatgpt.com`).

## 3. Server-Provided Instructions

`lifecontext` automatically sends concise runtime instructions (`InitializeResult.instructions`) and live tool schemas during MCP `initialize`, so connected clients learn the workflow, safety rules, and available tools directly from the server.

## 4. Verify & Revoke

Smoke-test any new client with:

> *"Orient yourself in lifecontext and tell me what spaces, circles, and tags I have."*

To disconnect a lost device, open the Web Console (`Settings -> Account`) and click **Revoke** or **Revoke all**.
