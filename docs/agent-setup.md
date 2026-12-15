# Agent Setup Guide

Connect phone, web, and CLI AI clients to `lifecontext` over HTTPS (`https://<host>/mcp`) via OAuth 2.1 + PKCE and your OIDC login - no database passwords or `psql` needed.

## 1. Name the Connector

Name the MCP server **`lifecontext`** (or a short alias like **`ctx`**). Short, consistent names keep tool prefixes clean (e.g. `mcp__lifecontext__orient`) and prevent models from confusing connectors.

## 2. Connect Your Clients

- **Claude Code:** `claude mcp add --transport http lifecontext https://ctx.example.com/mcp` (then run `/mcp` to sign in).
- **Codex CLI:** `codex mcp add lifecontext --url https://ctx.example.com/mcp`
- **Claude iOS / Web, ChatGPT, Grok, Gemini, Cursor & Antigravity:** Add a custom remote MCP server for `https://ctx.example.com/mcp` and sign in via your OIDC provider.

> **OAuth callback tip:** If a web client fails on the OAuth redirect, disable cross-site cookie or shield blocking for that app (e.g. Brave Shields on `chatgpt.com`).

## 3. Agent Rules & Skill

`lifecontext` automatically sends concise runtime instructions (`InitializeResult.instructions`) during MCP `initialize`, so connected clients know the core workflow and safety rules out of the box.

For clients that support Agent Skills (Claude Code, Codex, Antigravity, Cursor), you can also install [skills/lifecontext/SKILL.md](../skills/lifecontext/SKILL.md) for the full 17-tool playbook.

## 4. Verify & Revoke

Smoke-test any new client with:

> *"Orient yourself in lifecontext and tell me what spaces, circles, and tags I have."*

To disconnect a lost device, open the Web Console (`Settings -> Account`) and click **Revoke** or **Revoke all**.
