# lifecontext

Self-hosted personal and family context server. Models and AI apps change; your context stays yours.

![lifecontext architecture](docs/assets/overview.svg)

## The Idea

Using AI for real life (passports, visas, leases, taxes, medical notes, important emails) runs into four problems:

1. **Give the agent what it needs** - your real documents, scans, links, and triaged emails, without re-uploading PDFs into every chat.
2. **Don't give the agent what it shouldn't have** - PostgreSQL Row-Level Security separates private notes from shared family circles (`family`, `home`), and keeps raw secrets (passport numbers, SSNs, PINs) locked in an audited vault out of plain chat memory.
3. **Let agents write safely (everything is versioned)** - every document and secret revision is append-only versioned (`v1 -> v2 -> v3`) with optimistic locking, soft-archive only (no hard deletes), and full audit logs (including secret reads). An agent can never silently overwrite or destroy your records, and any past version can be restored.
4. **Don't lock your life into one AI vendor** - point as many AI clients as you want at one self-hosted MCP URL (`https://ctx.example.com/mcp`). Switch apps or models anytime; your context stays in your own PostgreSQL database.

```text
Claude / ChatGPT / Codex / Gemini / Grok / ... ---> https://ctx.example.com/mcp
                                                               |
Browser (Web Console) ----------------------------------> lifecontext
                                                           |       |
                                            PostgreSQL 18 <+       +-> local blob storage
                                         (RLS, versions, vault)
```

## Self-Hosting

Requires stock PostgreSQL 18 (no vector DB or third-party extensions) and any OIDC provider (Pocket ID, Rauthy, Authentik, Keycloak, Authelia, etc.).

- **Docker (`amd64` / `arm64`):** `ghcr.io/ykhrustalev/lifecontext:latest` via [examples/integrations/docker/docker-compose.yml](examples/integrations/docker/docker-compose.yml)
- **Linux (`systemd`):** Download `lifecontext` (`x86_64` / `arm64`) from [Releases](https://github.com/ykhrustalev/lifecontext/releases) and follow [docs/setup.md](docs/setup.md)

## Connect Your AI Clients

Every client connects to the same URL (`https://ctx.example.com/mcp`) via OAuth 2.1 + your OIDC login:

- **Claude (iOS / Web):** Settings -> Connectors -> Add custom connector -> `https://ctx.example.com/mcp`
- **Claude Code:** `claude mcp add --transport http lifecontext https://ctx.example.com/mcp`
- **ChatGPT (OpenAI):** Settings -> Apps / Connectors -> Create custom MCP connector -> `https://ctx.example.com/mcp`
- **Codex CLI:** `codex mcp add lifecontext --url https://ctx.example.com/mcp`
- **Gemini / Antigravity / Grok / Cursor:** Add a remote MCP server pointing to `https://ctx.example.com/mcp`

See [docs/agent-setup.md](docs/agent-setup.md) for connector naming, OAuth tips, and the installable [Agent Skill](skills/lifecontext/SKILL.md).

## Reference

- [Setup & Operations](docs/setup.md) - install, OIDC, backups, upgrades
- [Architecture](docs/architecture.md) - 4-role RLS security model, schemas, search, storage, and RFCs
- [Examples & Integrations](examples/README.md) - config, Docker, systemd, Caddy, restic, Rauthy, Pocket ID

## License

[Apache-2.0](LICENSE)
