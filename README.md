# lifecontext

Self-hosted personal and family context server. Models and AI apps change; your context stays yours.

![lifecontext architecture](docs/assets/overview.svg)

## The Idea

Using AI for real life (passports, visas, leases, taxes, medical notes, important emails) runs into four problems:

1. **Give the agent what it needs** - your real documents, scans, links, and triaged emails, without re-uploading PDFs into every chat.
2. **Don't give the agent what it shouldn't have** - PostgreSQL Row-Level Security separates private notes from shared family circles (`family`, `home`), and keeps raw secrets (passport numbers, SSNs, PINs) locked in an audited vault out of plain chat memory.
3. **Let agents write safely (everything is versioned)** - every document and secret revision is append-only versioned (`v1 -> v2 -> v3`) with optimistic locking, soft-archive only (no hard deletes), and full audit logs (including secret reads). An agent can never silently overwrite or destroy your records, and any past version can be restored.
4. **Don't lock your life into one AI vendor** - point as many AI clients as you want at one self-hosted MCP URL (`https://ctx.example.com/mcp`). Switch apps or models anytime; your context stays in your own PostgreSQL database.

## Self-Hosting

Requires stock PostgreSQL 18 (no vector DB or third-party extensions) and any standard OIDC provider.

- **Docker:** `ghcr.io/ykhrustalev/lifecontext:latest` via [examples/integrations/docker/docker-compose.yml](examples/integrations/docker/docker-compose.yml)
- **Linux (`systemd`):** Download `lifecontext` from [Releases](https://github.com/ykhrustalev/lifecontext/releases) and follow [docs/setup.md](docs/setup.md)

## Connect Your AI Clients

Point any remote MCP client at `https://<host>/mcp` and sign in via OAuth 2.1 + your OIDC provider. See [docs/agent-setup.md](docs/agent-setup.md) for setup steps and connector tips.

## Reference

- [Setup & Operations](docs/setup.md) - installation, OIDC, backups, and upgrades
- [Architecture](docs/architecture.md) - security model, data layout, and design RFCs
- [Examples & Integrations](examples/README.md) - reference configuration and integration templates

## License

[Apache-2.0](LICENSE)
