# lifecontext

Self-hosted personal and family knowledge base and document vault built on stock PostgreSQL 18.

Keep passports, visas, taxes, leases, medical records, and selected emails in one place you control. Everything goes through `lifecontext` - PostgreSQL stays private while you and your AI clients connect via the Web Console or Remote MCP.

```text
Browser (Web Console)    ---+
AI clients (MCP / OAuth) ---+--> lifecontext ---> PostgreSQL 18 (RLS, search, vault)
                                              +-> local blob storage
```

## What it does

- Stores Markdown documents with version history, typed links, and built-in EN/RU full-text and typo search.
- Isolates raw secrets (passport numbers, SSNs, PINs) in an audited vault separate from Markdown, alongside file scans in local blob storage.
- Enforces per-person privacy and shared circles (`family`, `home`) in PostgreSQL Row-Level Security with per-document `owner`/`write`/`read` access.
- Ships a Web Console for reading, editing, circles, household invites, secret reveal, and triaging IMAP emails or Paperless-ngx documents.
- Exposes a remote MCP server (`/mcp`) with OAuth 2.1 and OIDC login for phone, web, and desktop AI clients.

## Quick Start

Requires stock PostgreSQL 18 and any OIDC provider.

- **Docker:** Run [examples/integrations/docker/docker-compose.yml](examples/integrations/docker/docker-compose.yml).
- **Linux host:** Download the `lifecontext` binary from GitHub Releases and follow [docs/setup.md](docs/setup.md).

## Documentation

| Doc | Covers |
| --- | --- |
| [docs/setup.md](docs/setup.md) | Server installation, OIDC setup, backups, and upgrades |
| [docs/agent-setup.md](docs/agent-setup.md) | Connecting AI clients (Claude, Codex, ChatGPT, Grok, etc.) |
| [AGENTS.md](AGENTS.md) | Runtime MCP playbook and 17-tool map for AI agents |
| [docs/mcp-tools.md](docs/mcp-tools.md) | Contributor guide for naming and designing MCP tools |
| [docs/architecture.md](docs/architecture.md) | Security model, schemas, search, storage, and RFCs |
| [examples/README.md](examples/README.md) | Config and integration templates (Docker, systemd, Caddy, restic, IdPs) |

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
