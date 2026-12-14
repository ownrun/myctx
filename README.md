# lifecontext

Self-hosted personal and family knowledge base and document vault built on stock PostgreSQL 18.

Keep passports, visas, taxes, leases, medical records, and selected emails in one database you control, with per-person access enforced by PostgreSQL Row-Level Security. Use it from a browser, from mobile and web AI apps over MCP, or directly with `psql`.

```text
Browser (Web Console)     ---+
AI apps (Remote MCP/OAuth) --+--> lifecontext-mcp ---> PostgreSQL 18 (RLS, search, vault)
Local agents (psql)       --------------------------->   + local blob storage
```

## What it does

- Stores Markdown documents with linear version history, links between related items, and built-in full-text + typo search (no vector DB or third-party extensions).
- Keeps raw sensitive values (passport numbers, SSNs, policy IDs) in an audited vault separate from Markdown prose, alongside file scans and external Paperless/Immich references.
- Separates private notes from shared household or family circles using PostgreSQL Row-Level Security, with per-document ownership and read/write roles.
- Includes a Web Console for browsing, searching, editing, revealing secrets, managing circles, and triaging IMAP inboxes to import only the emails and attachments worth keeping.
- Exposes a Streamable HTTP MCP server with OAuth 2.1 for clients like Claude, ChatGPT, Grok, Gemini, and Cursor, while keeping direct SQL access first-class.

## Quick Start

Requires stock PostgreSQL 18 with the built-in `pg_trgm` and `unaccent` extensions.

```sql
-- 1. Create the owner role, database, and extensions (as postgres):
CREATE ROLE context LOGIN PASSWORD '<strong-password>';
CREATE DATABASE context OWNER context;
\c context
CREATE EXTENSION pg_trgm;
CREATE EXTENSION unaccent;
```

```bash
# 2. Run migrations (as context):
cp .env.example .env    # set DATABASE_URL
cargo migrate && cargo db-check

# 3. Create per-user roles (edit docs/roles.sql first, run as postgres):
psql -d context -f docs/roles.sql
```

From there, connect in whichever way fits your setup:

- **Web Console & Remote MCP:** configure `lifecontext-mcp` using the examples in [deploy/](deploy/README.md), verify with `lifecontext-mcp doctor`, and run `lifecontext-mcp serve`. Prebuilt Linux binaries are on GitHub Releases, or build via [deploy/Dockerfile](deploy/Dockerfile).
- **Direct SQL (local CLI agents):** connect `psql` as a per-user role (never `postgres` or `context`) and point your agent at [AGENTS.md](AGENTS.md).

## Documentation

| Doc | Covers |
| --- | --- |
| [AGENTS.md](AGENTS.md) | SQL playbook and rules for AI agents |
| [docs/setup.md](docs/setup.md) | Bootstrap, roles, backups, tests, and server operations |
| [docs/architecture.md](docs/architecture.md) | Schema, RLS model, versioning, search, and file storage |
| [docs/rfc/0001-remote-mcp-server.md](docs/rfc/0001-remote-mcp-server.md) | Remote MCP server, OAuth 2.1 broker, and file gateway design |
| [docs/rfc/0002-circles-and-item-ownership.md](docs/rfc/0002-circles-and-item-ownership.md) | SQL-managed circles, joint ownership, and item ACLs |
| [deploy/README.md](deploy/README.md) | Modular config, Caddy, Rauthy, systemd, Docker, and backup templates |

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
