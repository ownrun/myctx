# lifecontext

Self-hosted personal and family knowledge base and document vault built on stock PostgreSQL 18.

Keep passports, visas, taxes, leases, medical records, and selected emails in one place you control, with per-person access enforced by PostgreSQL Row-Level Security. Everything goes through `lifecontext-mcp` - PostgreSQL stays private, while you and your AI clients connect through the Web Console or Remote MCP.

```text
Browser (Web Console)    ---+
AI clients (MCP / OAuth) ---+--> lifecontext-mcp ---> PostgreSQL 18 (RLS, search, vault)
                                                  +-> local blob storage
```

## What it does

- Stores Markdown documents with linear version history, links between related items, and built-in full-text + typo search (no vector DB or third-party extensions).
- Keeps raw sensitive values (passport numbers, SSNs, policy IDs) in an audited vault separate from Markdown prose, alongside file scans in local blob storage.
- Separates private notes from shared household or family circles using PostgreSQL Row-Level Security, with per-document ownership and read/write roles.
- Includes a Web Console for browsing, searching, editing, revealing secrets, managing circles, and triaging IMAP emails and Paperless-ngx documents to import only what matters.
- Exposes a Streamable HTTP MCP server with OAuth 2.1 for phone, web, and desktop AI clients (Claude, ChatGPT, Grok, Gemini, Cursor, and CLI agents).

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

# 3. Create per-user roles and proxy role (edit docs/roles.sql first, run as postgres):
psql -d context -f docs/roles.sql
```

Then configure `lifecontext-mcp` from the templates in [deploy/](deploy/README.md), run `lifecontext-mcp doctor`, and start the server with `lifecontext-mcp serve` (prebuilt Linux binaries are on GitHub Releases, or build with [deploy/Dockerfile](deploy/Dockerfile)).

## Documentation

| Doc | Covers |
| --- | --- |
| [docs/setup.md](docs/setup.md) | Bootstrap, roles, backups, tests, and server operations |
| [docs/architecture.md](docs/architecture.md) | Schema, RLS model, versioning, search, and file storage |
| [docs/rfc/0001-remote-mcp-server.md](docs/rfc/0001-remote-mcp-server.md) | Remote MCP server, OAuth 2.1 broker, and file gateway design |
| [docs/rfc/0002-circles-and-item-ownership.md](docs/rfc/0002-circles-and-item-ownership.md) | SQL-managed circles, joint ownership, and item ACLs |
| [deploy/README.md](deploy/README.md) | Modular config, Caddy, Rauthy, systemd, Docker, and backup templates |

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
