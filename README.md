# lifecontext

Personal & family context database on stock **PostgreSQL 18**, built for direct SQL access by AI agents - no API server, no app CLI, no third-party extensions.

## Why lifecontext

- **Minimal schema:** 4 tables (`context.items`, `context.audit_log`, `vault.secrets`, `vault.files`), zero lookup tables - [Architecture](docs/architecture.md#1-data-model-4-tables-zero-lookup-tables).
- **Native RLS isolation:** shared `family` space + private `<user>` spaces via `space_<name>` roles; add new spaces with zero migrations - [Spaces & RLS](docs/architecture.md#2-spaces--row-level-security).
- **Google Docs-style versioning:** automatic linear snapshots (`context.item_versions`), plain-SQL restores, and tamper-proof audit redaction - [Versioning & Audit](docs/architecture.md#3-versioning--audit).
- **Zero-magic search:** built-in PG 18 weighted EN + RU FTS (`tsvector`) + fallback typo fuzzy (`pg_trgm`) + write-time enrichment - [Search](docs/architecture.md#4-search-zero-server-magic).
- **Hybrid document vault:** inline scans/photos (`<= 25 MB`, validated/auto-detected `mime_type`) and/or Paperless/Immich refs under one RLS boundary - [Files & Refs](docs/architecture.md#5-files--external-references).

## Quick Start

Requires stock **PostgreSQL 18** (`pg_trgm` and `unaccent`).

```sql
-- 1. As superuser `postgres`:
CREATE ROLE context LOGIN PASSWORD '<strong-password>';
CREATE DATABASE context OWNER context;
\c context
CREATE EXTENSION pg_trgm;
CREATE EXTENSION unaccent;
```

```bash
# 2. Apply migration (as `context` role):
cp .env.example .env    # set DATABASE_URL
cargo migrate && cargo db-check

# 3. Bootstrap spaces & per-user roles (edit docs/roles.sql first, run as `postgres`):
psql -d context -f docs/roles.sql
```

## Connect an AI Agent

Configure `psql` with a per-user role (`alice`, `bob` - never `postgres`/`context`) and point your agent at [AGENTS.md](AGENTS.md):

```markdown
## lifecontext DB
- Query via: `psql "$LIFECONTEXT_URL" -x`
- Follow `/path/to/lifecontext/AGENTS.md`.
```

See [docs/setup.md](docs/setup.md#3-connect-an-ai-agent) for `~/.pgpass`, Postgres MCP setup, adding spaces/users, backups, and running the SQL test suite.

### Remote Mobile Access (Claude iOS/Web & Grok iOS/Web)

For mobile & web AI clients without exposing PostgreSQL `:5432` or your IdP, the optional **`lifecontext-mcp`** crate ([crates/lifecontext-mcp](crates/lifecontext-mcp)) provides a stateless Streamable HTTP MCP server (`/mcp`), thin OAuth 2.1 broker for Tailscale-only Rauthy passkeys, and server-owned mobile file downloads/uploads (`/f/<tok>`, `/u/<tok>`). See [RFC 0001](docs/rfc/0001-remote-mcp-server.md), [docs/setup.md](docs/setup.md#5-remote-mcp-server-mobile--web-clients), and deployment templates in [deploy/](deploy/).

## Documentation

| Doc | For | Covers |
| --- | --- | --- |
| [AGENTS.md](AGENTS.md) | AI agents | Self-contained schema, rules, and read/write SQL playbook |
| [docs/setup.md](docs/setup.md) | Humans | Server bootstrap, adding spaces/users, agent install, remote MCP & tests |
| [docs/architecture.md](docs/architecture.md) | Humans | Spaces & RLS, versioning & audit, search design, files & external refs |
| [docs/roles.sql](docs/roles.sql) | Operators | Runnable Postgres bootstrap for space roles, login roles, and grants |
| [docs/rfc/0001-remote-mcp-server.md](docs/rfc/0001-remote-mcp-server.md) | Operators | Remote MCP server architecture, OAuth 2.1 Rauthy broker, file gateway & backups |
| [deploy/README.md](deploy/README.md) | Operators | Modular deployment config examples (`config/`, `proxy/`, `idp/`, `systemd/`, `scripts/`) |

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
