# lifecontext

Personal and family knowledge base, document vault, and remote MCP server built on stock **PostgreSQL 18**.

PostgreSQL Row-Level Security (RLS) is the single source of truth for access control. You can use `lifecontext` either **directly over SQL** (`psql` + [AGENTS.md](AGENTS.md)) or through **`lifecontext-mcp`**, a self-hosted Rust server providing a Streamable HTTP MCP endpoint (`/mcp`), an OAuth 2.1 broker, an embedded Web Console (`/`), a mobile file gateway, and selective IMAP email triage.

## Features

- **PostgreSQL 18 core with native RLS:** Four schemas (`context`, `vault`, `mcp`, `ingest`) using only stock PG 18 built-ins (`pg_trgm`, `unaccent`). Every MCP tool call and Web Console request runs inside a per-user `SET LOCAL ROLE <user>` transaction so the database enforces isolation everywhere.
- **SQL-managed circles & joint ownership ([RFC 0002](docs/rfc/0002-circles-and-item-ownership.md)):** Personal spaces plus shared circles (`context.circles`, `context.circle_members`, `context.item_members`, `context.item_circles`) with `owner` / `write` / `read` roles, joint co-ownership (`auto_co_own`), self-deassign-only owner protection, and `from_version` / `from_secret_version` history privacy - zero superuser DDL to add circles.
- **Versioning, typed graph links & tamper-proof audit:** Automatic linear document snapshots (`context.item_versions`), non-destructive restores, two-sided privacy-safe typed item links (`context.item_links`: `part_of`, `evidence_for`, `supersedes`, `related_to`), and append-only `context.audit_log` with pre-share redaction.
- **Audited secrets & hybrid file vault:** `vault.secrets` and append-only `vault.secret_versions` keep raw numbers (passports, SSNs, policy IDs) out of Markdown prose, with audited reveal/copy/edit in the Console and `get_secret` / `set_secret` in MCP. `vault.files` supports inline `BYTEA` (`<= 25 MB`), content-addressed local blobs (`blob:sha256/<hex>`), and external Paperless/Immich references (`paperless:doc/<id>`, `immich:asset/<uuid>`).
- **Zero-magic bilingual search:** Built-in PG 18 weighted EN + RU full-text search (`tsvector`), partial matching, and `pg_trgm` typo fallback via `context.search()`, paired with write-time enrichment.
- **Embedded Web Console (`/`):** Svelte 5 UI compiled into the server binary with global `Cmd/Ctrl+K` search and scoped table filters, Markdown reader/editor, version diff & restore, audited secret reveal/edit/history, Links and Access/Circles management, inline file previews & uploads, and a table-first Email Feed with per-attachment selective import.
- **Remote MCP server (`/mcp`) & OAuth 2.1 broker ([RFC 0001](docs/rfc/0001-remote-mcp-server.md)):** 21 Streamable HTTP MCP tools with PKCE `S256`, RFC 7591 Dynamic Client Registration, and a thin OIDC broker (designed for Tailscale-only Rauthy passkeys) compatible with Claude (iOS/Web/Desktop), ChatGPT, Grok, Gemini, Cursor, and CLI agents.
- **Selective IMAP email connectors:** AEAD-encrypted per-user IMAP credentials (`ingest.sources`), hash-only triage state (`ingest.email_triage`), on-demand search/read/import (`manual` mode) or opt-in background sync (`auto` mode), and per-attachment import into `vault.files`.

## Workspace Layout

Rust 2024 workspace (7 crates, `unsafe_code = "forbid"`, zero `unwrap()` / `expect()` in non-test code):

| Path | Role |
| --- | --- |
| [crates/lifecontext](crates/lifecontext) | Database migration & health-check CLI (`migrate`, `status`, `check`) |
| [crates/lifecontext-core](crates/lifecontext-core) | Shared config parser, DB role-switched pools, errors, and domain types |
| [crates/lifecontext-files](crates/lifecontext-files) | Local content-addressed blob store (`blob:sha256/*`), mobile upload/download gateway (`/f/<tok>`, `/u/<tok>`), and `gc-blobs` |
| [crates/lifecontext-oauth](crates/lifecontext-oauth) | OAuth 2.1 + PKCE `S256` + RFC 7591 DCR broker, Ed25519 access tokens, refresh token rotation, and OIDC session management |
| [crates/lifecontext-sources](crates/lifecontext-sources) | Encrypted IMAP connectors, read-only `EXAMINE` search/fetch, selective import, and email triage storage |
| [crates/lifecontext-console](crates/lifecontext-console) | Web Console HTTP API (`/api/*`) and embedded Svelte 5 UI ([ui/](crates/lifecontext-console/ui)) |
| [crates/lifecontext-mcp](crates/lifecontext-mcp) | Main server binary (`lifecontext-mcp`) wiring Streamable HTTP `/mcp`, OAuth, Console, Files, Sources, and ops subcommands |
| [migrations/](migrations) | 10 `sqlx` PostgreSQL 18 migrations (`context`, `vault`, `mcp`, `ingest`) |
| [tests/](tests) | Transactional PostgreSQL RLS, versioning, search, proxy-role, circles/ACL, and item-links SQL test suites |
| [deploy/](deploy) | Modular deployment templates (`config/`, `proxy/`, `idp/`, `systemd/`, `Dockerfile`, `scripts/`) |

## Quick Start

### 1. Bootstrap PostgreSQL 18

Requires stock **PostgreSQL 18** (`pg_trgm` and `unaccent`).

```sql
-- As superuser `postgres`:
CREATE ROLE context LOGIN PASSWORD '<strong-password>';
CREATE DATABASE context OWNER context;
\c context
CREATE EXTENSION pg_trgm;
CREATE EXTENSION unaccent;
```

```bash
# Apply all migrations as `context`:
cp .env.example .env    # set DATABASE_URL
cargo migrate && cargo db-check

# Create per-user roles and grants (edit docs/roles.sql first, run as `postgres`):
psql -d context -f docs/roles.sql
```

### 2. Connect via Direct SQL (local agents)

Configure `psql` with a per-user role (`alice`, `bob` - never `postgres` or `context`) and point your agent at [AGENTS.md](AGENTS.md):

```markdown
## lifecontext DB
- Query via: `psql "$LIFECONTEXT_URL" -x`
- Follow `/path/to/lifecontext/AGENTS.md`.
```

See [docs/setup.md](docs/setup.md#3-connect-an-ai-agent) for `~/.pgpass`, Postgres MCP setup, and adding users.

### 3. Run the Remote MCP Server & Web Console (`lifecontext-mcp`)

To expose the Web Console (`/`), Streamable HTTP MCP (`/mcp`), and mobile file gateway without exposing PostgreSQL `:5432` or your IdP:

```bash
# Copy a config template from deploy/config/ and set secrets in mcp.env:
lifecontext-mcp doctor   # 5-point startup check (config, PG RLS, blob_dir, OIDC JWKS, OAuth broker)
lifecontext-mcp serve    # serves /, /mcp, /oauth/*, /f/*, /u/*, /healthz, /readyz
```

Prebuilt Linux `x86_64` binaries (`lifecontext-linux-x86_64`, `lifecontext-mcp-linux-x86_64`, `SHA256SUMS`) are published on GitHub Releases via `.github/workflows/release.yml`, or build the distroless image with `docker build -f deploy/Dockerfile .`. See [deploy/README.md](deploy/README.md) and [docs/setup.md](docs/setup.md#5-remote-mcp-server-mobile--web-clients).

## MCP Tools (21)

- **Items & history:** `orient`, `search_items`, `get_item`, `save_item`, `move_item_space`, `archive_item`, `restore_item`
- **Secrets & files:** `get_secret`, `set_secret`, `get_file`, `upload_file`, `create_upload_link`
- **Circles, ACLs & graph links:** `manage_circle`, `manage_item_access`, `manage_item_links`
- **Email sources & selective import:** `list_sources`, `create_source_setup_link`, `sync_source`, `search_emails`, `get_email`, `import_email`

## CLI Reference

Cargo aliases in [.cargo/config.toml](.cargo/config.toml): `cargo migrate`, `cargo migrate-status`, `cargo db-check`, `cargo mcp -- <subcommand>`.

- `lifecontext`: `migrate`, `status`, `check`
- `lifecontext-mcp`: `serve`, `doctor`, `healthcheck`, `revoke (--user <name> | --all)`, `upsert-source --password-stdin`, `sync-sources`, `gc-blobs`

## Development & Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# Transactional SQL test suites (run as postgres; each file rolls back cleanly):
for f in tests/*.sql; do psql -v ON_ERROR_STOP=1 -d context -f "$f"; done

# Web Console UI (crates/lifecontext-console/ui):
npm --prefix crates/lifecontext-console/ui ci
npm --prefix crates/lifecontext-console/ui run build
```

## Documentation

| Doc | For | Covers |
| --- | --- | --- |
| [AGENTS.md](AGENTS.md) | AI agents | Self-contained schema, rules, and read/write SQL playbook |
| [docs/setup.md](docs/setup.md) | Humans | Server bootstrap, adding spaces/users, agent install, remote MCP & tests |
| [docs/architecture.md](docs/architecture.md) | Humans | Data model, RLS, versioning & audit, search design, files & external refs |
| [docs/roles.sql](docs/roles.sql) | Operators | Runnable Postgres bootstrap for login roles, proxy role, and grants |
| [docs/rfc/0001-remote-mcp-server.md](docs/rfc/0001-remote-mcp-server.md) | Operators | Remote MCP server architecture, OAuth 2.1 Rauthy broker, file gateway & backups |
| [docs/rfc/0002-circles-and-item-ownership.md](docs/rfc/0002-circles-and-item-ownership.md) | Operators | SQL-managed circles, joint ownership, iron ownership rules, and per-item ACLs |
| [deploy/README.md](deploy/README.md) | Operators | Modular deployment config examples (`config/`, `proxy/`, `idp/`, `systemd/`, `scripts/`) |

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
