# lifecontext

Self-hosted personal and family knowledge base and document vault built on stock PostgreSQL 18.

Keep passports, visas, taxes, leases, medical records, and selected emails in one place you control, with per-person access enforced by PostgreSQL Row-Level Security. Everything goes through `lifecontext-mcp` - PostgreSQL stays private, while you and your AI clients connect through the Web Console or Remote MCP.

```text
Browser (Web Console)    ---+
AI clients (MCP / OAuth) ---+--> lifecontext-mcp ---> PostgreSQL 18 (RLS, search, vault)
                                                  +-> local blob storage
```

## What it does

- Stores Markdown documents with linear version history, typed links between related items, and built-in EN/RU full-text + typo search (no vector DB or third-party extensions).
- Keeps raw sensitive values (passport numbers, SSNs, policy IDs) in an audited vault isolated by PostgreSQL role and RLS, alongside file scans in local blob storage.
- Uses 4 static PostgreSQL roles forever (`context`, `lifecontext_mcp`, `lifecontext_user`, `lifecontext_vault`) with SQL-managed users keyed by immutable UUIDv7 `user_id` (allowing safe username renames without breaking sessions or ACLs), fail-closed `lifecontext.user_id` GUC RLS, private spaces, and shared household circles with per-document `owner`/`write`/`read` ACLs.
- Includes a Web Console for browsing, searching, editing, revealing secrets, managing circles, triaging IMAP emails and Paperless-ngx documents to import only what matters, and inviting household members from `Settings -> People` via one-time `/invite/<token>` links.
- Exposes a Streamable HTTP MCP server (`/mcp`) with OAuth 2.1 Dynamic Client Registration, multi-provider OIDC Discovery (Pocket ID, Authentik, Keycloak, Authelia, Rauthy, Google, and more), and optional per-provider JIT auto-registration for phone, web, and desktop AI clients (Claude, Codex, ChatGPT, Grok, Gemini, Cursor, and Antigravity).
- Captures users, OIDC identities, invites, circles, documents, secrets, and audit logs in a single atomic `pg_dump -Fc -d context` backup.

## Quick Start

Requires stock PostgreSQL 18 (`pg_trgm` and `unaccent`) and any OIDC provider. See [deploy/compose/docker-compose.yml.example](deploy/compose/docker-compose.yml.example) for a turnkey container stack, or follow the host steps below:

```sql
-- 1. Create the database, extensions, and 4 static non-superuser roles (as postgres):
CREATE DATABASE context;
\c context
\i docs/roles.sql
ALTER DATABASE context OWNER TO context;
CREATE EXTENSION pg_trgm;
CREATE EXTENSION unaccent;
```

```bash
# 2. Apply migrations and bootstrap your initial admin user (as DB owner `context`):
lifecontext-mcp migrate --database-url "postgresql:///context?user=context&host=/run/postgresql"
lifecontext-mcp bootstrap \
  --database-url "postgresql:///context?user=context&host=/run/postgresql" \
  --username alice \
  --public-base-url https://ctx.example.com

# 3. Configure lifecontext-mcp from deploy/ (auto-generates 0600 Ed25519 key on first boot):
lifecontext-mcp serve
lifecontext-mcp doctor
```

Open the one-time `/invite/<token>` link printed by `bootstrap` to link your OIDC identity, then invite family members anytime from Web Console **`Settings -> People`**. Prebuilt Linux binaries are on GitHub Releases, or build with [deploy/Dockerfile](deploy/Dockerfile).

## Documentation

| Doc | Covers |
| --- | --- |
| [AGENTS.md](AGENTS.md) | MCP playbook and rules for AI agents |
| [docs/setup.md](docs/setup.md) | Bootstrap, OIDC setup, onboarding, backups, tests, and operations |
| [docs/architecture.md](docs/architecture.md) | 4-role RLS model, circles, versioning, search, vault, and file storage |
| [deploy/README.md](deploy/README.md) | Docker Compose, systemd, `pg_ident`, Caddy, multi-IdP, and backup templates |
| [docs/rfc/0001-remote-mcp-server.md](docs/rfc/0001-remote-mcp-server.md) | Remote MCP server, OAuth 2.1 broker, and file gateway design |
| [docs/rfc/0002-circles-and-item-ownership.md](docs/rfc/0002-circles-and-item-ownership.md) | SQL-managed circles, joint ownership, and item ACLs |
| [docs/rfc/0003-sql-users-oidc-and-admin.md](docs/rfc/0003-sql-users-oidc-and-admin.md) | SQL-managed users, generic OIDC Discovery, passwordless deploy, and Admin UI |

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
