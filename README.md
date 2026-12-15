# lifecontext

Self-hosted personal and family records for humans and AI assistants.

Passports, visas, leases, tax returns, medical notes, and important emails usually end up scattered across cloud drives, inboxes, and PDFs. `lifecontext` keeps them in one PostgreSQL 18 database behind a single Rust server: a Web Console for people and a remote MCP server (`/mcp`) for AI clients.

Ask your AI assistant when a passport expires or for a scan of the lease, and it queries `/mcp` under your OIDC identity. PostgreSQL Row-Level Security enforces what each person can see: private notes stay private, shared household circles (`family`, `home`) stay shared, and raw secrets (passport numbers, SSNs, PINs) live in a separate audited vault that is only read on explicit request.

```text
Web Console (/)  ---+
AI clients (/mcp) --+--> lifecontext ---> PostgreSQL 18 (RLS, search, vault)
                                      +-> local blob storage
```

The stack stays small: one Rust binary, stock PostgreSQL 18 (built-in `pg_trgm`/`unaccent` search, no vector DB), standard OIDC login, optional IMAP and Paperless-ngx triage, and single-database backups.

## Start

Requires PostgreSQL 18 and an OIDC provider (Pocket ID, Rauthy, Authentik, Keycloak, Authelia, etc.).

- **Docker:** [examples/integrations/docker/docker-compose.yml](examples/integrations/docker/docker-compose.yml)
- **Linux (`systemd`):** Download `lifecontext` from [Releases](https://github.com/ykhrustalev/lifecontext/releases) and follow [docs/setup.md](docs/setup.md)
- **Connect AI clients:** [docs/agent-setup.md](docs/agent-setup.md)

## Reference

- [Architecture](docs/architecture.md) - 4-role RLS security model, schemas, search, storage, and RFCs
- [Examples & Integrations](examples/README.md) - config, Docker, systemd, Caddy, restic, Rauthy, Pocket ID

## License

[Apache-2.0](LICENSE)
