# Changelog

Release-specific changes and upgrade notes. Downloads: [GitHub Releases](https://github.com/ykhrustalev/myctx/releases). Standard upgrade: [`docs/operations.md`](docs/operations.md#upgrade).

## Unreleased

### Rename to myctx

The executable, Rust crates, container image, systemd unit and release files now use `myctx`. Older releases keep their original filenames.

Before upgrading from `lifecontext`, [back up the instance](docs/operations/backup-and-restore.md#back-up-the-instance) and stop the old service.

- Replace the `LIFECONTEXT_` environment prefix with `MYCTX_`, including references in configuration and secret files. Update service commands and MCP client entries.
- The defaults are now `/etc/myctx/config.toml` and `/var/lib/myctx/blobs`. Point `MYCTX_CONFIG` and `files.blob_dir` at your existing files or mount them at the new paths. Keep existing provider client IDs, groups and storage prefixes.
- With Compose, retain the original project name and map `myctx_state` to the existing state volume using its actual Docker volume name. Confirm the database and file mounts before starting the service.

PostgreSQL roles, session settings, encryption formats and the `.lifecontext-store` marker stay unchanged. Do not rename these or reinitialize storage.

### Other changes

- Added optional [server and per-user quotas](docs/operations/quotas.md) for records, files, and embedding input. The upgrade counts existing records and files with known sizes and uses the audit trail to resolve renamed accounts. [Check usage](docs/operations/quotas.md#inspect-usage) before setting limits.
- Restructured docs: [`docs/operations/`](docs/operations/) runbooks, [`docs/sharing.md`](docs/sharing.md), [trust boundaries](docs/architecture.md#trust-boundaries), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md), this changelog.
- MCP instructions and tool descriptions track `files.max_direct_upload_bytes` instead of hardcoding `1 MiB`.

## v2026.12.37

- Added private file uploads, MCP `search_files`, and opt-in local PDF text extraction and OCR (`compose.pdf.yaml`).
- Published Linux container image archives and a hosted read-only preview.
- Fixed HTTP 413 on large multipart uploads in the [Caddy template](examples/integrations/caddy/Caddyfile).

**Upgrade:** check reverse-proxy upload body limits against that template and `files.max_blob_bytes` plus multipart framing.

## v2026.12.36

- Semantic search: `lifecontext embeddings enable/disable` for users, circles, or `--all`; shared and archived records; self-hosted OpenAI-compatible endpoints alongside Cloudflare Workers AI.
- Added configurable full-text search languages (`lifecontext search-languages --set`) and agent-supplied multilingual `search_aliases`.

**Upgrade:**

- **Embeddings from `v2026.12.34`/`v2026.12.35`:** set environment variables `LIFECONTEXT_CLOUDFLARE_ACCOUNT_ID` and `LIFECONTEXT_WORKERS_AI_TOKEN_FILE`; remove `user_ids`, `account_id`, and `token_file` from `[embeddings]` in `config.toml` (startup rejects them); re-enroll with `lifecontext embeddings enable`. Existing Cloudflare vectors are reused; review archive coverage first.
- **Search languages:** migration enables only PostgreSQL's default text search configuration; add others with `lifecontext search-languages --set <configs>`.

## v2026.12.35

- Reworked Web Console document reader: open canvas, metadata inspector, on-demand files view.

## v2026.12.34

- Added opt-in passage embeddings with local `pgvector` ranking (`fallback`/`hybrid` modes).
