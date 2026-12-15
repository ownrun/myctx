# Contributing

Contributions are welcome. Keep pull requests focused, tested, and aligned with the project's minimal-stack philosophy (one Rust binary, stock PostgreSQL 18, no third-party DB extensions).

## Before Opening a PR

1. **Major changes:** Open an issue or short RFC under `docs/rfc/` before changing schemas, auth flows, or the MCP tool surface (see [RFC 0004](docs/rfc/0004-mcp-tool-surface.md)).
2. **Database migrations:** All `migrations/` files must be paired `<ts>_<desc>.up.sql` + `<ts>_<desc>.down.sql`; never modify already-applied `.up.sql` files. New migrations must pass CI `up -> down -> up` (genuinely irreversible rewrites must fail closed in `.down.sql` with `ERRCODE = '0A000'`), and all access control must be enforced inside PostgreSQL RLS (never app-only checks).
3. **Licenses:** All Rust and UI dependencies must be Apache-2.0 compatible (enforced by [deny.toml](deny.toml); no GPL/AGPL-only crates or npm packages).
4. **Code & character hygiene:** Follow [AGENTS.md](AGENTS.md) (no `unsafe`, `unwrap`, or `expect` in non-test code; strict `std -> external -> crate` import grouping; printable ASCII + letters only in tracked non-`dist` files).
5. **Web Console UI:** If you edit `crates/lifecontext-console/ui/src/`, rebuild and commit `crates/lifecontext-console/ui/dist/` (`npm run check && npm run build`).
6. **Documentation (single source of truth):** Document *why*, invariants, and boundaries; link to owning code, migrations, `--help`, or `examples/` instead of duplicating volatile counts, subcommand/vendor/table lists, or numeric defaults across docs.

## Local Verification

```bash
CARGO_INCREMENTAL=0 cargo fmt --all -- --check
CARGO_INCREMENTAL=0 cargo clippy --workspace --all-targets --locked -- -D warnings
CARGO_INCREMENTAL=0 cargo test --workspace --locked
cargo deny check licenses sources advisories

# With local PostgreSQL 18:
for f in tests/*.sql; do psql -U postgres -d context -v ON_ERROR_STOP=1 < "$f"; done
```

All PRs are squash-merged into `main` after CI passes.
