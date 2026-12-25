# Developer & Coding-Agent Guide

Repo conventions and verification gates for contributors and coding agents working on `myctx`.

## Layout

- `domain/myctx-types/` - leaf domain value types, validated newtypes, blob primitives, and pure MIME/filename helpers (also tested with `--no-default-features` and compiled standalone for `wasm32-unknown-unknown`).
- `domain/myctx-wire/` - portable JSON request, response, and error wire contracts shared between the server and web console (zero server/browser framework deps; compiled standalone for `wasm32-unknown-unknown`).
- `server/myctx/` - unified `myctx` binary (`myctx --help`) and embedded role bootstrap (`sql/roles.sql`).
- `server/myctx-api-tests/` - HTTP and MCP contract tests.
- `server/myctx-test-support/` - service fixtures, clients and test doubles for API and administrative tests.
- `server/myctx/tests/` - CLI, administrative operations and storage recovery tests.
- `server/myctx-{files,sources,store}/tests/` - live file link, source draft and indexing tests.
- `server/myctx-config/` - configuration parsing, validation, and runtime prerequisite checks (zero `axum`/`sqlx`/`tokio`).
- `server/myctx-core/` - PostgreSQL pools (`with_user_tx`), audit, runtime types, error mapping, and the list of non-public IP ranges.
- `server/myctx-mcp/` - Streamable HTTP `/mcp` protocol and tool handlers (library only).
- `server/myctx-{oauth,blobs,files,sources,store,http}/` - OAuth 2.1/OIDC broker, PQ-encrypted blob storage engine, file transfers and capability links, external source connectors, PostgreSQL RLS domain store, and HTTP routes embedding the Leptos WebAssembly Console (`webapp/myctx-web/dist/`).
- `webapp/` - Leptos CSR WebAssembly frontend split into `myctx-text` (pure Markdown AST + diff), `myctx-web` (Trunk CSR binary using `domain/myctx-types` and `domain/myctx-wire`, with the `/api/*` client in `src/api/` and shared widgets in `src/ui/`), and `myctx-browser-tests` (pure-Rust Chrome DevTools Protocol browser E2E test suite).
- `postgres/migrations/` - paired `sqlx` PostgreSQL 18 migrations (`<ts>_<desc>.up.sql` + `<ts>_<desc>.down.sql`; run as DB owner `context`).
- `postgres/` - the `myctx-postgres-tests` crate provides disposable databases and discovers `tests/*.sql` at runtime. Keep manual benchmarks in `postgres/benchmarks/`.
- `.github/docker/` - build, verify and publish release artifacts. The upgrade and encrypted-store recovery checks share `restore_pg.sh`.
- `scripts/` - repository conventions and guide maintenance. CI routing and regression tests live in `.github/ci/`.
- `docs/` - Markdown guides, [architecture decisions](docs/decisions/) and research. See [how to propose a design](CONTRIBUTING.md#propose-a-design).
- `one-click-deploy/` - standalone installer, Compose stacks, provider templates and deployment tests.
- `examples/` - CI-validated `config/config.toml` and integration templates.

## Hard Rules

- **Rust lints:** `unsafe_code = "forbid"`, `unwrap_used = "deny"`, `expect_used = "deny"` in non-test code.
- **Rust iteration:** Prefer iterator or stream combinators. [Dylint](https://github.com/ownrun/rust-lints) rejects `for`, `while` and `while let` loops unless they `.await` on each iteration.
- **Rust errors:** Never use `String` or `&str` as the error type in new APIs. Return a typed error that implements `std::error::Error` or use `anyhow::Result` for application-level context. Preserve underlying errors and match variants instead of parsing messages. [Dylint](https://github.com/ownrun/rust-lints) rejects functions that return `String`, `&str` or `()` errors, and code outside tests that matches on the text of an error.
- **Rust macros:** Call the macros listed in [`dylint.toml`](dylint.toml) by full path, such as `anyhow::bail!`. [Dylint](https://github.com/ownrun/rust-lints) rejects bare calls.
- **Formatting & imports:** Use the pinned nightly formatter from the [verification commands](#verification-commands). Keep import groups in order (`std`/`core`/`alloc` -> external crates -> `crate`/`super`/`self`, separated by one blank line).
- **Printable characters:** Do not use em-dashes, smart quotes, arrows, emoji, or invisible characters in git-tracked files. Letters of any language are fine. [charlint](https://github.com/ownrun/charlint) checks this in CI.
- **No personal context leaks:** Never put real names, handles, personal domains/hosts, IPs, account IDs, keys, or live `myctx` records into code, tests, docs, examples, screenshots, commit messages, or PR descriptions. Use fictional names (`Mom`, `Dad`, `Lee`, `Harvey`, `alice`, `bob`) and reserved domains (`example.com`, `*.example`) per [`CONTRIBUTING.md`](CONTRIBUTING.md#send-the-change).
- **Licenses & supply chain:** `deny.toml` enforces permissive Apache-2.0-compatible licenses (anti-GPL/AGPL), crates.io-only sources, and RustSec advisories. Never add copyleft-only crates.
- **SQL & RLS invariants:** All `postgres/migrations/` files must be paired `<ts>_<desc>.up.sql` + `<ts>_<desc>.down.sql`; never modify already-applied `.up.sql` files. New migrations must pass CI `up -> down -> up` (genuinely irreversible data rewrites must fail closed in `.down.sql` with `ERRCODE = '0A000'`). Enforce all access control inside PostgreSQL RLS under `myctx_user` / `myctx_vault` via `with_user_tx` (never app-only checks, never grant `myctx_mcp` `USAGE` on `context` or `vault`). Add static grants by renaming and wrapping `context.grant_static_roles()`, so parallel branches cannot overwrite each other's grants. Before dropping a function, replace the layer that names it.
- **HTTP boundaries:** Keep Axum handlers, browser pages, response headers and status mapping in `myctx-http`. Keep file storage, OAuth and session operations independent of Axum. See the [dependency checks](.github/ci/dependencies.sh).
- **Standalone blob engine:** Keep `myctx-blobs` extractable as an independent OSS crate: preserve the design boundary documented in [`server/myctx-blobs/src/lib.rs`](server/myctx-blobs/src/lib.rs) (no `unsafe`, no `axum`/`sqlx`/DB/app coupling, app-agnostic public types and errors).
- **Docs single source of truth:** Never duplicate volatile facts (role/tool/migration counts, CLI subcommand lists, vendor/client/directory inventories, SQL object lists, or numeric defaults) outside the file or code that owns them; link to the owning file or `--help` instead.
- **Web Console UI:** `webapp/myctx-web/dist/` is generated (gitignored) by `./scripts/build-web.sh`. Debug server builds embed placeholder UI assets when `dist/` is absent; release builds (`--release` or `MYCTX_REQUIRE_WEB_DIST=1`) require running `./scripts/build-web.sh` first.
- **Performance fixes:** Add a regression test that reproduces the unnecessary work. Count requests, database operations or concurrent tasks where possible. Keep elapsed times as diagnostics when runner load can affect them.

## Docs SSOT Ownership Map

| Fact class | Single authoritative owner | Rule for other docs |
| --- | --- | --- |
| Product thesis and entry points | `README.md` | Do not re-pitch in sub-guides |
| Record model and everyday workflows | `docs/using.md` | Link; do not duplicate walkthroughs |
| Sharing and access semantics | `docs/sharing.md` | Architecture links here for worked examples |
| Role, scope and enforcement of each action | `docs/permissions.md` | Update it with any change to a policy, grant, scope check or MCP tool |
| System topology and trust boundaries | `docs/architecture.md` | `SECURITY.md` and `docs/operations/` link here |
| Installation and OIDC prerequisites | `docs/setup.md` | Integration READMEs link here instead of repeating RFC 8707/CIMD/DCR rules |
| Operational and crypto runbooks | `docs/operations.md` + `docs/operations/*.md` | Keep backup and restore adjacent; move release-specific migrations to `CHANGELOG.md` |
| CLI subcommands and flags | `myctx --help` | Show only commands a runbook executes; avoid subcommand catalogues |
| MCP tools, schemas, and limits | `server/myctx-mcp/src/` and `server/myctx-config/src/` | Link schemas and config; never hardcode configurable limits in prose or tool strings |
| Config defaults and env var names | `examples/config/config.toml` and `server/myctx-config/` | Link template instead of duplicating env blocks in prose |
| PostgreSQL roles and SQL schemas | `server/myctx/sql/roles.sql` and `postgres/migrations/` | Explain conceptual boundaries; avoid full role or table inventories |
| Demo cast and seed records | `examples/demo/dex.yaml` and `examples/demo/stories.sql` | Reuse `Mom`, `Dad`, `Lee`, and `Harvey` across examples |
| CI and contributor verification gates | `.github/workflows/ci.yml` and `AGENTS.md` | `CONTRIBUTING.md` links here instead of duplicating commands |

## MCP tools

- Keep session summaries in `orient`. Use lowercase `verb_noun` names for other tools. Use `search` for collections, `get` for individual reads, `save` or `set` for writes, and `upload` or `import` for ingestion. Group related lifecycle operations under `manage` with an action enum. Use `create_*_link` for out-of-band actions.
- Keep schemas flat with primitive fields and inline enums. Describe outcomes and safe defaults. Gate optional tools on configuration. Check the [router and budget tests](server/myctx-mcp/src/lib.rs) for the tool surface, annotations and size limits.
- Use the [scope checks](server/myctx-mcp/src/tools/) and the database rules above. Report missing grantable scopes with `INSUFFICIENT_SCOPE` and `required_scopes`. Support vault-only tokens through the restricted parent metadata lookup.
- Never accept connector credentials in tool arguments. Use a single-use console setup link. Reveal vault values only through an explicit audited secret read. Require `confirm_share_secret` before sharing or moving a record with a secret.
- Keep optimistic locking on record updates by ID and single-record lifecycle actions. Reject `expected_version` for bulk or file operations. Cover changes in the [schema tests](server/myctx-mcp/src/schema/tests.rs).

## Verification Commands

```bash
rustup toolchain install nightly-2026-12-19 --profile minimal --component rustfmt
cargo +nightly-2026-12-19 fmt --all # CI adds -- --check
CARGO_INCREMENTAL=0 cargo clippy --workspace --exclude myctx-browser-tests --exclude myctx-text --exclude myctx-web --all-targets --locked -- -D warnings
CARGO_INCREMENTAL=0 cargo clippy -p myctx-browser-tests --all-targets --locked -- -D warnings
CARGO_INCREMENTAL=0 cargo clippy -p myctx-types --no-default-features --all-targets --locked -- -D warnings
CARGO_INCREMENTAL=0 cargo clippy -p myctx-wire --all-targets --locked -- -D warnings
CARGO_INCREMENTAL=0 cargo clippy -p myctx-types --no-default-features --target wasm32-unknown-unknown --locked -- -D warnings
CARGO_INCREMENTAL=0 cargo clippy -p myctx-wire --target wasm32-unknown-unknown --locked -- -D warnings
CARGO_INCREMENTAL=0 cargo clippy -p myctx-text --all-targets --locked -- -D warnings
CARGO_INCREMENTAL=0 cargo clippy -p myctx-text -p myctx-web --target wasm32-unknown-unknown --locked -- -D warnings
CARGO_INCREMENTAL=0 cargo clippy -p myctx-text -p myctx-web --tests --locked -- -D warnings
CARGO_INCREMENTAL=0 cargo clippy -p myctx-config --all-targets --locked -- -D warnings
CARGO_INCREMENTAL=0 cargo clippy -p myctx-blobs --all-targets --locked -- -D warnings
CARGO_INCREMENTAL=0 cargo test --workspace --exclude myctx-text --exclude myctx-web --exclude myctx-browser-tests --exclude myctx-api-tests --exclude myctx-postgres-tests --locked
CARGO_INCREMENTAL=0 cargo test --locked -p myctx-postgres-tests -p myctx-api-tests --lib
CARGO_INCREMENTAL=0 cargo test -p myctx-text -p myctx-web --locked
CARGO_INCREMENTAL=0 cargo test -p myctx-browser-tests --lib --locked
./scripts/build-web.sh
# Use a fresh PostgreSQL 18 service with a UTF-8 LC_CTYPE such as en_US.UTF-8.
# Set MYCTX_TEST_ADMIN_URL to its TCP administrator URL. Run one Cargo command
# at a time per cluster. The upgrade and vector suites require pgvector.
# Use --test postgres for the baseline suite on plain PostgreSQL.
cargo test --locked -p myctx-postgres-tests
cargo test --locked -p myctx-api-tests
cargo test --locked -p myctx-files -p myctx-sources -p myctx-store --test links --test drafts --test indexing -- --ignored
# For the encrypted restore drill set MYCTX_TEST_POSTGRES_CONTAINER to that service's container ID.
cargo test --locked -p myctx --test operations -- --ignored
CARGO_INCREMENTAL=0 cargo test -p myctx-types --no-default-features --locked
bash .github/ci/dylint.sh --install
bash .github/ci/dependencies.sh
cargo deny check bans licenses sources advisories

# Repository checks (Python 3.11+ and rumdl, see CI for the pinned version):
uvx --from git+https://github.com/ownrun/charlint@956b1bd5d80d2ae6e6d23d651644e1cd00a66f72 charlint # v0.2.0, needs uv
rumdl check .
BASE_SHA=origin/main python3 -B .github/ci/history.py
python3 -B -m unittest discover -s .github/ci
python3 -B -m unittest discover -s one-click-deploy/tests
python3 one-click-deploy/templates/render.py --check

# Pure-Rust Chrome browser E2E suites (uses Google Chrome):
cargo test --locked -p myctx-browser-tests --test wasm -- --test-threads=4
# With a fresh browser demo running on http://127.0.0.1:8091/:
cargo test --locked -p myctx-browser-tests --test demo -- --ignored
```
