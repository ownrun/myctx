# Contributing to lifecontext

Open a focused pull request against `main`. Report suspected vulnerabilities [privately](SECURITY.md).

See the [workspace manifest](Cargo.toml) for crate boundaries and [AGENTS.md](AGENTS.md) for repository conventions. Document why a rule exists and link to the code, migrations, CLI help, or example that defines it.

<!-- contents -->
**Contents**

- [1. Propose a design](#1-propose-a-design)
- [2. Build and test](#2-build-and-test)
  - [2.1 Rust](#21-rust)
  - [2.2 PostgreSQL](#22-postgresql)
  - [2.3 Web console](#23-web-console)
- [3. Send the change](#3-send-the-change)
<!-- /contents -->

<a name="propose-a-design"></a>

## 1. Propose a design

Discuss schema, sign-in and MCP compatibility in an issue or draft pull request before implementation. For a substantial proposal, use a request for comments (RFC) there. Explain the problem, alternatives, trade-offs and open questions. Routine fixes need no design document.

When a choice has lasting architectural consequences, add a short [architecture decision record](docs/decisions/) in the implementing pull request. Use the next unused number and a descriptive filename. Record the context, decision and consequences. Mark it accepted at merge. If a later choice reverses it, link the old and new decisions and mark the earlier one superseded.

Document each fact once. Current behavior belongs in [architecture](docs/architecture.md), procedures in the relevant guide and runnable configurations in [examples](examples/). Keep measurements and limitations in [research](docs/research/). Link to the source for exact contracts and defaults. Keep historical references to numbered RFCs readable through the [archive map](docs/decisions/README.md#earlier-rfcs).

For documentation changes, run `python3 tests/verify_docs.py --write` to refresh the section numbers and contents. Run it without `--write` to check the result. Keep existing named anchors when moving sections so old links still work.

<a name="build-and-test"></a>

## 2. Build and test

Use stable Rust with rustfmt and Clippy. Run these commands from the repository root.

```sh
cargo build --locked -p lifecontext
./target/debug/lifecontext --help
cargo test --workspace --locked
```

The console assets are checked in. You can build the binary without Node.js. The PostgreSQL end-to-end test reports success after skipping its live checks when `LIFECONTEXT_TEST_ADMIN_URL` is unset.

<a name="rust"></a>

### 2.1 Rust

```sh
export CARGO_INCREMENTAL=0
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy -p lifecontext-core --no-default-features --all-targets --locked -- -D warnings
cargo test -p lifecontext-core --no-default-features --locked
```

Follow the [repository conventions](AGENTS.md) for imports and printable characters. Production code forbids `unsafe` and denies `unwrap` and `expect`. For dependency changes, run `cargo deny check licenses sources advisories` and `cargo machete --with-metadata`. Choose permissively licensed dependencies for both Rust and npm.

<a name="postgresql"></a>

### 2.2 PostgreSQL

Use a disposable PostgreSQL 18 cluster. The tests create databases and change cluster roles. Follow the [database setup](docs/setup.md#prepare-postgresql) through `lifecontext migrate` using the installed binary, then run the SQL suites as a cluster administrator. These commands assume local peer authentication and a checkout readable by your shell.

```sh
(
  set -e
  for file in tests/*.sql; do
    sudo -u postgres psql -d context -v ON_ERROR_STOP=1 < "$file"
  done
)
```

For the [live Rust suite](crates/lifecontext-e2e/tests/e2e_pg18.rs), set `LIFECONTEXT_TEST_ADMIN_URL` to an administrator connection URL for that test cluster over TCP and run `cargo test -p lifecontext-e2e --test e2e_pg18 --locked -- --nocapture`. Check that the output does not say `SKIPPED`.

- Add matching `<timestamp>_<name>.up.sql` and `.down.sql` files. Leave applied migrations intact. Test each reversible migration up, down, then up again as `context`. See the [migration checks](tests/verify_migrations.sh) and [upgrade test](tests/verify_upgrade_12.sh). An irreversible rewrite must raise SQLSTATE `0A000` on rollback.
- Enforce record access in PostgreSQL. Use `with_user_tx` and test both an allowed request and one that must be denied. Keep `lifecontext_mcp` out of the `context` and `vault` schemas.

<a name="web-console"></a>

### 2.3 Web console

Use the Node.js version in [CI](.github/workflows/ci.yml). After editing `ui/src/`, run the following and commit the rebuilt `ui/dist/` alongside the source.

```sh
cd crates/lifecontext-console/ui
npm ci
npm run check && npm run build
```

<a name="send-the-change"></a>

## 3. Send the change

Describe the problem, what changed, and which checks you ran. For documentation, follow the instructions from a reader's starting point and check links and rendered diagrams. For a behavior change, update the relevant guide and include a regression test. Use fictional records in examples and screenshots. Maintainers squash-merge into `main` after CI passes.
