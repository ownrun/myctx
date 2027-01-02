# Build and test

The commands for your machine. [Contributing](../CONTRIBUTING.md) says what a change must be like.

## Build

Build with stable Rust. A debug build works without the web console and embeds placeholder files instead:

```sh
cargo build --locked -p myctx
./target/debug/myctx --help
```

## Checks

Run the steps of the [CI](../.github/workflows/ci.yml) jobs that match your change. The Rust steps are single commands you can copy. If you change only Markdown, a pull request runs only Lint / Docs, workflows and scripts. A change of [`docs/actions.md`](actions.md) also runs Server, because a test reads that file. For everything else it runs all jobs but Package, which starts only for changes of the image, its tests or a migration.

| You changed | CI jobs | You need |
| --- | --- | --- |
| Docs or workflows | [Lint](../.github/workflows/lint.yml) / Docs, workflows and scripts | `rumdl`, `biome`, Python 3.11+ and `uv` |
| Any Rust code | Lint / Rust formatting, and Rust project rules | rustup, which installs the nightly toolchains these checks use |
| SQL or the server | [Database](../.github/workflows/database.yml) / Access rules and migrations | [PostgreSQL](#postgresql) |
| | Database / SQL style and types | `uv` and [`dbtype-lint`](https://github.com/ownrun/dbtype-lint) |
| | [Server](../.github/workflows/server.yml) / Lint and unit tests | Only Rust |
| | Server / API tests, and Command and storage tests | [PostgreSQL](#postgresql) |
| The web console | [Frontend](../.github/workflows/frontend.yml) / Lint and unit tests | `rustup target add wasm32-unknown-unknown` |
| The web console or the server | Frontend / Browser tests | [Trunk](#web-console), Google Chrome and [PostgreSQL](#postgresql) |
| `Cargo.toml` or `Cargo.lock` | Lint / Dependencies and licenses | `cargo-machete` and `cargo-deny` |
| Which crates use the database, the file stores or the settings | Lint / Dependencies and licenses | The same change in [`deny.toml`](../deny.toml) |
| `server.json` or Docker files | Lint / Docs, workflows and scripts and [Package](../.github/workflows/package.yml) | Nothing. CI runs these for you |
| Release files | Lint / Docs, workflows and scripts | Nothing. The rehearsal of the publishing runs only on `main` |
| The tests of the image in `myctx-e2e-tests` | Package / Use the image as an agent | [An image](#mcp-end-to-end) |
| The Compose setup in `self-hosting/docker/` | Package / Start the Compose setup | [An image](#mcp-end-to-end) in `MYCTX_IMAGE` |
| The demo in `demo/` | Package / Start the demo, and Offline page in [Demo](../.github/workflows/demo.yml) | [An image](#mcp-end-to-end) in `MYCTX_IMAGE` |

Crates that the server and the console share, such as `myctx-types`, count as both.

Some checks run differently on your machine:

- To fix formatting instead of only checking it, leave out `-- --check`.
- To fix SQL formatting, run `uvx sqlfluff@4.6.1 format crates/myctx-schema/sql` from the root of the repository. In another folder it does not leave out the files that must stay as they are. Use `lint` instead of `format` to only check it. It does not check code inside `$$` function bodies.
- To compare SQL types with Rust types, install the tool with `cargo install --locked --git https://github.com/ownrun/dbtype-lint`. Then run `dbtype-lint --sql crates/myctx-schema/sql/tables --rust <folders> --known crates/myctx-schema/unnamed-columns.txt`. The folders are after `rust:` in [`database.yml`](../.github/workflows/database.yml).
- Before the `cargo dylint` commands, run `export DYLINT_RUSTFLAGS=-Fprefer-functional-iteration`. Without it, explicit loops only cause a warning.
- To see which changes of your code [no test notices](../CONTRIBUTING.md#review-the-change), commit them, install the tool with `cargo install --locked cargo-mutants` and run `git diff origin/main... > target/change.diff && cargo mutants --workspace --in-diff target/change.diff -o target`. CI does not run it. It runs only the tests of the crate that a change is in, so for code that is tested from another crate or needs PostgreSQL, it also lists what those tests notice.
- To format YAML files, run `biome format --write .`.
- To check characters, run `uvx --from git+https://github.com/ownrun/charlint charlint`.

## PostgreSQL

The database tests create databases and change cluster roles, so use a [disposable PostgreSQL 18 cluster](server-installation.md#prepare-postgresql) with a UTF-8 `LC_CTYPE`, such as `en_US.UTF-8`. Connect over TCP as an administrator, and run one Cargo command at a time:

```sh
export MYCTX_TEST_ADMIN_URL=postgresql://postgres:postgres@127.0.0.1:5432/postgres
cargo test --locked -p myctx-schema -p myctx-test-database -p myctx-api-tests -p myctx-database -p myctx-transfers -p myctx-search --test '*' -- --include-ignored
```

- A few tests of private code need it too: `cargo test --locked -p myctx-database -p myctx-web-server -p myctx-connector-host --lib -- --ignored`.
- To run the SQL tests of one topic, add part of its name: `cargo test --locked -p myctx-schema --test postgres 05_sharing`.
- The upgrade and vector tests need pgvector. Without it, run `cargo test --locked -p myctx-schema --test postgres`.
- The browser test with a real server also needs Google Chrome and [the console built first](#web-console). Run `cargo test --locked -p myctx-browser-tests --test e2e`.
- To test administration commands such as `myctx db bootstrap`, run `cargo test --locked -p myctx -p myctx-admin --test ops --test commands -- --ignored`. The cluster must ask for passwords, as the project's image does. The test of an old backup also needs `pg_dump` 18, and the backup and restore test needs that, `restic`, `jq`, `flock` and `MYCTX_TEST_POSTGRES_CONTAINER`, set to the cluster's container ID.
- To compare search speed, see `benches/README.md` in `myctx-api-tests`.

## MCP end to end

These tests run an image with PostgreSQL and Rauthy, as described in [compose.yaml](../crates/myctx-e2e-tests/compose.yaml). They sign in as an agent does and call the MCP tools. They need Docker with Compose.

```sh
docker build -f self-hosting/docker/Dockerfile -t myctx:e2e .
MYCTX_IMAGE=myctx:e2e cargo test --locked -p myctx-e2e-tests
```

## Web console

[Trunk](https://github.com/trunk-rs/trunk) compiles the console to WebAssembly and writes it to `dist/` in the folder of `myctx-console`, which git ignores. The server embeds those files when you build it. Install Trunk and the WebAssembly target once:

```sh
rustup target add wasm32-unknown-unknown
cargo install trunk --locked
```

If the latest Trunk does not work, install the version [CI uses](../.github/workflows/frontend.yml). Trunk downloads the other tools it needs.

Build the console, then the server. Rebuild both after changing the console. In the folder of `myctx-console`:

```sh
trunk build --locked --release
```

Then in the root of the repository:

```sh
cargo build --locked -p myctx
```

Release builds and browser tests need the console built first.
