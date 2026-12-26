# Contributing to myctx

Follow the [Code of Conduct](CODE_OF_CONDUCT.md). [Report vulnerabilities privately](SECURITY.md#report-a-vulnerability-privately).

<a name="propose-a-design"></a>

## 1. Propose a design

Routine fixes can go straight to a pull request. Discuss changes to the schema, sign-in or MCP compatibility in an issue or draft PR first.

For substantial changes, outline the problem, alternatives, trade-offs and open questions. Record lasting architectural decisions and their consequences in a numbered [decision record](docs/decisions/). Mark it accepted at merge. If superseded, link both records.

<a name="build-and-test"></a>

## 2. Build and test

<a name="rust"></a>
<a name="21-rust"></a>

Build with stable Rust. A debug build works without the web console and embeds placeholder files instead:

```sh
cargo build --locked -p myctx
./target/debug/myctx --help
```

Follow the [project rules](AGENTS.md#hard-rules). Then run the steps of the [CI](.github/workflows/ci.yml) jobs that match your change. The Rust steps are single commands you can copy.

| You changed | CI jobs | You need |
| --- | --- | --- |
| Any Rust code | Format and project rules | rustup, which installs the nightly toolchains these checks use |
| `server/` or `postgres/` | Backend | `rustup target add wasm32-unknown-unknown` |
| | Backend (database) | [PostgreSQL](#postgresql) |
| `webapp/` | Frontend (lint-and-test) | The same target |
| | Frontend (browser) | [Trunk](#web-console) and Google Chrome |
| `domain/` | Backend and Frontend | The server and the console share this code |
| `Cargo.toml` or `Cargo.lock` | Dependencies | `cargo-machete` and `cargo-deny` |
| Docs or workflows | Repository | `rumdl`, Python 3.11+ and `uv` |

Four checks run differently on your machine:

- To fix formatting instead of only checking it, leave out `-- --check`.
- Before the `cargo dylint` commands, run `export DYLINT_RUSTFLAGS=-Fprefer-functional-iteration`. Without it, explicit loops only cause a warning.
- To check characters, run `uvx --from git+https://github.com/ownrun/charlint charlint`.
- To check that you did not edit an applied migration, run `BASE_SHA=origin/main python3 -B .github/ci/history.py`.

<a name="22-postgresql"></a>

### PostgreSQL

The database tests create databases and change cluster roles, so use an empty, disposable PostgreSQL 18 cluster with a UTF-8 `LC_CTYPE`, such as `en_US.UTF-8`. Do not prepare it with the setup guide: the tests create the myctx roles themselves and refuse a cluster that already has them. Connect over TCP as an administrator, and run one Cargo command at a time:

```sh
export MYCTX_TEST_ADMIN_URL=postgresql://postgres:postgres@127.0.0.1:5432/postgres
cargo test --locked -p myctx-postgres-tests -p myctx-api-tests -p myctx-files -p myctx-sources -p myctx-store --test '*' -- --include-ignored
```

- The upgrade and vector tests need pgvector. Without it, run `cargo test --locked -p myctx-postgres-tests --test postgres`.
- For backup and restore, set `MYCTX_TEST_POSTGRES_CONTAINER` to the cluster's container ID and run `cargo test --locked -p myctx --test operations -- --ignored`.
- To compare search speed, see the [benchmark guide](server/myctx-api-tests/benches/README.md).

<a name="23-web-console"></a>

### Web console

[Trunk](https://github.com/trunk-rs/trunk) compiles the console to WebAssembly and writes it to `webapp/myctx-web/dist/`, which git ignores. The server embeds those files when you build it. Install Trunk and the WebAssembly target once:

```sh
rustup target add wasm32-unknown-unknown
cargo install trunk --locked
```

If the latest Trunk does not work, install the version [CI uses](.github/actions/build-web/action.yml). Trunk downloads the other tools it needs.

Build the console, then the server. Rebuild both after changing the console:

```sh
(cd webapp/myctx-web && trunk build --locked --release)
cargo build --locked -p myctx
```

Release builds and browser tests need the console built first.

<a name="send-the-change"></a>

## 3. Send the change

Open a focused pull request against `main`. Include regression tests and updated guides for behavior changes. Maintainers squash-merge after CI passes.

This repository is public. [Keep personal data out of it](AGENTS.md#hard-rules), including commit messages and PR descriptions.

## 4. Publish a release

Submit the workspace version bump, lockfile and a nonempty `## vX.Y.Z` section in [the changelog](CHANGELOG.md) together. CI checks the release notes and validates the versioned MCP Registry metadata before merge. After merging, wait for [CI](.github/workflows/ci.yml) on `main`, then run [Release](.github/workflows/release.yml) on that commit from GitHub Actions. Release creates the tag. Public stable releases also run [MCP Registry publication](.github/workflows/publish-mcp.yml). Prereleases skip the registry and leave `latest` unchanged.

[Package](.github/workflows/package.yml) builds the production Dockerfile natively and extracts the Linux downloads from the tested images. It runs for every commit on `main`, and for pull requests that change packaging files. The final CI summary identifies release bundles. If the current commit has no bundle or it expired, manually run CI on `main` first. Release uses the successful run's artifacts without rebuilding them.

Restrict the GitHub `release` environment to `main`. On the first public release, check the GHCR package visibility after staging. If anonymous pulls fail, make the package public and rerun the failed release job. Reuse the original run for retries. The workflow checks existing asset digests and refuses to replace conflicting versions.
