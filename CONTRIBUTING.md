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

Follow the [project rules](AGENTS.md#hard-rules). Then run the steps of the [CI](.github/workflows/ci.yml) jobs that match your change. The Rust steps are single commands you can copy. Lint always runs. [This list](.github/ci/paths.yml) decides what else a pull request starts.

| You changed | CI jobs | You need |
| --- | --- | --- |
| Docs, SQL or workflows | [Lint](.github/workflows/lint.yml) / Docs, SQL, workflows and scripts | `rumdl`, `biome`, Python 3.11+ and `uv` |
| Any Rust code | Lint / Rust formatting and project rules | rustup, which installs the nightly toolchains these checks use |
| `database/`, `server/` or `domain/` | [Database](.github/workflows/database.yml) / Access rules and migrations | [PostgreSQL](#postgresql) |
| | [Server](.github/workflows/server.yml) / Lint and unit tests | `rustup target add wasm32-unknown-unknown` |
| | Server / API and storage tests | [PostgreSQL](#postgresql) |
| `webapp/` or `domain/` | [Frontend](.github/workflows/frontend.yml) / Lint and unit tests | The same target |
| `webapp/`, `server/` or `domain/` | Frontend / Browser tests | [Trunk](#web-console), Google Chrome and [PostgreSQL](#postgresql) |
| `Cargo.toml` or `Cargo.lock` | Lint / Dependencies and licenses | `cargo-machete` and `cargo-deny` |
| `server.json`, Docker or release files | Lint / Docs, workflows and scripts and [Release build](.github/workflows/release-build.yml) | Nothing. CI runs these for you |
| A demo or the PDF service in `examples/` | Browser demo, Agent demo, Offline page and PDF service in [Examples](.github/workflows/examples.yml) | Docker, and [Trunk](#web-console) for the browser demo |

Four checks run differently on your machine:

- To fix formatting instead of only checking it, leave out `-- --check`.
- To fix SQL formatting, run `uvx sqlfluff@4.6.1 format database/sql`. Use `lint` instead of `format` to only check it. It does not check code inside `$$` function bodies.
- Before the `cargo dylint` commands, run `export DYLINT_RUSTFLAGS=-Fprefer-functional-iteration`. Without it, explicit loops only cause a warning.
- To format YAML files, run `biome format --write .`.
- To check characters, run `uvx --from git+https://github.com/ownrun/charlint charlint`.

<a name="22-postgresql"></a>

### PostgreSQL

The database tests create databases and change cluster roles, so use a [disposable PostgreSQL 18 cluster](docs/setup.md#prepare-postgresql) with a UTF-8 `LC_CTYPE`, such as `en_US.UTF-8`. Connect over TCP as an administrator, and run one Cargo command at a time:

```sh
export MYCTX_TEST_ADMIN_URL=postgresql://postgres:postgres@127.0.0.1:5432/postgres
cargo test --locked -p myctx-database-tests -p myctx-api-tests -p myctx-files -p myctx-sources -p myctx-store -p myctx-types --test '*' -- --include-ignored
```

- To run the SQL tests of one topic, add part of its name: `cargo test --locked -p myctx-database-tests --test postgres 05_sharing`.
- The upgrade and vector tests need pgvector. Without it, run `cargo test --locked -p myctx-database-tests --test postgres`.
- The browser test with a real server also needs Google Chrome and [the console built first](#web-console). Run `cargo test --locked -p myctx-browser-tests --test e2e`.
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

Open a focused pull request against `main`. Include regression tests and updated guides for behavior changes. Maintainers squash-merge once the job "All checks passed" succeeds.

Add at most one database migration per pull request, unless the change really needs more. Then say why in the description. While the pull request is open, edit its migration instead of adding another one.

This repository is public. [Keep personal data out of it](AGENTS.md#hard-rules), including commit messages and PR descriptions.

<a name="use-of-ai"></a>

### Use of AI

AI tools and agents are welcome. They may write code and guides, and open issues and pull requests for you. You are responsible for everything submitted in your name:

- Make sure it is correct and tested. Claim only checks that really ran.
- Be ready to explain it and answer review questions.
- Confirm that a bug or vulnerability is real before it is reported.
- Submit only work you have the right to contribute under the [license](LICENSE).

## 4. Publish a release

Submit the workspace version bump, lockfile and a nonempty `## vX.Y.Z` section in [the changelog](CHANGELOG.md) together. CI checks the release notes and validates the versioned MCP Registry metadata before merge. After merging, wait for [CI](.github/workflows/ci.yml) on `main`, then run [Release](.github/workflows/release.yml) on that commit from GitHub Actions. Release creates the tag. Public stable releases also run [Release to the MCP registry](.github/workflows/release-mcp-registry.yml). Prereleases skip the registry and leave `latest` unchanged.

[Release build](.github/workflows/release-build.yml) builds the production Dockerfile natively and extracts the Linux downloads from the tested images. It runs for every commit on `main`, and for pull requests that change packaging files. The final CI summary identifies release bundles. If the current commit has no bundle or it expired, manually run CI on `main` first. Release uses the successful run's artifacts without rebuilding them.

Restrict the GitHub `release` environment to `main`. Reuse the original run for retries. The workflow checks existing asset digests and refuses to replace conflicting versions.
