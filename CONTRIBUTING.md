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

Follow the [project rules](AGENTS.md#hard-rules). Then run the steps of the [CI](.github/workflows/ci.yml) jobs that match your change. The Rust steps are single commands you can copy. If you change only Markdown, a pull request runs only Lint, except for [`docs/actions.md`](docs/actions.md), which a server test reads. For everything else it runs all jobs but Package, which starts only for packaging files and migrations.

| You changed | CI jobs | You need |
| --- | --- | --- |
| Docs or workflows | [Lint](.github/workflows/lint.yml) / Docs, workflows and scripts | `rumdl`, `biome`, Python 3.11+ and `uv` |
| Any Rust code | Lint / Rust formatting and project rules | rustup, which installs the nightly toolchains these checks use |
| `database/`, `server/` or `domain/` | [Database](.github/workflows/database.yml) / Access rules and migrations | [PostgreSQL](#postgresql) |
| | Database / SQL style and types | `uv` and [`dbtype-lint`](https://github.com/ownrun/dbtype-lint) |
| | [Server](.github/workflows/server.yml) / Lint and unit tests | `rustup target add wasm32-unknown-unknown` |
| | Server / API and storage tests | [PostgreSQL](#postgresql) |
| `webapp/` or `domain/` | [Frontend](.github/workflows/frontend.yml) / Lint and unit tests | The same target |
| `webapp/`, `server/` or `domain/` | Frontend / Browser tests | [Trunk](#web-console), Google Chrome and [PostgreSQL](#postgresql) |
| `Cargo.toml` or `Cargo.lock` | Lint / Dependencies and licenses | `cargo-machete` and `cargo-deny` |
| Crates or how they use each other | Server / Lint and unit tests | The same change in [`crates.toml`](crates.toml) |
| `server.json`, Docker or release files | Lint / Docs, workflows and scripts and [Package](.github/workflows/package.yml) | Nothing. CI runs these for you |
| `e2e/` | Package / Use the image as an agent | [An image](#mcp-end-to-end) |
| The demo in `demo/` | Package / Start the demo, and Offline page in [Demo](.github/workflows/demo.yml) | [An image](#mcp-end-to-end) in `MYCTX_IMAGE` |

Some checks run differently on your machine:

- To fix formatting instead of only checking it, leave out `-- --check`.
- To fix SQL formatting, run `uvx sqlfluff@4.6.1 format database/sql`. Use `lint` instead of `format` to only check it. It does not check code inside `$$` function bodies.
- To compare SQL types with Rust types, install the tool with `cargo install --locked --git https://github.com/ownrun/dbtype-lint`. Then run `dbtype-lint --sql database/sql/tables --rust domain/myctx-types --known database/unnamed-columns.txt`.
- Before the `cargo dylint` commands, run `export DYLINT_RUSTFLAGS=-Fprefer-functional-iteration`. Without it, explicit loops only cause a warning.
- To format YAML files, run `biome format --write .`.
- To check characters, run `uvx --from git+https://github.com/ownrun/charlint charlint`.

<a name="22-postgresql"></a>

### PostgreSQL

The database tests create databases and change cluster roles, so use a [disposable PostgreSQL 18 cluster](docs/setup.md#prepare-postgresql) with a UTF-8 `LC_CTYPE`, such as `en_US.UTF-8`. Connect over TCP as an administrator, and run one Cargo command at a time:

```sh
export MYCTX_TEST_ADMIN_URL=postgresql://postgres:postgres@127.0.0.1:5432/postgres
cargo test --locked -p myctx-schema-tests -p myctx-api-tests -p myctx-db -p myctx-transfers -p myctx-search -p myctx-plugin-host --test '*' -- --include-ignored
```

- A few tests of private code need it too: `cargo test --locked -p myctx-web-server -p myctx-plugin-host --lib -- --ignored`.
- To run the SQL tests of one topic, add part of its name: `cargo test --locked -p myctx-schema-tests --test postgres 05_sharing`.
- The upgrade and vector tests need pgvector. Without it, run `cargo test --locked -p myctx-schema-tests --test postgres`.
- The browser test with a real server also needs Google Chrome and [the console built first](#web-console). Run `cargo test --locked -p myctx-browser-tests --test e2e`.
- To test administration commands such as `myctx db bootstrap`, run `cargo test --locked -p myctx -p myctx-admin --test ops --test commands -- --ignored`. The cluster must ask for passwords, as the project's image does. The backup and restore test also needs `restic`, `flock`, `pg_dump` 18 and `MYCTX_TEST_POSTGRES_CONTAINER`, set to the cluster's container ID.
- To compare search speed, see the [benchmark guide](server/myctx-api-tests/benches/README.md).

### MCP end to end

These tests run an image with PostgreSQL and Rauthy, as described in [compose.yaml](e2e/compose.yaml). They sign in as an agent does and call the MCP tools. They need Docker with Compose.

```sh
docker build -f self-hosting/docker/Dockerfile -t myctx:e2e .
MYCTX_IMAGE=myctx:e2e cargo test --locked -p myctx-e2e-tests
```

<a name="23-web-console"></a>

### Web console

[Trunk](https://github.com/trunk-rs/trunk) compiles the console to WebAssembly and writes it to `webapp/myctx-console/dist/`, which git ignores. The server embeds those files when you build it. Install Trunk and the WebAssembly target once:

```sh
rustup target add wasm32-unknown-unknown
cargo install trunk --locked
```

If the latest Trunk does not work, install the version [CI uses](.github/workflows/frontend.yml). Trunk downloads the other tools it needs.

Build the console, then the server. Rebuild both after changing the console:

```sh
(cd webapp/myctx-console && trunk build --locked --release)
cargo build --locked -p myctx
```

Release builds and browser tests need the console built first.

<a name="send-the-change"></a>

## 3. Send the change

Review your change against the [review rules](AGENTS.md#review-rules), or let your agent do it. Then open a focused pull request against `main`. Include regression tests and updated guides for behavior changes. Maintainers squash-merge once the job "All checks passed" succeeds.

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

[Package](.github/workflows/package.yml) builds the production Dockerfile natively and copies the Linux downloads out of the images. The last release is upgraded with each download. [Tests](e2e/tests/) use the amd64 image over MCP. It runs for pull requests that change packaging files or migrations, and on `main`. If several commits wait there, only the newest runs. The final CI summary identifies release bundles. If the current commit has no bundle or it expired, manually run CI on `main` first. Release uses the successful run's artifacts without rebuilding them.

Restrict the GitHub `release` environment to `main`. To retry, rerun the failed jobs. A retry replaces an unfinished draft, but never a published version.
