# Contributing to myctx

Follow the [Code of Conduct](CODE_OF_CONDUCT.md). [Report vulnerabilities privately](SECURITY.md#report-a-vulnerability-privately).

<a name="propose-a-design"></a>

## 1. Propose a design

Routine fixes can go straight to a pull request. Discuss changes to the schema, sign-in or MCP compatibility in an issue or draft PR first.

For substantial changes, outline the problem, alternatives, trade-offs and open questions. Record lasting architectural decisions and their consequences in a numbered [decision record](docs/decisions/). Mark it accepted at merge. If superseded, link both records.

<a name="layout"></a>

## 2. Find the place

[`crates.toml`](crates.toml) says for each crate which question it answers, what must stay out of it, which of our crates it may use and which SQL topics only it may change. A [test](domain/myctx-types/tests/crates.rs) compares it with the code.

- `crates/` - the new place for all our crates. They move here from the folders below, one after the other ([#390](https://github.com/ownrun/myctx/issues/390)).
- `domain/` - what the server and the web console share. The list of all endpoints is in [`endpoints.rs`](domain/myctx-console-api/src/endpoints.rs).
- `server/` - the server, the commands of its owner and the `myctx` program. Each system that a person can connect has a crate `myctx-plugin-*`, and `server/myctx-server/src/plugins.rs` lists them.
- `webapp/` - the web console in WebAssembly, written with Leptos and built with Trunk. Its client for `/api/*` is in `webapp/myctx-console/src/api/`, shared widgets are in `src/ui/`. `myctx-web-server` embeds the build from `dist/`.
- `server/myctx-api-tests/` tests the HTTP and MCP contracts, `server/myctx-admin/tests/` the functions behind the commands of the owner, `server/myctx/tests/` the program itself, such as its commands and a backup, `webapp/myctx-console-tests/` the console in Chrome with a fake server, and `webapp/myctx-browser-tests/` with a real one. The tests of file links, indexing and plugin drafts with a database are in `server/myctx-{transfers,search,plugin-host}/tests/`.
- The modules of `myctx-web-server`, `myctx-mcp`, `myctx-console-api` and the console have the names of the topics: `auth`, `access`, `records`, `transfers`, `search` and `plugins`. [Decision 0021](docs/decisions/0021-crate-layering.md#25-one-name-for-a-topic-everywhere) lists the SQL files of each topic. A page that shows several topics, such as `documents` or `settings`, has the name that a person sees.
- `database/sql/setup.sql` - the roles, extensions and owner of a database. An administrator runs it, or `myctx db bootstrap` does.
- `database/sql/check.sql` - what `myctx db check` and the server require of the roles and rights. Change it with the grants in `rules/`.
- `database/sql/rules/` - the current access rules by topic: functions, policies, triggers, views and grants. `myctx db migrate` loads them as DB owner `context`.
- `database/sql/migrations/` - `sqlx` PostgreSQL 18 migrations for tables and data.
- `database/sql/tables/` - the tables as they are now, for reading. A [test](database/myctx-schema-tests/tests/upgrades.rs) compares them with the migrations.
- `database/sql/{rules,tables}/<topic>.tests/` - the SQL tests of the file with the same name, found at runtime. Every rules file needs tests. Keep manual benchmarks in `database/sql/benchmarks/`.
- `database/myctx-schema/` - embeds these files in the server, loads the rules and runs the migrations.
- `database/myctx-schema-tests/` - disposable databases, the runner of the SQL tests, and tests of migrations and upgrades.
- `.github/release/` - check, test and publish a release. The upgrade and encrypted-store recovery checks share `restore_pg.sh`.
- `e2e/` - runs the published image with its own PostgreSQL and Rauthy, and uses it over MCP as an agent does. It does not depend on the demos or on other crates of the project.
- `docs/` - Markdown guides, [architecture decisions](docs/decisions/) and research.
- `demo/` - a local server with fictional accounts, and the offline page in `preview/`.
- `self-hosting/` - what people need to run their own server: the `config.toml` template and files for Docker, systemd, HTTPS, sign-in, storage and backups. `installer/` sets up a server without a checkout.

<a name="rules"></a>

## 3. Follow the rules

They apply to people and coding agents alike.

### Rules for every change

- **No personal context leaks:** Never put real names, handles, email addresses, personal domains/hosts, IPs, account IDs, encryption recipients, keys, or live `myctx` records into code, tests, docs, examples, screenshots, commit messages, or PR descriptions. Use the fictional [demo cast](demo/stories.sql) (`Mom`, `Dad`, `Lee`, `Harvey`) or `alice` and `bob`, with reserved domains (`example.com`, `*.example`). Check `git diff` before pushing. If personal data enters a branch, rewrite it out before merging instead of hiding it in a later commit.
- **Printable characters:** Do not use em-dashes, smart quotes, arrows, emoji, or invisible characters in git-tracked files. Letters of any language are fine. [charlint](https://github.com/ownrun/charlint) checks this in CI.
- **Licenses & supply chain:** `deny.toml` enforces permissive Apache-2.0-compatible licenses (anti-GPL/AGPL), crates.io-only sources, and RustSec advisories. Never add copyleft-only crates.
- **Performance fixes:** Add a regression test that reproduces the unnecessary work. Count requests, database operations or concurrent tasks where possible. Keep elapsed times as diagnostics when runner load can affect them.
- **Issues:** Before you open an issue, follow the [issue template](.github/ISSUE_TEMPLATE.md). Ask the person what only they know, and do not guess. `gh issue create` does not show the template when you pass a body.

### Rules for Rust

- **Rust lints:** `unsafe_code = "forbid"`, `unwrap_used = "deny"`, `expect_used = "deny"` in non-test code. `allow_attributes = "deny"`: fix the cause instead of adding `#[allow(...)]`.
- **Rust iteration:** Prefer iterator or stream combinators. [Dylint](https://github.com/ownrun/rust-lints) rejects `for`, `while` and `while let` loops unless they `.await` on each iteration.
- **Rust errors:** Never use `String` or `&str` as the error type in new APIs. Return a typed error that implements `std::error::Error` or use `anyhow::Result` for application-level context. Preserve underlying errors and match variants instead of parsing messages. [Dylint](https://github.com/ownrun/rust-lints) rejects functions that return `String`, `&str` or `()` errors, and code outside tests that matches on the text of an error.
- **Domain type boundaries:** Strongly type entity and plugin IDs, physical units (such as `Duration` and `Timestamp`), closed enums, routing and security handles (`SpaceName`, `CircleName`, `Username`, `StoredOidcIssuer`, `LinkRelation`, `ExternalKey`, `Sha256Hex`), and write-boundary inputs across `myctx-types`, `myctx-console-api`, and SQL decoding (`RowValidated`). Keep read-only display prose (`title`, `filename`, `tags`, `description`, `snippet`, `plugin_name`, `last_error`) as plain `String` on view DTOs.
- **`nutype` for a value with a rule:** Make a text or number that has a rule with `#[nutype]`, not as a `String` or `u16` and not as a struct of your own around it. `sanitize` brings it into one form, `validate` refuses the rest with a typed error, and `derive` has only what is used. Use an enum if there are different cases. [`host.rs`](crates/myctx-net-guard/src/host.rs) has short examples: `HostName` and `Port` are made with `nutype`, and `Host` is an IP address or a name. Such a type owns its text, and functions borrow it, such as `&Host` and `&[Host]`.
- **No Cargo features:** Our crates have no Cargo features, not even for tests. Helpers for tests go to a crate in `[tests]` of [`crates.toml`](crates.toml).
- **Rust macros:** Call the macros listed in [`dylint.toml`](dylint.toml) by full path, such as `anyhow::bail!`. [Dylint](https://github.com/ownrun/rust-lints) rejects bare calls.
- **Formatting & imports:** Format with the pinned nightly from the [CI](.github/workflows/ci.yml) formatting step, not stable. Keep import groups in order (`std`/`core`/`alloc` -> external crates -> `crate`/`super`/`self`, separated by one blank line).
- **Connections of plugins:** A plugin connects only through [`myctx-net-guard`](crates/myctx-net-guard/src/connect.rs). In the folder of a new plugin, add a link `clippy.toml` to [`guarded-network.clippy.toml`](guarded-network.clippy.toml), because no test checks that it is there.
- **Standalone blob engine:** Keep `myctx-blobs` extractable as an independent OSS crate: preserve the design boundary documented in [`server/myctx-blobs/src/lib.rs`](server/myctx-blobs/src/lib.rs) (no `unsafe`, no `axum`/`sqlx`/DB/app coupling, app-agnostic public types and errors).

### Rules for SQL and access

- **SQL & RLS invariants:** All `database/sql/migrations/` files must be paired `<ts>_<desc>.up.sql` + `<ts>_<desc>.down.sql`; never modify already-applied `.up.sql` files. New migrations must pass the [`up -> down -> up` test](database/myctx-schema-tests/tests/postgres.rs) (genuinely irreversible data rewrites must fail closed in `.down.sql` with `ERRCODE = '0A000'`). Enforce all access control inside PostgreSQL RLS under `myctx_user` via `with_read_tx` or `with_write_tx`, which give a [`UserTx`](server/myctx-db/src/db/tx.rs) (never app-only checks, never grant `myctx_mcp` `USAGE` on `context`). The service function chooses between them. It takes a [`Caller`](server/myctx-caller/src/lib.rs), which only the files under `disallowed_methods` in `crates.toml` create. Finding and reading are two layers of tables, so never return a text through the first one, and never delete a record or version for good outside [`16_trash.sql`](database/sql/rules/16_trash.sql) ([decision 0019](docs/decisions/0019-standalone-files.md)). Take locks in [one order](docs/decisions/0018-locking.md#order-of-locks). PostgreSQL never gets the readable text of a sensitive record or a login ([decision 0019](docs/decisions/0019-standalone-files.md)). Test both allowed and denied access. Change a function, policy, trigger, view or grant in `database/sql/rules/`, not in a migration. When a migration changes a table, make the same change in `database/sql/tables/`. A migration cannot use the rules ([decision 0013](docs/decisions/0013-sql-layout.md)).
- **Text types in SQL:** A text column with a rule takes a type from [`01_schemas.sql`](database/sql/tables/01_schemas.sql) instead of a `CHECK` of its own. The Rust type of the same name in `myctx-types` accepts the same values (`space_name` and `SpaceName`), so change both together. [dbtype-lint](https://github.com/ownrun/dbtype-lint) checks this in CI. [`unnamed-columns.txt`](database/unnamed-columns.txt) lists older columns without a type. Do not add new ones. Lists stay `text[]`, because PostgreSQL cannot compare a list of such a type with a list of texts.

### Rules for HTTP

- **HTTP boundaries:** Keep Axum handlers, browser pages, response headers and status mapping in `myctx-web-server`. A handler or tool opens no transaction: what must happen together is one function of a service. Functions that end in `_in_tx` are for other services and tests. Routes and tools hold a value of each service, such as `Records`, and never the database in it. Keep that field private. Convert database rows in `myctx-web-server` to the `myctx-console-api` types that the console reads. Keep file storage, OAuth and session operations independent of Axum. [`deny.toml`](deny.toml) lists the crates that may use Axum and SQLx.

### Rules for MCP tools

- Keep session summaries in `orient`. Use lowercase `verb_noun` names for other tools. Use `search` for collections, `get` for individual reads, `save` or `set` for writes, and `upload` or `import` for ingestion. Group related lifecycle operations under `manage` with an action enum. Use `create_*_link` for out-of-band actions.
- When you rename or remove a tool, action or input, add the old name to the [table of old names](server/myctx-mcp/src/old_names.rs), so that a call with it is refused and says the new one.
- Keep schemas flat with primitive fields and inline enums. Describe outcomes and safe defaults. Gate optional tools on configuration. Check the [router and budget tests](server/myctx-mcp/src/lib.rs) for the tool surface, annotations and size limits.
- Use the [scope checks](server/myctx-mcp/src/tools/) and the database rules above. Report missing grantable scopes with `INSUFFICIENT_SCOPE` and `required_scopes`. A token with only `vault:read` finds and opens only files. If a record can be found but not read, answer `APPROVAL_REQUIRED` and ask with `create_approval_link`.
- Never accept credentials of a plugin in tool arguments. Use a single-use console setup link. Open a sensitive record only with an approval of the person, and log each read. Some changes only the person can make, in the console or by allowing one request of the assistant (`PERSON_REQUIRED` with a link): [five rules](docs/decisions/0020-console-and-assistant-actions.md#decision) say which, such as sharing something sensitive, adding an owner or leaving a circle. PostgreSQL decides it, and the tool only passes on the refusal. [The list of actions](docs/actions.md) has the answer for each action.
- Documents and files are equal records, and an attachment is only a link. An action on records takes one flat list of `ids`, and all of them change or none.
- Require `expected_revision` to save a record by ID, to replace a file and to go back to a version. The other actions do not take it over MCP. Cover changes in the [schema tests](server/myctx-mcp/src/schema/tests.rs).

### Rules for docs

- **Docs single source of truth:** Never duplicate volatile facts (role/tool/migration counts, CLI subcommand lists, vendor/client/directory inventories, SQL object lists, or numeric defaults) outside the file or code that owns them; link to the [owner](#docs-ssot-ownership-map) instead. Preserve anchors when you change headings.

<a name="docs-ssot-ownership-map"></a>

| Fact class | Single authoritative owner | Rule for other docs |
| --- | --- | --- |
| Product thesis and entry points | `README.md` | Do not re-pitch in sub-guides |
| Record model and everyday workflows | `docs/using.md` | Link; do not duplicate walkthroughs |
| Sharing and access semantics | `docs/sharing.md` | Architecture links here for worked examples |
| Role, scope and enforcement of each action | `docs/permissions.md` | Update it with any change to a policy, grant, scope check or MCP tool |
| Console and assistant counterparts of each action, and who confirms it | `docs/actions.md` | Add a row with any new console route or MCP action |
| System topology and trust boundaries | `docs/architecture.md` | `SECURITY.md` and `docs/operations/` link here |
| Installation and OIDC prerequisites | `docs/setup.md` | Integration READMEs link here instead of repeating RFC 8707/CIMD/DCR rules |
| Operational and crypto runbooks | `docs/operations.md` + `docs/operations/*.md` | Keep backup and restore adjacent; move release-specific migrations to `CHANGELOG.md` |
| CLI subcommands and flags | `myctx --help` | Show only commands a runbook executes; avoid subcommand catalogues |
| MCP tools, schemas, and limits | `server/myctx-mcp/src/` and `server/myctx-config/src/` | Link schemas and config; never hardcode configurable limits in prose or tool strings |
| Config defaults and env var names | `self-hosting/config.toml` and `server/myctx-config/` | Link template instead of duplicating env blocks in prose |
| PostgreSQL roles and SQL schemas | `database/sql/setup.sql`, `database/sql/tables/` and `database/sql/rules/` | Explain conceptual boundaries; avoid full role or table inventories |
| Demo cast and seed records | `demo/stories.sql` | Reuse the cast across examples |
| Verification commands | `.github/workflows/ci.yml` and the files it calls | Link to their jobs; do not copy the commands |

<a name="build-and-test"></a>

## 4. Build and test

<a name="rust"></a>
<a name="21-rust"></a>

Build with stable Rust. A debug build works without the web console and embeds placeholder files instead:

```sh
cargo build --locked -p myctx
./target/debug/myctx --help
```

Run the steps of the [CI](.github/workflows/ci.yml) jobs that match your change. The Rust steps are single commands you can copy. If you change only Markdown, a pull request runs only Lint, except for [`docs/actions.md`](docs/actions.md), which a server test reads. For everything else it runs all jobs but Package, which starts only for packaging files and migrations.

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

<a name="review-the-change"></a>

## 5. Review the change

No tool checks these rules. Before you open or update a pull request, read your whole diff against them. An agent does this as its last step, without being asked: it fixes what it finds, and says in the pull request what it left and why. Use the same rules to review the change of somebody else.

- **A name says what you get or which rule applies,** and promises no more than the code does. `refuse_private` says its rule, `check_addresses` did not. Words such as `check`, `safe`, `handle` or `process` alone say nothing. Ask the positive question: `is_public_ip`, not `is_non_public_ip`.
- **Text becomes a type once, where it comes in.** The check and the use get the same value, not two readings of one text. A setting has its type from the file to the place that uses it. [`nutype`](#rules-for-rust) makes such types.
- **A wrong value is refused early.** Refuse it when somebody saves it, not only when it is used. A wrong setting stops the start. Never drop or ignore it.
- **Use what exists.** Before you write a validator, a parser or a client, look in the standard library, in what we already build, and then for a crate from others. `HostName` takes its rules from rustls, which checks the same name later. If you write your own, say in the pull request why.
- **Do not wrap what a library already has.** Return its own type, such as `reqwest::ClientBuilder`, instead of a struct of options that repeats its methods.
- **Do not count on callers to remember a step.** If a check must come before an action, one function does both, and Clippy refuses the way around it. [`myctx-net-guard`](crates/myctx-net-guard/src/connect.rs) checks a host and connects, and [a list for Clippy](guarded-network.clippy.toml) refuses other connections in the plugins.
- **Show as little as possible.** Keep a function private. Use `pub(crate)` if another module needs it, and `pub` only if another crate does.
- **The caller can set a timeout,** or gets a default.
- **An error helps without giving a secret away.** Name the setting, the line or the entry. Show the value only if it cannot be a secret in the wrong place. This includes the causes below the error, because a library can quote its input. Log an error that you cannot return.
- **An error says what this reader can do.** Somebody who uses the server cannot change its settings, so the text says to ask the administrator.
- **The changelog says what stops working.** If something worked before and is refused now, such as a value in the settings, say so and what to write instead.
- **A test fails without the change.** Try it. For a range, test the first and last value and both neighbours. Tests that can fail return `anyhow::Result<()>` and use `?`.

<a name="send-the-change"></a>

## 6. Send the change

Open a focused pull request against `main`. Include regression tests and updated guides for behavior changes. Maintainers squash-merge once the job "All checks passed" succeeds.

Add at most one database migration per pull request, unless the change really needs more. Then say why in the description. While the pull request is open, edit its migration instead of adding another one.

This repository is public. [Keep personal data out of it](#rules-for-every-change), including commit messages and PR descriptions.

<a name="use-of-ai"></a>

### Use of AI

AI tools and agents are welcome. They may write code and guides, and open issues and pull requests for you. You are responsible for everything submitted in your name:

- Make sure it is correct and tested. Claim only checks that really ran.
- Be ready to explain it and answer review questions.
- Confirm that a bug or vulnerability is real before it is reported.
- Submit only work you have the right to contribute under the [license](LICENSE).

## 7. Publish a release

Submit the workspace version bump, lockfile and a nonempty `## vX.Y.Z` section in [the changelog](CHANGELOG.md) together. CI checks the release notes and validates the versioned MCP Registry metadata before merge. After merging, wait for [CI](.github/workflows/ci.yml) on `main`, then run [Release](.github/workflows/release.yml) on that commit from GitHub Actions. Release creates the tag. Public stable releases also run [Release to the MCP registry](.github/workflows/release-mcp-registry.yml). Prereleases skip the registry and leave `latest` unchanged.

[Package](.github/workflows/package.yml) builds the production Dockerfile natively and copies the Linux downloads out of the images. The last release is upgraded with each download. [Tests](e2e/tests/) use the amd64 image over MCP. It runs for pull requests that change packaging files or migrations, and on `main`. If several commits wait there, only the newest runs. The final CI summary identifies release bundles. If the current commit has no bundle or it expired, manually run CI on `main` first. Release uses the successful run's artifacts without rebuilding them.

Restrict the GitHub `release` environment to `main`. To retry, rerun the failed jobs. A retry replaces an unfinished draft, but never a published version.
