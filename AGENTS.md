# Developer & Coding-Agent Guide

Rules for everyone who changes `myctx`, people and coding agents alike. [CONTRIBUTING.md](CONTRIBUTING.md) covers the process: proposing a design, building, sending a change and releasing. Before you send a change, run the [checks that match it](CONTRIBUTING.md#build-and-test).

## Layout

[`crates.toml`](crates.toml) says for each crate which question it answers, what must stay out of it, which of our crates it may use and which SQL topics only it may change. A [test](domain/myctx-types/tests/crates.rs) compares it with the code.

- `domain/myctx-types/` - leaf domain value types, validated newtypes, blob primitives, and pure MIME/filename helpers.
- `domain/myctx-console-api/` - what the server and the web console send each other: the list of all endpoints in [`endpoints.rs`](domain/myctx-console-api/src/endpoints.rs) and the JSON types of their requests, answers and errors (no server or browser framework dependencies).
- `server/myctx/` - the `myctx` program: it reads the command line, calls `myctx-server` or `myctx-admin` and prints the result (`myctx --help`).
- `server/myctx-server/` - puts the server and the worker together from the settings and runs them, `myctx doctor`, and the commands that act for a person. It cannot use `myctx-admin`.
- `server/myctx-admin/` - the commands of the owner of the server: all that work as the database owner `context` and so bypass the access rules, and all for the file stores and their keys. Only `myctx` and tests may use it.
- `server/myctx-api-tests/` - HTTP and MCP contract tests.
- `server/myctx-test-support/` - service fixtures, clients and test doubles for API and administrative tests.
- `server/myctx/tests/` - CLI, administrative operations and storage recovery tests.
- `server/myctx-{transfers,search,plugins}/tests/` - live file link, indexing and plugin draft tests.
- `server/myctx-config/` - configuration parsing, validation and runtime prerequisite checks (zero `axum`/`sqlx`/`tokio`).
- `server/myctx-options/` - turns the settings into the options that the server and the owner commands both need, today those of the blob stores, the database pools and search (no requests or SQL).
- `server/myctx-caller/` - who asks (`Caller`), and the error that services answer with (no database, HTTP or MCP).
- `server/myctx-db/` - PostgreSQL pools, the transactions of a person (`UserTx`) and of the server (`SystemTx`), row decoding, and the errors of the database.
- `server/myctx-keyfiles/` - reads and checks `age` key files and public keys, and checks who may read the file of any other key (no settings, database or blob store).
- `server/myctx-sealing/` - encrypts sensitive texts and logins with the key of the database, and seals that key for the server key and the recovery key (no database or HTTP).
- `server/myctx-email/` - reads a raw email: headers, text, attachments, message IDs and subjects (no network or database).
- `server/myctx-outbound/` - decides if it is safe to connect to an address: the list of non-public IP ranges, and the lookup of a host that a person entered.
- `server/myctx-plugin-api/` - the interface that each system implements: check settings and a login, test, list, preview, fetch, and find new items. A plugin never gets a text of ours. `server/myctx-server/src/plugins.rs` has the list of all systems.
- `server/myctx-plugin-bitwarden/` - the protocol of Bitwarden and Vaultwarden: sign in with an API key, ask the phone of the person for approval, list the items without secrets, and read one secret (no database or settings). The server does not use it yet.
- `server/myctx-plugin-{imap,paperless}/` - one crate for each system that a person can connect: its settings, login and protocol, and the document that a mail or a Paperless document becomes. Each gets one login and never the database, the settings of the server or our records.
- `server/myctx-mcp/` - Streamable HTTP `/mcp` protocol and tool handlers (library only).
- `server/myctx-access/` - which people and assistants get access, and who decided it: circles, sharing, moving to another space, assistants with their limits, questions and approvals (no texts of records).
- `server/myctx-records/` - documents and files: open, save, link, archive, delete, their versions, and making them sensitive. It uses `myctx-access`, never the other way.
- `server/myctx-requests/` - what an assistant asks for and the person allows with one click: it tries the change, shows it and makes it with the rights of the person. Only this crate has these rights. It uses `myctx-access` and `myctx-records`.
- `server/myctx-search/` - search in documents and files, their lists, related documents, and the jobs that read the text of files and keep the embeddings current. It uses `myctx-transfers`, `myctx-records` and `myctx-access`, never the other way.
- `server/myctx-transfers/` - uploads, downloads and file links. It asks `myctx-records` where a file may go and to add it.
- `server/myctx-{auth,blobs,plugins,routes}/` - OAuth 2.1/OIDC broker with the sign-in log, PQ-encrypted blob storage engine with the care for its store keys, the connections of people to other systems with their sync, and HTTP routes embedding the Leptos WebAssembly Console (`webapp/myctx-console/dist/`).
- `webapp/` - Leptos CSR WebAssembly frontend split into `myctx-markdown` (parses Markdown into parts that are safe to show), `myctx-console` (Trunk CSR binary using `domain/myctx-types` and `domain/myctx-console-api`, with the `/api/*` client in `src/api/` and shared widgets in `src/ui/`), and `myctx-browser-tests` (pure-Rust Chrome DevTools Protocol browser E2E test suite).
- The modules of `myctx-routes`, `myctx-mcp`, `myctx-console-api` and the console have the names of the topics: `auth`, `access`, `records`, `transfers`, `search` and `plugins`. [Decision 0021](docs/decisions/0021-crate-layering.md#25-one-name-for-a-topic-everywhere) lists the SQL files of each topic. A page that shows several topics, such as `documents` or `settings`, has the name that a person sees.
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

## Hard Rules

- **Rust lints:** `unsafe_code = "forbid"`, `unwrap_used = "deny"`, `expect_used = "deny"` in non-test code. `allow_attributes = "deny"`: fix the cause instead of adding `#[allow(...)]`.
- **Rust iteration:** Prefer iterator or stream combinators. [Dylint](https://github.com/ownrun/rust-lints) rejects `for`, `while` and `while let` loops unless they `.await` on each iteration.
- **Rust errors:** Never use `String` or `&str` as the error type in new APIs. Return a typed error that implements `std::error::Error` or use `anyhow::Result` for application-level context. Preserve underlying errors and match variants instead of parsing messages. [Dylint](https://github.com/ownrun/rust-lints) rejects functions that return `String`, `&str` or `()` errors, and code outside tests that matches on the text of an error.
- **Domain type boundaries:** Strongly type entity and plugin IDs, physical units (such as `Duration` and `Timestamp`), closed enums, routing and security handles (`SpaceName`, `CircleName`, `Username`, `StoredOidcIssuer`, `LinkRelation`, `ExternalKey`, `Sha256Hex`), and write-boundary inputs across `myctx-types`, `myctx-console-api`, and SQL decoding (`RowValidated`). Keep read-only display prose (`title`, `filename`, `tags`, `description`, `snippet`, `plugin_name`, `last_error`) as plain `String` on view DTOs.
- **Text types in SQL:** A text column with a rule takes a type from [`01_schemas.sql`](database/sql/tables/01_schemas.sql) instead of a `CHECK` of its own. The Rust type of the same name in `myctx-types` accepts the same values (`space_name` and `SpaceName`), so change both together. [dbtype-lint](https://github.com/ownrun/dbtype-lint) checks this in CI. [`unnamed-columns.txt`](database/unnamed-columns.txt) lists older columns without a type. Do not add new ones. Lists stay `text[]`, because PostgreSQL cannot compare a list of such a type with a list of texts.
- **Rust macros:** Call the macros listed in [`dylint.toml`](dylint.toml) by full path, such as `anyhow::bail!`. [Dylint](https://github.com/ownrun/rust-lints) rejects bare calls.
- **Formatting & imports:** Format with the pinned nightly from the [CI](.github/workflows/ci.yml) formatting step, not stable. Keep import groups in order (`std`/`core`/`alloc` -> external crates -> `crate`/`super`/`self`, separated by one blank line).
- **Printable characters:** Do not use em-dashes, smart quotes, arrows, emoji, or invisible characters in git-tracked files. Letters of any language are fine. [charlint](https://github.com/ownrun/charlint) checks this in CI.
- **No personal context leaks:** Never put real names, handles, email addresses, personal domains/hosts, IPs, account IDs, encryption recipients, keys, or live `myctx` records into code, tests, docs, examples, screenshots, commit messages, or PR descriptions. Use the fictional [demo cast](demo/stories.sql) (`Mom`, `Dad`, `Lee`, `Harvey`) or `alice` and `bob`, with reserved domains (`example.com`, `*.example`). Check `git diff` before pushing. If personal data enters a branch, rewrite it out before merging instead of hiding it in a later commit.
- **Issues:** Before you open an issue, follow the [issue template](.github/ISSUE_TEMPLATE.md). Ask the person what only they know, and do not guess. `gh issue create` does not show the template when you pass a body.
- **Licenses & supply chain:** `deny.toml` enforces permissive Apache-2.0-compatible licenses (anti-GPL/AGPL), crates.io-only sources, and RustSec advisories. Never add copyleft-only crates.
- **SQL & RLS invariants:** All `database/sql/migrations/` files must be paired `<ts>_<desc>.up.sql` + `<ts>_<desc>.down.sql`; never modify already-applied `.up.sql` files. New migrations must pass the [`up -> down -> up` test](database/myctx-schema-tests/tests/postgres.rs) (genuinely irreversible data rewrites must fail closed in `.down.sql` with `ERRCODE = '0A000'`). Enforce all access control inside PostgreSQL RLS under `myctx_user` via `with_read_tx` or `with_write_tx`, which give a [`UserTx`](server/myctx-db/src/db/tx.rs) (never app-only checks, never grant `myctx_mcp` `USAGE` on `context`). The service function chooses between them. It takes a [`Caller`](server/myctx-caller/src/lib.rs), which only sign-in, file links, background work and what a person allowed create. Finding and reading are two layers of tables, so never return a text through the first one, and never delete a record or version for good outside [`16_trash.sql`](database/sql/rules/16_trash.sql) ([decision 0019](docs/decisions/0019-standalone-files.md)). Take locks in [one order](docs/decisions/0018-locking.md#order-of-locks). PostgreSQL never gets the readable text of a sensitive record or a login ([decision 0019](docs/decisions/0019-standalone-files.md)). Test both allowed and denied access. Change a function, policy, trigger, view or grant in `database/sql/rules/`, not in a migration. When a migration changes a table, make the same change in `database/sql/tables/`. A migration cannot use the rules ([decision 0013](docs/decisions/0013-sql-layout.md)).
- **HTTP boundaries:** Keep Axum handlers, browser pages, response headers and status mapping in `myctx-routes`. A handler or tool opens no transaction: what must happen together is one function of a service. Functions that end in `_in_tx` are for other services and tests. Routes and tools hold a value of each service, such as `Records`, and never the database in it. Keep that field private. Convert database rows in `myctx-routes` to the `myctx-console-api` types that the console reads. Keep file storage, OAuth and session operations independent of Axum. [`deny.toml`](deny.toml) lists the crates that may use Axum and SQLx.
- **Standalone blob engine:** Keep `myctx-blobs` extractable as an independent OSS crate: preserve the design boundary documented in [`server/myctx-blobs/src/lib.rs`](server/myctx-blobs/src/lib.rs) (no `unsafe`, no `axum`/`sqlx`/DB/app coupling, app-agnostic public types and errors).
- **Docs single source of truth:** Never duplicate volatile facts (role/tool/migration counts, CLI subcommand lists, vendor/client/directory inventories, SQL object lists, or numeric defaults) outside the file or code that owns them; link to the [owner](#docs-ssot-ownership-map) instead. Preserve anchors when you change headings.
- **Performance fixes:** Add a regression test that reproduces the unnecessary work. Count requests, database operations or concurrent tasks where possible. Keep elapsed times as diagnostics when runner load can affect them.

## Docs SSOT Ownership Map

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

## MCP tools

- Keep session summaries in `orient`. Use lowercase `verb_noun` names for other tools. Use `search` for collections, `get` for individual reads, `save` or `set` for writes, and `upload` or `import` for ingestion. Group related lifecycle operations under `manage` with an action enum. Use `create_*_link` for out-of-band actions.
- When you rename or remove a tool, action or input, add the old name to the [table of old names](server/myctx-mcp/src/old_names.rs), so that a call with it is refused and says the new one.
- Keep schemas flat with primitive fields and inline enums. Describe outcomes and safe defaults. Gate optional tools on configuration. Check the [router and budget tests](server/myctx-mcp/src/lib.rs) for the tool surface, annotations and size limits.
- Use the [scope checks](server/myctx-mcp/src/tools/) and the database rules above. Report missing grantable scopes with `INSUFFICIENT_SCOPE` and `required_scopes`. A token with only `vault:read` finds and opens only files. If a record can be found but not read, answer `APPROVAL_REQUIRED` and ask with `create_approval_link`.
- Never accept credentials of a plugin in tool arguments. Use a single-use console setup link. Open a sensitive record only with an approval of the person, and log each read. Some changes only the person can make, in the console or by allowing one request of the assistant (`PERSON_REQUIRED` with a link): [five rules](docs/decisions/0020-console-and-assistant-actions.md#decision) say which, such as sharing something sensitive, adding an owner or leaving a circle. PostgreSQL decides it, and the tool only passes on the refusal. [The list of actions](docs/actions.md) has the answer for each action.
- Documents and files are equal records, and an attachment is only a link. An action on records takes one flat list of `ids`, and all of them change or none.
- Require `expected_revision` to save a record by ID, to replace a file and to go back to a version. The other actions do not take it over MCP. Cover changes in the [schema tests](server/myctx-mcp/src/schema/tests.rs).
