# Contributing to myctx

Follow the [Code of Conduct](CODE_OF_CONDUCT.md). [Report vulnerabilities privately](SECURITY.md#report-a-vulnerability-privately).

<a name="propose-a-design"></a>

## 1. Propose a design

Routine fixes can go straight to a pull request. Discuss changes to the schema, sign-in or MCP compatibility in an issue or draft PR first.

For substantial changes, outline the problem, alternatives, trade-offs and open questions. Record lasting architectural decisions and their consequences in a numbered [decision record](docs/decisions/). Mark it accepted at merge. If superseded, link both records.

<a name="layout"></a>

## 2. Find the place

All our crates belong in `crates/`, each in a folder with its name. Some still have to move there ([#390](https://github.com/ownrun/myctx/issues/390)).

**[`crates.toml`](crates.toml) is the plan.** For each crate it has the question that it answers, what it never knows, which of our crates it may use and which SQL topics only it may change. Find the crate whose question fits your change. [Examples](docs/decisions/0021-crate-layering.md#3-where-does-it-go) show where typical changes go. A crate uses only its own layer and the ones above it in this table:

| Layer | What is in it |
| --- | --- |
| `shared` | Types that the browser and the server share |
| `engine` | One job without our database or settings, such as encryption, reading an email or one plugin |
| `database` | The connection with the rights of somebody, and the schema |
| `service` | One topic with all its rules, such as records or access |
| `surface` | What others can call: web addresses and MCP tools |
| `assembly` | The settings, the start of the server and the commands of its owner |
| `program` | The command line |
| `browser` | The web console. It uses only `shared`, and no other layer uses it |

Crates for tests are in `[tests]` of the same file.

**To add a crate,** you need a new question. Otherwise it is a module. Create `crates/<name>`, add it to `Cargo.toml` and `crates.toml`, and start its `lib.rs` with the same question and limit. `cargo test -p myctx-types --test crates` compares the plan with the code. If the crate promises to use neither network nor files, add a link `clippy.toml` to [`no-network-or-files.clippy.toml`](no-network-or-files.clippy.toml). A plugin links to [another list](#rules-for-rust).

**A topic has the same module name in every crate:** `auth`, `access`, `records`, `transfers`, `search` and `plugins`. [Decision 0021](docs/decisions/0021-crate-layering.md#25-one-name-for-a-topic-everywhere) lists the SQL files of each. A page with several topics, such as `documents` or `settings`, has the name that a person sees.

What is not a crate:

| Look for | In |
| --- | --- |
| Functions, policies, triggers, views and grants | `database/sql/rules/`, by topic. `myctx db migrate` loads them |
| Tables as they are now, for reading | `database/sql/tables/`. A test compares them with the migrations |
| Changes of tables and data | `database/sql/migrations/` |
| SQL tests | `<topic>.tests/` next to the file that they test |
| Roles, extensions and owner of a database | `database/sql/setup.sql` |
| What the server requires of roles and rights | `database/sql/check.sql` |
| Guides, [decisions](docs/decisions/) and research | `docs/` |
| A local server with fictional accounts | `demo/` |
| What people need to run a server | `self-hosting/` |
| Checks and steps of a release | `.github/release/` |

<a name="rules"></a>

## 3. Follow the rules

They apply to people and coding agents alike.

### Rules for every change

- **No personal data:** Never put real names, handles, email addresses, domains, hosts, IPs, account IDs, encryption recipients, keys or live `myctx` records into code, tests, docs, examples, screenshots, commit messages or pull requests. Use the [demo cast](demo/stories.sql) (`Mom`, `Dad`, `Lee`, `Harvey`) or `alice` and `bob`, with `example.com` and `*.example`. Check `git diff` before you push. If personal data is in a branch, rewrite the branch before the merge. A later commit does not remove it.
- **Characters:** No em-dashes, smart quotes, arrows, emoji or invisible characters in tracked files. Letters of any language are fine. [charlint](https://github.com/ownrun/charlint) checks this.
- **Dependencies:** Only licenses that fit Apache-2.0, never copyleft-only ones, and only crates from crates.io. [`deny.toml`](deny.toml) checks this and known vulnerabilities.
- **Performance fixes:** Add a test that reproduces the unnecessary work. Count requests, database operations or tasks where you can. Elapsed times depend on the load of the runner, so use them only as a hint.
- **Issues:** Follow the [issue template](.github/ISSUE_TEMPLATE.md). `gh issue create` does not show it when you pass a body. Ask the person what only they know, and do not guess.

### Rules for Rust

- **Lints:** No `unsafe`. No `unwrap` or `expect` outside tests. No `#[allow(...)]`: fix the cause.
- **Loops:** Use iterators or streams. `for`, `while` and `while let` are only for loops that `.await` in each iteration.
- **Errors:** Return a typed error that implements `std::error::Error`, or `anyhow::Result` where the application only adds context. Never use `String`, `&str` or `()` as an error. Keep the underlying error. Match its variants, not its text.
- **Types:** Give a type to IDs, units (`Duration`, `Timestamp`), closed choices, names and handles that route or protect something (`SpaceName`, `Username`, `ExternalKey`, `Sha256Hex`) and input that is saved. This holds for `myctx-types`, `myctx-console-api` and rows from SQL (`RowValidated`). Text that is only shown, such as `title` or `last_error`, stays a `String`.
- **`nutype`:** If no type exists for a text or number with a rule, make one with `#[nutype]`, not as a struct of your own. `sanitize` brings it into one form, `validate` refuses the rest with a typed error, and `derive` has only what is used. Use an enum for different cases. The type owns its text, and functions borrow it, such as `&Host`. Short examples are `HostName`, `Port` and `Host` in [`host.rs`](crates/myctx-net-guard/src/host.rs).
- **No Cargo features** in our crates, not even for tests. Helpers for tests go to a crate in `[tests]` of [`crates.toml`](crates.toml).
- **Macros:** Call those in [`dylint.toml`](dylint.toml) by full path, such as `anyhow::bail!`.
- **Format:** Use the nightly from the formatting step of the [CI](.github/workflows/ci.yml). Imports have three groups with a blank line between them: `std`, other crates, then `crate`, `super` and `self`.
- **Connections of plugins:** A plugin connects only through [`myctx-net-guard`](crates/myctx-net-guard/src/connect.rs). In the folder of a new plugin, add a link `clippy.toml` to [`guarded-network.clippy.toml`](guarded-network.clippy.toml). A test checks that it is there.
- **`myctx-blobs` stays usable without myctx:** no `axum`, no `sqlx` and nothing else of the application, also not in public types and errors. Its `lib.rs` has the details.

[Dylint](https://github.com/ownrun/rust-lints) checks loops, macros and most rules for errors.

### Rules for SQL and access

- **PostgreSQL decides who may do what,** with row-level security for the role `myctx_user`. Never check access only in the application, and never grant `myctx_mcp` `USAGE` on `context`. Test allowed and denied access. Every file in `database/sql/rules/` needs tests, and a change of its grants also changes `check.sql`.
- **Transactions:** A service function takes a `Caller` and opens a `UserTx` with `with_read_tx` or `with_write_tx`. Only the files under `disallowed_methods` in [`crates.toml`](crates.toml) create a `Caller`.
- **Finding and reading are two layers of tables.** Never return a text through the first one. PostgreSQL never gets the readable text of a sensitive record or a login ([decision 0019](docs/decisions/0019-standalone-files.md)).
- **Only [`16_trash.sql`](database/sql/rules/16_trash.sql) deletes** a record or version for good.
- **Take locks in [one order](docs/decisions/0018-locking.md#order-of-locks).**
- **Rules are not in migrations:** Change a function, policy, trigger, view or grant in `database/sql/rules/`. A migration cannot use them ([decision 0013](docs/decisions/0013-sql-layout.md)). When it changes a table, make the same change in `database/sql/tables/`.
- **Migrations come in pairs:** `<ts>_<desc>.up.sql` and `<ts>_<desc>.down.sql`. Never change an applied `.up.sql`. A new one must pass the test that goes up, down and up again. If data cannot be restored, `.down.sql` fails with `ERRCODE = '0A000'`.
- **Types:** A text column with a rule has a type from [`01_schemas.sql`](database/sql/tables/01_schemas.sql), not a `CHECK` of its own. The Rust type with the same name in `myctx-types` accepts the same values (`space_name` and `SpaceName`), so change both together. [dbtype-lint](https://github.com/ownrun/dbtype-lint) checks this. Do not add columns to [`unnamed-columns.txt`](database/unnamed-columns.txt), the list of old ones without a type. Lists stay `text[]`, because PostgreSQL cannot compare a list of such a type with a list of texts.

### Rules for HTTP

- **Axum stays in `myctx-web-server`:** handlers, browser pages, response headers and status codes. File storage, OAuth and sessions do not know it. [`deny.toml`](deny.toml) lists the crates that may use Axum and SQLx.
- **A handler or tool opens no transaction.** What must happen together is one function of a service. Functions that end in `_in_tx` are for other services and tests.
- **Routes and tools hold services,** such as `Records`, and never the database in them. Keep that field private.
- **`myctx-web-server` turns database rows into the types of `myctx-console-api`** that the console reads.

### Rules for MCP tools

- **Names:** `verb_noun` in lowercase, except `orient`, which has the session summaries. Use `search` for collections, `get` for one record, `save` or `set` for writes, `upload` or `import` to bring something in, `manage` with an action enum for related steps, and `create_*_link` for what happens outside of MCP.
- **Old names:** When you rename or remove a tool, action or input, add the old name to `old_names.rs` in `myctx-mcp`. A call with it is then refused and says the new one.
- **Schemas** are flat, with primitive fields and inline enums. Describe results and safe defaults. A tool that needs a setting is only there when it is set. Tests in `myctx-mcp` check the list of tools, their annotations and the size.
- **Scopes:** Report a missing scope that can be granted with `INSUFFICIENT_SCOPE` and `required_scopes`. A token with only `vault:read` finds and opens only files. If a record can be found but not read, answer `APPROVAL_REQUIRED` and ask with `create_approval_link`.
- **Logins and sensitive records:** Never take the login of a plugin as an input. Use a setup link of the console that works once. Open a sensitive record only with an approval of the person, and log each read.
- **Some changes only the person can make,** in the console or by allowing one request (`PERSON_REQUIRED` with a link). [Five rules](docs/decisions/0020-console-and-assistant-actions.md#decision) say which, and [the list of actions](docs/actions.md) has each one. PostgreSQL decides, and the tool passes on the refusal.
- **Records:** Documents and files are equal, and an attachment is only a link. An action takes one flat list of `ids`, and all of them change or none.
- **`expected_revision`** is required to save a record by ID, to replace a file and to go back to a version. No other action takes it over MCP. Test changes in the schema tests of `myctx-mcp`.

### Rules for docs

- **Each fact has one owner.** Link to it and do not repeat what changes often, such as counts, defaults, and lists of crates, commands or SQL objects.
- **Describe what stays.** Name a crate, not the folder where it is today, and do not describe what we are about to remove.
- **Write short and simple sentences** that are exactly true.
- **Rules are only in this file.** `AGENTS.md` says which part to read for which task.
- **Keep the anchor** when you change a heading.

<a name="docs-ssot-ownership-map"></a>

| Fact | Owner | Rule |
| --- | --- | --- |
| What myctx is for, and where to start | `README.md` | Do not repeat it in other guides |
| Records and everyday use | `docs/using.md` | Link to it |
| Sharing and access | `docs/sharing.md` | The architecture links here for examples |
| Role, scope and enforcement of each action | `docs/permissions.md` | Update it with each change of a policy, grant, scope or MCP tool |
| Each action in the console and for assistants, and who confirms it | `docs/actions.md` | Add a row for each new console route or MCP action |
| Parts of the system and trust boundaries | `docs/architecture.md` | `SECURITY.md` and `docs/operations/` link here |
| Installation and sign-in provider | `docs/setup.md` | Guides for integrations link here for RFC 8707, CIMD and DCR |
| Operation and encryption | `docs/operations.md` and `docs/operations/` | Keep backup and restore together. Steps for one release go to `CHANGELOG.md` |
| Commands and flags | `myctx --help` | Show only commands that a guide runs |
| MCP tools, schemas and limits | `myctx-mcp` and `myctx-config` | Never write a limit that can be set into a guide or the text of a tool |
| Settings, defaults and environment variables | `self-hosting/config.toml` and `myctx-config` | Link to the template |
| Roles and tables of PostgreSQL | `database/sql/` | Explain the idea, do not list all |
| Demo cast and records | `demo/stories.sql` | Use the same people in all examples |
| Checks | `.github/workflows/ci.yml` and the files it calls | Link to the jobs, do not copy commands |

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
| SQL or the server | [Database](.github/workflows/database.yml) / Access rules and migrations | [PostgreSQL](#postgresql) |
| | Database / SQL style and types | `uv` and [`dbtype-lint`](https://github.com/ownrun/dbtype-lint) |
| | [Server](.github/workflows/server.yml) / Lint and unit tests | `rustup target add wasm32-unknown-unknown` |
| | Server / API and storage tests | [PostgreSQL](#postgresql) |
| The web console | [Frontend](.github/workflows/frontend.yml) / Lint and unit tests | The same target |
| The web console or the server | Frontend / Browser tests | [Trunk](#web-console), Google Chrome and [PostgreSQL](#postgresql) |
| `Cargo.toml` or `Cargo.lock` | Lint / Dependencies and licenses | `cargo-machete` and `cargo-deny` |
| Crates or how they use each other | Server / Lint and unit tests | The same change in [`crates.toml`](crates.toml) |
| `server.json`, Docker or release files | Lint / Docs, workflows and scripts and [Package](.github/workflows/package.yml) | Nothing. CI runs these for you |
| `e2e/` | Package / Use the image as an agent | [An image](#mcp-end-to-end) |
| The demo in `demo/` | Package / Start the demo, and Offline page in [Demo](.github/workflows/demo.yml) | [An image](#mcp-end-to-end) in `MYCTX_IMAGE` |

Crates that the server and the console share, such as `myctx-types`, count as both.

Some checks run differently on your machine:

- To fix formatting instead of only checking it, leave out `-- --check`.
- To fix SQL formatting, run `uvx sqlfluff@4.6.1 format database/sql`. Use `lint` instead of `format` to only check it. It does not check code inside `$$` function bodies.
- To compare SQL types with Rust types, install the tool with `cargo install --locked --git https://github.com/ownrun/dbtype-lint`. Then run `dbtype-lint --sql database/sql/tables --rust <folder of myctx-types> --known database/unnamed-columns.txt`.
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
- To compare search speed, see `benches/README.md` in `myctx-api-tests`.

### MCP end to end

These tests run an image with PostgreSQL and Rauthy, as described in [compose.yaml](e2e/compose.yaml). They sign in as an agent does and call the MCP tools. They need Docker with Compose.

```sh
docker build -f self-hosting/docker/Dockerfile -t myctx:e2e .
MYCTX_IMAGE=myctx:e2e cargo test --locked -p myctx-e2e-tests
```

<a name="23-web-console"></a>

### Web console

[Trunk](https://github.com/trunk-rs/trunk) compiles the console to WebAssembly and writes it to `dist/` in the folder of `myctx-console`, which git ignores. The server embeds those files when you build it. Install Trunk and the WebAssembly target once:

```sh
rustup target add wasm32-unknown-unknown
cargo install trunk --locked
```

If the latest Trunk does not work, install the version [CI uses](.github/workflows/frontend.yml). Trunk downloads the other tools it needs.

Build the console, then the server. Rebuild both after changing the console. Run the first command in the folder of `myctx-console`:

```sh
trunk build --locked --release
cargo build --locked -p myctx
```

Release builds and browser tests need the console built first.

<a name="review-the-change"></a>

## 5. Review the change

Tools cannot answer these questions for you. Before you open or update a pull request, read your whole diff and the code that calls it, and go through them in this order. An agent does this without being asked. Fix what you find, run the checks again, and say in the pull request what you left and why. Use the same questions for the change of somebody else.

**A question about your change is a review too.** If somebody asks what a thing is or why it is there, first see whether it can go or be clearer. Explain it only then.

### Is it needed?

- **Who needs it?** Ask this for each type, field, variant, function, option and public item, before you look for a better name. Read the callers. Delete it if nothing breaks without it and no rule or decision requires it.
- **Does it exist already?** Look in our code, the standard library and the crates that we build anyway, and only then for a new one. If you write your own, say why in the pull request. Use the type of a library as it is, and do not wrap it in one that repeats its options.
- **Does a protection stop something that can happen,** without an easy way around it? Otherwise leave it out. If you remove one, say so in the pull request.
- **What did the change leave behind?** Look for types, variants and texts that only the old code needed.

### Is it clear?

- **Does the name say what you get or which rule applies?** It promises no more than the code does. `refuse_private` says its rule. `check_addresses` did not, and `safe`, `handle` or `process` say nothing. Prefer the positive form: `is_public_ip`.
- **Does the type say what it is?** Text becomes a type once, where it comes in. The check and the use then get the same value, not two readings of one text. Different cases are an enum. [`nutype`](#rules-for-rust) makes types with a rule.
- **Is it as private as possible?** Use `pub(crate)` only if another module needs it, and `pub` only if another crate does.
- **Are the comments and guides still true?** Read those about the code that you changed. They also say what the code does not cover.

### Can somebody use it wrongly?

- **Must a caller remember a step?** Then one function does both, and a test or Clippy refuses the way around it. [`myctx-net-guard`](crates/myctx-net-guard/src/connect.rs) checks a host and connects.
- **Is a wrong value refused early?** Refuse it when somebody saves it, not when it is used. A wrong setting stops the start. Never drop or ignore it.
- **How long can it take?** The caller sets a time limit or gets a default. It covers the whole call, not each step inside.

### What does the reader see?

- **Does the error have what the reader needs, and no more?** Do not repeat what the caller has just passed in. Say what this reader can do: who uses the server cannot change its settings, so the text says to ask the administrator. Log an error that you cannot return.
- **Can the error show a secret?** Name the setting, the line or the entry. Show the value only if it cannot be a secret in the wrong place. Look at the causes below the error too, because a library can quote its input.
- **Does something stop working?** The changelog says what, and what to write instead.

### Is it proven?

- **Does the new test fail without the change?** Try it. For a range, test the first and last value and the neighbours that exist. Tests that can fail return `anyhow::Result<()>` and use `?`.
- **Where else is the same mistake?** Search for it, and fix it everywhere or say where it stays.
- **What does the fix itself change?** Review it like new code. For example, an error with more details can show a secret in a report that people share.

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
