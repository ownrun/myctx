# Contributing to myctx

Follow the [Code of Conduct](CODE_OF_CONDUCT.md). [Report vulnerabilities privately](SECURITY.md#report-a-vulnerability-privately).

<a name="propose-a-design"></a>

## 1. Propose a design

Routine fixes can go straight to a pull request. Discuss changes to the schema, sign-in or MCP compatibility in an issue or draft PR first.

For substantial changes, outline the problem, alternatives, trade-offs and open questions. Record lasting architectural decisions and their consequences in a numbered [decision record](docs/decisions/). Mark it accepted at merge. If superseded, link both records.

<a name="layout"></a>

## 2. Find the place

All our crates belong in `crates/`, each in a folder with its name. Some still have to move there ([#390](https://github.com/ownrun/myctx/issues/390)).

- **[`crates.toml`](crates.toml) is the plan.** It says for each crate which question it answers, what it never knows, and what it may use and change. [Decision 0021](docs/decisions/0021-crate-layering.md) explains the layers and has [examples](docs/decisions/0021-crate-layering.md#3-where-does-it-go).
- **To change a crate,** find the one whose question fits, and read the top of its `lib.rs` before you start.
- **To add a crate,** you need a new question, or another system for a plugin. Otherwise it is a module. `cargo test -p myctx-types --test crates` compares the plan with the code and says what is missing. If the crate promises to use neither network nor files, also add a symbolic link `clippy.toml` in its folder to [`no-network-or-files.clippy.toml`](no-network-or-files.clippy.toml).
- **A topic has [the same name](docs/decisions/0021-crate-layering.md#25-one-name-for-a-topic-everywhere) in every crate.** A page with several topics has the name that a person sees.

Everything else is in the folder that its name says, such as `docs/`, `demo/` and `self-hosting/`. Only SQL needs a second look: change access rules in `database/sql/rules/`, and tables and data with a new file in `database/sql/migrations/`. `database/sql/tables/` shows the tables as they are now, so change it together with a migration.

<a name="rules"></a>

## 3. Follow the rules

### Rules for every change

- **A rule or [decision](docs/decisions/) in your way:** Say so. Do not work around it.
- **No personal data or secrets:** This repository is public. Never put real data about people or their systems, live `myctx` records, passwords or keys into files, commit messages, issues or pull requests. Use the people of the [demo](demo/stories.sql) or `alice` and `bob`, with `example.com` and `*.example`. Check every commit before you push it. If one has such data, rewrite the branch, because a later commit does not remove it.
- **Characters:** No em-dashes, smart quotes, arrows, emoji or invisible characters in tracked files. Letters of any language are fine. [charlint](https://github.com/ownrun/charlint) checks this.
- **Dependencies:** Only licenses that fit Apache-2.0, never copyleft-only ones, and only crates from crates.io. [`deny.toml`](deny.toml) checks this and known vulnerabilities.
- **Performance fixes:** Add a test that reproduces the unnecessary work. Count requests, database operations or tasks where you can. Elapsed times depend on the load of the runner, so use them only as a hint.
- **Issues:** Follow the [issue template](.github/ISSUE_TEMPLATE.md). `gh issue create` does not show it when you pass a body. Ask the person what only they know, and do not guess.

### Rules for Rust

- **Lints:** No `unsafe`. No `unwrap` or `expect` outside tests. No `#[allow(...)]`: fix the cause.
- **Loops:** Use iterators or streams. `for`, `while` and `while let` are only for loops that `.await` in each iteration.
- **Errors:** Return a typed error that implements `std::error::Error`, or `anyhow::Result` where the application only adds context. Never use `String`, `&str` or `()` as an error. Keep the cause as its `source`. Match variants, not text. Log an error that you cannot return.
- **Types:** Give a type of its own to an ID, a unit such as `Duration`, a closed choice, and a name or handle that routes or protects something, such as `SpaceName` or `Sha256Hex`. Two meanings get two types, even if their rule is the same. An alias is not a type of its own. Text without a rule that is only shown stays a `String`.
- **Errors about a limit** say what is allowed and what was entered, such as `must be between 1m and 24h, not 30s`. Write a value as the reader would: `7d` and not `168h`, `more than 0` and not `at least 1ns`. The limit of an integer type is not a rule, so do not show it as one.
- **`nutype`:** If no type exists for a text or number with a rule, make one with `#[nutype]`, not as a struct of your own. `sanitize` brings it into one form, `validate` refuses the rest with a typed error, and `derive` has only what is used. Use an enum for different cases. The type owns its text, and functions borrow it, such as `&Host`. Short examples are `HostName` and `Port` in `myctx-net-guard`.
- **Tests** return `anyhow::Result<()>` and use `?` for each step that must work.
- **No Cargo features** in our crates, not even for tests. Helpers for tests go to a crate in `[tests]` of [`crates.toml`](crates.toml).
- **Macros:** Call those in [`dylint.toml`](dylint.toml) by full path, such as `anyhow::bail!`.
- **Format:** Use the nightly from the formatting step of the [CI](.github/workflows/ci.yml). Imports have three groups with a blank line between them: `std`, other crates, then `crate`, `super` and `self`.

[Dylint](https://github.com/ownrun/rust-lints) checks loops, macros and most rules for errors.

### Rules for access

- **PostgreSQL decides who may see or do what.** The application only passes on the answer. A check in the application alone is not enough. Test allowed and denied access.
- **Whose rights apply?** A service function takes a `Caller` and opens the transaction with the rights of that person or assistant. `crates.toml` lists the few places that create a `Caller`, and why.
- **Finding a record is not reading it.** Look at each answer: does it show a text to somebody who may only find the record?
- **Sensitive texts and logins reach PostgreSQL only encrypted.**
- **Only the rules for the trash delete for good.**

[Permissions](docs/permissions.md) and the [decisions](docs/decisions/) have the details. Read those about your topic first.

### Rules for SQL

- **Access rules are not in migrations,** because a migration cannot use them ([decision 0013](docs/decisions/0013-sql-layout.md)). These are functions, policies, triggers, views and grants. Change their tests with them.
- **A migration can be undone.** A test runs it up, down and up again. If data cannot be restored, the test expects that the way down fails with `ERRCODE = '0A000'`. Never change a merged migration.
- **A text column with a rule has a type with a name,** not a `CHECK` of its own. The Rust type with the same name accepts the same values, so change both together.
- **Locks have [one order](docs/decisions/0018-locking.md#order-of-locks).** Nobody waits for a network while holding one.

### Rules for routes and tools

- **They only translate:** the input into a call of one function of a service, and its result into an answer. They open no transaction, contain no SQL and do not decide who may do what.
- **Look at the ones next to yours first.** Use the same names, fields, limits and errors. See whether one of them can do it already.
- **Think of both the console and assistants.** Decide for each new action how both do it and who confirms it.
- **Nothing that others call disappears silently.** The old name is refused, and the answer says what to use now.

### Rules for docs

- **Each fact has one owner.** Link to it and do not repeat what changes often, such as counts, defaults, and lists of crates, commands or SQL objects.
- **Describe what stays.** Name a crate, not the folder where it is today, and do not describe what we are about to remove.
- **Write short and simple sentences** that are exactly true.
- **Rules for all are only in this file,** and `AGENTS.md` has only links to it. A rule for one crate is at the top of its `lib.rs`.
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
| MCP tools, schemas and limits | `myctx-mcp` and `myctx-config` | If a limit is a setting, do not write its value into a guide or the text of a tool |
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

Before you open or update a pull request, read your whole diff and the code that calls it, and answer these questions in this order. Fix what you find, and run the checks again. Use the same questions to review the changes of others.

**Look first for what can go.** Add code only for a case that can happen today, and name who runs into it.

**A question about your change is a finding.** If somebody asks what a thing is or why it is there, see whether it can go or be clearer before you explain it.

### Is it needed?

- **What is lost without it?** Ask this for each type, field, variant, function, option and public item. That something uses it is not enough, because the user may not need it either. Imagine it removed, or written directly where it is used. If nobody misses anything and no rule or decision requires it, remove it.
- **Does it say something twice?** Examples are an error with a value that the caller has just passed in, a type around another one that adds neither a rule nor a meaning, a function that only prints such a value, and two variants that every caller treats the same. An error about a setting does show the value, because whoever reads the log did not enter it just now.
- **Does it exist already?** Look in our code, the standard library and the crates that we build anyway, before you add a crate or write your own. Use the type of a library as it is.
- **Does a protection stop something that can happen,** without an easy way around it? If not, and no rule or decision requires it, remove it, and say so in the pull request.
- **What did the change leave behind?** Look for what only the old code needed.

### Is it clear?

- **Does the name say what you get or which rule applies,** and no more than the code does? `refuse_private` says its rule. `check_addresses` did not, and `safe`, `handle` or `process` say nothing. Prefer the positive form: `is_public_ip`.
- **Is it as private as possible?** Use `pub(crate)` only if another module needs it, and `pub` only if another crate does.
- **Is a number with a meaning written once?** Two types with the same limit use one constant.
- **Are the comments and guides about this code still true?** They also say what it does not cover.

### Can somebody use it wrongly?

- **Must a caller remember a step?** Then one function does both. For example, `myctx-net-guard` checks a host and connects.
- **Is a wrong value refused early?** Refuse it when somebody saves it, not when it is used. A wrong setting stops the start. Never drop or ignore it.
- **Can a default break its own rule?** Then it must not compile, or a test must fail.
- **Is text read twice?** Turn it into its type once, where it comes in. The check and the use then get the same value.
- **How long can it wait?** The caller sets a time limit or gets a default. It covers the whole call, not each step inside.

### What does the reader see?

- **Does the error say what this reader can do?** Who uses the server cannot change its settings, so the text says to ask the administrator.
- **Can the error show a secret?** Name the setting, the line or the entry. Show a value only if it cannot be a secret in the wrong place. The same goes for the causes of the error, because a library can quote its input.
- **Does something stop working?** The changelog says what, and what to do instead.

### Is it proven?

- **Does the new test fail without the change?** Try it. For a range, test the first and last value and the neighbours that exist.
- **Does a test depend on the machine?** For example, compare the text of an error with `{error:#}`. `{error:?}` also has a backtrace if `RUST_BACKTRACE` is set, as in CI.
- **Where else is the same mistake?** Search for it, and fix it everywhere or say where it stays.
- **What does the fix itself change?** Review it like new code.

<a name="send-the-change"></a>

## 6. Send the change

Bring your branch up to date with the newest `main` and run the checks on that commit. If another open pull request changes the same files, try a merge with it.

Open a focused pull request against `main`. If the behavior changes, include regression tests and updated guides. The text says what changed and why, what did not change, what you found and left, how you checked it, and which checks you did not run. Maintainers squash-merge once the job "All checks passed" succeeds.

Add at most one database migration per pull request, unless the change really needs more. Then say why in the description. While the pull request is open, edit its migration instead of adding another one.

<a name="use-of-ai"></a>

### Use of AI

AI tools and agents are welcome. They may write code and guides, and open issues and pull requests for you. You are responsible for everything submitted in your name:

- Make sure it is correct and tested.
- Be ready to explain it and answer review questions.
- Confirm that a bug or vulnerability is real before it is reported.
- Submit only work you have the right to contribute under the [license](LICENSE).

## 7. Publish a release

Submit the workspace version bump, lockfile and a nonempty `## vX.Y.Z` section in [the changelog](CHANGELOG.md) together. CI checks the release notes and validates the versioned MCP Registry metadata before merge. After merging, wait for [CI](.github/workflows/ci.yml) on `main`, then run [Release](.github/workflows/release.yml) on that commit from GitHub Actions. Release creates the tag. Public stable releases also run [Release to the MCP registry](.github/workflows/release-mcp-registry.yml). Prereleases skip the registry and leave `latest` unchanged.

[Package](.github/workflows/package.yml) builds the production Dockerfile natively and copies the Linux downloads out of the images. The last release is upgraded with each download. [Tests](e2e/tests/) use the amd64 image over MCP. It runs for pull requests that change packaging files or migrations, and on `main`. If several commits wait there, only the newest runs. The final CI summary identifies release bundles. If the current commit has no bundle or it expired, manually run CI on `main` first. Release uses the successful run's artifacts without rebuilding them.

Restrict the GitHub `release` environment to `main`. To retry, rerun the failed jobs. A retry replaces an unfinished draft, but never a published version.
