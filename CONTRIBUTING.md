# Contributing to lifecontext

Open a focused pull request against `main`. Follow the [Code of Conduct](CODE_OF_CONDUCT.md); report vulnerabilities [privately](SECURITY.md).

For a first contribution, try a [demo story](examples/demo/README.md) from a fresh checkout. If a step is unclear, open a small docs PR with the step, what you saw and the wording you tested. Use fictional data and omit credentials and private logs.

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

Discuss schema, sign-in, and MCP compatibility changes in an issue or draft PR before implementing. Substantial changes need a short RFC there: problem, alternatives, trade-offs, open questions. Routine fixes need none.

Lasting architectural changes add the next-numbered [decision record](docs/decisions/) in the implementing PR: context, decision, alternatives, consequences. Mark it accepted at merge, and superseded (cross-linked) if later reversed.

Keep docs [single-sourced](AGENTS.md#docs-ssot-ownership-map). After editing guides, run `python3 tests/verify_docs.py --write` (renumbers, refreshes contents), then `python3 tests/verify_docs.py` (checks links). Preserve `<a name="...">` anchors.

<a name="build-and-test"></a>

## 2. Build and test

Before opening a PR, run the [verification commands](AGENTS.md#verification-commands), which mirror [CI](.github/workflows/ci.yml), and follow the [hard rules](AGENTS.md#hard-rules).

<a name="rust"></a>

### 2.1 Rust

Use stable Rust. Console assets are checked in, so Node.js is optional:

```sh
cargo build --locked -p lifecontext
./target/debug/lifecontext --help
```

Dependency changes also run `cargo machete --with-metadata`.

<a name="postgresql"></a>

### 2.2 PostgreSQL

Use a disposable PostgreSQL 18 cluster: the suites create databases and alter cluster roles. [Prepare it](docs/setup.md#prepare-postgresql) with `lifecontext migrate`, then run the [SQL suites](AGENTS.md#verification-commands) as a cluster administrator.

For the [end-to-end suite](crates/lifecontext-e2e/tests/e2e_pg18.rs), set `LIFECONTEXT_TEST_ADMIN_URL` to that cluster's TCP administrator URL, append `-- --nocapture` to its [command](AGENTS.md#verification-commands), and confirm it prints no `SKIPPED`.

Verify migrations with [`tests/verify_migrations.sh`](tests/verify_migrations.sh) and [`tests/verify_upgrade_12.sh`](tests/verify_upgrade_12.sh); test allowed and denied access paths.

<a name="web-console"></a>

### 2.3 Web console

Match the Node.js version in [CI](.github/workflows/ci.yml). After editing `ui/src/`, rebuild and commit `ui/dist/`:

```sh
cd crates/lifecontext-console/ui
npm ci
npm run check && npm run build
```

<a name="send-the-change"></a>

## 3. Send the change

Describe the problem, the change, and the checks you ran. Behavior changes need a regression test and updated guides. Use non-sensitive data in examples and screenshots. Maintainers squash-merge after CI passes.
