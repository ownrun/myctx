# Contributing to myctx

Follow the [Code of Conduct](CODE_OF_CONDUCT.md). [Report vulnerabilities privately](SECURITY.md#report-a-vulnerability-privately).

<!-- contents -->
**Contents** &nbsp; [1. Propose a design](#1-propose-a-design) | [2. Build and test](#2-build-and-test) | [3. Send the change](#3-send-the-change)
<!-- /contents -->

<a name="propose-a-design"></a>

## 1. Propose a design

Routine fixes can go straight to a pull request. Discuss changes to the schema, sign-in or MCP compatibility in an issue or draft PR first.

For substantial changes, outline the problem, alternatives, trade-offs and open questions. Record lasting architectural decisions and their consequences in a numbered [decision record](docs/decisions/). Mark it accepted at merge. If superseded, link both records.

<a name="build-and-test"></a>

## 2. Build and test

<a name="rust"></a>
<a name="21-rust"></a>

Build with stable Rust. The console assets are included.

```sh
cargo build --locked -p myctx
./target/debug/myctx --help
```

Follow the [project rules](AGENTS.md#hard-rules) and run the [verification commands](AGENTS.md#verification-commands).

<a name="postgresql"></a>
<a name="22-postgresql"></a>
<a name="web-console"></a>
<a name="23-web-console"></a>

- **Docs** - Keep each topic in [one guide](AGENTS.md#docs-ssot-ownership-map). Preserve anchors and run `python3 tests/verify_docs.py --write` before checking links.
- **Dependencies** - Run `cargo machete --with-metadata`.
- **Console** - Use the Node.js version in [CI](.github/workflows/ci.yml), run `npm ci` in `crates/myctx-console/ui` and commit the rebuilt assets.
- **Database** - [Prepare a disposable PostgreSQL cluster](docs/setup.md#prepare-postgresql). Tests create databases and change cluster roles. Run SQL tests as a cluster administrator.
- **End-to-end tests** - Set `MYCTX_TEST_ADMIN_URL` to the cluster's TCP administrator URL and append `-- --nocapture` to the test command. Confirm no tests were skipped.
- **Migrations** - Check [migration reversibility](tests/verify_migrations.sh). Test both allowed and denied access.

<a name="send-the-change"></a>

## 3. Send the change

Open a focused pull request against `main`. Include regression tests and updated guides for behavior changes. Use fictional data in examples and screenshots. Maintainers squash-merge after CI passes.

The [release workflow](.github/workflows/release.yml) uses the workspace version in `Cargo.toml`. A version such as `0.1.0-rc.1` produces a GitHub prerelease and a versioned image without updating `latest`.
