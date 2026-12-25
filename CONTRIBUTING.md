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

Build with stable Rust. Debug builds work without Wasm tools (embedding placeholder UI assets when `webapp/myctx-web/dist/` has not been built); run `trunk build --locked --release` in `webapp/myctx-web/` before running the Web Console, browser tests, or release builds. For formatting, use the pinned nightly formatter from the [verification commands](AGENTS.md#verification-commands). It leaves the default toolchain unchanged.

```sh
cargo build --locked -p myctx
./target/debug/myctx --help
```

Follow the [project rules](AGENTS.md#hard-rules) and run the [verification commands](AGENTS.md#verification-commands).

<a name="postgresql"></a>
<a name="22-postgresql"></a>
<a name="web-console"></a>
<a name="23-web-console"></a>

- **Docs** - Keep each topic in [one guide](AGENTS.md#docs-ssot-ownership-map). Preserve anchors and run `rumdl check .` to check headings and links.
- **Dependencies** - Run `cargo machete --with-metadata`.
- **Console** - Build the Leptos WebAssembly bundle into the gitignored `webapp/myctx-web/dist/` directory with `trunk build --locked --release`. Run browser tests with `cargo test --locked -p myctx-browser-tests --test wasm`.
- **Database** - [Prepare a disposable PostgreSQL cluster](docs/setup.md#prepare-postgresql). Tests create databases and change cluster roles. Run SQL tests as a cluster administrator.
- **Live tests** - Use a disposable PostgreSQL cluster. See [verification commands](AGENTS.md#verification-commands) for the baseline and pgvector suites.
- **Search performance** - [Compare search revisions](server/myctx-api-tests/benches/README.md) using synthetic data and a local encoder.
- **Migrations** - Check [migration reversibility](postgres/tests/postgres.rs). Test both allowed and denied access.

<a name="send-the-change"></a>

## 3. Send the change

Open a focused pull request against `main`. Include regression tests and updated guides for behavior changes. Maintainers squash-merge after CI passes.

**Keep personal context out of the repository.** Never include real names, handles, email addresses, domains, hostnames, IP addresses, account IDs, encryption recipients/keys, or excerpts from live records in code, tests, docs, examples, screenshots, commit messages, or PR descriptions. Reuse the fictional [demo cast](examples/demo/dex.yaml) (`Mom`, `Dad`, `Lee`, `Harvey`) or `alice`/`bob` with reserved domains (`example.com`, `*.example`). Check `git diff` before pushing; if personal data enters a branch, rewrite it out before merging rather than hiding it in a later commit.

## 4. Publish a release

Submit the workspace version bump, lockfile and a nonempty `## vX.Y.Z` section in [the changelog](CHANGELOG.md) together. CI checks the release notes and validates the versioned MCP Registry metadata before merge. After merging, wait for [CI](.github/workflows/ci.yml) on `main`, then run [Release](.github/workflows/release.yml) on that commit from GitHub Actions. Release creates the tag. Public stable releases also run [MCP Registry publication](.github/workflows/publish-mcp.yml). Prereleases skip the registry and leave `latest` unchanged.

[Package](.github/workflows/package.yml) builds the production Dockerfile natively and extracts the Linux downloads from the tested images. It runs for every commit on `main`, and for pull requests that change packaging files. The final CI summary identifies release bundles. If the current commit has no bundle or it expired, manually run CI on `main` first. Release uses the successful run's artifacts without rebuilding them.

Restrict the GitHub `release` environment to `main`. On the first public release, check the GHCR package visibility after staging. If anonymous pulls fail, make the package public and rerun the failed release job. Reuse the original run for retries. The workflow checks existing asset digests and refuses to replace conflicting versions.
