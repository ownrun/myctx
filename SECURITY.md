# Security policy

## Report a vulnerability privately

Contact the maintainer through the private channel you used to arrange repository access. If GitHub offers **Report a vulnerability** on the [Security tab](https://github.com/ykhrustalev/lifecontext/security), you can submit a private report there. Keep details out of issues, pull requests, and shared CI logs.

A useful report answers four questions.

1. Which release or commit did you run, and how was it deployed?
2. Which component was involved, and what access did the account have?
3. What did you expect to happen, and what happened instead?
4. What data or actions could be affected? Include a minimal example with fictional records if available.

Remove personal data, authorization headers, cookies, database URLs, invitation and file links, and provider credentials from any attachments. A short description of what you observed is enough to start a conversation.

We aim to acknowledge reports within a few days on a best-effort basis. There is no paid bug bounty.

## Supported releases

Fixes land on `main` and ship in the latest [release](https://github.com/ykhrustalev/lifecontext/releases/latest) (`vYYYY.MM.N`). Older versions do not receive backports. See [upgrade and recovery](docs/operations.md#upgrade) before changing versions.

## Verify a Linux binary

The [release workflow](.github/workflows/release.yml) skips GitHub provenance attestations for private repositories. A matching checksum alone cannot authenticate a build. If no attestation is available, build from a reviewed checkout using the [contributor guide](CONTRIBUTING.md) or use a release with verifiable provenance.

Download the binary for your architecture and `SHA256SUMS` from the same release. Keep the original filenames. From the download directory on Linux, use the following commands for x86-64. For ARM64, substitute `lifecontext-linux-arm64` if that asset is available.

```sh
binary=lifecontext-linux-x86_64
grep -F "  $binary" SHA256SUMS | sha256sum --check -
gh attestation verify "$binary" --repo ykhrustalev/lifecontext
```

Check that the named file reports `OK` and that GitHub verifies the build provenance for this repository. If either check fails, stop before installing the binary.

## What the server protects

- PostgreSQL enforces record permissions for the signed-in user. The [architecture guide](docs/architecture.md) describes how circle membership, direct grants, and vault access interact.
- A client can retain content it already received. [Revoking a session](docs/operations.md#manage-people-and-sessions) limits future access. If a credential was disclosed, replace it at the issuing service.
- Review [which data the encoder receives](docs/operations.md#optional-semantic-search) before enabling semantic search.
- Database dumps and file backups contain personal records. Restrict access to both and [store the connector encryption key separately](docs/operations.md#back-up-the-instance).

The [CI workflow](.github/workflows/ci.yml) checks Rust dependencies against [deny.toml](deny.toml) and reviews UI package licenses. [Dependabot](.github/dependabot.yml) proposes dependency updates.
