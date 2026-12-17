# Security policy

<!-- contents -->
**Contents** &nbsp; [1. Report a vulnerability privately](#1-report-a-vulnerability-privately) | [2. Supported releases](#2-supported-releases) | [3. Verify a Linux binary](#3-verify-a-linux-binary) | [4. What the server protects](#4-what-the-server-protects)
<!-- /contents -->

<a name="report-a-vulnerability-privately"></a>

## 1. Report a vulnerability privately

Use [GitHub private reporting](https://github.com/ykhrustalev/lifecontext/security/advisories/new). If the form is unavailable, open an issue asking only for a private contact method. Keep details out of issues, pull requests, and CI logs.

Include the release or commit, deployment, component, account access, expected versus actual behavior, and impact. Strip personal data, credentials, cookies, database URLs, and invitation or file links from attachments.

Expect acknowledgment within a few days, best effort. There is no bug bounty.

<a name="supported-releases"></a>

## 2. Supported releases

Fixes land on `main` and ship in the latest [release](https://github.com/ykhrustalev/lifecontext/releases/latest) (`vYYYY.MM.N`). Older versions get no backports. See [Upgrade](docs/operations.md#upgrade) before changing versions.

<a name="verify-a-linux-binary"></a>

## 3. Verify a Linux binary

Download the binary and `SHA256SUMS` from the same release, keeping the original filenames. For ARM64, substitute `lifecontext-linux-arm64`:

```sh
binary=lifecontext-linux-x86_64
grep -F "  $binary" SHA256SUMS | sha256sum --check -
gh attestation verify "$binary" --repo ykhrustalev/lifecontext
```

If either check fails, do not install. A checksum alone cannot authenticate a build. Without an attestation (the [release workflow](.github/workflows/release.yml) skips them on private forks), build from a reviewed checkout per the [contributor guide](CONTRIBUTING.md).

<a name="what-the-server-protects"></a>

## 4. What the server protects

Full boundary table: [Trust boundaries](docs/architecture.md#trust-boundaries).

- **Revoke access:** [Manage people and sessions](docs/operations.md#manage-people-and-sessions), then replace disclosed credentials at the issuing provider.
- **Backups and keys:** [Backup and restore](docs/operations/backup-and-restore.md#back-up-the-instance) and [Protect store credentials](docs/operations/storage.md#protect-store-credentials).
- **Supply chain:** [CI](.github/workflows/ci.yml) enforces dependency licenses and advisories via [`deny.toml`](deny.toml); [Dependabot](.github/dependabot.yml) tracks updates.
