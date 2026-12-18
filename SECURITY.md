# Security policy

<!-- contents -->
**Contents** &nbsp; [1. Report a vulnerability privately](#1-report-a-vulnerability-privately) | [2. Supported releases](#2-supported-releases) | [3. Verify a Linux binary](#3-verify-a-linux-binary) | [4. What the server protects](#4-what-the-server-protects)
<!-- /contents -->

<a name="report-a-vulnerability-privately"></a>

## 1. Report a vulnerability privately

[Submit a private report on GitHub](https://github.com/ykhrustalev/myctx/security/advisories/new). If the form is unavailable, open an issue asking only for a private contact. Keep details out of public posts and CI logs.

Include the version, environment, access required, steps to reproduce and impact. Remove personal data, credentials and private links.

We aim to acknowledge reports within a few days. There is no bug bounty.

<a name="supported-releases"></a>

## 2. Supported releases

Fixes land on `main` and ship in the [latest release](https://github.com/ykhrustalev/myctx/releases/latest). Older versions receive no backports. See the [upgrade guide](docs/operations.md#upgrade).

[CI](.github/workflows/ci.yml) checks Rust and npm advisories on build changes and on a schedule. The [image scan](.github/docker/scan.sh) checks both release archives for high and critical findings with available fixes. Findings in the third-party sign-in examples appear separately in the job summary. Review those images before using them outside a local demo.

<a name="verify-a-linux-binary"></a>

## 3. Verify a Linux binary

Download the binary and `SHA256SUMS` from the same release. Keep the original filenames. For ARM64, use `myctx-linux-arm64`.

```sh
binary=myctx-linux-x86_64
grep -F "  $binary" SHA256SUMS | sha256sum --check -
gh attestation verify "$binary" --repo ykhrustalev/myctx
```

If either check fails, do not install the binary. A checksum alone cannot authenticate it. If the [release workflow](.github/workflows/release.yml) skipped attestation, [build from reviewed source](CONTRIBUTING.md#build-and-test).

<a name="what-the-server-protects"></a>

## 4. What the server protects

See [trust boundaries](docs/architecture.md#trust-boundaries), [backups](docs/operations/backup-and-restore.md#back-up-the-instance) and [credential storage](docs/operations/storage.md#protect-store-credentials).

If credentials leak, [revoke access](docs/operations.md#manage-people-and-sessions) and replace them at the issuing provider.
