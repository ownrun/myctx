# Security policy

<a name="report-a-vulnerability-privately"></a>

## 1. Report a vulnerability privately

[Submit a private report on GitHub](https://github.com/ownrun/myctx/security/advisories/new). If the form is unavailable, open an issue asking only for a private contact. Keep details out of public posts and CI logs.

Include the version, environment, access required, steps to reproduce and impact. Remove personal data, credentials and private links.

We aim to acknowledge reports within a few days. There is no bug bounty.

<a name="supported-releases"></a>

## 2. Supported releases

Fixes land on `main` and ship in the next [myctx release](https://github.com/ownrun/myctx/releases). Older versions receive no backports. See the [upgrade guide](docs/operations.md#upgrade).

[CI](.github/workflows/ci.yml) checks Rust advisories on dependency changes and on a schedule. The [image scan](.github/docker/scan.sh) checks both release archives for high and critical findings with available fixes. The [Examples workflow](.github/workflows/examples.yml) reports findings in third-party demo images when the demos change and every week. Scan errors fail that workflow. Findings appear in its summary and do not block releases. Review those images before using them outside a local demo.

<a name="verify-a-linux-binary"></a>

## 3. Verify a Linux binary

Download the binary and `SHA256SUMS` from the same release. Keep the original filenames. For ARM64, use `myctx-linux-arm64`.

```sh
binary=myctx-linux-x86_64
grep -F "  $binary" SHA256SUMS | sha256sum --check -
gh attestation verify "$binary" --repo ownrun/myctx
```

If either check fails, do not install the binary. A checksum alone cannot authenticate it. If the [release workflow](.github/workflows/release.yml) skipped attestation, [build from reviewed source](CONTRIBUTING.md#build-and-test).

<a name="what-the-server-protects"></a>

## 4. What the server protects

myctx is not end-to-end encrypted. Whoever runs the server can read everything in it, so use only a server whose operator you trust. In the database, [secret values are encrypted](docs/operations/secrets.md#what-is-encrypted). Notes and extracted text are not.

See [trust boundaries](docs/architecture.md#trust-boundaries), [who can do what](docs/permissions.md), [known weaknesses](docs/research/security-review.md), [backups](docs/operations/backup-and-restore.md#back-up-the-instance) and [credential storage](docs/operations/storage.md#protect-store-credentials).

If credentials leak, [revoke access](docs/operations.md#manage-people-and-sessions) and replace them at the issuing provider.
