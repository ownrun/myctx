# Security Policy

## Supported Versions

Security fixes are released on `main` and shipped in the latest `vYYYY.MM.N` release. Older releases are not backported.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Report issues privately using [GitHub Security Advisories](https://github.com/ykhrustalev/lifecontext/security/advisories/new). Include:

- Affected version or commit SHA
- Clear reproduction steps or proof of concept
- Expected impact (for example RLS bypass, auth/OIDC flaw, secret exposure, or credential handling)

Reports are reviewed on a best-effort basis; you can expect an initial acknowledgement within a few days. There is no paid bug bounty program.

## Verification & Supply Chain

- Release binaries ship with SHA-256 checksums (`SHA256SUMS`) and GitHub SLSA build provenance attestations (`gh attestation verify`).
- Dependencies are checked in CI via `deny.toml` (`cargo-deny` licenses, crates.io-only sources, and RustSec advisories) and weekly Dependabot updates.
- See [docs/architecture.md](docs/architecture.md) for the 4-role PostgreSQL RLS and vault isolation model.
