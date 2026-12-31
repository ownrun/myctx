# Publish a release

Submit the workspace version bump, lockfile and a nonempty `## vX.Y.Z` section in [the changelog](../../CHANGELOG.md) together. CI checks the release notes and validates the versioned MCP Registry metadata before merge. After merging, wait for [CI](../workflows/ci.yml) on `main`, then run [Release](../workflows/release.yml) on that commit from GitHub Actions. Release creates the tag. Public stable releases also run [Release to the MCP registry](../workflows/release-mcp-registry.yml). Prereleases skip the registry and leave `latest` unchanged.

[Package](../workflows/package.yml) builds the production Dockerfile natively and copies the Linux downloads out of the images. It starts each download once on an older Debian. [Tests](../../e2e/tests/) use the amd64 image over MCP and [upgrade the last release](../../e2e/tests/upgrade.rs) to it. It runs on `main`, and for pull requests that change the image, its tests or a migration. A pull request builds only the amd64 image, and does not scan it or rehearse the publishing. If several commits wait there, only the newest runs. The final CI summary identifies release bundles. If the current commit has no bundle or it expired, manually run CI on `main` first. Release uses the successful run's artifacts without rebuilding them.

Restrict the GitHub `release` environment to `main`. To retry, rerun the failed jobs. A retry replaces an unfinished draft, but never a published version.

After a release, set `LAST_RELEASE` in [the upgrade test](../../e2e/tests/upgrade.rs) to it.
