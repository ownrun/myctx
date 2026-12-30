# Guide for coding agents

The rules are in [CONTRIBUTING.md](CONTRIBUTING.md), for people and agents alike. Before you start, read every part that matches your task.

| For this | Use this |
| --- | --- |
| Find where code belongs | [Layout](CONTRIBUTING.md#layout) and [`crates.toml`](crates.toml) |
| Change anything | [Rules for every change](CONTRIBUTING.md#rules-for-every-change) |
| Change Rust | [Rules for Rust](CONTRIBUTING.md#rules-for-rust) |
| Change SQL, or who may see or do what | [Rules for SQL and access](CONTRIBUTING.md#rules-for-sql-and-access) and [permissions](docs/permissions.md) |
| Change a route or a page of the console | [Rules for HTTP](CONTRIBUTING.md#rules-for-http) and [the list of actions](docs/actions.md) |
| Change an MCP tool | [Rules for MCP tools](CONTRIBUTING.md#rules-for-mcp-tools) and [the list of actions](docs/actions.md) |
| Write docs | [Rules for docs](CONTRIBUTING.md#rules-for-docs) |
| Change the structure, or something that was decided | [Decisions](docs/decisions/) and [how to propose a design](CONTRIBUTING.md#propose-a-design) |
| Build and test | [The checks that match your change](CONTRIBUTING.md#build-and-test) |
| Review a change, also your own before each pull request | [Review the change](CONTRIBUTING.md#review-the-change) |
| Open an issue | [Issue template](.github/ISSUE_TEMPLATE.md) |
| Open a pull request | [Send the change](CONTRIBUTING.md#send-the-change) |
| Publish a release | [Publish a release](CONTRIBUTING.md#7-publish-a-release) |

Always:

- This repository is public. Never put personal data or secrets into code, commits, issues or pull requests.
- Claim only checks that really ran.
- If a rule or a decision is in your way, say so. Do not work around it.
