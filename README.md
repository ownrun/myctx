# lifecontext

**One shared context server for the AI assistants you and your people use.**

`lifecontext` keeps your records and original files on one self-hosted server instead of scattered across AI chats. Agents connect over MCP, people use the web console, and PostgreSQL 18 row-level security enforces who -- and which client -- can read or write each row.

<!-- contents -->
**Contents** &nbsp; [1. One record, many clients](#1-one-record-many-clients) | [2. Three interfaces, one server](#2-three-interfaces-one-server) | [3. Try it](#3-try-it) | [4. How it works](#4-how-it-works) | [5. Documentation](#5-documentation)
<!-- /contents -->

![Every Monday, a new favorite AI assistant. The same shared context of notes, files, and receipts stays in the middle.](docs/assets/models.svg)

<a name="one-record-many-clients"></a>
<a name="try-it-in-two-chats"></a>

## 1. One record, many clients

1. **Upload.** Mom uploads `home-policy.pdf` in the web console and shares it with the **Household** circle.
2. **Structure.** Mom's terminal agent titles it **Home insurance 2026**, summarizes coverage, and sets `ends_on`.
3. **Ask.** Weeks later, in a different chat app, Dad asks what expires soon and gets the renewal date and PDF.
4. **Block.** Lee, outside **Household**, asks the same and gets nothing.

More: [record anatomy](docs/using.md#record-anatomy).

<a name="three-interfaces-one-server"></a>

## 2. Three interfaces, one server

| Interface | Use it to |
| --- | --- |
| **MCP clients** | Search, save, link, and share records and files on explicit tool calls |
| **Web console** | Browse records, review revision diffs, upload files, manage circles and access (no record text editor) |
| **`lifecontext` CLI** | Run the server, migrations, and diagnostics (operators only) |

<a name="try-it"></a>
<a name="run-the-demo"></a>

## 3. Try it

1. **Read-only preview:** switch between **Mom** and **Dad** in the [hosted preview](https://ykhrustalev.github.io/lifecontext/).
2. **Local demo** (Docker, web console only):
   ```sh
   git clone https://github.com/ykhrustalev/lifecontext.git
   cd lifecontext
   docker compose -f examples/demo/compose.yaml up --build --wait
   ```
   Open [http://127.0.0.1:8091](http://127.0.0.1:8091) and follow the [browser walkthrough](examples/demo/README.md#browser-demo).
3. **Self-host:** [install](docs/setup.md), then [connect an assistant](docs/agent-setup.md), or try MCP locally in the [Rauthy sandbox](examples/integrations/rauthy-external-as/README.md).

<a name="how-it-works"></a>

## 4. How it works

![Many agents and people sharing one lifecontext server through user RLS and client OAuth scope checks](docs/assets/shared-context.svg)

One Rust binary serves `/mcp`, the web console, and files in front of PostgreSQL 18. An external OIDC/OAuth 2.1 server handles sign-in; every request runs in a transaction bound to the user and effective scopes. Encrypted storage, OCR, connectors, and semantic search are opt-in. Review the [trust boundaries](docs/architecture.md#trust-boundaries) before storing sensitive data.

**What it is not:**

- **Not a sync drive:** files are fetched on demand.
- **Not a real-time editor:** writes use `expected_version` locking, not live merging.
- **Not an agent framework:** it is context any MCP client can share.

<a name="documentation"></a>

## 5. Documentation

[Docs map](docs/README.md), [Using](docs/using.md), [Sharing](docs/sharing.md), [Connect an assistant](docs/agent-setup.md), [Examples](examples/README.md), [Install](docs/setup.md), [Operations](docs/operations.md) ([search and OCR](docs/operations/search.md), [storage](docs/operations/storage.md), [backup](docs/operations/backup-and-restore.md)), [Architecture](docs/architecture.md), [Decisions](docs/decisions/), [Contributing](CONTRIBUTING.md), [Security](SECURITY.md), [Apache 2.0](LICENSE)
