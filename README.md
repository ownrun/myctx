# lifecontext

**Switch AI assistants without starting over.**

Save a part number in one chat. Ask another assistant to find it next month and cite the note.

Lifecontext is a self-hosted web app and Model Context Protocol (MCP) server for notes and files. You choose what to save and share. PostgreSQL enforces [record permissions and client scopes](docs/sharing.md#two-locks) in every request.

| I want to... | Start here |
| --- | --- |
| See who can read a document | [Download the offline preview](https://github.com/ykhrustalev/lifecontext/releases/latest/download/lifecontext-demo.html) or [read the walkthrough](examples/demo/README.md#read-only-preview). |
| Try the web app | [Run the local browser demo](#run-the-demo) with Docker Compose and fictional accounts. |
| Try an AI assistant | [Connect to an existing server](docs/agent-setup.md) or [try MCP locally](examples/integrations/rauthy-external-as/README.md). |
| Keep my own files | [Install on Linux](docs/setup.md) with a domain and a sign-in provider, then [bring one document](docs/using.md#move-one-document-from-a-drive). |

<!-- contents -->
**Contents** &nbsp; [1. One record, many clients](#1-one-record-many-clients) | [2. Three interfaces, one server](#2-three-interfaces-one-server) | [3. Try it](#3-try-it) | [4. How it works](#4-how-it-works) | [5. Documentation](#5-documentation)
<!-- /contents -->

![Home insurance in the web console. The Access panel shows Mom and Dad as joint owners and the attached policy PDF.](docs/assets/console.svg)

<a name="one-record-many-clients"></a>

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

## 3. Try it

<a name="try-it-in-two-chats"></a>

**Try it in two chats.** [Check your connection and permissions](docs/agent-setup.md#check-the-connection) first. Save a fictional note and retrieve it in a fresh chat using the [two-chat prompts](docs/agent-setup.md#try-it-in-two-chats). With read access only, [find a document by title](docs/agent-setup.md#read-only-search).

<a name="run-the-demo"></a>

**Try the web app.** You need Git and Docker Compose. The first run builds the app and downloads a local search model. No AI account required. **Use fictional data only.** Anyone who can reach the demo can choose any account. Stopping the database erases the records.

```sh
git clone https://github.com/ykhrustalev/lifecontext.git
cd lifecontext
docker compose -f examples/demo/compose.yaml up --build --wait
```

1. Open the [local demo](http://127.0.0.1:8091), select **Continue to Dex (demo)** and choose **Dad**.
2. Press **Ctrl+K** or **Cmd+K**, search for `insurance` and open **Home insurance**. [Check the PDF](examples/demo/README.md#try-a-shared-pdf) for the October 1 renewal date.
3. In a private window, sign in as **Lee**. Repeat the search. Lee should see no policy.

Next, [search by meaning](examples/demo/README.md#try-semantic-search) or [share one private note](examples/demo/README.md#try-a-multilingual-search). [Stop and reset](examples/demo/README.md#stop-and-reset) when done.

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
