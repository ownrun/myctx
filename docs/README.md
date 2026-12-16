# How lifecontext fits together

Ask an AI agent to save or find a document over MCP. Open the same document in the web console to check the source, see what changed and decide who can read it.

<!-- contents -->
**Contents** &nbsp; [1. Use lifecontext](#1-use-lifecontext) | [2. Run a server](#2-run-a-server) | [3. Understand the internals](#3-understand-the-internals)
<!-- /contents -->

![Agents and browsers sign in through an identity provider and use one lifecontext server. PostgreSQL handles permissions and search. Files live on disk or in encrypted S3. Imports, PDF text extraction and embeddings are optional.](assets/overview.svg)

<a name="using-lifecontext"></a>
<a name="try-it-first"></a>
<a name="1-try-it-first"></a>
<a name="use-your-own-data"></a>
<a name="2-use-your-own-data"></a>

## 1. Use lifecontext

**Have a server address?** [Connect an agent](agent-setup.md), then [save a note in one chat and find it in another](../README.md#try-it-in-two-chats). You can also sign in to that address in a browser.

**Just exploring?** [Choose a demo](../examples/README.md#choose-a-local-experiment) with fictional data.

The [user guide](using.md) walks through [finding a source](using.md#find-a-source), [working with files](using.md#files), [sharing a document](using.md#share) and [linking related documents](using.md#links).

<a name="run-a-server"></a>
<a name="3-run-a-server"></a>

## 2. Run a server

Start with [installation](setup.md). Connect an [identity provider](setup.md#register-the-oidc-client) for sign-in. The base installation uses PostgreSQL for notes, permissions and keyword search, and local disk for files.

| Optional feature | What to connect |
| --- | --- |
| Import messages and scans | [IMAP or Paperless-ngx](operations.md#enable-imap-or-paperless-ngx) |
| Search inside PDFs | [Local text extraction and OCR](operations.md#index-pdf-text-and-scans) |
| Find notes by meaning | [Embedding model and pgvector](setup.md#embeddings-and-semantic-search) |
| Store files in a bucket | [Encrypted S3 storage](setup.md#encrypted-s3-storage) |

After [first sign-in](setup.md#first-sign-in), [check the service](operations.md#check-the-service) and [test your backups](operations.md#back-up-the-instance). Use [operations](operations.md) for ongoing administration.

<a name="develop-and-evaluate"></a>
<a name="4-develop-and-evaluate"></a>

## 3. Understand the internals

[Architecture](architecture.md) | [Design decisions](decisions/) | [Search measurements](research/search-quality.md) | [Contributing](../CONTRIBUTING.md) | [Report a vulnerability](../SECURITY.md)
