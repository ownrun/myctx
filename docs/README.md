# Using lifecontext

[Connect an agent](agent-setup.md) and [try two chats](../README.md#try-it-in-two-chats) if you already have a server.

<!-- contents -->
**Contents** &nbsp; [1. Try it first](#1-try-it-first) | [2. Use your own data](#2-use-your-own-data) | [3. Run a server](#3-run-a-server) | [4. Develop and evaluate](#4-develop-and-evaluate)
<!-- /contents -->

<a name="try-it-first"></a>

## 1. Try it first

| I want to... | Start here |
| --- | --- |
| Run an agent against a local test server | [Rauthy sandbox](../examples/integrations/rauthy-external-as/README.md) |
| Search sample records in a browser | [Start the local demo](../README.md#run-the-demo), then [try a paraphrase](../examples/demo/README.md#try-semantic-search) |
| See how sharing changes results without installing anything | [Read-only preview](../examples/demo/README.md#read-only-preview) |

<a name="use-your-own-data"></a>

## 2. Use your own data

[Install a server](setup.md) or sign in to one you already use. Before connecting an assistant, review [what it can read](agent-setup.md#client-permissions).

- [Move a document from a cloud drive](../examples/demo/README.md#move-one-document-from-a-drive) or [import email and scans](operations.md#enable-imap-or-paperless-ngx).
- [Share one family document](architecture.md#household-records-and-direct-shares), [link project decisions](architecture.md#project-records-and-ticket-links) or [check what a new reader can see](architecture.md#what-new-members-can-see).
- [Find a file from chat](agent-setup.md#work-with-an-attachment) or [search an English note in another language](../examples/demo/README.md#try-a-multilingual-search).

<a name="run-a-server"></a>

## 3. Run a server

Use the [deployment examples](../examples/README.md) with the [installation guide](setup.md). Decide on [embeddings](setup.md#embeddings-and-semantic-search) and [S3 storage](setup.md#encrypted-s3-storage) before startup. After first sign-in, [check the service](operations.md#check-the-service) and [test your backups](operations.md#back-up-the-instance).

[Operations](operations.md) covers accounts, search, storage, recovery and upgrades. [Architecture](architecture.md) explains how requests, permissions and data flow through the server.

<a name="develop-and-evaluate"></a>

## 4. Develop and evaluate

[Contributing](../CONTRIBUTING.md) | [Design decisions](decisions/) | [Search measurements](research/search-quality.md) | [Report a vulnerability](../SECURITY.md)
