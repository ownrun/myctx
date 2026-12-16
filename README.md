# lifecontext

**Tell one agent. Ask another.**

lifecontext is a self-hosted **MCP server**. Your AI agents save notes, organize files and find answers to everyday questions. Use the web console to check sources, review changes and control access.

[Connect an agent](docs/agent-setup.md) | [Install](docs/setup.md) | [Component map](docs/README.md) | [User guide](docs/using.md)

<!-- contents -->
**Contents** &nbsp; [1. Try it in two chats](#1-try-it-in-two-chats) | [2. Run the demo](#2-run-the-demo) | [3. Everyday uses](#3-everyday-uses)
<!-- /contents -->

![Every Monday, a new favorite AI assistant. The same folder of receipts, notes and drafts stays in the middle.](docs/assets/models.svg)

![An agent saves a note via MCP. A different agent turns a question into a search, reads the permitted note and cites it.](docs/assets/agent-flow.svg)

<a name="try-it-in-two-chats"></a>

## 1. Try it in two chats

Use the same lifecontext account in both chats. No server yet? [Try the local MCP sandbox](examples/integrations/rauthy-external-as/README.md) with a local client.

**Agent A** turns a message into a searchable note.

```text
Our kitchen sink uses a Blue Creek BC-42 cartridge.
Save this privately in lifecontext as "Kitchen filter test".
Add 滤芯 (filter cartridge) as a Chinese search alias.
```

**Agent B** searches from a fresh chat, without seeing the first conversation.

```text
Which cartridge should I order for the kitchen sink?
Search lifecontext and cite the source note.
```

You should get **Blue Creek BC-42** from **Kitchen filter test**.

Try the same lookup in Chinese using the alias for "filter cartridge".

> 在 lifecontext 中搜索 "滤芯"&#12290;我该买哪款滤芯&#65311;请注明来源&#12290;

<a name="run-the-demo"></a>

## 2. Run the demo

Try the web console with Docker Compose. The demo enables semantic search with a local model. No AI account required. **Use fictional data only.** Anyone can choose any demo account.

```sh
git clone https://github.com/ykhrustalev/lifecontext.git
cd lifecontext
docker compose -f examples/demo/compose.yaml up --build --wait
```

Open the [local demo](http://127.0.0.1:8091), click **Continue to Dex (demo)** and choose **Dad**. [Search by meaning](examples/demo/README.md#try-semantic-search) for `when does our coverage expire`. Open **Home insurance** and [check the PDF](examples/demo/README.md#try-a-shared-pdf). Try the same search as **Lee**. The policy stays hidden. [Stop and reset](examples/demo/README.md#stop-and-reset).

<a name="everyday-uses"></a>

## 3. Everyday uses

**Invoices.** [Import a PDF from email](docs/using.md#import). With [local OCR](docs/operations.md#index-pdf-text-and-scans) enabled, [ask your agent](docs/agent-setup.md#work-with-an-attachment) to find the invoice number and cite the page.

<details>
<summary><strong>Family</strong> &middot; Can grandparents see the pickup plan without seeing our insurance policy?</summary>

![Both parents own the policy. Grandparents can read the pickup plan. Each child chooses which notes to share.](docs/assets/family.svg)

Yes. [Share just the pickup plan](docs/using.md#household-records-and-direct-shares).

</details>

<details>
<summary><strong>Team</strong> &middot; Why does our CSV still have two ID columns?</summary>

![A ticket's history explains why the old ID column survived a rename. Only Harvey sees the linked email.](docs/assets/project.svg)

An older importer still needs `id`. [Share the decision](docs/using.md#links) without exposing the private customer email.

</details>

[Moving from a cloud drive?](docs/using.md#move-one-document-from-a-drive) | [Architecture](docs/architecture.md) | [Examples](examples/README.md) | [Contributing](CONTRIBUTING.md) | [Security](SECURITY.md) | [Apache 2.0](LICENSE)
