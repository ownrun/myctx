# lifecontext

**Switch AI assistants without starting over.**

Keep notes and files on your own server. Search from your browser or through MCP. PostgreSQL enforces the same sharing rules for both.

[Run the demo](#run-the-demo) | [Read-only preview](examples/demo/README.md#read-only-preview) | [Install](docs/setup.md) | [Moving from a cloud drive?](examples/demo/README.md#move-one-document-from-a-drive)

![Every Monday, a new favorite AI assistant. The same folder of receipts, notes and drafts stays in the middle.](docs/assets/models.svg)

## Try it in two chats

[Connect one or two assistants](docs/agent-setup.md) to the same lifecontext account.

**Chat 1.** Save a part number.

```text
Save a private note in lifecontext called "Kitchen filter test".
The kitchen sink uses a Blue Creek BC-42 cartridge.
Add фильтр as a search alias.
```

**Chat 2.** Open a fresh chat or switch assistants. Ask without copying the first conversation.

```text
Search lifecontext for my kitchen filter.
Which cartridge should I order? Cite the source note.
```

Expect **Blue Creek BC-42** from **Kitchen filter test**. Searching for `фильтр` (Russian for "filter") finds it too.

## Run the demo

Try the web console with Docker Compose. No AI account required. **Use fictional data only.** Anyone can choose any demo account.

```sh
git clone https://github.com/ykhrustalev/lifecontext.git
cd lifecontext
docker compose -f examples/demo/compose.yaml up --build --wait
```

Open the [local demo](http://127.0.0.1:8091), click **Continue to Dex (demo)** and choose **Dad**. [Search by meaning](examples/demo/README.md#try-semantic-search) for `when does our coverage expire`. Open **Home insurance** and [check the PDF](examples/demo/README.md#try-a-shared-pdf). Try the same search as **Lee**. The policy stays hidden. [Stop and reset](examples/demo/README.md#stop-and-reset).

## Everyday uses

**Invoices.** [Upload a scan](examples/demo/README.md#upload-and-retrieve-a-file) or [import a PDF from email](docs/operations.md#enable-imap-or-paperless-ngx). Enable [local OCR](docs/operations.md#index-pdf-text-and-scans) to find the page with an invoice number.

<details>
<summary><strong>Family</strong> &middot; Can grandparents see the pickup plan without seeing our insurance policy?</summary>

![Both parents own the policy. Grandparents can read the pickup plan. Each child chooses which notes to share.](docs/assets/family.svg)

Yes. [Share just the pickup plan](docs/architecture.md#household-records-and-direct-shares).

</details>

<details>
<summary><strong>Team</strong> &middot; Why does our CSV still have two ID columns?</summary>

![A ticket's history explains why the old ID column survived a rename. Only Harvey sees the linked email.](docs/assets/project.svg)

An older importer still needs `id`. [Read the decision history](examples/demo/README.md#trace-a-project-decision) without seeing the private customer email.

</details>

[Architecture](docs/architecture.md) | [Operations](docs/operations.md) | [Examples](examples/README.md) | [Contributing](CONTRIBUTING.md) | [Security](SECURITY.md) | [Apache 2.0](LICENSE)
