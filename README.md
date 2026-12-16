# lifecontext

A self-hosted archive for files and notes. Search it in a browser or [save a note with one AI assistant and find it with another](docs/agent-setup.md#4-try-it-in-two-chats). PostgreSQL enforces record permissions for both the web console and MCP clients.

[Read-only demo](examples/demo/README.md#read-only-preview) | [Install](docs/setup.md) | [Connect an assistant](docs/agent-setup.md) | [Moving from a cloud drive?](examples/demo/README.md#move-one-document-from-a-drive)

## Run the demo

Use fictional data only. Anyone who can reach the demo can choose any sample account.

```sh
git clone https://github.com/ykhrustalev/lifecontext.git
cd lifecontext
docker compose -f examples/demo/compose.yaml up --build --wait
```

Open the [local demo](http://127.0.0.1:8091), click **Continue to Dex (demo)** and choose **Dad**. [Search by meaning](examples/demo/README.md#try-semantic-search) for `when does our coverage expire` and [open the PDF](examples/demo/README.md#try-a-shared-pdf). Try the same search as **Lee**. [Stop and reset](examples/demo/README.md#stop-and-reset).

[Architecture](docs/architecture.md) | [Operations](docs/operations.md) | [Examples](examples/README.md) | [Contributing](CONTRIBUTING.md) | [Security](SECURITY.md) | [Apache 2.0](LICENSE)
