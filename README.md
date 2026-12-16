# lifecontext

![Every Monday Professor Fortran switches AI assistants. GPT, Claude, Gemini and Grok orbit a smiling folder stuffed with receipts and drafts named FINAL and FINAL_final. DeepSeek and Kimi watch from the corner.](docs/assets/models.svg)

Store and share notes and documents on your own server. Search them in the web console or from an AI assistant via MCP.

```sh
docker compose -f examples/demo/compose.yaml up --build --wait
```

Open the [local demo](http://127.0.0.1:8091), click **Sign in with Demo** and choose a fictional account. [Try multilingual search and sharing](examples/demo/README.md#try-a-multilingual-search) or [reset the demo](examples/demo/README.md#stop-and-reset).

[Install](docs/setup.md) | [Connect an AI assistant](docs/agent-setup.md) | [Try it in two chats](docs/agent-setup.md#4-try-it-in-two-chats)

## Family

> Can Dad open the insurance PDF Mom saved?

![Mom and Dad co-own the insurance. The children share individual lists and an essay. The grandparents can read the pickup plan. Locks mark private notes.](docs/assets/family.svg)

Yes. They co-own the policy in their [Household circle](docs/architecture.md#household-records-and-direct-shares) and both have [vault access](docs/architecture.md#vault-access-and-attachments). Mom keeps her Social Security number on a separate, private record.

## Colleagues

> Why do we still export both `id` and `invoice_id`?

![Harvey proposes renaming a column. Gilbert flags a dependency. They keep both columns until EXP-57 ships. Only Harvey sees the linked customer email.](docs/assets/project.svg)

An older importer still needs `id`. Each edit adds a version to [EXP-42's history](docs/architecture.md#search-and-version-history), so the team can trace the decision. Only Harvey can see the [linked customer email](docs/architecture.md#project-records-and-ticket-links).

## Documentation

[Architecture](docs/architecture.md) | [Client permissions](docs/agent-setup.md#client-permissions) | [Operations](docs/operations.md) | [Examples](examples/README.md)

[Decisions](docs/decisions/) | [Research](docs/research/) | [Contributing](CONTRIBUTING.md) | [Security](SECURITY.md) | [Apache 2.0](LICENSE)
