# lifecontext

Keep documents and the notes that explain them on your own server. Share a record with your family or team. Pick up where you left off in another [AI assistant](docs/agent-setup.md) using the same account and record permissions.

[Explore the read-only demo](examples/demo/README.md#read-only-preview) | [Run it locally](#run-the-demo) | [Install](docs/setup.md)

## Can it replace a cloud drive?

For a shared archive of policies, receipts or project documents, lifecontext can replace the part of Google Drive, Microsoft OneDrive, Dropbox or Box you use to file, find and share copies. Each file belongs to a record. Give it a searchable note, share it with a person or a group, and link it to the document it replaces.

Keep your drive for desktop folder sync, mounted drives or live Office editing. There is no automatic migration of folders, permissions, shared links or file versions. [Try one document first](examples/demo/README.md#try-a-shared-pdf).

## Run the demo

With Git and Docker Compose installed, run the following commands. Use fictional data only. Anyone who can reach the demo can sign in as any sample user.

```sh
git clone https://github.com/ykhrustalev/lifecontext.git
cd lifecontext
docker compose -f examples/demo/compose.yaml up --build --wait
```

Open the [local demo](http://127.0.0.1:8091), click **Sign in with Demo** and choose **Dad**. [Find the shared policy](examples/demo/README.md#try-a-shared-pdf), [upload a file](examples/demo/README.md#upload-and-retrieve-a-file), [try multilingual search](examples/demo/README.md#try-a-multilingual-search) or [reset the demo](examples/demo/README.md#stop-and-reset).

## Family

> Can Dad open the insurance PDF Mom saved?

![Mom and Dad co-own the insurance. The children share individual lists and an essay. The grandparents can read the pickup plan. Locks mark private notes.](docs/assets/family.svg)

Yes. They co-own the policy in their [Household circle](docs/architecture.md#household-records-and-direct-shares) and both have [vault access](docs/architecture.md#vault-access-and-attachments). In the demo, Mom's kitchen filter note stays private until she shares it.

## Colleagues

> Why do we still export both `id` and `invoice_id`?

![Harvey proposes renaming a column. Gilbert flags a dependency. They keep both columns until EXP-57 ships. Only Harvey sees the linked customer email.](docs/assets/project.svg)

An older importer still needs `id`. Each edit adds a version to [EXP-42's history](docs/architecture.md#search-and-version-history), so the team can trace the decision. Only Harvey can see the [linked customer email](docs/architecture.md#project-records-and-ticket-links).

## Switch assistants

![Every Monday Professor Fortran switches AI assistants. GPT, Claude, Gemini and Grok orbit a smiling folder stuffed with receipts and drafts named FINAL and FINAL_final. DeepSeek and Kimi watch from the corner.](docs/assets/models.svg)

[Save a note in one chat and retrieve it in another](docs/agent-setup.md#4-try-it-in-two-chats).

## Documentation

[Architecture](docs/architecture.md) | [Client permissions](docs/agent-setup.md#client-permissions) | [Operations](docs/operations.md) | [Examples](examples/README.md)

[Decisions](docs/decisions/) | [Research](docs/research/) | [Contributing](CONTRIBUTING.md) | [Security](SECURITY.md) | [Apache 2.0](LICENSE)
