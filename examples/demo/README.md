# Try lifecontext locally

From the repository root, run this with Docker Compose.

```sh
docker compose -f examples/demo/compose.yaml up --build --wait
```

Open [http://127.0.0.1:8091](http://127.0.0.1:8091), click **Sign in with Demo** and choose a name. The first run downloads images and builds the app. Later starts reuse the build cache.

After opening a document, use the **Document actions and views** menu to find **History**, **Access** or **Links**.

| Start with | Compare in a private window |
| --- | --- |
| **Mom** can see the kitchen filter note and the October 1 insurance renewal. | **Dad** sees only the shared policy. |
| **Lee** can open **EXP-42 > History** to see why the old importer needs `id`. | **Harvey** can also open **Links** to see the private customer email. |

## Try a multilingual search

Search for `фильтр` (Russian for filter) as Mom. Open **Kitchen filter test** to see the English text. Try the same search as Dad before sharing. The [seed data](stories.sql) supplies the translation as a search alias. No encoder or external API is involved.

As Mom, open **Kitchen filter test > Access**. Under **People with access**, choose `demo_dad`, keep `read` and click **Add**. Repeat the search as Dad. He can now find the note through the same alias.

## Stop and reset

```sh
docker compose -f examples/demo/compose.yaml down
```

**Use fictional data only.** Anyone who can reach this demo can choose any sample account. The [stack](compose.yaml) binds the app and the local Dex sign-in page to `127.0.0.1` on ports 8091 and 5556. PostgreSQL runs inside Compose. Stopping the database erases the records. Run the first command again for a fresh copy.

For persistent data and your own identity provider, follow the [installation guide](../../docs/setup.md). To try the kitchen filter lookup with two assistants, use the [MCP walkthrough](../../docs/agent-setup.md#4-try-it-in-two-chats) on that installation.

## Database only

To run the same [stories](stories.sql) in a terminal without the console, use the PostgreSQL 18 server tools with `pg_trgm` and `unaccent`. Run as a regular user on Linux or macOS.

```sh
bash examples/demo/run.sh
```

With Nix, run `nix-shell -p postgresql_18 --run "bash examples/demo/run.sh"` instead. The [runner](run.sh) creates a temporary cluster, checks each story, prints a final `ROLLBACK`, then removes the cluster.
