# Browser demo and local previews

Web Console, sharing, PDFs, history, and semantic search as **Mom**, **Dad**, **Lee**, and **Harvey**.

> **Browser only:** Dex cannot register MCP clients; for MCP use the [Rauthy demo](../integrations/rauthy-external-as/README.md).

<a name="read-only-preview"></a>

## 1. Static preview

Choose a [release](https://github.com/ownrun/myctx/releases) that includes `myctx-demo.html`, download the file and open it in your browser. It works offline without an account.

1. In **Shared policy**, preview the PDF as **Dad** and find the renewal date. Switch to **Lee**. The same filter now returns no results.
2. In **One new reader**, compare **Mom**, **Dad** and **Dad after sharing**. Dad can find the note only after Mom shares it.
3. In **Project history**, compare the current decision Lee can read with the earlier drafts Harvey can also open.
4. In **Sensitive document**, choose **For one day** and **Retry in chat**. End the approval, then compare **Unknown app**.

The chat simulates a read of a fictional document embedded in the download. Open the file with `#approval` to start there.

Each view comes from a [query run under that account](preview/snapshot.sql). The download contains all the fictional snapshots. Switching accounts and filtering run in your browser.

Rebuild (Docker Compose, Python 3); never publish the writable Compose demo:

```sh
bash examples/demo/preview/render.sh > demo.html
```

<a name="browser-demo"></a>

## 2. Compose demo

You need Git, a POSIX shell and Docker Compose. The demo runs the published image of the latest release, so use the files of the same release:

```sh
git clone https://github.com/ownrun/myctx.git
cd myctx
git checkout "$(git describe --tags --abbrev=0)"
./examples/demo/compose.sh up --wait
```

To try other code, [build an image](../../CONTRIBUTING.md#mcp-end-to-end) from it and set `MYCTX_IMAGE` to its name.

[The launcher](compose.sh) selects the AMD64 or ARM64 image for the Docker engine and respects `DOCKER_DEFAULT_PLATFORM` if set. Stopping the database erases its records.

The official [Hugging Face Text Embeddings Inference](https://github.com/huggingface/text-embeddings-inference) image downloads MiniLM on first startup. Docker keeps the model in a named volume for later runs. Searches run locally on the CPU.

Open [http://127.0.0.1:8091](http://127.0.0.1:8091), click **Continue to Dex (demo)**, and pick from the [demo accounts](accounts.html). **Fictional data only:** anyone reaching localhost can pick any account. Compare accounts in private windows.

As **Dad**, press **Ctrl+K** or **Cmd+K**, search for `insurance` and open **Home insurance**. Check the October 1 renewal date. As **Lee** in a private window, repeat the search. Lee should see no policy.

<a name="try-semantic-search"></a>

### 2.1 Semantic search

1. As **Dad**, search `when does our coverage expire`: **Home insurance** matches without containing those words.
2. Quoted, the exact phrase skips semantic fallback and misses.
3. **Lee** is outside **Household**, so PostgreSQL hides it.

If the first search misses, try `insurance` as Dad and retry the question after indexing finishes. The demo includes a local model that skips attachments. On your own installation, [semantic search](../../docs/operations/search.md#optional-semantic-search) is optional.

<a name="try-a-shared-pdf"></a>

### 2.2 Shared PDF

1. As **Dad**, filter **Files** by **PDFs**, search `policy`, and open [home-policy.pdf](home-policy.pdf).
2. Click **Home insurance** under the filename to compare renewal dates.
3. **Lee** finds neither.

PDFs are found by their name and description, see [searching inside files](../../docs/operations/search.md#index-pdf-text-and-scans).

![Anatomy of a Home insurance 2026 record showing its text, two attached files with their own access, Household access, and a supersedes link to Home insurance 2025](../../docs/assets/record-anatomy.svg)

<a name="upload-and-retrieve-a-file"></a>

### 2.3 File upload

1. As **Dad**, choose **Files > Upload file**, pick a fictional `receipt.txt` and upload it with **Attach to document** to **Home insurance**. Leave the space as it is.
2. As **Mom**, open **Home insurance**. She does not see the file, because [attaching gives no access](../../docs/sharing.md#files).
3. As **Dad**, open the file and share it with the circle of the document under **Shared circles**. Now **Mom** finds it in **Files**.

<a name="trace-a-project-decision"></a>

### 2.4 Decision trace

1. As **Lee**, open **EXP-42**. Lee joined Billing after the final edit and can read the current decision. Earlier drafts are hidden.
2. As **Harvey**, open **Version history** to trace the changes. Compare **Links** across both accounts. Only Harvey sees the customer email linked as `evidence_for`.

<a name="try-a-multilingual-search"></a>

### 2.5 Multilingual search

1. As **Mom**, search `滤芯` ("filter cartridge"): **Kitchen filter test** matches a [seeded](stories.sql) search alias.
2. **Dad** finds nothing.
3. As **Mom**, open **Access**, add `demo_dad` with **read**, and repeat as **Dad**.

### 2.6 Approve a read

**Home Wi-Fi** is a sensitive document, so an agent has to ask before it reads it. The [simulated agent](approval.sql) has asked already. Run it again from the repository root:

```sh
./examples/demo/compose.sh exec -T postgres \
  psql -X -1 -v ON_ERROR_STOP=1 -U postgres -d context -f /demo/approval.sql
```

It prints `pending` and no text. As **Dad**, open the question of `home-agent` in the console and allow it to read. Run the command again. It prints `approved` and the document. End the approval and it has to ask again.

<a name="stop-and-reset"></a>

### 2.7 Reset

```sh
./examples/demo/compose.sh down
```

Restart for a fresh database. Add `--volumes` to `down` to also delete the cached model.

<a name="database-only"></a>

## 3. SQL walkthrough

Runs the [SQL stories](stories.sql) on PostgreSQL 18 server tools with `pg_trgm` and `unaccent`, as a non-root user (`initdb` refuses root):

```sh
bash examples/demo/run.sh
```

With Nix:

```sh
nix-shell -p postgresql_18 --run "bash examples/demo/run.sh"
```

It checks every story in a temporary cluster, then removes it.
