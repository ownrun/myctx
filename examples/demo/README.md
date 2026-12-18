# Browser demo and local previews

[Documentation map](../../docs/README.md) | [User guide](../../docs/using.md) | [Sharing and access](../../docs/sharing.md)

Web Console, sharing, PDFs, history, and semantic search as **Mom**, **Dad**, **Lee**, and **Harvey**.

> **Browser only:** Dex cannot register MCP clients; for MCP use the [Rauthy demo](../integrations/rauthy-external-as/README.md).

<!-- contents -->
**Contents**

- [1. Static preview](#1-static-preview)
- [2. Compose demo](#2-compose-demo)
  - [2.1 Semantic search](#21-semantic-search)
  - [2.2 Shared PDF](#22-shared-pdf)
  - [2.3 File upload](#23-file-upload)
  - [2.4 Decision trace](#24-decision-trace)
  - [2.5 Multilingual search](#25-multilingual-search)
  - [2.6 Reset](#26-reset)
- [3. SQL walkthrough](#3-sql-walkthrough)
<!-- /contents -->

<a name="read-only-preview"></a>

## 1. Static preview

Download [lifecontext-demo.html](https://github.com/ykhrustalev/lifecontext/releases/latest/download/lifecontext-demo.html) and open it in your browser. Once downloaded, it works offline without a lifecontext account.

1. In **Shared policy**, preview the PDF as **Dad** and find the renewal date. Switch to **Lee**. The same filter now returns no results.
2. In **One new reader**, compare **Mom**, **Dad** and **Dad after sharing**. Dad can find the note only after Mom shares it.

Each view comes from a [query run under that account](preview/snapshot.sql). The download contains all the fictional snapshots. Switching accounts and filtering run in your browser.

Rebuild (Docker, Python 3); never publish the writable Compose demo:

```sh
bash examples/demo/preview/render.sh > demo.html
```

<a name="browser-demo"></a>

## 2. Compose demo

You need Git and Docker Compose. Start from a fresh checkout, or run just the Compose command from the repository root. Stopping the database erases its records.

```sh
git clone https://github.com/ykhrustalev/lifecontext.git
cd lifecontext
docker compose -f examples/demo/compose.yaml up --build --wait
```

First run downloads a ~25 MB model (`all-MiniLM-L6-v2`). Open [http://127.0.0.1:8091](http://127.0.0.1:8091), click **Continue to Dex (demo)**, and pick from the [demo accounts](accounts.html). **Fictional data only:** anyone reaching localhost can pick any account. Compare accounts in private windows.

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

Only metadata is indexed; see [PDF text extraction and OCR](../../docs/operations/search.md#index-pdf-text-and-scans).

<a name="upload-and-retrieve-a-file"></a>

### 2.3 File upload

1. As **Dad**, save a fictional `receipt.txt` as `shop-receipt.txt` via **Files > Upload file > New private document**. **Mom** cannot see it.
2. Upload it again with **Attach to an existing document**, picking **Home insurance**.
3. As **Mom**, search **Files** for `receipt`: she reads **Home insurance**, so the attachment appears. **Document actions and views > Access** lists readers.

<a name="trace-a-project-decision"></a>

### 2.4 Decision trace

1. As **Lee**, open **EXP-42**, then **Document actions and views > History**.
2. Compare **Links** as **Lee** and **Harvey**: only Harvey sees the customer email linked as `evidence_for`.

<a name="try-a-multilingual-search"></a>

### 2.5 Multilingual search

1. As **Mom**, search `滤芯` ("filter cartridge"): **Kitchen filter test** matches a [seeded](stories.sql) search alias.
2. **Dad** finds nothing.
3. As **Mom**, open **Access**, add `demo_dad` with **read**, and repeat as **Dad**.

<a name="stop-and-reset"></a>

### 2.6 Reset

```sh
docker compose -f examples/demo/compose.yaml down
```

Restart for a fresh database.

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
