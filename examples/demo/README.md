# Try lifecontext locally

[Start the local demo](../../README.md#run-the-demo). If you already have a checkout, run just the Compose command from its root. The first run downloads images and builds the app. Later starts reuse the build cache.

Choose **Continue to Dex (demo)**. Lifecontext redirects you to Dex, the local identity provider. Its [demo sign-in helper](accounts.html) replaces the password form with four sample accounts. Choose one and Dex sends you back to lifecontext.

**Use fictional data only.** Anyone who can reach this demo can use any account. Stopping the database erases the records.

## Read-only preview

Open the [hosted preview](https://ykhrustalev.github.io/lifecontext/) when GitHub Pages is enabled, or download `lifecontext-demo.html` from a [release](https://github.com/ykhrustalev/lifecontext/releases) that includes it. Open the HTML file in your browser. No server, account or installation is needed.

Try **One new reader**. Switch from Mom to Dad and then to Dad after sharing. Each view comes from a [query run under that account](preview/snapshot.sql) in a disposable database. Everyone who downloads the page has all of these fictional snapshots. Changing the view or filtering the sample records runs entirely in the browser.

To rebuild it from a checkout with Docker and Python 3, run `bash examples/demo/preview/render.sh > demo.html` from the repository root. The [Pages workflow](../../.github/workflows/demo.yml) publishes just that static page from a public repository. Never publish the writable Compose demo.

## Try semantic search

1. As **Dad**, search for `when does our coverage expire`. Open **Home insurance** to see the October 1 renewal date. None of the search words appear in the title or note.
2. Try `"when does our coverage expire"` with the quotes. This asks for the exact phrase, so the result disappears.
3. As **Lee** in a private window, repeat the first search. Lee is outside the household and cannot find the policy.

The first build downloads [all-MiniLM-L6-v2](https://huggingface.co/second-state/All-MiniLM-L6-v2-Embedding-GGUF) (25 MB). At startup, lifecontext indexes private and shared notes for the demo accounts. If a keyword search finds nothing, [pgvector ranks similar notes](../../docs/architecture.md#semantic-search). The model runs locally and never reads attachments.

## Try a shared PDF

1. As **Dad**, open **Files** in the sidebar. Choose **PDFs** and search for `policy`. Preview [home-policy.pdf](home-policy.pdf) or choose **Download**. The file list searches filenames, descriptions and document titles.
2. Click **Home insurance** under the filename and compare the renewal date in the note with the PDF.
3. Open the [demo](http://127.0.0.1:8091) in a private window as **Lee**. Lee is outside the household and cannot find the record or download the PDF.

The default demo searches metadata. To find `1042` inside the PDF on your own installation, enable [PDF text and OCR](../../docs/operations.md#index-pdf-text-and-scans).

## Upload and retrieve a file

Save a fictional sentence in a local file named `receipt.txt`. As **Dad**, open **Files > Upload file**. Under **New private document**, click **Choose file** and select the receipt. Rename it to `shop-receipt.txt` and click **Save privately**. Find it in **Files**, download it and check that Mom cannot find it.

Now upload a second copy. As Dad, choose **Files > Upload file**, select **Home insurance** under **Attach to an existing document**, then choose **Attach file**. This adds a file to the existing record. Everyone with access to its attachments can read the new file.

Sign in as **Mom** in another window. In **Files**, filter by **Text** and search for `receipt`. Preview the sentence and download a copy. Open the parent document to check **Document actions and views > Access**. External references without a stored copy show **Reference only**.

## Move one document from a drive

You can use lifecontext in place of Google Drive, Microsoft OneDrive, Dropbox or Box to store, search and share documents. Keep your drive for desktop sync, mounted folders or live editing. Folders, permissions, shared links and file versions do not migrate automatically.

On a [persistent installation](../../docs/setup.md), download a copy from your drive or export a cloud document as a PDF. Use the private upload above. Choose a filename suitable for a document title. Check **Access** before sharing. Follow the [household example](../../docs/architecture.md#household-records-and-direct-shares) for joint ownership and renewals.

Verify the download from a recipient's account and check that an unrelated account cannot open it. Keep the source copy until you have tested a [backup and restore](../../docs/operations.md#back-up-the-instance). Record history tracks edits to the note. Keep any file versions you need separately.

## Trace a project decision

As **Lee**, open **EXP-42** and choose **History** in **Document actions and views**. Find the reason the old importer needs `id`. Check **Links**, then compare with **Harvey** in a private window. Only Harvey can see the linked customer email.

## Try a multilingual search

Search for `фильтр` (Russian for filter) as Mom. Open **Kitchen filter test** to see the English text. Try the same search as Dad before sharing. The [seed data](stories.sql) supplies the translation as a search alias. The alias matches before the model is needed.

As Mom, open **Kitchen filter test > Access**. Under **People with access**, choose `demo_dad`, keep `read` and click **Add**. Repeat the search as Dad. He can now find the note through the same alias.

## Stop and reset

```sh
docker compose -f examples/demo/compose.yaml down
```

The [stack](compose.yaml) binds the app and local sign-in page to loopback. Run the Compose start command again for a fresh copy.

For persistent data, follow the [installation guide](../../docs/setup.md). For Pi, use the [Rauthy example](../integrations/rauthy-external-as/README.md#2-connect-a-client). The browser demo uses Dex, which cannot register Pi automatically.

## Database only

To run the [keyword and sharing examples](stories.sql) without the console or vector search, use the PostgreSQL 18 server tools with `pg_trgm` and `unaccent`. Run as a regular user on Linux or macOS.

```sh
bash examples/demo/run.sh
```

With Nix, run `nix-shell -p postgresql_18 --run "bash examples/demo/run.sh"` instead. The [runner](run.sh) creates a temporary cluster, checks each story, prints a final `ROLLBACK`, then removes the cluster.
