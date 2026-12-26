# Search, OCR, and semantic search

[Operations hub](../operations.md) | [Architecture](../architecture.md#search-and-version-history) | [Trust boundaries](../architecture.md#trust-boundaries)

<a name="choose-search-languages"></a>

## 1. Choose search languages

Stemming uses the instance's PostgreSQL text search configurations. List or replace them (custom synonym dictionaries included) as the [database owner](../operations.md#run-administration-commands):

```sh
myctx search-languages
myctx search-languages --set english,german
```

`--set` reindexes every document in one transaction.

If `SELECT context.search_norm('滤芯');` returns empty, the database locale (e.g. plain `C`) strips non-ASCII letters; restore into a Unicode-aware database.

<a name="add-multilingual-search-terms"></a>

## 2. Add multilingual search terms

Agents pass `search_aliases` to `save_document` ([workflow](../using.md#find-a-source), [research](../research/search-quality.md)). Aliases are unstemmed, so any language works.

- Never include vault secrets or private chat context; every reader can search aliases.
- A list replaces aliases; `[]` clears. Omitting keeps them on metadata-only edits and drops them on title or body changes.
- Sending only ID, `expected_version`, `reason`, and `search_aliases` leaves version and timestamp unchanged.

<a name="index-pdf-text-and-scans"></a>

## 3. Index PDF text and scans

The [worker](../operations.md) always reads text and JSON files that are stored unencrypted and not marked as secret. It reads the text files of encrypted stores and secret files only if you add the PDF service below, or turn on embeddings for the files.

PDFs are off by default. The [PDF worker](../../server/myctx/src/pdf.rs) sends every stored PDF to an isolated local [extractor](../../examples/integrations/pdf/extract.py) (embedded text plus Tesseract OCR; no ports, database credentials, or blob access).

Paperless imports can supply unpaginated OCR directly with the file reference. When a stored PDF is extracted, its numbered pages replace that fallback. Other formats remain searchable by filename and description.

Extracted text, including protected file text, is plaintext in `vault.file_pages`, even with encrypted blobs. Text that was saved before you encrypt a file or mark it as secret stays there ([trust boundary](../architecture.md#trust-boundaries)). Review [provider settings](../setup.md#embeddings-and-semantic-search) before enabling file embeddings.

Add `compose.pdf.yaml` to `COMPOSE_FILE` in `examples/integrations/docker/.env` (`COMPOSE_FILE=docker-compose.yml:compose.pdf.yaml`):

```sh
cd examples/integrations/docker
docker compose build pdf
docker compose up -d pdf worker
```

OCR languages: rebuild with the `OCR_PACKAGES` build argument (`tesseract-ocr-eng tesseract-ocr-deu`) and `OCR_LANGUAGES` (`eng+deu`). On systemd, bind the extractor to loopback and set `MYCTX_PDF_EXTRACTOR_URL=http://127.0.0.1:8092/extract`.

**Verify.** Upload [`examples/demo/home-policy.pdf`](../../examples/demo/home-policy.pdf) and search **Files** for `DEMO-1042`. Encrypted, damaged, oversized, or slow PDFs may yield no text.

**Purge.** Remove the overlay, disable file indexing and stop the workers. Run `TRUNCATE vault.file_pages;` as the database owner. This also clears page vectors and imported OCR. Paperless references without a local PDF cannot rebuild OCR automatically.

<a name="optional-semantic-search"></a>

## 4. Optional semantic search

For a new installation, follow [embeddings and semantic search](../setup.md#embeddings-and-semantic-search) through enrollment and verification. Review [trust boundaries](../architecture.md#trust-boundaries), [ranking](../architecture.md#semantic-search) and [ADR 0004](../decisions/0004-search-architecture.md) before changing what the encoder receives.

**What happens to your text**

1. **Saving.** A save queues the document in PostgreSQL. The [worker](../operations.md#background-jobs) cuts it into overlapping passages, sends them to the encoder and stores one vector per passage. Attachments and their pages follow the same path.
2. **Searching.** The encoder turns the query into one vector. PostgreSQL compares it with the stored vectors the caller may read and merges the result with keyword matches. A search makes at most one encoder request.
3. **When the encoder fails.** The search returns keyword results, and the server [logs the reason](#follow-the-logs). Indexing retries a failed document after a minute.

<a name="choose-one-provider"></a>

<a name="change-host"></a>

### 4.1 Change host

All hosts of BGE-M3 share the stored vectors, so nothing is indexed again. Replace the [provider settings](../setup.md#embeddings-and-semantic-search), then check the new host with the same settings:

```sh
myctx embeddings check
```

It sends fixed sentences, never your content, and reports the reply time and whether the vectors match the published model. Restart the service only if it passes. If it fails, restore the old settings.

<a name="manage-embedding-models"></a>

### 4.2 Change model

An installation with a single [provider](../setup.md#embeddings-and-semantic-search) can keep running without registration. Its profile is called `default`. Register it before switching models so existing vectors remain searchable during backfill.

**Prepare a second encoder.** Review the destination before sending enrolled content to it. Each maintained model consumes storage and shares the embedding budget. Use a new served model identifier when weights or preprocessing change, even if the vector width stays the same. Keep the old profile intact for rollback.

Follow the [profile example](../../examples/config/config.toml) for `green`. Use a comma-separated list of lowercase profile names, starting with a letter and containing only letters, digits and underscores. For each profile, replace the `MYCTX_` prefix in its provider settings with `MYCTX_PROFILE_GREEN_` or the corresponding uppercase name. Specify tokens and local trust separately for each. Use the same profile settings and server configuration for every service replica, `doctor` and the owner commands. Restart all replicas before registration. In Compose, pass the settings explicitly to the service and admin containers.

**Backfill and switch.** Run as the database owner with pgvector enabled.

```sh
myctx embeddings models add default
myctx embeddings models add green
myctx embeddings models status
```

The first command adopts the existing model as active. The second starts indexing. A deployment using only named profiles starts with an indexing model and keyword search until activation. Check pending sources, failed worker passes and vector bytes. Bytes exclude indexes and table overhead. Coverage counts each eligible source once, regardless of passage count. Protected sources count only for trusted local profiles when secrets are enabled. Moving to an ordinary encoder therefore removes protected semantic matches. Verify the intended coverage before switching.

```sh
myctx embeddings models activate green
```

Activation rejects missing sources. Test with a paraphrase. The former active model stays updated on standby. To roll back, run `myctx embeddings models activate default`. If an edit is pending, wait for indexing and retry. A missing or changed active profile leaves searches on keywords until the matching configuration returns.

**Adjust the cutoff.** Semantic search ignores matches beyond a cosine distance. Distances are not comparable between models, so check the cutoff that `myctx embeddings models list` shows before activating another one. Raise it if paraphrases find nothing. Lower it if unrelated documents appear. A change applies to the next search and does not re-encode anything.

```sh
myctx embeddings models cutoff green 0.6
```

**Finish the transition.** After the rollback window, retire the inactive model. Purging deletes its stored vectors permanently. Keep the registration so delayed workers cannot restore deleted vectors.

```sh
myctx embeddings models retire default
myctx embeddings models purge default --yes
```

Remove the retired provider settings from all services. You can register the same identity again to resume indexing. Use a new profile name for a different identity.

<a name="compose-with-semantic-search"></a>

### 4.3 Enable pgvector (Compose or systemd)

For a new database, follow the [Compose](../setup.md#compose-with-semantic-search) or [systemd](../setup.md#systemd-embeddings) installation steps.

**Existing Compose database.** [Back up and test a restore](backup-and-restore.md#back-up-the-instance). Test the [overlay](../../examples/integrations/docker/compose.embeddings.yaml) on the restored copy before changing the live database. Keep the existing volume. Initialization scripts run only for an empty database.

After [configuring the overlay and provider](../setup.md#compose-with-semantic-search), run these commands from `examples/integrations/docker` during maintenance.

```sh
docker compose stop myctx worker
docker compose up -d --wait postgres
docker compose exec -T postgres psql -U postgres -d context -v ON_ERROR_STOP=1 < enable-vector.sql
docker compose run --rm admin db migrate
docker compose up -d --wait --force-recreate myctx worker
```

For an existing systemd installation, stop myctx, [enable pgvector and configure the service](../setup.md#systemd-embeddings), then [run the owner migration and check](../setup.md#prepare-postgresql). [Make the unit of the worker again](../setup.md#systemd-worker), then start `myctx` and `myctx-worker`.

Run the migration even if the schema was already current when you enabled pgvector. It converts any existing embedding arrays to native vectors without contacting the encoder. Allow time and disk space for both table rewrites. Keep pgvector installed while the database contains native vectors, including when semantic search is disabled.

<a name="manage-enrollment"></a>

### 4.4 Manage enrollment

Nobody is enrolled by default. To cap the initial indexing work and subsequent queries, [set an embedding budget](quotas.md#set-limits) before enrollment.

The database owner can enroll users and circles without restarting the service.

```sh
myctx embeddings
myctx embeddings enable --user alice
myctx embeddings enable --circle family
# Withdraw later:
# myctx embeddings disable --user alice
```

`--all` covers current users and active circles only.

**Upgrading an existing installation.** Check coverage with `myctx embeddings`. Entries marked `notes only` keep their previous coverage even if you repeat `enable`. Review [what the encoder receives](../setup.md#enroll-and-verify) before extending those enrollments. Upgrade both a participating user and the circle for shared files. The following commands leave unenrolled accounts unchanged.

```sh
myctx embeddings upgrade --user alice
myctx embeddings upgrade --circle family
```

Indexing circle passages needs an enrolled writer of both circle and document; readers need live access. Direct grants on personal documents never expose another user's vectors.

Disabling keeps stored vectors. Purge with `psql -v space=<personal-space-or-circle-name>`:

```sql
DELETE FROM context.target_embeddings e
USING context.documents i
WHERE e.document_id = i.id AND i.space = :'space';
DELETE FROM context.document_embeddings e
USING context.documents i
WHERE e.document_id = i.id AND i.space = :'space';
```

<a name="check-indexing"></a>

### 4.5 Check indexing

A separate worker checks for changes every 15 seconds and for new files every 30 seconds. With `serve --with-worker`, changes to document text, filenames and secret field names wake it at once. Updating a secret value alone does not. When extraction saves new pages, it wakes the embedding job.

PostgreSQL queues changes in the same transaction as the write. Repeated edits to one document share a job per model profile. Workers poll the queue to catch changes from other instances and direct SQL writes. If a worker stops, its claim expires and another worker can retry. Membership changes revisit affected spaces and linked documents. A new profile can trigger a backfill across enrolled spaces.

Keep the extractor and protected input settings consistent across instances. When you change these settings with several servers, finish draining workers with the old settings so the new configuration can take over. A quota refusal delays the job and pauses that profile's worker. Check the document account and server budgets if indexing falls behind. A title match alone does not confirm that the encoder ran.

Vector counts per model:

```sql
SELECT model, count(DISTINCT document_id) AS documents, count(*) AS passages
FROM (
  SELECT model, document_id FROM context.document_embeddings
  UNION ALL
  SELECT model, document_id FROM context.target_embeddings
) indexed
GROUP BY model
ORDER BY model;
```

If a model is missing, check `SELECT to_regtype('public.vector');`, provider variables, enrollments, writer permissions, and [worker logs](#follow-the-logs). `doctor` does not call the encoder, but `myctx embeddings check` does. Test `fallback` with a paraphrase sharing no words or aliases with a document.

<a name="follow-the-logs"></a>

### 4.6 Follow the logs

These messages appear at the default level. They never contain query text, document text, vectors or keys.

| Message | Meaning |
| --- | --- |
| `embedding worker started` | In the log of the [worker](../operations.md#background-jobs). Names the profile, provider and model in use. If it is missing, nothing is indexed. |
| `semantic search failed, using keyword results` | `stage` tells where. `encoder` is the provider, `configuration` means the active model differs from the server's settings, and the others are database errors. |
| `embedding worker pass failed` | Indexing could not finish a document. `error` has the reason. |
| `indexing paused` | The [embedding budget](quotas.md) is used up, or the model was retired. Logged once until indexing resumes. |

An encoder error usually carries an HTTP status. 401 or 403 means a wrong key, 404 a wrong address or model, 429 too many requests or no credit, and 5xx a fault at the provider.

For more detail, add `myctx::embeddings=debug` to `RUST_LOG`. It logs every encoder request with its size and duration, and the document ID and passage count after each encoding. A search over its embedding budget appears only in the [timing event](#measure-search-latency), as `quota`.

<a name="measure-search-latency"></a>

## 5. Measure search latency

Add `myctx::search=debug` to the server's `RUST_LOG` filter and restart
the service. Run representative document searches and look for the
`document search` event. Restore the previous filter after sampling.
The event reports mode, success and durations in microseconds. It omits
query text, document IDs, results and encoder responses.

| Field | What it measures |
| --- | --- |
| `total_us` | Time inside document search, including fusion and previews. Client transport and response serialization are outside this interval. |
| `keyword_us` | Keyword transaction, including grants, ranking and reading matching files. |
| `access_us` | Initial document grant lookup inside keyword time. Returned only with keyword hits. |
| `readiness_us` | Checking the active model and whether the caller can search any indexed content. |
| `budget_us` | Reserving the query's encoding budget. |
| `encode_us` | Waiting for the encoder to turn this query into a vector. |
| `scoring_us` | Rechecking access and ranking eligible vectors in PostgreSQL. |
| `preview_us` | Fetching document snippets for the requested page. |

Hybrid searches run keyword and semantic work concurrently. Adding the
durations double counts overlapping work. Skipped stages have no duration.
Check `semantic` for the outcome when the semantic branch ran and `profile` for the model profile it used. For example,
`timeout` means the encoder missed its deadline and keyword results can
still succeed. Compare repeated runs with the same account, agent, filters
and page size. See [how search runs](../decisions/0006-search-execution.md).
