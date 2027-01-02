# Search, OCR, and semantic search

[Operations hub](../operations.md) | [Architecture](../architecture.md#search-and-version-history) | [Trust boundaries](../architecture.md#trust-boundaries)

<a name="choose-search-languages"></a>

## 1. Choose search languages

Stemming uses the instance's PostgreSQL text search configurations. List or replace them (custom synonym dictionaries included) as the [database owner](../operations.md#run-administration-commands):

```sh
myctx search-languages
myctx search-languages --set english,german
```

`--set` reindexes everything in one transaction.

If `SELECT context.search_norm('滤芯');` returns empty, the database locale (e.g. plain `C`) strips non-ASCII letters; restore into a Unicode-aware database.

<a name="add-multilingual-search-terms"></a>

## 2. Add multilingual search terms

Agents pass `search_aliases` to `save_record` ([workflow](../using.md#find-a-source), [research](../research/search-quality.md)). Aliases are unstemmed, so any language works.

- Never include passwords or private chat context; every reader can search aliases. A [sensitive](../sharing.md#sensitive) document has none, and loses them when it is marked.
- A list replaces aliases; `[]` clears. Omitting keeps them, also when the title or text changes, so an old word can still find the record.
- Sending only ID, `expected_revision`, `reason`, and `search_aliases` leaves revision and timestamp unchanged.

<a name="index-pdf-text-and-scans"></a>

## 3. Search inside files

| File | Found by its contents |
| --- | --- |
| Text, JSON, XML and YAML, stored unencrypted and not [sensitive](../sharing.md#sensitive) | Always |
| Text, JSON, XML and YAML in an encrypted store | Only with [embeddings](#optional-semantic-search) for files |
| Everything sensitive | Never |
| PDFs and scans | Only if [Paperless-ngx](../using.md#import) supplied their text, or the former PDF service saved it |

Every file is a search result of its own and can be found by its name and description. A document is not found by the text of its files. A sensitive file or note is found only by its title, tags and prefix, also in the console. An assistant does not find files it may not read by their contents or description. Embeddings do not read PDFs. They work with the text that is already saved.

The worker reads files of up to 2 MiB and saves their text in `context.record_pages`. It is plaintext there, also for files in an encrypted store. Text that was saved before you encrypt a file stays there ([trust boundary](../architecture.md#trust-boundaries)). The text stays when you archive or replace the file. A search finds that of an archived file only with the filter for archived ones, and never that of a replaced version. When you mark a file as sensitive, its text is deleted, also that of its earlier versions. If you make it ordinary again, the worker reads the text files again as in the table above, but the text of PDFs and scans does not come back. Review [provider settings](../server-installation.md#embeddings-and-semantic-search) before enabling file embeddings.

**Purge.** Stop the workers and run `TRUNCATE context.record_pages;` as the database owner. This also clears page vectors. When the worker starts, it saves the text of the text files again, but not of archived files, and of files in an encrypted store only with embeddings for files. **The text of PDFs and scans is lost for good,** also that of archived files and earlier versions, because the worker cannot read them.

<a name="optional-semantic-search"></a>

## 4. Optional semantic search

For a new installation, follow [embeddings and semantic search](../server-installation.md#embeddings-and-semantic-search) through enrollment and verification. Review [trust boundaries](../architecture.md#trust-boundaries), [ranking](../architecture.md#semantic-search) and [ADR 0004](../decisions/0004-search-architecture.md) before changing what the encoder receives.

**What happens to your text**

1. **Saving.** A save prepares search by words itself and puts one job in a queue in PostgreSQL. It never waits for the encoder.
2. **Indexing.** The [worker](../operations.md#background-jobs) takes the job, cuts the text into overlapping passages, sends them to the encoder and stores one vector per passage. It does a long text in steps, and saves each step. So the start of a long text is found by meaning before its end, and other documents are not held up. Files and their pages follow the same path.
3. **Searching.** The encoder turns the query into one vector. PostgreSQL compares it with the stored vectors the caller may read and merges the result with keyword matches. A search makes at most one encoder request.
4. **When the encoder fails.** The search returns keyword results, and the server [logs the reason](#follow-the-logs). Indexing retries a failed document after a minute, from the last saved step. If the encoder [refuses a text](#follow-the-logs), that document waits a day, and the others go on.

[Architecture](../architecture.md#save-and-worker) shows which work belongs to the save and which to the worker.

<a name="choose-one-provider"></a>

<a name="change-host"></a>

### 4.1 Change host

All hosts of BGE-M3 share the stored vectors, so nothing is indexed again. Replace the [provider settings](../server-installation.md#embeddings-and-semantic-search), then check the new host. The command needs [the same `config.toml`](#give-the-settings-to-owner-commands):

```sh
myctx embeddings check
```

It sends fixed sentences, never your content, and reports the reply time and whether the vectors match the published model. Restart the service only if it passes. If it fails, restore the old settings.

<a name="manage-embedding-models"></a>

### 4.2 Change model

An installation with a single [provider](../server-installation.md#embeddings-and-semantic-search) can keep running without registration. Its profile is called `default`. Register it before switching models so existing vectors remain searchable during backfill.

**Prepare a second encoder.** Review the destination before sending enrolled content to it. Each maintained model consumes storage and shares the embedding budget. Use a new served model identifier when weights or preprocessing change, even if the vector width stays the same. Keep the old profile intact for rollback.

Follow the [profile example](../../self-hosting/config.toml) for `green`. A name has lowercase letters, digits and underscores, and starts with a letter. Each profile has its own token and its own `trusted_local`. Use the same `config.toml` for every service replica, `doctor` and the owner commands. Restart all replicas before registration.

<a name="give-the-settings-to-owner-commands"></a>

**`check`, `models add` and `models activate` read `[embeddings]` from `config.toml`.** The database owner cannot read that file, so pass it on:

```sh
# Docker Compose, from self-hosting/docker
docker compose run --rm -v ./config.toml:/etc/myctx/config.toml:ro admin embeddings models add default

# Host
sudo sh -c 'MYCTX_CONFIG_TOML=$(cat /etc/myctx/config.toml) \
  MYCTX_DATABASE_URL="postgresql:///context?host=/run/postgresql" \
  runuser -u myctx_owner -- /usr/local/bin/myctx embeddings models add default'
```

**Backfill and switch.** Run as the database owner with pgvector enabled.

```sh
myctx embeddings models add default
myctx embeddings models add green
myctx embeddings models status
```

The first command adopts the existing model as active. The second starts indexing. A deployment using only named profiles starts with an indexing model and keyword search until activation. Check pending sources, failed worker passes and vector bytes. Bytes exclude indexes and table overhead. Coverage counts each eligible source once, regardless of passage count. A long text counts when it has vectors to its end. Sensitive records do not count, because no model gets them. Verify the intended coverage before switching.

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

Remove the retired profile from `config.toml`. You can register the same identity again to resume indexing. Use a new profile name for a different identity.

<a name="compose-with-semantic-search"></a>

### 4.3 Enable pgvector (Compose or systemd)

For a new database, follow the [Compose](../server-installation.md#compose-with-semantic-search) or [systemd](../server-installation.md#systemd-embeddings) installation steps.

**Existing Compose database.** [Back up and test a restore](backup-and-restore.md#back-up-the-instance). Test the [overlay](../../self-hosting/docker/compose.embeddings.yaml) on the restored copy before changing the live database. Keep the existing volume. Initialization scripts run only for an empty database.

After [setting the overlay and the provider](../server-installation.md#compose-with-semantic-search), run these commands from `self-hosting/docker` during maintenance.

```sh
docker compose stop myctx worker
docker compose up -d --wait postgres
docker compose exec -T postgres psql -U postgres -d context -v ON_ERROR_STOP=1 < enable-vector.sql
docker compose run --rm admin db migrate
docker compose up -d --wait --force-recreate myctx worker
```

For an existing systemd installation, stop myctx, [enable pgvector and configure the service](../server-installation.md#systemd-embeddings), then [run the owner migration and check](../server-installation.md#prepare-postgresql). [Make the unit of the worker again](../server-installation.md#systemd-worker), then start `myctx` and `myctx-worker`.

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

**Upgrading an existing installation.** Check coverage with `myctx embeddings`. Entries marked `notes only` keep their previous coverage even if you repeat `enable`. Review [what the encoder receives](../server-installation.md#enroll-and-verify) before extending those enrollments. Upgrade both a participating user and the circle for shared files. The following commands leave unenrolled accounts unchanged.

```sh
myctx embeddings upgrade --user alice
myctx embeddings upgrade --circle family
```

Indexing circle passages needs an enrolled writer of both circle and document; readers need live access. Direct grants on personal documents never expose another user's vectors.

Disabling keeps stored vectors. Purge with `psql -v space=<personal-space-or-circle-name>`:

```sql
DELETE FROM context.record_chunks c
USING context.records r
WHERE c.record_id = r.id AND r.space = :'space';
```

<a name="check-indexing"></a>

### 4.5 Check indexing

A worker that has nothing to do [looks for new work by itself](../decisions/0007-stateless-server.md#23-how-does-indexing-recover).

PostgreSQL queues changes in the same transaction as the write, for vectors and for the text of files. Repeated edits to one document or file share a job, for vectors one per model profile. If a worker stops, its claim expires and another worker goes on from the last saved step. Membership changes revisit affected spaces and linked documents. A new profile can trigger a backfill across enrolled spaces.

Keep the provider settings, also whether an encoder is local, consistent across instances. When you change these settings with several servers, finish draining workers with the old settings so the new configuration can take over. A quota refusal delays the job and pauses that profile's worker. Check the document account and server budgets if indexing falls behind. A title match alone does not confirm that the encoder ran.

Vector counts per model:

```sql
SELECT model, count(DISTINCT record_id) AS records, count(*) AS passages
FROM context.record_chunks
GROUP BY model
ORDER BY model;
```

What waits in the queue. A row with a claim is being worked on, or its worker stopped before the time in `ready_at`:

```sql
SELECT profile, count(*) AS waiting, count(lease) AS claimed, min(ready_at) AS next
FROM context.embedding_work
GROUP BY profile;
```

The text files that wait to be read. If its time is up to a day away, the worker could not read the file, or nobody may have it read now:

```sql
SELECT count(*) AS waiting, count(lease) AS claimed, min(ready_at) AS next
FROM context.file_text_work;
```

If a model is missing, check `SELECT to_regtype('public.vector');`, `[embeddings]` in `config.toml`, enrollments, writer permissions, and [worker logs](#follow-the-logs). `doctor` does not call the encoder, but `myctx embeddings check` does. Test `fallback` with a paraphrase sharing no words or aliases with a document.

<a name="follow-the-logs"></a>

### 4.6 Follow the logs

These messages appear at the default level. They never contain query text, document text, vectors or keys.

| Message | Meaning |
| --- | --- |
| `embedding worker started` | In the log of the [worker](../operations.md#background-jobs). Names the profile, provider and model in use. If it is missing, nothing is indexed. |
| `semantic search failed, using keyword results` | `stage` tells where. `encoder` is the provider, `configuration` means the active model differs from the server's settings, and the others are database errors. |
| `embedding worker pass failed` | Indexing could not finish a document. `error` has the reason. |
| `a text was refused` | The encoder does not take a text of the document in `record_id`. See below. |
| `indexing paused` | The [embedding budget](quotas.md) is used up, or the model was retired. Logged once until indexing resumes. |

An encoder error usually carries an HTTP status. 401 or 403 means a wrong key, 404 a wrong address or model, 429 too many requests or no credit, and 5xx a fault at the provider. Older versions of llama.cpp also answer 500 if a text is too long.

`a text was refused` has the status 400, 413 or 422, and the encoder took a short test text right after it. Often the text is too long for the model: a passage has up to 1,600 characters and the title. The document stays found by its words. By meaning it is found only by what the encoder took before, because the refused request, with up to 8 passages, and everything after it get no vectors. The worker tries it again after a day, or soon after somebody changes the title or text. Until it works, the document counts as pending and [blocks a switch to this model](#manage-embedding-models). If many are refused, use a model that takes longer texts. For a single one, the tag `no-embed` ends the tries.

If the encoder refuses the test text too, the log has `embedding worker pass failed` with `a short test text failed too`. Then the key or the settings of the model may be wrong, because some providers answer a wrong key with 400. The document is tried again after a minute.

To try the waiting documents again before the day is over, for example after you let the encoder take longer texts, run `myctx embeddings upgrade --user alice` or `--circle family` as the database owner. It keeps the vectors, so after a change of the model itself [use a new profile](#manage-embedding-models) instead. If only notes were enrolled, it also sends the files that are there already, so review [what the encoder receives](../server-installation.md#enroll-and-verify) first.

`no reply within 900 ms` for a search and `the embedding provider did not answer in time` for indexing mean that the encoder is too slow or cannot be reached. A search waits 900 ms, and indexing 15 seconds for each request of up to 8 passages. No setting changes these limits. If your own encoder is always slower, use a faster machine or [a smaller model](#manage-embedding-models).

For more detail, add `myctx::embeddings=debug` to `RUST_LOG`. After each encoding, the worker logs the document ID, the number of passages, and in `encode_us` how many microseconds it waited for the encoder. For a search, the [timing event](#measure-search-latency) has this time. A search over its embedding budget appears only in the timing event, as `quota`.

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
| `keyword_us` | Keyword transaction, including grants and ranking of documents and files. |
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
