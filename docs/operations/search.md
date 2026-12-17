# Search, OCR, and semantic search

[Operations hub](../operations.md) | [Architecture](../architecture.md#search-and-version-history) | [Trust boundaries](../architecture.md#trust-boundaries)

<!-- contents -->
**Contents**

- [1. Choose search languages](#1-choose-search-languages)
- [2. Add multilingual search terms](#2-add-multilingual-search-terms)
- [3. Index PDF text and scans](#3-index-pdf-text-and-scans)
- [4. Optional semantic search](#4-optional-semantic-search)
  - [4.1 Choose one provider](#41-choose-one-provider)
  - [4.2 Enable pgvector (Compose or systemd)](#42-enable-pgvector-compose-or-systemd)
  - [4.3 Manage enrollment](#43-manage-enrollment)
  - [4.4 Check indexing](#44-check-indexing)
<!-- /contents -->

<a name="choose-search-languages"></a>

## 1. Choose search languages

Stemming uses the instance's PostgreSQL text search configurations. List or replace them (custom synonym dictionaries included) as the [database owner](../operations.md#run-administration-commands):

```sh
lifecontext search-languages
lifecontext search-languages --set english,german
```

`--set` reindexes every record in one transaction.

If `SELECT context.search_norm('滤芯');` returns empty, the database locale (e.g. plain `C`) strips non-ASCII letters; restore into a Unicode-aware database.

<a name="add-multilingual-search-terms"></a>

## 2. Add multilingual search terms

Agents pass `search_aliases` to `save_item` ([workflow](../using.md#find-a-source), [research](../research/search-quality.md)). Aliases are unstemmed, so any language works.

- Never include vault secrets or private chat context; every reader can search aliases.
- A list replaces aliases; `[]` clears. Omitting keeps them on metadata-only edits and drops them on title or body changes.
- Sending only ID, `expected_version`, `reason`, and `search_aliases` leaves version and timestamp unchanged.

<a name="index-pdf-text-and-scans"></a>

## 3. Index PDF text and scans

Off by default. The [PDF worker](../../crates/lifecontext/src/pdf.rs) sends every stored PDF to an isolated local [extractor](../../examples/integrations/pdf/extract.py) (embedded text plus Tesseract OCR; no ports, database credentials, or blob access).

Extracted text is plaintext in `vault.file_pages`, even with encrypted blobs ([trust boundary](../architecture.md#trust-boundaries)).

Add `compose.pdf.yaml` to `COMPOSE_FILE` in `examples/integrations/docker/.env` (`COMPOSE_FILE=docker-compose.yml:compose.pdf.yaml`):

```sh
cd examples/integrations/docker
docker compose build pdf
docker compose up -d pdf lifecontext
```

OCR languages: rebuild with the `OCR_PACKAGES` build argument (`tesseract-ocr-eng tesseract-ocr-deu`) and `OCR_LANGUAGES` (`eng+deu`). On systemd, bind the extractor to loopback and set `LIFECONTEXT_PDF_EXTRACTOR_URL=http://127.0.0.1:8092/extract`.

**Verify.** Upload [`examples/demo/home-policy.pdf`](../../examples/demo/home-policy.pdf) and search **Files** for `DEMO-1042`. Encrypted, damaged, oversized, or slow PDFs may yield no text.

**Purge.** Remove the overlay, recreate `lifecontext`, stop `pdf`, then `TRUNCATE vault.file_pages;` as the database owner.

<a name="optional-semantic-search"></a>

## 4. Optional semantic search

Uncomment `[embeddings]` in `config.toml`: `mode = "fallback"` runs only when keyword search misses, `mode = "hybrid"` combines both. See [trust boundaries](../architecture.md#trust-boundaries), [ranking](../architecture.md#semantic-search), and [ADR 0004](../decisions/0004-search-architecture.md).

- Enrolled spaces send titles, passages (archived and imported records too), and queries to the encoder.
- Vault secrets and attachments are never sent; tag records `no-embed` before enrolling to exclude them.

<a name="choose-one-provider"></a>

### 4.1 Choose one provider

Set one provider for the service and `doctor`. Token files must be `0400`/`0600`.

Self-hosted OpenAI-compatible (HTTPS except loopback; batch input, indexed float vectors):

```sh
LIFECONTEXT_EMBEDDING_URL=https://encoder.example.com/v1/embeddings
LIFECONTEXT_EMBEDDING_MODEL=local-multilingual-v1
LIFECONTEXT_EMBEDDING_DIMENSIONS=384
# LIFECONTEXT_EMBEDDING_TOKEN_FILE=/run/secrets/local-encoder
```

Cloudflare Workers AI (account-scoped token; [data usage](https://developers.cloudflare.com/workers-ai/platform/data-usage/)):

```sh
LIFECONTEXT_CLOUDFLARE_ACCOUNT_ID=0123456789abcdef0123456789abcdef
LIFECONTEXT_WORKERS_AI_TOKEN_FILE=/run/secrets/lifecontext-workers-ai
```

Restart after changes. Switching providers reindexes enrolled content at the new destination. Change `LIFECONTEXT_EMBEDDING_MODEL` when weights or preprocessing change.

<a name="compose-with-semantic-search"></a>

### 4.2 Enable pgvector (Compose or systemd)

**Compose, fresh database.** Add [`compose.embeddings.yaml`](../../examples/integrations/docker/compose.embeddings.yaml) to `COMPOSE_FILE` and the provider variables to `.env`; `127.0.0.1` there is the container itself. For bearer auth, uncomment the overlay's token variable and both secret sections; for Cloudflare, swap in its variables and mount its token likewise. The overlay runs `pgvector/pgvector:pg18` and [`enable-vector.sql`](../../examples/integrations/docker/enable-vector.sql).

**Compose, existing database.** [Back up](backup-and-restore.md#back-up-the-instance), test a `pgvector` image on a restored copy, then run `enable-vector.sql` as `postgres`.

**systemd.** Install `pgvector`, add the provider variables to `/etc/lifecontext/env`, and run:

```sh
sudo -u postgres psql -d context -v ON_ERROR_STOP=1 < examples/integrations/docker/enable-vector.sql
```

<a name="manage-enrollment"></a>

### 4.3 Manage enrollment

Nobody is enrolled by default. To cap the initial indexing work and subsequent queries, [set an embedding budget](quotas.md#set-limits) before enrollment.

The database owner can enroll users and circles without restarting the service.

```sh
lifecontext embeddings
lifecontext embeddings enable --user alice
lifecontext embeddings enable --circle family
# Withdraw later:
# lifecontext embeddings disable --user alice
```

`--all` covers current users and active circles only.

Indexing circle passages needs an enrolled writer of both circle and record; readers need live access. Direct grants on personal records never expose another user's vectors.

Disabling keeps stored vectors. Purge with `psql -v space=<personal-space-or-circle-name>`:

```sql
DELETE FROM context.item_embeddings e
USING context.items i
WHERE e.item_id = i.id AND i.space = :'space';
```

<a name="check-indexing"></a>

### 4.4 Check indexing

Vector counts per model:

```sql
SELECT model, count(DISTINCT item_id) AS records, count(*) AS passages
FROM context.item_embeddings
GROUP BY model
ORDER BY model;
```

If a model is missing, check `SELECT to_regtype('public.vector');`, provider variables, enrollments, writer permissions, and worker logs (`doctor` does not call the encoder). Test `fallback` with a paraphrase sharing no words or aliases with a record.
