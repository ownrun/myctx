# Operating lifecontext

Use this guide after [first sign-in](setup.md#first-sign-in). Keep the release version, configuration, and backup location together in your deployment notes.

<!-- contents -->
| Contents | Jump to |
| --- | --- |
| [1. Service and access](#1-service-and-access) | [1.1 Check the service](#11-check-the-service) &middot; [1.2 Run administration commands](#12-run-administration-commands) &middot; [1.3 Manage people and sessions](#13-manage-people-and-sessions) &middot; [1.4 Enable IMAP or Paperless-ngx](#14-enable-imap-or-paperless-ngx) |
| [2. Search and indexing](#2-search-and-indexing) | [2.1 Choose search languages](#21-choose-search-languages) &middot; [2.2 Add multilingual search terms](#22-add-multilingual-search-terms) &middot; [2.3 Index PDF text and scans](#23-index-pdf-text-and-scans) &middot; [2.4 Optional semantic search](#24-optional-semantic-search) &middot; [2.4.1 Choose one provider](#241-choose-one-provider) &middot; [2.4.2 Manage enrollment](#242-manage-enrollment) &middot; [2.4.3 Check indexing](#243-check-indexing) |
| [3. Encrypted storage](#3-encrypted-storage) | [3.1 Protect store credentials](#31-protect-store-credentials) &middot; [3.2 Operate encrypted local blob stores](#32-operate-encrypted-local-blob-stores) &middot; [3.2.1 Qualify, initialize, and recover interrupted setup](#321-qualify-initialize-and-recover-interrupted-setup) &middot; [3.3 Operate encrypted S3 blob stores](#33-operate-encrypted-s3-blob-stores) &middot; [3.3.1 Qualify a bucket and initialize keys](#331-qualify-a-bucket-and-initialize-keys) &middot; [3.4 Maintain encrypted stores](#34-maintain-encrypted-stores) &middot; [3.4.1 Change recipients](#341-change-recipients) &middot; [3.4.2 Respond to a key compromise](#342-respond-to-a-key-compromise) &middot; [3.4.3 Recover a lost server identity](#343-recover-a-lost-server-identity) &middot; [3.4.4 Migrate, verify and collect blobs](#344-migrate-verify-and-collect-blobs) |
| [4. Backup and recovery](#4-backup-and-recovery) | [4.1 Back up the instance](#41-back-up-the-instance) &middot; [4.2 Restore a backup](#42-restore-a-backup) |
| [5. Upgrade](#5-upgrade) |  |
<!-- /contents -->

<a name="service-and-access"></a>

## 1. Service and access

<a name="check-the-service"></a>

### 1.1 Check the service

`healthcheck` probes the local HTTP endpoint. `doctor` checks the configuration, secret file permissions, database roles and scoped RLS, blob directory, and external AS / OIDC discovery. Run it with the same configuration and secret files as the service.

For Compose, run these from `examples/integrations/docker/`.

```sh
docker compose exec lifecontext lifecontext healthcheck
docker compose exec lifecontext lifecontext doctor
```

These commands assume the [default systemd unit](../examples/integrations/systemd/lifecontext.service).

```sh
sudo systemctl status lifecontext
sudo -u lifecontext_mcp /usr/local/bin/lifecontext healthcheck
sudo -u lifecontext_mcp env LIFECONTEXT_CONFIG=/etc/lifecontext/config.toml \
  LIFECONTEXT_DB_URL='postgresql:///context?host=/run/postgresql' /usr/local/bin/lifecontext doctor
```

A successful local probe does not test the public proxy. Sign in through the public URL and [check an MCP connection](agent-setup.md#3-check-the-connection) after changes to DNS, HTTPS, or OIDC.

<a name="run-administration-commands"></a>

### 1.2 Run administration commands

Use the database owner for offline administration. Check `lifecontext --help` for available commands. This example lists users on a host with peer authentication.

```sh
sudo -u context env DATABASE_URL='postgresql:///context?host=/run/postgresql' /usr/local/bin/lifecontext users list
```

With the [generated Compose files](setup.md#docker-compose), run `docker compose run --rm admin users list`. For older deployments without `secrets/owner_url`, export the owner `DATABASE_URL` in an administration shell, run `docker compose run --rm -e DATABASE_URL lifecontext users list`, then unset it.

<a name="manage-people-and-sessions"></a>

### 1.3 Manage people and sessions

Manage login credentials and group membership at your identity provider. Use the [database owner](#run-administration-commands) for local account and ownership changes. See [why administration is separate](decisions/0002-external-authorization.md).

For `registration = "invite_only"` providers, create accounts and single-use invitations via the CLI:

```sh
lifecontext users add bob --display-name "Bob"
lifecontext users invite bob --public-base-url https://ctx.example.com
```

See `lifecontext users --help` and `lifecontext ownership --help` for identity linking, account merging (`users merge`), and orphan/ownership transfer commands. For provider-level JIT provisioning, review `registration`, `groups_claim`, and `allowed_groups` in the [configuration](../examples/config/config.toml).

A browser session, a provider grant and an issued access token have separate lifetimes. Revoking the grant stops refresh. An issued token can remain usable until expiry. For immediate suspension, disable the local account too.

| Situation | Action |
| --- | --- |
| Sign out one browser or all browsers | The user opens **Settings > Account** to revoke a browser session or click **Sign out all browsers** (advances `tokens_valid_after`). |
| Revoke an AI client grant | Revoke the client session in your external Authorization Server (e.g. Rauthy Sessions UI). |
| Sign a user out everywhere (offline) | Run `lifecontext users revoke-sessions bob`. The account can sign in again. |
| Suspend access | Remove the user from `allowed_groups` in your IdP and/or run `lifecontext users disable bob` to revoke sessions and pending invites. Use `lifecontext users enable bob` to re-enable the account. |

<a name="enable-imap-or-paperless-ngx"></a>

### 1.4 Enable IMAP or Paperless-ngx

Set `enabled = true` under `[sources]`. Provide a random 32-byte key encoded as 64 hex characters or base64 through `LIFECONTEXT_SOURCES_KEY_FILE`. The file must be readable by the service with mode `0600` or stricter. Back up the key separately before adding accounts.

Restart the service and run `doctor`. Each user can add their own account under **Settings > Connectors**. Start with manual sync and review the feed before enabling automatic imports.

<a name="search-and-indexing"></a>

## 2. Search and indexing

<a name="choose-search-languages"></a>

### 2.1 Choose search languages

Search stems words with the languages configured for the instance. Each language is a PostgreSQL text search configuration, and a new instance starts with the database's default one. Run `lifecontext search-languages` as the database owner to see the current list and the configurations the database offers. Add `--set` with a comma-separated list to replace it. The command reindexes every item in one transaction, so run it while writes are quiet.

A configuration you create yourself, for example with a synonym dictionary, can be listed the same way.

Check character handling separately from stemming. Run `SELECT context.search_norm('滤芯');` as the owner. An empty result means the database locale discarded the letters. A plain `C` locale can do this even with UTF-8 encoding. Test a restore into a Unicode-aware database before changing an existing installation. The [terminal demo](../examples/demo/run.sh) uses PostgreSQL's built-in UTF-8 locale.

<a name="add-multilingual-search-terms"></a>

### 2.2 Add multilingual search terms

When an agent writes a note, it can add search terms in languages requested by the user or inferred from the note and conversation. The terms must come from facts in the note. Try [saving an English note with a Chinese search term](../README.md#try-it-in-two-chats).

The database owner configures stemming and dictionaries independently. PostgreSQL indexes normalized alias words through its unstemmed `simple` configuration, even when the language has no configured stemmer. Changing the server settings rebuilds the index and preserves the supplied aliases.

On a new article or a title or body edit, the agent can pass a `search_aliases` list to `save_item`. Use only information appropriate for every reader of the item. Keep vault data, private conversation details and unrelated records out of the list.

The list replaces previous terms. Send `[]` to clear it. Omitting the list preserves existing terms on metadata edits and drops them when the title or body changes. A refresh with just the item ID, expected version, reason and new terms updates search without advancing the article version or timestamp. Concurrent alias refreshes for the same version replace one another. Rolling back this feature discards the derived terms.

Imported and older articles remain searchable by their existing text. An assistant can add aliases later. Alias generation is independent of optional embeddings. See the [search experiment](research/search-quality.md) for measurements and limitations.

<a name="index-pdf-text-and-scans"></a>

### 2.3 Index PDF text and scans

PDF indexing is off by default. Enabling it processes existing and new stored PDFs across the installation. The [worker](../crates/lifecontext/src/pdf.rs) sends document bytes to a local [extractor](../examples/integrations/pdf/extract.py) on an isolated network. It reads embedded text and uses Tesseract OCR on pages without text. It skips external links. The extractor has no published port, database credentials or access to the blob directory.

**Privacy and storage.** Extracted text lives in PostgreSQL in plaintext, including text from encrypted blobs. Protect the database and its backups accordingly. File search can return excerpts to authorized clients. Nothing is sent to an embedding provider by this feature. Keep it disabled if the database must not contain this text.

After [Compose setup](setup.md), add `compose.pdf.yaml` to the Compose files in `.env`. For a standard installation set `COMPOSE_FILE=docker-compose.yml:compose.pdf.yaml`. Preserve any other overlays. From `examples/integrations/docker`, run the following commands.

```sh
docker compose build pdf
docker compose up -d pdf lifecontext
```

For other OCR languages, set the `pdf` service's build argument `OCR_PACKAGES` to the required Debian language packages and its environment variable `OCR_LANGUAGES` to the matching Tesseract codes, then rebuild. For example, use `tesseract-ocr-eng tesseract-ocr-deu` and `eng+deu`. A host installation can run the same extractor bound to loopback and set `LIFECONTEXT_PDF_EXTRACTOR_URL=http://127.0.0.1:8092/extract` on the server.

Upload the [sample PDF](../examples/demo/home-policy.pdf) privately. Once indexing finishes, search **Files** for `DEMO-1042`. Check the page number and excerpt against the original. File search uses a case-insensitive substring. Ordinary record search still uses note text and metadata. Large, encrypted, damaged or slow documents may have no text results. Check the worker logs and the extractor's input, page and time limits.

To stop processing, remove the overlay, recreate lifecontext without the extractor URL and stop the extractor. Existing results remain searchable. To discard the derived text after stopping the worker, run `TRUNCATE vault.file_pages` as the database owner. Re-enabling indexing rebuilds it from the originals.

<a name="optional-semantic-search"></a>

### 2.4 Optional semantic search

Omit `[embeddings]` to keep search local. The migration works on stock PostgreSQL and enrolls nobody. When enabled, the configured encoder receives article titles and passages, including **existing articles, imports and archived items** in enrolled spaces. Eligible query text goes to the same encoder. Only enroll consenting users and approved circles. The worker never reads vault secrets or attachments. Secrets typed into articles or queries are ordinary text.

Before enrollment, tag excluded articles `no-embed`. The tag does not protect query text. Leave a user unenrolled to keep all of their queries local. Review [query eligibility and mode selection](architecture.md#semantic-search).

For a new installation, follow [embeddings and semantic search](setup.md#embeddings-and-semantic-search) for Compose or systemd.

<a name="choose-one-provider"></a>

#### 2.4.1 Choose one provider

Set one group of environment variables for the service and its doctor command. Token files must be readable by the service account with owner-only permissions.

For [Cloudflare Workers AI](https://developers.cloudflare.com/workers-ai/models/bge-m3/), use an account-scoped Workers AI token. Review [Cloudflare inference data handling](https://developers.cloudflare.com/workers-ai/platform/data-usage/).

```sh
LIFECONTEXT_CLOUDFLARE_ACCOUNT_ID=0123456789abcdef0123456789abcdef
LIFECONTEXT_WORKERS_AI_TOKEN_FILE=/run/secrets/lifecontext-workers-ai
```

For a self-hosted OpenAI-compatible endpoint, supply the full inference URL, the model served there and its output width. The token file is optional. Use HTTPS except on loopback. The endpoint must accept a batch of input strings and return indexed float vectors. The dimensions setting validates the response.

```sh
LIFECONTEXT_EMBEDDING_URL=https://encoder.example.com/v1/embeddings
LIFECONTEXT_EMBEDDING_MODEL=local-multilingual-v1
LIFECONTEXT_EMBEDDING_DIMENSIONS=384
# LIFECONTEXT_EMBEDDING_TOKEN_FILE=/run/secrets/local-encoder
```

Restart after changing the mode or provider. Switching providers sends enrolled content to the new destination for reindexing. Confirm approval first. The endpoint, model name and dimensions identify a compatible model's cache. Change the model name when replacing its weights or preprocessing. Old vectors remain stored separately.

<a name="manage-enrollment"></a>

#### 2.4.2 Manage enrollment

Use the [database owner connection](#run-administration-commands). On upgrade from the personal-only version, move the account and token path to the environment, remove `user_ids`, `account_id` and `token_file` from TOML, then re-enroll authorized spaces as the database owner. The old fields are rejected at startup. Existing Cloudflare vectors are reused. Review archive coverage before enabling.

```sh
lifecontext embeddings
lifecontext embeddings enable --user alice
lifecontext embeddings enable --circle family
# To withdraw later, run lifecontext embeddings disable --user alice
```

Where everyone has authorized processing, `lifecontext embeddings enable --all` enrolls current enabled users and active circles in one transaction. New accounts and circles require enrollment. Changes apply without a restart. Use `lifecontext embeddings disable --all` to withdraw all enrollments.

An enrolled writer must have write access to both a circle and its article to populate the shared cache. Enrolled readers need live access to both to retrieve it. Direct grants on personal articles do not expose another user's vectors. Removing one user leaves shared processing available through other enrolled writers.

Disabling processing leaves existing vectors in the database and backups. An in-flight request cannot be recalled. To purge a space, disable enrollment first and run the following as the database owner with the psql variable `space` set to its personal space or circle name.

```sql
DELETE FROM context.item_embeddings e USING context.items i
WHERE e.item_id = i.id AND i.space = :'space';
```

<a name="check-indexing"></a>

#### 2.4.3 Check indexing

`lifecontext embeddings` lists enrollment. To check progress without printing article text or vectors, run this as the database owner after the worker starts.

```sql
SELECT model, count(DISTINCT item_id) AS articles, count(*) AS passages
FROM context.item_embeddings GROUP BY model ORDER BY model;
```

Each row describes stored data for one model, including retained vectors for disabled spaces. Do not add the article counts across models. If the expected model is missing, check `SELECT to_regtype('public.vector');` for a non-null result, the service environment, enrollment, writer access and worker warnings. `doctor` does not send a test request to the encoder.

To test fallback, save a fictional note with an enrolled account. Wait for indexing, then use the console or MCP to try a paraphrase with no matching keywords or aliases. A query with no sufficiently close passage can return no matches.

<a name="encrypted-storage"></a>

## 3. Encrypted storage

<a name="protect-store-credentials"></a>

### 3.1 Protect store credentials

For both local and S3 storage, review the [blob encryption boundary](architecture.md#blob-encryption) before enabling an encrypted store. Deliver private `age` identities in an owner-only file outside the store and backup paths. Use the [configuration template](../examples/config/config.toml) for the environment variable names and store definitions. Prefer a read-only credential mount or systemd credential. Keep the configuration read-only for the service.

For new uploads, select an encrypted default store and leave `files.inline_threshold_bytes` unset or set it to zero. A positive threshold allows small uploads to bypass store encryption. Check `doctor` for warnings. [Migrate existing blobs](#migrate-verify-and-collect-blobs) separately.

<a name="operate-encrypted-local-blob-stores"></a>

### 3.2 Operate encrypted local blob stores

Use a dedicated absolute directory for every store. Plaintext and encrypted stores cannot share a root. The [container image](../examples/integrations/docker/Dockerfile) prepares a plaintext directory, so choose a separate volume or directory for encrypted data.

Use a persistent local filesystem such as ext4, XFS or APFS. Qualify the actual mount, including any container volume. Avoid writable container layers. Network shares and FUSE mounts lack verified locking and durability guarantees here.

<a name="qualify-initialize-and-recover-interrupted-setup"></a>

#### 3.2.1 Qualify, initialize, and recover interrupted setup

Use the `local_enc` example in the [template](../examples/config/config.toml). Set the destination directory and public recipients, including a recovery recipient. [Protect the private identities](#protect-store-credentials). Keep any previous store configured while its blobs are still referenced.

Qualify the filesystem and initialize the store.

```sh
lifecontext local-qualify --store local_enc
lifecontext keys --store local_enc init
```

`local-qualify` works both before and after initialization without database, OAuth, or `age` identities. `keys init` creates the store layout, publishes `keys/gen-1.age`, and commits `.lifecontext-store` last. Replace the bootstrap `[files.stores.local_enc.encryption]` block in `config.toml` with the printed snippet, run `lifecontext doctor`, and start `serve`.

If setup stops or the output is lost, check the directory before retrying. Initialization preserves existing envelopes and markers.

- **Empty interrupted root** (neither `keys/gen-1.age` nor `.lifecontext-store` exists): re-run `lifecontext keys --store local_enc init`.
- **Envelope-only root** (`keys/gen-1.age` exists, `.lifecontext-store` missing): run `lifecontext keys --store local_enc init --recover-existing --identity /path/to/identity.key` to validate `gen-1.age`, write the missing `.lifecontext-store`, and print the TOML snippet.
- **Completed-but-unconfigured root** (both `keys/gen-1.age` and `.lifecontext-store` exist): run `lifecontext keys --store local_enc inspect --gen 1 --identity /path/to/identity.key` (or `init --recover-existing --identity ...`) to verify `marker.store_id == envelope.store_id` and print the TOML snippet. Never replace already-trusted commitments in `config.toml` silently.

<a name="operate-encrypted-s3-blob-stores"></a>

### 3.3 Operate encrypted S3 blob stores

For a new deployment, [prepare an encrypted S3 store](setup.md#encrypted-s3-storage). The following host commands use the `myb2` store from the example.

<a name="qualify-a-bucket-and-initialize-keys"></a>

#### 3.3.1 Qualify a bucket and initialize keys

Qualify the backend and initialize it before writing production data.

```sh
lifecontext s3-qualify --store myb2
lifecontext keys --store myb2 init
```

Add the printed `[files.stores.myb2.encryption]` block to `config.toml`, then run `lifecontext doctor` before starting the service. On versioned S3 backends that return `501 NotImplemented` for conditional `PutObject` headers (such as Backblaze B2), `s3-qualify` and `keys` commands automatically fall back to `HeadObject` pre-checks with no extra configuration. Apply a matching bucket lifecycle policy from [lifecycle-versioned.json](../examples/integrations/s3/lifecycle-versioned.json) (versioned buckets) or [lifecycle-r2.json](../examples/integrations/s3/lifecycle-r2.json) (unversioned buckets), adjusting `Prefix` to match your store and ensuring `DaysAfterInitiation` is strictly longer than `files.multipart_session_ttl_secs` so live resumable uploads are never aborted mid-session.

<a name="maintain-encrypted-stores"></a>

### 3.4 Maintain encrypted stores

These procedures apply to encrypted local and S3 stores. Use the configured store name in place of `STORE`. Keep maintenance jobs separate from [backups](#back-up-the-instance). Local stores coordinate access through `.maintenance.lock`. Make sure the maintenance process has the required filesystem permissions as well as database access.

<a name="change-recipients"></a>

#### 3.4.1 Change recipients

Use this procedure for routine key changes (Playbook A). For a suspected leak, [rotate the affected generations](#respond-to-a-key-compromise).

1. Add the new recipient alongside the existing recipients. Keep the old decryption identity available until every generation has been rewrapped. Run `lifecontext keys --store STORE rewrap --all --verify-identity /path/to/new-server.key`. The verification file should contain only the new server identity. An interrupted run can be retried with the original identity.
2. Switch the service to the new private identity alone. Run `lifecontext doctor`, restart and check an existing attachment.
3. Remove the retired public recipient. Repeat the rewrap with the same verification file. Run `doctor` again and restart. Retain separate recovery access for older backups.

<a name="respond-to-a-key-compromise"></a>

#### 3.4.2 Respond to a key compromise

Playbook B covers a leaked generation key or private identity. Rewrapping alone cannot revoke access to a copied key.

1. Identify every affected generation in every affected store. For a leaked identity, include all generations it could decrypt. On a trusted host, replace the compromised public recipient with a fresh one. Retain access to old keys for migration and keep a working recovery recipient.
2. Run `lifecontext keys --store STORE rotate-gen --init-only`. Add the new generation and commitment to the trusted configuration. Make it active, advance `min_next_gen` past it and record the new high-water mark. Keep previous generations available for reads. Run `doctor` and restart every writer before continuing.
3. For each affected generation `OLD`, run the following as the [database owner](#run-administration-commands). Replace `NEW` with the active generation. Skip both drain commands for local stores. Stop on any failure.

   ```sh
   lifecontext keys --store STORE drain-uploads --gen OLD
   lifecontext keys --store STORE rotate-gen --from OLD --to NEW
   lifecontext verify-blobs --store STORE --headers-only --forbid-gen OLD
   lifecontext keys --store STORE drain-uploads --gen OLD
   ```

4. Resume interrupted rotations before proceeding. Confirm that no live or archived file references an affected generation and no unfinished uploads remain for it. Only then remove the affected generation entries. Leave unrelated generations intact. Remove the compromised identity after completing all affected stores. Run `doctor`, restart and test reads.
5. Review old envelopes, orphaned blobs, backups and noncurrent object versions under your retention policy. A delete marker can leave earlier versions recoverable. Rotation cannot protect copies already obtained by someone else.

<a name="recover-a-lost-server-identity"></a>

#### 3.4.3 Recover a lost server identity

If a key was lost without evidence of disclosure (Playbook C), configure a fresh recipient and temporarily mount the offline recovery identity. Run `lifecontext keys --store STORE rewrap --all --identity /path/to/recovery.key --verify-identity /path/to/new-server.key`. Unmount the recovery key, configure the new identity, run `doctor` and start the service.

<a name="migrate-verify-and-collect-blobs"></a>

#### 3.4.4 Migrate, verify and collect blobs

Use the database owner for these commands. Do not overlap garbage collection with migration, key maintenance or backups.

- `lifecontext migrate-blobs` changes references and leaves the original objects until collection. Keep both stores configured. Use `--verify` to read back the destination, including for encrypted-to-encrypted moves. Verified migrations can backfill missing legacy checksums. To roll back, migrate in reverse before collection. Changing `default_store` only redirects future writes.
- `lifecontext verify-blobs --all-stores` checks stored files against database references. For a single blob without PostgreSQL, see `lifecontext recover-blob --help`.
- `lifecontext gc-blobs` removes eligible unreferenced objects without private identities. Keep the grace period while uploads are possible. For encrypted local stores, check the name against the store marker if collection fails.

<a name="backup-and-recovery"></a>

## 4. Backup and recovery

<a name="back-up-the-instance"></a>

### 4.1 Back up the instance

Keep garbage collection, key maintenance, migrations between stores and configuration edits outside the entire backup window. The [publication order](architecture.md#where-data-lives) allows ordinary uploads to continue.

1. Take a complete `pg_dump -Fc` of the `context` database. Wait for it to finish before snapshotting files.
2. Run `lifecontext backup-manifest` to validate and locate the configuration and local stores. Include the staged dump, matching configuration, store markers, key envelopes and immutable payloads. Exclude temporary files, maintenance locks and private identities. See `lifecontext backup-manifest --help` for machine-readable paths and exclusions.
3. For S3, keep an append-only offsite copy of the blobs and a dated snapshot of the keys for each backup. Alternatively, stage the prefix into a separate local directory for inclusion in a versioned backup. Never mirror deletions into the only recovery copy.
4. Keep private identities, source keys and provider credentials in a separate recovery location. Record the highest generation ID ever issued for each store independently of the backup so an older restore cannot reuse a retired ID.

The [restic example](../examples/integrations/restic/backup.sh) coordinates maintenance with an exclusive lock. Use the same lock for other maintenance jobs. Review its exclusions, S3 staging and retention settings. For Compose, ensure the backup process can read the mounted volumes. Test a [restore](#restore-a-backup) before relying on the snapshot.

<a name="restore-a-backup"></a>

### 4.2 Restore a backup

Test full recovery periodically on an isolated host with the same release (including recovery using the offline recovery identity when encrypted stores are enabled). Keep the application stopped until the database and files are in place.

1. [Prepare PostgreSQL](setup.md#prepare-postgresql) through database ownership only. Skip migrations. The dump includes the migration history and user accounts. If the original database had pgvector, install it and create the [vector extension](#optional-semantic-search) as the administrator before restoring.
2. Restore the archive into the empty database. Keep the administrator's extension comments and preload `pg_trgm` so the owner can restore functions that set its similarity threshold. Run this Bash block from the dump directory with local peer authentication.

   ```bash
   (
     set -euo pipefail
     toc=$(sudo -u postgres mktemp)
     trap 'sudo -u postgres rm -f -- "$toc"' EXIT
     pg_restore --list context.dump | sed '/ COMMENT - EXTENSION /d' | sudo -u postgres tee "$toc" >/dev/null
     sudo -u postgres env PGOPTIONS='-c session_preload_libraries=pg_trgm' \
       pg_restore --exit-on-error --single-transaction --no-owner --role=context \
       --use-list="$toc" -d context < context.dump
   )
   ```

3. Restore every backed-up local store (`<blob_dir>/sha256` for plaintext `LocalCas` stores; `<blob_dir>/.lifecontext-store`, `<blob_dir>/keys/`, and `<blob_dir>/blobs/` for encrypted `LocalEncrypted` stores), `config.toml`, and separate secret files (`sources_key` and private `age` identities with mode `0400` or `0600`). Verify the service account owns its writable blob directories (with `0700` permissions on each `<blob_dir>`).
4. While the service is stopped, recreate empty `0700` `<blob_dir>/.tmp` owned by the service account for every restored local store (`LocalCas` and `LocalEncrypted`), and recreate empty `0600` `<blob_dir>/.maintenance.lock` owned by the service account for each restored encrypted local store (`local-qualify` removes its temporary probe artifacts and `doctor` is strictly read-only, so neither recreates these required runtime files).
5. For S3, restore the matching blobs and dated key snapshot. For each encrypted store, verify the restored key envelopes against the matching configuration. Ensure `min_next_gen` exceeds every generation ever issued, including IDs retired since the snapshot. Check the independent record and surviving envelopes. Never lower the restored value. For S3, reconcile unfinished sessions with `lifecontext keys --store STORE drain-uploads --all-gens` as the database owner.
6. Review restored [enrollments](#manage-enrollment) and the provider destination before restarting. Keep embeddings off during a recovery drill. Run `lifecontext check` (and `lifecontext verify-blobs --all-stores` when encrypted stores are configured) as the database owner, then run `lifecontext doctor` before starting the service. Start the service, sign in, open a known attachment, and verify the expected sharing permissions before switching traffic.

<a name="upgrade"></a>

## 5. Upgrade

1. Read the [release notes](https://github.com/ykhrustalev/lifecontext/releases) and take a fresh backup. Record the release tag and binary checksum or image digest.
2. Stop the application and keep PostgreSQL running. Install the [verified binary](../SECURITY.md#verify-a-linux-binary) or select the new image.
3. Apply the new binary's `roles-sql` output as a cluster administrator connected to `context`. With Compose, use `docker compose run --rm -T lifecontext roles-sql | docker compose exec -T postgres psql -U postgres -d context -v ON_ERROR_STOP=1`.
4. Run `lifecontext status`, `lifecontext migrate`, and `lifecontext check` as the database owner. If upgrading from personal-only embeddings, [migrate the configuration and review enrollment](#manage-enrollment) before restarting.
5. Start the application and repeat the [service checks](#check-the-service).

An upgrade that introduces configurable search languages starts with the database's default configuration only. If your items use other languages, set them with `lifecontext search-languages --set` after migrating.

If the upgrade fails, keep writes paused. Use `lifecontext revert --dry-run` to inspect the proposed rollback. Some migrations are irreversible. In that case, restore the pre-upgrade backup with the matching release.
