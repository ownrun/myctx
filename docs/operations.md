# Operating lifecontext

Use this guide after [first sign-in](setup.md#first-sign-in). Keep the release version, configuration, and backup location together in your deployment notes.

## Check the service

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

## Run administration commands

Use the database owner for offline administration. Check `lifecontext --help` for available commands. This example lists users on a host with peer authentication.

```sh
sudo -u context env DATABASE_URL='postgresql:///context?host=/run/postgresql' /usr/local/bin/lifecontext users list
```

With the [generated Compose files](setup.md#docker-compose), run `docker compose run --rm admin users list`. For older deployments without `secrets/owner_url`, export the owner `DATABASE_URL` in an administration shell, run `docker compose run --rm -e DATABASE_URL lifecontext users list`, then unset it.

## Choose search languages

Search stems words with the languages configured for the instance. Each language is a PostgreSQL text search configuration, and a new instance starts with the database's default one. Run `lifecontext search-languages` as the database owner to see the current list and the configurations the database offers. Add `--set` with a comma-separated list to replace it. The command reindexes every item in one transaction, so run it while writes are quiet.

A configuration you create yourself, for example with a synonym dictionary, can be listed the same way.

Check character handling separately from stemming. Run `SELECT context.search_norm('фильтр');` as the owner. An empty result means the database locale discarded the letters. A plain `C` locale can do this even with UTF-8 encoding. Test a restore into a Unicode-aware database before changing an existing installation. The [terminal demo](../examples/demo/run.sh) uses PostgreSQL's built-in UTF-8 locale.

### Add multilingual search terms

The writing agent uses the languages requested by the user. Otherwise it infers them from the article and the current conversation. Only the article supplies facts. For example, a Russian conversation about an English article can prompt aliases in both languages without any user setup.

The database owner configures stemming and dictionaries independently. PostgreSQL indexes normalized alias words through its unstemmed `simple` configuration, even when the language has no configured stemmer. Changing the server settings rebuilds the index and preserves the supplied aliases.

On a new article or a title or body edit, the agent can pass a `search_aliases` list to `save_item`. For example, an English article about orthodontic treatment could include `["braces", "брекеты"]`. Use only information appropriate for every reader of the item. Keep vault data, private conversation details and unrelated records out of the list.

The list replaces previous terms. Send `[]` to clear it. Omitting the list preserves existing terms on metadata edits and drops them when the title or body changes. A refresh with just the item ID, expected version, reason and new terms updates search without advancing the article version or timestamp. Concurrent alias refreshes for the same version replace one another. Rolling back this feature discards the derived terms.

Imported and older articles remain searchable by their existing text. An assistant can add aliases later. Alias generation is independent of optional embeddings. See [RFC 0009](rfc/0009-search-quality.md) for the experiment and its limits.

### Optional semantic search

Omit `[embeddings]` to keep search local. The migration works on stock PostgreSQL and enrolls nobody. When enabled, the configured encoder receives article titles and passages, including **existing articles, imports and archived items** in enrolled spaces. Eligible query text goes to the same encoder. Only enroll consenting users and approved circles. The worker never reads vault secrets or attachments. Secrets typed into articles or queries are ordinary text.

Before enrollment, tag excluded articles `no-embed`. The tag does not protect query text. Leave a user unenrolled to keep all of their queries local. Review [query eligibility and mode selection](architecture.md#semantic-search).

For a fresh container installation, follow [Compose with semantic search](setup.md#compose-with-semantic-search). On a host, install pgvector and run [enable-vector.sql](../examples/integrations/docker/enable-vector.sql) as an administrator in the target database. Uncomment the search mode in the [configuration template](../examples/config/config.toml).

#### Choose one provider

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

#### Manage enrollment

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

#### Check indexing

`lifecontext embeddings` lists enrollment. To check progress without printing article text or vectors, run this as the database owner after the worker starts.

```sql
SELECT model, count(DISTINCT item_id) AS articles, count(*) AS passages
FROM context.item_embeddings GROUP BY model ORDER BY model;
```

Each row describes stored data for one model, including retained vectors for disabled spaces. Do not add the article counts across models. If the expected model is missing, check `SELECT to_regtype('public.vector');` for a non-null result, the service environment, enrollment, writer access and worker warnings. `doctor` does not send a test request to the encoder.

To test fallback, save a fictional note with an enrolled account. Wait for indexing, then use the console or MCP to try a paraphrase with no matching keywords or aliases. A query with no sufficiently close passage can return no matches.

## Manage people and sessions

There is no runtime admin role inside `lifecontext`: every user on `/mcp` and the Web Console is an isolated flat peer. Manage group membership and login credentials in your external identity provider (e.g. Rauthy Admin UI on a private Tailscale listener), and run offline account/ownership commands (`users`, `ownership`) as the `context` DB owner.

For `registration = "invite_only"` providers, create accounts and single-use invitations via the CLI:

```sh
lifecontext users add bob --display-name "Bob"
lifecontext users invite bob --public-base-url https://ctx.example.com
```

See `lifecontext users --help` and `lifecontext ownership --help` for identity linking, account merging (`users merge`), and orphan/ownership transfer commands. For provider-level JIT provisioning, review `registration`, `groups_claim`, and `allowed_groups` in the [configuration](../examples/config/config.toml).

| Situation | Action |
| --- | --- |
| Sign out one browser or all browsers | The user opens **Settings > Account** to revoke a browser session or click **Sign out all browsers** (advances `tokens_valid_after`). |
| Revoke an AI client grant | Revoke the client session in your external Authorization Server (e.g. Rauthy Sessions UI). |
| Sign a user out everywhere (offline) | Run `lifecontext users revoke-sessions bob`. The account can sign in again. |
| Suspend access | Remove the user from `allowed_groups` in your IdP and/or run `lifecontext users disable bob` to revoke sessions and pending invites. Use `lifecontext users enable bob` to re-enable the account. |

## Enable IMAP or Paperless-ngx

Set `enabled = true` under `[sources]`. Provide a random 32-byte key encoded as 64 hex characters or base64 through `LIFECONTEXT_SOURCES_KEY_FILE`. The file must be readable by the service with mode `0600` or stricter. Back up the key separately before adding accounts.

Restart the service and run `doctor`. Each user can add their own account under **Settings > Connectors**. Start with manual sync and review the feed before enabling automatic imports.

## Back up the instance

Back up [database and file data](architecture.md#where-data-lives) together. Keep encoder tokens in a separate secret store. Coordinate mutual exclusion (via a shared `flock` file or non-overlapping schedules) so `gc-blobs`, `keys` maintenance, and `config.toml` edits never overlap with the backup window from before `pg_dump` (`T0`) through completion of the file snapshot (`T1 >= T0`).

1. Run `pg_dump -Fc` on the `context` database with access to all schemas (`T0`). Wait for it to finish.
2. Run `lifecontext backup-manifest` (optionally `--config /path/to/config.toml`, `--null`, or `--restic-excludes-null` for scripting; honors `LIFECONTEXT_CONFIG` by default) to derive and validate the non-symlink `config.toml`, every configured local store root, `.lifecontext-store` `store_id`, `sha256/` (for plaintext stores) or `keys/` and `blobs/` plus every pinned `keys/gen-<N>.age` envelope (non-empty and within the maximum envelope size; identity-free structural checks do not test decryption, which `lifecontext doctor` verifies), and reject any `LIFECONTEXT_*_IDENTITIES_FILE` path that resolves inside a backup path. The server publishes each immutable blob before committing its database reference, so capturing these validated paths at `T1 >= T0` includes every local file referenced by the dump. Exclude `.tmp/`, `.maintenance.lock`, and private `age` identities.
3. Back up the exact staged dump file (`context.dump`), every path returned by `backup-manifest`, and `config.toml`. Keep private `age` identities, `sources_key`, and provider credentials in a separate secret store or offline recovery location, never inside the same backup snapshot as encrypted blobs.

Review the [restic script](../examples/integrations/restic/backup.sh) before scheduling it. It holds a shared coordination `flock` from before `pg_dump` through `restic backup`, invokes `lifecontext backup-manifest --null` and `--restic-excludes-null` fail-closed, backs up only the exact `context.dump` file plus validated store paths and `config.toml`, excludes `.tmp/`, `.maintenance.lock`, and private identities, and then prunes old snapshots. Set `RESTIC_REPOSITORY` and `RESTIC_PASSWORD_FILE` and verify the backup process can read every configured local store. With Compose, local files live in the container volumes. Check the snapshot contents before relying on it.

Run `lifecontext gc-blobs` separately with the owner database connection and filesystem access to the configured local stores, serialized with the same backup coordination lock. On a peer-authenticated host the database owner's OS account may lack blob-directory permissions; use a maintenance process with both permissions.

## Operate encrypted local blob stores

For optional application-layer encryption on local disk without S3, see [RFC 0008](rfc/0008-local-encrypted-blob-store.md) for the full design and run `lifecontext --help` (and `<subcommand> --help`) for exact flags and defaults. Encrypted local stores reuse the same hybrid post-quantum `age` key envelopes, `LCB2` ciphertext format, SHA-256 commitments in `config.toml`, and key lifecycle CLI as [encrypted S3 stores](#operate-encrypted-s3-blob-stores).

Plaintext (`LocalCas`) and encrypted (`LocalEncrypted`) stores use distinct on-disk layouts and cannot share a directory. Keep any legacy plaintext `[files.stores.local]` separate from a new encrypted store such as `[files.stores.local_enc]` (see [configuration](../examples/config/config.toml)). See [RFC 0008 Section 2.2](rfc/0008-local-encrypted-blob-store.md#22-supported-filesystems) for the supported filesystem matrix and qualify every target mount with `lifecontext local-qualify --store <name>` before storing production data.

### Threat model and credential separation

Encryption terminates in `lifecontext serve` (see [RFC 0008 Section 2](rfc/0008-local-encrypted-blob-store.md#2-threat-model--supported-filesystems)):

- **Protected:** Stolen or exposed blob volumes, disks, and backups (`blobs/`, `keys/`, and `config.toml`) when private `age` identities are stored separately. Offline tampering with `blobs/` or `keys/` is detected by AEAD tags and `config.toml` SHA-256 commitments. A leaked PostgreSQL dump alone does not expose encrypted blobs (database metadata and any inline `BYTEA` rows remain readable in the dump).
- **Not protected:** A compromised live host or root RCE, a full host disk image containing plaintext identities alongside blobs, or a TLS-terminating edge proxy observing HTTP plaintext in transit.

Follow these deployment hardening rules:

- Deliver private `age` identities separately from `blob_dir` with `0400` or `0600` permissions via `LIFECONTEXT_STORE_<UPPER_NAME>_IDENTITIES_FILE` or `LIFECONTEXT_BLOBS_IDENTITIES_FILE` (for example, systemd `LoadCredential=` in [lifecontext.service](../examples/integrations/systemd/lifecontext.service) or a separate Docker secret / read-only mount). Prefer `*_FILE` delivery over inline environment variables, and mount `config.toml` (and optionally `<blob_dir>/keys/` for `serve`, writable only for maintenance CLI runs) read-only.
- **Docker directory note:** [examples/integrations/docker/Dockerfile](../examples/integrations/docker/Dockerfile) pre-creates `/var/lib/lifecontext/blobs/sha256`. Encrypted local stores fail closed if `sha256` exists, so always point `[files.stores.<name>].blob_dir` at a distinct absolute directory such as `/var/lib/lifecontext/blobs-encrypted` backed by a native Docker volume or qualified bind mount.
- Keep `files.inline_threshold_bytes` unset/zero when encrypting attachments. `lifecontext doctor` is strictly read-only and emits a prominent warning if `default_store` is encrypted while `files.inline_threshold_bytes > 0` (which allows small non-Console uploads to be stored inline in PostgreSQL `BYTEA`, bypassing blob encryption).

### Qualify, initialize, and recover interrupted setup

Set `[files].default_store = "local_enc"` (keeping any existing `[files.stores.local]` entry separate while transitioning from legacy `blob_dir`) and add a bootstrap `[files.stores.local_enc]` section with an explicit absolute `blob_dir` to `config.toml`:

```toml
[files]
default_store = "local_enc"

[files.stores.local_enc]
type = "local"
blob_dir = "/var/lib/lifecontext/blobs-encrypted"

[files.stores.local_enc.encryption]
mode = "encrypted"
recipient_policy = "pq-required"
recipients = ["age1pq1..."]
```

Then qualify the filesystem and initialize generation 1:

```sh
lifecontext local-qualify --store local_enc
lifecontext keys --store local_enc init
```

`local-qualify` works both before and after initialization without database, OAuth, or `age` identities. `keys init` creates the store layout (see [RFC 0008 Section 5.2](rfc/0008-local-encrypted-blob-store.md#52-on-disk-layout--permissions)), publishes `keys/gen-1.age`, and commits `.lifecontext-store` last. Replace the bootstrap `[files.stores.local_enc.encryption]` block in `config.toml` with the printed snippet, run `lifecontext doctor`, and start `serve`.

If initialization is interrupted or terminal output is lost, `keys init` never overwrites an existing envelope or marker. Recover according to the directory state:

- **Empty interrupted root** (neither `keys/gen-1.age` nor `.lifecontext-store` exists): re-run `lifecontext keys --store local_enc init`.
- **Envelope-only root** (`keys/gen-1.age` exists, `.lifecontext-store` missing): run `lifecontext keys --store local_enc init --recover-existing --identity /path/to/identity.key` to validate `gen-1.age`, write the missing `.lifecontext-store`, and print the TOML snippet.
- **Completed-but-unconfigured root** (both `keys/gen-1.age` and `.lifecontext-store` exist): run `lifecontext keys --store local_enc inspect --gen 1 --identity /path/to/identity.key` (or `init --recover-existing --identity ...`) to verify `marker.store_id == envelope.store_id` and print the TOML snippet. Never replace already-trusted commitments in `config.toml` silently.

### Staged multi-generation key rewrap and rotation

Encrypted local stores share the standard blob and key maintenance CLI surface (see `lifecontext --help` and `lifecontext keys --help` for exact subcommands and S3-only exceptions). Local maintenance commands coordinate online with `serve` through `<blob_dir>/.maintenance.lock`, and each generation commits atomically. Retrying `keys rewrap --all` after an interruption requires a decryption identity covering any remaining un-rewrapped generations, which the staged overlapping-recipient procedure below guarantees.

Use `--identity <path>` strictly to override the decryption identity, and use `--verify-identity <path>` (conflicts with `--skip-roundtrip-check`) to prove each re-encrypted envelope decrypts using ONLY the new server identity before writing it:

1. **Stage 1 (add new recipient):** Add the new recipient alongside the old one in `recipients` in `config.toml`. Run:
   ```sh
   lifecontext keys --store local_enc rewrap --all --verify-identity /path/to/new-server.key
   ```
   Switch the service credential to ONLY the new identity, run `lifecontext doctor`, and verify `serve` starts and reads existing blobs cleanly.
2. **Stage 2 (retire old recipient):** Remove the old recipient from `recipients` in `config.toml`, re-run `lifecontext keys --store local_enc rewrap --all --verify-identity /path/to/new-server.key`, verify with `lifecontext doctor`, and restart.

For compromised-key generation rotation (`keys rotate-gen --init-only` and `keys rotate-gen --from <X> --to <Y>`), follow Playbook B below (skipping S3-only `drain-uploads` for local stores).

### Migrate, verify, and garbage-collect local encrypted stores

- **Migration and rollback caveat:** `lifecontext migrate-blobs` moves blobs across any pair of configured stores (plaintext local, encrypted local, and encrypted S3; see `lifecontext migrate-blobs --help`). Full destination readback verification (`--verify`, checking decryption and/or SHA-256 digest) is enabled by default for both plaintext-to-encrypted migrations and migrations to a `LocalCas` destination (disable only explicitly with `--no-verify`), and empty `vault.files.checksum` columns on migrated legacy `blob:sha256/*` rows are backfilled with the verified digest. Migration never deletes source objects, so existing source data remains intact until a later `gc-blobs` run. **Rollback caveat:** changing `files.default_store` back to the old store only redirects *future* uploads; it does **not** reverse rows already updated by `migrate-blobs`. To roll back migrated rows, keep both stores configured before running `gc-blobs` and run `lifecontext migrate-blobs` in the reverse direction (verification is also enabled by default when rolling back to a `LocalCas` destination; pass `--verify` explicitly for encrypted-to-encrypted rollbacks).
- **Verification and offline recovery:** Run `lifecontext verify-blobs --all-stores` as DB owner `context` to verify encrypted footers and payloads against `vault.files`. For single-blob recovery without PostgreSQL, use `lifecontext recover-blob --store <name> --blob-id <uuid> --output <path>` (or offline `--key-file` + `--input`).
- **Identity-free GC:** `lifecontext gc-blobs` requires no private `age` identities for encrypted local or S3 stores, acquires `.maintenance.lock` on targeted encrypted local stores to sweep unreferenced blobs and expired `.tmp/*.part` orphans safely, and fails closed if a local encrypted store's `.lifecontext-store` `initial_store_name` does not match the configured store name. Never run `gc-blobs` concurrently with backups, `migrate-blobs`, or `keys` maintenance.

## Operate encrypted S3 blob stores

For encrypted remote object stores, see [RFC 0006](rfc/0006-s3-blob-store.md) for the full design and run `lifecontext --help` (and `<subcommand> --help`) for exact flags and defaults. Configure each store under `[files.stores.<name>]` in `config.toml` and supply credentials and owner-only (`0600` or `0400`) hybrid post-quantum `age` identities through environment variables or `*_FILE` paths.

### Qualify a bucket and initialize keys

Before writing production data to a new bucket, qualify the backend and initialize generation 1:

```sh
lifecontext s3-qualify --store myb2
lifecontext keys --store myb2 init
```

Add the printed `[files.stores.myb2.encryption]` block to `config.toml`, then run `lifecontext doctor` before starting the service. On versioned S3 backends that return `501 NotImplemented` for conditional `PutObject` headers (such as Backblaze B2), `s3-qualify` and `keys` commands automatically fall back to `HeadObject` pre-checks with no extra configuration. Apply a matching bucket lifecycle policy from [lifecycle-versioned.json](../examples/integrations/s3/lifecycle-versioned.json) (versioned buckets) or [lifecycle-r2.json](../examples/integrations/s3/lifecycle-r2.json) (unversioned buckets), adjusting `Prefix` to match your store and ensuring `DaysAfterInitiation` is strictly longer than `files.multipart_session_ttl_secs` so live resumable uploads are never aborted mid-session.

### Key lifecycle playbooks

Follow the step-by-step controlled-restart procedures in [RFC 0006 Section 7.2](rfc/0006-s3-blob-store.md#72-three-key-lifecycle-playbooks-explicit-controlled-restart-steps):

- **Playbook A (routine key rotation):** Follow the [staged 2-step `keys rewrap --verify-identity` procedure](#staged-multi-generation-key-rewrap-and-rotation) above (add new recipient, `rewrap --all --verify-identity <new>`, verify startup with the new identity alone, then remove the old recipient and re-run `rewrap --all --verify-identity <new>`).
- **Playbook B (confirmed key leak):** Update `recipients` if needed, mint the next generation (`lifecontext keys --store <name> rotate-gen --init-only`), add the new generation while switching `active_gen` and advancing `min_next_gen`, verify with `doctor`, and restart to fence new writes. Then, as DB owner `context`, drain in-flight uploads (`lifecontext keys --store <name> drain-uploads --gen <X>`, S3 stores only), re-encrypt active and soft-archived blobs onto `active_gen` (`lifecontext keys --store <name> rotate-gen --from <X> --to <Y>`), and verify zero blobs remain on generation `X` (`lifecontext verify-blobs --store <name> --headers-only --forbid-gen <X>`) before removing generation `X` and purging old key/object versions.
- **Playbook C (lost server key):** Generate a fresh server keypair, update `recipients`, temporarily mount the offline recovery identity, run `lifecontext keys --store <name> rewrap --all --identity /path/to/recovery.key --verify-identity /path/to/new-server.key`, unmount the recovery key, verify with `doctor`, and start the service. For individual object recovery without PostgreSQL, use `lifecontext recover-blob`.

### Migrate, verify, and garbage-collect blobs

- **Optional migration:** Plaintext local, encrypted local, and encrypted S3 stores coexist permanently. See [Migrate, verify, and garbage-collect local encrypted stores](#migrate-verify-and-garbage-collect-local-encrypted-stores) and `lifecontext migrate-blobs --help` for default `--verify` behavior, checksum backfill, and the rollback caveat.
- **Verification:** Run `lifecontext verify-blobs` (`--store <name>` or `--all-stores`) as DB owner `context` to verify encrypted footers and payloads against `vault.files`.
- **Orphan garbage collection & mutual exclusion:** Run `lifecontext gc-blobs` as DB owner `context` (S3 and encrypted local sweeps require no `age` private identities). Never run `gc-blobs` concurrently with `migrate-blobs`, `keys rotate-gen`, or a backup window. Keep the default safe grace floor unless live uploads and maintenance jobs are fully quiesced (see `lifecontext gc-blobs --help`).

### Back up and restore with S3 stores (`T1 >= T`)

Keep `gc-blobs`, `keys rewrap`, `keys rotate-gen`, and key configuration edits outside the backup window (see [RFC 0006 Section 7.5](rfc/0006-s3-blob-store.md#75-backup-consistency-append-only-mirroring--restore-runbook)):

1. **Snapshot `T`:** Run `pg_dump -Fc` on `context` and wait for completion, then archive the matching non-secret `config.toml` store and commitment metadata.
2. **Capture S3 ciphertext at `T1 >= T`:** Either mirror `<prefix>/blobs/` append-only (never destructive sync) into a versioned offsite bucket alongside dated `<prefix>/keys/` snapshots, or incrementally stage `<prefix>/` into `restic` (see [backup.sh](../examples/integrations/restic/backup.sh)) so blob retention matches your PostgreSQL snapshots and can be copied offsite with `restic copy`.
3. **Restore:** Restore the PostgreSQL dump, matching `config.toml`, S3 buckets/keys, and `age` identities, run `lifecontext keys --store <name> drain-uploads --all-gens` as DB owner `context`, then run `lifecontext doctor` and `lifecontext verify-blobs --all-stores` before starting traffic.

## Restore a backup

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
4. While the service is stopped, manually recreate empty `0700` `<blob_dir>/.tmp` owned by the service account for every restored local store (`LocalCas` and `LocalEncrypted`), and recreate empty `0600` `<blob_dir>/.maintenance.lock` owned by the service account for each restored encrypted local store (`local-qualify` removes its temporary probe artifacts and `doctor` is strictly read-only, so neither recreates these required runtime files).
5. Review restored [enrollments](#manage-enrollment) and the provider destination before restarting. Keep embeddings off during a recovery drill. Run `lifecontext check` (and `lifecontext verify-blobs --all-stores` when encrypted stores are configured) as the database owner, then run `lifecontext doctor` before starting the service. Start the service, sign in, open a known attachment, and verify the expected sharing permissions before switching traffic.

## Upgrade

1. Read the [release notes](https://github.com/ykhrustalev/lifecontext/releases) and take a fresh backup. Record the release tag and binary checksum or image digest.
2. Stop the application and keep PostgreSQL running. Install the [verified binary](../SECURITY.md#verify-a-linux-binary) or select the new image.
3. Apply the new binary's `roles-sql` output as a cluster administrator connected to `context`. With Compose, use `docker compose run --rm -T lifecontext roles-sql | docker compose exec -T postgres psql -U postgres -d context -v ON_ERROR_STOP=1`.
4. Run `lifecontext status`, `lifecontext migrate`, and `lifecontext check` as the database owner. If upgrading from personal-only embeddings, [migrate the configuration and review enrollment](#manage-enrollment) before restarting.
5. Start the application and repeat the [service checks](#check-the-service).

An upgrade that introduces configurable search languages starts with the database's default configuration only. If your items use other languages, set them with `lifecontext search-languages --set` after migrating.

If the upgrade fails, keep writes paused. Use `lifecontext revert --dry-run` to inspect the proposed rollback. Some migrations are irreversible. In that case, restore the pre-upgrade backup with the matching release.
