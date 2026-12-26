# Changelog

## Unreleased

### Files

Files with the same contents now share one stored copy. Each file keeps its own name, versions and access, and still counts in full against its owner's quota. Files behave the same in every storage backend. See [decision 0015](docs/decisions/0015-shared-contents.md).

- Importing an email thread again does not add a secret attachment as an ordinary file ([#294](https://github.com/ownrun/myctx/issues/294)).
- A document can have several files with the same contents. Before, unencrypted local storage refused the second one.
- New uploads always go to a file store. `files.inline_threshold_bytes` has no effect.
- Moving a secret file to another store no longer ends the approvals to open it ([#219](https://github.com/ownrun/myctx/issues/219)).
- `migrate-blobs` and `keys rotate-gen` record the size of old files that had none. These files then count against the quota.
- Text imported from Paperless-ngx is still there after a file is archived and restored. Before, it was lost if myctx could not read the text from the file itself.
- `gc-blobs` cannot delete contents that an upload to an unencrypted local store is about to use ([#227](https://github.com/ownrun/myctx/issues/227)).
- Reading a whole file from an unencrypted local store fails if its contents were damaged on disk. Uploading the same contents again repairs them. `gc-blobs` no longer scans such a store again for every 1000 files ([#228](https://github.com/ownrun/myctx/issues/228)).
- The worker always reads the text of `.txt`, `.json` and other text files for search if they are stored unencrypted and not secret. Before, it needed the PDF service or semantic search. After the upgrade, it also reads the files that you already have. See [what it reads](docs/operations/search.md#index-pdf-text-and-scans).
- The optional PDF service is gone, with `compose.pdf.yaml` and `MYCTX_PDF_EXTRACTOR_URL`. **If you use it, remove both from your setup before you upgrade.** Text that it saved stays searchable. New PDFs are found by their name and description, or by the text that Paperless-ngx supplies. Text files in an encrypted store and secret files are now read only with semantic search for files.
- Uploads to an encrypted local store no longer wait or fail while `gc-blobs` or `keys` runs. The file `.maintenance.lock` is gone. In an existing store it does nothing, and you can delete it if you will not go back to an older version.
- To open a store made with this version, v0.1.10 needs an empty file `.maintenance.lock` with mode `0600` in it.
- If `keys rewrap` on a local store was stopped halfway, the next run names the leftover file to delete. The old key still works.
- File names can have up to 1024 characters. Before, the limit was 200. A download shortens the name to 255 bytes, which common file systems allow. A shortened name keeps its extension.
- The API and MCP tools no longer return the internal address of a stored file. Links to other systems are still returned.
- `migrate-blobs`, `verify-blobs` and `keys rotate-gen` count stored contents instead of files. In their JSON output, a failure has `sha256` and `uri` instead of the file ID.

### Secrets

The setting `server.allow_secrets` is gone. **Delete it from your configuration before you upgrade.** In the standalone stack, that is in `compose.yaml`. myctx does not start with a setting it does not know.

- Secret files always work. Secret fields work when the server has [a key](docs/operations/secrets.md#enable-secrets).
- If the setting was off on your server, this is new: people can mark files as secret in the console. Assistants that can read a document see the names of its secret files and secret fields and can ask for them, but get nothing until the person approves. With semantic search for files, the server also reads the text of secret files. A [local provider](docs/operations/search.md#optional-semantic-search) for semantic search also gets that text and the names.
- `myctx serve` no longer stops if the key is missing. If the database holds secret fields, it logs a warning.
- `/api/me` no longer returns `allow_secrets`.
- After you save or restore secret fields, the console says if nothing changed. Before, it always said that it saved a version.

Secret fields now work like files: each has its own versions and history. See [decision 0016](docs/decisions/0016-vault-entries-and-versions.md).

- **People who can read a document now also see the secret values that were current when they got access, after these are replaced.** Before, they saw only values saved later. This also applies to people who have access already. See [what new members can see](docs/sharing.md#what-new-members-can-see).
- You can remove the last secret field of a document. You can restore a removed field, and restoring one field no longer changes the others.
- A document counts as having a secret only while it has a current secret field or file. Removed fields and archived files no longer show the lock or ask for `confirm_share_secret`.
- Two people who change different fields at the same time no longer block each other. If both change the same field, the second save is refused and nothing is overwritten, also when the person presses save again ([#252](https://github.com/ownrun/myctx/issues/252)).
- The owners of a document also see who opened its secret files in the console.
- The history in the console lists each field with its name instead of a version number for all fields.
- Requests to `/api/content/documents/{id}/secret` and the routes below it name the fields they open, change and remove. The MCP tools are the same.
- `myctx db encrypt-secrets` is gone. Only databases older than v0.1.10 need it, and v0.1.10 still has it.

### Database setup

- `myctx db bootstrap` can set up a database with any name, and work with an administrator that is not called `postgres`. Use `--database` or `PGDATABASE`, and `--admin-user` or `POSTGRES_USER`. If your setup job already has one of these variables, check that its value is right. Before, the job ignored them.
- `myctx db roles-sql` is now `myctx db setup-sql`. The old name still works. It prepares the whole database: roles, extensions and the owner. Running it again corrects the settings of the roles.
- Only the database owner, the server, superusers and the administrator that ran the setup can connect to the myctx database.
- The server uses one database role for requests, `myctx_user`. Files and secrets are protected by the scopes of the token, as before.
- The database checks names, titles, roles, email addresses, file types and similar texts with the same rules as the server. `myctx db migrate` stops without changing anything if a stored value breaks one of them, and names the rule.
- Commands that work on data, such as `myctx gc-blobs` and `myctx users`, stop if the database belongs to another version of myctx. `myctx db check` now fails in that case too.
- `myctx db check` and the start of the server now do the same check of the roles and rights in the database, and list everything that is wrong. They also find roles with too many rights, a wrong database owner and the right to create objects.
- `myctx db migrate` restores changed rights on tables and functions. Before, it did nothing if the version was the same.

### Background jobs

`myctx serve` no longer runs background jobs. The new command `myctx worker` indexes files and documents, syncs sources and deletes expired data. To run everything in one process as before, use `myctx serve --with-worker`. The image does this unless you give it another command. See [background jobs](docs/operations.md#background-jobs).

A source no longer reports "already in progress in another process" for a while after its sync was cancelled at the wrong moment.

### Limits

- A secret can have any number of fields. Its total size is still limited.
- A search can filter by up to 50 tags, as many as a document can have. Before, the limit was 10 in the web console and 20 in the MCP tool.
- The MCP tool can archive up to 100 documents at once, like the web console. Before, the limit was 50.
- The database now refuses a document text of more than 250,000 characters. The console and the MCP tools already did. `myctx db migrate` stops without changing anything if a stored text is longer.
- Every reason for a change can have up to 500 characters. Before, the MCP tools and imports allowed 200.

### Sign-in

- If the sign-in service starts after myctx, as in the one-click installation, people can sign in about 5 seconds after it is ready. Before, sign-in could fail for a minute after every start.
- Removing a sign-in identity that is already gone answers "not found". Before, the server reported an internal error.

### Upgrade from v0.1.10

Delete `allow_secrets` from your configuration, or the new version [does not start](#secrets). Back up the database and the file stores first. `myctx db migrate` moves the contents out of the file records. Follow the [upgrade guide](docs/operations.md#upgrade). If the migration stops because a file has no valid checksum, it has changed nothing. Correct that file and run it again. If it stops because secret values are not encrypted, [encrypt them](#encrypt-existing-secrets) with v0.1.10 first.

People who can read a document will also see the secret values that were current when they got access, even if you replaced them since. If someone should not see such a value, remove their access before the upgrade. See [what new members can see](docs/sharing.md#what-new-members-can-see).

Waiting requests of assistants and unused **Allow once** approvals end with the upgrade. **Always allow** stays.

If you use another login for the database, for example for backups, monitoring or as an administrator without superuser, run `GRANT CONNECT ON DATABASE context TO` that login once.

Decide where the [background jobs](docs/operations.md#background-jobs) run. Without this step, new documents do not reach semantic search and sources no longer sync by themselves:

- **Compose:** the new `docker-compose.yml` has a `worker` service. Settings that you added to `myctx` in your own override file also have to be there. Start both with `docker compose up -d --wait myctx worker`.
- **systemd:** [add the second unit](docs/setup.md#systemd-worker), or add `--with-worker` after `serve` in the unit you have.
- **Railway, and other setups with their own start command:** add `--with-worker` after `serve`.
- **The one-click Compose stack, Coolify and Dokploy:** nothing to do.

**Never run `myctx gc-blobs` of v0.1.10 or earlier on the upgraded database. It would delete the stored files.** It looks for them where the old version kept them, finds none in use and does not notice the upgrade. If a scheduled job runs it, stop that job before the upgrade and give it the new version before you start it again.

Then, as the [database owner](docs/operations.md#run-administration-commands):

1. If you have an encrypted store, check it before the next `myctx gc-blobs`. Where the same contents were stored more than once, one copy stays in use, and `gc-blobs` deletes the others.

   ```sh
   myctx verify-blobs --all-stores
   ```

2. If you ever made an imported attachment secret, look for ordinary copies that a later import added. The upgrade does not change them. In the console, choose **Make secret** for each file that this lists.

   ```sql
   SELECT e.document_id, f.id, f.filename
   FROM vault.entries e JOIN vault.file_versions f ON f.entry_id = e.id
   WHERE NOT e.is_secret AND e.archived_at IS NULL AND f.replaced_at IS NULL AND EXISTS (
     SELECT FROM vault.entries s JOIN vault.file_versions v ON v.entry_id = s.id
     WHERE s.is_secret AND s.document_id = e.document_id AND v.checksum = f.checksum
   );
   ```

3. If you had set `files.inline_threshold_bytes`, remove it from `config.toml`. Small files that are already in the database still open, but are not encrypted there. To move them into a store, run this with the name of your store. They cannot be moved back.

   ```sh
   myctx migrate-blobs --from database --to STORE
   ```

`myctx db revert` stops if a document has the same contents or the same link to another system twice, or a file name has more than 200 characters. After it, one save that changed several secret fields can appear as several versions. The current values stay the same. Once you are sure you will not go back to v0.1.10, you can run `DROP ROLE myctx_vault` as `postgres`. Nothing uses this role after the upgrade.

## v0.1.10

This release encrypts secret values in the database and moves the access rules into readable files. The upgrade needs a few extra steps and a short stop. Back up first.

### Upgrade from v0.1.9

Follow the [upgrade guide](docs/operations.md#upgrade), with these extra steps while myctx is stopped:

1. Rename the duration settings in `config.toml`. The new server does not start with the old names. Files made from the v0.1.9 template have these four under `[auth.sessions]`:

   | Old | New |
   | --- | --- |
   | `idle_ttl_secs = 604800` | `idle_ttl = "7d"` |
   | `absolute_ttl_secs = 2592000` | `absolute_ttl = "30d"` |
   | `eligibility_recheck_ttl_secs = 86400` | `eligibility_recheck_ttl = "24h"` |
   | `fresh_auth_ttl_secs = 600` | `fresh_auth_ttl = "10m"` |

   Change every other setting that ends in `_secs` or `_ms` the same way. Remove the ending and write the value with its unit, such as `"500ms"` or `"30s"`.
2. Before you run `myctx db migrate` of the new version, run the one of the last version before the migrations were combined. No release contains it, so build it:

   ```sh
   git checkout 7ee2529d61399fd9d8463b369ec0640b461fa8ec
   cargo build --release --locked -p myctx
   DATABASE_URL="postgresql:///context?host=/run/postgresql" target/release/myctx db migrate
   ```

   Then return to the new version and continue with the upgrade guide. This step cuts file names to 200 characters, including the extension. Without it the new `myctx db migrate` stops and changes nothing.
3. If your server ever stored secrets, [encrypt them](#encrypt-existing-secrets) after `myctx db migrate`.

### Encrypt existing secrets

If your server ever stored secrets, do this during the [upgrade](docs/operations.md#upgrade), after `myctx db migrate` and before you start the server. It does not start while readable values remain.

1. Do steps 1 to 3 of [Enable secrets](docs/operations/secrets.md#enable-secrets): create the key, back it up and set its variable. Without the key, the secrets are lost.
2. Encrypt the values.

   With Docker Compose, from `examples/integrations/docker/`:

   ```sh
   docker compose run --rm \
     -v "$PWD/secrets/owner_url:/run/secrets/owner_url:ro" \
     -e DATABASE_URL_FILE=/run/secrets/owner_url \
     myctx db encrypt-secrets
   ```

   On a host. The database owner may not read the key file, so root passes the key on:

   ```sh
   sudo sh -c 'MYCTX_SECRETS_KEY=$(cat /etc/myctx/secrets_key) \
     DATABASE_URL="postgresql:///context?host=/run/postgresql" \
     runuser -u context -- /usr/local/bin/myctx db encrypt-secrets'
   ```

3. Start the server and reveal one secret in the console to check it.
4. Older backups still contain readable values. This includes database dumps, restic and disk snapshots, and archived WAL. Keep the last backup from before the upgrade until you are sure that you will not go back to v0.1.9. Then delete all of them. Automatic cleanup can keep snapshots for months.

Approvals and version history stay as they are. If the command stops early, for example because a backup is still running, run it again with the same key. To go back to v0.1.9 afterwards, [restore the backup](docs/operations/backup-and-restore.md#go-back-to-a-backup) from before the upgrade.

### Changes

`myctx db migrate` now changes everything in one transaction. If an upgrade fails, the database stays as it was. The roles from `myctx db roles-sql` must exist first, as the setup guide already says.

The history now records who made a change by their account, not by their name. After a rename it shows the current name, and someone who takes the old name no longer appears in it. The Console shows "administrator or server" when a change was not made by a person. The API and MCP tools return an empty name then.

No username or circle name is reserved any more, so `spaceship` and `postgres` are fine.

The access rules are now readable files in [`database/sql/rules/`](database/sql/rules/), one for each topic.

Secret values, including their earlier versions, are now encrypted in the database. A copy of the database no longer reveals them. Servers that use secrets need a [new key](docs/operations/secrets.md) and one extra step during the upgrade.

`auth.external_as.introspection_url` may now be on a private address. Before, the server accepted the setting but then rejected every token.

`myctx healthcheck` no longer goes through a proxy set with `HTTP_PROXY`.

`myctx --version` prints the version.

The one-click install with bundled sign-in now uses Rauthy 0.38.5, which fixes several [security problems](https://github.com/sebadob/rauthy/releases/tag/v0.38.5). An existing install keeps its version until you change it: [back up](docs/operations/backup-and-restore.md#back-up-the-instance), set the image tag in its `rauthy.yaml` to `0.38.5` and run `docker compose up -d --wait`. For a new install, download `install.py` again, because an older copy looks for a file that has a new name.

Text files that are not UTF-8 are now indexed as far as they can be read. A file that cannot be read at all, such as a damaged PDF, is tried again once a day instead of every minute.

The space menus on Documents and Files offer the spaces of documents that others shared directly with you, also when you are in no circle. The filter on Files keeps its focus when you clear it.

An upload link works again at once after a request with an invalid `expected_sha256`.

With `RUST_LOG` set to `trace`, or to `trace` for `async_imap`, the server wrote IMAP passwords to its log in plain text, and could write emails too. It no longer can at any level. The default and the documented settings were not affected. If you used trace logging with an email source, delete those logs and change the mailbox password.

PostgreSQL now refuses an assistant when the server does not pass on its ID. Before, such a mistake in the server would have lifted the assistant's limits. No such mistake is known. Stop myctx before you upgrade the database, because mail sync and indexing in older versions fail with the new rule.

PostgreSQL now also decides who can reach a mail or Paperless source, as it already does for documents. Before, only the server checked that. An older server does not start on the upgraded database.

`myctx db bootstrap` now also sets up servers whose administrator is not a superuser, as on managed PostgreSQL. It needs the administrator password only for the first setup, never sends the passwords it sets in readable form, and reports a wrong owner password. If it reports that `myctx_mcp` is disabled, an older version was interrupted during setup. The message says how to continue.

A resumable upload no longer stays blocked for up to five minutes when the connection drops just as a part begins.

The server now starts only if the database has exactly the migrations and access rules of its version. Otherwise it names the first migration that is missing, failed or changed, or the newest one that it does not know. Run `myctx db migrate` before you start a new version.

Secret fields are easier to find. A search for `password wifi` or `home wifi password` now finds the field `wifi_password` in the note **Home**. When secrets are enabled, `get_document` lists the names of a document's secret fields in `secret_fields`, so an assistant no longer has to guess the name for `get_secret`.

Mail and Paperless sources and sign-in endpoints now refuse every IPv6 address outside `2000::/3`, the block that public addresses come from, and also the reserved ranges `2001::/23` and `3fff::/20` inside it. `sources.allowed_private_hosts` accepts IPv6 addresses with or without brackets for both source types.

The server now also refuses to start when it holds only some of the table permissions it needs. Before, one of them was enough to pass the check, and saving or signing in could fail later.

`myctx keys drain-uploads` now fails if it could not remove an upload's data from S3. Before, it only logged a warning, and a script that followed the key compromise guide went on. A second run does not retry the removal, so remove the data at the listed keys by hand.

PostgreSQL now enforces the same length, trimming, casing and control-character rules as the server for document spaces, titles, tags, external and user keys, attachment and upload filenames, and IMAP folder cursors. Any existing rows outside those limits are normalized in place during `myctx db migrate` without changing document versions, history or update times.

## v0.1.9

This release fixes several security problems. Back up first and read the steps below, because some settings and permissions change.

### Before you upgrade

1. If `files.download_ttl_secs` is above 3600, lower it. Otherwise the new server does not start.
2. Run the query under **Check document keys** and keep the result. After the upgrade it no longer finds these documents.
3. Commands for the database owner now need a direct login as `context`. They refuse `postgres`, the administrator of a managed database and `SET ROLE context`. If you connect with a password and `context` has none, set one as the administrator. If you ever ran `myctx db migrate` with another login, the upgrade stops with a permission error. Back up and [restore as `context`](docs/operations/backup-and-restore.md#restore-a-backup) into an empty database first.
4. Stop every server on an older version, then follow the [upgrade guide](docs/operations.md#upgrade). Take `roles.sql` from this release if you apply it again, and run `myctx db migrate` after it.

Afterwards, sign in again with the assistants that need more permissions than before:

- To manage circles: `sharing:write`.
- To sync mail or turn on automatic sync: `context:write`, and `vault:write` if the source saves attachments.

If your provider issues only standard scopes, add these to `default_scopes` in `config.toml` instead and restart. `sharing:write` and `context:write` also need `context:read`, and `vault:write` needs `vault:read`. This gives them to every assistant whose token has no myctx scopes.

To go back to v0.1.8, see [undo an upgrade](docs/operations.md#undo-an-upgrade). It reopens the problems fixed here.

#### Check document keys

List documents in personal spaces that others can still read and whose key someone else may have chosen. Run this as the database owner:

```sql
SELECT d.id, d.space, d.external_key, d.created_by
FROM context.documents d
JOIN context.users u ON u.username = d.space
WHERE d.external_key IS NOT NULL
  AND (d.created_by <> d.space OR EXISTS (
    SELECT FROM context.audit_log a
    WHERE a.document_id = d.id AND a.table_name = 'context.documents'
      AND 'external_key' = ANY(a.changed_fields) AND a.changed_by <> d.space))
  AND (EXISTS (SELECT FROM context.document_members m WHERE m.document_id = d.id AND m.user_id <> u.id)
    OR EXISTS (SELECT FROM context.document_circles c WHERE c.document_id = d.id));
```

If the owner of the space does not recognize a key, check the body and history of that document for text saved there by mistake. You do not need to clear the key. The upgrade gives it to the person who last set it, so it no longer affects anyone else's saves. Documents of a renamed user can appear even when that user chose the key.

### Security

- **Document keys.** A user could place a document they could still read in another user's personal space under a chosen `external_key`. The other user's next save under that key then went into the shared document. Keys now belong to the person who set them. This needed an account on the same server and a guessed key.
- **Former owners.** Someone who was giving up or losing ownership of a document could regain access, even as an owner, by sharing it again at the same moment with themselves or one of their circles. PostgreSQL now checks ownership again after it has locked the document.
- **File links.** Anyone who saw a link to an ordinary file from an assistant could open the file until the link expired. These links now need a sign-in and access to the file. They hold no token and work for as long as the person can read the file. Links issued before the upgrade stop working. The link for an approved download of a protected file still holds a token. It works once, without a sign-in, until it expires, so keep it private.
- **Circles.** An assistant limited to selected documents could archive, restore or change the settings of a selected circle that its user owns, which changes who can open the linked documents. This now needs `sharing:write` instead of `context:write`. Inviting, changing or removing members no longer needs `context:write` as well. `context:read` and `sharing:write` are enough.
- **Database login.** The runtime login could become the database owner through a temporary type. It can no longer create temporary objects. The migration applies this when `context` owns the database, as in every documented setup. Otherwise, run `REVOKE TEMPORARY ON DATABASE <name> FROM PUBLIC` as the database owner.
- **Database owner.** Someone who controls `context` could become the PostgreSQL administrator when an operator ran `roles.sql` or `myctx db bootstrap` again, or restored a backup as `postgres`. Neither runs code that `context` can change any more. Restore with the [new commands](docs/operations/backup-and-restore.md#restore-a-backup).
- **Unsaved edits.** Document edits that had not reached the server stayed in the browser tab after sign-out. The next person to sign in in that tab was offered them if they could edit the same document. They now belong to one person and are deleted at sign-out, or when the console finds that the session has ended. Check that your edits are saved before you sign out.

### Secrets and assistants

Inviting someone to a circle or restoring it now asks first when a document in the circle has a secret. Assistants get `SECRET_SHARE_CONFIRMATION_REQUIRED` and repeat the call with `confirm_share_secret` after the person agrees.

A request to read a secret now also shows the document's earlier title if it was renamed since the secret was saved or shared with you.

Owners of a document now see who read its secrets, when and through which agent. The list shows the latest 50 reads since the owner got access, including reads from before the upgrade that are still in the logs. Opening a secret file in the console is not recorded.

Turn on **Limit new agents** under **Agents** to give agents that connect for the first time no access until you select documents for them.

An assistant that gives no name and identifies itself with a web address is now listed by its host name, such as `example.com`. The upgrade also renames assistants already listed by their address, except those you named yourself. **Details** in an approval request still shows the full address.

Links to approve a secret are shorter and start with `/a/`. Links issued before the upgrade still work until the request expires.

### Documents and files

Each person now has their own document keys. Nobody else can see your `external_key` or change it. In a circle, a save under a key that another member uses there is refused with the ID of that document. Update it by ID with the same `external_key` to use the key too. A key ends when its document leaves the space, and restoring an archived document no longer fails when a newer one has its key. See [the design](docs/decisions/0008-document-keys.md).

The migration gives each existing key to the user who last set it. It drops a key and logs a warning when it cannot identify that user. Email and Paperless keys stay as they are.

Saving a document by `external_key` keeps the body, tags and dates that the request leaves out. Send an empty value to clear the body or tags, and use `clear_fields` with the document ID to clear a date. Importing part of a saved email thread is now refused instead of dropping the messages left out.

A document that never ends now has no end date. The upgrade clears start and end dates after 9999-12-30 22:00 UTC, such as 9999-12-31, and infinite ones. New ones are refused. The audit log keeps the original values.

Agents and scripts can download files without a browser, in one request or in chunks. `get_file` now also returns `raw_download_url` and `raw_download_header`. Send the header with the request and keep it private. It works for five minutes, then the agent calls `get_file` again. See [the design](docs/decisions/0009-large-file-delivery.md).

The default `files.download_ttl_secs` is now 300 instead of 900. It also covers approved downloads of protected files. The highest value is 3600.

The upload form works in Chrome again, which refused it with `403`.

### Search, accounts and console

Semantic search can use DeepInfra, Novita, OpenRouter, OVHcloud or SiliconFlow as well as Cloudflare. They run the same model, so [changing host](docs/operations/search.md#change-host) keeps the stored vectors. `myctx embeddings check` tests a provider first. When a provider fails during a search, the server now logs why.

`myctx users merge` keeps the dates on which the old account got access. Before, the merged account could lose sight of older versions. Earlier merges are not repaired, but the versions are still in the audit log.

Each person who becomes a joint owner of a document now has an entry in the audit log.

Startup no longer reads the whole audit log, which could stop a server with a long history from restarting.

The console now stops you from leaving circles, connectors or agent settings with unsaved changes. Long result lists in the command palette no longer overlap, and menus on phones no longer open behind other bars. Menus and side panels work better with a keyboard and screen reader. **Email Feed** is now always called **Feed**.

## v0.1.8

Attachment previews for long files now index word lists by page section so search can generate excerpts without reading entire pages.

The WebAssembly console builds on demand instead of committing generated assets to Git, splits stylesheets into ordered domain partials, decomposes shell, feed, document, and file views into reusable `myctx-ui` components and testable models, and caches the web build stage in CI.

## v0.1.7

The embedded Web Console now runs on Leptos WebAssembly with unified UI widgets and pure-Rust Chrome end-to-end browser tests, replacing the Svelte frontend.

Each embedding model now supports its own semantic distance cutoff (`max_distance`) instead of sharing a single global threshold, backed by search relevance regression tests.

## v0.1.6

Checked file access once per query when searching files.

Replaced explicit `for` and `while` loops across workspace crates and tests with iterator combinators and `StreamReader`, and enforced functional iteration with Dylint.

## v0.1.5

Unified keyword ranking and document grant checks onto a single search path, indexed long attachment pages with trigrams and word matching, and disabled PostgreSQL JIT compilation inside user transactions to lower search latency.

Added opt-in unauthenticated MCP tool listing, made backchannel logout retryable, preserved typed Rust errors (enforced with Dylint), and refreshed Rust dependencies.

Completed Leptos WebAssembly frontend feature, visual, responsive, and interaction parity across documents, files, circles, sources, approvals, and settings.

## v0.1.4

Batched semantic search access checks in PostgreSQL and deferred attachment resolution until after hybrid rank fusion.

Enforced Rust workspace dependency boundaries with `cargo-strata`, enabled additional Rust and Clippy correctness lints across all targets with zero lint suppressions, and matched S3 blob error variants explicitly.

Expanded the Leptos WebAssembly frontend with strict-CSP styling, shell/auth parity, and upload guards, and sped up Compose startup verification and PR WebAssembly builds.

## v0.1.3

Sped up keyword ranking by rendering attachment excerpts only for the final page, streamed semantic scores, and accelerated permission checks for small agent selections.

Adopted validated domain types and closed-set enums across wire, server, and web crates, denied explicit panics across Rust targets, and returned typed errors from remaining runtime invariant checks.

Moved PostgreSQL migrations and SQL suites into a dedicated `postgres/` package and separated HTTP/MCP unit tests from database and worker tests.

## v0.1.2

Added `MYCTX_CONFIG_TOML` inline configuration support and zero-checkout deployment guides in `one-click-deploy/README.md`, built on the `myctx db` bootstrap CLI.

Fixed filtered search, precomputed searchable names, shared document grants across keyword ranking, and moved embedding updates onto a PostgreSQL queue with worker lease protection against stale publication.

File links and connector setup drafts now survive a server restart and work across [replicas](docs/architecture.md#where-data-lives). Drain old instances before switching traffic. Links and drafts issued by the previous version lived in memory and must be reissued after shutdown.

A single upload started before link expiry can finish while it makes progress. A retry of a completed single upload reports a conflict. The upload page distinguishes completed uploads, multipart uploads already started and exhausted retries. Repeating multipart initialization with the same link and declaration resumes the open session. Filtered email searches include only messages from the current query.

Upload checks no longer fetch the document title. For Rust callers of `myctx-files`, `verify_upload_preflight` now returns `Result<(), AppError>`. Form and raw upload parsing is internal to `myctx-http`.

Rust callers now mount file links through `myctx_http::file_links` and authentication routes through `myctx_http::oauth`. `myctx-files` accepts part streams and returns `UploadCompletion` on completion. Match `AppError::Upload` and `UploadErrorCode` for upload failures. The HTTP endpoints and response formats are unchanged.

## v0.1.1

Attachment text search now indexes extracted file pages with trigrams and defers document previews until after pagination. Embedding models can be registered and backfilled before switching semantic search over to the new model.

**Compose upgrade:** The example stack now requires an explicit `MYCTX_IMAGE`. If you used the automatic `latest` fallback, [select the image](docs/setup.md#choose-an-image) for your current version in `.env` before replacing the Compose file. Follow the [upgrade guide](docs/operations.md#upgrade) when ready to change versions.

Registration, identity linking and invitations validate verified OIDC addresses before storing them. Existing users can still sign in by issuer and subject if their provider sends an unusable email address. Oversized addresses are rejected instead of shortened. Local sign-in addresses at `localhost` remain supported.

Paperless tag filters and connection tests now read the full tag catalog. Unfiltered searches skip tag lookups for untagged results and stop once all referenced tags are found. Incomplete lookups report an error. Email imports use the document title limit and preserve the previous matching keys for messages without a Message-ID.

Uploads reject filenames that exceed the storage limit, including any extension required by the detected file type. Share-link uploads without a filename use "upload" with the detected extension. Supplied filenames must have a valid basename without embedded control characters. External attachment imports still shorten names to fit.

Email and Paperless imports now report invalid tags and reject merged tag sets that exceed the document limit. Scheduled email sync uses the same limit and retries the affected message after the rules are corrected. Paperless requires a name for every tag on a document before importing it.

Rust callers should handle the `Result` from `InviteTtlSeconds::from_hours` and the email and Paperless document preparation functions. Use `Tag::merge_list` in place of `normalize_tag_list` when combining tags from several sources.

File uploads now reject overlong or multiline audit reasons. Blank reasons still use the upload method's default. Rust callers can use the optional validated reason on `UploadCap` or call `reason_or` to supply a default.

The `myctx-console` crate is now `myctx-http` and re-exported from `myctx` as `myctx::http` in place of `myctx::console`. Rust callers of `myctx-http` should use `ConsoleState` in place of `SourcesState`. Pass optional source services through `Option<SourcesHandle>` in both the HTTP layer and `ServerComponents`.

Use `FilesState::with_registry` to build file services and pass `files.transfers.clone()` to `ConsoleState`. The shared `FileTransfers` replaces the separate multipart service and transfer semaphore. Raw uploads return HTTP 503 when no transfer slot becomes available within the shared wait limit.

Rust validation helpers and limits now live on their types. For editor limits, use `DocumentTitle::MAX_CHARS`, `Tag::MAX_CHARS`, `Tag::MAX_PER_DOCUMENT` and `ShortDescription::MAX_CHARS`. Other limits are private. Use `Tag::normalize_document_tags` for document writes, `SourceName::try_new` for connector names, and `Username::derive_candidate` for username defaults.

Use `try_new` for strict validation on `ShortDescription`, `DocumentTitle` and `DisplayName`. Call `try_truncated` to allow shortening at a character boundary. Both constructors reject embedded control characters. Upload descriptions now follow this rule even when an invalid character would have been dropped. Upload links require a strict description at creation and store a `ShortDescription` in `UploadCap`.

## v0.1.0

Initial public release of `myctx`.

- **Versioned documents and attachments:** Save, edit, link, and search Markdown notes and attached files across AI assistants and the embedded Web Console with full revision history and optimistic locking. See [daily workflows](docs/using.md).
- **PostgreSQL 18 row-level security and circles:** Enforce personal, direct, and shared circle access inside PostgreSQL across static runtime roles (`myctx_mcp`, `myctx_user`, `myctx_vault`). See [sharing and access](docs/sharing.md) and [architecture](docs/architecture.md).
- **Vault secrets and per-assistant approvals:** Protect secret fields and secret files behind explicit Web Console approvals (one-time or persistent per OAuth client), with optional per-assistant document and circle scoping. See [vault access and attachments](docs/sharing.md#vault-access-and-attachments).
- **Post-quantum encrypted blob storage:** Store attachments locally or on S3-compatible object storage with hybrid PQ `age` envelope encryption (`LCB2`), online key rotation, verification, and garbage collection. See [encrypted blob storage](docs/operations/storage.md).
- **Unified lexical and semantic search:** Search across document titles, bodies, filenames, descriptions, secret field names, and extracted text, with optional `pgvector` embeddings and local PDF/OCR extraction. See [search, OCR, and semantic search](docs/operations/search.md).
- **External OAuth 2.1 / OIDC and connectors:** Authenticate MCP clients and Web Console users via an external OAuth 2.1 / OIDC provider, and import threads or documents from IMAP and Paperless-ngx sources. See [setup](docs/setup.md).
