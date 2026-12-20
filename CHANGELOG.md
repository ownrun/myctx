# Changelog

## Unreleased

Rust callers of `myctx-console` should use `ConsoleState` in place of `SourcesState`. Pass optional source services through `Option<SourcesHandle>` in both the console and `ServerComponents`.

Use `FilesState::with_registry` to build file services and pass `files.transfers.clone()` to `ConsoleState`. The shared `FileTransfers` replaces the separate multipart service and transfer semaphore. Raw uploads return HTTP 503 when no transfer slot becomes available within the shared wait limit.

Use `ShortDescription::MAX_CHARS` in place of `MAX_SHORT_DESCRIPTION_CHARS`. Uploads use `ShortDescription::truncate` to trim and shorten free-form text. Strict fields continue to use `ShortDescription::try_new`.

## v0.1.0-rc.4

**Breaking change for existing installations.** The same versioned note is now called a document throughout myctx. IDs, history, attachments, sharing, secret approvals and embeddings carry over. Old API names have no aliases.

[Back up the instance](docs/operations/backup-and-restore.md#back-up-the-instance) and stop all myctx processes. Run `myctx migrate` with the new binary before restarting. Allow time for the migration to update audit table names and rebuild the history index. If you need to roll back this rename, keep writes paused and use the new binary to run `myctx revert --to 20261220000022 --yes` before restoring the previous release.

- Refresh MCP tools and update saved prompts and integrations. For example, `search_items` becomes `search_documents`, `item_id` becomes `document_id`, and `items` collections become `documents`. Use `paperless_document_id` for the numeric ID in Paperless.
- Update proxy routes and HTTP clients from `/api/content/items` to `/api/content/documents`. The agent access response now lists `documents` in place of `records`. Existing bookmarks and Markdown links still open. The console writes new links with `document=`.
- Update admin scripts to use `transfer-document` and `--personal-documents`. In SQL, use `context.documents` and `document_id`. The SQL in earlier release notes uses the schema of that release.

**Semantic search.** On databases with pgvector, migration rewrites the document and attachment embedding tables using native vectors. Plan for exclusive locks and extra disk space during the upgrade. Existing coordinates and enrollments carry over without re-encoding. Databases without pgvector retain array storage. If you [enable pgvector later](docs/operations/search.md#compose-with-semantic-search), rerun `myctx migrate` during maintenance.

**Input validation.** MCP trims document titles before saving and rejects embedded control characters in titles, link notes, and circle and file descriptions. Secret reads still match field names exactly.

**Rust library callers.** The MCP schema module is now private. MCP clients can still discover tools through `tools/list`. Use `myctx_types::validated::MAX_SHORT_DESCRIPTION_CHARS` for file descriptions. The store now applies the file and link limits internally, so remove those arguments from document detail queries. Use `SecretFieldKey` for field targets. Group import settings in `myctx_sources::sync::ImportOptions`. Use `ImapMessageFetchRef` for individual messages and `ThreadMessages::parse` for threads. Email previews return `EmailAttachmentMeta`. Key initialization and rotation both return `KeysInitOutcome`. Circle and space names share `MAX_SPACE_NAME_LEN`.

## v0.1.0-rc.3

**Unified search.** Apply the migrations before starting the server. Existing embedding enrollments stay notes-only until an operator [upgrades them](docs/operations/search.md#manage-enrollment). Review [file indexing and plaintext storage](docs/operations/search.md#index-pdf-text-and-scans) and [encoder settings](docs/setup.md#embeddings-and-semantic-search) before upgrading. New Paperless imports keep OCR with the file when the importer has file access. New email imports list attachment counts in the note. Older imports may contain OCR and filenames in the note and its history. Review their sharing before relying on file protection. The upgrade preserves existing notes.

**HTTP/1.1 only.** The listener no longer accepts cleartext HTTP/2, and outbound requests use HTTP/1.1. A proxy configured to reach myctx with `h2c` must use `http`.

**Moving a record needs the sharing scope.** `manage_item` with `move_space` now requires `sharing:write`, as the [sharing guide](docs/sharing.md) describes. Before, `context:write` was enough, and an agent limited to selected documents could move a selected record into a circle outside its selection. Agents that move records need a sign-in that includes `sharing:write`. The Console is unaffected.

**Import keys are reserved.** Only the owner of a mail or Paperless source can set an `external_key` in the form that source's imports use: `email:`, `thread:` or `paperless:` followed by the source ID. Before, another user could set such a key on a record, and an on-demand import then wrote the owner's mail thread into that record. Other writers can still edit an imported record by ID.

Apply migrations before starting the new servers. The guard does not remove keys that were set before the upgrade. To list them, run this as the PostgreSQL administrator. Renamed or merged accounts can appear as false matches.

```sql
SELECT i.id, i.space, i.external_key, a.action, a.changed_by AS key_set_by,
       u.username AS source_owner, a.changed_at
FROM context.audit_log a
JOIN context.items i ON i.id = a.item_id AND i.external_key = a.new_data->>'external_key'
LEFT JOIN ingest.sources s
  ON s.id = substring(i.external_key from '^(?:email|thread|paperless):([0-9a-f]{32}):')::uuid
LEFT JOIN context.users u ON u.id = s.owner_user_id
WHERE a.table_name = 'context.items'
  AND i.external_key ~ '^(email|thread|paperless):[0-9a-f]{32}:'
  AND (a.action = 'INSERT' OR 'external_key' = ANY (a.changed_fields))
  AND a.changed_by IS DISTINCT FROM u.username
  AND a.changed_by NOT IN ('postgres', 'context')
ORDER BY a.changed_at;
```

**Thread replies stay with their audience.** An on-demand import adds new replies to an already imported thread only when everyone who can read that record can also read the destination you chose. Otherwise the import stops with a message that names the record. Before, a sender could reference an older thread so that a new conversation was written into a record shared with them. Private threads are unaffected.

**Signing in after a sign-out.** A Console sign-in no longer fails after **Sign out all**, `myctx users revoke-sessions` or an identity provider logout when the provider reuses its own session. A sign-in that was already in progress when the sign-out happened is refused once with a message. [Revoking sessions](docs/operations.md) does not end the session at the identity provider.

**Sign-in cleanup.** Expired sign-in transactions, web sessions and logout tokens are removed every minute instead of hourly.

**Mail sync keeps what it fetched.** Background mail sync now fetches one message per command and keeps the messages it fetched when a pass stops early. It continues from there on the next poll. Before, a few large messages could fail every pass and stop a mailbox from syncing. A source that exceeds its sync deadline now records an error and backs off.

**Stalled downloads release their slot.** A file download ends when its client accepts no data for several minutes, so stalled downloads no longer hold the shared transfer slots until a restart. A download paused for longer must be resumed or started again. A stalled one-time secret-file download needs a new approval.

**Interrupted uploads are kept.** When finishing a large upload fails part-way, the Console and the upload page now retry, then pause and keep the upload. Before, the Console discarded it. The server can still refuse to finish for about 15 minutes. Press **Resume** after that.

**RC1 import steps.** The [Moving from v0.1.0-rc.1](#moving-from-v010-rc1) steps now revert the new database to the base migration before the import and run `myctx migrate` after it. The rc.2 steps always failed at the import.

**Search needs a UTF-8 character type.** The [setup guide](docs/setup.md) now states that the database needs an `LC_CTYPE` other than `C`. Typo-tolerant search finds nothing for non-ASCII text otherwise.

## v0.1.0-rc.2

Agents can save notes and files and share selected records. [Secret reads](docs/sharing.md#vault-access-and-attachments) require approval under **Secrets**. Choose one read or persistent access for that OAuth client across your devices. Upgrading from the earlier preview retires pending requests, timed grants and installation grants. Rollback revokes persistent grants. Remove `server.trusted_secret_clients` and `auth.external_as.trust_agent_id` from preview configurations.

**Upgrading the approval preview.** Valid persistent client grants keep their original account and field. Pending requests and unused one-time grants must be requested again when upgrading to the shared binding key. Existing agent detail bookmarks change because linked accounts now have separate entries. Rolling back this migration keeps one name per client registration.

The Console reports automatic cleanup of pending and one-time approvals as system invalidations. For earlier preview upgrades, the correction uses the transaction that created the shared key and preserves the original audit records. Restored databases may lack this evidence, in which case the original attribution remains. Apply migrations before starting the new servers.

**MCP compatibility.** Refresh the tool list. Move `set_secret` calls and historical reads to the web console. Pass a record ID and either a single key or a protected file ID to `get_secret`. Existing attachments remain ordinary until marked [secret](docs/sharing.md#protect-an-attachment). Downgrading is blocked while protected files or protected upload records exist. Stop old servers before migrating. Rolling back drops approvals and restores the previous vault permissions, so disable secrets before rollback.

**File history and field approvals.** [File history](docs/using.md#replace-or-restore-a-file) starts with the current attachment. Previous replacements lack a recorded relationship and stay separate. Downgrade is blocked once an attachment has multiple revisions. Editing a field keeps unrelated approvals. [Circle history](docs/sharing.md#6-what-new-members-can-see) now starts at the later of membership and linking, including for existing members.

### Moving from v0.1.0-rc.1

**Use a fresh database.** The PostgreSQL roles, encrypted store format and connector credential binding changed. RC1 keeps its original migration and binaries in [its release](https://github.com/ownrun/myctx/releases/tag/v0.1.0-rc.1). Keep them for recovery. For a disposable demo, start with new volumes.

1. Finish or abort uploads, stop writes and [back up](docs/operations/backup-and-restore.md). Work on an isolated RC1 restore. Keep the original database, stores and keys intact for rollback.
2. For encrypted files, use the RC1 binary to run `myctx migrate-blobs --from OLD --to local --verify` for each encrypted store. The temporary local store holds plaintext. Use an encrypted, access-restricted staging volume and keep the service offline.
3. Prepare an empty [new installation](docs/setup.md) through the database migration. Leave the app stopped. Use fresh runtime credentials and keep your OIDC issuer and client settings. Then, as [database owner](docs/operations.md#run-administration-commands), run `myctx revert --to 20261218000002 --yes`. The RC1 data matches that base schema, and the import refuses any other.
4. As the PostgreSQL administrator, export only the application data and import it once. Replace `rc1` and `myctx_new` with the source and destination database names. Run from the new checkout, with the dump on the protected staging volume.

   ```sh
   umask 077
   dump=$(mktemp /path/to/staging/rc1.XXXXXXXX)
   pg_dump -d rc1 --data-only --disable-triggers -n context -n vault -n mcp -n ingest -f "$dump" &&
     psql -X -d myctx_new -v dump_file="$dump" -f examples/upgrade/rc1.sql
   ```

   Then, as database owner, run `myctx migrate` before anything else. The base schema has no secret approvals, so do not start the app until `myctx status` shows no `pending` migration.

5. Restore the local store. For encrypted storage, [initialize new stores](docs/operations/storage.md) with new directories or bucket prefixes, then run `myctx migrate-blobs --from local --to NEW --verify`. Run `myctx check`, `myctx verify-blobs --all-stores` and the [service checks](docs/operations.md#check-the-service) before reopening access.
6. The import disables connectors. Have each owner replace their credentials in the console before resuming sync. Verify notes, permissions and files, then retire staging data. If verification fails, keep writes paused and return to RC1 with its original data.
