# Security and correctness review

Review date 2026-12-19, at commit `23b9f5f` (v0.1.0-rc.2)

Some weaknesses described here are not fixed yet. See the [open items](#3-open-items).

<!-- contents -->
**Contents** &nbsp; [1. What was reviewed](#1-what-was-reviewed) | [2. Status of the high and medium findings](#2-status-of-the-high-and-medium-findings) | [3. Open items](#3-open-items) | [4. Lessons from checking the fixes](#4-lessons-from-checking-the-fixes) | [5. All findings](#5-all-findings) | [6. Not reviewed](#6-not-reviewed)
<!-- /contents -->

## 1. What was reviewed

The whole workspace was read for security issues, logic errors, broken flows and security-relevant behaviour without a test. Line numbers refer to the commit above.

Nine auditors each read one subsystem, and five more read what the first pass had left unread. A second set of reviewers then tried to refute every finding. None was refuted outright, and about twenty were downgraded, mostly from medium to low.

The fixes for the high and medium findings were designed against the code and checked by a separate reviewer. Where possible they were then run: the SQL on a disposable PostgreSQL 18.7 cluster, the Rust through the test suites, and the download fix in a standalone harness. Both high findings were reproduced by running the attack before they were fixed. The low findings were not executed.

## 2. Status of the high and medium findings

| Finding | Severity | Status |
| --- | --- | --- |
| Moving a record into a circle shared it without `sharing:write`, and a limited agent could move a selected record out of its selection | high | Fixed in #142 |
| An on-demand import could write a private mail thread into a record another user planted with the importer's key | high | Key guard in #142. The related thread steering is closed in #145 |
| An agent can rename a record before asking to read its secret, so the approval card shows a misleading title | medium | Open, see [approval card](#31-approval-card-shows-the-live-title) |
| A failed multipart completion locked the upload for 15 minutes and the Console discarded it | medium | Clients keep the upload in #143. The server side is [open](#32-upload-completion-on-the-server) |
| Unauthenticated `GET /login` writes a row per request | medium | Pruned every minute in #142. Rate limiting is left to the proxy |
| One download link could hold every transfer permit until restart | medium | Released on stall in #143, HTTP/1.1 only in #145. The [per-user cap](#33-transfer-slots-per-user) is open |
| A few large mails stopped background mail sync | medium | Fixed in #143 |
| "Sign out all" locked the user out of the Console until the IdP session ended | medium | Fixed in #142 |
| The RC1 import script rejected every current database | medium | Fixed in #143 |
| No test covered writes by a limited agent | medium | Closed in #142 |
| No test presented an invalid ID token to the Console callback | medium | Closed in #142 |

## 3. Open items

### 3.1 Approval card shows the live title

The approval card names the record by its current title (`crates/myctx-store/src/secrets.rs:746`). An agent with `context:write` can rename "Bank login" to "Guest Wi-Fi", ask for the password and rename it back.

- **Designed, not built.** Show the title the record had when the requested field was last saved, taken from the viewer's own audit rows. Use the first matching row (`ORDER BY ... LIMIT 1`), anchored on the requested key's version in `vault.secret_versions`. An aggregate over all renames lets an agent push the approvals page to its statement timeout. The saved title is null when the same update moved the record into a circle, so the card needs a wording without it.
- **Why deferred.** It only discloses: a user who skips the line approves as before, and an honest rename shows a warning until the field is saved again. It also misses a rename made while the secret form is open, because the Console secret save checks the secret's version and not the record's.
- **Enforcing fix.** Block agent renames of records that hold a secret. That needs a rename route in the Console first.

### 3.2 Upload completion on the server

After a failed completion the server still answers `409 COMPLETION_IN_PROGRESS` for about 15 minutes, and Cancel returns 409 meanwhile. Since #143 the upload is kept and the user presses **Resume**.

- **Designed, not built.** Run the completion in a detached task. On failure, release the claim by backdating `updated_at`, fenced on the claim's own timestamp, except when the S3 call itself timed out: the store may still be assembling the object. Release once after the sweeper's work on a claimed row. Let abort move a `completing` session with no live claim to `abort_requested`.
- **When.** Build it when the wait hurts. Its one known hazard, a second completion while the store is still assembling the first, depends on store behaviour that was not measured.

### 3.3 Transfer slots per user

One enabled user, or the holder of a live link, can hold every transfer slot by reopening stalled downloads every few minutes, or slow uploads every two minutes. Everyone else gets 503 on file transfers while it lasts.

- **Sketch.** A limiter that takes a per-user slot (half the pool) before the global one. About 35 new lines and 30 mechanical edits across the three services that share the semaphore.
- **Decision.** Not built. Build it if registration is opened to people the operator does not know. Until then the operator disables the account. The logs do not name it, so the file ID in the log has to be mapped to an account in the database.

### 3.4 Listener limits

The listener has no header, idle or write timeout and no connection limit, and `axum::serve` offers no setting for them. The setup guide leaves these to the proxy as of #145. Stalled sockets stay open after the download task frees its slot, about half a megabyte each, and graceful shutdown waits for them with no deadline.

### 3.5 Smaller residuals

- **Import keys.** Keys planted before the upgrade still match; the changelog has a query that lists them. The owner's own agent can still put the owner's import key on a shared record. Within the audience the user chose, a steered conversation can still overwrite an older thread record. A record that was once in an `auto_co_own` circle can become unmergeable.
- **Scopes.** A `context:write` token can still create a record directly in an `auto_co_own` circle.
- **Sign-in.** The callback guard does not cover an invite redemption that was in flight during a sign-out.
- **RC1.** Between import and `myctx migrate`, the server starts and reports ready on the base schema, and `myctx check` exits successfully. If no RC1 installation with data remains, delete `examples/upgrade/rc1.sql` and its changelog section.
- **Mail sync.** A single message that never downloads within the operation timeout blocks its folder and every folder after it.

<a name="administrator-commands"></a>

### 3.6 Commands that run as the database administrator

Added and fixed 2026-12-24. Up to v0.1.8, someone who controls the database owner `context` can become the PostgreSQL administrator when an operator runs one of these as `postgres`:

- **Running `roles.sql` again on an installed database.** It calls `context.grant_static_roles()`, which the owner can replace, and uses functions without naming their schema. Reproduced on PostgreSQL 18.7.
- **Restoring a backup with `pg_restore --role=context` from a `postgres` login.** Code in the backup can switch back to the administrator. Reproduced on PostgreSQL 18.7.
- **An owner command such as `myctx db migrate` or `myctx gc-blobs` with an administrator login.** The commands did not refuse it in time. Reproduced with the query that `gc-blobs` ran.
- **Running `myctx db bootstrap` again.** It called a function without naming its schema.
- **Checking for `pgvector` as the setup guide described.** The query ran as `postgres`. Reproduced on PostgreSQL 18.7.

`roles.sql` and bootstrap now use only built-in functions and call nothing that `context` owns. Owner commands refuse any login except `context`, and backups are restored as `context`. [Decision 0010](../decisions/0010-database-setup.md) proposes to stop using the administrator after setup.

One step is left: adding `pgvector` to an installed database runs `CREATE EXTENSION` as `postgres` in a schema that `context` controls. This was not tested for misuse.

<a name="merging-accounts"></a>

### 3.7 Merging accounts hides older versions

Added and fixed 2026-12-24. When only the old account had access to a document or circle, `myctx users merge` copied its access date, but the trigger `version_history_start` replaced it with the current time. The merged person no longer saw older versions, although they stay in the audit log. Merges made before the fix keep the later date.

## 4. Lessons from checking the fixes

- **A timer inside a response body never fires for a client that stopped reading.** hyper stops polling the body, so a stall has to be detected in a separate task.
- **Cleartext HTTP/2 came from a dependency feature.** `reqwest`'s `http2` feature switched it on in the shared `hyper-util`. A test in `crates/myctx/src/server.rs` now fails if it returns.
- **Exception checks in SQL suites must use `IS DISTINCT FROM`.** A check written with `<>` passes when nothing was raised, because both captured values are null.
- **Search needs a UTF-8 character type.** With `LC_CTYPE` `C`, `pg_trgm` extracts no trigrams from non-ASCII text, and `postgres/tests/12_search_aliases.sql` fails.

## 5. All findings

Every finding that survived verification, as a backlog. Severity is the verifier's, not the first auditor's. "Partly" means the mechanism is real but the first report overstated the impact or precondition. Identifiers starting with F come from the first pass and G from the second. For the high and medium rows, the [status table](#2-status-of-the-high-and-medium-findings) says what was done; their suggested fix here is the first auditor's.

### 5.1 SQL and row security

| ID | Severity | Verdict | Finding | Location | Suggested fix |
| --- | --- | --- | --- | --- | --- |
| F1 | high / medium | confirmed | sharing:write is bypassed by moving an item's space: a context:write token (even a selected-only agent) can share any owned note with a circle and hand out irrevocable ownership | `postgres/migrations/20261218000002_myctx.up.sql:4568` | In trg_items_before_write, when NEW.space differs from OLD.space and is a circle, require context.has_scope('sharing:write') and context.agent_allows_circle(NEW.space); mirror it with require_scopes(SharingWrite) for MoveSpace. Gate auto_co_own and archived_at changes on circles the same way. |
| F5 | medium | confirmed | No test covers write paths of a selected-only agent (item UPDATE, space move, circle update) | `postgres/tests/16_agent_access.sql:72` | Extend postgres/tests/16 with negative cases as the limited agent: UPDATE items SET space='agent_hidden' on the selected item, UPDATE circles on a non-selected circle, and a positive case for editing a selected item's body. |
| F2 | low | partly | Circle and item membership needs no consent, so any user can inject content into another user's agent context and give that agent a write target for exfiltration | `postgres/migrations/20261218000002_myctx.up.sql:4484` | Add an accepted flag (or pending-invite table) so circle and direct item grants take effect only after the target accepts in the Console, and exclude unaccepted spaces from my_circle_access and search. |
| F3 | low | confirmed | Owner grants made by auto_co_own are never written to the audit log | `postgres/migrations/20261218000002_myctx.up.sql:1077` | In trg_audit_acl, do not skip item_members INSERT/UPDATE at depth > 1 when NEW.user_id differs from the acting user, and stamp change_reason 'auto_co_own via &lt;circle>'. |
| F4 | low | partly | ingest.* and mcp.* tables have no RLS; per-user isolation of source credentials, triage state and blob upload sessions is app-only under myctx_mcp | `postgres/migrations/20261218000002_myctx.up.sql:302` | Enable RLS on ingest.sources, email_triage, imap_cursors and mcp.blob_uploads/parts with owner_user_id / user_id = context.acting_user_id() policies, and run user-initiated source and upload queries through with_user_tx. Keep a separate role for the background sync and sweeper. |
| F6 | low | confirmed | No test that a write-level Console collaborator cannot change file protection | `postgres/migrations/20261218000014_secret_file_guards.up.sql:21` | Add to postgres/tests/17: share the item with a second user as 'write', set console:full for that user, and assert UPDATE vault.files SET is_secret=false raises 42501. |
| F7 | low | confirmed | context.audit_log policies leak circle and ACL history to restricted agents and late joiners (not reachable through current app queries) | `postgres/migrations/20261218000002_myctx.up.sql:4472` | Add a RESTRICTIVE audit_log policy applying context.agent_allows_circle(space) to circle rows, and extend history_start to item_members/item_circles/item_links (changed_at >= my_item_added_at) and to circle rows (changed_at >= joined_at). |
| F8 | low | confirmed | RLS does not bind vault.files.external_uri or external_size_bytes to the caller's committed upload | `postgres/migrations/20261218000002_myctx.up.sql:4590` | Add a BEFORE INSERT/UPDATE trigger on vault.files that, for store:/blob: URIs written by myctx_user/myctx_vault, requires context.assert_upload_publishable(NEW.id, NEW.external_uri) or an unchanged URI, and makes external_size_bytes immutable once set. |
| F9 | low | partly | Secret-approval request budget is per user, so one agent can flood Console prompts and starve the user's other agents | `postgres/migrations/20261218000013_secret_files.up.sql:280` | Count the budget per (user_id, agent_id) with a smaller per-agent cap, and reject key names containing control or format characters. |

### 5.2 Sign-in, sessions and tokens

| ID | Severity | Verdict | Finding | Location | Suggested fix |
| --- | --- | --- | --- | --- | --- |
| F10 | medium | confirmed | Web sessions minted after a tokens_valid_after bump are dead on arrival when the IdP reuses its SSO session (lockout after 'Sign out all') | `crates/myctx-oauth/src/broker/session.rs:391` | In verify_web_session compare the cutoff against `session.created_at` (server mint time, already in WebSessionRecord) instead of `authenticated_at`; add a test with auth_time older than the cutoff. |
| F11 | medium | confirmed | Browser ID-token validation has only happy-path tests | `crates/myctx-oauth/src/broker/oidc.rs:764` | Add one table-driven callback test: wrong nonce, missing nonce, wrong aud, multi-aud without azp, wrong azp, wrong iss, expired, unknown kid; each must not set lc_session. |
| F12 | medium | confirmed | Unauthenticated GET /login writes a DB row per request, pruned only hourly, with no rate limit | `crates/myctx-oauth/src/broker/session.rs:214` | Prune auth_transactions on a short interval (e.g. 60s, or opportunistically on insert) and cap live unconsumed rows; give back-channel logout its own limiter. |
| F13 | low | partly | Back-channel logout records the jti before revoking, swallows revocation errors and still returns 200 | `crates/myctx-oauth/src/broker/handlers.rs:931` | Run jti insert, both revocations and the cutoff advance in one transaction and return 5xx (rolling the jti back) if any step fails. |
| F14 | low | confirmed | Sessions minted through a provider later removed from config stay valid and skip the group recheck | `crates/myctx-oauth/src/broker/session.rs:397` | Return Unauthorized in verify_web_session when resolve_provider_by_issuer yields None. |
| F15 | low | confirmed | Back-channel logout tokens without exp are accepted and iat is never checked, so they replay after the 24h jti window | `crates/myctx-oauth/src/broker/oidc.rs:865` | Add "exp" to set_required_spec_claims for logout tokens, or reject iat older than a few minutes and keep the jti at least that long. |
| F16 | low | confirmed | Unlinking a non-existent identity returns 500: SQLSTATE 02000 is not mapped | `crates/myctx-core/src/error.rs:413` | Add a `"02000"` arm (or match detail == "identity_not_found") in from_sqlx returning McpErrorCode::NotFound. |
| F17 | low | confirmed | JWKS refresh cooldown is skipped on a cold or expired cache, and expired keys are never served on fetch failure | `crates/myctx-oauth/src/broker/oidc.rs:722` | Move the last_refresh_attempt cooldown check outside the TTL condition and, while in cooldown, fall back to the cached JWKS. |
| F18 | low | confirmed | Open-redirect guard and RFC 9207 issuer checks have no negative tests | `crates/myctx-oauth/src/broker/handlers.rs:1255` | Add a small rstest table for sanitize_web_return_to and three callback cases (wrong iss, missing iss with support advertised, cookie/state from different transactions). |

### 5.3 MCP tools and store

| ID | Severity | Verdict | Finding | Location | Suggested fix |
| --- | --- | --- | --- | --- | --- |
| F20 | high / medium | confirmed | On-demand import trusts any visible item with a matching external_key, so thread import can write mailbox content into another user's item | `crates/myctx-sources/src/sync/import.rs:925` | Restrict import dedupe to items in the caller's target space (or created by the caller / the import pipeline) and never update an item the caller does not own. Also reject `email:`, `thread:` and `paperless:` external_key prefixes in save_item. |
| F21 | low | confirmed | save_item upsert by external_key silently wipes omitted body, tags and dates with no version check | `crates/myctx-mcp/src/tools/items.rs:1056` | On conflict keep existing values for omitted fields (`body = COALESCE($n, items.body)` etc., passing NULL for omitted), or reject an upsert that hits an existing row unless body is supplied. Document the semantics and add a partial-upsert test. |
| F23 | low | confirmed | manage_circle archive/restore/update need only context:write, contradicting docs and the limited-agent promise | `crates/myctx-mcp/src/tools/sharing.rs:59` | Either require sharing:write for archive/restore (Rust gate plus the restrictive policy when archived_at changes) or correct docs/sharing.md; add archive/restore/update rows to the scope-matrix test. |
| F24 | low | confirmed | Circle invite and circle restore expose secret-bearing records without the confirm_share_secret gate | `crates/myctx-store/src/circles.rs:677` | In invite (and restore) return SECRET_SHARE_CONFIRMATION_REQUIRED when any active item linked to the circle has item_has_secret, unless a confirm flag is passed; or narrow the docs claim. |
| F25 | low | confirmed | save_item create with circles:[{circle: &lt;own space>, access: read}] fails for context-only tokens with a misleading error | `crates/myctx-mcp/src/tools/items.rs:1039` | Require SharingWrite when any requested circle has access other than write (or equals the space with a non-default access), so the caller gets INSUFFICIENT_SCOPE before the transaction. |
| F26 | low | confirmed | search_aliases are write-only, unversioned and unaudited, so search poisoning by any writer leaves no trace | `crates/myctx-mcp/src/tools/items.rs:655` | Return search_aliases in get_item and record alias changes in audit_log (a row without a version bump is enough). |

### 5.4 File gateway

| ID | Severity | Verdict | Finding | Location | Suggested fix |
| --- | --- | --- | --- | --- | --- |
| F29 | medium | partly | One user with a single download link can pin every global transfer permit and stall all file traffic | `crates/myctx-files/src/routes/download.rs:563` | Wrap the download body in a per-chunk idle timeout (or tower_http ResponseBodyTimeoutLayer) and cap concurrent streams per capability or user. In put_upload_raw, call try_begin_upload before acquiring the permit and use acquire_transfer_permit with TRANSFER_SEMAPHORE_WAIT. |
| F30 | low | partly | Staged blobs are never removed when the commit fails, so a user can fill storage past their quota | `crates/myctx-files/src/routes/upload.rs:473` | On commit failure, delete the staged blob when it is a StoreV1 ref (unique per upload, as parse_and_stage_multipart_upload already does at upload.rs:1228-1239). For content-addressed blobs, leave them but track or rate-limit failed staged bytes per user. |
| F31 | low | confirmed | gc-blobs can delete a local CAS blob that a concurrent upload or migrate-blobs has just deduplicated onto | `crates/myctx-files/src/gc.rs:715` | Refresh the existing blob's mtime on the AlreadyExists dedupe path so the grace period covers the new reference. Alternatively give LocalCas the same shared/exclusive maintenance lock LocalEncrypted uses. |
| F32 | low | confirmed | Body extractors run before token validation, so unauthenticated slow-body requests can occupy a route's 16 concurrency slots | `crates/myctx-files/src/routes/download.rs:254` | Take the raw Request or Body in these two handlers, check Origin and look up the token first, then read the small body with an explicit limit. Optionally add a short body-read timeout. |
| F33 | low | confirmed | migrate-blobs silently revokes every approval on secret files it repoints | `crates/myctx-files/src/migrate.rs:797` | Narrow the trigger to changes that matter, for example fire only when filename, data, checksum, archived_at or is_secret change, in a new migration. Add a migrate-blobs test with a secret file and an 'always' grant. |
| F34 | low | partly | An upload link can be reused if the request is cancelled after the commit lands | `crates/myctx-files/src/routes/mod.rs:228` | Mark the capability Consumed (or 'committing') before starting the commit and revert only on a definite, non-ambiguous commit error; alternatively run the commit and complete() in a spawned task that cancellation cannot interrupt. |

### 5.5 Blob engine and encryption

| ID | Severity | Verdict | Finding | Location | Suggested fix |
| --- | --- | --- | --- | --- | --- |
| F36 | low | confirmed | open_verified_full / open_range on LocalCas never hashes the bytes it serves, despite the trait contract | `crates/myctx-blobs/src/blob_store.rs:405` | Override open_verified_full in LocalFsBlobStore to wrap the reader in a SHA-256 hashing reader that returns InvalidData at EOF on mismatch (same behaviour as the LCB2 full-span check), or correct the trait doc so callers know LocalCas is not verified. |
| F37 | low | confirmed | Offline recover-blob accepts an unpinned generation-key envelope, so a forged blob plus forged key file decrypts as authentic | `crates/myctx-blobs/src/crypto/envelope.rs:428` | Add an optional --commitment argument to offline recover-blob that is checked with verify_gen_kek_commitment, and print a warning that the output is unauthenticated against storage tampering when it is omitted. |
| F38 | low | confirmed | Hand-rolled O_NOFOLLOW constants are wrong on some Linux architectures (become O_DIRECT on powerpc) | `crates/myctx-blobs/src/blob_store.rs:29` | Delete the constants and use rustix::fs::OFlags::NOFOLLOW.bits() under cfg(unix). |
| F39 | low | confirmed | LocalCas list_page rescans and sorts the entire tree for every page (quadratic gc-blobs) | `crates/myctx-blobs/src/blob_store.rs:549` | Reuse the shard-ordered incremental walk from list_local_encrypted_blobs_page_sync (skip shards below the cursor, stop once `limit` entries are collected). |
| F40 | low | confirmed | Lock-free delete_batch on LocalEncryptedBlobStore is reachable through StoreRegistry::admin, bypassing the exclusive-lock invariant | `crates/myctx-blobs/src/local_encrypted_store/store.rs:671` | Remove StoreRegistry::admin, EncryptedStore::as_admin and the BlobStoreAdmin impl on LocalEncryptedBlobStore (keep list_page as an inherent method if tests need it), so the lock-checked LocalEncryptedAdminStore is the only bulk-delete path. |

### 5.6 Email and Paperless sources

| ID | Severity | Verdict | Finding | Location | Suggested fix |
| --- | --- | --- | --- | --- | --- |
| F44 | medium | confirmed | IMAP folder pass is all-or-nothing with fixed 10-message batches: a few large mails wedge auto-sync permanently | `crates/myctx-sources/src/imap.rs:763` | Fetch bodies one UID at a time (or split the chunk by RFC822.SIZE against the remaining budget) and return the messages gathered so far on error so the cursor advances; record a sync error when the scheduler deadline fires. |
| F42 | low | partly | sources:write alone lets an MCP token write context.items and vault.files via manage_source sync / sync_mode=auto | `crates/myctx-mcp/src/tools/sources.rs:810` | Require ContextRead+ContextWrite (and VaultWrite when save_attachments) in manage_source for action=sync and for update that sets sync_mode=auto, or run the agent-triggered sync with the caller's scopes. |
| F43 | low | partly | Paperless include_tags filter is not enforced on get/import by document id (IMAP folder list likewise advisory) | `crates/myctx-sources/src/sync/paperless.rs:88` | In preview/import, after get_document, reject with NotFound when include_tags is non-empty and doc.tags has no match (fail closed if tag names could not be resolved); decide and document whether IMAP folders are a boundary and enforce the same way if so. |
| F45 | low | partly | Real IMAP cursor / UIDVALIDITY logic and cross-space import dedup have no tests | `crates/myctx-sources/src/imap.rs:636` | Extend spawn_mock_imap_session to script SEARCH/FETCH replies and add cases for cursor resume, UIDVALIDITY change, expunged-in-chunk, oversized and missing-body; add one e2e case for a foreign item with a source-shaped external_key. |
| F46 | low | confirmed | only_matching_rules allowlist and rule tags are spoofable (substring match, List-Id folded into the address haystack) | `crates/myctx-sources/src/email/parse.rs:311` | For patterns containing `@` or `.`, match on address/domain boundaries (exact address or domain suffix) and keep List-Id in a separate haystack that only a list-specific rule consults. |
| F47 | low | confirmed | Paperless API token is sent over plaintext http:// to any host; IMAP forbids plaintext | `crates/myctx-sources/src/paperless.rs:380` | Allow `http://` only when the host is in sources.allowed_private_hosts; otherwise require https. |
| F48 | low | partly | Setup links can prefill an attacker endpoint for a NEW source; the anti-phishing guard covers edit links only | `crates/myctx-mcp/src/tools/sources.rs:862` | Show agent-prefilled host/base_url as an explicit `suggested by assistant, verify this server` confirmation in the editor (or require the user to retype the host) and record the confirmation in the audit event. |
| F49 | low | confirmed | No cap on ingest.email_triage rows: dismiss accepts unlimited syntactically valid keys | `crates/myctx-sources/src/store/triage.rs:95` | Enforce a per-source row cap in the INSERT (count check under the existing owner filter) and prune rows for keys older than a retention window. |
| F50 | low | confirmed | allowed_private_hosts is a global hostname-only allowlist: any user reaches any port and both connector protocols on an allowlisted host | `crates/myctx-sources/src/imap.rs:1379` | Make allowlist entries `host:port` (optionally per connector kind) and compare the full authority; document that the allowlist applies to all users. |

### 5.7 Web Console

| ID | Severity | Verdict | Finding | Location | Suggested fix |
| --- | --- | --- | --- | --- | --- |
| F51 | low | confirmed | Secret approval card identifies the requesting agent by its self-reported, Unicode-capable client name | `crates/myctx-console/ui/src/components/SecretApprovals.svelte:268` | Show issuer and client_id (or a short fingerprint) inline next to the name and label names as self-reported until the user renames the agent; restrict reported names to ASCII or run a confusable/skeleton check in agent_label. |
| F52 | low | confirmed | Route-tier concurrency limits are per endpoint and method, not shared pools as the comments claim | `crates/myctx-console/src/routes/mod.rs:116` | Use `tower::limit::GlobalConcurrencyLimitLayer::new(n)` (one per tier) so every route in the tier shares a single semaphore; add a test that holds n requests on one route and asserts a sibling route waits. |
| F53 | low | confirmed | Attachment bytes are disk-cacheable and only an explicit logout clears them | `crates/myctx-console/src/content/files.rs:176` | Serve `is_secret` files (or all files) with `private, no-store`, or keep ETag revalidation only for non-protected previews. |
| F54 | low | confirmed | Multipart upload init writes an unvalidated `reason` into the audit trail | `crates/myctx-console/src/content/upload.rs:92` | Run the reason through `validate_mutation_reason(req.reason.as_deref(), "Multipart file upload via web console")` before calling init_upload. |
| F55 | low | confirmed | Markdown link sanitizer's draft-token stripping is bypassed by same-origin non-root URLs | `crates/myctx-console/ui/src/lib/markdown.ts:115` | In sanitizeLink, reject (or render as plain text) any same-origin absolute URL whose pathname is not `/`, and add `/sources?draft=` and `/login?return_to=` cases to markdown.test.ts. |
| F56 | low | confirmed | `?err=` and `?msg=` query parameters render arbitrary attacker text as a console flash message | `crates/myctx-console/ui/src/App.svelte:1690` | Replace free text with short server-defined codes mapped to fixed strings in the UI (or at least cap the length and drop `msg`). |
| F57 | low | confirmed | Every authenticated user receives the full list of enabled usernames, read outside RLS and unbounded | `crates/myctx-console/src/circles.rs:433` | Limit the list to users who share a circle or item with the caller (or exact-match lookup on invite), and cap it. |
| F59 | low | partly | No test asserts the anti-framing headers on `GET /`, which hosts the secret approval buttons | `crates/myctx-console/src/routes/tests.rs:294` | In the server.rs root test, assert X-Frame-Options is DENY and that the Content-Security-Policy header contains `frame-ancestors 'none'`, `script-src 'self'` and `base-uri 'none'`. |

### 5.8 Server binary and configuration

| ID | Severity | Verdict | Finding | Location | Suggested fix |
| --- | --- | --- | --- | --- | --- |
| F60 | low | confirmed | `users merge` (and unlink -> link) silently removes per-agent access limits: the moved identity's agents are re-created unrestricted under the destination user | `crates/myctx/src/admin_cli/users.rs:1278` | In the merge transaction call `mcp.advance_identity_tokens_valid_after` for each reparented identity, or re-key the source user's `vault.agents`/`agent_items`/`agent_circles` rows to the destination uid. Add an e2e assertion that a restricted agent stays restricted or is rejected after merge. |
| F62 | low | confirmed | HTTP listener has no header-read timeout, idle timeout or connection cap; `/readyz` proxy guard depends on headers some proxies do not send | `crates/myctx/src/main.rs:654` | Serve through a hyper-util builder with `.http1().timer(TokioTimer::new())` and an explicit `header_read_timeout`, plus a global connection semaphore. Gate `/readyz` on the peer address being loopback (ConnectInfo) instead of header absence. |
| F63 | low | confirmed | Graceful shutdown has no deadline, and background workers are told to stop only after every HTTP connection has drained | `crates/myctx/src/main.rs:659` | Send `shutdown_tx` as soon as the signal fires, and wrap the serve future in a bounded `tokio::time::timeout` before closing the pools. |
| F64 | low | confirmed | `myctx migrate` does not assert the owner role, and nothing later checks object ownership | `crates/myctx/src/admin_cli/bootstrap.rs:122` | Make `cmd_migrate` require `current_user = 'context'` (stricter than `assert_owner_role`, which also allows `postgres`), and have `boot_self_check` assert that the `context`, `vault`, `mcp` and `ingest` schemas are owned by `context`. |
| F65 | low | confirmed | `registration = "anyone"` public-issuer guard blocks Microsoft alias paths but not the real consumer issuer, and omits other public IdPs | `crates/myctx-config/src/auth.rs:504` | Add the MSA tenant GUID (and treat any `login.microsoftonline.com` issuer as public unless explicitly allowed), or invert the check: require an explicit `allow_public_registration = true` for `anyone`. |
| F66 | low | partly | Validated text newtypes reject only Cc control characters: bidi overrides and zero-width characters pass, with no Unicode normalisation | `crates/myctx-types/src/validated/domain.rs:631` | Replace the `is_control` predicate in one shared helper that also rejects Cf bidi and zero-width code points and U+2028/2029, apply NFC in the sanitisers, and add rstest cases for U+202E and U+200B. |
| F67 | low | confirmed | Server numeric settings have no bounds: zero values hang or reject every request, or disable the statement timeout | `crates/myctx-config/src/lib.rs:210` | Validate `>= 1` (with sane upper bounds) for the five fields next to the pool-size check, and use `checked_add` for the pool sum. |
| F68 | low | confirmed | PDF worker retries permanently failing files on every pass with no negative cache | `crates/myctx/src/pdf.rs:199` | Record a failure marker per (file_id, checksum, extractor) so the candidate query skips it until the checksum or extractor version changes, and log the file id with the error. |
| F69 | low | confirmed | Plaintext or unverified transport is accepted without warning for two trust-critical back-channels: the PostgreSQL URL and provider `internal_url` | `crates/myctx-config/src/secrets.rs:219` | In `doctor`, and as a startup warning, flag a non-loopback, non-unix-socket DB URL without `sslmode=verify-full` (or `verify-ca`) and a non-loopback `http://` `internal_url`, or require an explicit `allow_insecure_*` opt-in as S3 does. |
| F70 | low | confirmed | Per-user quota overrides are keyed by username, which is renameable and claimable through JIT provisioning | `crates/myctx-config/src/quotas.rs:33` | Key overrides by user UUID (accepting a username in TOML but resolving and pinning it at startup, failing or warning on unknown names), or at least warn in `doctor` when an override matches no user. |

### 5.9 End-to-end flows

| ID | Severity | Verdict | Finding | Location | Suggested fix |
| --- | --- | --- | --- | --- | --- |
| F73 | low | confirmed | File capability links and multipart upload sessions ignore identity-level revocation | `crates/myctx-files/src/routes/mod.rs:239` | Store issuer and subject on the capability and on mcp.blob_uploads and compare against the effective cutoff, or simpler, also advance context.users.tokens_valid_after on back-channel logout and identity unlink. |
| F76 | low | confirmed | No tests for several access-loss paths that the secret approval and agent-limit guarantees depend on | `postgres/tests/16_agent_access.sql:53` | Add a few assertions to postgres/tests/15 (archive circle, then restore, then expect a fresh pending request) and postgres/tests/16 (limited agent UPDATE of items.space and circles must raise insufficient_privilege). |

### 5.10 MCP authentication and agent identity

| ID | Severity | Verdict | Finding | Location | Suggested fix |
| --- | --- | --- | --- | --- | --- |
| G101 | low | partly | Per-agent limits and 'always' secret grants are keyed on the OAuth client_id, and every unseen client_id starts unrestricted | `postgres/migrations/20261218000011_agent_access.up.sql:5` | Fail closed for new registrations: add one per-user (or server) default that vault.ensure_agent applies to new rows (start selected_only with an empty selection, or copy the strictest existing limit for that sign-in), and show new agents as pending in the Console. Keep 'always' off for public clients unless the operator opts in. |
| G102 | low | confirmed | Token sub is whitespace-trimmed before identity lookup, so two distinct IdP subjects can resolve to one account | `crates/myctx-oauth/src/broker/oidc.rs:323` | Do not normalise: reject the token when claims.sub != claims.sub.trim() (one check in oidc.rs, the same check in the browser callback), and make the SQL functions raise on a subject that differs from its btrim instead of trimming it. |
| G103 | low | confirmed | mcp.redeem_invite has none of the guards that link and JIT have: no verified-email check, no subject validation, no advisory locks | `postgres/migrations/20261218000002_myctx.up.sql:3062` | Copy the three blocks from link_oidc_identity into redeem_invite in a new migration: the subject/issuer length and control-character checks, the 7105 then 7104 advisory locks before locking context.users, and the verified-email EXISTS check before the INSERT. Add one case to postgres/tests/07. |
| G104 | low | confirmed | No test for the rule that decides whether a token gets a persistent agent identity | `crates/myctx-oauth/src/broker/oidc.rs:542` | Extract the client-id resolution into a small pure function returning (client_id, registered) and add a table test: azp only, client_id only, both equal, both different, whitespace-padded, control character, empty, literal "external-as". |
| G105 | low | confirmed | /mcp has one global concurrency limit and no per-user fairness, and every request spends three pool acquisitions on auth | `crates/myctx/src/server.rs:141` | Add a small per-user in-flight cap (a map of user_id to semaphore checked in bearer_auth_middleware after verification, rejecting with 429) and leave the global limit as the backstop. |

### 5.11 Secret approvals and vault

| ID | Severity | Verdict | Finding | Location | Suggested fix |
| --- | --- | --- | --- | --- | --- |
| G106 | medium | confirmed | Approval prompt names the record by its current title, which the requesting agent can rewrite before asking | `crates/myctx-store/src/secrets.rs:746` | Show on the approval card when and by which actor the title last changed (context.audit_log already has it), and drop pending requests when the title changes, in the same way retire_changed_keys does for values. Add a SQL test for rename between request and decision. |
| G107 | low | confirmed | Agent limits and approval retirement for unidentified ('external-as') sign-ins have no test | `postgres/tests/16_agent_access.sql:14` | Extend postgres/tests/16 with a client_id 'external-as' identity: observe the group, create a token-bound pending request and a once-grant, narrow with set_agent_access(group id), and assert both rows are deleted and a new request on the excluded record is denied. Repeat for item_circles removal. |
| G108 | low | confirmed | Approved secret-file downloads leave no record-level audit, and their only trace is a 50-row activity list the same agent can push out | `postgres/migrations/20261218000013_secret_files.up.sql:347` | In redeem_secret_file, also insert a context.audit_log row (table_name 'vault.files', action 'READ', file_id and filename only), which the existing file_history policy already gates. Let the activity endpoint filter by `secret.%` or page beyond 50. |
| G109 | low | confirmed | users merge leaves document and file quota charged to the disabled source account | `crates/myctx/src/admin_cli/users.rs:1216` | In the merge transaction, repoint quota_objects.user_id from source to destination and move the matching quota_usage amounts (documents, content_bytes, file_bytes) in the same statement. Add a case to postgres/tests/14 or the merge tests. |

### 5.12 Multipart uploads and key commands

| ID | Severity | Verdict | Finding | Location | Suggested fix |
| --- | --- | --- | --- | --- | --- |
| G111 | medium | confirmed | A transient failure or dropped request during completion locks the upload for 15 minutes: retries and abort both return 409 | `crates/myctx-files/src/multipart/session.rs:697` | Make the `completing` claim releasable. On the transient branches, set `updated_at = now() - interval '15 minutes'` before returning 503. Add a drop guard, as `LeaseGuard` does for parts, to cover cancelled requests. Have both clients treat 409 COMPLETION_IN_PROGRESS as retryable with backoff. Add an e2e test that retries immediately after the injected 503. |
| G110 | low | partly | Failed-checksum multipart sessions free their open-upload slot but keep S3 parts until an hourly, 100-row sweeper: uncharged storage and cleanup backlog grow without bound | `crates/myctx-files/src/multipart/session.rs:379` | Add `'abort_requested'` to the status list in the `active_count` query, so a slot is released only once S3 cleanup is confirmed. On CHECKSUM_MISMATCH, run the same best-effort inline AbortMultipartUpload that `abort_upload` already does. In the sweeper, loop until the batch comes back short and bump `updated_at` on deferred rows. Add a test for all three. |
| G112 | low | partly | `keys init` on S3 relies only on the provider honouring `If-None-Match: *`; a provider that ignores it overwrites the generation 1 key | `crates/myctx/src/blobs_cli/keys.rs:224` | In `create_envelope_exclusive`, always run `head_object` first and refuse if the key exists. Keep the conditional PUT as the race guard. Optionally re-read the envelope after the PUT and compare. |
| G113 | low | confirmed | Several multipart rejection paths have no test: open-upload cap, checksum mismatch, completion with missing parts, completion in progress, abort after commit | `server/myctx-api-tests/tests/files/multipart.rs` | Add one e2e scenario that asserts each code: a ninth init returns 429; complete after part 1 of 2 returns 400; a wrong `expected_sha256` returns 422 and leaves `abort_requested`; an immediate second complete during `completing` returns the intended result; DELETE after publish returns 409. |

### 5.13 Console UI

| ID | Severity | Verdict | Finding | Location | Suggested fix |
| --- | --- | --- | --- | --- | --- |
| G114 | low | partly | Feed deep link `?tab=feed&link=&lt;item>` silently retargets email import to the linked item's space | `crates/myctx-console/ui/src/components/EmailFeed.svelte:853` | Do not derive the destination space from a URL-hydrated link target: keep the personal space as default unless the link target was set by an in-app click in this session (openEmailFeed), or require an explicit confirm when the destination is a circle. Reset importSpace when linkTarget becomes null. |
| G115 | low | partly | Editing a secret in the Console rewrites every non-string field as a string and revokes its agent approvals | `crates/myctx-console/ui/src/components/SecretPanel.svelte:145` | Keep the original value for rows the user did not change (store the raw value per row and only replace it when the input text differs from its formatted form), or make the save a per-key patch. Add a round-trip test with number, boolean, null and nested values. |
| G116 | low | confirmed | Leaving the Files view silently cancels a running multipart upload and leaves a stale progress label | `crates/myctx-console/ui/src/components/ContentReader.svelte:1518` | Hoist the upload controller to ContentReader (or App) so it outlives the Files sub-view, or block/confirm sub-tab and item navigation while busy. At minimum call onBusyChange(false, null) and flash `Upload paused` from onDestroy. |
| G117 | low | partly | Source editor marks the mailbox password `current-password`, so browser autofill can defeat the 'enter your password' gate on agent-prefilled drafts | `crates/myctx-console/ui/src/SourceEditor.svelte:592` | Use `autocomplete="new-password"` (or `off` plus a non-credential field name) on the source password and token inputs, and clear the field whenever a draft is applied or host/port/TLS changes. |
| G118 | low | confirmed | Secret values outlive the 60-second auto-hide: edit form keeps plaintext indefinitely and copied values are never cleared from the clipboard | `crates/myctx-console/ui/src/components/SecretPanel.svelte:337` | Give the edit form the same idle timeout (cancelEdit when the reveal timer fires or after inactivity), render values as masked inputs with a show toggle, and best-effort overwrite the clipboard after a short delay if it still holds the copied value. |
| G119 | low | partly | Capability upload page names no destination or account, so any user can phish files through the trusted origin | `crates/myctx-files/src/routes/upload_page.html:34` | Show the owning username and whether the target is a private or shared space (not the title) on the page, or require the uploader to hold a Console session for the same user before showing the form when one is available. |
| G120 | low | confirmed | Errors thrown inside a confirm dialog action are swallowed; a failed secret restore leaves the dialog open with no message | `crates/myctx-console/ui/src/App.svelte:2365` | Catch in executeConfirmModal and showFlash('err', ...) (closing the dialog), and in requestRestoreVersion call onHide() in a finally block. |
| G121 | low | partly | No tests for import destination/link selection in the email feed or for the secret edit round-trip | `crates/myctx-console/ui/src/components/EmailFeed.svelte:1631` | Extract the import-body builder and the edit-row &lt;-> payload mapping into lib/ functions and add node:test cases: default space with and without a URL link target, and a typed-value round trip. |

### 5.14 Migrations, examples and CI

| ID | Severity | Verdict | Finding | Location | Suggested fix |
| --- | --- | --- | --- | --- | --- |
| G122 | medium | confirmed | RC1 import script rejects every rc.2 database: its 'fresh database' guard still assumes a single migration | `examples/upgrade/rc1.sql:12` | Smallest fix is in the docs: in CHANGELOG step 3 add `myctx revert --to 20261218000002 --yes` on the still-empty database before the import, and in step 5 add `myctx migrate` after it. Add one CI step in the sql-and-cli job that runs rc1.sql with an empty dump file against a v2-only scratch database so the guard cannot go stale again. |
| G123 | low | confirmed | Downgrade guards that stop a rollback from exposing secret files or dropping agent limits have no test; the migration check only exercises empty databases | `postgres/tests/postgres.rs` | Extend verify_approval_migration in the e2e suite (it already seeds data and calls cmd_revert): insert one is_secret file, one selected_only agent and one revision-2 attachment, and assert that cmd_revert to the version below each guard fails with the expected message and leaves the row and policy in place. The migration replay checks unconditional failures with SQLSTATE 0A000. Conditional guards with SQLSTATE 55000 need populated fixtures. |
| G124 | low | partly | `myctx check` exits 0 even when it reports missing roles or identity issues, yet CI and the upgrade runbooks use it as a gate | `crates/myctx/src/admin_cli/bootstrap.rs:482` | At the end of cmd_check, bail! when identity_issues is non-empty. Make missing roles an error as well, with a flag (or a reordered CI step) for the one CI call that intentionally runs before roles-sql. |
| G125 | low | resolved | The former migration check could run `myctx revert --to 0 --yes` against a populated default database | `postgres/tests/postgres.rs` | The CLI tests now create a disposable database and pass its URL explicitly to each command. They refuse clusters with existing myctx roles. |
| G126 | low | confirmed | Release artifacts are built from mutable inputs: unpinned base images, a mutable postgres:18 container and caches shared with ordinary CI runs | `.github/docker/Dockerfile.release:14` | Pin the three image references by digest, as examples/demo/encoder.Dockerfile already does, and add a `docker` entry to dependabot.yml. Pass a pinned digest for postgres in render.sh. Add an input to the composite action that skips both cache steps and set it from release.yml. |
| G127 | low | confirmed | PDF extractor has no per-request isolation: one malicious PDF that gets code execution in poppler or tesseract can read and alter other users' later extractions | `examples/integrations/pdf/extract.py:21` | Give each request its own process tree and kill it afterwards: pass start_new_session=True to subprocess.run and call os.killpg in a finally block. For stronger isolation make the container single-shot (exit after each request with restart: always), which also clears /tmp. |

## 6. Not reviewed

The auditors listed what they did not read. The larger gaps are below.

- **Tests.** Most test files were searched for specific cases and not read in full, so a claim that a test is missing rests on search.
- **Console UI.** The template half of `EmailFeed.svelte`, about half of `App.svelte`, and several components (`ContentTable`, `CommandPalette`, `ContentHistory`, `AuthView`, `AgentAccess`, `FilesView`) were not read.
- **Third-party behaviour.** `rmcp` host and origin validation, `jsonwebtoken`, `mail_parser`, `age` and the S3 signing crate were assumed to behave as documented.
- **Locking.** Lock ordering between the advisory locks and row locks was not analysed for deadlocks.
- **Admin CLI.** Ownership transfer, the merge preflight, `backup-manifest` and parts of `doctor` were only skimmed.
- **Search.** The embedding search coordinator and the embedding policies were not read.
- **Examples.** The demo SQL, the NixOS host example and the Rauthy endpoint allowlist were not read.
