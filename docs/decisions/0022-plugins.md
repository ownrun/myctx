# Plugins: per-plugin access, proxy files, email chains and write-back

**Proposed.** Builds on [0003](0003-blob-encryption.md), [0007](0007-stateless-server.md), proposed
[0009](0009-large-file-delivery.md), [0011](0011-database-boundary.md), [0012](0012-permission-changes.md),
[0013](0013-sql-layout.md), [0014](0014-ids-not-names.md), [0015](0015-shared-contents.md),
[0018](0018-locking.md), [0019](0019-standalone-files.md), [0020](0020-console-and-assistant-actions.md),
and [0021](0021-crate-layering.md).

Amends:

- **[0018](0018-locking.md)** (Order 9 note: auto-follow locks existing records at step 6 before plugins at step 9).
- **[0019](0019-standalone-files.md)** (sections 2 and 2.8: bound proxy files cannot be shared until copied into `myctx`, and `.eml` originals follow the sensitivity and deletion of their conversation and extracted attachments).
- **[0020](0020-console-and-assistant-actions.md)** (section 1 rules 1, 2 and 3: short-lived per-item read approval under **Headlines only** per Rule 2 and Read-level leased write-back click per Rule 3; section 2.2: Read-level `save_to_plugin`; section 2.4: proxy non-shareability; sections 3 and 7: leased write-back status and coupled `.eml` listing; section 4: replaces category switches with per-plugin access).
- **[0021](0021-crate-layering.md)** (section 2.3: `myctx-web-server` connects `myctx-transfers` and `myctx-plugin-host` for proxy/live download links; sections 2.3 to 2.5: leased out-of-transaction write-back via `myctx-plugin-host` and `myctx-access`; section 2.8: second provenance table `ingest.proxy_assets` for standalone file imports; section 2.9: first sending/writing plugins).

<!-- contents -->
[1. Goal](#goal) | [2. Per-plugin access](#access) | [3. Credentials and safety](#credentials) | [4. Live proxy vs import](#proxy-and-import) | [5. Email chains and originals](#email) | [6. Click-confirmed write-back](#write-back) | [7. Rollout and limits](#rollout)
<!-- /contents -->

<a name="goal"></a>

## 1. Goal

People keep important parts of their life outside `myctx`: mail in IMAP or Gmail, scans in Paperless-ngx, photos in Immich, and logins in Bitwarden. Today `myctx` already ships IMAP, Paperless-ngx and Bitwarden, with logins encrypted under one database key (`myctx-sealing`), all plugins compiled into `myctx` ([`plugins.rs`](../../server/myctx-server/src/plugins.rs)), and shared plugin crates kept strictly system-agnostic (`shared_plugin_code_names_no_system`).

Three things are still missing or awkward:

1. **All-or-nothing switches.** Turning on **Use plugins** opens every mailbox and Paperless server the person connects, now and later. Mom cannot let a travel assistant read her personal Gmail without also opening her work Gmail or a future photo library.
2. **Duplicating big libraries.** Copying multi-gigabyte Immich photos or large Paperless archives into `myctx` wastes space, yet plain external links cannot stream safely through `myctx` or guard against silent upstream changes.
3. **Originals, follow-ups and write-back.** Importing mail drops the raw `.eml` original, Gmail is not connected yet, and assistants cannot draft a reply or file a receipt even when the person wants to confirm it with one click.

This decision completes the five first-wave plugins (**IMAP**, **Gmail**, **Paperless-ngx**, **Immich**, and shipped **Bitwarden**) with one model a person can understand in seconds.

<a name="access"></a>

## 2. Per-plugin access (amends decision 0020 section 4)

All five plugin engines are compiled into `myctx` and ready as soon as a person connects an account in the console. A person can connect multiple accounts of the same kind (up to the configurable per-user plugin limit): Mom's personal Gmail, Mom's work Gmail, Dad's Paperless, Family Immich, Personal Bitwarden, and Work Bitwarden.

Instead of category switches (**Use plugins** and **Use passwords**), the person sets access **per assistant and per connected plugin**:

| Setting on one plugin | What the assistant can do |
| --- | --- |
| **Off** (default) | Hidden from this assistant. Every newly connected plugin starts here |
| **Headlines only** | Search and list headlines only (subjects, senders, dates, photo albums/captions, Paperless titles, Bitwarden item names -- never full-text body search). Opening, downloading, or importing any item asks the person for a per-item click first |
| **Read** | Browse headlines, search, open, import, triage (`dismiss`/`undismiss`), and sync ordinary items without asking. Sensitive items still ask per item |
| **Allow write requests** (toggle) | Lets the assistant ask to save a draft or upload a file to this plugin (requires plugin not **Off**). Every write asks for a click in the console, and mail plugins never send mail |

For example, Mom can give her travel assistant **Read** and **Allow write requests** on her personal Gmail, **Headlines only** on Family Immich, and **Off** on her work Gmail.

- **Bitwarden:** Always allows only **Off** or **Headlines only** with **Allow write requests** off (every secret still needs a console click plus phone approval).
- **Hidden `Off` plugins:** To avoid leaking which accounts exist, granting access to an **Off** plugin happens in the console (`0020` Rule 5 link). Unrestricted identified assistants can still create new-plugin `setup_link` drafts (without a `plugin_id`); newly connected plugins still start **Off**.
- **Limited apps and already-saved records:** Selection-limited and unidentified apps keep every plugin **Off** (`0020` section 2.2). Records already saved by automatic sync or auto-follow remain readable under normal record rules even when the plugin is **Off** (`0020` section 4).
- **Plugin `test`, `sync`, and triage:** Under **Headlines only**, `manage_plugin(action: "sync")` and triage (`dismiss`/`undismiss`) are refused (both require **Read**), while `test` returns only reachability with no item bodies.

**How it is enforced:**

- **Table & load order (`0013` section 2):** `CREATE TABLE context.agent_plugins(user_id, agent_id, plugin_id, access, allow_write)` lives in `tables/09_agents.sql` (`myctx-access` owns grant mutations); `ALTER TABLE context.agent_plugins ADD FOREIGN KEY (plugin_id) REFERENCES ingest.plugins (id) ON DELETE CASCADE` lives in `tables/14_plugins.sql` so schema load order stays valid. No row means **Off**.
- **Invariants:** Triggers/functions enforce `NOT selected_only AND client_id IS DISTINCT FROM 'external-as'` (clearing `agent_plugins` rows when `selected_only` flips on), owner-bound grants (`plugin.owner_user_id = user_id`), `bitwarden` restricted to `access = 'headlines' AND NOT allow_write`, and default `allow_write = false`.
- **Revocation & cleanup:** Grant changes go through `set_agent_access` and bump `access_revision` (ending open requests and password handshakes). `forget_agent` cleans up rows and `can_forget_agent` checks them. Replacing an account in place on the same `plugin_id` (`server_url`/`upstream_account_id` change, or an encrypted login account change such as IMAP `LoginChange::Keep { account }` that SQL triggers cannot inspect) clears `agent_plugins` rows in the plugin update service, taking lock 3 before the plugin row (`0018`).
- **Migration (`0013`):** Table-only backfill maps `use_plugins = true` to `read` (`allow_write = false`) for existing `imap`/`paperless` plugins and `use_passwords = true` to `headlines` (`allow_write = false`) for existing `bitwarden` plugins.
- **Request cleanup & downgrade:** Delete stored `action_requests` carrying `use_plugins`/`use_passwords` (so `NewLimits` `#[serde(deny_unknown_fields)]` never fails), and record removed `manage_assistant` fields in `server/myctx-mcp/src/old_names.rs`. `.down.sql` never broadens access (reverts switches to `false` or fails closed).
- **RLS & audit touch list:** Update `covered_kinds`, `ingest.plugins`, `ingest.audit_log` (allowing `plugin_id IS NULL` for console/owner actions and assistant `plugin.draft_created` setup links, while writing read-only plugin/proxy read audit entries via a `SECURITY DEFINER` function so `ContextRead`-only sessions/links never fail the `context:write` table insert policy), `sensitive_imports`, `deleted_imports`, `email_triage`, `remember_import`, `mail_is_known`, `_my_password_request`, `_ask_status`, and `ask_action`, preserving console vs assistant vs background worker distinctions.
- **`Headlines only` search & cache isolation:** Search under **Headlines only** queries headline/metadata fields only (never IMAP `TEXT` or Paperless full-text body search). Key the search cache in `myctx-plugin-host` (`feed.rs`) by effective per-plugin search mode (`headlines` vs `read`) so cached full-text hits never leak into a **Headlines only** query.
- **`open_plugin_item` binding:** Model it as a short-lived, item-scoped upstream read approval (`0020` Rule 2 semantics, expiring after a short configurable window so streaming, paging, Range reads, and importing run outside DB locks per `0018` section 2.2), bound in PostgreSQL to `(user_id, agent_id, access_revision, plugin_id, server-derived item key)` -- never trusting mutable assistant item ref text.
- **`open_plugin_item` UX & audit:** Fetch the headline title server-side for the confirmation page, record `item_id` so `_denied_until` scopes denials to `(plugin_id, item_id)` rather than the whole plugin, log consumption to `ingest.audit_log`, apply open-link limits, and preserve trash invisibility (`deleted_imports`). If the item is already saved as a sensitive record, its sensitive approval still applies (`sensitive_imports`).

```mermaid
flowchart LR
    accTitle: Per-plugin access and live proxy vs import
    accDescr: Each assistant gets Off, Headlines only, or Read per connected plugin. Headlines only requires an open_plugin_item click before opening, streaming, or importing. Read opens and imports ordinary items directly.
    P["Person sets access\nper assistant, per plugin"]
    P -->|"Off (default)"| X["Hidden"]
    P -->|"Headlines only"| H["Browse headlines only\n(no body search, no sync)"]
    H -->|"open_plugin_item click"| OP["Open, stream, or import item"]
    P -->|"Read"| OP
    OP -->|"Live proxy (zero local copy)"| UP["Upstream account"]
    OP -->|"Import"| REC["context.records"]
    REC -->|"Full copy"| BLOB["context.blobs (shareable)"]
    REC -->|"Proxy reference"| UP
```

<a name="credentials"></a>

## 3. Credentials and safety

All plugins remain compiled Rust engines under `[plugins]` in [`config.toml`](../../self-hosting/config.toml), registered only in [`plugins.rs`](../../server/myctx-server/src/plugins.rs), each with its own MCP module (`server/myctx-mcp/src/tools/plugins/`) and console module (`webapp/myctx-console/src/systems/`). Credentials are entered only in the console, sealed in `ingest.plugins.login` under `DatabaseKey` ([`myctx-sealing`](../../crates/myctx-sealing/)), and every outbound call uses DNS-pinned [`myctx-net-guard`](../../crates/myctx-net-guard/src/resolve.rs) with `.no_proxy()` and HTTP redirects disabled.

| Plugin (`plugin_kind`) | Crate | Least-privilege credentials |
| --- | --- | --- |
| **IMAP** (`imap`, shipped) | `myctx-plugin-imap` | TLS + `LOGIN` (XOAUTH2 future) |
| **Gmail** (`gmail`, new) | `myctx-plugin-gmail` | Operator configures one Google OAuth2 Web App (`client_id`, `client_secret`); each person connects multiple Gmail accounts (up to the per-user plugin limit) via console button (`gmail.readonly`, opt-in `gmail.compose` restricted to `drafts.create` in code; setup docs note Testing-mode refresh token expiry) |
| **Paperless-ngx** (`paperless`, shipped) | `myctx-plugin-paperless` | Scoped token: read `documents.view_document`, `documents.view_tag` (+ `documents.view_uisettings` for proxy identity); write `documents.add_document`, `documents.view_paperlesstask`. Honors `allowed_private_hosts` (allows HTTP if configured) |
| **Immich** (`immich`, new) | `myctx-plugin-immich` | Scoped key: read `user.read`, `asset.read`, `asset.view`, `asset.download`; write `album.read`, `partner.read`, `sharedLink.read`, `asset.upload`, `albumAsset.create`. Honors `allowed_private_hosts` |
| **Bitwarden** (`bitwarden`, shipped) | `myctx-plugin-bitwarden` | Personal API key only (never stores master password or `UserKey`); names in `ingest.password_lists`, phone handshakes in `UNLOGGED ingest.password_sign_ins`, secret released once after console click + phone approval |

**How it is enforced:**

- Gmail PKCE handshakes live in **`UNLOGGED ingest.plugin_oauth_flows`**, sealed under `DatabaseKey`, single-use, bound to the initiating console session (preventing login-CSRF), and pruned by `mcp.prune_links()`.
- Documented `pg_dump --no-unlogged-table-data` backups ([`backup-and-restore.md`](../operations/backup-and-restore.md#back-up-the-instance)) omit the **rows** of both `UNLOGGED` tables while restoring their empty table definitions.
- `myctx-plugin-gmail` and `myctx-plugin-immich` need no exception in [`deny.toml`](../../deny.toml). `myctx-plugin-api` and `myctx-plugin-host` name no single system (`shared_plugin_code_names_no_system`), `myctx-transfers` stays the sole blob reader (`FileTransfers::find_contents`), and `myctx_mcp` keeps zero direct table grants on `context.*` or `ingest.*` ([`check.sql`](../../database/sql/check.sql), [0011](0011-database-boundary.md)).

<a name="proxy-and-import"></a>

## 4. Live proxy vs import

A person should not have to copy an entire photo library or mailbox into `myctx` just to ask an assistant a question about it.

### 4.1 Live proxy (zero local copy)

The assistant searches headlines against the upstream account through `myctx` and opens or streams items on demand using the owner's plugin login:

- Under **Headlines only**, opening or downloading an item requires an `open_plugin_item` approval first.
- Under **Read**, ordinary items open directly; items already saved in `myctx` as sensitive or deleted in the trash stay protected (`sensitive_imports`, `deleted_imports`).
- `myctx` releases database connections **before** both upstream metadata checks and streaming (`0018` section 2.2) and writes nothing to `context.blobs`.

### 4.2 Import into `myctx` (`context.records`)

When Mom wants to keep an item in `myctx` -- to attach it to a note, tag it, track an expiry date, or share it with Dad -- she or her assistant imports it in one of two modes:

1. **Full copy (default for mail; opt-in for Paperless and Immich):** Stores bytes in `context.blobs` (encrypted when an encrypted blob store is configured, [`secrets.md`](../operations/secrets.md)), fully shareable with family and circles (`0019`).
2. **Proxy reference (default for Immich; opt-in for Paperless alongside shipped `save_pdf = false` display links):** Saves a `kind = 'file'` record with `checksum IS NULL` and nonempty `external_uri` (zero `file_bytes` quota, [`quotas.md`](../operations/quotas.md)) pointing to the upstream asset and streaming bytes on demand.
   - **Copy before sharing (amends `0019`, `0020` section 2.4):** Streaming uses the owner's plugin login, so only the plugin owner can open a bound proxy file. Sharing it with Dad or moving it into a circle space requires copying (promoting) it into `myctx` first (`replace_file` / `replace_file_id`). Legacy unbound `paperless:doc/<id>` display links stay editable.
   - **Assistant access to already-imported proxy files:** When a plugin is **Off**, streaming is refused; under **Headlines only**, streaming an ordinary proxy file requires a `record_grants` approval (`create_approval_link`); under **Read**, ordinary proxy files stream directly.
   - **Photo privacy and embeddings:** Immich strips EXIF GPS and face `people` names from imported metadata by default, and proxy records stay excluded from external embedding models until promoted. Raw originals streamed via `asset.download` still carry upstream EXIF.
   - **Freshness check:** Before sending the first byte (and on Range resume), `myctx` checks upstream metadata (`ETag`, size, and digest when exposed: Paperless SHA-256 or legacy MD5; Immich SHA-1) and refuses if changed or missing (mid-Range upstream mutation remains an acknowledged residual race).

**How it is enforced:**

- **Two provenance/binding tables (`myctx-plugin-host`, amends `0021` section 2.8):**
  - `ingest.proxy_assets`: records provenance for every standalone file import (including full-copy Immich imports), storing owner, normalized `server_url`, and verified `upstream_account_id` (Immich `/api/users/me`; Paperless `/api/ui_settings/`). Active uniqueness is scoped per `myctx` owner on non-trashed non-detached rows (so Mom and Dad using a shared family Immich never collide or leak).
  - `ingest.proxy_versions`: keyed by `version_id` with composite FKs to `record_versions(id, record_id)` and `proxy_assets(id, record_id)` and a non-unique `asset_id` index.
- **Edits & promotion:** `_save` and `restore_version` copy `proxy_versions` only when retaining proxy contents; promoting to a full copy removes the current binding while keeping historical provenance.
- **Trash & key rotation:** Trashing sets `active = false` so owners can re-import without leaking existence to assistants (`0020` section 2.3); restoring re-activates if free or leaves it `detached`. API key rotation keeps bindings intact; plugin deletion or server/account change sets `state = 'detached'` and `plugin_id = NULL`. `sensitive_imports` and `deleted_imports` match standalone asset imports by `(server_url, upstream_account_id, upstream_id)`.
- **Strict single-member share block & lock order:** Enforced in PostgreSQL whenever a `kind = 'file'` record's current version has a non-`detached` `proxy_versions` row. Both binding and sharing lock the record first (`0018`): sharing/circle placement is refused on bound files, and inside `SECURITY DEFINER` save/restore/bind, binding is refused unless the record has **exactly one `record_members` row** (role `owner`, matching the plugin owner) and zero circle shares (blocking direct readers/writers too).
- **Account merge (`users.rs`):** `myctx users merge` reorders plugin transfer or defers the single-owner check, removes old `agent_plugins` rows, and resolves merged asset collisions.
- **Live download capability (`FileLinkKind::LivePluginDownload`):** Bound to active `open_plugin_item` or `Read` plugin access + verified item key, logged via the `SECURITY DEFINER` audit helper to `ingest.audit_log`, carrying `VaultRead` + `ContextRead` over `/f/raw` + `Authorization: Bearer` (proposed [0009](0009-large-file-delivery.md)).
- **Stored proxy capability (`FileLinkKind::ProxyDownload`, amends `0021` section 2.3):** Bound to `version_id` + record Read/grant + `agent_plugins` check over `/f/raw` + `Authorization: Bearer`. `myctx-web-server` connects `myctx-transfers` (link minting/authz) with `myctx-plugin-host` (upstream streaming).
- **Proxy approvals & read audit:** Update `_ask_status` / `create_approval_link` (`10_approvals.sql`) so an ordinary bound proxy file under **Headlines only** creates a real `record_grants` approval (instead of returning `approved` with no grant); log grant reads via `context.read_approved`, ordinary **Read** proxy downloads via the `SECURITY DEFINER` audit helper, and console reads via `log_opened`.
- **Embeddings (`0006`, `0011`):** Exclude current-version `proxy_versions` rows directly in PostgreSQL [`12_embeddings.sql`](../../database/sql/rules/12_embeddings.sql) (`embedding_writer`, `enqueue_parents`, `claim_embedding_work`, `may_search_chunks`, `embedding_search_records`, `record_chunks` `add` policy, plus chunk cleanup on `restore_version`) and [`next_target.sql`](../../server/myctx-search/src/embeddings/next_target.sql) via a `SECURITY DEFINER` check.
- **Captions & traits:** Widen `record_pages` `add` policy for proxy captions/OCR; add generic standalone file-import and `ProxyRead` traits to `myctx-plugin-api`.

<a name="email"></a>

## 5. Email chains, `.eml` originals and auto-follow

When Mom imports an email conversation from Gmail or IMAP -- say, a school trip thread with a permission slip PDF -- `myctx` saves three things together:

1. **One conversation document** (`kind = 'document'`), holding readable message text in `record_texts` so search, snippets, embeddings and sealing keep working as today. Structured mail metadata (senders, dates, keys) stays in `context.record_imports` (`0021` section 2.8).
2. **Extracted attachments** (`kind = 'file'`), attached to the conversation document so Mom can share the PDF with Dad without sharing the thread (`0019` section 2.1).
3. **The original `.eml` file** (`kind = 'file'`, `message/rfc822`), attached to the conversation document to keep the raw message. Keeping `.eml` originals is **opt-in for automatic sync**, because raw `.eml` bytes embed all attachments again and count toward `file_bytes` quota.

### 5.1 Protecting `.eml` originals (amends decision 0019)

A raw `.eml` file contains the whole message and every attachment inside it. If Mom marks her passport PDF sensitive or deletes it, an ordinary or surviving `.eml` would still expose those bytes:

- **Sensitivity:** An `.eml` original must be sensitive whenever its conversation **or any file from the same mail** is sensitive. Marking either sensitive protects the `.eml` in the same transaction, and marking only the `.eml` ordinary is refused while a coupled file stays sensitive.
- **Deletion & differing owners:** Deleting the conversation, an extracted attachment, or an earlier version includes the coupled `.eml` (listed on the console confirmation per `0020` section 3). If Dad co-owns an extracted attachment while only Mom owns the `.eml`, the system protects or removes Mom's `.eml` silently and notifies only Mom -- never revealing Mom's hidden `.eml` on Dad's page.
- **Trash restore & permanent purge:** Restoring an `.eml` from trash is refused while its coupled conversation, any coupled attachment, or any coupled earlier version is trashed, deleted, or more strictly protected. On permanent purge (`16_trash.sql`), PostgreSQL transactionally purges any coupled `.eml` original *before* `record_imports` provenance disappears (or refuses if it cannot be purged together), so a restored `.eml` never resurrects purged bytes, and a new `.eml` never resurrects a trashed attachment.

- **No text of its own:** An `.eml` holds what the conversation document leaves out: all headers, the HTML beside the plain text, characters that nobody sees, and the bytes of each attachment. So `myctx` never reads a text out of it. It is stored as `message/rfc822`, gets no `record_pages`, search aliases or embeddings, and `get_record` shows no text of it. Search finds it only by name, prefix and tags. To download it, the rules for files apply.

### 5.2 Opt-in auto-follow for ordinary conversations

Mom can turn on **auto-follow** on an owner-only, ordinary conversation so new replies arrive automatically without syncing her whole mailbox. This **reduces spoofing risk** (imported email text always remains untrusted content per `0020`):

- Auto-follow runs **only on owner-only, ordinary conversations**. Sharing, moving into a circle, marking the conversation or any attached file sensitive, archiving, trashing, or hitting the configured message cap pauses auto-follow immediately and notifies the console.
- `myctx worker` skips `SPAM`/`TRASH`, ignores Gmail `threadId`, never matches on subject alone, and rechecks watch eligibility transactionally before publishing.
- Another person's reply auto-imports only when: (1) `In-Reply-To`/`References` matches an imported key in `context.record_imports`, (2) a single normalized `From:` address matches a known participant `From` (never `To`/`Cc`), and (3) per RFC 8601 section 5, the topmost `Authentication-Results` header from a trusted receiving boundary that strips untrusted headers matches the plugin's `authserv-id` (`mx.google.com` for Gmail; set by the person in IMAP settings, **off without it**) with aligned `dmarc=pass`. (DMARC proves the domain, not the local-part.)
- Own sent replies auto-import only if explicitly enabled on the watch and matching the authenticated account in the provider's sent box. Everything else stays upstream in Browse as a **suggested follow-up**.

**How it is enforced:**

- Keep `myctx-email` pure (RFC 5322 parsing, MIME extraction, normalized `addr-spec`, thread keys) so `myctx-plugin-gmail` and `myctx-plugin-imap` never depend on each other.
- The messages of each imported conversation, followed or not, are in `context.record_imports`. Nothing reads them back from the text of the document, which the person can edit (`0021` section 2.8). Conversations from before that table were converted once from the line `Message-Keys`. If no version has that line any more, `myctx` adds no replies and says so.
- A test for each surface checks that an `.eml` has no text: search, `get_record`, the previews in the console and the embeddings.
- `.eml` files link via `attachment`, are marked in `ingest.email_originals`, and couple via immutable `context.record_imports` mail provenance (not mutable `derived_from` links), locking the full coupled record set in `0018` ID order across sensitivity changes, deletion, trash restore, and permanent purge. Widen `deleted_imports` to cover ordinary email files so re-import never resurrects trashed attachments.
- Enabling `.eml` retention (globally or per watch) requires `vault:write` (`saves_files` / MCP sync scope check) even when `save_attachments = false`. IMAP live previews keep [`docs/permissions.md`](../permissions.md#mail-and-paperless-sources) unchanged.
- Gmail reuses `email:` and `thread:` document keys (no `immich:` key, preserving `0020` section 2.4). Put the shared `email`/`thread`/`paperless` prefix check in [`tables/01_schemas.sql`](../../database/sql/tables/01_schemas.sql) and migrations (never `rules/`, per [0013](0013-sql-layout.md) section 4) across table checks, triggers, triage, and Rust `ExternalKey`.
- `ingest.followed_conversations` tracks active watches; updating an existing conversation locks the record (step 6) before the plugin row (step 9) per [0018](0018-locking.md#order-of-locks) (updating `0018`'s Order 9 note in Phase 3).

```mermaid
flowchart TB
    accTitle: Email chain import, .eml coupling and auto-follow
    accDescr: Importing a thread saves readable text in the conversation document, attaches extracted files and opt-in .eml originals coupled via record_imports, and only auto-follows owner-only ordinary conversations after In-Reply-To, sender and DMARC checks.
    MAIL["Gmail or IMAP thread"]
    DOC["Conversation document\n(readable text + record_imports)"]
    EML["Opt-in .eml original\n(coupled on sensitive, delete & restore)"]
    ATT["Extracted attachments\n(shareable on their own)"]
    MAIL -->|"Import"| DOC
    DOC ---|"attachment"| EML
    DOC ---|"attachment"| ATT
    MAIL -->|"New reply (worker)"| CHECK{"Owner-only, ordinary,\nknown In-Reply-To + From,\ntrusted DMARC (or opted-in Sent)?"}
    CHECK -->|"Yes"| DOC
    CHECK -->|"No"| SUG["Suggested follow-up in Browse"]
```

<a name="write-back"></a>

## 6. Click-confirmed write-back (amends decisions 0020 and 0021)

When Mom asks her assistant to draft a reply in Gmail, file a PDF receipt into Paperless, or upload a photo to a Family Immich album, the assistant never writes silently. It prepares the request and returns a link; Mom sees the exact destination and clicks **Allow** once. A person in the console can trigger the same write directly (`0020` rule 1).

1. **Assistant asks (`save_to_plugin`):** Requires plugin access (not **Off**), **Allow write requests**, and Read access to the source record (including an approval if sensitive). New or pending requests return `PERSON_REQUIRED` with a console link (identical retries for a running or uncertain write return the existing `request_id` and status).
2. **Person reviews destination and visibility:** The page names the assistant, source record, target plugin, and **who will see it**: email recipients/subject (draft only; `myctx` never sends mail), Paperless tags/correspondent, or Immich album members, shared links, and partner sharing.
3. **One click runs the upstream write:** On **Allow**, `myctx` rechecks permissions, the source record, and plugin settings, claims a short lease, releases database locks, and runs the write:
   - **Gmail / IMAP:** Saves a draft (`drafts.create` or IMAP `APPEND \Draft` to the RFC 6154 `\Drafts` folder or configured Drafts folder).
   - **Paperless-ngx:** Posts to `/api/documents/post_document/` and records **`accepted`** with its upstream `task_id`; bounded read-only status checks confirm completion (duplicate-checksum rejections count as success only after confirming an active, non-trashed matching document).
   - **Immich:** Rechecks album visibility against what Mom approved (refusing if visibility widened or cannot be verified), uploads the asset, and adds it to the album; if upload succeeds but album-add fails, records **`partial`** keeping the created `asset_id`.
4. **Honest outcomes, no silent retries:** Each write settles to **`done`**, **`accepted`** (Paperless task pending), **`partial`** (Immich asset uploaded without album link), **`failed`** (rejected before writing), or **`unknown`** (timeout or crash after dispatch -- never retried automatically; Mom can clear or retry in the console).

```mermaid
sequenceDiagram
    accTitle: Click-confirmed write-back to a connected plugin
    accDescr: The assistant calls save_to_plugin and gets a console link. When the person clicks Allow, myctx rechecks permissions, claims a short lease, runs the upstream write outside database locks, and saves an honest status.
    participant A as Assistant
    participant M as myctx
    participant P as Person (Console)
    participant U as Upstream plugin

    A->>M: save_to_plugin (draft / Paperless / Immich)
    M-->>A: PERSON_REQUIRED (approval_url, request_id)
    P->>M: Open link (sees source record + destination & visibility)
    P->>M: Click Allow
    M->>M: Recheck assistant, record & plugin, claim lease, release DB lock
    M->>U: Run upstream write (draft / post_document / upload + album)
    M->>M: Save status (done / accepted / partial / failed / unknown) + audit_log
    A->>M: Check status by request_id
    M-->>A: Authoritative write status + upstream ID / task_id
```

**How it is enforced:**

- **Tool & traits:** Add `WriteBack` to `myctx-plugin-api` and `save_to_plugin` to `myctx-mcp` (checked against the tool budget in [`lib.rs`](../../server/myctx-mcp/src/lib.rs); takes no `expected_revision` over MCP, like each call that does not save a text or a file, pinning `version_id` and `revision` server-side).
- **One ID and authoritative status:** Unify request and job lookup so `request_result` and status reads return the authoritative `ingest.plugin_writes` status (never reporting `done` merely because `action_requests.done_at` was stamped at claim time). Only the requesting assistant and the person can read status.
- **Dedup without an exception in `deny.toml`:** `myctx-plugin-host` creates `ingest.plugin_writes` and updates `context.action_requests` through borrowed `&mut UserTx` functions on `myctx-access`, checking bearer scopes at creation time. Action JSON stores a canonical `payload_sha256` so identical retries return the existing link or running/uncertain write.
- **Stale invalidation:** Open requests whose pinned `revision` or plugin `(config, login, owner_user_id, enabled)` drifted are invalidated before dedup and open-link counting.
- **Allow & lease (`0018`):** On Allow, PostgreSQL locks in order (`3 -> 6 -> 9`), rechecks the originating assistant's `agent_plugins` row, `agents.level`/Read access, sensitive approval, unchanged `revision`/`version_id`, and unchanged plugin `(config, login, owner_user_id, enabled)` (never `updated_at`), and claims `plugin_writes` with `claim_token` and `lease_until` (`0018` section 2.2).
- **Out-of-tx dispatch & recovery:** `myctx-web-server` calls `myctx-plugin-host` outside DB locks as the person's console `Caller`, rechecking `claim_token` when saving final status (expired claims sweep to `unknown`; denying records `denied`).
- **Sealing, retention & merge:** Draft bodies stay in the document record; sensitive dispatch metadata is sealed under `DatabaseKey`. Completed rows expire after a configurable TTL ([`myctx-config`](../../server/myctx-config/src/)) and delete on record purge (`16_trash.sql`). `myctx users merge` clears `UNLOGGED` flows, cancels pending writes, and pauses `auto_follow`.

<a name="rollout"></a>

## 7. Rollout, alternatives and limits

### 7.1 Phases

1. **Phase 1 (Per-plugin access + proxy files + Immich):** Replace category switches with `context.agent_plugins`, add `open_plugin_item`, `ProxyRead`, standalone file import, `ingest.proxy_assets`/`proxy_versions`, strict single-member share guard, PostgreSQL `12_embeddings.sql` exclusion, `LivePluginDownload`/`ProxyDownload`, `myctx-plugin-immich`, opt-in Paperless proxy streaming, and shared `01_schemas.sql` document import-key checks.
2. **Phase 2 (Write-back):** Add `WriteBack`, per-plugin **Allow write requests**, `ingest.plugin_writes`, `save_to_plugin`, console direct write-back, and Paperless/Immich uploads.
3. **Phase 3 (Gmail, opt-in `.eml`, auto-follow, drafts):** Keep `myctx-email` pure, add `myctx-plugin-gmail` (`UNLOGGED ingest.plugin_oauth_flows`), opt-in `.eml` originals with transactional sensitivity/deletion/restore coupling, owner-only `ingest.followed_conversations` (`0018` lock order), and IMAP/Gmail drafts.

### 7.2 Alternatives rejected

- **Keep category switches (`Use plugins`, `Use passwords`, `Use photos`):** Cannot separate personal Gmail from work Gmail for one assistant and risks silently exposing newly connected plugins.
- **Add an automatic retry queue for write-back:** Unneeded complexity and duplicate-write risk; a leased write with honest `accepted`/`partial`/`unknown` states is simpler and safer.
- **Share proxy references without copying, or leave `.eml` uncoupled:** Leaks plugin credentials across users or exposes sensitive/deleted attachment bytes through the `.eml`.

### 7.3 Limits and verification

- Ordinary records and proxy OCR stay plaintext in PostgreSQL; plaintext local stores neither encrypt at rest nor verify SHA-256 on read; proxy Range streams keep a residual upstream mutation race and serve raw EXIF on originals; email subjects visible under **Headlines only** can still contain login codes; DMARC proves domains rather than local-parts; opt-in `.eml` retention duplicates attachment bytes in `file_bytes` quota.
- Each phase updates [`deny.toml`](../../deny.toml) if a crate gets a new user, [`database/sql/check.sql`](../../database/sql/check.sql), [`docs/actions.md`](../actions.md), and [`docs/permissions.md`](../permissions.md) with allow/deny tests verified by [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml).
