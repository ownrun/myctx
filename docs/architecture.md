# How lifecontext handles a record

One Rust process serves the [web console](../crates/lifecontext-console/), the [MCP endpoint](../crates/lifecontext-mcp/), and the [file gateway](../crates/lifecontext-files/). PostgreSQL 18 holds the records and permissions. The server stores uploaded files on local disk (plaintext or optional application-encrypted) or in optional encrypted S3 object storage.

![Clients reach one lifecontext server backed by PostgreSQL 18 and local file storage.](assets/overview.svg)

## From sign-in to a database transaction

`lifecontext` acts as a pure **RFC 9728 OAuth 2.1 Protected Resource Server** on `/mcp` and a thin **OIDC Relying Party** for the Web Console ([`lifecontext-oauth`](../crates/lifecontext-oauth/)). The external Authorization Server / IdP authenticates the person and issues scoped Bearer JWTs; a linked `(issuer, subject)` identity maps that person to a flat peer account in `context.users` (with optional group-gated JIT provisioning and zero runtime admin roles).

The server checks out a connection as `lifecontext_mcp`. For each user request, `with_user_tx` verifies that the account is enabled, sets `lifecontext.user_id` and `lifecontext.scopes`, and selects `lifecontext_vault` or `lifecontext_user` strictly from the caller's validated token scopes (`console:full` in the Web Console, or explicit `vault:read`/`vault:write` on `/mcp`). PostgreSQL row-level security (RLS) combines record/circle `PERMISSIVE` policies with scope-enforcing `AS RESTRICTIVE` policies on every table. A missing identity or empty scopes grant no record access.

| PostgreSQL role | Responsibility |
| --- | --- |
| `context` | Owns the schemas. Runs migrations and offline administration. |
| `lifecontext_mcp` | Opens runtime connections and accesses service data in `mcp` and `ingest`. Has no direct usage on `context` or `vault`. |
| `lifecontext_user` | Reads and writes ordinary records under the acting user's permissions. |
| `lifecontext_vault` | Inherits ordinary user privileges and adds access to vault tables under their own policies. |

The [role definitions](../crates/lifecontext/sql/roles.sql) set the allowed role transitions. The [connection pool](../crates/lifecontext-core/src/) resets role and session settings when connections change hands.

## How access works

Start with the record. In the web console, open **Access** and check **Space**, **People with access**, and **Shared circles**. Together they explain where the record lives, who can use it, and how they got access.

### Spaces and circles

A **space** is a record's home. It can be your personal space or a circle. A **circle** is a group with its own membership and roles. Manage it in **Settings > Circles**.

Creating a record in a circle automatically shares it with that circle for writing, subject to each member's role. A record in a personal space can also be shared directly or with several circles. Changing who can see that record does not share the rest of the space.

### Household records and direct shares

1. In **Settings > Circles**, one parent creates the Household circle. Make both parents circle owners and enable **Joint ownership** before adding the home insurance record.
2. Create a record in Household for each policy term. Put the effective dates and insurer in the note so they are searchable. Attach the policy PDF. Check **People with access** for both owners. Both also need [vault access](#vault-access-and-attachments) to open the PDF.
3. When the policy renews, open the new record and choose **Links > Link document**. Select **supersedes** and choose the old policy. A correction to a date is an edit to one record. A replacement policy is a different document with its own dates, permissions, and history.
4. James keeps his trip checklist in his personal space. Under **Access > People with access**, he adds each parent directly with write access. Alan does the same for his robot parts list. Audre gives both parents read access to her essay draft. All three children keep ownership. To check the boundary, search from a parent's account. James's checklist should appear, but his private Roman Empire notes should stay hidden.
5. The parents create a pickup plan in Household. From that record's **Access** panel, they give Grandma and Grandpa direct read access. Check that both names appear on the pickup plan and neither appears on the insurance record. The grandparents can see future edits to the plan without joining Household.

For James, the way he shares the checklist determines who can grant access to someone else.

```mermaid
flowchart TB
    choice["James owns the checklist"]
    choice -->|Direct write access| parents["Mom and Dad can edit"]
    parents --> sole["James alone controls sharing"]
    choice -->|Write link to Household| joint["Joint ownership is on"]
    joint --> owners["All three control sharing"]
```

The circle path assumes James has permission to write in Household. He doesn't need that permission to share directly. A child granting an adult access to one record keeps the rest of their personal space private.

### Project records and ticket links

Harvey creates a Billing circle and gives Gilbert write access. He creates the CSV export project and the EXP-42 and EXP-57 ticket notes in that circle. Each ticket note includes the tracker URL and enough context to understand the decision later. From each ticket, he opens **Links > Link document**, chooses **part of**, and selects the CSV export project.

With [IMAP enabled](operations.md#enable-imap-or-paperless-ngx), Harvey wants to keep the customer email private. Starting an import from the ticket can preselect Billing as the destination. Instead, he opens the feed, selects his **personal space** before importing, and verifies **Access** on the saved email. From the email, he chooses **Links > Link document > evidence for** and selects EXP-42.

The same project now looks different to each colleague.

```mermaid
flowchart TB
    subgraph author["Harvey owns the email"]
        A["Customer email"] -->|evidence_for| B["EXP-42"]
        B -->|part_of| C["CSV export"]
        D["EXP-57"] -->|part_of| C
    end
    subgraph team["Gilbert belongs to Billing"]
        E["EXP-42"] -->|part_of| F["CSV export"]
        G["EXP-57"] -->|part_of| F
    end
```

A record link describes a relationship. It grants no access. Readers see the link and its note only when they can read both records. Sharing the project alone with a new colleague would show them the project without either ticket. [RFC 0005](rfc/0005-record-links.md) explains how direction affects edits and audit history.

### Record roles and circle roles

| Role | On a record | In a circle |
| --- | --- | --- |
| Read | Read the note and permitted history. | Read records shared with the circle. |
| Write | Edit the note. Vault and file changes also require vault access. | Create records in the circle and edit records shared with write access. |
| Owner | Manage sharing, move the record, archive it, or restore it. | Manage membership, roles, settings, and the circle's lifecycle. |

Each role includes the abilities above it in the same column. The creator of a record becomes an owner. To share a record with a circle, you must own the record and have at least write access in the circle. To share it with just one person, grant them a direct role on the record.

**Circle ownership and record ownership are separate.** A circle owner can unlink a record from the circle. They cannot change its direct owners just because they run the circle. By default, sharing with a circle grants at most write access.

### Joint ownership

Use write access when someone needs to edit. Make them a co-owner when they should also control sharing and archiving. On both records and circles, owners cannot remove or demote one another. An owner can step down only if another owner remains.

**Joint ownership** is off by default. When enabled, linking a record to that circle with write access makes the circle's current owners direct owners of the record. A read link does not do this. Those direct roles survive unlinking the circle, archiving it, or turning off joint ownership. Adding a circle owner later, enabling joint ownership later, or changing an existing read link to write leaves existing record ownership unchanged.

### When permissions overlap

Each circle limits access twice. First check the person's role in the circle, then check the access the record owner gave that circle. The lower of the two applies. Across all active circles and direct grants, the strongest permission wins.

Suppose Harvey shares a release checklist with Billing as read-only and lets Gilbert edit it directly. These are two independent ways to reach the same record.

```mermaid
flowchart LR
    user["Gilbert"] -->|Member can write| circle["Billing"]
    circle -->|Checklist allows read| inherited["Read"]
    user -->|Direct share| direct["Write"]
    inherited --> result["Effective access: write"]
    direct --> result
```

If Harvey removes Gilbert's direct access, he can still read the checklist through Billing. Removing him from Billing instead leaves his direct write access intact.

To remove someone's access, check direct roles and every linked circle. Removing a member leaves their direct permissions intact. Archiving a circle suspends access through that circle. If a member leaves and no owner of a linked record remains in the circle, the database unlinks that record from the circle for everyone. If that was the record's home, it moves to another active linked circle or a remaining owner's personal space.

### Vault access and attachments

Vault access is controlled by **OAuth token scopes** enforced inside PostgreSQL RLS (`vault:read` and `vault:write`), not a per-user admin flag. Web Console sessions hold `console:full`; MCP clients receive only the scopes granted by your external Authorization Server, while record and circle permissions still apply on every request. The table assumes `server.allow_secrets = true`; leaving `server.allow_secrets = false` (the default) blocks secret reads and writes in both the console and MCP while file attachments remain governed by `vault:read` / `vault:write`.

| Record permission | Without `vault:*` scopes | With `vault:read` / `vault:write` (or Web Console) |
| --- | --- | --- |
| None | No access | No access |
| Read | Read the note | Also read current secrets and open attached files (`vault:read`) |
| Write or owner | Edit the note | Also update secrets and manage files (`vault:write`) |

Any reader with `vault:read` can open attached files (and read current secrets when `server.allow_secrets = true`) as soon as they have read access to its record. Check who can read the record before attaching a scan or adding a sensitive value. If the audience should be smaller, put the sensitive material on a separate record with narrower sharing. Plain text in the title or body is visible to anyone who can read the note.

### What new members can see

Sharing gives access to the current record. Earlier private drafts and old vault values can remain hidden. For example, if Audre shares her essay with her parents after several private edits, they can read the current essay without seeing her earlier drafts.

A circle's history starts from when the record was shared with the circle. Someone who joins later can see eligible revisions from before they joined. If several permissions apply, the earliest applicable history cutoff wins. Removing access prevents future retrieval through that permission. Copies already downloaded or sent to an AI client remain outside the server's control.

The [circle and ownership tests](../tests/05_circles_and_item_acl.sql) exercise these rules. The [record link tests](../tests/06_item_links.sql) cover visibility across records.

## Search and version history

`context.search()` ranks the title, tags, [agent-supplied aliases](operations.md#add-multilingual-search-terms), and body text with PostgreSQL full-text search. It normalizes accents with `unaccent`, splits URLs, email addresses, and identifiers into words, and stems with each configured search language. A search language is a PostgreSQL text search configuration, so stop words, stemming, and synonyms are chosen per deployment and no language is built in. Each query word counts by how rare it is, and a record that matches more of the query ranks higher. A word that no readable record contains is expanded through `pg_trgm` similarity. Quoted phrases must match exactly and `-word` excludes. [RFC 0009](rfc/0009-search-quality.md) records the design and the measurements behind it.

### Semantic search

The console and MCP can add [semantic search](operations.md#optional-semantic-search) to PostgreSQL keyword results.

1. **Indexing.** After commit, the [worker](../crates/lifecontext-store/src/embeddings/index.rs) reads eligible articles under an enrolled user's permissions. It encodes overlapping passages with the title, then rechecks access and version before saving vectors keyed by article, model and passage. Editing the title or body, moving the article, changing its archive status or opting out invalidates the cache.
2. **Query selection.** The server checks for readable vectors matching the model and filters. Only plain relevance queries qualify. Quotes, exclusions, OR queries, expiration searches, source filters and non-relevance sorts stay lexical. Archived articles require an explicit request. In `fallback` mode even a partial keyword hit skips the encoder. In `hybrid` mode every qualifying query goes to the encoder.
3. **Ranking.** The [server](../crates/lifecontext-store/src/embeddings/mod.rs) encodes the query once outside the database transaction. PostgreSQL computes exact cosine distance under row security and keeps the closest passage per article. Hybrid mode combines the lists using reciprocal rank fusion. Provider errors leave keyword results available. Calling `context.search()` directly always runs the keyword path.

### Version history

A client reads the record's version and supplies it as `expected_version` when editing by ID. In this example, both colleagues start with the same ticket note.

```mermaid
sequenceDiagram
    participant Harvey
    participant L as lifecontext
    participant Gilbert
    L-->>Harvey: EXP-42 v1
    L-->>Gilbert: EXP-42 v1
    Gilbert->>L: Save importer dependency (expect v1)
    L-->>Gilbert: Saved v2
    Harvey->>L: Save decision (expect v1)
    L-->>Harvey: Conflict, current version is v2
    Harvey->>L: Read EXP-42 again
    L-->>Harvey: v2 includes Gilbert's finding
    Harvey->>L: Save revised decision (expect v2)
    L-->>Harvey: Saved v3
```

A rejected edit adds no revision. The console lets you compare record versions. Vault values have a separate history. Restoring an older vault value creates a new secret revision.

## Where data lives

The [migrations](../migrations/) define the tables, policies, and storage limits.

| Location | Contents |
| --- | --- |
| `context` | Users, records, circles, grants, links, audit events, embedding enrollments and cached vectors |
| `vault` | Sensitive fields, secret revisions, and file entries |
| `mcp` | Linked identities, invites, durable Web Console sessions, OIDC auth transactions, back-channel logout JTI replay defense, upload sessions, and always-on auth audit log |
| `ingest` | Source configuration, encrypted connector credentials, sync positions, and email triage |
| `<blob_dir>` | Local blob store root: plaintext content-addressed files (`blob:sha256/*`) or an optional encrypted local store (`store:<name>/v1/*`; see [RFC 0008 Section 5.2](rfc/0008-local-encrypted-blob-store.md#52-on-disk-layout--permissions) for the on-disk layout); remote encrypted S3 stores follow [RFC 0006](rfc/0006-s3-blob-store.md) |

A normal record read can indicate that a secret exists. Reading its value requires a separate authorized request. The audit entry records the key name without the value. An authorized client receives the value and may retain it.

Uploads stream into a temporary file (or S3 staging for encrypted S3 stores). The server puts the completed immutable blob in place before committing its database reference, holding a shared `.maintenance.lock` across publication and commit on encrypted local stores so online garbage collection and key maintenance serialize safely. This ordering lets operators [back up the database first and files second](operations.md#back-up-the-instance). Short-lived download and upload URLs grant access to their holders, so keep them out of logs.

For optional [encrypted local](operations.md#operate-encrypted-local-blob-stores) and [encrypted S3](operations.md#operate-encrypted-s3-blob-stores) stores, encryption terminates inside `lifecontext serve`. Both backends share the same authenticated `LCB2` ciphertext format, hybrid post-quantum `age` key envelopes, and SHA-256 commitments pinned in `config.toml`. Separating private `age` identities from `blob_dir` and backups protects confidentiality and integrity against stolen disks, volumes, or snapshots, and detects offline tampering; it does not protect against a compromised live host or root access (see [RFC 0008 Section 2](rfc/0008-local-encrypted-blob-store.md#2-threat-model--supported-filesystems)).

## Design history

RFCs preserve earlier designs and source paths. Use the [workspace guide](../AGENTS.md#layout) for current code locations and [operations](operations.md) for deployment procedures.

- [RFC 0001](rfc/0001-remote-mcp-server.md) describes the remote server, OAuth broker, and file gateway.
- [RFC 0002](rfc/0002-circles-and-item-ownership.md) defines circle permissions, joint ownership, and history cutoffs.
- [RFC 0003](rfc/0003-sql-users-oidc-and-admin.md) updates the identity model and database roles used in the earlier designs.
- [RFC 0004](rfc/0004-mcp-tool-surface.md) covers how clients discover and use tools.
- [RFC 0005](rfc/0005-record-links.md) explains why linking records never extends access.
- [RFC 0006](rfc/0006-s3-blob-store.md) specifies optional post-quantum encrypted S3 blob storage, `LCB2` streaming encryption, and key lifecycle operations.
- [RFC 0007](rfc/0007-external-as-and-scoped-auth.md) specifies external OAuth 2.1 AS verification, scope-gated PostgreSQL RLS, zero runtime admin, and durable Web Console sessions.
- [RFC 0008](rfc/0008-local-encrypted-blob-store.md) extends the `LCB2` encrypted blob format and key lifecycle to optional application-encrypted local disk stores.
- [RFC 0009](rfc/0009-search-quality.md) records how search ranking was measured and reworked.
