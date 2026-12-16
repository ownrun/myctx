# How lifecontext handles a record

One Rust process serves the [web console](../crates/lifecontext-console/), the [MCP endpoint](../crates/lifecontext-mcp/), and the [file gateway](../crates/lifecontext-files/). PostgreSQL 18 holds the records and permissions. The server stores uploaded files on local disk (plaintext or optional application-encrypted) or in optional encrypted S3 object storage.

<!-- contents -->
| Contents | Jump to |
| --- | --- |
| [1. From sign-in to a database transaction](#1-from-sign-in-to-a-database-transaction) | [1.1 OAuth scopes](#11-oauth-scopes) |
| [2. How access works](#2-how-access-works) | [2.1 Spaces and circles](#21-spaces-and-circles) &middot; [2.2 Household records and direct shares](#22-household-records-and-direct-shares) &middot; [2.3 Project records and ticket links](#23-project-records-and-ticket-links) &middot; [2.4 Record roles and circle roles](#24-record-roles-and-circle-roles) &middot; [2.5 Joint ownership](#25-joint-ownership) &middot; [2.6 When permissions overlap](#26-when-permissions-overlap) &middot; [2.7 Vault access and attachments](#27-vault-access-and-attachments) &middot; [2.8 What new members can see](#28-what-new-members-can-see) |
| [3. Search and version history](#3-search-and-version-history) | [3.1 Semantic search](#31-semantic-search) &middot; [3.2 Version history](#32-version-history) |
| [4. Where data lives](#4-where-data-lives) | [4.1 Blob encryption](#41-blob-encryption) |
<!-- /contents -->

![Clients reach one lifecontext server backed by PostgreSQL 18 and local file storage.](assets/overview.svg)

<a name="from-sign-in-to-a-database-transaction"></a>

## 1. From sign-in to a database transaction

The [external authorization server](decisions/0002-external-authorization.md) authenticates the person. The console signs in through OpenID Connect. For MCP, the [OAuth layer](../crates/lifecontext-oauth/) checks the bearer token, including its issuer and intended audience. The issuer and subject identify a linked local account. Registration policy determines whether the first sign-in can create one.

For each request, [`with_user_tx`](../crates/lifecontext-core/src/db.rs) checks the account, binds the user ID and scopes to the transaction and selects the database role. PostgreSQL row-level security enforces both [record permissions](#how-access-works) and the client's scopes. A missing identity or empty scopes grant no record access.

| PostgreSQL role | Responsibility |
| --- | --- |
| `context` | Owns the schemas. Runs migrations and offline administration. |
| `lifecontext_mcp` | Opens runtime connections and accesses service data in `mcp` and `ingest`. Has no direct usage on `context` or `vault`. |
| `lifecontext_user` | Reads and writes ordinary records under the acting user's permissions. |
| `lifecontext_vault` | Inherits ordinary user privileges and adds access to vault tables under their own policies. |

The [role definitions](../crates/lifecontext/sql/roles.sql) set the allowed role transitions. The [connection pool](../crates/lifecontext-core/src/) resets role and session settings when connections change hands.

<a name="oauth-scopes"></a>

### 1.1 OAuth scopes

The console uses an internal session scope. MCP clients can check `effective_scopes` in `orient`. A client needs read permission in a domain before it can request write access there. Sharing requires context read access. Context and vault permissions are independent. For example, a client can be allowed to find a note without being allowed to download its attachments.

The [scope types](../crates/lifecontext-types/src/validated/auth.rs) define valid combinations. The [authorization configuration](../crates/lifecontext-config/src/auth.rs) determines what the provider advertises and what the server requests on the first challenge.

<a name="how-access-works"></a>

## 2. How access works

Start with the record. In the web console, open **Access** and check **Space**, **People with access**, and **Shared circles**. Together they explain where the record lives, who can use it, and how they got access.

<a name="spaces-and-circles"></a>

### 2.1 Spaces and circles

A **space** is a record's home. It can be your personal space or a circle. A **circle** is a group with its own membership and roles. Manage it in **Settings > Circles**.

Creating a record in a circle automatically shares it with that circle for writing, subject to each member's role. A record in a personal space can also be shared directly or with several circles. Changing who can see that record does not share the rest of the space.

<a name="household-records-and-direct-shares"></a>

### 2.2 Household records and direct shares

[See which documents each family member can open](assets/family.svg).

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

<a name="project-records-and-ticket-links"></a>

### 2.3 Project records and ticket links

[Follow the decision to keep both CSV columns](assets/project.svg).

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

A link grants no access. You need read access to both records to see the link and its note. Editing or removing the link requires write access to the source and read access to the target. Direction matters. Someone who can edit EXP-42 and only read the project can link the ticket to the project, but cannot create the reverse link.

Link changes have their own audit events and leave both record versions unchanged. An event must fall within [both records' visible histories](#what-new-members-can-see). Someone who gains access later may see the link without seeing the event that created it. Archiving a record preserves its links.

<a name="record-roles-and-circle-roles"></a>

### 2.4 Record roles and circle roles

| Role | On a record | In a circle |
| --- | --- | --- |
| Read | Read the note and permitted history. | Read records shared with the circle. |
| Write | Edit the note. Vault and file changes also require vault access. | Create records in the circle and edit records shared with write access. |
| Owner | Manage sharing, move the record, archive it, or restore it. | Manage membership, roles, settings, and the circle's lifecycle. |

Each role includes the abilities above it in the same column. The creator of a record becomes an owner. To share a record with a circle, you must own the record and have at least write access in the circle. To share it with just one person, grant them a direct role on the record.

**Circle ownership and record ownership are separate.** A circle owner can unlink a record from the circle. They cannot change its direct owners just because they run the circle. By default, sharing with a circle grants at most write access.

<a name="joint-ownership"></a>

### 2.5 Joint ownership

Use write access when someone needs to edit. Make them a co-owner when they should also control sharing and archiving. On both records and circles, owners cannot remove or demote one another. An owner can step down only if another owner remains.

**Joint ownership** is off by default. When enabled, linking a record to that circle with write access makes the circle's current owners direct owners of the record. A read link does not do this. Those direct roles survive unlinking the circle, archiving it, or turning off joint ownership. Adding a circle owner later, enabling joint ownership later, or changing an existing read link to write leaves existing record ownership unchanged.

<a name="when-permissions-overlap"></a>

### 2.6 When permissions overlap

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

<a name="vault-access-and-attachments"></a>

### 2.7 Vault access and attachments

This table assumes the client can read or edit ordinary notes as indicated, and that the server allows secrets. Setting `server.allow_secrets = false` blocks secret reads and writes in the console and MCP. File access still follows the vault permissions.

| Record permission | Without `vault:*` scopes | With `vault:read` / `vault:write` (or Web Console) |
| --- | --- | --- |
| None | No access | No access |
| Read | Read the note | Also read current secrets and open attached files (`vault:read`) |
| Write or owner | Edit the note | Also update secrets and manage files (`vault:write`) |

Check who can read the record before attaching a scan or adding a sensitive value. If the audience should be smaller, put the sensitive material on a separate record with narrower sharing. Plain text in the title or body is visible to anyone who can read the note.

A new private upload creates the personal record and attachment in one transaction. The filename becomes the title, so choose one suitable for anyone who might later read the note. For existing records the upload inherits the record's audience.

The console and MCP use the [same file query](../crates/lifecontext-store/src/lib.rs). The query reads active attachments and the first matching [indexed PDF page](operations.md#index-pdf-text-and-scans). Page text is keyed by file, checksum, extractor version and page number. Its [row policies](../migrations/20261216000005_file_pages.up.sql) check the current attachment and parent access. A vault-only token cannot search parent titles. Listing files does not mint a download link.

<a name="what-new-members-can-see"></a>

### 2.8 What new members can see

Sharing gives access to the current record. Earlier private drafts and old vault values can remain hidden. For example, if Audre shares her essay with her parents after several private edits, they can read the current essay without seeing her earlier drafts.

A circle's history starts from when the record was shared with the circle. Someone who joins later can see eligible revisions from before they joined. If several permissions apply, the earliest applicable history cutoff wins. Removing access prevents future retrieval through that permission. Copies already downloaded or sent to an AI client remain outside the server's control.

The [circle and ownership tests](../tests/05_circles_and_item_acl.sql) exercise these rules. The [record link tests](../tests/06_item_links.sql) cover visibility across records.

<a name="search-and-version-history"></a>

## 3. Search and version history

`context.search()` ranks the title, tags, [agent-supplied aliases](operations.md#add-multilingual-search-terms), and body text with PostgreSQL full-text search. It normalizes accents with `unaccent`, splits URLs, email addresses, and identifiers into words, and stems with each configured search language. A search language is a PostgreSQL text search configuration, so stop words, stemming, and synonyms are chosen per deployment and no language is built in. Each query word counts by how rare it is, and a record that matches more of the query ranks higher. A word that no readable record contains is expanded through `pg_trgm` similarity. Quoted phrases must match exactly and `-word` excludes. See the [search decision](decisions/0004-search-architecture.md) for the alternatives we evaluated.

<a name="semantic-search"></a>

### 3.1 Semantic search

The console and MCP can add [semantic search](operations.md#optional-semantic-search) to PostgreSQL keyword results.

1. **Indexing.** After commit, the [worker](../crates/lifecontext-store/src/embeddings/index.rs) reads eligible articles under an enrolled user's permissions. It encodes overlapping passages with the title, then rechecks access and version before saving vectors keyed by article, model and passage. Editing the title or body, moving the article, changing its archive status or opting out invalidates the cache.
2. **Query selection.** The server checks for readable vectors matching the model and filters. Only plain relevance queries qualify. Quotes, exclusions, OR queries, expiration searches, source filters and non-relevance sorts stay lexical. Archived articles require an explicit request. In `fallback` mode even a partial keyword hit skips the encoder. In `hybrid` mode every qualifying query goes to the encoder.
3. **Ranking.** The [server](../crates/lifecontext-store/src/embeddings/mod.rs) encodes the query once outside the database transaction. PostgreSQL computes exact cosine distance under row security and keeps the closest passage per article. Hybrid mode combines the lists using reciprocal rank fusion. Provider errors leave keyword results available. Calling `context.search()` directly always runs the keyword path.

<a name="version-history"></a>

### 3.2 Version history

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

<a name="where-data-lives"></a>

## 4. Where data lives

The [migrations](../migrations/) define the tables, policies, and storage limits.

| Location | Contents |
| --- | --- |
| `context` | Users, records, circles, grants, links, audit events, embedding enrollments and cached vectors |
| `vault` | Sensitive fields, secret revisions, and file entries |
| `mcp` | Linked identities, invites, durable Web Console sessions, OIDC auth transactions, back-channel logout JTI replay defense, upload sessions, and always-on auth audit log |
| `ingest` | Source configuration, encrypted connector credentials, sync positions, and email triage |
| Local disk | Plaintext content-addressed files or [encrypted local storage](operations.md#operate-encrypted-local-blob-stores) |
| Object storage | [Encrypted S3 storage](operations.md#operate-encrypted-s3-blob-stores) |

A normal record read can indicate that a secret exists. Reading its value requires a separate authorized request. The audit entry records the key name without the value. An authorized client receives the value and may retain it.

Uploads stream into a temporary file (or S3 staging for encrypted S3 stores). The server puts the completed immutable blob in place before committing its database reference, holding a shared `.maintenance.lock` across publication and commit on encrypted local stores so online garbage collection and key maintenance serialize safely. This ordering lets operators [back up the database first and files second](operations.md#back-up-the-instance). Short-lived download and upload URLs grant access to their holders, so keep them out of logs.

<a name="blob-encryption"></a>

### 4.1 Blob encryption

The [blob engine](../crates/lifecontext-blobs/src/) encrypts local and S3 payloads inside the server using the same authenticated `LCB2` format. Hybrid post-quantum `age` envelopes hold generation keys. Commitments in trusted configuration let the server detect a substituted envelope.

This protects a stolen volume or snapshot when [private identities are kept separate](operations.md#protect-store-credentials). A running server can decrypt data. A compromised host or a proxy that terminates TLS can therefore expose plaintext. Inline database attachments bypass blob encryption.

See [architecture decisions](decisions/) for the reasoning behind these choices.
