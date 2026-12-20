# Architecture

<!-- contents -->
**Contents** &nbsp; [1. System topology and components](#1-system-topology-and-components) | [2. From sign-in to a database transaction](#2-from-sign-in-to-a-database-transaction) | [3. Sharing and access model](#3-sharing-and-access-model) | [4. Optimistic concurrency and version history](#4-optimistic-concurrency-and-version-history) | [5. Search and blob storage](#5-search-and-blob-storage) | [6. Trust boundaries](#6-trust-boundaries)
<!-- /contents -->

<a name="system-topology"></a>

## 1. System topology and components

![Agents and browsers sign in through an identity provider and use one myctx server. PostgreSQL handles permissions and search. Files live on disk or in encrypted S3. Imports, PDF text extraction and embeddings are optional.](assets/overview.svg)

One Rust binary serves:

- **Web console** ([`server/myctx-console/`](../server/myctx-console/)): embedded Svelte UI.
- **MCP endpoint** ([`server/myctx-mcp/`](../server/myctx-mcp/)): stateless Streamable HTTP `/mcp` tools.
- **File gateway** ([`server/myctx-files/`](../server/myctx-files/)): streaming uploads, downloads, and short-lived capability links.

PostgreSQL 18 and blob storage [hold all data](#where-data-lives). Outside the server:

- **Identity provider** (required): OIDC login and MCP OAuth 2.1 tokens ([Decision 0002](decisions/0002-external-authorization.md)).
- **Source connectors** (optional): IMAP and Paperless-ngx.
- **PDF extractor and OCR** (optional): [isolated local helper](operations/search.md#index-pdf-text-and-scans).
- **Embedding encoder** (optional): model for [semantic search](operations/search.md#optional-semantic-search).

<a name="2-request-path-and-two-lock-enforcement"></a>
<a name="from-sign-in-to-a-database-transaction"></a>

## 2. From sign-in to a database transaction

PostgreSQL row-level security (RLS) enforces the [document permissions and client scopes](sharing.md#two-locks) on each request.

1. **Authenticate.** The console uses OpenID Connect; [`server/myctx-oauth/`](../server/myctx-oauth/) validates MCP bearer tokens and maps them to a linked local user.
2. **Bind.** [`with_user_tx`](../server/myctx-core/src/db.rs) sets the transaction-local user ID, scopes, and `actor_app` (OAuth client ID, `web-console`, or `myctx-cli`).
3. **Enforce.** The pool connects as `myctx_mcp`, which has no `USAGE` on the `context` or `vault` schemas. `with_user_tx` switches to `myctx_user` or `myctx_vault`; role and session state reset before reuse. No identity or no scopes means no access.

Roles: [`server/myctx/sql/roles.sql`](../server/myctx/sql/roles.sql). Policies: [`migrations/`](../migrations/).

<a name="oauth-scopes"></a>

### 2.1 OAuth scopes

[Agents](sharing.md#agent-access) narrows the scopes granted at sign-in. The server binds an identifier derived from the account, verified issuer, subject and OAuth client ID to database transactions, including file capabilities. PostgreSQL intersects the selection with live document permissions. Stored scope observations inform the console only. Each request uses the permissions on its own token.

An assistant with `context:read` can request a field on a readable document. Existing `vault:read` clients can request by ID. The [approval function](decisions/0005-secret-read-approvals.md) runs under the vault role with the original token scopes. A successful read requires a matching decision and an audit entry. The approval adds no file permissions. Write requires read in the same domain and sharing requires context read.

See the [scope rules](../domain/myctx-types/src/validated/auth.rs) and [advertised scopes](../server/myctx-config/src/auth.rs).

<a name="how-access-works"></a>
<a name="vault-access-and-attachments"></a>
<a name="when-permissions-overlap"></a>
<a name="joint-ownership"></a>
<a name="project-records-and-ticket-links"></a>
<a name="what-new-members-can-see"></a>

## 3. Sharing and access model

See [sharing and access](sharing.md) for direct grants, circle membership, overlapping permissions and history visibility. [Decision 0001](decisions/0001-access-model.md) explains why PostgreSQL enforces these rules.

<a name="version-history"></a>

## 4. Optimistic concurrency and version history

The MCP server is stateless, so every client sees a committed update on its next request. Updates by ID require `expected_version`; each revision records `changed_by`, `actor_app`, and `change_reason`.

```mermaid
sequenceDiagram
    participant A as Harvey's terminal agent (codex-cli)
    participant L as myctx
    participant B as Lee's chat assistant (claude-myctx)
    L-->>A: EXP-42 v1
    L-->>B: EXP-42 v1
    B->>L: save_document(expected_version=1, importer dependency)
    L-->>B: Saved v2 (actor_app=claude-myctx)
    A->>L: save_document(expected_version=1, export decision)
    L-->>A: Conflict (current version is v2)
    A->>L: get_document(EXP-42)
    L-->>A: v2 with Lee's importer note
    A->>L: save_document(expected_version=2, merged decision)
    L-->>A: Saved v3 (actor_app=codex-cli)
```

A rejected write adds no revision. **History** in the console shows each revision's diff and `actor_app`.

<a name="search-and-version-history"></a>

## 5. Search and blob storage

The [console and MCP](using.md#find-a-source) return documents with the
files and fields that matched. For example, `repo review` can match the
title "Review a repository" or the filename `repo-review.pdf`. A keyword
hit on a page requires the words together in that order. A semantic hit
can come from a passage that expresses the same idea in different words.

| Source | Keyword search | Semantic search when enrolled |
| --- | --- | --- |
| Document title | Full-text ranking plus a check for all query words in any order, with prefix matching for longer words | Included with each body passage |
| Document body | Full-text ranking with stemming, accent normalization and typo tolerance | Passage vectors |
| Tags and [aliases](operations/search.md#add-multilingual-search-terms) | Contribute to document ranking | No separate vectors |
| Filename | Normalized substring, even before text extraction | A vector for the name, independent of page text |
| Ordinary file description | Normalized substring | No vector |
| Extracted text and OCR | First case-insensitive literal match in page order | Closest qualifying passage when it outranks the filename |
| Top-level secret field name | Normalized substring | A vector for the key when protected inputs are enabled |
| Secret field value | Never searched | Never embedded |

The [agent's permissions](decisions/0006-search-execution.md#21-keep-access-independent-of-the-plan)
determine which sources can match. A filename match alone supplies no page
number. Protected page hits never include an excerpt. The
[keyword query](../server/myctx-store/src/search_documents.sql) groups
matches by document before pagination.

A quoted phrase can match literal file text. Unquoted `OR` and exclusions
such as `-draft` use the document parser and skip file and field matching.
The [MCP handler](../server/myctx-mcp/src/tools/documents.rs) applies
`expiring_within_days` as a document filter.

<a name="semantic-search"></a>

### 5.1 Semantic search

The [coordinator](../server/myctx-store/src/documents.rs) uses keyword search
alone when semantic search is off or the query is ineligible. Both semantic
modes require a plain query sorted by relevance. Quotes, exclusions, `OR`
and filters on expiry, origin or source prefix keep the search on the
keyword path. Space and tag filters can apply to both paths.

```mermaid
flowchart TD
    accTitle: Choosing a search mode
    accDescr: Fallback tries semantic search only after a keyword miss. Hybrid runs both searches concurrently and combines their rankings before pagination.
    Q{"Mode for this query"}
    Q -->|Keyword only| K["Use keyword results"]
    Q -->|Fallback| F{"Any keyword hits?"}
    F -->|Yes| K
    F -->|No| S["Try semantic search"]
    Q -->|Hybrid| H["Run both searches in parallel"]
    H --> R["Merge by document and fuse ranks"]
    K --> P["Apply the requested limit"]
    S --> P
    R --> P
```

In `fallback` mode, any keyword hit skips the encoder. In `hybrid` mode,
the coordinator starts both searches concurrently.

The [embedding worker](../server/myctx-store/src/embeddings/index.rs)
encodes enrolled content after commit and rechecks access and version
before storing vectors. At query time, the coordinator
[checks for visible vectors](../server/myctx-store/src/embeddings/ready.sql)
for the configured model before sending text to the encoder. It releases
the database connection during encoding. A new transaction rechecks
access and enrollment before pgvector
[scores visible vectors](../server/myctx-store/src/embeddings/rank.sql)
by exact cosine distance. If encoding is unavailable or exceeds its
budget, the caller still gets the keyword results.

In hybrid mode the searches can observe different committed changes.
Both clients use the same [candidate limit](../server/myctx-store/src/documents.rs).
The application combines document rankings by
[reciprocal rank fusion](../server/myctx-store/src/embeddings/mod.rs).
An exact normalized title gets an extra first-place contribution so it
can lead even while indexing is pending. For the same file, a numbered
keyword page takes precedence. A semantic hit can supply a missing page.

See [why search stays in PostgreSQL](decisions/0004-search-architecture.md),
[how attachment search chooses a plan](decisions/0006-search-execution.md),
[semantic search setup](operations/search.md#optional-semantic-search)
and the [search quality research](research/search-quality.md).

<a name="where-data-lives"></a>

### 5.2 Where data lives

[`migrations/`](../migrations/) owns the schemas:

- **`context`**: users, documents, revisions, circles, grants, links, audit events, vectors.
- **`vault`**: secrets, file metadata, extracted PDF text.
- **`mcp`**: identities, invites, sessions, auth audit.
- **`ingest`**: sources, encrypted connector credentials, feed triage.
- **Blob stores**: immutable files on local disk (plaintext or [encrypted](operations/storage.md#operate-encrypted-local-blob-stores)) or in [encrypted S3](operations/storage.md#operate-encrypted-s3-blob-stores).

Uploads publish the blob first and commit the PostgreSQL reference second, so you can [back up PostgreSQL first and blobs second](operations/backup-and-restore.md#back-up-the-instance) without pausing uploads.

<a name="blob-encryption"></a>

### 5.3 Blob encryption

The standalone [blob engine](../server/myctx-blobs/src/) encrypts local and S3 payloads in one authenticated streaming format (`LCB2`), with per-blob data keys wrapped by generation keys held in hybrid post-quantum `age` envelopes. See [Decision 0003](decisions/0003-blob-encryption.md) and [Storage operations](operations/storage.md).

<a name="trust-boundaries"></a>

## 6. Trust boundaries

| Boundary | Enforced | Outside server control |
| --- | --- | --- |
| Access and revocation | Every request re-checks RLS, scopes, and session. | Delivered copies cannot be recalled. |
| AI model providers | Scopes separate notes (`context:*`) from files and secrets (`vault:*`). | Providers may retain anything an MCP client receives. |
| Encrypted blob storage | `LCB2` protects stolen disks, buckets, and backups if `age` identities are stored separately. | A running server, compromised host, or TLS-terminating proxy sees plaintext; inline DB attachments (`files.inline_threshold_bytes > 0`) skip blob encryption. |
| PDF text and OCR | Isolated worker without DB credentials; results obey file RLS. | Extracted text is plaintext in PostgreSQL, even for encrypted blobs. |
| Semantic search encoder | Enrollment and `no-embed` cover documents and their attachments. [Provider rules](setup.md#embeddings-and-semantic-search) govern file text and secret names. Field values are excluded. | Enrolled titles, passages, and queries go to the encoder. |
| Capability and invite links | Single-purpose and short-lived. | Any holder can use one until expiry; keep URLs out of proxy logs. |

Report vulnerabilities per [SECURITY.md](../SECURITY.md).
