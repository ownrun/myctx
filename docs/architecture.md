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

The [console and MCP](using.md#find-a-source) share a [search coordinator](../server/myctx-store/src/documents.rs).
The [keyword query](../server/myctx-store/src/search_documents.sql) groups matches by
document before pagination. For a plain query such as `repo review`, the source
determines what counts as a match.

| Source | What can match |
| --- | --- |
| Document | PostgreSQL ranks titles, tags, [aliases](operations/search.md#add-multilingual-search-terms) and body text under row-level security. A separate title check accepts longer word prefixes in any order, so "Review a repository" can match. |
| Ordinary attachment | A normalized filename or description can match even before extraction. On a page, "Repo review" matches and "Review repo" does not. Search returns the first matching page and an excerpt when available. |
| Protected source | A visible filename or top-level field key can match. Searching protected page text requires [separate permission](sharing.md#vault-access-and-attachments). A match can identify the page without exposing an excerpt or a secret value. |

Document search uses accent normalization, configured language stemming and typo
tolerance. A quoted phrase can also match literal file text. Queries with
`OR` or `-word` use the document parser and skip file and field matching.
The [MCP handler](../server/myctx-mcp/src/tools/documents.rs) applies
`expiring_within_days` as a document filter.

See [why search stays in PostgreSQL](decisions/0004-search-architecture.md),
[how attachment search chooses a plan](decisions/0006-search-execution.md)
and the [search quality research](research/search-quality.md).

<a name="semantic-search"></a>

### 5.1 Semantic search

Optional [semantic search](operations/search.md#optional-semantic-search) can
find a paraphrase without shared words. After commit, the
[embedding worker](../server/myctx-store/src/embeddings/index.rs) encodes enrolled
content and rechecks access and version before storing vectors. Document and
file passages, filenames and top-level field names have separate vectors.

Both semantic modes require a plain query sorted by relevance. Quotes,
exclusions, `OR` and filters on expiry, origin or source prefix keep the
search on the keyword path. Space and tag filters can apply to both paths.

The coordinator [checks for visible vectors](../server/myctx-store/src/embeddings/ready.sql)
for the configured model before sending query text to the encoder. It releases
the database connection during encoding. A new transaction rechecks access
and enrollment when PostgreSQL [scores the vectors](../server/myctx-store/src/embeddings/rank.sql)
by exact cosine distance.

- In `fallback` mode, semantic search runs only if keyword search finds nothing.
- In `hybrid` mode, the searches run concurrently and can observe different
  committed changes. Both clients use the same
  [candidate limit](../server/myctx-store/src/documents.rs). The application
  combines the document rankings by
  [reciprocal rank fusion](../server/myctx-store/src/embeddings/mod.rs) before
  pagination. An exact normalized title gets an extra first-place contribution
  so it can lead even while indexing is pending.

If encoding is unavailable or exceeds its budget, the caller still gets
the keyword results.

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
