# Architecture

[Component map](README.md) | [User guide](using.md) | [Sharing and access](sharing.md)

<!-- contents -->
**Contents**

- [1. System topology and components](#1-system-topology-and-components)
- [2. Request path and two-lock enforcement](#2-request-path-and-two-lock-enforcement)
  - [2.1 OAuth scopes](#21-oauth-scopes)
- [3. Sharing and access model](#3-sharing-and-access-model)
- [4. Optimistic concurrency and version history](#4-optimistic-concurrency-and-version-history)
- [5. Search and blob storage](#5-search-and-blob-storage)
  - [5.1 Semantic search](#51-semantic-search)
  - [5.2 Where data lives](#52-where-data-lives)
  - [5.3 Blob encryption](#53-blob-encryption)
- [6. Trust boundaries](#6-trust-boundaries)
<!-- /contents -->

<a name="system-topology"></a>

## 1. System topology and components

![Agents and browsers sign in through an identity provider and use one lifecontext server. PostgreSQL handles permissions and search. Files live on disk or in encrypted S3. Imports, PDF text extraction and embeddings are optional.](assets/overview.svg)

One Rust binary serves:

- **Web console** ([`crates/lifecontext-console/`](../crates/lifecontext-console/)): embedded Svelte UI.
- **MCP endpoint** ([`crates/lifecontext-mcp/`](../crates/lifecontext-mcp/)): stateless Streamable HTTP `/mcp` tools.
- **File gateway** ([`crates/lifecontext-files/`](../crates/lifecontext-files/)): streaming uploads, downloads, and short-lived capability links.

PostgreSQL 18 and blob storage [hold all data](#where-data-lives). Outside the server:

- **Identity provider** (required): OIDC login and MCP OAuth 2.1 tokens ([Decision 0002](decisions/0002-external-authorization.md)).
- **Source connectors** (optional): IMAP and Paperless-ngx.
- **PDF extractor and OCR** (optional): [isolated local helper](operations/search.md#index-pdf-text-and-scans).
- **Embedding encoder** (optional): model for [semantic search](operations/search.md#optional-semantic-search).

<a name="from-sign-in-to-a-database-transaction"></a>

## 2. Request path and two-lock enforcement

Two locks guard every request, both enforced by PostgreSQL row-level security (RLS): the person's grants and the client's OAuth scopes.

1. **Authenticate.** The console uses OpenID Connect; [`crates/lifecontext-oauth/`](../crates/lifecontext-oauth/) validates MCP bearer tokens and maps them to a linked local user.
2. **Bind.** [`with_user_tx`](../crates/lifecontext-core/src/db.rs) sets the transaction-local user ID, scopes, and `actor_app` (OAuth client ID, `web-console`, or `lifecontext-cli`).
3. **Enforce.** The pool connects as `lifecontext_mcp`, which has no `USAGE` on the record or vault schemas. `with_user_tx` switches to `lifecontext_user` or `lifecontext_vault`; role and session state reset before reuse. No identity or no scopes means no access.

Roles: [`crates/lifecontext/sql/roles.sql`](../crates/lifecontext/sql/roles.sql). Policies: [`migrations/`](../migrations/).

<a name="oauth-scopes"></a>

### 2.1 OAuth scopes

Context (`context:read`, `context:write`), vault (`vault:read`, `vault:write`), and sharing (`sharing:write`) scopes are separate, so a client can search notes without reading files or secrets. Write requires read in the same domain; sharing requires context read. `orient` reports `effective_scopes`.

See the [scope rules](../crates/lifecontext-types/src/validated/auth.rs) and [advertised scopes](../crates/lifecontext-config/src/auth.rs).

<a name="how-access-works"></a>
<a name="vault-access-and-attachments"></a>
<a name="when-permissions-overlap"></a>
<a name="joint-ownership"></a>
<a name="project-records-and-ticket-links"></a>
<a name="what-new-members-can-see"></a>

## 3. Sharing and access model

Every record lives in a **space** (personal or a shared **circle**) and can carry direct grants or circle links. PostgreSQL intersects the person's permissions with the client's scopes on every query: the strongest grant path wins, links between records never grant access, and secrets and attachments also need `vault:*` scopes.

[Sharing and access](sharing.md) has the worked examples.

<a name="version-history"></a>

## 4. Optimistic concurrency and version history

The MCP server is stateless, so every client sees a committed update on its next request. Updates by ID require `expected_version`; each revision records `changed_by`, `actor_app`, and `change_reason`.

```mermaid
sequenceDiagram
    participant A as Harvey's terminal agent (codex-cli)
    participant L as lifecontext
    participant B as Lee's chat assistant (claude-lifecontext)
    L-->>A: EXP-42 v1
    L-->>B: EXP-42 v1
    B->>L: save_item(expected_version=1, importer dependency)
    L-->>B: Saved v2 (actor_app=claude-lifecontext)
    A->>L: save_item(expected_version=1, export decision)
    L-->>A: Conflict (current version is v2)
    A->>L: get_item(EXP-42)
    L-->>A: v2 with Lee's importer note
    A->>L: save_item(expected_version=2, merged decision)
    L-->>A: Saved v3 (actor_app=codex-cli)
```

A rejected write adds no revision. **History** in the console shows each revision's diff and `actor_app`.

<a name="search-and-version-history"></a>

## 5. Search and blob storage

`context.search()` runs in PostgreSQL under the caller's RLS and ranks titles, tags, [search aliases](operations/search.md#add-multilingual-search-terms), and body text. It normalizes accents (`unaccent`), stems with the configured text search configurations, tolerates typos (`pg_trgm`), and supports `"quoted phrases"`, `OR`, `-word`, and `expiring_within_days`. File search covers attachments and [indexed PDF pages](operations/search.md#index-pdf-text-and-scans).

Rationale: [Decision 0004](decisions/0004-search-architecture.md). Benchmarks: [search quality research](research/search-quality.md).

<a name="semantic-search"></a>

### 5.1 Semantic search

Optional [pgvector search](operations/search.md#optional-semantic-search) adds to keyword results. After commit, the [embedding worker](../crates/lifecontext-store/src/embeddings/index.rs) encodes passages of enrolled records, rechecking access and version before storing vectors. The [search coordinator](../crates/lifecontext-store/src/embeddings/mod.rs) encodes plain relevance queries outside the transaction, and PostgreSQL computes cosine distance under RLS. `fallback` mode calls the encoder only when keyword search finds nothing; `hybrid` always does and merges ranks by reciprocal rank fusion. Encoder failures fall back to keyword search.

<a name="where-data-lives"></a>

### 5.2 Where data lives

[`migrations/`](../migrations/) owns the schemas:

- **`context`**: users, records, revisions, circles, grants, links, audit events, vectors.
- **`vault`**: secrets, file metadata, extracted PDF text.
- **`mcp`**: identities, invites, sessions, auth audit.
- **`ingest`**: sources, encrypted connector credentials, triage items.
- **Blob stores**: immutable files on local disk (plaintext or [encrypted](operations/storage.md#operate-encrypted-local-blob-stores)) or in [encrypted S3](operations/storage.md#operate-encrypted-s3-blob-stores).

Uploads publish the blob first and commit the PostgreSQL reference second, so you can [back up PostgreSQL first and blobs second](operations/backup-and-restore.md#back-up-the-instance) without pausing uploads.

<a name="blob-encryption"></a>

### 5.3 Blob encryption

The standalone [blob engine](../crates/lifecontext-blobs/src/) encrypts local and S3 payloads in one authenticated streaming format (`LCB2`), with per-blob data keys wrapped by generation keys held in hybrid post-quantum `age` envelopes. See [Decision 0003](decisions/0003-blob-encryption.md) and [Storage operations](operations/storage.md).

<a name="trust-boundaries"></a>

## 6. Trust boundaries

| Boundary | Enforced | Outside server control |
| --- | --- | --- |
| Access and revocation | Every request re-checks RLS, scopes, and session. | Delivered copies cannot be recalled. |
| AI model providers | Scopes separate notes (`context:*`) from files and secrets (`vault:*`). | Providers may retain anything an MCP client receives. |
| Encrypted blob storage | `LCB2` protects stolen disks, buckets, and backups if `age` identities are stored separately. | A running server, compromised host, or TLS-terminating proxy sees plaintext; inline DB attachments (`files.inline_threshold_bytes > 0`) skip blob encryption. |
| PDF text and OCR | Isolated worker without DB credentials; results obey file RLS. | Extracted text is plaintext in PostgreSQL, even for encrypted blobs. |
| Semantic search encoder | Opt-in per user or circle; never sends secrets or attachments; `no-embed` excludes records. | Enrolled titles, passages, and queries go to the encoder. |
| Capability and invite links | Single-purpose and short-lived. | Any holder can use one until expiry; keep URLs out of proxy logs. |

Report vulnerabilities per [SECURITY.md](../SECURITY.md).
