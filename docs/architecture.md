# Architecture

<a name="system-topology"></a>

## 1. System topology and components

![Agents and browsers sign in through an identity provider and use one myctx server. PostgreSQL handles permissions and search. Files live on disk or in encrypted S3. Imports and embeddings are optional.](assets/overview.svg)

One Rust binary serves:

- **HTTP API & Web console** ([`server/myctx-http/`](../server/myctx-http/)): console API, authentication routes, file links and embedded Leptos WebAssembly UI ([`webapp/`](../webapp/)).
- **MCP endpoint** ([`server/myctx-mcp/`](../server/myctx-mcp/)): stateless Streamable HTTP `/mcp` tools.
- **File services** ([`server/myctx-files/`](../server/myctx-files/)): file storage, transfer limits and redemption of short-lived capabilities.

Background work such as indexing and source syncs runs in [its own process](operations.md#background-jobs) from the same program, or inside the server if you ask for it. A daily clean-up deletes for good what people put in the trash. It is the only one of these that works as the database owner.

PostgreSQL 18 and blob storage [hold all data](#where-data-lives). Outside the server:

- **Identity provider** (required): OIDC login and MCP OAuth 2.1 tokens ([Decision 0002](decisions/0002-external-authorization.md)).
- **Source connectors** (optional): IMAP and Paperless-ngx.
- **Embedding encoder** (optional): model for [semantic search](operations/search.md#optional-semantic-search).

Any replica can handle the next request. File links, multipart uploads
and connector setup drafts survive a server restart. Replicas must share
configuration, keys, PostgreSQL and blob storage. Use encrypted S3 across
hosts. Local stores require the same persistent directory on one host.
See [Decision 0007](decisions/0007-stateless-server.md) for recovery rules.

<a name="2-request-path-and-two-lock-enforcement"></a>
<a name="from-sign-in-to-a-database-transaction"></a>

## 2. From sign-in to a database transaction

PostgreSQL row-level security (RLS) enforces the [document permissions and client scopes](sharing.md#two-locks) on each request for documents, files, circles and mail or Paperless sources. The [permissions reference](permissions.md) lists the access rules, where each is enforced and [what only the server checks](permissions.md#checked-only-by-the-server).

```mermaid
sequenceDiagram
    accTitle: One document request from sign-in to result
    accDescr: The server verifies the token or session and finds the linked person. It opens a transaction, switches the database role and sets the person, scopes and assistant. PostgreSQL applies its rules to each row and the server returns the result.
    participant C as Browser or assistant
    participant S as myctx server
    participant P as PostgreSQL
    C->>S: Request with a session cookie or access token
    S->>S: Verify the token
    S->>P: Look up the session, or the token's issuer and subject
    P-->>S: User ID, and whether the account is enabled
    S->>P: Start transaction, switch role, set person, scopes and assistant
    S->>P: Query
    P->>P: Check scope, assistant limits and document role for each row
    P-->>S: Allowed rows only
    S-->>C: Result
```

1. **Authenticate.** The console uses OpenID Connect; [`server/myctx-oauth/`](../server/myctx-oauth/) validates MCP bearer tokens and maps them to a linked local user. With [`public_tool_list`](../examples/config/config.toml), clients can list tools without a token. Tool calls still require one.
2. **Bind.** [`with_user_tx`](../server/myctx-core/src/db.rs) sets the transaction-local user ID, scopes, assistant ID or background label, and `actor_app` (the name recorded in history).
3. **Enforce.** The pool connects as `myctx_mcp`, which has no `USAGE` on the `context` schema. `with_user_tx` switches to `myctx_user`; role and session state reset before reuse. No identity or no scopes means no access. An assistant without its ID is refused.

Roles: [`database/sql/setup.sql`](../database/sql/setup.sql). Policies and grants: [`database/sql/rules/`](../database/sql/rules/), starting with [who is asking](../database/sql/rules/01_access.sql).

<a name="oauth-scopes"></a>

### 2.1 OAuth scopes

[Assistants](sharing.md#agent-access) narrows the scopes granted at sign-in. The server binds an identifier derived from the account, verified issuer, subject and OAuth client ID to database transactions, including file capabilities. PostgreSQL intersects the selection with live document permissions. Stored scope observations inform the console only. Each request uses the permissions on its own token.

`context:*` is for documents and `vault:*` for files. Write requires read in the same domain and sharing requires context read.

On top of the scopes, the person sets per assistant what it may do [without asking](permissions.md#levels). Finding a record and reading it are two layers of tables with their own policies. So an assistant can find what it may not read, and ask for it. A read or change with [an approval](permissions.md#approvals) goes through a function that checks the approval and logs the read.

See the [scope rules](../domain/myctx-types/src/auth/scopes.rs) and [advertised scopes](../server/myctx-config/src/auth.rs).

<a name="how-access-works"></a>
<a name="vault-access-and-attachments"></a>
<a name="when-permissions-overlap"></a>
<a name="joint-ownership"></a>
<a name="project-records-and-ticket-links"></a>
<a name="what-new-members-can-see"></a>

## 3. Sharing and access model

See [sharing and access](sharing.md) for direct grants, circle membership, overlapping permissions and history visibility. The [permissions reference](permissions.md#documents-circles-and-sharing) lists the role and scope for each action. [Decision 0001](decisions/0001-access-model.md) explains why PostgreSQL enforces these rules.

<a name="version-history"></a>

## 4. Optimistic concurrency and version history

Document reads use the current PostgreSQL transaction. Every change of a record counts up its `revision`, and updates by ID require the last one as `expected_revision`. Each saved version keeps who saved it, `actor_app` and the reason.

```mermaid
sequenceDiagram
    participant A as Harvey's terminal agent (codex-cli)
    participant L as myctx
    participant B as Lee's chat assistant (claude-myctx)
    L-->>A: EXP-42, revision 1
    L-->>B: EXP-42, revision 1
    B->>L: save_document(expected_revision=1, importer dependency)
    L-->>B: Saved, revision 2 (actor_app=claude-myctx)
    A->>L: save_document(expected_revision=1, export decision)
    L-->>A: Conflict (current revision is 2)
    A->>L: get_document(EXP-42)
    L-->>A: Revision 2 with Lee's importer note
    A->>L: save_document(expected_revision=2, merged decision)
    L-->>A: Saved, revision 3 (actor_app=codex-cli)
```

A rejected write changes nothing. Changes such as moving, archiving or marking as sensitive count up the revision too, but [add no version](permissions.md#48-history). The version history in the console shows what each version changed, and with which app.

<a name="search-and-version-history"></a>

## 5. Search and blob storage

The [console and MCP](using.md#find-a-source) share a coordinator for
document search. The [search entry points](decisions/0006-search-execution.md#11-which-search-to-use)
include separate paths for the Files library and live connectors.

The [keyword query](../server/myctx-store/src/search_documents.sql) returns
documents and files as results of their own. An assistant finds each record by title,
prefix and tags, and by its text only if it may read it. [Decision 0006](decisions/0006-search-execution.md)
explains [what can match](decisions/0006-search-execution.md#21-what-can-match)
and [whose permissions apply](decisions/0006-search-execution.md#22-who-can-search-each-source).
The [MCP handler](../server/myctx-mcp/src/tools/documents.rs) applies
`expiring_within_days` as a document filter.

<a name="semantic-search"></a>

### 5.1 Semantic search

The [coordinator](../server/myctx-store/src/documents.rs) uses keyword search
alone when semantic search is off or the [query and filters](decisions/0006-search-execution.md#211-query-syntax-and-filters)
are ineligible. Both semantic modes require a plain query sorted by relevance.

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

[Decision 0006](decisions/0006-search-execution.md#23-when-to-use-embeddings)
explains what the encoder receives and how PostgreSQL checks access again
before scoring. The [indexing lifecycle](decisions/0006-search-execution.md#25-when-changes-become-searchable)
explains why a title can match before its vectors are ready.

In hybrid mode both clients use the same [candidate limit](../server/myctx-store/src/documents.rs).
The application combines document rankings by
[reciprocal rank fusion](../server/myctx-store/src/embeddings/mod.rs).
An exact normalized title gets an extra first-place contribution so it
can lead even while indexing is pending. For the same file, a numbered
keyword page takes precedence. A semantic hit can supply a missing page.

See [why search stays in PostgreSQL](decisions/0004-search-architecture.md),
[how attachment search chooses a plan](decisions/0006-search-execution.md#26-how-to-keep-execution-efficient),
[semantic search setup](operations/search.md#optional-semantic-search)
and the [search quality research](research/search-quality.md).

<a name="where-data-lives"></a>

### 5.2 Where data lives

[`database/sql/tables/`](../database/sql/tables/) shows the tables of each schema:

- **`context`**: users, circles, [records](decisions/0019-standalone-files.md#27-tables) (documents and files) with their versions, extracted text, sharing, links and vectors, assistants with their approvals, and the change log.
- **`mcp`**: identities, invites, sessions, auth audit.
- **`ingest`**: sources, encrypted connector credentials, feed triage.
- **Blob stores**: immutable contents, [shared by all files that have them](decisions/0015-shared-contents.md), on local disk (plaintext or [encrypted](operations/storage.md#operate-encrypted-local-blob-stores)) or in [encrypted S3](operations/storage.md#operate-encrypted-s3-blob-stores).

PostgreSQL tracks link and draft lifetimes, upload attempts and issuance limits. It stores digests of link tokens. Opening a sensitive file is logged before the download starts. If PostgreSQL is unavailable, the server returns HTTP 503. Retry after recovery.

Uploads publish the blob first and commit the PostgreSQL reference second, so you can [back up PostgreSQL first and blobs second](operations/backup-and-restore.md#back-up-the-instance) without pausing uploads.

<a name="blob-encryption"></a>

### 5.3 Blob encryption

The standalone [blob engine](../server/myctx-blobs/src/) encrypts local and S3 payloads in one authenticated streaming format (`LCB2`), with per-blob data keys wrapped by generation keys held in hybrid post-quantum `age` envelopes. See [Decision 0003](decisions/0003-blob-encryption.md) and [Storage operations](operations/storage.md).

<a name="trust-boundaries"></a>

## 6. Trust boundaries

| Boundary | Enforced | Outside server control |
| --- | --- | --- |
| Access and revocation | Every request re-checks RLS, scopes, and session. | Delivered copies cannot be recalled. |
| AI model providers | Scopes separate documents (`context:*`), files (`vault:*`) and sources (`sources:*`). No scope opens a [sensitive record](permissions.md#files-and-secrets). Each one needs an approval. | An assistant with `context:read` sees the titles, tags and prefixes of sensitive records and of files, and can ask for them. Providers may retain anything an MCP client receives. |
| Encrypted blob storage | `LCB2` protects stolen disks, buckets, and backups if `age` identities are stored separately. | A running server, compromised host, or TLS-terminating proxy sees plaintext. Small files that older versions kept in PostgreSQL are not encrypted until you [move them](operations/storage.md#migrate-verify-and-collect-blobs). |
| Sensitive notes and files | Assistants need the person's approval for each record, and each read is logged. | People with access read them without a question. [The text is not encrypted](operations/secrets.md#what-is-encrypted) in PostgreSQL and its backups. |
| Text of files | Results obey file RLS. | Extracted text is plaintext in PostgreSQL, even for encrypted blobs. |
| Semantic search encoder | Enrollment covers a space, and `no-embed` one document or file. Sensitive records go only to a [local encoder](setup.md#local-encoder). | Enrolled titles, passages, and queries go to the encoder. |
| Capability and invite links | Single-purpose and short-lived. | Any holder can use one until expiry; keep URLs out of proxy logs. |

Report vulnerabilities per [SECURITY.md](../SECURITY.md).
