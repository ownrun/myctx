# Architecture

<a name="system-topology"></a>

## 1. System topology and components

```mermaid
flowchart LR
    accTitle: Parts of a myctx installation
    accDescr: Assistants use MCP and people use the web console of one server. Both sign in through an identity provider. The server, the worker and the daily clean-up use PostgreSQL, which holds the records, permissions, search and the queue, and a store for files on disk or in encrypted S3. The server and the worker can also use optional services, an embedding encoder, mail and Paperless.
    A["Assistants"] -->|MCP| S
    B["People in<br/>a browser"] -->|web console| S
    subgraph MYCTX["myctx, one program"]
        S["Server:<br/>answers requests"]
        W["Worker:<br/>vectors, text of files,<br/>syncs"]
        G["Daily clean-up:<br/>empties the trash"]
    end
    S -.->|checks the sign-in| I["Identity provider"]
    S & W -.-> O["Optional: encoder,<br/>mail, Paperless"]
    MYCTX ==> D[("PostgreSQL: records,<br/>permissions, search, queue")]
    MYCTX ==> F[("Files: disk or<br/>encrypted S3")]
```

One Rust binary serves:

- **HTTP API & Web console** ([`crates/myctx-web-server/`](../crates/myctx-web-server/)): console API, authentication routes, file links and embedded Leptos WebAssembly UI ([`crates/myctx-console/`](../crates/myctx-console/)).
- **MCP endpoint** ([`crates/myctx-mcp/`](../crates/myctx-mcp/)): stateless Streamable HTTP `/mcp` tools.
- **File services** ([`crates/myctx-transfers/`](../crates/myctx-transfers/)): file storage, transfer limits and uploads and downloads through short-lived links.

Background work runs in [its own process](operations.md#background-jobs), the worker, from the same program, or inside the server if you ask for it. [What a save does itself and what the worker does later](#save-and-worker) is a fixed line: nobody waits for the worker to save, open or find something by its words. A daily clean-up deletes for good what people put in the trash. It is the only one of these that works as the database owner. The code for this and all other owner commands is in [`crates/myctx-admin/`](../crates/myctx-admin/), separate from the code that answers requests.

PostgreSQL 18 and blob storage [hold all data](#where-data-lives). Outside the server:

- **Identity provider** (required): OIDC login and MCP OAuth 2.1 tokens ([Decision 0002](decisions/0002-external-authorization.md)).
- **Connected accounts** (optional): IMAP, Paperless-ngx and Bitwarden.
- **Embedding encoder** (optional): model for [semantic search](operations/search.md#optional-semantic-search).

Any replica can handle the next request. File links, multipart uploads
and setup drafts of connected accounts survive a server restart. Replicas must share
configuration, keys, PostgreSQL and blob storage. Use encrypted S3 across
hosts. Local stores require the same persistent directory on one host.
See [Decision 0007](decisions/0007-stateless-server.md) for recovery rules.

<a name="2-request-path-and-two-lock-enforcement"></a>
<a name="from-sign-in-to-a-database-transaction"></a>

## 2. From sign-in to a database transaction

PostgreSQL row-level security (RLS) enforces the [document permissions and client scopes](sharing.md#two-locks) on each request for documents, files, circles and connected mailboxes and Paperless servers. The [permissions reference](permissions.md) lists the access rules, where each is enforced and [what only the server checks](permissions.md#checked-only-by-the-server).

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

1. **Authenticate.** The console uses OpenID Connect; [`crates/myctx-identity/`](../crates/myctx-identity/) validates MCP bearer tokens and maps them to a linked local user. With [`public_tool_list`](../self-hosting/config.toml), clients can list tools without a token. Tool calls still require one.
2. **Bind.** Each function of `myctx-database` for a person takes a [`Caller`](../crates/myctx-database/src/caller.rs) and decides whether it only reads. [`with_read_tx` or `with_write_tx`](../crates/myctx-database/src/db.rs) gives it a [`UserTx`](../crates/myctx-database/src/tx.rs) and sets the transaction-local user ID, scopes, assistant ID or background label, and `actor_app` (the name recorded in history).
3. **Enforce.** The pool connects as `myctx_runtime`, which has no `USAGE` on the `context` schema. The transaction switches to `myctx_request`; role and session state reset before reuse. No identity or no scopes means no access. An assistant without its ID is refused.

Roles: [`crates/myctx-schema/sql/setup.sql`](../crates/myctx-schema/sql/setup.sql). Policies and grants: [`crates/myctx-schema/sql/rules/`](../crates/myctx-schema/sql/rules/), starting with [who is asking](../crates/myctx-schema/sql/rules/01_access.sql).

<a name="oauth-scopes"></a>

### 2.1 OAuth scopes

[Assistants](sharing.md#agent-access) narrows the scopes granted at sign-in. The server binds an identifier derived from the account, verified issuer, subject and OAuth client ID to database transactions, including those of upload and download links. PostgreSQL intersects the selection with live document permissions. Stored scope observations inform the console only. Each request uses the permissions on its own token.

`context:*` is for documents and `vault:*` for files. Write requires read in the same domain and sharing requires context read.

On top of the scopes, the person sets per assistant what it may do [without asking](permissions.md#levels). Finding a record and reading it are two layers of tables with their own policies. So an assistant can find what it may not read, and ask for it. A read or change with [an approval](permissions.md#approvals) goes through a function that checks the approval and logs the read.

See the [scope rules](../crates/myctx-types/src/auth/scopes.rs) and [advertised scopes](../crates/myctx-config/src/auth.rs).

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
    B->>L: save_record(expected_revision=1, importer dependency)
    L-->>B: Saved, revision 2 (actor_app=claude-myctx)
    A->>L: save_record(expected_revision=1, export decision)
    L-->>A: Conflict (current revision is 2)
    A->>L: get_record(EXP-42)
    L-->>A: Revision 2 with Lee's importer note
    A->>L: save_record(expected_revision=2, merged decision)
    L-->>A: Saved, revision 3 (actor_app=codex-cli)
```

A rejected write changes nothing. Changes such as moving, archiving or marking as sensitive count up the revision too, but [add no version](permissions.md#48-history). The version history in the console shows what each version changed, and with which app.

<a name="search-and-version-history"></a>

## 5. Search and blob storage

The [console and MCP](using.md#find-a-source) share a coordinator for
document search. The [search entry points](decisions/0006-search-execution.md#11-which-search-to-use)
include separate paths for the Files library and live connected accounts.

<a name="save-and-worker"></a>

### 5.1 What a save does, and what the worker does later

```mermaid
flowchart LR
    accTitle: From a save to a search result
    accDescr: One transaction saves the record and its text, the words of its title, the words of its text in parts, and a job in the queue. From then on the record is found by its words. Later the worker takes the job from the queue, asks the encoder and saves vectors, and the record is found by meaning. A new text file adds a job of its own. For that, the worker reads the file and saves the words of its pages, which adds a job for the vectors.
    subgraph SAVE["The save, one transaction"]
        R["Record, version, text"] --> T["Words of the title"]
        R --> W["Words of the text,<br/>in parts"]
        R --> J[("Queue:<br/>jobs")]
    end
    subgraph WORKER["The worker, later"]
        V["Vectors of the chunks"]
        X["Text out of text files"]
    end
    T --> K(["Found by words"])
    W --> K
    J --> V
    J --> X
    V --> M(["Found by meaning"])
    X --> K
    X -->|adds a job| J
```

| | In the save | By the worker, from the queue | By the worker, on a timer |
| --- | --- | --- | --- |
| What | Everything for search by words, and the job for the worker | Vectors for [semantic search](#semantic-search), and the text out of files | Syncs of connected accounts, deleting of expired sessions, links and uploads |
| When | At once. If it fails, nothing is saved | Seconds to minutes later, a long text in several steps | See [background jobs](operations.md#background-jobs) |
| If no worker runs | Works | Vectors that exist are still used. New and changed texts are found by their words only, and new files by name and description | Connected accounts sync only on request |

- **The queue is two tables in PostgreSQL**, one for each kind of work. So it survives a restart, and any worker can
  take the next job. It holds IDs and times, never a text. [Decision 0007](decisions/0007-stateless-server.md#23-how-does-indexing-recover)
  explains what happens if a worker stops in the middle.
- **A text can have any length.** It stays whole. Only what is derived from it is cut: its words into long
  parts that overlap, and its chunks for the model. [Decision 0006](decisions/0006-search-execution.md#213-how-a-long-text-is-cut)
  shows how the pieces fit together, and [the steps of the worker](decisions/0006-search-execution.md#25-when-changes-become-searchable).

<a name="keyword-search"></a>

### 5.2 Search by words

The [keyword query](../crates/myctx-database/src/search/search_documents.sql) returns
documents and files as results of their own. An assistant finds each record by title,
prefix and tags, and by its text only if it may read it. [Decision 0006](decisions/0006-search-execution.md)
explains [what can match](decisions/0006-search-execution.md#21-what-can-match)
and [whose permissions apply](decisions/0006-search-execution.md#22-who-can-search-each-source).
The [MCP handler](../crates/myctx-mcp/src/tools/search.rs) applies
`expiring_within_days` as a document filter.

<a name="semantic-search"></a>

### 5.3 Semantic search

The [coordinator](../crates/myctx-search/src/documents.rs) uses keyword search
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
    H --> R["Merge by record and fuse ranks"]
    K --> P["Apply the requested limit"]
    S --> P
    R --> P
```

[Decision 0006](decisions/0006-search-execution.md#23-when-to-use-embeddings)
explains what the encoder receives and how PostgreSQL checks access again
before scoring. The [indexing lifecycle](decisions/0006-search-execution.md#25-when-changes-become-searchable)
explains why a title can match before its vectors are ready.

In hybrid mode both clients use the same [candidate limit](../crates/myctx-database/src/search/documents.rs).
The application combines the two rankings by
[reciprocal rank fusion](../crates/myctx-search/src/embeddings/mod.rs).
An exact normalized title gets an extra first-place contribution so it
can lead even while indexing is pending. For the same file, a numbered
keyword page takes precedence. A semantic hit can supply a missing page.

See [why search stays in PostgreSQL](decisions/0004-search-architecture.md),
[how search stays fast](decisions/0006-search-execution.md#26-how-to-keep-execution-efficient),
[semantic search setup](operations/search.md#optional-semantic-search)
and the [search quality research](research/search-quality.md).

<a name="where-data-lives"></a>

### 5.4 Where data lives

[`crates/myctx-schema/sql/tables/`](../crates/myctx-schema/sql/tables/) shows the tables of each schema:

- **`context`**: users, circles, [records](decisions/0019-standalone-files.md#27-tables) (documents and files) with their versions, extracted text, sharing, links, the words and vectors for search, the queue of the worker, assistants with their approvals, and the change log.
- **`mcp`**: identities, invites, sessions, auth audit.
- **`ingest`**: connected accounts, their encrypted logins, feed triage, mails that myctx moved in a mailbox.
- **Blob stores**: immutable contents, [shared by all files that have them](decisions/0015-shared-contents.md), on local disk (plaintext or [encrypted](operations/storage.md#operate-encrypted-local-blob-stores)) or in [encrypted S3](operations/storage.md#operate-encrypted-s3-blob-stores).

PostgreSQL tracks link and draft lifetimes, upload attempts and issuance limits. It stores digests of link tokens. Opening a sensitive file is logged before the download starts. If PostgreSQL is unavailable, the server returns HTTP 503. Retry after recovery.

Uploads publish the blob first and commit the PostgreSQL reference second, so you can [back up PostgreSQL first and blobs second](operations/backup-and-restore.md#back-up-the-instance) without pausing uploads.

<a name="blob-encryption"></a>

### 5.5 Blob encryption

The standalone [blob engine](../crates/myctx-blobs/src/) encrypts local and S3 payloads in one authenticated streaming [format](../crates/myctx-file-encryption/src/) (`LCB2`), with per-blob data keys wrapped by generation keys held in hybrid post-quantum `age` envelopes. See [Decision 0003](decisions/0003-blob-encryption.md) and [Storage operations](operations/storage.md).

<a name="trust-boundaries"></a>

## 6. Trust boundaries

| Boundary | Enforced | Outside server control |
| --- | --- | --- |
| Access and revocation | Every request re-checks RLS, scopes, and session. | Delivered copies cannot be recalled. |
| AI model providers | Scopes separate documents (`context:*`) and files (`vault:*`). The person decides for each [connected account](permissions.md#use-connected-accounts) if assistants can use it, and allows each secret of a password manager. No scope opens a [sensitive record](permissions.md#files-and-secrets). Each one needs an approval. | An assistant with `context:read` sees the titles, tags and prefixes of sensitive records and of files, and can ask for them. Providers may retain anything an MCP client receives. |
| Encrypted blob storage | `LCB2` protects stolen disks, buckets, and backups if `age` identities are stored separately. | A running server, compromised host, or TLS-terminating proxy sees plaintext. Small files that older versions kept in PostgreSQL are not encrypted until you [move them](operations/storage.md#migrate-verify-and-collect-blobs). |
| Sensitive notes and files | Assistants need the person's approval for each record, and each read is logged. | People with access read them without a question. [The text is encrypted](operations/secrets.md#what-is-encrypted) in PostgreSQL and its backups, but titles and tags are not. A compromised server can open every text. |
| Text of files | Results obey file RLS. | Extracted text is plaintext in PostgreSQL, even for encrypted blobs. |
| Semantic search encoder | Enrollment covers a space, and `no-embed` one document or file. Sensitive records go to no encoder. | Enrolled titles, passages, and queries go to the encoder. |
| Upload, download and invite links | Single-purpose and short-lived. | Any holder can use one until expiry; keep URLs out of proxy logs. |

Report vulnerabilities per [SECURITY.md](../SECURITY.md).
