# Keep one layer and one owner per crate

**Proposed.**

## 1. Context

The workspace in [`Cargo.toml`](../../Cargo.toml) grew feature by feature. After
unifying documents and files into `context.records`
([decision 0019](0019-standalone-files.md)), crate boundaries overlap and drag
heavy builds into narrow tests:

| Problem | Effect |
| --- | --- |
| `myctx` binary holds CLI, SQL admin, blob-store CLI ops, and `build_app` | Database and browser tests compile the whole server |
| Four crates write `context.records*` directly | `myctx-core::db` became a back-channel for shared SQL and job signals |
| `myctx-blobs` depends on `myctx-config`, `myctx-types`, and `axum` (`test-util`) | The blob engine cannot stand alone or drop its `axum` allowlist |
| `myctx-types` holds non-SQL blob runtime; `myctx-config` does fs/env I/O and CLI loaders | `wasm32` pulls `anyhow` and `bech32`; config validation is not pure |
| `myctx-core`, `myctx-store`, and `myctx-http` are vague names | Cross-cutting code lands in whichever crate is nearby |

## 2. Decision

1. **Strict bottom-up layers.** Cargo dependencies flow downward (same-layer
   service edges form a strict DAG), keeping existing top-level directories
   (`domain/`, `database/`, `server/`, `webapp/`).
2. **One mutating crate per table.** Only the owning crate issues mutating SQL
   (direct DML or mutating rules-function calls) against a table. This is an
   organizational rule, not a security boundary
   ([decision 0011](0011-database-boundary.md)); migrations, SQL rules,
   triggers, cascades, and test fixtures are exempt, and cross-owner `SELECT`
   reads are allowed.
3. **Clean leaves.** `myctx-types` keeps the Rust types that `dbtype-lint`
   checks against [`01_schemas.sql`](../../database/sql/tables/01_schemas.sql)
   plus shared client/server values. `myctx-blobs` has zero workspace
   dependencies and owns Postgres-free blob-store keys and recovery.
   `myctx-keys` owns `DatabaseKey`, `SealedKey`, and login sealing
   (`seal_login`).
4. **Tests match their layer.** Extract `myctx-db-test-support` (dropping
   `myctx` from `myctx-database-tests`), `myctx-blobs-test-support` (dropping
   `axum` from `myctx-blobs`), and backend-free mocked WASM tests from
   `myctx-browser-tests`.

```mermaid
flowchart TB
    accTitle: Target crate dependency graph and test boundaries
    accDescr: Acyclic Cargo dependency graph from pure leaves through database, single-owner services, server and admin composition, to the thin CLI and web console, with each test suite attached directly to the layer it verifies.

    subgraph L5["CLI and Browser App"]
        CLI["myctx (thin CLI, zero sqlx)"]
        WEB["webapp/myctx-web"]
    end

    subgraph L4["Composition and Transports (zero sqlx)"]
        ADMIN["myctx-admin (owner CLI ops)"]
        SRV["myctx-server<br>(build_app, console, oauth, links, workers)"]
        MCP["myctx-mcp (/mcp)"]
    end

    subgraph L3["Single-Owner Domain Services (same-layer DAG)"]
        PLUG["myctx-plugins<br>(imap, paperless, bitwarden modules)"]
        FILES["myctx-files<br>(transfers + maintenance/)"]
        AUTH["myctx-auth"]
        REC["myctx-records"]
        EMB["myctx-embeddings"]
    end

    subgraph L2["Database"]
        DB["myctx-db (pools, Tx, Keys, AppError)"]
        SCH["myctx-schema (SQL, migrations, rules)"]
    end

    subgraph L1["Pure Leaves"]
        WIRE["myctx-wire"]
        CFG["myctx-config (plain structs)"]
        KEYS["myctx-keys (DatabaseKey, seal_login)"]
        TYPES["myctx-types"]
        BLOBS["myctx-blobs<br>(zero workspace deps + blob-store keys)"]
        TEXT["myctx-text"]
    end

    TAPI["myctx-api-tests + browser E2E<br>(via myctx-test-support)"]
    TWEB["myctx-web-tests<br>(CDP + mocked WASM)"]
    TDB["myctx-database-tests<br>(via myctx-db-test-support)"]
    TBLOB["myctx-blobs tests<br>(via myctx-blobs-test-support)"]

    CLI --> SRV & ADMIN & BLOBS & SCH
    ADMIN --> REC & AUTH & PLUG & EMB & FILES & DB & SCH
    SRV --> MCP & REC & AUTH & FILES & EMB & PLUG & DB & WIRE
    MCP --> REC & AUTH & FILES & PLUG
    WEB --> WIRE & TYPES & TEXT

    PLUG --> REC & FILES
    FILES --> REC & BLOBS
    AUTH --> REC
    REC --> EMB
    REC & EMB & FILES & PLUG & AUTH --> DB

    DB --> CFG & KEYS & TYPES
    SCH --> KEYS & TYPES
    KEYS --> BLOBS & TYPES
    CFG & WIRE --> TYPES

    TAPI -.-> SRV
    TWEB -.-> WIRE & TYPES
    TDB -.-> SCH
    TBLOB -.-> BLOBS

    classDef leaf fill:#dcfce7,stroke:#15803d,color:#111827
    classDef db fill:#dbeafe,stroke:#1d4ed8,color:#111827
    classDef svc fill:#ede9fe,stroke:#6d28d9,color:#111827
    classDef edge fill:#fef3c7,stroke:#b45309,color:#111827
    classDef test fill:#f3f4f6,stroke:#4b5563,color:#111827

    class WIRE,CFG,KEYS,TYPES,BLOBS,TEXT leaf
    class DB,SCH db
    class PLUG,FILES,AUTH,REC,EMB svc
    class CLI,WEB,ADMIN,SRV,MCP edge
    class TAPI,TWEB,TDB,TBLOB test
```

```mermaid
flowchart LR
    accTitle: Single-owner PostgreSQL table mutation map
    accDescr: Each PostgreSQL table group has one mutating Rust crate: myctx-schema owns DDL, rules, and mcp.database_key; myctx-db provides the shared append helper for context.audit_log; myctx-records owns core context tables including preview_passages; myctx-embeddings owns context.embedding_* and record_chunks; myctx-files owns context.blobs and transfer mcp tables; myctx-auth owns auth and session mcp tables including approval_audit_corrections; and myctx-plugins owns ingest tables, mcp.setup_drafts, and future plugin approval and state tables.

    SCH["myctx-schema"] --> DDL["DDL, migrations, rules,<br>roles, self-check, mcp.database_key"]
    DB["myctx-db"] --> AUD["context.audit_log<br>(shared append helper)"]
    REC["myctx-records"] --> CTX["context.records*, preview_passages,<br>circles*, agents*, grants, users, quota_*, search_*"]
    EMB["myctx-embeddings"] --> CTXEMB["context.embedding_*<br>+ context.record_chunks"]
    FILES["myctx-files"] --> MCPF["context.blobs + mcp.blob_uploads,<br>blob_upload_parts, file_links, link_issues"]
    AUTH["myctx-auth"] --> MCPA["mcp.web_sessions, user_identities, user_invites,<br>auth_transactions, logout_token_jtis, auth_audit_log,<br>approval_binding_key, approval_audit_corrections"]
    PLUG["myctx-plugins"] --> ING["ingest.sources, imap_cursors, email_triage, audit_log,<br>mcp.setup_drafts, future context.source_secret_approvals<br>+ plugin UNLOGGED state (PR #356)"]

    FILES & PLUG & AUTH -.->|"borrowed &mut Tx calls"| REC
    REC -.->|"hybrid search / fuse"| EMB

    classDef owner fill:#ede9fe,stroke:#6d28d9,color:#111827
    classDef pg fill:#dbeafe,stroke:#1d4ed8,color:#111827
    class SCH,DB,REC,EMB,FILES,AUTH,PLUG owner
    class DDL,AUD,CTX,CTXEMB,MCPF,MCPA,ING pg
```

**Transaction contract:** Layer 3 services take an opaque borrowed
`&mut myctx_db::Tx`. Only `myctx-server`, `myctx-admin`, and background workers
open transactions (`with_user_tx` or audited owner transactions). Cross-owner
atomic workflows (`upload`, `sync`, `merge_users`) call each owner's
borrowed-`Tx` API in one transaction, preserving
[decision 0018](0018-locking.md) lock ordering, post-commit `JobSignals`, and
runtime-vs-owner role separation.

| Layer | Crate | Owns |
| --- | --- | --- |
| Leaf | `myctx-types` | SQL-checked types (`dbtype-lint`), shared value types, `ErrorCode` |
| Leaf | `myctx-wire` | Console JSON contracts and `ApiErrorEnvelope` |
| Leaf | `myctx-blobs` | Standalone PQ local/S3 blob engine, own types/config, offline blob-store keys and recovery |
| Leaf | `myctx-keys` | `DatabaseKey`, `SealedKey`, and login sealing (`seal_login`) |
| Leaf | `myctx-config` | Pure TOML plain structs and validation (converted in `myctx-files`/`myctx-server`) |
| Leaf | `myctx-text` | Pure Markdown AST and diff |
| Database | `myctx-schema` | Embedded SQL, migrations, rules, `assert_owner`, bootstrap, self-check, `mcp.database_key`, URL entry points |
| Database | `myctx-db` | `DbPools`, `Tx`, `Keys`, `with_user_tx`, row decoders, `AppError`, `JobSignals`, `audit_log` helper, URL entry points |
| Service | `myctx-embeddings` | `context.embedding_*`, `record_chunks`, provider HTTP client, worker, `search`/`fuse` |
| Service | `myctx-records` | Core `context.*` tables (`preview_passages`, sharing, approvals, search), calling `myctx-embeddings` for hybrid search |
| Service | `myctx-auth` | Auth/session/invite `mcp.*` tables, OIDC/OAuth broker, auth admin |
| Service | `myctx-files` | `context.blobs` + transfer `mcp.*` tables, streaming transfers/links/OCR, `maintenance/` (`gc`, `verify`, `migrate`, `rotate`, `drain`), blob-type adapters + parity tests |
| Service | `myctx-plugins` | `ingest.*`, `mcp.setup_drafts`, plugin traits and internal connector modules (`imap`, `paperless`, `bitwarden` per PR #356), triage, SSRF, sync |
| Transport | `myctx-mcp` | Streamable HTTP `/mcp` protocol and tool handlers |
| Transport | `myctx-server` | `build_app`, console `/api/*`, `/oauth/*`, `/invite/*`, `/f/*`, `/u/*`, `/healthz`/`/readyz`, embedded WASM, workers (never depends on `myctx-admin`) |
| Admin | `myctx-admin` | Cross-owner owner-role commands (`merge_users`, ownership transfer, user/invite/model admin) |
| App | `myctx` | Thin `clap` CLI, env/`*_FILE` secret loading, Unix `0600` probes (zero `sqlx`) |
| App | `webapp/myctx-web` | Leptos CSR console |

**Enforcement in CI:**

- [`deny.toml`](../../deny.toml): ban `sqlx` in `myctx-server`, `myctx-mcp`, and `myctx`, and ban `axum` in `myctx-blobs`.
- `[workspace.metadata]` layer table checked with `cargo metadata` (distinguishing normal, dev, and feature dependencies).
- Owners manifest check scanning non-test Rust and embedded SQL for both direct DML and mutating `schema.fn(` calls, plus updating [`clippy.toml`](../../clippy.toml) (`DbPools::main_pool`) for `myctx_db`.
- [`database.yml`](../../.github/workflows/database.yml) (`SQL style and types`): `dbtype-lint` checks that same-named SQL and Rust types accept the same values (with [`database/unnamed-columns.txt`](../../database/unnamed-columns.txt) exceptions), paired with a parity test in `myctx-files` for `myctx-blobs` types.

## 3. Alternatives

- **Merge `myctx-schema` and `myctx-db` (or keep `DB -> SCH`).** Merging or depending on `myctx-schema` from `myctx-db` forces every service and transport crate to rebuild whenever a SQL rules file changes.
- **Split `myctx-console` from `myctx-server`.** Console `/api/*`, OAuth, and links share cookies, origin checks, and error mapping; one `myctx-server` with internal modules is simpler, and moving `build_app` out of `myctx` captures the test win.
- **Add `myctx-blob-api` instead of zero-dep `myctx-blobs`.** A trait crate still escapes `dbtype-lint` and blocks standalone extraction; boundary adapters plus parity tests in `myctx-files` keep `myctx-blobs` self-contained.
- **Split built-in plugins into separate crates now.** Keeping connector modules inside `myctx-plugins` avoids deepening the serial build chain (`plugin-* -> plugins -> records/files`); splitting later requires an inverted trait-only `myctx-plugin-api` crate.
- **Flatten directories into `crates/`.** Keeping `domain/`, `database/`, `server/`, and `webapp/` avoids rewriting CI, Docker, and doc paths for no build gain.

## 4. Order of work

1. **Phase 1 (immediate test wins):** Move DB migration/owner CLI helpers into `myctx-schema`, extract `myctx-db-test-support` (dropping `myctx` from `myctx-database-tests`), and split backend-free mocked WASM tests out of `myctx-browser-tests`.
2. **Phase 2 (transactions and ownership):** Introduce opaque `&mut myctx_db::Tx`, move cross-owner CLI admin (`merge_users`, etc.) into `myctx-admin`, and consolidate single-owner mutation APIs in `myctx-records`, `myctx-files` (including `context.blobs` + `verify`), and `myctx-auth`.
3. **Phase 3 (leaves and embeddings):** Trim non-SQL blob runtime from `myctx-types`, make `myctx-blobs` standalone (`myctx-blobs-test-support`, drop `axum`, move zero-DB blob-store keys/recovery in), make `myctx-config` pure, extract `myctx-embeddings` (`REC -> EMB`), and enable the `cargo metadata` layer and owners-manifest checks.
4. **Phase 4 (thin server/CLI and plugins):** Collapse `myctx-http` + `build_app` into `myctx-server`, expose URL entry points on `myctx-schema`/`myctx-db` so `myctx` drops `sqlx`, and land rebased `myctx-plugins` (PR #356 rebased with a forward migration after `main`'s latest migration and reconciled with `myctx-keys`). Keep legacy upgrade helpers (`OldLogin`/`SealLogin`/legacy keys) in `myctx-schema`/`myctx-keys` until retired in a follow-up cleanup release.

**Follow-up docs:** Update [`AGENTS.md`](../../AGENTS.md#layout) (layout, `myctx-http` rule, SSOT map), [`CONTRIBUTING.md`](../../CONTRIBUTING.md), [`deny.toml`](../../deny.toml) comments, and [`docs/architecture.md`](../architecture.md) as each phase lands.

## 5. Open questions

1. How should `myctx-oauth::AuthRepo::Memory` be decoupled from the production enum so `myctx-auth` can eventually drop `feature = "test-util"`?
2. Should `myctx-types` gate server-only SQL domain crypto (`sha2`, `subtle`, `hex`) behind a Cargo feature off for `wasm32`, or replace those helpers with dependency-free validation?
3. When built-in plugins eventually split out of `myctx-plugins`, should Bitwarden extract first via an inverted `myctx-plugin-api` crate to enforce that `SecretVaultPlugin` never sees `myctx-records`?
