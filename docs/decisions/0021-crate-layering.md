# Keep one layer and one owner per crate

**Proposed.**

## 1. Context

The workspace in [`Cargo.toml`](../../Cargo.toml) grew feature by feature. After
unifying documents and files into `context.records`
([decision 0019](0019-standalone-files.md)) and adding `myctx-keys`, crate
boundaries overlap and drag heavy I/O engines into narrow layers and tests:

| Problem | Effect |
| --- | --- |
| `myctx-keys` imports one type (`ParsedIdentities`) from `myctx-blobs` | Database migrations and every DB test compile S3, `aws-sigv4`, and `reqwest` |
| `myctx` binary holds CLI, SQL admin, `build_app`, and blob-store CLI ops | Database and browser tests compile the whole server |
| `myctx-config` sits at the bottom and holds all app secrets and blob layout | Lower crates take `&Config`; connectors in PR #356 inherit server and S3 secrets |
| Four crates write `context.records*`; `myctx-core::db` holds budgets, `add_blob`, `Keys`, and job channels | No clear mutation owner; changing unrelated domains rebuilds everything |
| `myctx-types` holds non-SQL blob runtime; `myctx-blobs` pulls `axum` via `test-util` | `wasm32` pulls `bech32` and `anyhow`; `myctx-blobs` cannot stand alone |

## 2. Decision

1. **Seven strict layers (L0 to L6).** Separate pure WASM-safe domain types
   (L0), I/O and crypto engines without SQL or app config (L1), database
   crates without blobs or config (L2), single-owner services taking narrow
   `*Options` (L3), parallel HTTP/MCP transports without `sqlx` (L4),
   composition holding `myctx-config` (L5), and thin apps (L6). Keep existing
   top-level directories (`domain/`, `database/`, `server/`, `webapp/`).
2. **Cut `myctx-keys -> myctx-blobs`.** Give `myctx-keys` its own small
   PQ-only `Identities` list (retaining the `0600` check when recovery-key file
   reads leave `myctx-blobs`). Keep `myctx-blobs` as a single zero-workspace-dep
   OSS crate with Postgres-free blob-store keys and recovery.
3. **One mutating crate per table.** Only the owning crate issues mutating SQL
   (direct DML or mutating rules-function calls) against a table. This is an
   organizational rule, not a security boundary
   ([decision 0011](0011-database-boundary.md)). Cross-owner `SELECT` reads,
   migrations, triggers, cascades, and test fixtures are exempt; cross-table
   SQL routines (`mcp.provision_oidc_user`, `context.revoke_my_sessions`,
   `mcp.prune_links`) and rolled-back `self_check` probes declare their side
   effects explicitly.
4. **Transactions match real I/O boundaries.** Services and workflows may open
   short transactions (needed for hybrid search `try_search` and MCP); cross-owner
   atomic steps (`upload`, `sync`, `merge_users`) take borrowed typed
   transactions (`&mut UserTx`, `RuntimeTx`, or `OwnerTx` from `myctx-db`).
   Never hold a `Tx` across network I/O, and preserve
   [decision 0018](0018-locking.md) lock ordering, post-commit job signals, and
   runtime-vs-owner role separation.
5. **Split pure connectors from ingest (PR #356).** Put protocol clients
   (IMAP, Paperless, Bitwarden) in L1 `myctx-connectors` with their own error
   type and zero Cargo path to `Config`, `DbPools`, `records`, `files`, or
   `blobs`. Keep ingest tables, sync, and approvals in L3 `myctx-ingest`. Note
   that `myctx-keys::DatabaseKey::seal_login` does not replace PR #356's
   disposable reveal and transient polling state, which need typed sealing
   contracts binding agent and target.

```mermaid
flowchart TB
    accTitle: Target L0 to L6 crate graph and test boundaries
    accDescr: Seven downward layers from WASM-safe domain types through engines, database, single-owner services, parallel transports, composition with config, to thin apps. Each test suite attaches to its own layer so database tests never compile blobs or server code and mocked WASM tests never compile backend code.

    subgraph L6["6 Apps"]
        CLI["myctx (thin CLI, zero sqlx)"]
        WEB["webapp/myctx-web"]
    end

    subgraph L5["5 Composition: config, secrets, wiring"]
        SRV["myctx-server<br>(build_app, workers, WASM assets, startup checks)"]
        ADM["myctx-admin (owner CLI ops)"]
        CFG["myctx-config"]
    end

    subgraph L4["4 Transports: parallel siblings, zero sqlx"]
        HTTP["myctx-http"]
        MCP["myctx-mcp"]
    end

    subgraph L3["3 Services: one owner per table, narrow *Options"]
        ING["myctx-ingest<br>(sources, sync, approvals)"]
        FILES["myctx-files<br>(transfers, blobs, maintenance)"]
        REC["myctx-records<br>(records, search, embeddings)"]
        AUTH["myctx-auth<br>(auth, users)"]
    end

    subgraph L2["2 Database: no blobs, no Config"]
        DB["myctx-db<br>(DbOptions, OwnerPool, typed Tx, AuthUser)"]
        SCH["myctx-schema<br>(migrations, rules, normalize_database_url)"]
    end

    subgraph L1["1 Engines: no sqlx, no Config"]
        KEYS["myctx-keys<br>(pure crypto, PQ Identities)"]
        BLOBS["myctx-blobs<br>(zero workspace deps)"]
        CONN["myctx-connectors<br>(IMAP, Paperless, Bitwarden)"]
    end

    subgraph L0["0 Domain: WASM-safe, zero I/O"]
        WIRE["myctx-wire (ErrorCode)"]
        TEXT["myctx-text"]
        TYPES["myctx-types"]
    end

    TAPI["myctx-api-tests + browser E2E<br>(via myctx-test-support)"]
    TWEB["myctx-web-tests (CDP + mocked WASM)"]
    TDB["myctx-database-tests (via myctx-db-test-support)"]
    TBLOB["myctx-blobs tests (via myctx-blobs-test-support)"]

    CLI --> SRV & ADM
    SRV --> HTTP & MCP & CFG & SCH
    ADM --> ING & FILES & REC & AUTH & SCH & CFG & BLOBS
    CFG --> BLOBS & TYPES
    HTTP --> ING & FILES & REC & AUTH & WIRE
    MCP --> ING & FILES & REC
    ING --> FILES & REC & CONN
    FILES --> REC & BLOBS
    REC & AUTH --> DB
    DB --> TYPES
    SCH --> KEYS & TYPES
    KEYS & CONN & WIRE --> TYPES
    WEB --> WIRE & TEXT & TYPES

    TAPI -.-> SRV
    TWEB -.-> WIRE & TYPES
    TDB -.-> SCH
    TBLOB -.-> BLOBS

    classDef l0 fill:#dcfce7,stroke:#15803d,color:#111827
    classDef l1 fill:#e0f2fe,stroke:#0369a1,color:#111827
    classDef l2 fill:#dbeafe,stroke:#1d4ed8,color:#111827
    classDef l3 fill:#ede9fe,stroke:#6d28d9,color:#111827
    classDef l4 fill:#fef3c7,stroke:#b45309,color:#111827
    classDef l5 fill:#ffedd5,stroke:#c2410c,color:#111827
    classDef l6 fill:#fee2e2,stroke:#b91c1c,color:#111827
    classDef test fill:#f3f4f6,stroke:#4b5563,color:#111827

    class WIRE,TEXT,TYPES l0
    class KEYS,BLOBS,CONN l1
    class DB,SCH l2
    class ING,FILES,REC,AUTH l3
    class HTTP,MCP l4
    class SRV,ADM,CFG l5
    class CLI,WEB l6
    class TAPI,TWEB,TDB,TBLOB test
```

Solid arrows show Cargo dependencies; Layer 3 services and Layer 5 composition
crates may also depend directly on `myctx-db`, `myctx-keys`, and `myctx-types`.

```mermaid
flowchart LR
    accTitle: Single-owner PostgreSQL table mutation map
    accDescr: Each PostgreSQL table group has one mutating Rust crate: myctx-schema owns DDL, rules, mcp.database_key, and rolled-back self_check probes; myctx-db provides the shared append helper for context.audit_log; myctx-auth owns context.users and auth mcp tables; myctx-records owns core context tables including search and embeddings; myctx-files owns context.blobs and transfer mcp tables; and myctx-ingest owns ingest tables, setup drafts, and future plugin approval and state tables.

    SCH["myctx-schema"] --> DDL["DDL, migrations, rules, roles,<br>mcp.database_key, rolled-back self_check probes"]
    DB["myctx-db"] --> AUD["context.audit_log (shared append helper)"]
    AUTH["myctx-auth"] --> MCPA["context.users + mcp.web_sessions, user_identities,<br>user_invites, auth_transactions, logout_token_jtis,<br>auth_audit_log, approval_binding_key,<br>approval_audit_corrections (provision_oidc_user, revoke_my_sessions)"]
    REC["myctx-records"] --> CTX["context.records*, preview_passages, circles*,<br>agents*, grants, quota_*, search_*,<br>embedding_*, record_chunks"]
    FILES["myctx-files"] --> MCPF["context.blobs + mcp.blob_uploads,<br>blob_upload_parts, file_links, link_issues<br>(prune_links with ingest)"]
    ING["myctx-ingest"] --> INGT["ingest.sources, imap_cursors, email_triage, audit_log,<br>mcp.setup_drafts, future context.source_secret_approvals<br>+ plugin UNLOGGED state (PR #356)"]

    FILES & ING -.->|"borrowed &mut Tx calls"| REC

    classDef owner fill:#ede9fe,stroke:#6d28d9,color:#111827
    classDef pg fill:#dbeafe,stroke:#1d4ed8,color:#111827
    class SCH,DB,AUTH,REC,FILES,ING owner
    class DDL,AUD,MCPA,CTX,MCPF,INGT pg
```

| Layer | Crate | Owns |
| --- | --- | --- |
| L0 | `myctx-types` | SQL-checked types (`dbtype-lint`), shared values, `ErrorCode` (drops `BlobError`, LCB2 math, S3 types, `AgeRecipient`, `TokenHash::of`) |
| L0 | `myctx-wire` | Shared JSON DTOs and `ApiErrorEnvelope` (`ApiErrorBody.code` as `ErrorCode`) |
| L0 | `myctx-text` | Pure Markdown AST and diff |
| L1 | `myctx-keys` | `DatabaseKey`, `SealedKey`, `seal_login`, PQ-only `Identities` list (no `myctx-blobs` dep) |
| L1 | `myctx-blobs` | Standalone PQ local/S3 blob engine, own options/layout/types, Postgres-free blob-store keys and recovery |
| L1 | `myctx-connectors` | Pure IMAP, Paperless, and Bitwarden protocol clients with their own error type |
| L2 | `myctx-db` | `DbOptions`, `OwnerPool`, typed `UserTx`/`RuntimeTx`/`OwnerTx`, `AuthUser`, row decoders, PG errors, `audit_log` helper (drops `&Config`, `Keys`, `JobSignals`, `AppError`) |
| L2 | `myctx-schema` | Embedded SQL, migrations, rules, `normalize_database_url`, `mcp.database_key`, startup `check_version`/`boot_self_check` |
| L3 | `myctx-auth` | `context.users`, auth/session/invite `mcp.*` tables, `TokenHash::of`, OIDC/OAuth broker, `AuthRepoBackend` |
| L3 | `myctx-records` | Core `context.*` tables, search, and embeddings (keeps hybrid search acyclic) |
| L3 | `myctx-files` | `context.blobs`, transfer `mcp.*` tables, streaming transfers/links/OCR, `maintenance/` (`gc`, `verify`, `migrate`, `rotate`, `drain` using `OwnerPool`), blob-type adapters + parity tests |
| L3 | `myctx-ingest` | `ingest.*`, `mcp.setup_drafts`, sync, triage, approvals, and plugin UNLOGGED state |
| L4 | `myctx-http`, `myctx-mcp` | Parallel HTTP and MCP transports (zero `sqlx`, no cross-transport coupling) |
| L5 | `myctx-config` | Edge config parser filling narrow `*Options` structs for lower crates |
| L5 | `myctx-server` | `build_app`, background workers, embedded WASM `assets.rs`, startup checks via `myctx-schema` |
| L5 | `myctx-admin` | Cross-owner owner-role CLI commands (`merge_users`, ownership transfer, user/invite/model admin) |
| L6 | `myctx`, `webapp/myctx-web` | Thin zero-`sqlx` CLI and Leptos CSR console |

**Enforcement in CI:**

- [`deny.toml`](../../deny.toml): `wrappers` allowlists for `sqlx`, `axum`, `aws-sigv4`, `myctx-blobs`, and `myctx-config` (ban `sqlx` in transports/CLI, `axum` in `myctx-blobs`, and `aws-sigv4`/`myctx-blobs`/`myctx-config` in L0-L2).
- `cargo metadata` layer check distinguishing normal, dev, and feature dependencies, plus an owners-manifest check covering DML, mutating `schema.fn(` calls, and declared SQL side effects.
- [`database.yml`](../../.github/workflows/database.yml) (`SQL style and types`): `dbtype-lint` checks same-named SQL domains and Rust types (with [`database/unnamed-columns.txt`](../../database/unnamed-columns.txt) exceptions), paired with a parity test in `myctx-files` for `myctx-blobs` types; update [`clippy.toml`](../../clippy.toml) (`DbPools::main_pool`) when renaming `myctx-core`.

## 3. Alternatives

- **Extract `age-identity` or `blob-format` crates instead of a small `Identities` list in `myctx-keys`.** Adds published crates for one shared parser; keep `myctx-keys` self-contained and revisit only if a third caller appears.
- **Extract a separate `myctx-embeddings` crate.** Hybrid search (`search`/`fuse`) shares query and row types with `myctx-records`, creating a cycle; keep embeddings inside `myctx-records` and extract only the HTTP provider client later if needed.
- **Extract a separate file-maintenance crate or put `OwnerPool` in `myctx-schema`.** Maintenance (`gc`, `rotate`) atomically coordinates `context.blobs` and `mcp.blob_uploads` inside `myctx-files`, and keeping `OwnerPool` in `myctx-db` prevents `myctx-files` from depending on embedded migrations.
- **Merge `myctx-http` into `myctx-server`.** Keeping `myctx-http` and `myctx-mcp` as L4 siblings under `myctx-server` lets both compile in parallel and keeps embedded WASM rebuilds out of `myctx-http`.

## 4. Order of work

0. **Phase 0 (guardrails):** Record baseline dependency closures and add `deny.toml` `wrappers` (`aws-sigv4`, `myctx-blobs`, `myctx-config`) plus `cargo metadata` checks so no new violations land.
1. **Phase 1 (cut `keys -> blobs`):** Give `myctx-keys` its own PQ-only `Identities` list (keeping `0600` checks), immediately removing S3/`reqwest`/`aws-sigv4` from `myctx-keys`, `myctx-schema`, and database tests.
2. **Phase 2 (free DB and browser tests):** Add `DbOptions` and `OwnerPool` to `myctx-db`, move `normalize_database_url` to `myctx-schema`, isolate legacy `admin_cli/database.rs -> myctx_sources` login compatibility (`OldLogin`/`SourceConfig`), extract `myctx-db-test-support` (dropping `myctx` and `myctx-config` from `myctx-database-tests`), split mocked WASM tests out of `myctx-browser-tests`, and move `InMemoryAuthRepo` behind `AuthRepoBackend` out of production auth.
3. **Phase 3 (table ownership and typed transactions):** Move `context.users` and `TokenHash::of` to `myctx-auth`, budgets to `myctx-records`, `add_blob` and `context.blobs` (`verify`) to `myctx-files`, and `AuthUser` + typed `UserTx`/`RuntimeTx`/`OwnerTx` to `myctx-db` (dropping `&Config`, `Keys`, `JobSignals`, and monolithic `AppError`).
4. **Phase 4 (standalone blobs and trimmed `myctx-types`):** Move blob options and object-key layout into `myctx-blobs`, extract `myctx-blobs-test-support` (dropping `axum`), trim non-SQL blob runtime from `myctx-types`, and switch `ApiErrorBody.code` to `ErrorCode`.
5. **Phase 5 (split connectors from ingest before PR #356):** Separate L1 `myctx-connectors` from L3 `myctx-ingest` before landing PR #356 (rebased forward migration after `main`'s latest migration + typed sealing for disposable reveal state).
6. **Phase 6 (extract `myctx-server` and `myctx-admin`, rename last):** Move `build_app`, workers, startup checks, and WASM `assets.rs` into `myctx-server`, move cross-owner CLI admin (`merge_users`, etc.) into `myctx-admin`, drop `sqlx` from `myctx`, and perform crate renames last to minimize churn.

**Follow-up docs:** Update [`AGENTS.md`](../../AGENTS.md#layout), [`CONTRIBUTING.md`](../../CONTRIBUTING.md), [`deny.toml`](../../deny.toml), [`clippy.toml`](../../clippy.toml), and [`docs/architecture.md`](../architecture.md) as phases land.

## 5. Open questions

1. Should the embedding HTTP provider client ever split into an L1 engine crate if a second provider or heavy SDK is added, or stay inside `myctx-records`?
2. After Phase 3 strips monolithic `AppError` from `myctx-db`, should each service define its own domain error enum mapped at L4, or share a small PG-constraint error helper?
