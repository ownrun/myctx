# Keep one layer and one owner per crate

**Proposed.**

## 1. Context

The workspace in [`Cargo.toml`](../../Cargo.toml) grew feature by feature. After
unifying documents and files into `context.records`
([decision 0019](0019-standalone-files.md)), responsibilities overlap across
crates and slow down both builds and changes:

| Problem | Effect |
| --- | --- |
| `myctx` binary holds CLI, SQL admin, half of blob ops, and `build_app` | Database and browser tests compile the whole server |
| Four crates write `context.records*` directly | `myctx-core::db` became a back-channel for shared SQL and job signals |
| `myctx-blobs` depends on `myctx-config`, `myctx-types`, and `axum` (`test-util`) | The blob engine cannot stand alone or run Postgres-free recovery cleanly |
| `myctx-types` holds non-SQL blob runtime; `myctx-config` does fs/env I/O and CLI loaders | `wasm32` pulls `anyhow` and `bech32`; config validation is not pure |
| `myctx-core`, `myctx-store`, and `myctx-http` are vague names | Cross-cutting code lands in whichever crate is nearby |

## 2. Decision

1. **Strict bottom-up layers.** Dependencies flow downward only: pure leaves ->
   database -> single-owner services -> thin transports -> CLI.
2. **One crate writes each table.** All domain SQL lives in Layer 3; `sqlx` is
   banned from transports and the CLI.
3. **Clean leaves.** `myctx-types` stays 1:1 with
   [`01_schemas.sql`](../../database/sql/tables/01_schemas.sql) (`dbtype-lint`)
   plus shared client/server values. `myctx-blobs` has zero workspace
   dependencies and keeps offline `keys`, `recover`, and backup paths
   Postgres-free.
4. **Tests match their layer.** Every layer is tested without compiling the
   layers above it, and `*-test-support` crates replace `feature = "test-util"`.

```mermaid
flowchart TB
    accTitle: Target crate layers and test boundaries
    accDescr: Five downward layers from pure leaves to CLI, with each test suite attached directly to the layer it tests: blob tests on myctx-blobs, database tests on myctx-schema, mocked WASM UI tests on myctx-wire and myctx-types, and API and E2E tests on myctx-server.

    subgraph L5["CLI and Browser App"]
        CLI["myctx (thin CLI)"]
        WEB["webapp/myctx-web"]
    end

    subgraph L4["Thin Transports (zero sqlx)"]
        SRV["myctx-server<br>(build_app, /oauth, /invite, /f, /u, workers)"]
        CON["myctx-console<br>(/api/*, cookies, WASM assets)"]
        MCP["myctx-mcp (/mcp)"]
    end

    subgraph L3["Single-Owner Domain Services and Built-In Plugins"]
        PLUGIMPL["myctx-plugin-{imap,paperless,bitwarden}"]
        PLUG["myctx-plugins"]
        FILES["myctx-files<br>(transfers + maintenance/)"]
        EMB["myctx-embeddings"]
        REC["myctx-records"]
        AUTH["myctx-auth"]
    end

    subgraph L2["Database"]
        DB["myctx-db (pools, RLS tx, AppError)"]
        SCH["myctx-schema (SQL, migrations, rules)"]
    end

    subgraph L1["Pure Leaves"]
        WIRE["myctx-wire"]
        CFG["myctx-config"]
        TYPES["myctx-types (1:1 01_schemas.sql)"]
        BLOBS["myctx-blobs<br>(zero workspace deps + keys/recover)"]
        TEXT["myctx-text"]
    end

    TAPI["myctx-api-tests + browser E2E<br>(via myctx-test-support)"]
    TWEB["myctx-web-tests<br>(CDP + mocked WASM)"]
    TDB["myctx-database-tests<br>(via myctx-db-test-support)"]
    TBLOB["myctx-blobs tests<br>(via myctx-blobs-test-support)"]

    CLI --> SRV & FILES & BLOBS & SCH
    SRV --> CON & MCP & AUTH & FILES & EMB & PLUG & PLUGIMPL
    CON --> REC & FILES & AUTH & PLUG & WIRE
    MCP --> REC & FILES & AUTH & PLUG
    WEB --> WIRE & TYPES & TEXT

    PLUGIMPL --> PLUG
    PLUG --> REC & FILES
    FILES --> REC & BLOBS
    EMB & AUTH --> REC
    REC & EMB & FILES & PLUG & AUTH --> DB
    DB --> SCH
    SCH & DB & WIRE --> TYPES
    CFG --> TYPES & BLOBS

    TAPI -.-> SRV
    TWEB -.-> WIRE & TYPES
    TDB -.-> SCH
    TBLOB -.-> BLOBS

    classDef leaf fill:#dcfce7,stroke:#15803d,color:#111827
    classDef db fill:#dbeafe,stroke:#1d4ed8,color:#111827
    classDef svc fill:#ede9fe,stroke:#6d28d9,color:#111827
    classDef edge fill:#fef3c7,stroke:#b45309,color:#111827
    classDef test fill:#f3f4f6,stroke:#4b5563,color:#111827

    class WIRE,CFG,TYPES,BLOBS,TEXT leaf
    class DB,SCH db
    class PLUGIMPL,PLUG,FILES,EMB,REC,AUTH svc
    class CLI,WEB,SRV,CON,MCP edge
    class TAPI,TWEB,TDB,TBLOB test
```

```mermaid
flowchart LR
    accTitle: Single-owner PostgreSQL write map
    accDescr: myctx-schema owns DDL and rules, while five domain crates each own one disjoint group of PostgreSQL tables: myctx-records owns core context tables, myctx-embeddings owns context.embedding_* and record_chunks, myctx-auth owns auth and session mcp tables including approval_audit_corrections, myctx-files owns transfer mcp tables, and myctx-plugins owns ingest tables, setup drafts, and plugin UNLOGGED state tables.

    SCH["myctx-schema"] --> DDL["DDL, migrations, rules,<br>roles, self-check"]
    REC["myctx-records"] --> CTX["context.records*, blobs, circles*,<br>agents*, grants, users, quotas, search"]
    EMB["myctx-embeddings"] --> CTXEMB["context.embedding_*<br>+ context.record_chunks"]
    AUTH["myctx-auth"] --> MCPA["mcp.web_sessions, user_identities, user_invites,<br>auth_transactions, logout_token_jtis, auth_audit_log,<br>approval_binding_key, approval_audit_corrections"]
    FILES["myctx-files"] --> MCPF["mcp.blob_uploads, blob_upload_parts,<br>file_links, link_issues"]
    PLUG["myctx-plugins"] --> ING["ingest.*, mcp.setup_drafts,<br>plugin UNLOGGED state tables"]

    FILES & PLUG & AUTH & EMB -.->|"typed API (no direct DML)"| REC

    classDef owner fill:#ede9fe,stroke:#6d28d9,color:#111827
    classDef pg fill:#dbeafe,stroke:#1d4ed8,color:#111827
    class SCH,REC,EMB,AUTH,FILES,PLUG owner
    class DDL,CTX,CTXEMB,MCPA,MCPF,ING pg
```

| Layer | Crate | Owns |
| --- | --- | --- |
| Leaf | `myctx-types` | SQL domains from `01_schemas.sql`, shared value types, `ErrorCode` |
| Leaf | `myctx-wire` | Console JSON contracts, `ApiErrorEnvelope`, tagged `SourcePayload` |
| Leaf | `myctx-blobs` | Standalone PQ local/S3 blob engine, own config/types, offline `keys`/`recover`/backup paths |
| Leaf | `myctx-config` | Pure TOML schema and validation (no fs/env I/O or CLI loaders) |
| Leaf | `myctx-text` | Pure Markdown AST and diff |
| Database | `myctx-schema` | Embedded SQL, migrations, rules, `assert_owner`, bootstrap, self-check |
| Database | `myctx-db` | `DbPools`, `with_user_tx`, row decoders, `AppError`, `JobSignals` |
| Service | `myctx-records` | Core `context.*` tables, shared record workflows, trash/user admin |
| Service | `myctx-embeddings` | `context.embedding_*`, `record_chunks`, provider HTTP client, worker |
| Service | `myctx-auth` | Auth/session/invite `mcp.*` tables, OIDC/OAuth broker, auth admin |
| Service | `myctx-files` | Transfer `mcp.*` tables, online transfers/links/OCR, `maintenance/` (`gc`, `verify`, `migrate`, `rotate`, `drain`) |
| Service | `myctx-plugins` | Plugin traits (`SourcePlugin`, `FeedPlugin`, `SyncPlugin`, `SecretVaultPlugin` per PR #356), registry, credential sealing, SSRF, triage, sync, `ingest.*` + `mcp.setup_drafts` + plugin UNLOGGED state |
| Service | `myctx-plugin-*` | Isolated built-in plugins (`imap`, `paperless`, `bitwarden`) keeping connector/vault deps off core and `SecretVault` off `context.records` |
| Transport | `myctx-console` | Web Console `/api/*`, cookie sessions, embedded WASM, `ValidatedJson` |
| Transport | `myctx-mcp` | Streamable HTTP `/mcp` protocol and tool handlers |
| Transport | `myctx-server` | `build_app`, `/oauth/*`, `/invite/*`, `/f/*`, `/u/*`, `/healthz`/`/readyz`, workers, plugin wiring |
| App | `myctx` | Thin `clap` CLI, env/`*_FILE` secret loading, Unix `0600` probes |
| App | `webapp/myctx-web` | Leptos CSR UI (`src/features/` for shared record flows, pure `src/ui/`) |

**Enforcement in CI:**

- [`deny.toml`](../../deny.toml): ban `sqlx` in transports and CLI, `axum` in `myctx-blobs`, and upward crate edges.
- [`database.yml`](../../.github/workflows/database.yml) (`SQL style and types`): keep checking `database/sql/tables` 1:1 against `domain/myctx-types`.
- Add a CI table-ownership check rejecting `INSERT`/`UPDATE`/`DELETE` outside a table's owning crate.

## 3. Alternatives

- **`myctx-schema` + `myctx-db` vs `myctx-database` + `myctx-pg`.** Keeping `myctx-database` blurs schema assets with runtime pools; `myctx-schema` + `myctx-db` matches `DbPools`/`with_user_tx` and retires the grab-bag `myctx-core` name.
- **Merge `myctx-schema` and `myctx-db`.** Fewer crates, but editing SQL rules would rebuild runtime error/pool code and mix owner migrations with request-time RLS helpers.
- **Single `myctx-server` vs `myctx-console` + `myctx-server`.** One crate is simpler, while splitting keeps Web Console `/api/*` + WASM changes decoupled from `/mcp`, `/oauth/*`, `/f/*`, and worker wiring.
- **`myctx-blobs` with zero workspace deps vs `myctx-blob-api`.** A trait crate avoids duplicating `StoreName`/`Sha256Hex`, but zero workspace deps makes `myctx-blobs` directly extractable and only `myctx-files`, `myctx-config`, and the CLI touch it once transports go through `myctx-files`.

## 4. Order of work

1. **Phase 1 (database and types):** Split `myctx-schema` + `myctx-db-test-support` (breaking `myctx-database-tests -> myctx`), and trim non-SQL blob runtime from `myctx-types`.
2. **Phase 2 (leaves and runtime):** Make `myctx-blobs` standalone (absorbing zero-DB `keys`/`recover`/backup paths + `myctx-blobs-test-support`, dropping `axum`), make `myctx-config` pure, and strip domain SQL and wakeup channels from `myctx-db`.
3. **Phase 3 (single-owner SQL, plugins, and CLI):** Consolidate `myctx-records`, extract `myctx-embeddings`, keep `maintenance/` (`gc`, `verify`, `migrate`, `rotate`, `drain`) in `myctx-files`, replace `myctx-sources` with `myctx-plugins` + built-in `myctx-plugin-*` crates (PR #356), route all `context.*` writes through `myctx-records`, and shrink `myctx` to a thin zero-`sqlx` CLI.
4. **Phase 4 (transports, tests, and web):** Split `myctx-console` + `myctx-server` (zero `sqlx`), split `myctx-browser-tests` into backend-free WASM UI tests + E2E, unify `ErrorCode`/`ValidatedJson`, and move shared `myctx-web` flows into `src/features/`.

## 5. Open questions

1. **Built-in plugins:** Give each plugin (`imap`, `paperless`, `bitwarden`) its own crate implementing `myctx-plugins` traits now (isolating `async-imap`/`chrono` and vault crypto), or start as modules inside `myctx-plugins`?
2. **`myctx-files` scope:** With offline `keys`/`recover`/backup paths in `myctx-blobs` and `drain` in `myctx-files`, should DB-to-blob maintenance (`gc`, `verify`, `migrate`, `rotate`) stay in `myctx-files` or sit in a small reconciler crate above `myctx-records` + `myctx-blobs`?
3. **Embeddings ownership:** Should `myctx-embeddings` write `context.embedding_*` and `context.record_chunks` directly, or write through `myctx-records` so one crate owns all of `context`?
4. **`myctx-blobs` boundary:** Is zero workspace dependencies in `myctx-blobs` worth thin boundary adapters for `StoreName`/`Sha256Hex`, or is a tiny shared `myctx-blob-api` crate cleaner?
5. **Server composition and admin:** Does splitting `myctx-console` from `myctx-server` pay for itself (vs one `myctx-server`), and where should cross-domain owner commands like `merge_users` live (`myctx-server` vs `myctx-admin`)?
6. **Repo directory layout:** Keep top-level layer folders (`domain/`, `database/`, `server/`, `webapp/`, plus `plugins/` if plugins split out), or flatten Rust packages under `crates/` (keeping `database/sql/` separate)?
