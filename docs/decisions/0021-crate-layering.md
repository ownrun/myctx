# Layer crates by ownership, dependency direction, and test boundary

**Proposed.**

This decision proposes a target crate layout for the Rust workspace in
[`Cargo.toml`](../../Cargo.toml) and the web console in `webapp/`. For the
current layout, see [`AGENTS.md`](../../AGENTS.md#layout). For the database
boundary and SQL layout this builds on, see
[decision 0011](0011-database-boundary.md) and
[decision 0013](0013-sql-layout.md).

## 1. Context

The workspace grew around features first and boundaries second. After unifying
documents and files into `context.records`
([decision 0019](0019-standalone-files.md)), several structural problems now
slow down builds, blur ownership, and make it hard for people and coding agents
to tell where new code belongs.

- **Inverted test dependencies.** `database/myctx-database-tests` dev-depends on
  the top-level `myctx` binary crate and `myctx-core` so its migration and
  upgrade tests can call CLI migration helpers and `owner::assert_owner`.
  Testing the lowest layer therefore compiles the entire server stack. At the
  other end, `webapp/myctx-browser-tests` dev-depends on `myctx-api-tests` just
  for a small server-boot wrapper because `myctx-test-support` sits below
  `myctx` and cannot call `myctx::server::build_app`. The browser test crate
  also fuses a reusable Chrome DevTools Protocol (CDP) driver, mocked-API
  WebAssembly UI tests that need no backend or PostgreSQL, and full-stack
  server-plus-database browser tests into one crate. Meanwhile, production
  crates (`myctx-blobs`, `myctx-types`, `myctx-files`, `myctx-oauth`) expose
  `feature = "test-util"` or public `test_support` modules that pull test-only
  dependencies (including `axum` in `myctx-blobs`) into production manifests.
- **Four-way writes to `context.records*` and split SQL ownership.** After
  [decision 0019](0019-standalone-files.md), `myctx-store`, `myctx-files`,
  `myctx-sources`, and the `myctx` CLI binary all write directly to unified
  record tables (`context.records`, `record_texts`, `record_versions`,
  `record_pages`, `record_links`, `record_chunks`, `record_grants`, `blobs`).
  Because `myctx-sources` depends on neither `myctx-store` nor `myctx-files`,
  it executes raw SQL against `context.*` and shares a back-channel on
  `myctx-core::db::DbPools` (`add_blob`, upload budgets, embedding byte
  reservations, `DbUser` lookups, and background worker wakeup channels). The
  `myctx` CLI binary also writes directly across `context.*`, `ingest.*`, and
  `mcp.*` for user merges, invites, sessions, embedding model enrollment, trash
  garbage collection, and blob verification.
- **Overloaded `myctx` binary crate.** `server/myctx` combines CLI argument
  parsing, top-level Axum router assembly (`build_app`, `/healthz`, `/readyz`,
  CORS, security headers, log path redaction), SQL administration, database
  bootstrapping and self-checks, and half of offline storage maintenance
  (`keys`, `backup_manifest`, `recover`, `verify`), while the other half of
  offline storage maintenance (`gc`, `migrate`, `rotate`, `drain`) sits inside
  `myctx-files`.
- **Standalone blob engine coupled to the application.** Although
  [`server/myctx-blobs/src/lib.rs`](../../server/myctx-blobs/src/lib.rs)
  defines an extractable standalone boundary, `myctx-blobs` depends
  unconditionally on `myctx-config` (importing full app `Config` and
  `FilesConfig`) and `myctx-types`, hardcodes app-specific filenames and CLI
  hints, keeps `axum` on its optional dependency graph behind
  `feature = "test-util"` (preventing [`deny.toml`](../../deny.toml) from
  enforcing an Axum-free production graph), exposes internal modules publicly,
  and returns `anyhow::Result` across public methods. Conversely,
  `myctx-sources`, `myctx-mcp`, and `myctx-http` pull the full `myctx-blobs`
  engine only for `BlobStore`, and `myctx-files` depends on `reqwest` only to
  wrap a streaming S3 upload body.
- **`myctx-types` carrying non-SQL blob runtime into WebAssembly.**
  [`database/sql/tables/01_schemas.sql`](../../database/sql/tables/01_schemas.sql)
  pairs SQL domains 1:1 with Rust types in `domain/myctx-types`, enforced in CI
  by [`dbtype-lint`](https://github.com/ownrun/dbtype-lint). That pairing is
  essential. On top of those SQL domains, however, `myctx-types` also holds
  non-SQL blob engine runtime types (`BlobRef`, `BlobError`, `BoxFuture`, LCB2
  constants, `AgeRecipient`, S3 config primitives, `BlobId`, `StoreId`) and
  server-only constants that have no consumers in `myctx-wire` or `myctx-web`.
  Those additions pull extra crates (`bech32`, `anyhow`, and `test-util`) into
  `wasm32` builds and widen rebuilds across the workspace.
- **`myctx-config` mixing pure schema with I/O and CLI workflows.**
  `myctx-config` combines pure TOML schema parsing with filesystem
  canonicalization during validation, environment and `*_FILE` secret loading,
  CLI-subcommand partial loaders, Unix file-mode prerequisite checks,
  third-party embedding vendor URLs, and SSRF non-public IP helpers (`net.rs`)
  that `myctx-config` never calls itself.
- **Protocol-layer orchestration and cross-surface duplication.** Neither
  `myctx-http` nor `myctx-mcp` runs raw SQL in production, yet both remain on
  `deny.toml`'s `sqlx` allowlist for test-only dummy pools and both open
  `with_user_tx` transactions directly to compose multi-step domain invariants
  (sensitive-read audit logging, two-transaction approval fallbacks, `orient`
  assembly, upload preflight and staging, source setup/update/filter checks,
  and activity enrichment). Source upsert logic is implemented a third time in
  the `myctx` CLI. On the HTTP boundary, `myctx-http` maintains shadow
  `Raw*Input` structs mirroring `myctx-wire` request DTOs to separate JSON
  parse failures from domain validation errors, while `myctx-web` matches raw
  error-code strings because `ErrorCode` lives in `myctx-core` rather than in
  the shared wire contract. Inside `webapp/myctx-web`, file pages import
  sideways from `pages/documents/*`, `ui/` mixes pure widgets with API-backed
  previews, and client models duplicate server ACL and validation rules.
- **Vague and overlapping crate names.** `myctx-database` only embeds SQL and
  runs migrations while the PostgreSQL pool and RLS transaction runtime live in
  `myctx-core`. `myctx-core` acts as a magnet name for cross-crate helpers.
  `myctx-store` collides mentally with `myctx-blobs` (`BlobStore`,
  `StoreRegistry`) while owning both the `context` domain and an external
  embedding HTTP client (`reqwest`). `myctx-oauth` owns browser login, web
  sessions, invites, and auth audit logs well beyond OAuth 2.1. `myctx-http`
  bundles console API routes, OAuth/OIDC routes, capability file transfers, and
  embedded static assets while top-level server assembly sits in `myctx`.

## 2. Decision

**Organize the workspace into five acyclic layers where every PostgreSQL table
has one owning Rust crate, `myctx-types` remains the 1:1 Rust counterpart of
`01_schemas.sql` without runtime bloat, `myctx-blobs` has zero internal
workspace dependencies, and each test tier depends only on the layer it
verifies.**

### 2.1 Current layering problems and inverted dependencies

```mermaid
flowchart TB
    accTitle: Current workspace layering problems and inverted dependencies
    accDescr: The current crate graph has inverted test dependencies from myctx-database-tests to the myctx binary and from myctx-browser-tests to myctx-api-tests, four crates writing directly to context.records tables, myctx-core acting as a domain back-channel, and myctx-blobs coupled back to myctx-config, myctx-types, and axum.

    subgraph Tests["Current Test Crates (Inverted)"]
        DBT["myctx-database-tests"]
        BRWT["myctx-browser-tests<br>(CDP + mocked WASM + E2E)"]
        APIT["myctx-api-tests<br>(lib.rs + tests)"]
        TSUP["myctx-test-support"]
    end

    subgraph Monolith["Overloaded Binary and Transports"]
        BIN["myctx (binary)<br>CLI + build_app + SQL admin + half of blob ops"]
        HTTP["myctx-http<br>(dev sqlx + with_user_tx + Raw*Input)"]
        MCP["myctx-mcp<br>(dev sqlx + with_user_tx)"]
    end

    subgraph Services["Domain Crates With Colliding Writes"]
        STORE["myctx-store<br>(context.* + reqwest embeddings)"]
        FILES["myctx-files<br>(transfers + half of blob ops + reqwest)"]
        SRC["myctx-sources<br>(ingest.* + raw context.* SQL)"]
        OAUTH["myctx-oauth"]
    end

    subgraph Foundation["Coupled Core and Leaf Crates"]
        CORE["myctx-core<br>(RLS tx + add_blob + quotas + wakeups)"]
        DB["myctx-database<br>(SQL assets only)"]
        BLOBS["myctx-blobs<br>(coupled to config, types, axum test-util)"]
        CFG["myctx-config<br>(TOML + fs + CLI loaders + net)"]
        TYPES["myctx-types<br>(01_schemas.sql + blob/S3 runtime)"]
    end

    PG[("PostgreSQL<br>context.records* + ingest.* + mcp.*")]

    DBT -.->|"inverted dev-dep"| BIN
    DBT -.->|"inverted dev-dep"| CORE
    BRWT -.->|"inverted dep for with_server"| APIT
    APIT --> BIN
    APIT --> TSUP

    BIN -->|"raw SQL"| PG
    STORE -->|"raw SQL"| PG
    FILES -->|"raw SQL"| PG
    SRC -.->|"bypasses store"| PG
    OAUTH --> PG

    FILES -->|"add_blob / quotas"| CORE
    SRC -->|"add_blob / wakeups"| CORE
    HTTP -.->|"direct with_user_tx"| CORE
    MCP -.->|"direct with_user_tx"| CORE

    BLOBS -.->|"breaks standalone"| CFG
    BLOBS -.->|"pulls blob runtime"| TYPES
    CFG --> TYPES

    classDef bad fill:#fee2e2,stroke:#b91c1c,color:#111827
    classDef warn fill:#fef3c7,stroke:#b45309,color:#111827
    classDef db fill:#dbeafe,stroke:#1d4ed8,color:#111827
    classDef neutral fill:#f3f4f6,stroke:#6b7280,color:#111827

    class DBT,BRWT,BIN,BLOBS bad
    class APIT,HTTP,MCP,STORE,FILES,SRC,CORE,CFG,TYPES warn
    class PG db
    class TSUP,OAUTH,DB neutral
```

### 2.2 Target five-layer crate graph

Dependencies flow strictly downward from Layer 5 to Layer 1. Within Layer 3,
higher-level orchestrators (`myctx-files`, `myctx-sources`, `myctx-embeddings`,
`myctx-storage-ops`) call lower-level domain owners (`myctx-records`,
`myctx-auth`) through typed Rust APIs rather than writing to another crate's
tables.

```mermaid
flowchart TB
    accTitle: Target five-layer acyclic crate graph
    accDescr: Five strictly downward layers: Leaf and pure crates at the bottom, Database foundation above them, Single-owner domain services in the middle, Thin transport surfaces and web console above services, and an isolated Test pyramid at the top.

    subgraph L5["Layer 5: Test Pyramid (Zero test-util in prod crates)"]
        DBTS["myctx-db-test-support<br>+ myctx-database-tests"]
        BLOBTS["myctx-blobs-test-support"]
        WEBTS["myctx-web-tests<br>(CDP + mocked WASM UI)"]
        APITS["myctx-test-support<br>+ myctx-api-tests + E2E"]
    end

    subgraph L4["Layer 4: Thin Transport Surfaces and Composition (Zero sqlx)"]
        CLI["myctx (thin CLI)<br>clap + env secrets + OS prereqs"]
        SRV["myctx-server<br>build_app + healthz/readyz + workers"]
        CON["myctx-console<br>Axum /api/* + OAuth/file routes + assets"]
        MCP["myctx-mcp<br>Streamable HTTP /mcp tools"]
        WEB["webapp/myctx-web<br>Leptos CSR (features/ + pure ui/)"]
    end

    subgraph L3["Layer 3: Single-Owner Domain Services (All Domain SQL)"]
        OPS["myctx-storage-ops<br>offline gc, migrate, rotate, drain,<br>keys, recover, verify, manifest"]
        SRC["myctx-sources<br>ingest.* + setup_drafts + connectors"]
        FILES["myctx-files<br>online transfers, multipart, links, OCR"]
        EMB["myctx-embeddings<br>HTTP providers + chunk worker + models"]
        REC["myctx-records<br>sole context.* domain owner"]
        AUTH["myctx-auth<br>OIDC/OAuth + sessions + invites + audit"]
    end

    subgraph L2["Layer 2: Database Foundation"]
        DBRT["myctx-db<br>DbPools, with_user_tx, RowValidated,<br>AppError, JobSignals (zero domain SQL)"]
        SCHEMA["myctx-schema<br>embedded SQL, migrations, rules,<br>assert_owner, bootstrap, self-check"]
    end

    subgraph L1["Layer 1: Leaf and Pure Crates (Zero DB, Zero HTTP Server)"]
        WIRE["myctx-wire<br>shared JSON DTOs, ApiErrorEnvelope,<br>ValidatedJson contract"]
        CFG["myctx-config<br>pure TOML schema + validation"]
        TYPES["myctx-types<br>1:1 with 01_schemas.sql + ErrorCode"]
        BLOBS["myctx-blobs<br>standalone PQ blob engine<br>(zero workspace deps)"]
        TEXT["myctx-text<br>pure Markdown AST + diff"]
    end

    CLI --> SRV
    CLI --> OPS
    CLI --> SCHEMA
    SRV --> CON
    SRV --> MCP
    SRV --> EMB
    SRV --> SRC
    CON --> REC
    CON --> FILES
    CON --> AUTH
    CON --> SRC
    CON --> WIRE
    MCP --> REC
    MCP --> FILES
    MCP --> AUTH
    MCP --> SRC

    WEB --> WIRE
    WEB --> TYPES
    WEB --> TEXT

    OPS --> REC
    OPS --> FILES
    OPS --> BLOBS
    OPS --> SCHEMA
    SRC --> REC
    SRC --> FILES
    FILES --> REC
    FILES --> BLOBS
    EMB --> REC
    AUTH --> REC

    REC --> DBRT
    EMB --> DBRT
    FILES --> DBRT
    SRC --> DBRT
    AUTH --> DBRT
    DBRT --> SCHEMA

    SCHEMA --> TYPES
    DBRT --> TYPES
    CFG --> TYPES
    CFG --> BLOBS
    WIRE --> TYPES

    DBTS --> SCHEMA
    BLOBTS --> BLOBS
    WEBTS --> WIRE
    WEBTS --> TYPES
    APITS --> SRV
    APITS --> DBTS
    APITS --> BLOBTS

    classDef l1 fill:#dcfce7,stroke:#15803d,color:#111827
    classDef l2 fill:#dbeafe,stroke:#1d4ed8,color:#111827
    classDef l3 fill:#ede9fe,stroke:#6d28d9,color:#111827
    classDef l4 fill:#fef3c7,stroke:#b45309,color:#111827
    classDef l5 fill:#f3f4f6,stroke:#4b5563,color:#111827

    class WIRE,CFG,TYPES,BLOBS,TEXT l1
    class DBRT,SCHEMA l2
    class OPS,SRC,FILES,EMB,REC,AUTH l3
    class CLI,SRV,CON,MCP,WEB l4
    class DBTS,BLOBTS,WEBTS,APITS l5
```

### 2.3 Single-owner PostgreSQL write map

Each schema and table group has one Rust writer crate. Cross-domain workflows
(such as importing an attachment, revoking sessions while merging users, or
purging expired blobs) compose typed calls to the owning crates inside a shared
transaction rather than issuing DML against another crate's tables.

```mermaid
flowchart LR
    accTitle: Single-owner PostgreSQL schema and table write map
    accDescr: Every PostgreSQL table group is written by exactly one Rust crate: myctx-schema owns DDL and rules, myctx-records owns core context tables, myctx-embeddings owns context.embedding_* and context.record_chunks, myctx-auth owns auth and session mcp tables, myctx-files owns transfer mcp tables, and myctx-sources owns ingest tables and setup drafts. Transport crates, CLI, myctx-blobs, and myctx-storage-ops hold zero direct table writes.

    subgraph NoSql["Zero sqlx / Zero Direct DML"]
        TRANS["myctx-console, myctx-mcp,<br>myctx-server, myctx CLI"]
        STOPS["myctx-storage-ops<br>(calls owners + myctx-blobs)"]
        BLOB["myctx-blobs<br>(object/file I/O only)"]
    end

    subgraph Owners["Single-Owner SQL Crates"]
        SC["myctx-schema"]
        RC["myctx-records"]
        EM["myctx-embeddings"]
        AU["myctx-auth"]
        FL["myctx-files"]
        SO["myctx-sources"]
    end

    subgraph PG["PostgreSQL"]
        DDL["DDL, migrations, rules,<br>roles, self-check, ping"]
        CTX["context.records*, blobs,<br>circles*, agents*, grants,<br>users, quotas, audit, search"]
        CTXEMB["context.embedding_*<br>(models, users, circles, queue_state, work)<br>+ context.record_chunks"]
        MCPAUTH["mcp.web_sessions, user_identities,<br>user_invites, auth_transactions,<br>logout_token_jtis, auth_audit_log,<br>approval_binding_key, approval_audit_corrections,<br>users_ro"]
        MCPFILE["mcp.blob_uploads,<br>mcp.blob_upload_parts,<br>mcp.file_links, mcp.link_issues"]
        ING["ingest.*<br>+ mcp.setup_drafts"]
    end

    TRANS -->|"typed service calls"| Owners
    STOPS -->|"owner service calls"| RC
    STOPS -->|"owner service calls"| FL
    STOPS -->|"blob I/O"| BLOB

    SC -->|"owns"| DDL
    RC -->|"sole writer"| CTX
    EM -->|"sole writer"| CTXEMB
    AU -->|"sole writer"| MCPAUTH
    FL -->|"sole writer"| MCPFILE
    SO -->|"sole writer"| ING

    FL -.->|"record/blob metadata via API"| RC
    SO -.->|"record/link/page writes via API"| RC
    AU -.->|"agent observation via API"| RC
    EM -.->|"record texts/quotas via API"| RC

    classDef nosql fill:#f3f4f6,stroke:#4b5563,color:#111827
    classDef owner fill:#ede9fe,stroke:#6d28d9,color:#111827
    classDef pg fill:#dbeafe,stroke:#1d4ed8,color:#111827

    class TRANS,STOPS,BLOB nosql
    class SC,RC,EM,AU,FL,SO owner
    class DDL,CTX,CTXEMB,MCPAUTH,MCPFILE,ING pg
```

### 2.4 Target test pyramid

Each test suite sits directly above the layer it verifies. Reusable test
harnesses live in dedicated `*-test-support` crates instead of `feature = "test-util"`
flags on production crates, and test-suite crates never export a library API for
another test crate to import.

```mermaid
flowchart TB
    accTitle: Target test pyramid and test-support boundaries
    accDescr: Five decoupled test tiers: pure unit and blob tests at the base, database tests depending only on myctx-schema and myctx-db-test-support, mocked WASM browser tests depending only on myctx-wire and myctx-types, API and MCP contract tests depending on myctx-server via myctx-test-support, and full-stack browser, CLI, and container E2E tests at the top.

    subgraph T5["Tier 5: Full-Stack E2E and CLI Operations"]
        E2EIMG["e2e/ (container MCP E2E)"]
        E2EBRW["browser-e2e (real myctx-server + Postgres + CDP)"]
        CLIOPS["myctx/tests/operations.rs (CLI admin + backup/restore)"]
    end

    subgraph T4["Tier 4: Server Contract and Domain Integration Tests"]
        APITEST["server/myctx-api-tests<br>(pure test crate, no src/lib.rs;<br>tests/console/ + tests/mcp/)"]
        SRVTS["server/myctx-test-support<br>(boots real myctx-server::build_app)"]
    end

    subgraph T3["Tier 3: Frontend Mocked-API Browser Tests (Zero Backend / Zero PG)"]
        WEBTEST["webapp/myctx-web-tests<br>(pure CDP driver + mocked WASM UI)"]
    end

    subgraph T2["Tier 2: Database Rules and Migration Tests (Zero Server / Zero CLI)"]
        DBTEST["database/myctx-database-tests<br>(SQL rules, up-down-up, tables vs migrations)"]
        DBTS["database/myctx-db-test-support<br>(ephemeral Postgres fixtures)"]
    end

    subgraph T1["Tier 1: Fast Pure Unit and Storage Engine Tests"]
        UNIT["myctx-types, myctx-wire, myctx-config, myctx-text"]
        BLOBT["myctx-blobs unit tests"]
        BLOBTS["myctx-blobs-test-support<br>(mock S3, replaces feature = test-util)"]
    end

    E2EBRW --> SRVTS
    E2EBRW --> WEBTEST
    CLIOPS --> DBTS
    APITEST --> SRVTS
    SRVTS --> DBTS
    SRVTS --> BLOBTS
    DBTEST --> DBTS
    BLOBT --> BLOBTS

    classDef t1 fill:#dcfce7,stroke:#15803d,color:#111827
    classDef t2 fill:#dbeafe,stroke:#1d4ed8,color:#111827
    classDef t3 fill:#ede9fe,stroke:#6d28d9,color:#111827
    classDef t4 fill:#fef3c7,stroke:#b45309,color:#111827
    classDef t5 fill:#f3f4f6,stroke:#4b5563,color:#111827

    class UNIT,BLOBT,BLOBTS t1
    class DBTEST,DBTS t2
    class WEBTEST t3
    class APITEST,SRVTS t4
    class E2EIMG,E2EBRW,CLIOPS t5
```

### 2.5 Crate responsibilities and boundaries

Listed from the lowest layer upward. Every crate must keep its dependency list
within the layers below it.

| Layer | Crate (path) | Owns | Must not contain |
| --- | --- | --- | --- |
| 1 | `myctx-types` (`domain/myctx-types`) | Every Rust type paired 1:1 with `CREATE DOMAIN` in [`01_schemas.sql`](../../database/sql/tables/01_schemas.sql) (checked by `dbtype-lint`), shared IDs/enums/validated inputs, pure MIME/filename helpers, shared `ErrorCode` | Non-SQL blob runtime (`BlobRef`, `BlobError`, `BoxFuture`, LCB2 constants, `AgeRecipient`, `S3Bucket`/`S3Prefix`/`S3Region`, `BlobId`/`StoreId`), `bech32`, `anyhow`, `test-util`, server-only constants |
| 1 | `myctx-wire` (`domain/myctx-wire`) | Portable JSON request/response DTOs shared by console and server, unified `ApiErrorEnvelope` using `ErrorCode`, tagged `SourcePayload`, wire validation traits | Business heuristics (such as email-detection rules), Axum/SQLx/browser framework dependencies |
| 1 | `myctx-blobs` (`server/myctx-blobs`) | Standalone PQ-encrypted local and S3 blob engine, its own storage primitives (`BlobRef`, `BlobId`, `StoreId`, `StoreName`, `Sha256Hex`, `GenerationCommitment`, `AgeRecipient`, `S3*`, `LCB2_*`), store config structs, typed `BlobError`, injectable store marker and hints | Any internal workspace dependency, `myctx-config`, `myctx-types`, `axum`, `sqlx`, `test-util`, hardcoded `.myctx-store` or `myctx` CLI strings, public `anyhow::Error` |
| 1 | `myctx-config` (`server/myctx-config`) | Pure TOML schema parsing and semantic validation (`RawConfig` -> `Config`), embedding `myctx-blobs` store config structs and `myctx-types` primitives | `std::fs`/`std::env` secret loading, filesystem overlap canonicalization, CLI partial loaders, Unix mode probes (`prereqs`), third-party embedding vendor URLs, SSRF IP tables (`net.rs`) |
| 1 | `myctx-text` (`webapp/myctx-text`) | Pure Markdown AST and diff (existing reference model for pure crates) | Browser, UI, network, or server dependencies |
| 2 | `myctx-schema` (`database/myctx-schema`, renamed from `myctx-database`) | Embedded `database/sql/`, migrations, rules loader and version hash, `owner_pool_options`, `assert_owner`/`begin_owner_tx`, role bootstrap (`provision`), DB `check` and `self_check` driven from embedded SQL, readiness ping | HTTP, MCP, CLI parsing, domain service logic |
| 2 | `myctx-db` (`server/myctx-db`, narrowed from `myctx-core`) | `DbPools`, `TxContext`, `TxMode`, `with_user_tx*`, `RowValidated` decoders, `AppError`, `JobSignals` (separate from `DbPools`), shared SSRF IP check helper (`net`) | Domain SQL (`add_blob`, upload budgets, embedding quota reservations, `DbUser` lookups), worker channels embedded on `DbPools` |
| 3 | `myctx-records` (`server/myctx-records`, renamed from `myctx-store`) | Sole SQL owner of core `context.*` tables (records, versions, texts, pages, links, circles, sharing, approvals, agents, trash, quotas, blob metadata, search, users); coarse-grained workflows (`open_record_and_audit`, `load_file_with_approval`, `orient_snapshot`, import/attachment primitives, owner-role trash/user admin) | `reqwest` or external HTTP clients, Axum/MCP protocol types, `ingest.*` or `mcp.*` DML |
| 3 | `myctx-embeddings` (`server/myctx-embeddings`, split from `myctx-store` and `myctx`) | Sole SQL owner of `context.embedding_*` (`embedding_models`, `embedding_users`, `embedding_circles`, `embedding_queue_state`, `embedding_work`) and `context.record_chunks`; external embedding HTTP provider client (`reqwest`), vendor catalogue, chunk indexing worker, model and enrollment admin | Core record CRUD, Axum/MCP handlers |
| 3 | `myctx-auth` (`server/myctx-auth`, renamed from `myctx-oauth`) | Sole SQL owner of auth/session/identity/invite/audit `mcp.*` tables and `mcp.users_ro` lookups; OIDC/OAuth 2.1 broker, `sanitize_actor`, activity enrichment, admin invite/identity/session operations | Direct DML on `context.*` (calls `myctx-records` for agent observation and user/circle boundaries), Axum route handlers |
| 3 | `myctx-files` (`server/myctx-files`) | Sole SQL owner of `mcp.{blob_uploads, blob_upload_parts, file_links, link_issues}`; online upload/download streaming, multipart coordinator, capability links, file text extraction; delegates record/blob metadata to `myctx-records` and object I/O to `myctx-blobs` | Offline owner-role maintenance (`gc`, `migrate`, `rotate`, `drain`), direct `reqwest` dependency, direct `context.*` writes |
| 3 | `myctx-sources` (`server/myctx-sources`) | Sole SQL owner of `ingest.*` and `mcp.setup_drafts`; IMAP/Paperless connectors, email parsing, triage, source setup/update/upsert/filter validation, sync engine; writes records and attachments through `myctx-records` and `myctx-files` | Direct SQL on `context.records*`, `record_links`, `record_pages`, or `blobs` |
| 3 | `myctx-storage-ops` (`server/myctx-storage-ops`, unified from `myctx-files` and `myctx/blobs_cli`) | All offline owner-role storage maintenance (`gc`, `migrate`, `rotate`, `drain`, `keys`, `recover`, `verify`, `backup_manifest`), coordinating `myctx-blobs`, `myctx-records`, `myctx-files`, and `myctx-schema` | Online request handling, duplicate SQL against `context.blobs` |
| 4 | `myctx-console` (`server/myctx-console`, focused from `myctx-http`) | Axum console `/api/*`, OAuth/OIDC browser routes, file transfer HTTP routes, embedded WASM assets, `ValidatedJson<T>` extractor eliminating shadow `Raw*Input` structs, HTTP status/error mapping | `sqlx` (even in dev-deps), raw multi-step `with_user_tx` orchestration, top-level server startup |
| 4 | `myctx-mcp` (`server/myctx-mcp`) | Streamable HTTP `/mcp` protocol, flat tool schemas, scope checks, thin tool adapters calling Layer 3 services | `sqlx` (even in dev-deps), raw multi-step `with_user_tx` orchestration, duplicated source/upload/approval workflows |
| 4 | `myctx-server` (`server/myctx-server`, extracted from `myctx/server.rs` and `main.rs`) | Top-level Axum `build_app` composition, `/healthz`, `/readyz`, MCP CORS, security headers, log path redaction, background worker wiring, cross-domain admin orchestration (such as `merge_users`) | `sqlx`, CLI argument parsing |
| 4 | `myctx` (`server/myctx`) | Thin `clap` CLI entrypoint, env/`*_FILE` secret loading, CLI partial config loaders, Unix `0600` prerequisite probes, delegating to `myctx-server`, `myctx-schema`, `myctx-storage-ops`, and domain admin APIs | `sqlx`, `axum`, SQL admin logic, blob maintenance logic |
| 4 | `myctx-web` (`webapp/myctx-web`) | Leptos CSR console: `src/features/` for cross-page record workflows (`upload`, `access`, `delete`), strictly pure stateless `src/ui/`, app-aware `src/components/`, domain-split `api/` and `routes/`, focused state contexts, typed `ErrorCode` handling and server-computed ACL capabilities | Cross-imports between `pages/*` siblings, `crate::api` imports inside `src/ui/`, duplicated ACL/validation logic |
| 5 | `*-test-support` (`myctx-db-test-support`, `myctx-blobs-test-support`, `myctx-test-support`) | Ephemeral Postgres fixtures, mock S3 server and blob helpers, real `myctx-server::build_app` test harness | Production binary inclusion, circular deps back into test-suite crates |

### 2.6 Enforcement in CI

Architecture rules drift unless CI rejects regressions automatically.

1. **Tighten [`deny.toml`](../../deny.toml) bans:**
   - Remove `myctx-blobs` from the `axum` allowlist once `myctx-blobs-test-support` owns the mock S3 server.
   - Remove `myctx`, `myctx-console`, `myctx-mcp`, and `myctx-server` from the `sqlx` allowlist (including dev-dependencies, using a test helper in `myctx-db` / `myctx-test-support` so transport unit tests never import `sqlx`).
   - Keep `myctx-blobs` and `myctx-config` banned from `myctx-db` and `myctx-schema`, and ban `myctx-schema` from depending on `myctx-db` or any Layer 3/4 crate.
2. **Preserve `dbtype-lint` as the SQL-to-Rust boundary check:**
   - Keep the `SQL style and types` job in
     [`.github/workflows/database.yml`](../../.github/workflows/database.yml)
     comparing `database/sql/tables` against `domain/myctx-types`. Every
     `CREATE DOMAIN` in `01_schemas.sql` stays in `domain/myctx-types` so one
     check covers the whole contract.
3. **Add a CI table-ownership guard:**
   - Add a lightweight lint (either as a script in [`.github/workflows/lint.yml`](../../.github/workflows/lint.yml) or an extension to `dbtype-lint`) that scans non-test Rust and embedded `.sql` files in `server/` and verifies each `INSERT`/`UPDATE`/`DELETE` (and privileged mutating SQL function call) targets only tables owned by that crate per Section 2.3.

## 3. Alternatives considered

- **`myctx-schema` + `myctx-db` vs `myctx-database` + `myctx-pg`.** Keeping
  `myctx-database` leaves the current ambiguity where readers expect database
  pools and query helpers to live in `myctx-database` instead of `myctx-core`.
  Calling the SQL-asset/migrator crate `myctx-schema` and the pool/RLS runtime
  crate `myctx-db` makes the split self-evident and eliminates the grab-bag
  `myctx-core` name. `myctx-pg` is also clear, though `myctx-db` matches
  existing module vocabulary (`DbPools`, `with_user_tx`).
- **Merging `myctx-schema` and `myctx-db` into one crate.** Fewer crates in the
  workspace, and `myctx-database-tests` would still avoid compiling the server.
  However, merging them mixes compile-time SQL asset embedding, owner-only
  migrations, and cluster bootstrap with the runtime RLS pool and `AppError`
  mapping, widening rebuilds whenever a rule file changes and making it harder
  to keep `myctx-schema` free of runtime error/signal concerns.
- **Single `myctx-server` vs splitting `myctx-console` and `myctx-server`.**
  A single `myctx-server` crate holding both console HTTP routes and top-level
  router/worker composition reduces crate count by one. Splitting
  `myctx-console` (HTTP routes and embedded WASM assets) from `myctx-server`
  (composition of `myctx-console` + `myctx-mcp` + background workers +
  `/healthz`/`/readyz`) keeps console route changes from coupling to MCP and
  worker assembly and makes the symmetry between `myctx-console` and `myctx-mcp`
  explicit. Whether the split pays for the extra crate is flagged in Section 5.2.
- **Standalone `myctx-blobs` (zero internal workspace deps) vs a `myctx-blob-api`
  trait crate.** A tiny `myctx-blob-api` crate holding `BlobStore`, `BlobRef`,
  and `BlobError` would let `myctx-files` and `myctx-sources` depend on the
  trait without compiling the full S3/age implementation. However, keeping
  `myctx-blobs` completely self-contained with zero workspace dependencies
  directly satisfies the standalone OSS extraction goal in
  [`server/myctx-blobs/src/lib.rs`](../../server/myctx-blobs/src/lib.rs),
  whereas once `myctx-console`, `myctx-mcp`, and `myctx-sources` stop touching
  `BlobStore` directly (delegating through `myctx-files`), almost no crate needs
  only the trait. A small conversion layer at the `myctx-config`/`myctx-files`
  boundary maps `myctx-types::{StoreName, Sha256Hex, GenerationCommitment}` to
  `myctx-blobs`'s own types.
- **Separate `myctx-error` crate vs `AppError` in `myctx-db` and `ErrorCode` in
  `myctx-types`.** A dedicated `myctx-error` crate could hold all server errors,
  but `AppError` exists primarily to map PostgreSQL SQLSTATE codes, constraint
  names, and validation errors at the database/service boundary. Putting the
  wire-stable `ErrorCode` enum in `myctx-types` (re-exported in `myctx-wire`)
  and keeping `AppError` in `myctx-db` avoids a thin extra crate while still
  removing raw error-code strings from `myctx-web`.
- **Splitting `myctx-sources` connectors now vs later.** `myctx-sources`
  currently combines pure RFC 5322 email parsing, an IMAP client (`async-imap`,
  the sole production crate pulling unmaintained `chrono`), a Paperless HTTP
  client, and the sync/triage store. Extracting `myctx-email-parse` or
  per-connector crates is cleanest after Phase 2 removes `myctx-sources`'s raw
  `context.*` SQL, rather than bundling connector splits into the core layering
  migration.

## 4. Migration plan

Refactor bottom-up in four phases. Each phase lands in small, reviewable pull
requests that keep `main` green and tighten CI checks as soon as a boundary is
established.

### 4.1 Phase 1: Lowest foundation

1. Rename/expand `database/myctx-database` into `database/myctx-schema` by
   moving `owner_pool_options`, `assert_owner`, `begin_owner_tx`, role
   bootstrap, and schema self-check into it.
2. Split `database/myctx-db-test-support` out of `database/myctx-database-tests`
   and drop `myctx` and `myctx-core` from `myctx-database-tests/Cargo.toml`.
3. Trim non-SQL blob/S3/age/LCB2 runtime types and `test-util` out of
   `domain/myctx-types` while keeping every `01_schemas.sql` domain intact for
   `dbtype-lint` (removing `bech32` and `anyhow` from `myctx-types`).
4. Make `server/myctx-blobs` standalone with zero internal workspace
   dependencies, injectable store marker and hints, typed `BlobError`, and a
   separate `server/myctx-blobs-test-support` crate; remove `myctx-blobs` from
   `deny.toml`'s `axum` allowlist.
5. Make `server/myctx-config` pure and I/O-free (reusing `myctx-blobs` store
   config structs; moving CLI partial loaders, env/`*_FILE` secret loading, and
   `prereqs` up to `server/myctx`; moving `net.rs` to `myctx-db` and
   `sanitize_actor` to `myctx-auth`).
6. Rename/narrow `server/myctx-core` to `server/myctx-db`, separating
   `JobSignals` from `DbPools` and staging removal of domain SQL helpers.

### 4.2 Phase 2: Single-owner SQL, storage maintenance, and thin CLI

1. Rename `server/myctx-store` to `server/myctx-records` and consolidate all
   `context.*` writes (`add_blob`, upload budgets, file publishing/pages,
   record links, trash GC, user/record admin primitives) inside it.
2. Extract `server/myctx-embeddings` (`context.embedding_*`,
   `context.record_chunks`, provider HTTP client, vendor catalogue, worker, and
   model/enrollment admin) so `myctx-records` drops `reqwest`.
3. Rename `server/myctx-oauth` to `server/myctx-auth` and move `DbUser` lookups
   plus invite/identity/session CLI admin operations into it; route agent
   observation through `myctx-records`.
4. Add `myctx-sources -> myctx-records` (and `myctx-files` for attachment
   staging) and replace all raw `context.*` SQL in `myctx-sources` with typed
   service calls; keep `myctx-files` focused on online transfers, multipart,
   capability links, and extraction (encapsulating S3 streaming body inside
   `myctx-blobs` so `myctx-files` drops `reqwest`).
5. Create `server/myctx-storage-ops` combining offline storage maintenance from
   `myctx-files` (`gc`, `migrate`, `rotate`, `drain`) and `myctx/blobs_cli`
   (`keys`, `recover`, `verify`, `backup_manifest`).
6. Shrink `server/myctx` to a thin `clap` CLI + secret/prereqs loader with zero
   `sqlx`, update `deny.toml`, and turn on the CI table-ownership guard.

### 4.3 Phase 3: Server assembly and clean test pyramid

1. Extract `server/myctx-server` from `myctx/server.rs` and `main.rs` worker
   wiring (`build_app`, `/healthz`, `/readyz`, CORS, headers, log redaction,
   cross-domain admin orchestration).
2. Rename/focus `server/myctx-http` to `server/myctx-console`.
3. Remove `sqlx` from `myctx-console`, `myctx-mcp`, and `myctx-server`
   (including dev-dependencies) and tighten `deny.toml`.
4. Split `webapp/myctx-browser-tests` into backend-free `webapp/myctx-web-tests`
   (CDP driver + mocked WASM UI tests depending only on `myctx-wire` and
   `myctx-types`) and a full-stack browser E2E suite depending on
   `myctx-test-support`.
5. Make `server/myctx-api-tests` a pure test crate (removing `src/lib.rs`),
   move console HTTP suites out of `tests/mcp/` into `tests/console/`, have
   `myctx-test-support` boot `myctx-server::build_app` directly, and retire
   remaining `feature = "test-util"` flags.

### 4.4 Phase 4: Shared workflows, wire contracts, and web console features

1. Move remaining multi-step workflows (source setup/update/upsert/filter
   validation, record/file open-with-approval and sensitive-read audit logging,
   `orient` assembly, upload preflight/staging, activity enrichment) into
   Layer 3 services so `myctx-console` and `myctx-mcp` become thin protocol
   adapters without direct `with_user_tx` stitching.
2. Move `ErrorCode` into `myctx-types` / `myctx-wire`, unify
   `ApiErrorEnvelope`, refactor `SourcePayload` into a tagged enum, and add a
   `ValidatedJson<T>` extractor in `myctx-console` to delete the shadow
   `Raw*Input` structs.
3. Refactor `webapp/myctx-web`: promote shared record modules (`upload`,
   `access`, `delete`) into `src/features/` with zero sideways imports between
   `pages/*`, make `src/ui/` strictly pure (no `crate::api` or `crate::app`),
   split monolithic `api/`, `routes/`, and `app/` state modules, and return
   server-computed effective ACL capabilities so client models stop duplicating
   server rules.

## 5. Consequences and open questions

### 5.1 Consequences

- **Faster, narrower builds and CI feedback.** Database tests compile only
  `myctx-schema` and PostgreSQL fixtures. Mocked WASM UI tests compile without
  any server crate or PostgreSQL. Changes to OAuth, sources, or HTTP routes no
  longer rebuild `myctx-blobs` or `myctx-web`.
- **Enforced single-writer SQL invariants.** A change to `context.records*`
  only touches `myctx-records` (and `database/sql/`), eliminating four-way
  drift and making security audits of RLS and sensitive-read logging local.
- **Genuinely extractable `myctx-blobs`.** With zero workspace dependencies,
  typed errors, and no `axum` in its manifest, `myctx-blobs` matches its
  stated standalone boundary and can be published independently later.
- **Unbroken `dbtype-lint` guarantee.** Keeping every `01_schemas.sql` domain
  in `domain/myctx-types` preserves the 1:1 SQL-to-Rust type check while still
  shedding non-SQL blob runtime bloat from WebAssembly.
- **Short-term churn and small boundary adapters.** Renaming crates updates
  `Cargo.toml`, `deny.toml`, CI workflows, and docs (`AGENTS.md`,
  `CONTRIBUTING.md`, `docs/architecture.md`). Keeping `myctx-blobs` free of
  `myctx-types` requires thin conversion helpers for `StoreName`, `Sha256Hex`,
  and `GenerationCommitment` at the application boundary.

### 5.2 Open questions for review

Before marking this decision accepted and starting Phase 1, review should
settle these points:

1. **Table ownership of `context.embedding_*` and `context.record_chunks`.**
   Should `myctx-embeddings` write the embedding tables in
   [`12_embeddings.sql`](../../database/sql/tables/12_embeddings.sql) directly
   (partitioning the `context` schema cleanly by table between `myctx-records`
   and `myctx-embeddings`), or should `myctx-embeddings` write through a small
   persistence module in `myctx-records` so one crate owns the entire `context`
   schema?
2. **Zero-workspace-dep `myctx-blobs` vs a tiny `myctx-blob-api` trait crate.**
   Once `myctx-console`, `myctx-mcp`, and `myctx-sources` stop calling
   `BlobStore` directly, only `myctx-files`, `myctx-storage-ops`, and
   `myctx-config` touch `myctx-blobs`. Is duplicating minimal wrappers
   (`StoreName`, `Sha256Hex`, `GenerationCommitment`) inside standalone
   `myctx-blobs` preferable to introducing a small `myctx-blob-api` crate?
3. **Keeping `myctx-console` separate from `myctx-server`.** Does separating
   HTTP console/OAuth/file routes (`myctx-console`) from top-level router and
   worker composition (`myctx-server`) improve clarity and rebuild times enough
   to justify two crates, or should they be one `myctx-server` crate with
   internal modules once `myctx` binary no longer holds `build_app`?
4. **Cross-domain owner workflows (`merge_users`, `myctx gc`).** Should
   multi-domain owner transactions that coordinate `myctx-records`,
   `myctx-auth`, `myctx-sources`, and `myctx-files` live in a dedicated
   `myctx-admin` crate or as an admin module inside `myctx-server`?
5. **Transport transaction boundary (`with_user_tx`).** Should `myctx-console`
   and `myctx-mcp` be prohibited from calling `DbPools::with_user_tx` at all
   (requiring every handler to call a Layer 3 service method), or allowed to
   open a read-only transaction when composing views across two services?
6. **Feature-gating server-only SQL domains in `myctx-types`.** Some SQL
   domains in `01_schemas.sql` (such as `token_hash` and
   `generation_commitment`) are never used by `myctx-web` yet currently pull
   `sha2`, `subtle`, and `hex` into `wasm32`. Should `myctx-types` gate their
   crypto helpers behind a `server` Cargo feature (disabled in `myctx-web`
   while `dbtype-lint` scans the full crate), or replace those helpers with
   dependency-free validation?
7. **Timing of `myctx-sources` connector extraction.** Should pure email
   parsing (`myctx-email-parse`) and connector adapters (isolating `async-imap`
   and its transitive `chrono` dependency) stay inside `myctx-sources` until
   after Phase 4, or be split during Phase 2?
