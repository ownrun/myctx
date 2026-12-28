# Keep one layer and one owner per crate

**Proposed.**

## 1. Context

The crates in [`Cargo.toml`](../../Cargo.toml) grew feature by feature. Their
borders no longer say who is responsible for what:

| Problem | Effect |
| --- | --- |
| `myctx-keys` and `myctx-core` import `ParsedIdentities` from `myctx-blobs` | Everything that touches the database also compiles the S3 client |
| The database tests use `myctx` for its migration command | They compile the whole server |
| `myctx-blobs`, the stores and the connectors take parts of `Config` | Each of them knows the settings and secrets of the others |
| Several crates change the same tables, and the owner commands change nearly all of them | Nobody owns a rule such as "a person's records move with them" |
| `myctx-http` and `myctx-mcp` open database transactions themselves | What belongs together in one transaction is decided twice |
| Paths and some request types of the console are written once in the server and once in the console | They can drift apart and still compile |
| The import of email keeps its own data as lines in the text of a document | A person who edits the text can break the import |

## 2. Decision

**Each crate is in one layer and uses only the layers below it. Each topic of the
database has one crate that changes it.**

### 2.1 Layers

```mermaid
flowchart TB
    accTitle: Target layers of the crates
    accDescr: Apps start the server and the owner commands. Transports call services. Services own the topics of the database and open the transactions. The database layer knows neither files nor settings. Engines know no database. Shared types are at the bottom. The console shares only the console API and the types with the server.

    subgraph APPS["Apps"]
        CLI["myctx<br>(commands)"]
        SRV["myctx-server<br>(build_app, workers, console files)"]
        WEB["myctx-web<br>(with myctx-text)"]
    end
    subgraph TRANSPORTS["Transports: no SQL, no transactions"]
        HTTP["myctx-http"]
        MCP["myctx-mcp"]
    end
    subgraph SERVICES["Services: one owner per topic"]
        ING["myctx-ingest"]
        FILES["myctx-files"]
        REC["myctx-records"]
        AUTH["myctx-auth"]
    end
    subgraph DATABASE["Database"]
        DB["myctx-db"]
        SCH["myctx-schema"]
    end
    subgraph ENGINES["Engines: no SQL"]
        CONN["myctx-connectors"]
        BLOBS["myctx-blobs"]
        KEYS["myctx-keys"]
        CFG["myctx-config"]
        AGE["myctx-age"]
    end
    subgraph SHARED["Shared"]
        API["myctx-console-api"]
        TYPES["myctx-types"]
    end

    CLI --> SRV
    SRV --> HTTP & MCP & SCH & CFG
    HTTP --> ING & FILES & REC & AUTH & API
    MCP --> ING & FILES & REC & AUTH
    ING --> FILES & REC & CONN
    FILES --> REC & BLOBS
    REC & AUTH --> DB
    SCH --> KEYS
    BLOBS & KEYS & CFG --> AGE
    WEB --> API
    API & DB & CONN & AGE --> TYPES

    classDef app fill:#fee2e2,stroke:#b91c1c,color:#111827
    classDef transport fill:#fef3c7,stroke:#b45309,color:#111827
    classDef service fill:#ede9fe,stroke:#6d28d9,color:#111827
    classDef database fill:#dbeafe,stroke:#1d4ed8,color:#111827
    classDef engine fill:#e0f2fe,stroke:#0369a1,color:#111827
    classDef shared fill:#dcfce7,stroke:#15803d,color:#111827
    class CLI,SRV,WEB app
    class HTTP,MCP transport
    class ING,FILES,REC,AUTH service
    class DB,SCH database
    class CONN,BLOBS,KEYS,CFG,AGE engine
    class API,TYPES shared
```

The arrows show the main dependencies. Every crate may use `myctx-types`. Services
may also use `myctx-db` and `myctx-keys`, and the commands may use services, the
database layer and engines directly. All other new edges need a change to this record.

Most crates exist already. Some get a name that says what they do:

| Now | Later | Owns |
| --- | --- | --- |
| `myctx-core` | `myctx-db` | Pools, typed transactions, row decoding, database errors |
| `myctx-database` | `myctx-schema` | Migrations, rules, the version check, the sealed database key |
| `myctx-store` | `myctx-records` | Documents, circles, sharing, approvals, search and embeddings |
| `myctx-oauth` | `myctx-auth` | People, sign-in, sessions, invites and assistants |
| `myctx-sources` | `myctx-ingest` and `myctx-connectors` | Sync and import, and the clients for other systems |
| `myctx-wire` | `myctx-console-api` | What the server and the console say to each other |
| Parts of `myctx` | `myctx-server` | Everything that a running server needs |
| Parts of `myctx-types` and `myctx-blobs` | `myctx-age` | `AgeRecipient` and `ParsedIdentities` |

### 2.2 One owner per topic

The files in [`rules/`](../../database/sql/rules/) and
[`tables/`](../../database/sql/tables/) already split the database into topics
([decision 0013](0013-sql-layout.md)). **Each topic belongs to one crate.** Only that
crate changes its tables or calls its functions that change something. A list with
one line per topic says which one. Everyone may read.

What a function changes inside PostgreSQL does not matter for this rule. For
example, `purge_trash` belongs to the topic trash, although it also deletes links.
Triggers, migrations, tests and the self-check at the start are exempt too. This
keeps the code in order. It is not a security boundary
([decision 0011](0011-database-boundary.md)).

All calls in the code were compared with this rule. Most that break it only need a function
of the owner to call. These have to move:

- **Assistants move to `myctx-auth`.** Sign-in registers them, and their settings
  are on the person. Today `myctx-store` changes those settings, and `myctx-oauth`
  registers the assistant.
- **Restoring a version of a file moves to `myctx-files`.** It is in `myctx-store`,
  which cannot use `myctx-files`.
- **Setup drafts move to the topic sources.** They are among the transfers, but only
  connectors use them.
- **`myctx-core` gives up its budgets and `add_blob`.** They go to `myctx-records` and
  `myctx-files`.

An owner command that touches several topics, such as merging two people, calls one
function of each owner with the same transaction. It has no SQL of its own.

### 2.3 Services open the transactions

A request calls one function of a service, and that function opens the transaction.
For example, reading an old version and logging that it was opened is one function of
`myctx-records`, for the console and for assistants.

- If a step needs another owner, the service passes its transaction on. The types
  `UserTx`, `RuntimeTx` and `OwnerTx` say whose rights it has.
- Nobody holds a transaction while waiting for a network
  ([decision 0018](0018-locking.md#22-slow-work)).
- The transports get neither pools nor stores for contents. They take `AuthUser`, the
  signed-in caller, from `myctx-auth` and pass it to the services. The type itself is in
  `myctx-db`. It can hold a secret, so it does not belong in `myctx-types`, which the
  browser gets too.

### 2.4 Settings and keys

- **`myctx-config` only reads and checks settings.** It knows no other crate except
  `myctx-types` and `myctx-age`. Each crate has its own small options type, and
  `myctx-server` and the commands fill it. The list of addresses that are not public
  moves to `myctx-types`, because sign-in and connectors need it.
- **`myctx-age` holds public and private `age` keys**, with the check of the file
  rights. Keys, stores and settings share this one parser. It also takes `bech32` out
  of the console.
- **`myctx-blobs` depends only on `myctx-types` and `myctx-age`.** All three can be
  published together.

### 2.5 Connectors

`myctx-connectors` has the protocols: IMAP, Paperless-ngx and Bitwarden with its
encryption, one-time codes and address matching. It has its own error type and knows
no database.

The plugin traits of [#356](https://github.com/ownrun/myctx/pull/356), their registry
and everything that saves something stay in `myctx-ingest`, because these traits take
the database pools.

### 2.6 The console and assistants

- **`myctx-console-api` defines each endpoint once:** method, path, request and
  response. The server registers its routes from it, and the console calls them with it.
- **MCP keeps its own types** in `myctx-mcp`. An assistant needs short answers, limits
  and `needs_approval`. A page needs other data.
- **Small values that both show**, such as a member of a document, are in
  `myctx-types`. Nobody copies them field by field.
- **`myctx-text` is a private part of the console.** It moves to a shared crate when
  the server needs to understand Markdown, not before.

### 2.7 The text belongs to the person

**myctx never keeps its own data in the text of a document.** The import of email does so
today: the console reads sender and date from the text, and the import reads the line
`Message-Keys`. Both become fields in the database.

Phase 2 of the plan in [#356](https://github.com/ownrun/myctx/pull/356) is the place for
this. The database then has to know the saved messages of every imported thread, also if
nobody follows it or the original messages are not kept. A list of the messages in a
document is made from these fields and never read back. Documents from before are
converted once.

### 2.8 Checks in CI

- **Layers:** a test reads `cargo metadata` and compares the normal dependencies with
  the allowed ones. [`deny.toml`](../../deny.toml) cannot do this alone, because it
  also counts dependencies of tests. It keeps its lists for `axum` and `sqlx`.
- **Owners:** a test compares the SQL in each crate with the list of topics.

## 3. Alternatives

- **Assign each table to a crate.** Many functions change tables of several topics, so
  the list of exceptions would grow with each new function.
- **Give `myctx-keys` its own parser for private keys.** Two parsers would each check
  the file rights and could come to accept different keys.
- **Let `myctx-config` fill the options of all crates.** It would depend on all of them.
- **Give `myctx-blobs` its own copies of the shared types.** Each change would be made
  twice and need a test that compares them, for a crate that nobody has published.
- **Move the fake S3 server to its own crate.** The unit tests of `myctx-blobs` use it,
  so both crates would need each other. Normal builds have no `axum` already.
- **Move the owner commands to their own crate.** Without their SQL, little more than
  arguments and the order of calls is left.
- **Split the embeddings from `myctx-records`.** Search needs both and shares their types.
- **Merge `myctx-http` into `myctx-server`.** Then each change of the console files
  would compile all routes again.
- **Share one API between the console and assistants.** They need different answers.

## 4. Order of work

Each step is useful alone. Renames come last, so that open branches keep working.

1. **Checks.** Add both tests with today's exceptions. Each later step removes some.
2. **`myctx-age`.** `myctx-keys` and `myctx-core` no longer need `myctx-blobs`.
3. **Connectors.** Split `myctx-sources`, then merge
   [#356](https://github.com/ownrun/myctx/pull/356). It is large, and the next steps
   change what it uses.
4. **Database tests.** Move the migration command and the login as owner out of
   `myctx`, so that these tests no longer compile the server.
5. **Owners.** Move the places above and the SQL of the owner commands. Merge
   [#248](https://github.com/ownrun/myctx/pull/248) before, because it changes the
   same commands.
6. **Transactions.** Move them from `myctx-http` and `myctx-mcp` to the services. This
   is the largest step and can go page by page and tool by tool.
7. **Settings.** Give each crate its options and make `myctx-config` a leaf.
8. **`myctx-server`, then the new names.**

Two changes need no step of their own. Endpoints move to the console API when somebody
changes them. The fields of emails come with phase 2 of the plugins.

With each step, update [`AGENTS.md`](../../AGENTS.md#layout),
[`deny.toml`](../../deny.toml), [`clippy.toml`](../../clippy.toml) and
[the architecture](../architecture.md).

## 5. Open questions

1. `AppError` mixes database errors, answers for people and HTTP cases. Does each
   service get its own error type, or do they share a small one for what the database
   refuses?
2. Should the HTTP client for embeddings become an engine once there is a second
   provider?
