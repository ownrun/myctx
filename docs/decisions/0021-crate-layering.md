# Split the crates by the question they answer

**Proposed.**

## 1. Context

The crates in [`Cargo.toml`](../../Cargo.toml) grew feature by feature. It is hard to
say where new code belongs:

- **Names do not help.** `myctx-core`, `myctx-store` and `myctx-database` all sound like
  the database. `myctx-files` does not own files. Since
  [decision 0019](0019-standalone-files.md) a file is a record like a document, and
  `myctx-store` lists, names and shares it. `myctx-files` only moves the bytes.
- **Rules have no home.** The owner commands change the tables of all other crates.
  `myctx-http` and `myctx-mcp` each decide what belongs in one transaction.
- **Crates know too much.** Everything that touches the database also compiles the S3
  client. The stores take the whole `Config` with all its secrets. The database tests
  compile the whole server.
- **The same thing is written twice.** The server and the console each have their own
  paths and some of their own request types. They can drift apart and still compile.

## 2. Decision

### 2.1 Four services, four questions

| Service | Question | Owns |
| --- | --- | --- |
| `myctx-auth` | **Who is calling?** | People, sign-in, sessions, invites, and which assistant it is |
| `myctx-records` | **What is there, and who may see it?** | Documents and files with their versions, links, circles, sharing, limits and approvals of assistants, search, trash, quotas |
| `myctx-contents` | **Where are the bytes?** | Uploads, downloads, stored contents, the text inside a file, cleaning up |
| `myctx-sources` | **What comes from other systems?** | Connections, their logins, live lists, import and sync |

Everything else either serves these four or shows them to somebody.

`myctx-sources` uses `myctx-contents` and `myctx-records`. `myctx-contents` uses
`myctx-records`. `myctx-records` and `myctx-auth` do not use any other service.

### 2.2 All crates

```mermaid
flowchart TB
    accTitle: Layers of the crates
    accDescr: The myctx program starts the server and has the owner commands. HTTP and MCP show the services to people and assistants. The four services own the topics of the database. Below them are the database layer and the engines, which know nothing about records. Shared types are at the bottom. The web console shares only the console API and the types with the server.

    subgraph PROGRAM["Program"]
        CLI["myctx"]
    end
    subgraph SHOW["Show it to somebody"]
        HTTP["myctx-http"]
        MCP["myctx-mcp"]
    end
    subgraph SERVICES["Services"]
        SRC["myctx-sources"] --> CON["myctx-contents"] --> REC["myctx-records"]
        AUTH["myctx-auth"]
    end
    subgraph DATABASE["Database"]
        DB["myctx-db"]
        SCH["myctx-schema"]
    end
    subgraph ENGINES["Engines"]
        CNN["myctx-connectors"]
        BLOBS["myctx-blobs"]
        KEYS["myctx-keys"]
        AGE["myctx-age"]
        CFG["myctx-config"]
    end
    subgraph SHARED["Shared with the browser"]
        API["myctx-console-api"] --> TYPES["myctx-types"]
    end
    subgraph BROWSER["Browser"]
        WEB["myctx-web"] --> UI["myctx-ui"] --> TEXT["myctx-text"]
    end

    PROGRAM --> SHOW --> SERVICES --> DATABASE --> ENGINES --> SHARED
    BROWSER --> SHARED

    classDef program fill:#fee2e2,stroke:#b91c1c,color:#111827
    classDef show fill:#fef3c7,stroke:#b45309,color:#111827
    classDef service fill:#ede9fe,stroke:#6d28d9,color:#111827
    classDef database fill:#dbeafe,stroke:#1d4ed8,color:#111827
    classDef engine fill:#e0f2fe,stroke:#0369a1,color:#111827
    classDef shared fill:#dcfce7,stroke:#15803d,color:#111827
    class CLI program
    class HTTP,MCP,WEB,UI,TEXT show
    class SRC,CON,REC,AUTH service
    class DB,SCH database
    class CNN,BLOBS,KEYS,AGE,CFG engine
    class API,TYPES shared
```

A crate may use the layers below its own, but not all of them. The last column says
what it must never know. That is the reason why it is a crate.

| Crate | Now | Its one job | Must never know |
| --- | --- | --- | --- |
| `myctx` | same | Start the server and its background jobs, run the owner commands | SQL of other topics |
| `myctx-http` | same | Turn HTTP requests into calls of services | SQL, transactions |
| `myctx-mcp` | same | Turn tool calls into calls of services, in words for assistants | SQL, transactions |
| `myctx-auth` | `myctx-oauth` | See 2.1 | Records |
| `myctx-records` | `myctx-store` | See 2.1 | Bytes, other systems |
| `myctx-contents` | `myctx-files` | See 2.1 | Who may see a record. It asks `myctx-records` |
| `myctx-sources` | same | See 2.1 | Protocols |
| `myctx-db` | `myctx-core` | Open a transaction with the rights of the caller, read rows | Any topic |
| `myctx-schema` | `myctx-database` | Create and upgrade the database | Any service |
| `myctx-connectors` | in `myctx-sources` | Speak the protocols of other systems and read emails | Our database |
| `myctx-blobs` | same | Keep encrypted bytes on a disk or in S3 | Whose bytes they are |
| `myctx-keys` | same | Encrypt sensitive texts and logins for the database | Where they are saved |
| `myctx-age` | in two crates | Say what a valid `age` key is, public or private | What it is used for |
| `myctx-config` | same | Read and check the settings | What they are used for |
| `myctx-console-api` | `myctx-wire` | Define what the console and the server say to each other | How either side works |
| `myctx-types` | same | Names, IDs and other values with a rule | Everything else |
| `myctx-web` | same | The pages of the console | |
| `myctx-ui` | in `myctx-web` | Buttons, dialogs, the editor | Endpoints and pages |
| `myctx-text` | same | Show Markdown and differences | The browser |

### 2.3 Where does it go?

| Change | Crate |
| --- | --- |
| Rename a file, go back to an earlier version, attach it to a document | `myctx-records`. No bytes move |
| Upload a new version of a file | `myctx-contents` stores the bytes, then `myctx-records` adds the version |
| Read the text of a PDF for search | `myctx-contents`. The search itself is in `myctx-records` |
| Recognize an assistant and remember its name | `myctx-auth` |
| Limit an assistant to three documents | `myctx-records` |
| Connect a calendar | The protocol in `myctx-connectors`, the rest in `myctx-sources` |
| Merge two people | A command in `myctx` that calls one function of each service |
| Choose the HTTP status of an error | `myctx-http` |

### 2.4 When to add a crate

Only for one of these reasons. Otherwise it is a module:

1. **It has to keep something out**, such as the database, the network or the browser.
2. **It answers a question of its own** and owns topics of the database.
3. **Another program uses it**, such as the browser.

Size alone is no reason, and neither is a feature. Circles, search and approvals stay
modules of `myctx-records`, because they work on the same records in the same
transaction.

### 2.5 One owner per topic

The files in [`rules/`](../../database/sql/rules/) and
[`tables/`](../../database/sql/tables/) split the database into topics
([decision 0013](0013-sql-layout.md)). **Each topic belongs to one service.** Only that
crate changes its tables or calls its functions that change something. A list with one
line per topic says which one. Everyone may read.

Three topic files mix two questions, so some functions move to another file:

| File | Moves | To the topic |
| --- | --- | --- |
| `08_files` | Versions, replacing a file, going back to a version | Records. Contents and pages stay |
| `09_agents` | What an assistant may reach | Approvals. Who it is stays |
| `15_transfers` | Drafts for the setup of a connection | Sources |

What a function changes inside PostgreSQL does not matter for this rule. For example,
emptying the trash also deletes links. Triggers, migrations, tests and the check at the
start are exempt. The rule keeps the code in order. It is not a security boundary
([decision 0011](0011-database-boundary.md)).

### 2.6 Rules for services

- **One request calls one function of a service, and that function opens the
  transaction.** If another service has to take part, it gets the same transaction. For
  example, reading a sensitive record and logging it is one function for the console and
  for assistants.
- **Nobody holds a transaction while waiting for a network**
  ([decision 0018](0018-locking.md#22-slow-work)).
- **One error type for all services.** It says what happened, with a code and a message.
  Today it also has HTTP cases such as `BadGateway`. Only `myctx-http` turns codes into
  statuses.
- **A crate takes its own section of the settings**, never the whole `Config`.
  `myctx-blobs` has its own options instead, because it must stay usable without myctx.
- **Services offer background jobs, and `myctx` runs them.**

### 2.7 The console

- **`myctx-console-api` defines each endpoint once:** method, path, request and
  response. The server registers its routes from it, and the console calls them with it.
- **MCP keeps its own types** in `myctx-mcp`. An assistant needs short answers and
  limits. A page needs other data. Small values that both show are in `myctx-types`.
- **The pages for documents and files share their parts for records**, such as sharing,
  deleting and attaching. Today the pages for files use parts of the pages for documents.

### 2.8 The text belongs to the person

**myctx never keeps its own data in the text of a document.** The import of email does so
today: the console reads sender and date from the text, and the import reads the line
`Message-Keys`. Both become fields in the database. Phase 2 of the plan in
[#356](https://github.com/ownrun/myctx/pull/356) is the place for this. The database then
has to know the saved messages of every imported thread, also if nobody follows it.
Documents from before are converted once.

### 2.9 Checks in CI

- **Layers:** a test reads `cargo metadata` and compares the normal dependencies with
  the allowed ones. [`deny.toml`](../../deny.toml) cannot do this alone, because it
  also counts dependencies of tests. It keeps its lists for `axum` and `sqlx`.
- **Owners:** a test compares the SQL in each crate with the list of topics.

## 3. Alternatives

- **One crate for all services.** Fewer borders, but nothing stops the import from
  changing the sharing of a record.
- **One crate per feature**, with its SQL, endpoints and tools. Features such as sharing,
  search and approvals all work on the same records, so these crates would need each other.
- **Keep files and documents in two services.** Sharing, versions and trash are the same
  for both, so each change would be made twice.
- **Put assistants completely into `myctx-auth`.** Their limits name records and circles,
  and changing them ends approvals.
- **Put `myctx-age` into `myctx-keys` or `myctx-blobs`.** Then the storage knows about
  records, or the database needs the S3 client.
- **Assign each table to a crate.** Many functions change tables of several topics, so
  the list of exceptions would grow with each new function.
- **Split `myctx` into a server and commands.** The API tests need both, so it would keep
  nothing out.
- **Split the pages of the console into crates.** They hardly use each other, so modules
  are enough for now.
- **Share one API between the console and assistants.** They need different answers.

## 4. Order of work

Each step is useful alone. New names come last, so that open branches keep working.

1. **Checks.** Add both tests with today's exceptions. Each later step removes some.
2. **`myctx-age`.** The database code no longer needs `myctx-blobs`.
3. **`myctx-connectors`.** Do this before
   [#356](https://github.com/ownrun/myctx/pull/356), so that its new connector starts in
   the right place. The plugin traits stay in `myctx-sources`, because they need the
   database.
4. **Migrations.** Move the command and the login as owner from `myctx` to the crate of
   the schema. Then the database tests no longer compile the server.
5. **Owners.** Move the functions of 2.5 and the SQL of the owner commands. Merge
   [#248](https://github.com/ownrun/myctx/pull/248) before, because it changes the same
   commands.
6. **Transactions and errors.** Move them out of `myctx-http` and `myctx-mcp`, page by
   page and tool by tool. This is the largest step.
7. **Settings.** Pass sections instead of the whole `Config`.
8. **`myctx-ui`, then the new names.**

Endpoints move to the console API when somebody changes them. The fields of emails come
with phase 2 of the plugins.

With each step, update [`AGENTS.md`](../../AGENTS.md#layout),
[`deny.toml`](../../deny.toml), [`clippy.toml`](../../clippy.toml) and
[the architecture](../architecture.md).

## 5. Open question

`myctx-records` calls an outside service for embeddings, although it should not know
other systems. The client is small and has one user. Should it move to
`myctx-connectors` now, or when a second one comes?
