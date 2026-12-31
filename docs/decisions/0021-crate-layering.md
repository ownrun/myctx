# Give each crate one question and one promise

**Accepted.** The top of each `lib.rs` has the question of the crate and what it never knows. [#390](https://github.com/ownrun/myctx/issues/390) has the work. [Decision 0022](0022-connected-accounts.md#replaced) changes parts of 2.2, 2.3, 2.4, 2.9 and 3. So far only its words are built.

## 1. Goal

People and coding agents change this code together. The structure has to help both, for
years. We judge it only by this:

1. **Find it.** For each change there is one obvious place.
2. **Stay inside.** Who works in a crate can only reach what it needs. The compiler says
   no to everything else.
3. **Check it.** A person can read one crate and know what it can and cannot do.
4. **See it.** A change of the structure is visible in the diff.

The amount of work, build times and the number of crates do not decide.

Before, this was hard. One crate answered three questions. The commands that bypass all access rules were
spread over two crates, and the settings with all secrets reached the web routes and the tools. The name of a topic
changed from layer to layer.

## 2. Decision

### 2.1 Seven layers

```mermaid
flowchart TB
    accTitle: Layers of the crates
    accDescr: Seven layers. The myctx program starts either the server or the owner commands. The server and the owner commands are separate. Both use one crate that reads the settings and turns them into options. The server uses one crate for its web addresses and one for MCP, which use the six services. The services use the database layer. Engines know neither the database nor the settings. Shared values are at the bottom. The web app runs in the browser. It calls the server over HTTP and shares only the types of layer 0 with the server.

    subgraph BR["In the browser: the web app"]
        WEB["myctx-console"] --> MD["myctx-markdown"]
    end
    subgraph P6["6 Program"]
        CLI["myctx"]
    end
    subgraph P5["5 Assembly: settings and secrets"]
        SRV["myctx-server"]
        ADM["myctx-admin<br>bypasses access rules"]
        CFG["myctx-config"]
    end
    subgraph P4["4 Surfaces"]
        ROU["myctx-web-server"]
        MCP["myctx-mcp"]
    end
    subgraph P3["3 Services"]
        PLG["myctx-connector-host"] --> TRA["myctx-transfers"] --> REC["myctx-records"] --> ACC["myctx-access"]
        SEA["myctx-search"] --> TRA
        IDN["myctx-identity"] --> ACC
    end
    subgraph P2["2 Database"]
        DB["myctx-transactions"]
        SCH["myctx-schema"]
    end
    subgraph P1["1 Engines: no database, no settings"]
        PIM["myctx-connector-imap"] --> EML["myctx-email"]
        PIM & PPA["myctx-connector-paperless"] & PBW["myctx-connector-bitwarden"] --> PAPI["myctx-connector-api"]
        BLOBS["myctx-blobs"] --> S3["myctx-s3"] & DIR["myctx-pinned-dir"]
        BLOBS --> FILEENC["myctx-file-encryption"] --> AGE["myctx-age-keys"]
        BLOBS --> AGE
        SEAL["myctx-sealing"] --> AGE
        PIM & PPA & PBW & PAPI --> GUARD["myctx-net-guard"]
        CALLER["myctx-caller"]
    end
    subgraph P0["0 Shared with the browser"]
        API["myctx-console-api"] --> TYPES["myctx-types"] --> SECRET["myctx-secret"]
        TYPES --> HID["myctx-hidden-text"]
    end

    CLI --> SRV & ADM
    SRV --> P4
    SRV & ADM --> CFG
    P4 --> P3
    P3 --> DB
    P3 --> P1
    ADM --> SCH
    SCH --> SEAL
    P2 --> CALLER
    P1 --> TYPES
    WEB -. "HTTP" .-> ROU
    WEB --> API
    MD --> HID
    ROU --> API

    classDef program fill:#f3f4f6,stroke:#4b5563,color:#111827
    classDef assembly fill:#ffedd5,stroke:#c2410c,color:#111827
    classDef danger fill:#fee2e2,stroke:#b91c1c,color:#111827
    classDef surface fill:#fef3c7,stroke:#b45309,color:#111827
    classDef service fill:#ede9fe,stroke:#6d28d9,color:#111827
    classDef database fill:#dbeafe,stroke:#1d4ed8,color:#111827
    classDef engine fill:#e0f2fe,stroke:#0369a1,color:#111827
    classDef shared fill:#dcfce7,stroke:#15803d,color:#111827
    class CLI program
    class SRV,CFG assembly
    class ADM danger
    class ROU,MCP,WEB,MD surface
    class PLG,TRA,REC,ACC,SEA,IDN service
    class DB,SCH database
    class PIM,PPA,PBW,PAPI,EML,BLOBS,S3,DIR,FILEENC,AGE,SEAL,GUARD,CALLER engine
    class API,TYPES,SECRET,HID shared
```

A crate may only use layers below its own. In the same layer it may only follow the arrows, also over
several steps. The arrows between layers show the main path.
The web app is a program of its own. It shares only layer 0 with the server
and talks to it over HTTP. The server contains its finished files and sends them to the browser.

### 2.2 One question for each crate

The first line of each `lib.rs` or `main.rs` is the question. For example, `myctx-access` answers "Which people and
assistants get access, and who decided it?", and never knows what a record says.

`myctx` itself only reads the command line and calls `myctx-server` or `myctx-admin`.

Some pairs are easy to confuse:

| Pair | First | Second |
| --- | --- | --- |
| `myctx-console-api` and `myctx-web-server` | The form: paths, requests and answers as plain types. Both the browser and the server use it | The work: checks the session, calls a service, answers. Also serves sign-in and file links, which are not part of the console. Only the server has it |
| `myctx-web-server` and `myctx-mcp` | Every web address with its limits. For `/mcp` it also checks the token and which websites may call it | What assistants can do there: the tools and their instructions |
| `myctx-web-server` and `myctx-server` | What the server answers | Reads the settings, creates the services and starts everything. It adds no address and no limit |
| `myctx-connector-imap` and `myctx-connector-host` | Everything special to IMAP. It gets one login, talks to the mailbox and returns messages | The same for every system: keeps the logins, runs the sync, creates the records |
| `myctx-connector-api` and `myctx-connector-host` | What a connector must be able to do, as a trait. Each connector uses it | Has the connections and calls the connectors through that trait. It does not use the crates of the connectors |
| `myctx-connector-host` and `myctx-transfers` | Data between myctx and another system | Files between myctx and a person or an assistant. A connector also saves its files with it |
| `myctx-connector-imap` and `myctx-email` | Gets the bytes of a message | Reads these bytes |
| `myctx-transfers` and `myctx-records` | An upload while it runs: its parts, its link, who has it open | The file once it exists: name, space, versions |
| `myctx-transfers` and `myctx-blobs` | Knows which upload or file of which person the bytes are | Encrypts and stores bytes |
| `myctx-blobs` and `myctx-file-encryption` | Keeps files and their keys on a disk or in S3 | What the bytes of an encrypted file and a key file mean. It uses neither files nor the network |
| `myctx-file-encryption` and `myctx-sealing` | Encrypts whole files, in chunks, so that a part can be read | Encrypts single values in the database, such as a password |
| `myctx-blobs` and `myctx-pinned-dir` | Which folders and files a store has | Saves a file in a folder, so that it is complete or not there, and never follows a link in it |
| `myctx-blobs` and `myctx-s3` | What is in a store, and where: files, keys, uploads | Requests to S3 and their answers, also for an object that is sent in parts. It never knows what an object is for |

`myctx-mcp` does not use `myctx-console-api`. Its tools have schemas of their own, written for
assistants.

### 2.3 What a person can check

Each promise needs only the crates in the last column, not the whole code.

| Promise | Why it holds | Read |
| --- | --- | --- |
| The server never works as the owner of the database | Only `myctx-admin` can, and `myctx-server` cannot use that crate | `myctx-admin`, `myctx-transactions` |
| All that shares a record or moves it to another space is in one place | Only one service does it. PostgreSQL decides what that allows | `myctx-access`, `database/sql/rules/` |
| All that takes a record out of sight or brings it back is in one place | Only one service archives, deletes and restores. PostgreSQL decides who sees it then | `myctx-records`, `database/sql/rules/` |
| The server makes a change for an assistant with the rights of the person only if the person allowed that change | One private function has these rights. It is alone in its file, and it always undoes what it tries. The click of the person makes the change, in the transaction that answers the request. PostgreSQL lets only the console answer. A file that makes a `Caller` needs an exception from Clippy, and a test refuses one that covers more than one function or statement | `changes/attempt.rs` in `myctx-records`, `context.answer_request` in `10_approvals.sql`, a search for `clippy::disallowed_methods` |
| Routes and tools cannot open a transaction | They cannot use `myctx-transactions`. They only know `myctx-caller` and the services | `deny.toml` |
| An address that a person enters cannot reach our own network | Connectors open every connection through one crate | `myctx-net-guard` |
| All tools for assistants are in one place | One crate, without SQL | `myctx-mcp` |
| Routes and tools cannot open a stored file without a check of who asks | They have no access to the file stores. They save new bytes and get files through one service, which asks PostgreSQL first | `myctx-transfers`, `database/sql/rules/` |
| The code for documents cannot touch stored bytes | It has no access to the file store | `myctx-records` |
| A file link does only what it was made for | All that works with a file link, also without sign-in, is in one crate | `myctx-transfers` |
| A web address or a tool cannot use a key | Only services get the opened keys. The server hands them out at the start | `myctx-sealing`, `deny.toml` |
| A connector sees neither our records nor another login | It has no way to the database. It gets one login for one call | The crate of that connector |
| Text from others cannot run code in the console | One crate turns it into plain parts and drops unsafe links. The console never inserts HTML | `myctx-markdown` |
| A text that somebody saves shows a person the same as an assistant reads | The shared types refuse the rest, and an import marks it | `myctx-hidden-text`, `myctx-types` |
| Reading a strange email cannot load anything from the network | The parser has neither network nor database | `myctx-email` |
| Nobody gets a byte of an encrypted file that was not checked | One crate encrypts files and opens them. It checks each part before it gives it out, and uses neither the network nor files | `myctx-file-encryption` |
| No crate sees the secrets of another one | Each gets only its own options | `myctx-config`, `myctx-server` |

The compiler cannot stop a crate from using the network or files through the standard library.
Clippy refuses its direct use in the crates that promise to use neither: each links to
[one list](../../no-network-or-files.clippy.toml). In the same way, Clippy refuses that a connector opens a
connection without `myctx-net-guard`: each connector links to [another list](../../guarded-network.clippy.toml).

PostgreSQL stays the security boundary ([decision 0011](0011-database-boundary.md)). These
borders make mistakes hard to write and easy to see.

### 2.4 The type says whose rights apply

There is no plain database transaction in the services. Each function shows in its
signature with whose rights it runs:

| Type | Rights | Who can create it |
| --- | --- | --- |
| `UserTx` | One person or assistant. The access rules apply | Services |
| `SystemTx` | The server without a person. The database allows it only sign-in, links, uploads and the queues of background work | Services |
| `OwnerTx` | The owner. The access rules do not apply | Only `myctx-admin` |

- **A single statement without a person** runs through `DbPools::system`. The database allows it the
  same as a `SystemTx`. The code gets no pool there, so it cannot begin a transaction without a type.
- **Few places create a `Caller`:** `myctx-identity` after a sign-in, `myctx-transfers` for a file link,
  one module of `myctx-records` to try what an assistant asks for and undo it before it asks the person,
  the command of an administrator that connects a system for a person, and the jobs of the server,
  marked as background work. Clippy refuses it anywhere else. Each place has
  an exception with its reason.
- **A surface opens no transaction.** What must happen together is one function of one
  service. A request may call several services one after the other.
- **Another service takes part with a borrowed `UserTx`.** For example, `myctx-transfers`
  stores an upload, and `myctx-records` adds the version in the same transaction.
- **A click is one transaction too.** The module `changes` in `myctx-records` lets `myctx-access` mark the
  request as answered, and makes the change. It is not in `myctx-access`, because the change can delete a record,
  and `myctx-access` may not use `myctx-records`. Who can open a record before and after it, `myctx-access` says.
  So `myctx-records` makes and shows every change that an assistant asks for, also of circles and of what the
  assistant may do. The code that changes these stays in `myctx-access`.
- **Nobody waits for a network while holding one**
  ([decision 0018](0018-locking.md#22-slow-work)).

### 2.5 One name for a topic, everywhere

A feature still goes through several layers. So each topic has the same name in all of them,
and nobody has to search:

| Topic | SQL files | Modules in `myctx-web-server`, `myctx-mcp` and the console |
| --- | --- | --- |
| `auth` | `02_users` | `auth` |
| `access` | `01_access`, `03_circles`, `05_sharing`, `09_agents`, `10_approvals` | `access` |
| `records` | `04_records`, `06_links`, `07_history`, `08_files`, `13_quotas`, `16_trash` | `records` |
| `transfers` | `15_transfers` | `transfers` |
| `search` | `11_search`, `12_embeddings` | `search` |
| `connected_accounts` | `14_connected_accounts` | `connected_accounts` |

**Each topic has one owner.** Only that service changes its tables or calls its functions
that change something. No tool checks this, so look at it in a review. Everyone may read. Only `myctx-admin` may change all of them, because
its commands work across topics. It also owns `17_keys`. There are two exceptions: `myctx-access`
changes the space of a record, because this changes who can see it, and `myctx-schema` prepares
the key and the search in the transaction of an upgrade. Questions, requests and answers
belong to `access`, although `myctx-records` makes the change.

### 2.6 Known tools check the borders

- **`deny.toml` lists who may use** the database, the file stores, the keys, the settings and the commands of the owner, and
  crates from others such as `sqlx` and `axum`. A new user changes this file, so a person sees it in the diff.
  It does not count what only tests use.
- **Clippy** refuses to make a `Caller`, and the network and files where a crate promises to use neither.
- **One test of ours** (`domain/myctx-types/tests/crates.rs`) has what these tools cannot check: no Cargo features, a guarded
  network for each connector, no service that hands out the database, and no exception for Clippy that covers too much.
- **A review looks at the rest:** the layers, the question of a crate, and who changes which tables.

### 2.7 Settings, errors and tests

- **Only `myctx-server` and `myctx-admin` use the settings of `myctx-config`.** They give each
  crate a small options type of its own. A service never sees the secrets of another one.
  Both need the stores and the embedding models, so `myctx-config` makes the options of these. All
  others are made in the program that needs them.
- **Engines have their own errors. Services share one type** in `myctx-caller` that says
  what happened, with a code. Only `myctx-web-server` and `myctx-mcp` decide how to answer.
- **Each layer has its own tests**, which do not build the layers above. The helpers of the
  database tests need only `myctx-schema`. The tests of the console with a fake server are in
  `myctx-console-tests` and need no server. Helpers move to crates for tests, so no crate of
  ours has Cargo features.

### 2.8 The text belongs to the person

**myctx never keeps its own data in the text of a document.** Before, the import of
email did so: the console read sender and date from the text, and the import read the line
`Message-Keys`. Both are now fields in the database. Documents from before were converted once,
as far as their import key, text and files still show it. Their text and versions stay as they are.

**The server itself remembers what it imported:** which mails, Paperless documents and files belong to
which record.

- Only an import changes this. Editing the text, removing the import key or detaching a file does not,
  so the next import adds no copy, unlike in [decision 0008](0008-document-keys.md).
- It covers single mails and Paperless documents too, and whole conversations, also if nobody follows them.
- A file remembers the mail or scan that it came from, also when it is on no document any more.
- The server can look it up without opening a text, because the texts of sensitive records are encrypted.
- It remembers a mail by its import key, which belongs to one connection, and not by its Message-ID. Both can
  be computed again from the mail, so a mailbox that is connected again can still be matched later without a
  second ID in the database.

The table is `context.record_imports`. Who may read the text of a record may read its rows. Anybody else only
hears whether a mail that they name is in a record that they can find. The sender of a mail is a text of the
record: if the record is sensitive, PostgreSQL has it only encrypted.

Then the import key and the attached files are ordinary data, and
[decision 0020](0020-console-and-assistant-actions.md) needs no special rule for changing them.

<a name="29-plugins"></a>

### 2.9 Connectors

**A connector knows one kind of system,** such as mailboxes, and **a connected account** is one mailbox or server that a person connected.
Both were called sources before, and then plugins. A source only gives. A connector can also send something to the
other system, or show a password from it without saving it. [Decision 0020](0020-console-and-assistant-actions.md#connected-accounts)
says what assistants may do with connected accounts.

- **Each system is one crate**, such as `myctx-connector-imap`. It holds all that is special to it:
  the protocol, the checks of its settings, and how a message becomes a document.
- **What a person enters for a system is one type in `myctx-types`:** its settings and its login. So the console, the
  server and the connector cannot disagree about them.
- **`myctx-connector-host` does the rest once, for all of them.** It keeps the connections and their
  logins, decides when to sync, checks for duplicates and creates the records. It cannot use the
  crate of a system, only `myctx-connector-api`. So the compiler refuses special cases there.
- **A connector saves nothing itself.** It returns what has to be kept, such as the list of a password manager, and
  `myctx-connector-host` saves it encrypted without knowing what is inside.
- **`myctx-server` has the list of connectors** and hands it to `myctx-connector-host`.

For example, a message with a PDF arrives in Mom's mailbox:

| Step | Crate |
| --- | --- |
| Take Mom's login and ask for new messages | `myctx-connector-host` |
| Sign in to the mailbox and fetch the message | `myctx-connector-imap` |
| Read subject, text and attachments | `myctx-email` |
| Return them as a draft of a document with a file | `myctx-connector-imap` |
| See that it is new and choose Mom's space | `myctx-connector-host` |
| Save the bytes of the PDF | `myctx-transfers` |
| Create the document and the file | `myctx-records` |

**Names and rights:**

- **The names are used everywhere:** in the crates, the modules, the SQL files, the tables, the
  settings, the console and the tools.
- **Sending needs a permission of its own.** The first connectors change nothing in the other system, and
  who turned on "Use connected accounts" for an assistant only agreed to search and import. The first connector that
  sends decides how a person allows it, and when they have to confirm.
- **Records never call a connector.** If a change of a record has to go out, `myctx-connector-host` looks for
  it, as search does for its index. So the arrows stay as they are, although data goes both ways.

### 2.10 What each crate offers

A small public API shows that a border is right. Everything else is private. For example,
`myctx-mcp` mainly offers its router, and `myctx-caller` says who asks and what went wrong.

**A service has two kinds of functions.** Those for the surfaces take a `Caller` and open their own
transaction. Only a sign-in and a file link start without one, because they find out who calls.
Those for other services take a `UserTx`. A surface cannot create one, so it cannot call them.

**A surface holds one value for each service**, such as `Records`, and passes it to the functions of that
service. The connection to the database is a private field of it. Rust lets anybody call the methods of a value
that they hold, also without a dependency on its crate, so a private field is what stops a surface. A test
refuses a service with a public field or function that hands the connection out.

## 3. Where does it go?

| Change | Crate |
| --- | --- |
| Rename a file, go back to an earlier version | `myctx-records`. No bytes move |
| Upload a new version | `myctx-transfers` stores the bytes, `myctx-records` adds the version |
| Limit an assistant to three documents | `myctx-access` |
| Read the text of a PDF for search | `myctx-search` reads it, `myctx-records` keeps it |
| Connect a calendar | A new crate `myctx-connector-calendar`, one line in `myctx-server`, its kind, settings and login in `myctx-types`, its kind in SQL, and its form in the console |
| Show one password from Bitwarden | The protocol in `myctx-connector-bitwarden`, the steps in `myctx-connector-host`, the request in `myctx-access`, what the person reads and allows in `changes` of `myctx-records` |
| Let an assistant ask for one more change with a click | `changes` in `myctx-records` tries it and makes it. `myctx-access` keeps the question and the answer, and says who can do more or less then |
| Merge two people, clean up old files | `myctx-admin` |
| Give assistants a new tool | `myctx-mcp`, and one function of a service |
| Change a limit in the settings | `myctx-config`, and the options of one crate |

**A new crate needs a new question and a new promise.** Otherwise it is a module.

## 4. Alternatives

- **One crate for the server, with modules.** We tried it, and it builds. But then every
  function can reach the keys, the secrets and the owner rights. A person has to trust a
  test instead of the compiler, and a new dependency between two parts is one more `use`.
- **One crate per topic with its HTTP handlers and tools.** Then no single crate shows what
  an assistant or a browser can do. The same names in all layers help to find things as well.
- **A file of our own with the plan,** `crates.toml`, and a test that compares it with the code. We had this and removed
  it. It also checked the layers and who changes which tables. But it was a format that only we know, it repeated what
  `Cargo.toml` and `lib.rs` say, and its test had to read our SQL and Rust as text.
- **Keep the crates from before.** Nobody could say in one sentence what `myctx-core`, `myctx-store` or
  `myctx-files` promised.
- **Uploads as a part of `myctx-records`**, because a file is a record. But an upload runs for
  hours over many requests, talks to the file store, and also works through a link without
  sign-in. Then a change of a document could break any of that.
- **Owner commands in the crate of their topic.** Then each service has code that bypasses
  the access rules.
- **Requests as a part of `myctx-access`**, which calls the other services through a trait. Then nobody
  sees in its dependencies that access can change records.
- **Requests as a crate.** We had this and removed it. It also said who can open a record, so it answered
  the question of `myctx-access` a second time.
- **The name connector only for the crates**, such as `myctx-connector-imap`. Contributors would have two words for
  one topic. [Decision 0022](0022-connected-accounts.md#alternatives) uses it everywhere instead of plugin.
- **One crate for all protocols and one for all connectors.** Then each system has code in both, and
  every connector can reach the others.
- **The widgets of the console as a crate.** We had this and removed it in
  [#185](https://github.com/ownrun/myctx/pull/185), because the compiler could not find unused
  code. They stay a module that knows neither the API nor the pages.
