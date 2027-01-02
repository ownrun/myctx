# Give each crate one question and one promise

**Accepted.** The top of each `lib.rs` has the question of the crate and what it never knows. [Decision 0022](0022-connected-accounts.md#replaced) changes parts of 2.2, 2.3, 2.4, 2.9 and 3. See [what is built](0022-connected-accounts.md#building).

**Changed on 2026-12-31:** each outside system, such as PostgreSQL or the file store, has one crate, and only this crate talks to it. Before, each topic had a crate with queries of its own.

**Changed on 2027-01-01:** what only a mailbox can do is no longer a trait. `myctx-connector-host` calls `myctx-connector-imap` for it. [2.9](#traits) says why.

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
    accDescr: Seven layers. The myctx program starts either the server or the owner commands. The server and the owner commands are separate. Both use one crate that reads the settings and turns them into options. The server uses one crate for its web addresses and one for MCP. These use the database crate directly, or one of four workflows that connect outside systems. Below the workflows, each outside system has one crate. Below these are crates without network, files or database. Shared values are at the bottom. The web app runs in the browser. It calls the server over HTTP and shares only the types of layer 0 with the server.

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
    subgraph P3["3 Workflows: connect outside systems"]
        PLG["myctx-connector-host"] --> TRA["myctx-transfers"]
        SEA["myctx-search"]
        IDN["myctx-identity"]
    end
    subgraph P2["2 Outside systems: one crate each"]
        DB["myctx-database"]
        SCH["myctx-schema<br>upgrades as the owner"]
        BLOBS["myctx-blobs"] --> S3["myctx-s3"] & DIR["myctx-pinned-dir"]
        EMB["myctx-embeddings"]
        OIDC["myctx-oidc"] --> GUARD
        PIM["myctx-connector-imap"] & PPA["myctx-connector-paperless"] & PBW["myctx-connector-bitwarden"] --> PAPI["myctx-connector-api"]
        PIM & PPA & PBW & PAPI --> GUARD["myctx-net-guard"]
    end
    subgraph P1["1 No network, no files, no database"]
        FILEENC["myctx-file-encryption"] --> AGE["myctx-age-keys"]
        SEAL["myctx-sealing"] --> AGE
        EML["myctx-email"]
    end
    subgraph P0["0 Shared with the browser"]
        API["myctx-console-api"] --> TYPES["myctx-types"] --> SECRET["myctx-secret"]
        TYPES --> HID["myctx-hidden-text"]
    end

    CLI --> SRV & ADM
    SRV --> P4
    SRV & ADM --> CFG
    P4 --> P3
    P4 --> DB
    P3 --> P2
    ADM --> P2
    P2 --> P1
    P1 --> TYPES
    WEB -. "HTTP" .-> ROU
    WEB --> API
    MD --> HID
    ROU --> API

    classDef program fill:#f3f4f6,stroke:#4b5563,color:#111827
    classDef assembly fill:#ffedd5,stroke:#c2410c,color:#111827
    classDef danger fill:#fee2e2,stroke:#b91c1c,color:#111827
    classDef surface fill:#fef3c7,stroke:#b45309,color:#111827
    classDef workflow fill:#ede9fe,stroke:#6d28d9,color:#111827
    classDef system fill:#dbeafe,stroke:#1d4ed8,color:#111827
    classDef pure fill:#e0f2fe,stroke:#0369a1,color:#111827
    classDef shared fill:#dcfce7,stroke:#15803d,color:#111827
    class CLI program
    class SRV,CFG assembly
    class ADM danger
    class ROU,MCP,WEB,MD surface
    class PLG,TRA,SEA,IDN workflow
    class DB,SCH,BLOBS,S3,DIR,EMB,OIDC,PIM,PPA,PBW,PAPI,GUARD system
    class EML,FILEENC,AGE,SEAL pure
    class API,TYPES,SECRET,HID shared
```

A crate may only use layers below its own. In the same layer it may only follow the arrows, also over
several steps. The arrows between layers show the main path.
Crates used only for tests are outside these layers.
The web app is a program of its own. It shares only layer 0 with the server
and talks to it over HTTP. The server contains its finished files and sends them to the browser.

**So a person can see for each crate what it talks to:**

| Outside system | Its only crate |
| --- | --- |
| PostgreSQL, for the server | `myctx-database`. The server login also runs the start checks in `myctx-schema` and the manual clean-up in `myctx-admin`. [Decision 0026](0026-clean-up-in-the-worker.md#database-addresses) lists which commands need the owner login |
| The disk and S3, for files that people store | `myctx-blobs`, with `myctx-s3` and `myctx-pinned-dir` |
| The provider of embeddings | `myctx-embeddings` |
| A mailbox, Paperless or a password manager | The connector of that system |
| The sign-in provider | `myctx-oidc` |

- **A workflow** does work that needs two of these systems, such as an upload, and says in which order. It has no
  query, no HTTP client and no file of its own.
- **What needs only the database and has a `Caller` has no workflow.** `myctx-web-server` and `myctx-mcp` call
  `myctx-database` directly. A sign-in or a file link starts without a `Caller`, so it goes through its workflow.
- **`myctx-config` and `myctx-admin`** also read the settings and the files that an administrator names.

### 2.2 One question for each crate

The first line of each `lib.rs` or `main.rs` is the question. For example, `myctx-embeddings` answers "Which
vectors does the model give for these texts?", and never knows whose texts they are.

`myctx` itself only reads the command line and calls `myctx-server` or `myctx-admin`.

Some pairs are easy to confuse:

| Pair | First | Second |
| --- | --- | --- |
| `myctx-console-api` and `myctx-web-server` | The form: paths, requests and answers as plain types. Both the browser and the server use it | The work: checks the session, calls the database or a workflow, answers. Also serves sign-in and file links, which are not part of the console. Only the server has it |
| `myctx-web-server` and `myctx-mcp` | Every web address. For `/mcp` it checks the token, sets the CORS rules and limits the time and number of simultaneous requests | The tools and their instructions. It configures `rmcp` to check the host, origin and size of the request body |
| `myctx-web-server` and `myctx-server` | What the server answers | Reads the settings, connects everything and starts it. It adds no address and no limit |
| `myctx-connector-imap` and `myctx-connector-host` | Everything special to IMAP. It gets one login, talks to the mailbox and returns messages | The same for every system: runs the sync, and sees what is new |
| `myctx-connector-api` and `myctx-connector-host` | What systems share, as traits. Each connector uses it | Chooses the connection and calls the connectors through these traits. Only for what a mailbox alone can do, it calls `myctx-connector-imap` |
| `myctx-connector-host` and `myctx-transfers` | Data between myctx and another system | Files between myctx and a person or an assistant. A connector also saves its files with it |
| `myctx-connector-imap` and `myctx-email` | Gets the bytes of a message | Reads these bytes |
| `myctx-transfers` and `myctx-database` | The steps of an upload: what the file store and the database do, in which order, and what happens if one of them fails | What is saved about it, who may do it, and the file once it exists: name, space, versions |
| `myctx-database` and `myctx-schema` | What the server reads and changes at work, with the rights of a person or the few rights of the server | Which tables and access rules there are, and how an upgrade changes them, with the rights of the owner. The server only asks it at the start if the version and the rights are right, and lets it open the data key, on a connection that ends with it |
| `myctx-search` and `myctx-embeddings` | When a search also goes by meaning, and how a text is cut and when it is sent. `myctx-database` says which texts get vectors | Asks the provider for the vectors of these texts |
| `myctx-identity` and `myctx-oidc` | Which person here signed in, what they may do, and how long their session lasts | Asks the provider, and checks that it signed a token and for whom |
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
| The server never works as the owner of the database | It has only the login of the server, and its start check refuses another one. `myctx-server` cannot use `myctx-admin`, and calls nothing in `myctx-schema` that changes the database | `myctx-server`, `deny.toml` |
| All that shares a record or moves it to another space is in one place | Only one module does it, and a review looks at that. PostgreSQL decides what it allows | `access` in `myctx-database`, `crates/myctx-schema/sql/rules/` |
| One module archives records, puts them in the trash and restores them | PostgreSQL decides who sees them. Only the [clean-up](0026-clean-up-in-the-worker.md#42-what-postgresql-and-the-worker-do) removes overdue records and versions for good | `records` and `maintenance` in `myctx-database`, `16_trash.sql`, `18_maintenance.sql` |
| The server makes a change for an assistant with the rights of the person only if the person allowed that change | One private function has these rights. It is alone in its file, and it always undoes what it tries. The click of the person makes the change, in the transaction that answers the request. PostgreSQL lets only the console answer. A file that makes a `Caller` needs an exception from Clippy, and a test refuses one that covers more than one function or statement | `changes/attempt.rs` in `myctx-database`, `context.answer_request` in `10_approvals.sql`, a search for `clippy::disallowed_methods` |
| All queries that answer a request are in one place | No other crate that does this can use `sqlx`. At the start, `myctx-schema` also checks the version and the rights, and opens the data key | `myctx-database`, `deny.toml` |
| Routes, tools and workflows cannot open a transaction | The types for it are private, and each public function does one complete thing | `myctx-database` |
| No request or job waits for another system inside a database transaction | No transaction leaves the crate. Only `sqlx` opens connections there. `deny.toml` restricts direct use of `reqwest` and the file stores. The [crate tests](#26-known-tools-check-the-borders) check direct connector dependencies and look for socket type names | `myctx-database`, `deny.toml`, `crates/myctx-types/tests/crates.rs` |
| An address that a person enters cannot reach our own network | Connectors open every connection through one crate | `myctx-net-guard` |
| Texts go to an embedding provider in one place | Only one crate talks to it, and of the workflows only `myctx-search` may use that crate. Its errors have no text, answer or token | `myctx-embeddings`, `myctx-search`, `deny.toml` |
| Only a token that the provider signed for this server counts | One crate checks the signature, the issuer and for whom each token was made. It gives out what a token says only after that | `myctx-oidc` |
| All tools for assistants are in one place | One crate, without SQL | `myctx-mcp` |
| Routes and tools cannot open a stored file without a check of who asks | They have no access to the file stores. They save new bytes and get files through one workflow, which asks PostgreSQL first. Only a workflow can tell the database which bytes a file has | `myctx-transfers`, `crates/myctx-schema/sql/rules/` |
| The code for documents cannot touch stored bytes | It has no access to the file store | `myctx-database` |
| A file link does only what it was made for | All that works with a file link, also without sign-in, is in one workflow and one module | `myctx-transfers`, `transfers` in `myctx-database` |
| A web address or a tool cannot use a key | The server gives the data key to the database and the workflows for file transfers and connected accounts. Only the file stores get the file keys. None of these hands a key to a route or tool | `myctx-database`, `myctx-transfers`, `myctx-connector-host`, `myctx-blobs`, `deny.toml` |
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
That list also refuses files, other programs, variables of the environment and Unix sockets.

PostgreSQL stays the security boundary ([decision 0011](0011-database-boundary.md)). These
borders make mistakes hard to write and easy to see.

### 2.4 The type says whose rights apply

Each function of `myctx-database` shows in its signature with whose rights it runs. Inside, each transaction has a type:

| Type | Rights | Who can use it |
| --- | --- | --- |
| `UserTx` | One person or assistant. The access rules apply | `myctx-database` |
| `SystemTx` | The server without a person. The database allows sign-in, links, uploads, the queues of background work and clean-up | `myctx-database` |
| `OwnerTx` | The owner. The access rules do not apply | Only `myctx-admin` |

- **No transaction leaves `myctx-database`.** What must happen together is one function there. For example,
  publishing an upload adds the version and notes at the upload which one it is, in one transaction. A request may call
  several functions one after the other.
- **So nobody can wait for a network while holding one**
  ([decision 0018](0018-locking.md#22-slow-work)).
- **A function for a person takes a `Caller`,** which says who asks. Some need the rights of the server inside, such as
  the list of sign-ins of a person. Such a function checks itself that it acts only for this person, and says so.
- **Web addresses and tools hold a `Database`.** Its functions check everything themselves. Workflows can call them too.
  `myctx-server` gives `DbPools` only to workflows and jobs because its functions trust who calls them.
  They work without a person, save a file by the checksum of its stored bytes, or return the opened login of a
  connected account. The last two take the `Caller` too.
  With the checksum alone, a tool could take the file of somebody else.
- **The worker gets `Maintenance` from `DbPools`** for clean-up. In `myctx-admin`, commands for clean-up, file moves
  and backups make a `Maintenance` from a pool with [the login they need](0026-clean-up-in-the-worker.md#database-addresses).
- **Few places create a `Caller`:** `myctx-identity` after a sign-in, `myctx-transfers` for a file link,
  one module of `myctx-database` to try what an assistant asks for and undo it before it asks the person,
  the command of an administrator that connects a system for a person, and the jobs of the server,
  marked as background work. Clippy refuses it anywhere else. Each place has
  an exception with its reason.
- **A decision inside a transaction is a plain function** without `.await`. If only a workflow knows the rule, it
  passes this function in. For [maintenance](0026-clean-up-in-the-worker.md#51-one-claim-per-database), the caller
  gives `maintenance` a future to run under a claim. It runs outside the transaction that took the claim.
- **A click is one transaction too.** The module `changes` marks the request as answered and makes the change. It also
  shows the person what would change. The module `access` keeps the question and the answer, and says who can open a
  record before and after it.

### 2.5 One name for a topic, everywhere

A feature still goes through several layers. So each topic has the same name in all of them,
and nobody has to search:

| Topic | SQL files | Modules in `myctx-database`, `myctx-web-server`, `myctx-mcp` and the console |
| --- | --- | --- |
| `auth` | `02_users` | `auth` |
| `access` | `01_access`, `03_circles`, `05_sharing`, `09_agents`, `10_approvals` | `access` |
| `records` | `04_records`, `06_links`, `07_history`, `08_files`, `13_quotas`, `16_trash` | `records` |
| `transfers` | `15_transfers` | `transfers` |
| `search` | `11_search`, `12_embeddings` | `search` |
| `connected_accounts` | `14_connected_accounts` | `connected_accounts` |
| `maintenance` | `18_maintenance` | `maintenance` in `myctx-database` only |

**Each topic has one module in `myctx-database`.** Only this module changes its tables or calls the functions in SQL
that change something. All modules may read. No tool checks this, so look at it in a review.

**The modules have an order, and each uses only those before it:** `auth`, `access`, `records`, `transfers`,
`connected_accounts`, `changes`, `search`, `maintenance`. `changes` has no tables. It makes what an assistant asked for with the
functions of those before it. The compiler does not check the order inside a crate, so a test does.
Outside the topics, `db` checks the maintenance claim, if any, when `DbPools` starts a system transaction.

Only `myctx-admin` may change the tables of all topics, because its commands work across them. It also owns `17_keys`.
Questions, requests and answers belong to `access`, although `changes` makes the change.

Three other places change data across topics.

- `access` changes the space of a record, because this changes who can see it.
- `myctx-schema` prepares the key and the search in the transaction of an upgrade.
- `maintenance` manages the claim. Its SQL calls the rules for the trash and search, removes unused content
  entries and can [settle an unfinished upload](0026-clean-up-in-the-worker.md#52-a-deletion-can-outlive-its-ticket).

### 2.6 Known tools check the borders

- **`deny.toml` lists who may use** the database, the file stores, the keys, the settings and the commands of the owner, and
  crates from others such as `sqlx` and `axum`. A new user changes this file, so a person sees it in the diff.
  It does not count what only tests use.
- **Clippy** refuses to make a `Caller`, and the network and files where a crate promises to use neither.
- **The crate tests** (`crates/myctx-types/tests/crates.rs`) refuse Cargo features and exceptions for Clippy that cover
  too much. They check the order of the topics in `myctx-database`, that each connector guards its connections and
  that no service hands out a transaction, a connection or a key. Each crate must open with its question
  and what it never knows. The tests check direct dependencies of `myctx-database` and `myctx-connector-host`
  by name, so the rule covers new connectors too. They also look for socket type names in the database code
  outside tests. A review must still check for other ways of connecting.
- **A review looks at the rest:** the layers, the question of a crate, and who changes which tables.

### 2.7 Settings, errors and tests

- **Only `myctx-server` and `myctx-admin` use the settings of `myctx-config`.** They give each
  crate a small options type of its own. No crate sees the secrets of another one.
  Both need the stores and the embedding models, so `myctx-config` makes their options and opens the stores.
  For clean-up it also checks that local folders do not overlap. Each program makes its other options.
- **Each crate has its own errors.** The error of `myctx-database` says which rule refused something. The text for a
  person is next to that rule, so the console and an assistant read the same. If the person must not hear of the rule,
  it only says that there is nothing. It also says if nobody knows whether a change was saved, because the connection
  broke at the end. Then a workflow must not delete the stored bytes. A workflow adds what can go wrong in its own
  steps. `ServiceError` in `myctx-database` gives both surfaces the error code. `myctx-web-server` chooses
  the HTTP status. Only `myctx-mcp` names a tool in an error message.
- **Each layer has its own tests**, which do not build the layers above. Tests of what happens inside a transaction
  are in `myctx-database`. Others use its public functions, or a plain connection of `myctx-test-database`.
  That crate sets up PostgreSQL through `myctx-schema`. The tests of `myctx-schema` are an
  exception: they also run the commands of `myctx-admin`, because these start the upgrades. The tests of the console
  with a fake server are in `myctx-console-tests` and need no server. Helpers move to crates for tests, so no crate of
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
- **`myctx-connector-host` does the rest once, for all of them.** It decides when to sync, sees what is new, and lets
  `myctx-database` keep the connections, their logins and the records. It uses
  `myctx-connector-api`. The only crate of a system that it uses is `myctx-connector-imap`, for [what only a mailbox can do](#traits).
- **A connector saves nothing itself.** It returns what has to be kept, such as the list of a password manager, and
  `myctx-database` saves it encrypted without knowing what is inside.
- **`myctx-server` has the list of connectors** and hands it to `myctx-connector-host`.

<a name="traits"></a>

**What systems share is a trait. What only a mailbox can do is a direct call to its crate:**

| What | How | Who has it |
| --- | --- | --- |
| Settings, login, test of the connection, words for errors. Also the username, if the login has one | The trait `Connector` | Every system |
| List, preview and import items | The trait `Items` | Mailboxes and Paperless |
| Upload a file or move it to the trash | The trait `FileChanges` | Connected file accounts |
| Ask on the phone, list and show passwords | The trait `Passwords` | Password managers |
| Read a thread, archive and move back, move mail to the trash, save a draft, find new mail | A direct call to `myctx-connector-imap` | Mailboxes |

- **Why:** a trait helps if several systems are behind it, or if a test has to replace one. On the server, only the mailbox
  had `Threads`, `Moves`, `SavesDrafts` and `FindsNew`, and the tests of mail replace the connection to the mail server, not the connector.
  `Passwords` also has only Bitwarden behind it today. It stays, because its steps are the same for every password manager, and the
  tests replace the vault.
- **What gets simpler:** `Usernames` becomes a part of `Connector`. A reader gets from the host directly
  to the code for mail. The types for a thread, a move and a draft are in the crate that makes them. One function in the host checks
  that an account is a mailbox. Before, each action asked for its own trait.
- **What it costs:**
  - The compiler no longer stops the host from using the mailbox anywhere. So the host names it only in the files for mail, and a
    test looks for the names of systems in all others.
  - A second connector for mail, such as Gmail without IMAP, needs a change in the host for each of these actions. Then they become a trait again.
  - The same counts for finding new items, if another system syncs on its own, such as a calendar.
  - The test with an invented system no longer covers the sync. The tests with a mailbox have to do that.

For example, a message with a PDF arrives in Mom's mailbox:

| Step | Crate |
| --- | --- |
| Take Mom's login and ask for new messages | `myctx-connector-host` |
| Sign in to the mailbox and fetch the message | `myctx-connector-imap` |
| Read subject, text and attachments | `myctx-email` |
| Return them as a draft of a document with a file | `myctx-connector-imap` |
| See that it is new and choose Mom's space | `myctx-connector-host` |
| Save the bytes of the PDF | `myctx-transfers` |
| Create the document and the file | `myctx-database` |

**Names and rights:**

- **The names are used everywhere:** in the crates, the modules, the SQL files, the tables, the
  settings, the console and the tools.
- **An action in the other system follows the setting of the account.** [Decision 0022](0022-connected-accounts.md#replaced)
  says which actions ask the person first. It replaced the rule here that sending needs a permission of its own.
- **Records never call a connector.** If a change of a record has to go out, `myctx-connector-host` looks for
  it, as search does for its index. So the arrows stay as they are, although data goes both ways.

### 2.10 What each crate offers

A small public API shows that a border is right. Everything else is private. For example,
`myctx-mcp` mainly offers its router.

**Each public function of `myctx-database` does one complete thing,** from the check of who asks to the saved result.
Parts of it that another topic needs too are `pub(crate)`. The few that `myctx-admin` needs for its own transactions are
public. They give the names of the locks, check the maintenance claim, read a row or encrypt a login.

**A surface holds one value for the database and one for each workflow,** and passes it to their functions.
The connection is a private field of it. Rust lets anybody call the methods of a value
that they hold, also without a dependency on its crate, so a private field is what stops a surface. A test
refuses a public field or function that hands the connection, a transaction or a key out.

## 3. Where does it go?

| Change | Crate |
| --- | --- |
| Rename a file, go back to an earlier version | `records` in `myctx-database`. No bytes move |
| Upload a new version | `myctx-transfers` lets `myctx-blobs` store the bytes, and then `myctx-database` add the version |
| Limit an assistant to three documents | `access` in `myctx-database` |
| Read the text of a PDF for search | `myctx-transfers` reads it, `myctx-database` keeps it |
| Connect a calendar | A new crate `myctx-connector-calendar`, one line in `myctx-server`, its kind, settings and login in `myctx-types`, its kind in SQL, and its form in the console. If it syncs on its own, also [a trait](#traits) in `myctx-connector-api` and its use in `myctx-connector-host` |
| Show one password from Bitwarden | The protocol in `myctx-connector-bitwarden`, the steps in `myctx-connector-host`, the request in `access`, what the person reads and allows in `changes`, both in `myctx-database` |
| Let an assistant ask for one more change with a click | `changes` in `myctx-database` tries it and makes it. `access` keeps the question and the answer, and says who can do more or less then |
| Merge two people | `myctx-admin` |
| Clean up old files | `myctx-transfers` runs [the same steps](0026-clean-up-in-the-worker.md#4-worker-clean-up) for the worker and `myctx gc`. PostgreSQL decides what may go |
| Change how people sign in | `myctx-identity`, and its queries in `auth` of `myctx-database` |
| Use another feature of the sign-in provider | `myctx-oidc`, and what it means for a person in `myctx-identity` |
| Do something in the background | The loop is in the workflow of its topic, and `myctx-server` starts it. Only the clean-up of expired rows is one loop in `myctx-server`, which calls a function of each topic |
| Give assistants a new tool | `myctx-mcp`, and one function of `myctx-database` or of a workflow |
| Use another provider of embeddings | `myctx-embeddings` and its settings in `myctx-config` |
| Change a limit in the settings | `myctx-config`, and the options of one crate |

**A new crate needs a new question and a new promise,** such as another outside system. Otherwise it is a module.

## 4. Alternatives

- **One crate per topic with queries of its own.** We built this: `myctx-access`, `myctx-records` and others. But the
  topics share the tables. Of the 42 tables that these crates named, 16 were in more than one of them, and about 90 functions
  worked in a transaction that another crate had opened. So the borders did not separate anything. `Caller` and the
  errors needed a crate below the database, and this crate had to know the rules of every topic. A person could not see
  which crate talks to what: search and sign-in had queries and an HTTP client.
- **One crate per topic with only its queries.** The transactions would still go from one crate to the other.
- **Workflows without any call to another crate,** which get all of it as callbacks. Then nobody can read in one place
  what is saved first if the server stops in between.
- **One crate for the server, with modules.** We tried it, and it builds. But then every
  function can reach the keys, the secrets and the owner rights. A person has to trust a
  test instead of the compiler, and a new dependency between two parts is one more `use`. We accept this price only inside
  `myctx-database`, where it is about topics. It has no owner rights, no network and no file store.
- **One crate per topic with its HTTP handlers and tools.** Then no single crate shows what
  an assistant or a browser can do. The same names in all layers help to find things as well.
- **A file of our own with the plan,** `crates.toml`, and a test that compares it with the code. We had this and removed
  it. It also checked the layers and who changes which tables. But it was a format that only we know, it repeated what
  `Cargo.toml` and `lib.rs` say, and its test had to read our SQL and Rust as text.
- **Keep the crates from before.** Nobody could say in one sentence what `myctx-core`, `myctx-store` or
  `myctx-files` promised.
- **Uploads as a part of the database crate**, because a file is a record. But an upload runs for
  hours over many requests, talks to the file store, and also works through a link without
  sign-in. Only what is saved about it is there.
- **Owner commands in the module of their topic.** Then `myctx-database` has code that bypasses
  the access rules.
- **`myctx-schema` as a part of `myctx-database`.** Then code that answers a request is next to the function that can
  replace the access rules.
- **The name connector only for the crates**, such as `myctx-connector-imap`. Contributors would have two words for
  one topic. [Decision 0022](0022-connected-accounts.md#alternatives) uses it everywhere instead of plugin.
- **One crate for all protocols and one for all connectors.** Then each system has code in both, and
  every connector can reach the others.
- **A trait for each thing that a mailbox can do.** We built this: `Threads`, `Moves`, `SavesDrafts` and `FindsNew`. Each has one system behind it, so
  a reader has to look up each time that it is the mailbox.
- **One trait for all that a mailbox can do.** Then the host still uses no crate of a system. But it is a list of the same functions a second time, with
  nothing else behind it. It would be the next best choice.
- **No traits at all.** Then the host needs a `match` over the systems to list or import items, and a test cannot add an invented system.
- **The widgets of the console as a crate.** We had this and removed it in
  [#185](https://github.com/ownrun/myctx/pull/185), because the compiler could not find unused
  code. They stay a module that knows neither the API nor the pages.
