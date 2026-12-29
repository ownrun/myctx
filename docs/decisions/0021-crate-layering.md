# Give each crate one question and one promise

**Accepted, and built in steps.** [`crates.toml`](../../crates.toml) shows what is there now, and
[#390](https://github.com/ownrun/myctx/issues/390) what is left. "Today" in this text means the code
before the first step.

## 1. Goal

People and coding agents change this code together. The structure has to help both, for
years. We judge it only by this:

1. **Find it.** For each change there is one obvious place.
2. **Stay inside.** Who works in a crate can only reach what it needs. The compiler says
   no to everything else.
3. **Check it.** A person can read one crate and know what it can and cannot do.
4. **See it.** A change of the structure is visible in the diff.

The amount of work, build times and the number of crates do not decide.

Today this is hard. `myctx-store` answers three questions. The commands that bypass
all access rules are spread over `myctx` and `myctx-files`. The settings with all secrets
reach `myctx-http` and `myctx-mcp`, and both can use the database key. The name of a topic
changes from layer to layer.

## 2. Decision

### 2.1 Seven layers

```mermaid
flowchart TB
    accTitle: Layers of the crates
    accDescr: Seven layers. The myctx program starts either the server or the owner commands. The server and the owner commands are separate. Both use one crate that turns settings into options. The server uses the routes and MCP, which use the seven services. The services use the database layer. Engines know neither the database nor the settings. Shared values are at the bottom. The web app runs in the browser. It calls the routes over HTTP and shares only the types of layer 0 with the server.

    subgraph BR["In the browser: the web app"]
        WEB["myctx-console"] --> MD["myctx-markdown"]
    end
    subgraph P6["6 Program"]
        CLI["myctx"]
    end
    subgraph P5["5 Assembly: settings and secrets"]
        SRV["myctx-server"]
        ADM["myctx-admin<br>bypasses access rules"]
        OPT["myctx-options"]
        CFG["myctx-config"]
    end
    subgraph P4["4 Surfaces"]
        ROU["myctx-routes"]
        MCP["myctx-mcp"]
    end
    subgraph P3["3 Services"]
        PLG["myctx-plugins"] --> TRA["myctx-transfers"] --> REC["myctx-records"] --> ACC["myctx-access"]
        REQ["myctx-requests"] --> REC
        SEA["myctx-search"] --> TRA
        AUTH["myctx-auth"] --> ACC
    end
    subgraph P2["2 Database"]
        DB["myctx-db"]
        SCH["myctx-schema"]
    end
    subgraph P1["1 Engines: no database, no settings"]
        PIM["myctx-plugin-imap"] --> EML["myctx-email"]
        PIM & PPA["myctx-plugin-paperless"] & PBW["myctx-plugin-bitwarden"] --> PAPI["myctx-plugin-api"]
        BLOBS["myctx-blobs"] --> KF["myctx-keyfiles"]
        SEAL["myctx-sealing"] --> KF
        PIM & PPA & PBW --> OUT["myctx-outbound"]
        CALLER["myctx-caller"]
    end
    subgraph P0["0 Shared with the browser"]
        API["myctx-console-api"] --> TYPES["myctx-types"]
    end

    CLI --> SRV & ADM
    SRV --> P4
    SRV & ADM --> OPT & CFG
    OPT --> CFG
    P4 --> P3
    P3 --> DB
    P3 --> P1
    ADM --> SCH
    P2 --> SEAL
    P2 --> CALLER
    P1 --> TYPES
    WEB -. "HTTP" .-> ROU
    WEB --> API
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
    class SRV,OPT,CFG assembly
    class ADM danger
    class ROU,MCP,WEB,MD surface
    class REQ,PLG,TRA,REC,ACC,SEA,AUTH service
    class DB,SCH database
    class PIM,PPA,PBW,PAPI,EML,BLOBS,KF,SEAL,OUT,CALLER engine
    class API,TYPES shared
```

A crate may only use layers below its own. In the same layer it may only follow the arrows, also over
several steps. The arrows between layers show the main path.
The web app is a program of its own. It shares only layer 0 with the server
and talks to it over HTTP. The server contains its finished files and sends them to the browser.

### 2.2 One question for each crate

| Crate | Its question | Never knows | From today |
| --- | --- | --- | --- |
| `myctx-auth` | Who is calling? | Records | `myctx-oauth` |
| `myctx-access` | Which people and assistants get access, and who decided it? | What a record says | Circles, sharing, approvals and assistants in `myctx-store` |
| `myctx-records` | What is there, and how does it change? | Stored bytes, other systems, lists | The rest of `myctx-store` |
| `myctx-transfers` | How do the bytes of a file get in and out? | Encryption and S3. Where a file may go: it asks `myctx-records` | Uploads, downloads and file links in `myctx-files` |
| `myctx-search` | How do I find it? This includes the lists of documents and files | How it is changed | Search, lists and embeddings in `myctx-store` |
| `myctx-plugins` | Which systems is a person connected to, and what goes in and out? | Any single system | What all systems have in common in `myctx-sources` |
| `myctx-requests` | How is a change made that the person allowed with one click? | How the change itself works: it asks the service | New. [#388](https://github.com/ownrun/myctx/pull/388) added it as `requests.rs` in `myctx-store` |
| `myctx-routes` | What does the server do for each web address, except `/mcp`? | SQL, keys, secrets | `myctx-http` |
| `myctx-mcp` | What can an assistant do? | SQL, keys, secrets | `myctx-mcp` |
| `myctx-server` | What runs, and with which settings? | Owner rights | `build_app`, the jobs, the worker and commands that act for a person, in `myctx` |
| `myctx-admin` | What can the owner of the server do? | The server | Owner commands in `myctx`, cleaning and moving in `myctx-files` |
| `myctx-config` | What is set, and is it valid? | What it is used for | `myctx-config` |
| `myctx-options` | What does each part get from the settings? | Requests, the database and the rights of its owner | New. The options that `myctx-server` and `myctx-admin` both need, such as those of the file stores |
| `myctx-db` | With whose rights does this run? | Any topic | `myctx-core` |
| `myctx-schema` | What does the database look like? | Services | `myctx-database` |
| `myctx-plugin-imap`, `-paperless`, `-bitwarden` | How does this one system work? | Our database, records, settings, other plugins | All that is special to one system in `myctx-sources` |
| `myctx-plugin-api` | What does every plugin have to offer? | Any single system | New. The traits in [#356](https://github.com/ownrun/myctx/pull/356) |
| `myctx-email` | What does this email say? | Network, database | Parser in `myctx-sources` |
| `myctx-blobs` | How are bytes kept safely? | Whose bytes they are | `myctx-blobs`, the store keys in `myctx`, the encryption of uploads in `myctx-files` |
| `myctx-sealing` | How is a text or login encrypted? | Where it is saved | `myctx-keys` |
| `myctx-keyfiles` | Can this key file be used? | What it opens | Key types in `myctx-blobs` and `myctx-types` |
| `myctx-outbound` | Is it safe to call this address? | Who asks | Address checks in `myctx-config` and `myctx-sources` |
| `myctx-caller` | Who asks, and why was it refused? | The database, HTTP, MCP | The caller and the errors in `myctx-core` |
| `myctx-types` | Which values do the browser and the server share? | Everything else | `myctx-types`, without storage, embeddings and protocols |
| `myctx-console-api` | What do the console and the server send each other? | How either works | `myctx-wire` |
| `myctx-markdown` | What of a Markdown text is safe to show? | The browser | Markdown in `myctx-text` |
| `myctx-console` | What does a person see? | The server | `myctx-web` |

`myctx` itself only reads the command line and calls `myctx-server` or `myctx-admin`.

Some pairs are easy to confuse:

| Pair | First | Second |
| --- | --- | --- |
| `myctx-console-api` and `myctx-routes` | The form: paths, requests and answers as plain types. Both the browser and the server use it | The work: checks the session, calls a service, answers. Also serves sign-in and file links, which are not part of the console. Only the server has it |
| `myctx-plugin-imap` and `myctx-plugins` | Everything special to IMAP. It gets one login, talks to the mailbox and returns messages | The same for every system: keeps the logins, runs the sync, creates the records |
| `myctx-plugins` and `myctx-transfers` | Data between myctx and another system | Files between myctx and a person or an assistant. A plugin also saves its files with it |
| `myctx-plugin-imap` and `myctx-email` | Gets the bytes of a message | Reads these bytes |
| `myctx-transfers` and `myctx-records` | An upload while it runs: its parts, its link, who has it open | The file once it exists: name, space, versions |
| `myctx-transfers` and `myctx-blobs` | Knows which upload or file of which person the bytes are | Encrypts and stores bytes |

`myctx-mcp` does not use `myctx-console-api`. Its tools have schemas of their own, written for
assistants.

### 2.3 What a person can check

Each promise needs only the crates in the last column, not the whole code.

| Promise | Why it holds | Read |
| --- | --- | --- |
| The server never works as the owner of the database | Only `myctx-admin` can, and `myctx-server` cannot use that crate | `myctx-admin`, `myctx-db` |
| All that shares a record or moves it to another space is in one place | Only one service does it. PostgreSQL decides what that allows | `myctx-access`, `database/sql/rules/` |
| All that takes a record out of sight or brings it back is in one place | Only one service archives, deletes and restores. PostgreSQL decides who sees it then | `myctx-records`, `database/sql/rules/` |
| The server makes a change for an assistant with the rights of the person only if the person allowed that change | Only one service can, and it answers the request in the same transaction | `myctx-requests` |
| Routes and tools cannot open a transaction | They cannot use `myctx-db`. They only know `myctx-caller` and the services | `crates.toml` |
| An address that a person enters cannot reach our own network | Plugins open every connection through one crate | `myctx-outbound` |
| All tools for assistants are in one place | One crate, without SQL | `myctx-mcp` |
| The code for documents cannot touch stored bytes | It has no access to the file store | `myctx-records` |
| A file link does only what it was made for | All that works with a file link, also without sign-in, is in one crate | `myctx-transfers` |
| A web address or a tool cannot use a key | Only services get the opened keys | `myctx-sealing`, `myctx-db` |
| A plugin sees neither our records nor the login of another plugin | It has no way to the database. It gets one login for one call | The crate of that plugin |
| Text from others cannot run code in the console | One crate turns it into plain parts and drops unsafe links. The console never inserts HTML | `myctx-markdown` |
| Reading a strange email cannot load anything from the network | The parser has neither network nor database | `myctx-email` |
| No crate sees the secrets of another one | Each gets only its own options | `myctx-config`, `myctx-options`, `myctx-server` |

The compiler cannot stop a crate from using the network or files through the standard library.
Clippy forbids that in the crates that promise it.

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

- **Few places create a `Caller`:** `myctx-auth` after a sign-in, `myctx-transfers` for a file link,
  `myctx-requests` for what a person allowed, and to try a change and undo it before it asks them,
  and the jobs of the server, marked as background work. Clippy refuses it anywhere else.
- **A surface opens no transaction.** What must happen together is one function of one
  service. A request may call several services one after the other.
- **Another service takes part with a borrowed `UserTx`.** For example, `myctx-transfers`
  stores an upload, and `myctx-records` adds the version in the same transaction.
- **A click is one transaction too.** `myctx-requests` lets `myctx-access` mark the request as
  answered, and the service of the topic make the change. It cannot be part of `myctx-access`, because
  the change can be about a record, for example to delete it, and `myctx-access` may not use `myctx-records`.
- **Nobody waits for a network while holding one**
  ([decision 0018](0018-locking.md#22-slow-work)).

### 2.5 One name for a topic, everywhere

A feature still goes through several layers. So each topic has the same name in all of them,
and nobody has to search:

| Topic | SQL files | Modules in `myctx-routes`, `myctx-mcp` and the console |
| --- | --- | --- |
| `auth` | `02_users` | `auth` |
| `access` | `01_access`, `03_circles`, `05_sharing`, `09_agents`, `10_approvals` | `access` |
| `records` | `04_records`, `06_links`, `07_history`, `13_quotas`, `16_trash` | `records` |
| `transfers` | `15_transfers`, and `context.blobs` from `08_files` | `transfers` |
| `search` | `11_search`, `12_embeddings` | `search` |
| `plugins` | `14_plugins` | `plugins` |

**Each topic has one owner.** Only that service changes its tables or calls its functions
that change something. Everyone may read. Only `myctx-admin` may change all of them, because
its commands work across topics. It also owns `17_keys`. There is one exception: `myctx-access`
changes the space of a record, because this changes who can see it. `myctx-requests` owns no topic:
questions, requests and answers belong to `access`.

Two files mix topics. Versions and pages of a file move from `08_files` to `records`, and drafts
for a new connection from `15_transfers` to `plugins`.

### 2.6 The plan is a file that CI checks

`crates.toml` lists for each crate its layer, its question, the crates it may use and its SQL
topics. A test compares it with `cargo metadata` and with the SQL in the code.

- **A new dependency or a new owner changes this file.** So a person sees in the diff that
  the structure changes, and not only the code.
- **Each `lib.rs` starts with the question of the crate and what it never knows.** The test
  compares it with `crates.toml`. An agent that opens a crate reads its limits first.
- **[`AGENTS.md`](../../AGENTS.md#layout) links to it** instead of repeating the list.
- **`deny.toml` keeps its lists** for crates from others, such as `sqlx` and `axum`.

### 2.7 Settings, errors and tests

- **Only `myctx-server`, `myctx-admin` and `myctx-options` read the settings.** They give each
  crate a small options type of its own. A service never sees the secrets of another one.
  `myctx-options` makes only the options that the server and the owner commands both need, so the
  server does not need `myctx-admin` for them.
- **Engines have their own errors. Services share one type** in `myctx-caller` that says
  what happened, with a code. Some of its names still come from HTTP.
  Only `myctx-routes` and `myctx-mcp` decide how to answer.
- **Each layer has its own tests**, which do not build the layers above. The database tests
  need only `myctx-schema`. The tests of the console with a fake server become
  `myctx-console-tests` and need no server. Helpers move to `*-test-support` crates, so no crate
  has a `test-util` feature.

### 2.8 The text belongs to the person

**myctx never keeps its own data in the text of a document.** The import of email does so
today: the console reads sender and date from the text, and the import reads the line
`Message-Keys`. Both become fields in the database
([#399](https://github.com/ownrun/myctx/issues/399)). Documents from before are converted once,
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

### 2.9 Plugins

**Sources are now called plugins.** A source only gives. A plugin can also send something to the
other system, or show a password from it without saving it. [Decision 0020](0020-console-and-assistant-actions.md#plugins)
has the new names and what assistants may do with plugins.

- **Each system is one crate**, such as `myctx-plugin-imap`. It holds all that is special to it:
  the protocol, its settings, and how a message becomes a document.
- **`myctx-plugins` does the rest once, for all of them.** It keeps the connections and their
  logins, decides when to sync, checks for duplicates and creates the records. It cannot use the
  crate of a system, only `myctx-plugin-api`. So the compiler refuses special cases there.
- **`myctx-server` has the list of plugins** and hands it to `myctx-plugins`.

For example, a message with a PDF arrives in Mom's mailbox:

| Step | Crate |
| --- | --- |
| Take Mom's login and ask for new messages | `myctx-plugins` |
| Sign in to the mailbox and fetch the message | `myctx-plugin-imap` |
| Read subject, text and attachments | `myctx-email` |
| Return them as a draft of a document with a file | `myctx-plugin-imap` |
| See that it is new and choose Mom's space | `myctx-plugins` |
| Save the bytes of the PDF | `myctx-transfers` |
| Create the document and the file | `myctx-records` |

**Names and rights:**

- **The new name is used everywhere:** in the crates, the modules, the SQL files, the tables, the
  settings, the console and the tools. The crates of step 3 have it from
  the start. All the rest comes in one release, with step 6.
- **Sending needs a permission of its own.** Today's plugins change nothing in the other system, and
  who turned on "Use plugins" for an assistant only agreed to search and import. The first plugin that
  sends decides how a person allows it, and when they have to confirm.
- **Records never call a plugin.** If a change of a record has to go out, `myctx-plugins` looks for
  it, as search does for its index. So the arrows stay as they are, although data goes both ways.

**What changes in [#356](https://github.com/ownrun/myctx/pull/356):**

- **Its plugins get the whole settings and the database.** They should get one login, the allowed
  addresses, and what they saved before.
- **The IMAP plugin only calls back into the sync engine.** It should return new messages.
- **The Bitwarden plugin reads and writes its sign-in flows and item lists itself.** It should
  return them, and `myctx-plugins` saves them encrypted without knowing what is inside.
- **The general trait for password managers has Bitwarden types.** They need general names in
  `myctx-plugin-api`.
- **`myctx-store` deletes sign-in flows of plugins when an approval ends.** Instead,
  `myctx-plugins` opens the transaction, asks `myctx-access` to use up the approval, and deletes
  its own flow.

### 2.10 What each crate offers

A small public API shows that a border is right. Everything else is private.

| Crate | Offers |
| --- | --- |
| `myctx-routes`, `myctx-mcp` | One function each: build its router |
| `myctx-server`, `myctx-admin` | One function for each command |
| `myctx-auth` | Sign in, sign out, check a token, look up a person. Each check returns a `Caller` |
| `myctx-access` | Share, stop sharing, move to another space, circles, limits of an assistant, ask for and answer an approval, keep the requests for one click and their answers |
| `myctx-records` | Open, save, attach, archive, restore and delete by ID. Open and save also by `external_key`. Make a record sensitive |
| `myctx-transfers` | Start, continue and finish an upload, open a file, create a file link |
| `myctx-search` | Find, list, and the job that keeps the index |
| `myctx-plugins` | Connect, browse, import, and the job that syncs |
| `myctx-requests` | Try a change and ask the person for it. Make it once they allowed it, and return the result |
| `myctx-caller` | Two types: `Caller` and `ServiceError` |
| `myctx-db` | The connection, `UserTx`, `SystemTx`, and reading typed rows |
| `myctx-schema` | Check, migrate, revert |
| `myctx-blobs` | Write, read and delete, an upload in parts, the store keys, and check, re-encrypt or clean a whole store |
| `myctx-plugin-api` | What a plugin offers: test a login, list, fetch, find what is new, show a secret. And the types for it |
| `myctx-plugin-imap` and the others | One plugin each |
| `myctx-email` | Read a raw message, compare message IDs and subjects |
| `myctx-sealing` | Seal and open a text or a login |
| `myctx-keyfiles`, `myctx-outbound` | Load a key file. Resolve an address, or refuse it |

**A service has two kinds of functions.** Those for the surfaces take a `Caller` and open their own
transaction. Only a sign-in and a file link start without one, because they find out who calls.
Those for other services take a `UserTx`. A surface cannot create one, so it cannot call them.

**A surface holds one value for each service**, such as `Records`, and passes it to the functions of that
service. The connection to the database is a private field of it. Rust lets anybody call the methods of a value
that they hold, also without a dependency on its crate, so a private field is what stops a surface. The test
of `crates.toml` refuses a service with a public field or function that hands the connection out.

## 3. Where does it go?

| Change | Crate |
| --- | --- |
| Rename a file, go back to an earlier version | `myctx-records`. No bytes move |
| Upload a new version | `myctx-transfers` stores the bytes, `myctx-records` adds the version |
| Limit an assistant to three documents | `myctx-access` |
| Read the text of a PDF for search | `myctx-search` reads it, `myctx-records` keeps it |
| Connect a calendar | A new crate `myctx-plugin-calendar`, one line in `myctx-server`, its kind in `myctx-types` and SQL, and its form in the console |
| Show one password from Bitwarden | The protocol in `myctx-plugin-bitwarden`, the steps in `myctx-plugins`, the approval in `myctx-access` |
| Let an assistant ask for one more change with a click | `myctx-requests` tries it and makes it, `myctx-access` keeps the question and the answer, the service of its topic has the change |
| Merge two people, clean up old files | `myctx-admin` |
| Give assistants a new tool | `myctx-mcp`, and one function of a service |
| Change a limit in the settings | `myctx-config`, and the options of one crate |

**A new crate needs a new question and a new promise.** Otherwise it is a module.

## 4. Does it fit the code?

We assigned every function and type to its new crate and looked for uses that point the wrong
way, on 2026-12-28:

- **The server and the owner commands are already separate.** No function of one uses the
  other. Only the crates hide it.
- **Search can be a crate** if all of it is above the records and the transfers. With embeddings alone there is
  a cycle.
- **Access can be separate from records.** Moving a record to another space stays with access,
  because it changes who can see it. So does the list of files that a person or circle cannot see.
  A few small types move down, such as the details of a version conflict to `myctx-caller`.
- **`myctx-files` does four jobs.** Only moving the bytes stays in `myctx-transfers`. Where a file
  may go and adding it as a record go to `myctx-records`. Reading its text for search goes to
  `myctx-search`. It also encrypts large uploads itself and calls S3. That goes to `myctx-blobs`.
- **`myctx-core` knows many topics.** People go to `myctx-auth`, quotas and the signal that a record
  changed to `myctx-records`.
- **`myctx-text` does three jobs.** Markdown stays a crate, because it reads text from others.
  Comparing two versions moves into `myctx-console`. Reading sender and date out of an imported
  email [goes away](#28-the-text-belongs-to-the-person).
- **Lists are in two places.** The list of documents uses the search, the list of files does not.
  Both go to `myctx-search`.
- **The owner commands know the inside of the file store**, such as its key files. They should
  only say which files are in use, and `myctx-blobs` does the rest.
- **Creating a document also shares it**, with its own SQL. It should call `myctx-access`.
- **Most wrong uses are settings.** Ten of the new crates still take types from `myctx-config`.
- **Emails, Paperless documents and the sync each create records with their own SQL.** This
  becomes one path in `myctx-plugins`.
- **The clients of other systems use our settings and errors.** They need small types of their own.

This shows the direction of the uses. It does not replace a build. We did build two parts in a
copy: `myctx-email`, and the store keys in `myctx-blobs`. Both
compiled, and their unit tests passed.

## 5. Alternatives

- **One crate for the server, with modules.** We tried it, and it builds. But then every
  function can reach the keys, the secrets and the owner rights. A person has to trust a
  test instead of the compiler, and a new dependency between two parts is one more `use`.
- **One crate per topic with its HTTP handlers and tools.** Then no single crate shows what
  an assistant or a browser can do. The same names in all layers help to find things as well.
- **Keep today's crates.** Nobody can say in one sentence what `myctx-core`, `myctx-store` or
  `myctx-files` promises.
- **Uploads as a part of `myctx-records`**, because a file is a record. But an upload runs for
  hours over many requests, talks to the file store, and also works through a link without
  sign-in. Then a change of a document could break any of that.
- **Owner commands in the crate of their topic.** Then each service has code that bypasses
  the access rules.
- **Requests as a part of `myctx-access`**, which calls the other services through a trait. Then nobody
  sees in `crates.toml` that access can change records.
- **The name connector for the crates**, such as `myctx-connector-imap`. Contributors would have two words for
  one topic.
- **One crate for all protocols and one for all plugins.** Then each system has code in both, and
  every plugin can reach the others.
- **The widgets of the console as a crate.** We had this and removed it in
  [#185](https://github.com/ownrun/myctx/pull/185), because the compiler could not find unused
  code. They stay a module that knows neither the API nor the pages.

## 6. Order of work

Each step ends with a working release. A crate gets its new name when its content changes.

1. **`crates.toml` and its test**, with today's exceptions. Each later step removes some.
2. **`myctx-admin`**. It gives the most important promise, and nothing stands in the way.
3. **Engines:** `myctx-keyfiles`, `myctx-sealing`, `myctx-outbound`, `myctx-email` and
   `myctx-blobs` with the store keys and uploads in parts. Then the plugins, after
   [#356](https://github.com/ownrun/myctx/pull/356), so that the clients move once.
4. **`myctx-caller`, `myctx-db` and `myctx-schema`** with the three transaction types, and the test crates.
5. **`myctx-access`, `myctx-records` and `myctx-search`** from `myctx-store`. `myctx-requests` comes with
   them. Until then it stays one module.
6. **`myctx-transfers` and `myctx-plugins`**, today `myctx-files` and `myctx-sources`, call the
   owner of a topic instead of its tables. Here "source" becomes "plugin"
   everywhere else too: in the tables, the settings, the console and the tools. The server then also
   remembers [what it imported](#28-the-text-belongs-to-the-person).
7. **Surfaces:** transactions and keys leave `myctx-http` and `myctx-mcp`, `myctx-http` becomes
   `myctx-routes`, `myctx-web` becomes `myctx-console`, and `myctx-text` becomes `myctx-markdown`. Their modules and the pages of the
   console get the names of the topics. Endpoints are defined once in `myctx-console-api`.
8. **`myctx-server`** and the options for each crate.

With each step, update [`AGENTS.md`](../../AGENTS.md), [`deny.toml`](../../deny.toml),
[`clippy.toml`](../../clippy.toml) and [the architecture](../architecture.md).
