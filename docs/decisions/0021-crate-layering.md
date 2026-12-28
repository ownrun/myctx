# Keep the crates and make their borders clear

**Proposed.**

## 1. Context

The crates in [`Cargo.toml`](../../Cargo.toml) grew feature by feature. It is hard to
say where new code belongs:

- **Two names mislead.** Since [decision 0019](0019-standalone-files.md) a file is a
  record like a document. `myctx-store` lists, names and shares it. `myctx-files` only
  moves the bytes.
- **The database code compiles the S3 client.** It needs one type from `myctx-blobs`,
  the reader for private `age` keys.
- **The database tests compile the whole server.** They need four small functions of it.
- **Some records are written by the wrong crate.** `myctx-files` and `myctx-sources`
  add and change records with their own SQL.

An earlier version of this record proposed three new crates and six new names. We
[measured it](#3-what-we-measured), and most of it did not pay off.

## 2. Decision

**Keep the crates that we have. Add none now.** Fix the borders between them.

### 2.1 Four services, four questions

| Service | Question | Owns |
| --- | --- | --- |
| `myctx-oauth` | **Who is calling?** | People, sign-in, sessions, invites |
| `myctx-records`, today `myctx-store` | **What is there, and who may see it?** | Documents and files with their versions, links, circles, sharing, search, trash, and everything a person sets for an assistant |
| `myctx-contents`, today `myctx-files` | **Where are the bytes?** | Uploads, downloads, stored contents, the text inside a file, cleaning up |
| `myctx-sources` | **What comes from other systems?** | Connections, their logins, live lists, import and sync |

`myctx-sources` may use `myctx-contents` and `myctx-records`. `myctx-contents` may use
`myctx-records`. `myctx-records` and `myctx-oauth` do not use any other service.

### 2.2 What each crate must never know

This is the reason why it is a crate. Without such a reason it would be a module.

| Crate | Its one job | Must never know |
| --- | --- | --- |
| `myctx` | Start the server and its background jobs, run the owner commands | |
| `myctx-http` | Turn HTTP requests into calls of services | SQL, transactions |
| `myctx-mcp` | Turn tool calls into calls of services, in words for assistants | SQL, transactions |
| `myctx-oauth` | See 2.1 | Records |
| `myctx-records` | See 2.1 | Stored files, sources |
| `myctx-contents` | See 2.1 | Who may see a record. It asks `myctx-records` |
| `myctx-sources` | See 2.1 | Who may see a record. It asks `myctx-records` |
| `myctx-core` | Open the database for the caller or the owner, read rows, shared errors and quotas | Services, stored files |
| `myctx-database` | Create and upgrade the database | Services |
| `myctx-blobs` | Keep encrypted bytes on a disk or in S3 | The database, whose bytes they are |
| `myctx-keys` | Encrypt sensitive texts and logins for the database | Where they are saved |
| `myctx-config` | Read and check the settings and key files | The database, the network |
| `myctx-wire` | Define what the console and the server say to each other | How either side works |
| `myctx-types` | Names, IDs and other values with a rule | Everything else |
| `myctx-web` | The console | The server |
| `myctx-text` | Show Markdown and differences | The browser |

### 2.3 Where does it go?

| Change | Crate |
| --- | --- |
| Rename a file, go back to an earlier version, attach it to a document | `myctx-records`. No bytes move |
| Upload a new version of a file | `myctx-contents` stores the bytes, then `myctx-records` adds the version |
| Read the text of a PDF for search | `myctx-contents`. The search itself is in `myctx-records` |
| Name an assistant, or limit it to three documents | `myctx-records` |
| Connect a calendar | `myctx-sources`, with the protocol in a module of its own |
| Merge two people | A command in `myctx` |
| Choose the HTTP status of an error | `myctx-http` |

### 2.4 One owner per topic

The files in [`rules/`](../../database/sql/rules/) and
[`tables/`](../../database/sql/tables/) split the database into topics
([decision 0013](0013-sql-layout.md)). **Each topic belongs to one service.** Only that
crate changes its tables or calls its functions that change something. Everyone may read.

No crate border can check this, because SQL is only text for the compiler. So a test
compares the SQL in the services with a list that has one line per topic. The places
that break the rule today are exceptions in that list. Remove them when the code around
them changes.

- `08_files` mixes two questions. Versions, replacing a file and going back to a version
  belong to the records. Stored contents and pages belong to the contents.
- `15_transfers` also has the drafts for the setup of a connection. They belong to the
  sources.
- `myctx-oauth` may report that an assistant signed in. The rest of `09_agents` belongs
  to the records.

Triggers, migrations, tests and the owner commands in `myctx` are exempt. The rule keeps
the code in order. It is not a security boundary
([decision 0011](0011-database-boundary.md)).

### 2.5 Rules inside the crates

- **HTTP and MCP open no transaction.** What must happen together is one function of one
  service. A request may call several services one after the other.
- **Nobody holds a transaction while waiting for a network**
  ([decision 0018](0018-locking.md#22-slow-work)).
- **Errors say what happened, not which HTTP status it has.** New code uses a code and a
  message. Old cases such as `BadGateway` change when somebody works on them.
- **Protocols are a module inside `myctx-sources`.** It reads mailboxes, Paperless and
  emails, has its own error type, and does not know the database or saved connections.
- **`ui/` is a module inside `myctx-web`.** It does not use the API, the app or pages.
  The preview of files moves out of it, because it loads files.
- **`myctx-wire` defines each endpoint once:** method, path, request and response. Today
  the server and the console both write the path.

### 2.6 When to add a crate

Only if it keeps something out that a module cannot, or if another program uses it.
Size, a new feature and build time are no reasons. We expect these cases:

| Crate | Add it when |
| --- | --- |
| Protocols of other systems | A second connector from [#356](https://github.com/ownrun/myctx/pull/356) or later shares code with the first ones |
| Reader for `age` keys, and own options for `myctx-blobs` | Another project uses `myctx-blobs` |
| Background jobs | HTTP or MCP starts such a job by mistake, or many more jobs arrive |
| `myctx-ui` | A second program shows the same buttons and dialogs. We had this crate and removed it in [#185](https://github.com/ownrun/myctx/pull/185) |

### 2.7 The text belongs to the person

**myctx never keeps its own data in the text of a document.** The import of email does so
today: the console reads sender and date from the text, and the import reads the line
`Message-Keys`. Both become fields in the database. Phase 2 of the plan in
[#356](https://github.com/ownrun/myctx/pull/356) is the place for this. The database then
has to know the saved messages of every imported thread, also if nobody follows it.
Documents from before are converted once.

## 3. What we measured

On 2026-12-28 we assigned every function and type to its crate in several splits, with an
index of all references. We compared them with the code and with the past commits.

| Split | Crates | Uses between crates | Public items needed | Lines to compile per past commit |
| --- | --- | --- | --- | --- |
| Today | 16 | 59 | 1465 | 66,100 |
| Earlier proposal | 19 | 73 | 1669 | 65,400 |
| The same with one crate for all services | 16 | 52 | 1657 | 68,100 |

- **More crates do not make changes smaller.** A commit touches 3.3 crates today and 3.5
  in the earlier proposal.
- **Build time is no argument.** After a small change in any crate, the server builds in
  2 to 4 seconds on a fast computer, and the console in 4 to 5.
- **Two small steps bring most of the gain.** We tried both in a copy. With the reader
  for `age` keys in `myctx-config`, the crates for the database need about 45 fewer
  crates from others, and the keys about 60 fewer. Without the server, the database
  tests compile 7 instead of 15 of our crates, in 14 instead of 27 seconds.

The numbers cannot say how easy the code is to understand. That is why we still change
the two names that mislead.

## 4. Alternatives

- **One crate for all services.** It saves almost no public items, because HTTP and MCP
  still need them. It also loses the rules that sign-in does not know records and that
  records do not know stored files.
- **A crate for protocols now.** It needs about 45 more public items, and the server
  still compiles the same code. A module can follow the same rule.
- **Move the login as owner to `myctx-database`.** Then all services depend on it, and
  each change of the SQL compiles them again.
- **Move names and limits of assistants to `myctx-oauth`.** They depend on records and
  circles, and changing them ends approvals.
- **Move the reader for `age` keys to `myctx-keys`.** Then the storage of files depends
  on the encryption of records.
- **Rename all crates.** Six names change about 970 lines in 340 files. Four of them are
  clear enough with the table above.
- **Assign each table to a crate.** Many functions change tables of several topics, so
  the list of exceptions would grow with each new function.
- **Share one API between the console and assistants.** They need different answers.

## 5. Order of work

Each step is useful alone.

1. **Database tests.** They call `myctx-database` directly. Connecting as owner moves
   from `myctx` to `myctx-core`. The tests of the commands move to `myctx`.
2. **Reader for `age` keys.** It moves from `myctx-blobs` to `myctx-config`. Then
   [`deny.toml`](../../deny.toml) lists who may use `myctx-blobs` and each service, as it
   already does for `myctx-core`.
3. **Owners.** Add the test of 2.4 with today's exceptions.
4. **Transactions.** First move the calls in `myctx-http` and `myctx-mcp` that combine
   several steps, and the checks that both have. The others only wrap one function and
   can wait.
5. **Modules.** Separate the protocols in `myctx-sources` and `ui/` in `myctx-web`.
   Define endpoints once.
6. **Names.** Rename `myctx-store` and `myctx-files` in one commit, after
   [#248](https://github.com/ownrun/myctx/pull/248) and
   [#356](https://github.com/ownrun/myctx/pull/356) are merged.

With each step, update [`AGENTS.md`](../../AGENTS.md#layout) and
[the architecture](../architecture.md).
