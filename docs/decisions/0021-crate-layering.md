# Make the server one crate, with modules by topic

**Proposed.**

## 1. Context

The server is one program with one database. Its code is split into many crates, and
most of these borders are artificial:

- **Nobody uses the parts alone.** The program and the API tests always need
  all of `myctx-store`, `myctx-files`, `myctx-oauth`, `myctx-sources`, `myctx-http` and
  `myctx-mcp`.
- **They cut through the topics.** If we group the server code only by what uses what, we
  get groups such as sources, files, sign-in and records. Each one is spread over a
  service, `myctx-http`, `myctx-mcp` and `myctx-wire`. A typical change touches three
  crates.
- **They do not protect what matters.** The services share almost no Rust code, but they
  share the database. `myctx-files` and `myctx-sources` add records with their own SQL,
  and no crate border can see that.
- **They hide unused code.** Everything that another crate needs is `pub`, so the
  compiler cannot say what nobody uses. For the same reason we merged the crates of
  the console in [#185](https://github.com/ownrun/myctx/pull/185).
- **Names mislead.** Since [decision 0019](0019-standalone-files.md) a file is a record,
  and `myctx-store` owns it. `myctx-files` only moves the bytes.

## 2. Decision

### 2.1 A crate needs a user of its own

**A part is a crate only for one of these reasons.** Everything else is a module. Size,
build time, a layer or a feature are no reasons.

1. Something uses it without the rest.
2. It must stay usable outside of myctx.
3. It reads text from strangers, and needs neither the network nor the database for that.

| Crate | What it has | Who uses it without the server |
| --- | --- | --- |
| `myctx` | The server and the owner commands. New: `myctx-store`, `myctx-files`, `myctx-oauth`, `myctx-sources`, `myctx-http` and `myctx-mcp` | |
| `myctx-database` | The SQL files, migrations, connections, and the encryption of texts and logins. New: `myctx-core` and `myctx-keys` | The database tests |
| `myctx-blobs` | Encrypted bytes on a disk or in S3. New: creating, rotating and recovering the keys of a store | Nobody yet. It must stay usable without myctx |
| `myctx-email` | New: reads the raw bytes of an email | Only the server, but it reads text from strangers |
| `myctx-config` | Settings and key files | `myctx-blobs` and `myctx-database` |
| `myctx-types` | Names, IDs and other values with a rule | All others |
| `myctx-wire` | What the console and the server say to each other | The console |
| `myctx-web` | The console | It runs in the browser |
| `myctx-text` | Markdown and differences | Only the console, but it reads text from strangers and must not need a browser |

**`myctx-email` only reads.** It returns the sender, date, subject, text and attachments.
Tags, keys and the text of the new document stay in `sources`, because they depend on the
connection.

**The keys of a store belong to the store.** Today the code is in the commands of `myctx`,
although it needs nothing else from the server. The commands keep the output and the
backup list, which needs all settings.

These parts look separate but stay modules:

| Part | Why |
| --- | --- |
| Clients for IMAP and Paperless | They need our settings, logins and errors. Only `sources` uses them |
| Client for sign-in (OIDC) | It also finds and creates people |
| Client for embeddings | Small, and only the search uses it |
| Safe work with folders, and the S3 client | Only `myctx-blobs` needs most of it |
| Types of the MCP tools | They are built from the results of `records` |
| Logic of the console pages | It uses the API and the dialogs of the console |

### 2.2 The server has one module per topic

| Module | Question | Owns |
| --- | --- | --- |
| `auth` | **Who is calling?** | People, sign-in, sessions, invites |
| `records` | **What is there, and who may see it?** | Documents and files with their versions, links, circles, sharing, search, trash, and everything a person sets for an assistant |
| `contents` | **Where are the bytes?** | Uploads, downloads, stored contents, the text inside a file, cleaning up |
| `sources` | **What comes from other systems?** | Connections, their logins, live lists, import and sync |

Each topic keeps its work, its HTTP handlers and its MCP tools in one place, for example
`sources/http.rs` and `sources/tools.rs`. The parts that all topics share have modules of
their own: `http` for sessions, headers, the router and error pages, `mcp` for the
protocol, and `commands` for the owner.

A change to email sources is then a change in `sources`, and not in four crates.

### 2.3 Where does it go?

| Change | Module |
| --- | --- |
| Rename a file, go back to an earlier version | `records`. No bytes move |
| Upload a new version of a file | `contents` stores the bytes, then `records` adds the version |
| Read the text of a PDF for search | `contents`. The search itself is in `records` |
| Name an assistant, or limit it to three documents | `records` |
| Connect a calendar, with its page and its tools | `sources` |
| Merge two people | `commands` |

### 2.4 Rules that CI checks

One crate makes it easier to reach into another part. So a small test in CI replaces the
borders that we lose. It checks the paths in the code and the SQL:

1. **Order of topics.** `sources` may use `contents` and `records`. `contents` may use
   `records`. `records` and `auth` use no other topic, except in their handlers and tools.
2. **One owner per SQL topic.** The files in [`rules/`](../../database/sql/rules/) split
   the database into topics ([decision 0013](0013-sql-layout.md)). Only the module that
   owns one changes its tables. Everyone may read. Today's exceptions are in a list that
   gets shorter. Triggers, migrations, tests and owner commands are exempt.
3. **HTTP and MCP stay outside.** Only handlers and `http` use `axum`. Only tools and
   `mcp` use `rmcp`. Neither has SQL or opens a transaction. What must happen together
   is one function of a topic.

These rules keep the code in order. The security boundary stays in the database
([decision 0011](0011-database-boundary.md)). The crates `myctx-blobs` and `myctx-config`
still cannot reach it.

### 2.5 The text belongs to the person

**myctx never keeps its own data in the text of a document.** The import of email does so
today: the console reads sender and date from the text, and the import reads the line
`Message-Keys`. Both become fields in the database. Phase 2 of the plan in
[#356](https://github.com/ownrun/myctx/pull/356) is the place for this. The database then
has to know the saved messages of every imported thread, also if nobody follows it.
Documents from before are converted once.

## 3. What we measured

On 2026-12-28 we compared several splits with an index of all references and with the
past commits:

| Split | Crates | Uses between crates | Functions, types and constants used across crates | Crates per commit |
| --- | --- | --- | --- | --- |
| Today | 16 | 59 | 1482 | 3.3 |
| One crate per topic | 14 | 73 | 1250 | 3.1 |
| One crate for the four services | 13 | 40 | 1480 | 2.9 |
| **This decision**, without `myctx-email` | **8** | **15** | **1026** | **2.0** |

We also tried it. In a copy we merged the server into one crate, together with
`myctx-core`, `myctx-keys` and `myctx-database`. It compiled after small changes to paths,
and the unit tests that need no database passed.

| Time on a fast computer | Today | One crate |
| --- | --- | --- |
| Build after a small change | 2.2 to 4.1 s | 2.7 to 2.8 s |
| Build from scratch | 31 s | 34 s |
| Build the unit tests of the store after a small change | 0.6 s | 2.7 s, with all others |

In another copy of today's crates we took out `myctx-email` and moved the keys of a store.
Everything on the server compiled, and the unit tests of the changed crates passed.
`myctx-email` has about 700 lines and needs 72 crates from others. `myctx-sources` needs
290.

In the first copy, the compiler reported about 40 functions, fields and variants that the program never
uses. Some of them are only for tests.

**What gets worse:** the unit tests of one part build more slowly, and the compiler no
longer stops a wrong use between two parts of the server. The test in 2.4 has to do that.

## 4. Alternatives

- **Keep the crates and fix their borders.** They would still cut through each topic, for
  borders that nobody needs.
- **One crate per topic.** The topics share sessions, errors and the router, so these
  would need two or three more crates. Modules give the same order without that.
- **One crate for the four services.** HTTP and MCP still need everything from it, so
  nearly the same functions stay `pub`.
- **More crates**, for protocols, `age` keys or the widgets of the console. We measured
  these three. They need about 200 more public items and make no typical change smaller.
- **Put `myctx-database` into the server too.** Then the database tests compile the whole
  server, as today.
- **Put `myctx-wire` into `myctx-types`.** Then the storage and the database would also
  know the API of the console.

## 5. Order of work

Each step is useful alone.

1. **Database tests.** They call `myctx-database` directly, not the commands of `myctx`.
   In a copy they then built in 14 instead of 27 seconds.
2. **Reader for `age` keys.** It moves from `myctx-blobs` to `myctx-config`, so the
   database code no longer needs the S3 client.
3. **What can leave the server now.** Take out `myctx-email`, and move the keys of a store
   to `myctx-blobs`.
4. **Database layer.** `myctx-core` and `myctx-keys` become modules of `myctx-database`.
5. **The test of 2.4**, with today's exceptions.
6. **The server.** Move the six crates into `myctx` in one mechanical change, after
   [#248](https://github.com/ownrun/myctx/pull/248) and
   [#356](https://github.com/ownrun/myctx/pull/356) are merged. Then remove what the
   compiler reports as unused.
7. **Topics.** Move handlers and tools to their topic, one topic at a time. Start with
   `sources`. Endpoints are then defined once in `myctx-wire`, for the server and the
   console.

With step 6, update the layout and the rule for HTTP in [`AGENTS.md`](../../AGENTS.md),
[`deny.toml`](../../deny.toml), [`clippy.toml`](../../clippy.toml) and
[the architecture](../architecture.md).
