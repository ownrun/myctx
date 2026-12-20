# Unified, permission-aware search

**Proposed**

<!-- contents -->
**Contents** &nbsp; [1. Context](#1-context) | [2. Decision](#2-decision) | [3. Alternatives considered](#3-alternatives-considered) | [4. Consequences](#4-consequences)
<!-- /contents -->

## 1. Context

A person searching for `repo review` may remember a document title, a
filename or a sentence inside a PDF. They should be able to use the same
query in the console or through an MCP agent without choosing where to look.
An agent may be able to find the PDF by name while lacking permission to
match a single word inside it.

[Decision 0004](0004-search-architecture.md) keeps retrieval in PostgreSQL.
This decision defines what may contribute to a result, including its rank.

### 1.1 Which search to use

The entry point determines where the query goes, what a result represents
and which permissions apply. Only document search uses embeddings.

| Intent | Entry point | What comes back |
| --- | --- | --- |
| Find saved information across sources | Main search or [`search_documents`](../../server/myctx-mcp/src/tools/documents.rs) | Documents with matching files, pages and field names |
| Browse saved documents without text | Document lists or the same tool with filters only | Readable documents, including an expiry view when requested |
| Find an attachment | Files library or [`search_files`](../../server/myctx-mcp/src/tools/files.rs) | Individual files, newest first |
| Check a connected system | Live feed or [`search_sources`](../../server/myctx-mcp/src/tools/sources.rs) | Source records or email threads with import status |
| Review who has access | [Agents](../sharing.md#agent-access) and [Secrets](../sharing.md#vault-access-and-attachments) | Agents, documents in scope or approval records |

### 1.2 How specialized searches differ

**File search** requires `vault:read`. The [file browser](../../server/myctx-store/src/lib.rs)
uses case-insensitive literal substrings in filenames, ordinary file
descriptions and indexed ordinary pages. Parent titles also match with
`context:read`. Space and file kind narrow the list. For example,
`repo review` can match `repo-review.pdf` in document search. In Files,
the space must also match literally, so use `repo-review` to find that
filename. The console can list protected files by name. Agents discover
them through document search. The file browser never matches protected
page text, even with standing approval.

**Live search** can send the query to the user's [connected systems](../operations.md#enable-imap-or-paperless-ngx).
MCP requires `sources:read`. Agents restricted to selected documents or
circles cannot use connectors. [IMAP](../../server/myctx-sources/src/imap.rs)
uses mailbox text search with optional folder, sender and date filters.
[Paperless](../../server/myctx-sources/src/paperless.rs) evaluates its own
query. A live search does not import records. Searching an imported copy
uses local document permissions and never queries the original connector.

**Console shortcuts and filters** depend on the current view.

- The command palette matches navigation commands locally and previews
  document search. [Search all](../../server/myctx-console/ui/src/lib/documentSearch.ts)
  can reuse that preview for the same request. Live email search requires
  a separate action. Link and upload pickers use document search.
- [Related documents](../../server/myctx-store/src/documents/relations.rs)
  uses references, predecessors and shared tags to suggest readable documents.
- The [agent access editor](../../server/myctx-store/src/agents.rs) filters
  documents by title or space. Approval filters match metadata such as
  agent, filename and field name, never secret values.

## 2. Decision

**Search saved content in one query. Return each document once with
its matching files and fields.** The console and MCP share a
[document search coordinator](../../server/myctx-store/src/documents.rs).
Both clients apply the same matching and ranking rules for equivalent
queries, filters and permissions. An agent can see fewer results than its user.

```mermaid
flowchart TD
    accTitle: From a single query to document results
    accDescr: Both clients check access before ranking. After selecting the page, a single read rechecks permissions and versions before rendering document previews.
    C["Console"] --> Q["Query and caller"]
    M["MCP agent"] --> Q
    Q --> K["Keyword search of permitted sources"]
    Q -->|When eligible| S["Similarity over permitted vectors"]
    K --> R["Group matches and rank documents"]
    S --> R
    R --> P["Select the requested page"]
    P --> H["Recheck access and versions for document previews"]
```

### 2.1 What can match

**Keep separate vectors wherever permissions differ.** A document title
currently gives context to each body passage. Both share the same read
permission. Filenames and file text have independent vectors because
they can have different permissions and become available at different times.
A filename match alone supplies no page number and implies no right to
open the file.

| Source | Keyword match | Input to the embedding model when eligible |
| --- | --- | --- |
| Document title and body | Rank title words separately from body text | Title with each body passage, or title alone for an empty body |
| Tags and aliases | Contribute to document ranking | No separate vector |
| Filename | Normalized substring, even before extraction | Name alone |
| Ordinary file description | Normalized substring | None |
| Extracted text or OCR | First case-insensitive literal match in page order | Each passage separately, without the filename |
| Top-level secret field name | Normalized substring | Key alone |
| Secret field value | Never | Never |

#### 2.1.1 Query syntax and filters

| Query | Matching behavior |
| --- | --- |
| `repo review` | Full-text search can match some or all words. A separate title check matches all words in any order with prefix matching for longer words, as in "Review a repository". Page text requires the words together in order. |
| `"repo review"` | The document parser requires the phrase using its text rules. A single quoted phrase also searches names and literal file text. |
| `review OR audit` or `review -draft` | Search document text and metadata only. Unquoted `OR` allows alternatives. A minus sign excludes a word or quoted phrase. |
| `reveiw` | A word missing from readable documents can expand to similar words in those documents. Typo tolerance does not extend to literal file matches. |
| `code inspection` | A semantic match can find a paraphrase without shared words when the query and source are eligible. |
| No text | Browse by filters without encoding a query or searching attachment text. |

[Language settings](../operations/search.md#choose-search-languages)
control stemming. Accent normalization and [multilingual aliases](../operations/search.md#add-multilingual-search-terms)
also help keyword retrieval. For example, an alias can match a translated
term even when embeddings are disabled.

Space and tag filters can narrow both keyword and semantic search.
All requested tags must be present. An expiry window, an origin or source
prefix filter, or a sort other than relevance keeps a text query on the
keyword path. Quotes, exclusions and `OR` also disable semantic search.

#### 2.1.2 Long-term goal for relevance

Where permissions are the same, add separate vectors when they measurably
improve retrieval. For long documents, evaluate a title-only vector
alongside the existing title and passage vectors. This would let search
weight title similarity independently.
Compare [search quality](../research/search-quality.md) on title paraphrases
and facts deep in the body against the current approach. Weigh any gain
against extra indexing, storage and scoring costs before adopting it.

### 2.2 Who can search each source

PostgreSQL requires an enabled account and document read scope
(`context:read`). It combines direct and active circle grants, then
intersects them with any [agent selection](../sharing.md#agent-access).
A vault-only token can look up restricted parent metadata but cannot run
document search. When a query includes archived documents, their text
can match. Files and fields always require an active parent.

```mermaid
flowchart TD
    accTitle: Which parts of a readable document can match
    accDescr: Ordinary files require file read access. Protected names are discoverable with secrets enabled. Matching protected contents needs console access or a standing approval for this agent and file.
    D["Readable document in caller scope"] --> B["Title, body, tags and aliases"]
    D -->|"vault:read"| F["Ordinary filenames, descriptions and pages"]
    D -->|Secrets enabled| N["Protected filenames and field keys"]
    N -->|Console reader| T["Protected page hit without excerpt"]
    N -->|Always allow for this agent and file| T
```

**An inaccessible passage cannot produce a hit or improve its rank.**
Ordinary file matches require `vault:read` and can include keyword excerpts.
With secrets enabled, a document reader can discover protected filenames
and top-level field names even without ordinary file access. Protected
pages never return excerpts. Secret field values stay outside search
even after an approved read.

In the [search test](../../server/myctx-e2e/tests/e2e_pg18/semantic_search.rs),
a protected `private.txt` contains "boarding pass". The test encoder maps
`airfare` to that passage. A console reader gets a file hit. An agent can
find the name but gets no hit for `airfare` until the user grants
[**Always allow**](../sharing.md#vault-access-and-attachments) to that agent
for that exact file. Revocation removes the hit on the next search without
reindexing. **Allow once** covers a single download and leaves search
unchanged. Unidentified clients can only receive single-use approvals.

### 2.3 When to use embeddings

An embedding represents the meaning of a piece of text as a vector.
Keyword search works independently. For [eligible queries](#211-query-syntax-and-filters),
`off` uses keywords alone, `fallback` tries semantic search after a keyword
miss and `hybrid` runs both paths concurrently. If the encoder is busy,
fails, times out or exhausts its [budget](../operations/quotas.md#set-limits),
return keyword results.

**What may the service encode?** The [worker](../../server/myctx-store/src/embeddings/index.rs)
indexes eligible content on behalf of an enrolled user with write access.
For a circle's documents, both the user and the circle must be
[enrolled](../setup.md#enroll-and-verify). File and field vectors require
file coverage on each applicable enrollment. The `no-embed` tag excludes
the document and all its files and fields from semantic search.

Protected filenames, protected pages and field keys additionally require
secrets enabled and an explicitly trusted local encoder, both for indexing
and for semantic matching. A loopback address alone is insufficient.
A protected page can be indexed before any agent has approval to search it.

**Which vectors may this caller use now?** The searching user needs
enrollment covering the source and read access through the requesting
client. The worker's permissions never transfer to the caller.

1. Check for [visible vectors](../../server/myctx-store/src/embeddings/ready.sql)
   compatible with the configured model and request filters. If none exist,
   skip sending the query to the encoder.
2. Release the database connection while the encoder processes the query.
3. In a new transaction, [row-level security](../../migrations/20261220000025_scope_embedding_visibility.up.sql)
   rechecks live grants, enrollment, source permissions and filters **before
   scoring**. The [file and field policy](../../migrations/20261220000024_embedding_visibility.up.sql)
   checks names and passages independently. Checking only the winners
   would let hidden matches displace readable ones.

### 2.4 How matches become results

For relevance sorting, prioritize exact normalized titles so a freshly
saved "Review repo" can lead for `review repo` before indexing finishes.
For semantic matches, pgvector computes [exact cosine distance](../../server/myctx-store/src/embeddings/rank.sql)
over eligible vectors. The closest qualifying passage or name determines
the document's semantic rank.

Hybrid search merges the ranked lists by document ID before applying
the result limit. A document that matches by both title and attachment
appears once, with the attachment still visible. The [ranking rules](../architecture.md#semantic-search)
define how to combine ranks and choose snippets and page numbers.

**Generate document previews after selecting the page.** A search for
`repo review` and one for `deployment` can point to different paragraphs
in the same document. At write time, index the words. At search time,
carry the [expanded keyword terms](../../migrations/20261220000030_search_previews.up.sql)
or semantic passage offsets through ranking. Neither branch needs a
rendered snippet to decide which documents win.

For the selected documents, [one batch read](../../server/myctx-store/src/search_previews.sql)
checks current access and requires the same document version. If either
check fails, omit that preview. Rows used only for tag counts or to detect
another page get no preview. Attachment excerpts still come from the
first matching page lookup.

**Find the part to highlight.** Suppose a long note mentions `repo review`
only near the end. When the note is saved, PostgreSQL records which words
occur in each block of the text eligible for highlighting. When that note
wins a place on the page, PostgreSQL can highlight just the matching area
and nearby context. A different query can select a different area. There
is no saved query, saved result or second copy of the body.

The [passage map](../../migrations/20261220000031_preview_passages.up.sql)
stores character boundaries and word sets for long bodies. It uses the
original text with the configured languages and the simple dictionary.
It works without embeddings, including for documents tagged `no-embed`.
Only a caller who can read the parent document can read the map.

The document index still decides matches and ranking. For a keyword
preview, locate **all** blocks containing any expanded term. If the
matches cluster together, include neighboring blocks so a boundary
does not cut off the other half of a phrase. If no block matches, a
title or tag can still explain the hit. Return the usual opening excerpt
without running the highlighter. If hits are far apart, the map is
missing or incompatible, or the shorter text yields no highlight, use
the original headline calculation. The surrounding words can change.
Semantic excerpts continue to use their own passage offsets.

### 2.5 When changes become searchable

A committed title or filename can match immediately. Extracted text
becomes searchable by keyword when extraction saves it. Embeddings
can lag both events.

```mermaid
flowchart TD
    accTitle: From a committed change to searchable text and vectors
    accDescr: Committed text and names can match immediately. Long notes can have a passage map from the same write. Workers encode eligible sources and recheck them before storing vectors.
    W["Save document or publish file"] --> K["Keyword search of text and names"]
    W -->|Long note| M["Map words to blocks in the same transaction"]
    M --> H["Locate text to highlight after ranking"]
    W -->|Supported file| X["Extract text or import OCR"]
    X --> P["Keyword search of saved pages"]
    W -->|Eligible text or names| E["Encode after commit"]
    X -->|Eligible passages| E
    E --> V["Recheck access and source version"]
    V -->|Still current| S["Store vectors for semantic search"]
```

Changes to indexed text invalidate affected vectors and wake local workers
after commit. Workers [also poll](../operations/search.md#check-indexing)
and recheck the document version, file identity and checksum, or field
name before storing results. If the source changed, discard the stale work.
A keyword hit alone does not establish that indexing finished.

### 2.6 How to keep execution efficient

Both paths use [the same grant lookup](../../migrations/20261220000027_keyword_search.up.sql)
to resolve readable documents in batches. Several stages can each run
the lookup, so a query can require multiple authorization passes.
Protected keyword search checks content approval per file and bypasses
the ordinary file probe. A smaller result limit alone cannot bound the
work needed to rank matches.

**Long-term goal for authorization.** Where practical, resolve readable
documents once per caller and database snapshot. Derive separate sets of
permitted names and passages from those documents and reuse them during
retrieval and ranking. Never carry those sets into a new snapshot. After
the encoder returns, resolve access again so a revocation during encoding
takes effect before scoring.

PostgreSQL row-level security (RLS) enforces access. Transaction settings
`myctx.keyword_search` and `myctx.embedding_search` select plans and filters
and grant no access. Helpers running with owner privileges
(`SECURITY DEFINER`) must enforce their own access checks even when called
directly.

**Ordinary file text.** For a narrow document filter or a query without a
usable trigram, read pages in order. Otherwise, probe the
[trigram GIN index](../../migrations/20261220000029_attachment_index.up.sql)
on lowercased page text. The index accelerates literal matches.
Only a complete list of matching files can rule out other files.

```mermaid
flowchart TD
    accTitle: Choosing which ordinary files need page reads
    accDescr: A complete probe narrows the search to matching file IDs. An empty probe skips further page reads. If the probe is skipped or fills its budget, check all eligible files in page order.
    Q{"Use the index?"}
    Q -->|No| A["All eligible files"]
    Q -->|Yes| I{"Index probe result"}
    I -->|Budget reached| A
    I -->|Below budget with hits| C["Listed files passing request filters"]
    I -->|No hits| N["Skip further page reads"]
    A --> P["Read in order and stop at the first match per file"]
    C --> P
```

**The budget counts matching pages.** Each readable matching page
contributes a file ID before document filters apply. A single long PDF
can exhaust the budget. In that case, discard the partial list and
check all eligible files so later matches survive. An empty list still
allows a match by filename or description.

The ordered lookup checks the current checksum and supported extractors.
It builds the excerpt from the first matching page. Imported OCR can
supply text without a physical page number.

**Index access.** A direct `LIKE` filter under page RLS did not use the
index in our tests. PostgreSQL restricts moving `LIKE` ahead of
security checks because the operator is not leakproof.

The probe runs with owner privileges. Before counting a page toward
the budget, it checks document and vault read scopes, live user
and agent access, an active parent and a current, unprotected file.
It can return only eligible file IDs or a signal to use the ordered
lookup for all eligible files. The caller reads the matching pages and
builds excerpts under RLS.

## 3. Alternatives considered

- **Separate searches by source** force callers to guess where a match lives
  and reconcile duplicate documents themselves.
- **One vector for a file and its name** could let protected text change
  the ranking of a name that an agent may discover.
- **A fixed preview on save** misses hits deep in the body. Selecting
  only the [first matching block](../research/search-previews.md) can
  also hide a better match later in the same document.
- **Mapping positions in the ranking index back to the body** is unreliable.
  It combines normalized titles, tags, aliases and body text across
  languages. PostgreSQL also caps positions and occurrences per word.
  A word can remain searchable after its exact location has been lost.
- **Full-text search on pages** would lose literal fragments such as part
  of a reference number.
- **Scanning every file in page order** makes rare matches and misses expensive.
- **Sorting all matching pages** loses early exit on common terms.
  A long file can contribute many rows when only one page will be shown.

## 4. Consequences

The keyword and semantic branches can observe different committed
changes. Query text can reach the configured encoder, including
a remote provider. Keep secrets out of queries and discoverable names.
See the [trust boundaries](../architecture.md#trust-boundaries).

Rendering the selected page saves work on off-page hits and adds a
database round trip when document previews are needed. In hybrid search,
keyword highlighting used to run while the encoder worked. It now waits
for both rankings. A slow encoder can therefore make a large page slower
even when PostgreSQL renders fewer headlines. Measure
[response time across page sizes](../research/search-previews.md#4-hybrid-search)
alongside database work.

Passage maps trade storage and write time for less text to highlight.
PostgreSQL builds them for existing long documents during migration,
updates them when the indexed body prefix changes and rebuilds them
when search languages change. Deleting the parent removes its map.
The parent ID suffices for lookup because ranking already selected the
documents. There is no separate full-text search across passage maps.
See the [measured read and write costs](../research/search-previews.md#5-persisted-passage-maps).

Exact similarity work grows with the number of eligible vectors, even
for a short result list. Revisit the [choice of exact search](0004-search-architecture.md)
if scoring dominates measured latency.

The trigram index adds storage and write cost. Common terms can incur both the
probe and the ordered lookup. The page budget limits the matches the
helper collects. It cannot bound the work PostgreSQL does to find them.

The physical index covers the whole page table, including protected text.
PostgreSQL can build a bitmap and recheck rows outside the caller's
readable set. Only authorized ordinary files can enter the candidate
list, but scan time can depend on matches in other accounts.

When access rules change, test [name and passage visibility](../../tests/20_target_embeddings.sql)
and [scope changes](../../tests/22_search_scope_checks.sql) alongside the
owner lookup. Verify [visibility and index use](../../tests/24_attachment_index.sql),
[early exit](../../tests/23_keyword_search.sql) and
[ranking work](../../server/myctx-e2e/tests/e2e_pg18/search_workload.rs)
with operation counts. Revisit the strategy if a few large files routinely
exhaust the budget or rare searches start reading unrelated pages.
