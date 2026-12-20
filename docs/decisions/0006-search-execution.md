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

## 2. Decision

**One query searches across permitted sources and returns one result per
document with its matching files and fields.** The console and MCP share
a [search coordinator](../../server/myctx-store/src/documents.rs).
Both clients apply the same matching and ranking rules for equivalent
queries, filters and permissions. An agent can see fewer results than its user.

```mermaid
flowchart TD
    accTitle: From a single query to document results
    accDescr: Both clients use the same search rules. Each retrieval path checks access before ranking. Matches are grouped by document before the result limit applies.
    C["Console"] --> Q["Query and caller"]
    M["MCP agent"] --> Q
    Q --> K["Keyword search of permitted sources"]
    Q -->|When eligible| S["Similarity over permitted vectors"]
    K --> R["Group matches and rank documents"]
    S --> R
    R --> P["Apply the result limit and include match details"]
```

### 2.1 What can match

Encode a document title with its body because both share the same read
permission. Encode filenames separately from file text because the two
can have different permissions and become available at different times.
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

For example, `repo review` can match the title "Review a repository" or
the filename `repo-review.pdf`. A keyword page hit requires the words
together in that order. A semantic hit can come from a paraphrase.
Unquoted `OR` and exclusions such as `-draft` use the document parser
and skip files and fields.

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
Keyword search works independently. For [eligible queries](../architecture.md#semantic-search),
`fallback` tries semantic search after a keyword miss and `hybrid` runs
both paths concurrently. If the encoder is busy, fails, times out or
exhausts its [budget](../operations/quotas.md#set-limits), return keyword
results.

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

### 2.5 When changes become searchable

A committed title or filename can match immediately. Extracted text
becomes searchable by keyword when extraction saves it. Embeddings
can lag both events.

```mermaid
flowchart TD
    accTitle: From a committed change to searchable text and vectors
    accDescr: Committed text and names can match immediately. Extraction adds page text later. Workers encode eligible sources and recheck them before storing vectors.
    W["Save document or publish file"] --> K["Keyword search of text and names"]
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
