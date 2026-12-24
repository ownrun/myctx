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
| Find saved information across sources | Main search or `search_documents` | Documents with matching files, pages and field names |
| Browse saved documents without text | Document lists or the same tool with filters only | Readable documents, including an expiry view when requested |
| Find an attachment | Files library or `search_files` | Individual files, newest first |
| Check a connected system | Live feed or `search_sources` | Source records or email threads with import status |
| Review who has access | Agents and Secrets | Agents, documents in scope or approval records |

### 1.2 How specialized searches differ

**File search** requires `vault:read`. The file browser uses
case-insensitive literal substrings in filenames, ordinary file
descriptions and indexed ordinary pages. Parent titles also match with
`context:read`. Space and file kind narrow the list. For example,
`repo review` can match `repo-review.pdf` in document search. In Files,
the space must also match literally, so use `repo-review` to find that
filename. The console can list protected files by name. Agents discover
them through document search. The file browser never matches protected
page text, even with standing approval.

**Live search** sends the query to a connected system. MCP requires
`sources:read`. Agents restricted to selected documents or circles cannot
use connectors. IMAP searches mailbox text with optional folder, sender
and date filters. Paperless evaluates its own query. Live search
leaves records in the source system. Searching an imported copy uses
local document permissions and never queries the original connector.

**Console shortcuts and filters** depend on the current view.

- The command palette matches navigation commands locally and previews
  document search. **Search all** can reuse the preview when the query
  and filters match. Live email search requires a separate action.
  Link and upload pickers use document search.
- **Related documents** suggests readable documents using references,
  predecessors and shared tags.
- The agent access editor filters documents by title or space. Approval
  filters match metadata such as agent, filename and field name, never
  secret values.

## 2. Decision

**Search saved content in one query. Return each document once with
its matching files and fields.** The console and MCP use the same
matching and ranking rules for equivalent queries, filters and
permissions. An agent can see fewer results than its user.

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
| `revieww` | If the spelling is missing from readable documents, it can expand to `review` in those documents. File text still requires a literal match. |
| `code inspection` | A semantic match can find a paraphrase without shared words when the query and source are eligible. |
| No text | Browse by filters without encoding a query or searching attachment text. |

Keyword search normalizes accents and uses the configured languages to
match word stems. A document can also carry aliases, such as a translation
of its title, that make it searchable even with embeddings disabled.
PostgreSQL stores normalized titles, title words, filenames and file
descriptions when the source is written. It normalizes the incoming
query at read time. Access to derived terms follows the live source
permissions. Protected file descriptions stay out of keyword matches.
Changing the normalization rules requires rebuilding both the document
search index and the stored name and description terms so existing records
continue to match new queries.

Space and tag filters can narrow both keyword and semantic search.
All requested tags must be present. An expiry window, an origin or source
prefix filter, or a sort other than relevance keeps a text query on the
keyword path. Quotes, exclusions and `OR` also disable semantic search.

The web app defaults to relevance for text and recent updates for browsing.
Apply filters before taking the highest scoring body matches. Otherwise
an unrelated high score could displace the only matching email. An
explicit sort such as title considers all eligible matches before taking
the requested page.

#### 2.1.2 Long-term goal for relevance

Where permissions are the same, add separate vectors when they measurably
improve retrieval. For long documents, evaluate a title-only vector
alongside the existing title and passage vectors. This would let search
weight title similarity independently. Test both title paraphrases and
facts deep in the body. Weigh any gain in relevance against the extra
indexing, storage and scoring costs before adopting it.

### 2.2 Who can search each source

PostgreSQL requires an enabled account and document read scope
(`context:read`). It combines direct and active circle grants. For an
agent restricted to selected documents or circles, only the intersection
of those grants and the agent's selection is searchable.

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

For example, suppose a protected `private.txt` contains "boarding pass"
and the encoder finds that passage relevant to `airfare`. A console reader
can get a file hit. An agent can find the filename, but the passage cannot
contribute to the agent's results until the user grants **Always allow**
for that agent and file. Revocation removes the hit on the next search
without reindexing. **Allow once** covers a single download and leaves
search unchanged. Unidentified clients can only receive single-use approvals.

### 2.3 When to use embeddings

An embedding represents the meaning of a piece of text as a vector.
Keyword search works independently. For eligible queries, `off` uses
keywords alone, `fallback` tries semantic search after a keyword miss
and `hybrid` runs both paths concurrently. If the encoder is busy, fails,
times out or exhausts its budget, return keyword results.

**What may the service encode?** A background worker indexes eligible
content on behalf of an enrolled user with write access. For a circle's
documents, both the user and the circle must be enrolled. File and field
vectors require file coverage on each applicable enrollment. The
`no-embed` tag excludes the document and all its files and fields from
semantic search.

Protected filenames, protected pages and field keys additionally require
secrets enabled and an explicitly trusted local encoder, both for indexing
and for semantic matching. A loopback address alone is insufficient.
A protected page can be indexed before any agent has approval to search it.

**Which vectors may this caller use now?** The searching user needs
enrollment covering the source and read access through the requesting
client. The worker's permissions never transfer to the caller.

1. Check for stored vectors the caller can read under the selected model
   and filters. If none qualify, skip sending the query to the encoder.
2. Release the database connection. The encoder creates a vector for this
   query. The search does not wait for missing document embeddings to be
   generated and does not cache the query.
3. Before scoring, PostgreSQL rechecks live grants, enrollment, source
   permissions and filters in a new transaction. It checks names and
   passages independently. Checking only the winners would let hidden
   matches displace readable ones.

#### 2.3.1 Changing the embedding model

Each model defines its own coordinate system. Two vectors of the same
length can mean different things. PostgreSQL keeps vectors for several
models side by side. A search picks the active model once, before the
readiness check, and uses that identity for both encoding and scoring.
A switch during inference affects the next request. If the configured
encoder does not match the active identity, use keywords alone.

**What does a model accept?** Today the only input modality is text.
A photo of a receipt can match its filename or words extracted by OCR.
Its appearance contributes nothing to similarity. Raw images, audio and
video never go to the embedding provider. A model that also supports
images still receives only text here. Cross-modal search would require
explicit media inputs, permission and enrollment rules for those inputs,
and an encoder that maps them into the same space as the query.

The deployment supplies encoder endpoints, credentials and local trust.
The database records a name, the versioned vector identity, dimensions,
input modality and trust designation. A name identifies one deployment
profile. Change the served model identifier when weights or preprocessing
change. Changing the passage format requires a new identity too.
Existing single-provider installations keep working until registration.

| State | Fill missing vectors after edits | Serve new searches |
| --- | --- | --- |
| Indexing | Yes | No |
| Active | Yes | Yes |
| Standby | Yes | No |
| Retired | No | No |

```mermaid
flowchart LR
    A[Current model active] --> B[Current active + new indexing]
    B -->|Coverage complete| C[Current standby + new active]
    C -->|Rollback| D[Current active + new standby]
    C -->|End rollback window| E[Current retired + new active]
    E -->|Purge retired vectors| F[New active]
```

Register the existing provider first to keep serving its vectors. The
worker fills each new model in the background. Edits invalidate affected
vectors across models. Each encoder must independently qualify for the
source, including protected text. Maintaining extra models consumes
additional inference budget and storage.

Coverage counts eligible sources with vectors, once per document,
filename, extracted page or field key. It measures indexing progress,
not relevance or any one caller's access. Activation checks for missing
sources and switches the active and standby states in one transaction.
Later edits can temporarily lower coverage again. A standby can return
to service through the same check. Retirement stops new work and retains
vectors. Purging deletes only that retired model's vectors.

### 2.4 How matches become results

**Rank each list independently.** Keyword search weighs title matches,
word coverage and relevance in the readable documents. Semantic search
uses pgvector to compute exact cosine distance over eligible vectors.
The closest qualifying passage or name determines the document's semantic
rank. In the [indexed retrieval experiment](../research/embedding-retrieval.md),
a global approximate index missed readable results, especially for an
agent with a narrow selection.

**Combine by document ID.** Hybrid search uses reciprocal rank fusion.
Each list contributes more for a higher position. A document in both
lists gets both contributions. An exact normalized title gets an extra
first-place contribution, so a freshly saved "Review repo" can lead for
`review repo` even before the worker has indexed it. Apply the result
limit after combining the lists.

A title hit and an attachment hit on the same document produce one result
with the matching attachment. Prefer the keyword preview when both
branches supply one. For the same file, keep the numbered keyword page
if present. A semantic hit can supply a missing page number.

**Generate previews after selecting the page.** A search for
`repo review` and one for `deployment` can point to different paragraphs
in the same document. Carry the expanded keyword terms or semantic
passage offsets through ranking. The snippet itself plays no part in
choosing the winners.

One batch read checks that the caller still has access and that each
selected document still has the version used for ranking. Omit the
preview if either check fails. The same read resolves ordinary keyword
matches from the first matching page recorded during ranking. It checks
the current file, checksum and page under the caller's permissions. If
extraction replaced the text and the literal match disappeared, omit
that passage. Keep the file if its current name or description still
matches. This also prevents a rename from returning an unrelated filename.
Protected names found by keyword search are independent of the ordinary
file preview.

Semantic ranking checks each source through the embedding policies before
scoring. It carries private references through fusion. For the selected
page, PostgreSQL looks up ordinary files in one batch under the caller's
current permissions. The file ID, parent and filename must still agree.
For a protected match, it rechecks the field name or file and the
permission required for the winning page. A name match alone never
authorizes a passage. If both searches match the same file, keep the
first matching keyword page when available. Rows used only for tag counts
or to detect another page get no previews or attachment excerpts.

**Find the part to highlight.** Suppose a long note mentions `repo review`
only near the end. When the note is saved, PostgreSQL records which words
occur in each block of the text eligible for highlighting. When that note
wins a place on the page, PostgreSQL can highlight just the matching area
and nearby context. A different query can select a different area. There
is no saved query, saved result or second copy of the body.

The **passage map** stores character boundaries and word sets for long
bodies. PostgreSQL splits the original text at whitespace and records
both unstemmed words and their stems in the configured languages. It
skips the map if a safe split is unavailable, markup could confuse the
highlighter or a custom dictionary might match across a boundary.
The map works without embeddings, including for documents tagged
`no-embed`. Only a caller who can read the parent document can read it.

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

Indexing must survive a restart. PostgreSQL records what still needs
work. A local wakeup after commit only reduces the wait until the next
poll. Another replica can finish indexing even if it never received the
signal. See [Decision 0007](0007-stateless-server.md) for recovery rules.

```mermaid
flowchart TD
    accTitle: From a committed change to searchable text and vectors
    accDescr: Committed text and names can match immediately. Long notes can have a passage map from the same write. Workers encode eligible sources and recheck them before storing vectors.
    W["Save document or publish file"] --> K["Keyword search of text and names"]
    W -->|Long note| M["Map words to blocks in the same transaction"]
    M --> H["Locate text to highlight after ranking"]
    W -->|Supported file| X["Extract text or import OCR"]
    X --> P["Keyword search of saved pages"]
    W -->|Changed text or names| Q["Queue parent by model in the same transaction"]
    X -->|Saved passages| Q
    Q --> C["Claim as one eligible writer after commit"]
    C --> E["Encode missing inputs"]
    E -->|Budget refused| B["Delay retry and pause this profile"]
    B --> C
    E -->|Vectors ready| V["Recheck access, source and claim"]
    V -->|Still current| S["Store vectors for semantic search"]
```

**What gets queued?** A change invalidates the affected vectors in the
same transaction. PostgreSQL keeps one pending job per document and
model profile. Saving many pages together writes that job once per
document and profile. Each page still has its own passages. The queue
stores identifiers and scheduling state. Idle workers poll the queue
without scanning documents.

**Whose budget applies?** Each claim uses one enrolled writer, preferring
one who can index files. The document's account pays for indexing, so
trying another writer cannot resolve a quota refusal. Defer the job and
pause that profile's worker even if more writes arrive. This can briefly
delay other accounts on the same profile. Other profiles run independently.

**What if access or content changes?** A new edit cancels the old claim.
Before publishing, recheck live permissions and the document version,
file identity and checksum, or field name. Lock the page before the final
claim check because extracted text can change under the same checksum.
[Lock the current claim through commit](0007-stateless-server.md#23-how-does-indexing-recover)
so a late worker cannot publish after another takes over. If the selected
writer changes before completion, let the next writer check for missing
inputs. Abandoned claims expire after a crash.

**When is a backfill needed?** Enrollment and membership changes revisit
affected spaces and linked documents. For example, joining a circle can
grant write access to a document stored in another enrolled circle.
A new model or change to the extractor or protected input policy can
require a pass across enrolled spaces. Reuse current vectors. During a
rolling upgrade, workers with a different input configuration wait for
the current configuration to go idle before taking over the profile.
Otherwise competing workers could repeatedly cancel each other's jobs.

### 2.6 How to keep execution efficient

**One grant lookup for keyword ranking.** PostgreSQL combines direct
and active circle grants in one batch, keeps the strongest role for
each document and applies the requesting agent's selection. Title,
body, file and field matches share that result within one statement.
Filters can only narrow it. An empty set stops the search. The caller
cannot supply the grant list or reuse it on a later request.

Spelling checks use the same readable set before applying result filters.
A word in a readable document outside the selected tags still counts
as correctly spelled. A word found only outside the agent's selection
cannot suppress a correction or appear as a suggestion. Direct SQL
ranking also batches spelling checks across the query's words and skips
the grant lookup for spelling when no word qualifies.

**Score matching text only.** PostgreSQL can use the document full-text
GIN index to find matches. Word rarity still depends on the entire
eligible population, including documents without a hit. Required phrases
and exclusions narrow that population before scoring. Carry each hit's
update time through scoring so breaking ties needs no second scan of the
candidate list.

The full-text index spans all accounts. For a common term, PostgreSQL
can visit many index entries even when the agent can read very few
documents. The [keyword benchmark](../../postgres/benchmarks/keyword_ranking.sql)
compares an owner with an agent restricted to selected shared documents.

The database checks whether the agent has approval to search each
protected file's text.
Ordinary file matches require the vault role and file read scope.
After ranking, row-level security (RLS) checks the selected document
rows and ordinary files before returning metadata and excerpts.
Protected file hits never include excerpts.

**Semantic search uses separate snapshots.** Readiness and scoring
each resolve readable documents in batches. Access can change while the
encoder runs, so scoring checks again after encoding. The document
policies and the result access levels also use batch lookups. Each
check uses the caller's live grants. The final preview
read checks access and versions for the selected page. A smaller page
saves preview work but still requires ranking candidates.

Selecting a search plan or filter grants no access. Helpers running
with owner privileges (`SECURITY DEFINER`) must enforce their own access checks even when called
directly.

**Ordinary file text.** For a narrow document filter or a query without a
usable trigram, read pages in order. Otherwise, probe a GIN index of
three-character sequences in lowercased page text. This narrows the
files to check for a literal substring. Only a complete list of matching
files can rule out other files.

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
in the filtered set contributes a file ID. A single long PDF
can exhaust the budget. In that case, discard the partial list and
check all eligible files so later matches survive. An empty list still
allows a match by filename or description.

The ordered lookup checks the current checksum and supported extractors.
It records the first matching page so only winning files need excerpts.
Imported OCR can supply text without a physical page number.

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
  only the first matching block can also hide a better match later in
  the same document.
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

Rendering only the selected page saves work on off-page hits but adds
a database round trip when previews are needed. In hybrid search,
highlighting waits for both rankings. A slow encoder can make a large
page slower even if PostgreSQL renders fewer highlights. Measure response
time across page sizes alongside database work.

Passage maps trade storage and write time for less text to highlight.
PostgreSQL builds them for existing long documents during migration,
updates them when the indexed body prefix changes and rebuilds them
when search languages change. Deleting the parent removes its map.
The parent ID suffices for lookup because ranking already selected the
documents. There is no separate full-text search across passage maps.

The keyword statement holds document IDs and roles in memory. Its
memory use grows with the readable collection even for a short page.
[Search timings](../operations/search.md#measure-search-latency) separate
the grant lookup from encoding and scoring.

Exact similarity work grows with the number of eligible vectors, even
for a short result list. Revisit exact search if scoring dominates
measured latency.

The trigram index adds storage and write cost. Common terms can incur both the
probe and the ordered lookup. The page budget limits the matches the
helper collects. It cannot bound the work PostgreSQL does to find them.

PostgreSQL stores long page text outside the table and ignores the cost
of loading it, so a scan of every page looks cheaper than the index. The
probe [declares a read cost](../../postgres/migrations/20261223000001_page_read_cost.up.sql)
to correct the estimate.

The physical index covers the whole page table, including protected text.
PostgreSQL can build a bitmap and recheck rows outside the caller's
readable set. Only authorized ordinary files can enter the candidate
list, but scan time can depend on matches in other accounts.

When access rules change, verify that a caller can still find an allowed
name without a hidden passage affecting the results. Test revoked grants
and narrower scopes on a reused query plan. Count page reads and highlights
to detect unnecessary work. Revisit the strategy if a few large files
routinely exhaust the budget or rare searches start reading unrelated pages.

The [search migration](../../postgres/migrations/20261220000030_search_execution.up.sql)
installs the attachment index and builds passage maps in one transaction.
Both operations can block writes until commit. The
[preview benchmarks](../research/search-previews.md) measure the read
savings and the additional work on edits.
