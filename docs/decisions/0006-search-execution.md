# Unified, permission-aware search

**Proposed.** [Decision 0023](0023-tools-for-assistants.md) added connected accounts to the search of assistants, as places that they have to name.

## 1. Context

A person searching for `repo review` may remember a document title, a
filename or a sentence inside a PDF. They should be able to use the same
query in the console or through an MCP agent without choosing where to look.
An agent may be able to find the PDF by name while lacking permission to
match a single word inside it. The sentence can also be at the very end of a
long text.

[Decision 0004](0004-search-architecture.md) keeps retrieval in PostgreSQL.
This decision defines what may contribute to a result, including its rank.
Documents and files are [records in one table](0019-standalone-files.md), so
one search finds both.

### 1.1 Which search to use

The entry point determines where the query goes, what a result represents
and which permissions apply. Only document search uses embeddings.

| Intent | Entry point | What comes back |
| --- | --- | --- |
| Find saved information across sources | Main search or `search` | Documents and files, each as a result of its own, with the page that matched |
| Browse saved records without text | Lists or the same tool with filters only | Records the caller can find, including an expiry view when requested |
| Browse files | Files library or `search` with `kind: file` | Files only, last changed first |
| Check a connected system | Live feed or `search` with `in: [mail]` or `in: [connected_files]` | Mails, by thread, or documents of Paperless, with import status |
| Review who has access | Agents and approvals | Agents, records in scope or approvals |

### 1.2 How specialized searches differ

**File search** uses the [same function](../../crates/myctx-schema/sql/rules/11_search.sql)
as the main search, limited to files, and adds filters such as the type of
file. So `repo review` finds `repo-review.pdf` in both. An assistant that may
only find files gets their names, and no hit from their description or pages.

**Live search** sends the query to a connected system. An assistant can
search only accounts that are set to [Allow](../permissions.md#use-connected-accounts) for it. Agents restricted to selected documents or circles cannot
use it. IMAP searches mailbox text with optional folder, sender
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
- The agent access editor filters records by title or space.

## 2. Decision

**Search saved content in one query. Return each document and each file
once.** The console and MCP use the same matching and ranking rules for
equivalent queries, filters and permissions. An agent can see fewer results
than its user.

```mermaid
flowchart TD
    accTitle: From a single query to results
    accDescr: Both clients check access before ranking. Keyword search and similarity run on what the caller may use. After selecting the page, a single read checks permissions and revisions again before it makes the previews.
    C["Console"] --> Q["Query and caller"]
    M["MCP agent"] --> Q
    Q --> K["Keyword search of permitted sources"]
    Q -->|When eligible| S["Similarity over permitted vectors"]
    K --> R["One hit for each record, ranked"]
    S --> R
    R --> P["Select the requested page"]
    P --> H["Check access and revisions again, then make the previews"]
```

### 2.1 What can match

**Keep what everybody who finds a record may see apart from what only a
reader may see.** They are in different tables, so a word in a hidden text
cannot leak through a title match. A filename match alone supplies no page
number and implies no right to open the file.

| Source | Keyword match | Input to the embedding model when eligible |
| --- | --- | --- |
| Title or filename | Words, and ranked above the text. For a file also a part of the name | With each chunk of the text, or alone if there is no text |
| Tags and prefix | Words | No separate vector |
| Search aliases | Words, only for readers | No separate vector |
| Text of a document, description of a file | Words, anywhere in the text | Each chunk, with the title |
| Extracted text or OCR of a file | First page with every word, as written or by its stem | Each chunk of a page, without the filename |

PostgreSQL derives all of it from the records:

| Table | Holds | Used by |
| --- | --- | --- |
| [`record_titles`](../../crates/myctx-schema/sql/tables/11_search.sql) | Words of title, tags and prefix | Everybody who can find the record |
| [`record_words`](../../crates/myctx-schema/sql/tables/11_search.sql) | The same words, aliases and all words of the text, [in parts](#213-how-a-long-text-is-cut) | Readers |
| [`preview_passages`](../../crates/myctx-schema/sql/tables/11_search.sql) | Which words are in which block at the start of a text, to find the excerpt | Readers |
| [`search_vocab`](../../crates/myctx-schema/sql/tables/11_search.sql) | Every word of the texts that are not sensitive, for typing errors | Only the search function. It suggests a word only if a text that the caller can read has it |
| [`record_pages`](../../crates/myctx-schema/sql/tables/08_files.sql) | Text of a file with its words | Readers of the file |
| [`record_chunks`](../../crates/myctx-schema/sql/tables/12_embeddings.sql) | Vectors, with the place in the text | Readers who are enrolled |

#### 2.1.1 Query syntax and filters

| Query | Matching behavior |
| --- | --- |
| `repo review` | Full-text search can match some or all words. A separate title check matches all words in any order with prefix matching for longer words, as in "Review a repository". Page text requires every word on one page, in any order. |
| `"repo review"` | The phrase must be in the title, tags or text, as written or by its stems. Several phrases can be in different places of a text. File text requires the phrase as written, ignoring case, accents and punctuation. |
| `review OR audit` or `review -draft` | Search titles and texts, but not the pages of files. Unquoted `OR` allows alternatives. A minus sign excludes a word or quoted phrase, wherever it is in the text. |
| `revieww` | If no readable text has this spelling, it can expand to `review`. File text gets no spelling correction. |
| `code inspection` | A semantic match can find a paraphrase without shared words when the query and source are eligible. |
| No text | Browse by filters without encoding a query or searching texts. |

Keyword search normalizes accents and uses the configured languages to
match word stems. A document can also carry aliases, such as a translation
of its title, that make it searchable even with embeddings disabled.
PostgreSQL stores the normalized words when the source is written, and
normalizes the query when somebody searches. A new rule for normalizing
needs a rebuild of all stored words, so that existing records continue to
match. A [change of the languages](../operations/search.md#choose-search-languages)
does the same.

Space, prefix, kind and tag filters can narrow both keyword and semantic search.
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

#### 2.1.3 How a long text is cut

A text can have any length, but PostgreSQL holds only 1 MB of words in one
row and a model reads only a short passage at once. So the text stays whole
in one row, and what is derived from it is cut. There are three ways, because
they have different jobs:

```mermaid
flowchart TD
    accTitle: How a long text is cut for search
    accDescr: The text stays whole in one row. The save cuts its words into long parts that overlap. The first part also has the title and tags, and a map of short blocks for excerpts. Later the queued worker cuts the text into many short chunks and saves their vectors step by step.
    T["The text: one row, any length"]
    subgraph SAVE["Made by the save, in its transaction"]
        direction LR
        P1["Part 1: words of title, tags<br/>and the start of the text"] <-->|overlap| P2["Part 2:<br/>words of the middle"]
        P2 <-->|overlap| P3["Part 3:<br/>words of the end"]
        P1 --- B["Map for excerpts:<br/>short blocks of part 1"]
    end
    subgraph WORKER["Made later by the worker, from the queue"]
        direction LR
        S1["Step 1: vectors<br/>of the first chunks"] --> S2["Step 2: vectors<br/>of the next chunks"]
        S2 --> S3["Step 3: vectors<br/>to the end of the text"]
    end
    T --> SAVE
    T --> WORKER
```

| | Part, for words | Block, for excerpts | Chunk, for meaning |
| --- | --- | --- | --- |
| Table | `record_words` | `preview_passages` | `record_chunks` |
| Cut | Long, at the end of a word | Short, at a space. Only for the start of the text | Short, after a fixed number of characters |
| Overlap | At least the longest search, so every phrase is whole in one part | None. The search takes the blocks on both sides too | A little, so a sentence at the border is not lost |
| Title and tags | Only in the first part | - | The title goes to the model with each chunk |
| Made by | The save | The save | The [queued worker](#25-when-changes-become-searchable) |
| Sizes | [`index_text`](../../crates/myctx-schema/sql/rules/11_search.sql) | [`make_preview_passages`](../../crates/myctx-schema/sql/rules/11_search.sql) | [Indexer](../../crates/myctx-search/src/embeddings/index.rs) |

**All parts together are one result.** Most texts have one part, and rank as
if there were no parts.

```mermaid
flowchart LR
    accTitle: How keyword search uses the parts of a text
    accDescr: Each phrase must be in any part of the text. An excluded word in any part removes the record. The best part for each remaining word gives the score. The record is one result, with an excerpt from its best part.
    Q["lantern &quot;garden path&quot; -draft"] --> A["Keep records with the phrase<br/>in any part"]
    A --> B["Drop records with an excluded word<br/>in any part"]
    B --> C["Score each word<br/>by its best part"]
    C --> D["One result for each record"]
    D --> E["Excerpt from the part<br/>that matches best"]
```

- **The parts follow the text.** They have the same read rule, so nobody
  learns more from a part than from the text. An assistant that can only
  find a record searches `record_titles` instead.
- **A small change is cheap.** Only parts that differ are written again. A
  new title changes the first part alone. A text that becomes shorter leaves
  no old parts.
- **What still limits a text** is the size of one request and the time of one
  save. See [`config.toml`](../../self-hosting/config.toml).

### 2.2 Who can search each source

The [permissions reference](../permissions.md#find-and-read) says who can
find a record and who can read it. Search adds no rule of its own. It works
out both once for each query:

```mermaid
flowchart TD
    accTitle: Which parts of a record can match
    accDescr: Everybody who can find a record can match its title, tags and prefix. Only a caller who may read it can match its text, aliases, description, pages and vectors. Nobody can match those of a sensitive record.
    D["Record that the caller can find"] --> R{"Is it ordinary, and may<br/>the caller read it now?"}
    R -->|No| T["Title or filename,<br/>tags and prefix"]
    R -->|Yes| A["Also text, aliases,<br/>description and pages"]
    A -->|Enrolled, and not tagged no-embed| V["Also vectors"]
```

**An inaccessible passage cannot produce a hit or improve its rank.** For
example, a sensitive note called `Bank codes` contains "heron". The person
and their assistant find it by `bank codes`, without an excerpt. A search for `heron`
finds nothing, and `bank -heron` still finds
the note, because a missing hit would tell about the text too. The assistant
can then [ask for the note](../permissions.md#approvals). An approval lets it
read the record, but does not change what its searches match.

Files match by their pages only while they are not archived. When a query
includes archived records, archived files match by everything except their
pages.

### 2.3 When to use embeddings

An embedding represents the meaning of a piece of text as a vector.
Keyword search works independently. For eligible queries, `off` uses
keywords alone, `fallback` tries semantic search after a keyword miss
and `hybrid` runs both paths concurrently. If the encoder is busy, fails,
times out or exhausts its budget, return keyword results.

**Who decides what gets vectors?** The server alone. No button, tool or setting of a
person starts it or asks for it. The administrator chooses people and circles, and a
person can only exclude a record.

**What may the service encode?** A background worker indexes eligible
content on behalf of an enrolled user with write access. For the records of a
circle, both the user and the circle must be enrolled. Files need an
enrollment that includes files. The `no-embed` tag excludes one document or
file.

No encoder gets a sensitive record, also not one on the same server. The
database has its text only encrypted.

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
vectors across models. Maintaining extra models consumes
additional inference budget and storage.

Coverage counts each eligible text, description and extracted page once. A
long one counts when it has vectors to its end. It measures indexing progress,
not relevance or any one caller's access. Activation checks for missing
sources and switches the active and standby states in one transaction.
Later edits can temporarily lower coverage again. A standby can return
to service through the same check. Retirement stops new work and retains
vectors. Purging deletes only that retired model's vectors.

### 2.4 How matches become results

**Rank each list independently.** Keyword search weighs title matches,
word coverage and relevance in the readable documents. Semantic search
uses pgvector to compute exact cosine distance over eligible vectors.
Matches beyond the [model's cutoff](../operations/search.md#manage-embedding-models)
are dropped.
The closest qualifying chunk determines the semantic rank of the record. In the [indexed retrieval experiment](../research/embedding-retrieval.md),
a global approximate index missed readable results, especially for an
agent with a narrow selection.

**Combine by record ID.** Hybrid search uses reciprocal rank fusion.
Each list contributes more for a higher position. A record in both
lists gets both contributions. An exact normalized title gets an extra
first-place contribution, so a freshly saved "Review repo" can lead for
`review repo` even before the worker has indexed it. Apply the result
limit after combining the lists.

A record that matches in several ways is one result. Prefer the keyword
preview when both branches supply one, and keep its page number. A semantic
hit can supply a missing one.

**Generate previews after selecting the page.** A search for
`repo review` and one for `deployment` can point to different paragraphs
in the same document. Carry the expanded keyword terms or semantic
passage offsets through ranking. The snippet itself plays no part in
choosing the winners.

One batch read checks that the caller still has access and that each
selected record still has the revision used for ranking. Omit the preview if
either check fails. A page hit is read again under the caller's permissions,
and has no excerpt if the file was replaced meanwhile. A sensitive record
gets no excerpt, because each read of its text is logged. Rows used only for
tag counts or to detect another page get none either.

**Find the place to show.** Suppose a long note mentions `repo review` only
near the end. The save has recorded the words of each part. When that note
wins a place on the page, PostgreSQL takes the part that matches best and
highlights only there. A different query can select a different place. There
is no saved query, saved result or second copy of the body.

If the first part matches best, the **map for excerpts** narrows it further.
It stores character boundaries and word sets of short blocks at the start of
a text. PostgreSQL splits at whitespace and records both unstemmed words and
their stems in the configured languages. It skips the map if a safe split is
unavailable, markup could confuse the highlighter or a custom dictionary
might match across a boundary. The map works without embeddings, including
for documents tagged `no-embed`. Only a reader of the record can read it.

Locate **all** blocks containing any expanded term. If the matches cluster
together, include neighboring blocks so a boundary does not cut off the other
half of a phrase. If no block matches, a title or tag can still explain the
hit. Return the usual opening excerpt without running the highlighter. If
hits are far apart, the map is missing or incompatible, or the shorter text
yields no highlight, highlight the whole first part. Semantic excerpts use
the offsets of their own chunk.

### 2.5 When changes become searchable

**The save makes everything that keyword search needs.** So a record is found
by its title and by every word of its text as soon as the save is done, also
if no worker runs. **The worker makes what needs a model or a file**, which
can take minutes:

| Work | Done by | Started by | Found from then on |
| --- | --- | --- | --- |
| Words of title, tags and prefix | The save, in its transaction | - | By title, at once |
| Words of the text, in parts, and the map for excerpts | The save, in its transaction | - | By every word, at once |
| Delete vectors of the old text, and add a job | The save, in its transaction | - | No longer by the old meaning |
| **Vectors of texts, descriptions and pages** | **Worker, from a queue** | A job in `embedding_work` | By meaning |
| **Text out of text files** | **Worker, from a queue** | A job in `file_text_work` | By words on a page. It also adds a job for the vectors |
| Words of a page | Whoever saves the page: the worker, or an import from Paperless | - | At once |

A queue is a table in PostgreSQL. The transaction that makes the work also adds
the job, so neither exists without the other. A job has IDs and times,
never a text, and people cannot read these tables. Jobs for vectors exist only while somebody is enrolled. The worker
[looks for jobs by itself](0007-stateless-server.md#23-how-does-indexing-recover).

```mermaid
sequenceDiagram
    accTitle: From a save to vectors, also for a long text
    accDescr: The save writes the record, its words and one job in one transaction. Later the worker claims the job, reads the text, asks the encoder for some chunks and saves them. It repeats this until the text has vectors to its end, and then deletes the job. A change in between gives the job to the next claim, and vectors of the old text are not saved.
    participant P as Console or assistant
    participant S as Server
    participant DB as PostgreSQL
    participant W as Worker
    participant E as Encoder
    P->>S: Save a text
    rect rgba(125, 165, 230, 0.18)
        Note over S,DB: One transaction
        S->>DB: Record, version and text
        DB->>DB: Words in parts, map for excerpts
        DB->>DB: Delete old vectors, queue one job
    end
    S-->>P: Saved. Found by its words
    loop Until the text has vectors to its end
        W->>DB: Claim the job
        DB-->>W: A lease, the text and the first missing chunk
        W->>E: Some chunks, in small batches
        E-->>W: Vectors
        W->>DB: Check text, access and lease, then save the vectors
        W->>DB: Release the job, behind the others
    end
    W->>DB: Nothing is missing, delete the job
    Note over P,DB: Found by meaning, from the first saved step on
```

**Why in steps?** A long text has many hundred chunks, and an encoder can be
slow. In one go, the work could outlast its lease. Another worker would start
from the beginning, and the text would never be finished. Now each step ends
well within the lease and is saved, so a stopped worker loses at most one
step. Other records get their turn between two steps.

**What gets queued?** A change invalidates the affected vectors in the
same transaction. PostgreSQL keeps one pending job per record and
model profile, however often somebody saves. Tags, dates and a new prefix
change no vector, except the tag `no-embed`, which deletes them. Indexing survives a restart, because the queue is a table.
See [Decision 0007](0007-stateless-server.md#23-how-does-indexing-recover)
for recovery rules.

**Which files get a job for their text?** A file of a text type, up to 2 MB, whose contents myctx stores. JSON, XML and
YAML are text types too (`context.is_text_type`). The file is
not in the archive or the trash and not sensitive. Every other file, such as a PDF, gets none.
A new version adds the job. So does a file that comes back from the archive or
the trash, becomes ordinary, moves to another space, or loses the tag `no-embed`.

**For whom does the worker read it?** Each claim chooses one person who may edit the file, and the worker
checks the access again when it saves the text. The saved text is not encrypted. So the contents of an
encrypted store are read only for semantic search, for somebody who enrolled with files, and not with the tag `no-embed`.

- **Nobody may have it read now:** the job is due again within a day. A grant, a new circle of the record, or removing
  `no-embed` makes it due at once. So does enrollment, and for those who are enrolled a new member of a circle or an
  account that is enabled again. Everything else waits for the day.
- **The contents are missing or no text:** the job waits a day.
- **Any other error,** for example a store that cannot be reached: the worker waits a minute and leaves the other
  jobs alone. This job waits an hour, so that a damaged file does not stop the others again and again.
- **The text is saved already,** for example by a worker of the old version: the claim deletes the job.
- **A worker starts:** it adds the missing jobs, for example after an upgrade. Those that wait go on waiting, so a
  restart does not read all unreadable files again.

**Whose budget applies?** Only vectors cost something. Each claim of a job for vectors uses one enrolled writer, preferring
one who can index files. The account that added the record pays for indexing,
step by step, so
trying another writer cannot resolve a quota refusal. Defer the job and
pause that profile's worker even if more writes arrive. This can briefly
delay other accounts on the same profile. Other profiles run independently.

**What if the encoder refuses a text?** It then answers with HTTP status 400, 413 or 422, for example because the text is
too long for the model. The same text would be refused again and take from the budget each time. But some providers
answer the same way to a wrong token. So the worker sends a short fixed text next:

- **The encoder takes it:** the job waits a day, and the worker goes on with the others.
- **It fails too:** this counts like any other error. The job and the worker wait a minute, because the next text would
  probably fail too.

The passages before the refused request are saved first, so they are not sent again. A change of the title or text, a
share or a move makes the job due earlier.

**What if access or content changes?** A new edit cancels the old claim, and
so does marking a record as sensitive. Before each request to the encoder, the
worker asks PostgreSQL whether its claim still holds and the text may still go
there. So the rest of a text is also not sent after the person or the circle
leaves semantic search.
Before publishing, recheck live permissions, the version, and the title and
text. Lock a page of a file before the final
claim check because extracted text can change under the same checksum.
[Lock the current claim through commit](0007-stateless-server.md#23-how-does-indexing-recover)
so a late worker cannot publish after another takes over. If the selected
writer changes before completion, let the next writer check for missing
inputs. Abandoned claims expire after a crash.

**When is a backfill needed?** Enrollment and membership changes revisit
affected spaces and their records. For example, joining a circle can
grant write access to a document stored in another enrolled circle.
A new model or change to the extractor or to what a model may have can
require a pass across enrolled spaces. Reuse current vectors. During a
rolling upgrade, workers with a different input configuration wait for
the current configuration to go idle before taking over the profile.
Otherwise competing workers could repeatedly cancel each other's jobs.

### 2.6 How to keep execution efficient

**One grant lookup for keyword ranking.** PostgreSQL combines direct
and active circle grants in one batch, keeps the strongest role for
each record and applies the requesting agent's selection. Title, text and
page matches share that result within one statement.
Filters can only narrow it. An empty set stops the search. The caller
cannot supply the grant list or reuse it on a later request.

Spelling checks use the same readable set before applying result filters.
A word in a readable text outside the selected tags still counts
as correctly spelled. A word found only outside the agent's selection
cannot suppress a correction or appear as a suggestion. `context.search`
gives SQL users the same ranking.

**Score matching text only.** PostgreSQL can use the document full-text
GIN index to find matches. Word rarity still depends on the entire
eligible population, including documents without a hit. Required phrases
and exclusions narrow that population before scoring. Carry each hit's
update time through scoring so breaking ties needs no second scan of the
candidate list.

The full-text index spans all accounts. For a common term, PostgreSQL
can visit many index entries even when the agent can read very few
documents. The [keyword benchmark](../../crates/myctx-schema/sql/benchmarks/keyword_ranking.sql)
compares an owner with an agent restricted to selected shared documents.

After ranking, row-level security (RLS) checks the selected records again
before returning metadata and excerpts.

**Semantic search uses separate snapshots.** Readiness and scoring
each resolve readable records in batches. Access can change while the
encoder runs, so scoring checks again after encoding. The policies and the result access levels also use batch lookups. Each
check uses the caller's live grants. The final preview
read checks access and revisions for the selected page. A smaller page
saves preview work but still requires ranking candidates.

Selecting a search plan or filter grants no access. Helpers running
with owner privileges (`SECURITY DEFINER`) must enforce their own access checks even when called
directly.

**Text of files.** Each page stores its words and their stems in the
configured languages. A GIN index over them finds the pages that contain
every query word, usually without opening their text. For each current
file, keep the first matching page.
Imported OCR can supply text without a physical page number. Only winning
files need excerpts.

**Limits.** A long text has [parts](#213-how-a-long-text-is-cut), but one
page of a file has a single row for its words. For a page with more than 1 MB
of distinct words, index as much of its start as fits. Quoted phrases match
within the first 16,383 words of a page. Single words match beyond that.
PostgreSQL also keeps at most 256 places of one word in a part or page. So in
a long table with the same currency in each row, a phrase with that currency
matches only in the first 256 rows of a part. The same words without quotes
find the record. With three or more languages, a phrase near the end of a part
may match only as it is written, and not by its stems.

**Index access.** PostgreSQL does not use a word index under RLS, because the
match operator is not leakproof. So the lookup runs with the rights of the
owner, and keeps only records from the list of what the caller can find or
read. The caller makes the excerpts under RLS.

## 3. Alternatives considered

- **Separate searches by source** force callers to guess where a match lives
  and reconcile duplicate documents themselves.
- **One vector for a file and its name** would find a page by a name that says
  nothing about it.
- **A limit for the length of a text** was simple, and people met it with logs
  and transcripts. The upgrade also had to refuse some texts.
- **Cut the text itself into several rows or records** would need a rule for
  how an edit, a version and a share apply to the pieces. Only derived data is
  cut, and it can be made again at any time.
- **The same pieces for words and meaning** would mean many more rows for
  words, and a phrase longer than the small overlap could be cut.
- **Index the words in the worker** would make saves of long texts faster, but
  a new note would not be found at once, or not at all without a worker.

- **A fixed preview on save** misses hits deep in the body. Selecting
  only the first matching block can also hide a better match later in
  the same document.
- **Mapping positions in the ranking index back to the body** is unreliable.
  It combines normalized titles, tags, aliases and body text across
  languages. PostgreSQL also caps positions and occurrences per word.
  A word can remain searchable after its exact location has been lost.
- **Exact text on pages** finds fragments inside a word, such as part of
  a reference number. It misses words split by a line break, accents,
  plurals and any other word order.
- **Scanning every file in page order** makes rare matches and misses expensive.
- **Sorting all matching pages** loses early exit on common terms.
  A long file can contribute many rows when only one page will be shown.

## 4. Consequences

The keyword and semantic branches can observe different committed
changes. Query text can reach the configured encoder, including
a remote provider. Keep secrets out of queries, titles and names.

Rendering only the selected page saves work on off-page hits but adds
a database round trip when previews are needed. In hybrid search,
highlighting waits for both rankings. A slow encoder can make a large
page slower even if PostgreSQL renders fewer highlights. Measure response
time across page sizes alongside database work.

Passage maps trade storage and write time for less text to highlight.
PostgreSQL updates them when the start of the text changes and rebuilds them
when search languages change. Deleting the record removes its map.
The record ID suffices for lookup because ranking already selected the
records. There is no separate full-text search across passage maps.

A save of a long text takes longer, because it also writes all words that
changed. A few million characters take seconds. The statement timeout ends a
save that takes too long, and nothing is changed.

The keyword statement holds record IDs and roles in memory. Its
memory use grows with the readable collection even for a short page.
[Search timings](../operations/search.md#measure-search-latency) separate
the grant lookup from encoding and scoring.

Exact similarity work grows with the number of eligible vectors, even
for a short result list. Revisit exact search if scoring dominates
measured latency.

Page words add storage and write cost. A language change rewrites them for
every page but keeps the page embeddings.

PostgreSQL stores long word lists outside the table and ignores the cost
of loading them, so a scan of every page or part looks cheaper than the index.
The lookup [declares a read cost](../../crates/myctx-schema/sql/rules/11_search.sql)
to correct the estimate.

The physical indexes cover all texts and pages, except sensitive ones.
PostgreSQL can build a bitmap and recheck rows outside the caller's
readable set. Only records that the caller may read can enter the results, but
scan time can depend on matches in other accounts.

When access rules change, verify that a caller can still find an allowed
name without a hidden passage affecting the results. Test revoked grants
and narrower scopes on a reused query plan. Count page reads and highlights
to detect unnecessary work. Revisit the strategy if rare searches start
reading unrelated pages.

The
[preview benchmarks](../research/search-previews.md) measure the read
savings and the additional work on edits.
