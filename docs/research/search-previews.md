# When to generate document previews

## 1. Decision

[Decision 0006](../decisions/0006-search-execution.md#24-how-matches-become-results)
keeps the full ranking window and renders previews for the selected page.
A fixed opening paragraph is cheap to display but can miss the only match.
A second lexical index over passages deserves further testing if previews
still dominate latency after pagination.

## 2. Experiment

The [PostgreSQL benchmark](../../tests/benchmarks/search_previews.sql)
creates 80 synthetic engineering notes with the phrase `repo review` near
the beginning of half and near the end of the rest. Every run ranks the
same documents. The benchmark checks how many snippets contain a highlight
and how many opening prefixes contain the phrase.

For the passage experiment, a temporary table stores a start offset and
an English full-text vector for each non-overlapping 1,600-character
passage. For each selected document the query finds the earliest matching
passage and highlights that part of the original body. This uses no
embedding model.

## 3. Results

Median of five measured runs after one warm-up on local PostgreSQL 18.7.
Times include keyword ranking, rendering and the prefix check. They exclude
attachment matching, semantic retrieval, application round trips and UI work.

| Work after ranking | Median database time | Highlighted previews |
| --- | ---: | ---: |
| None | 3.8 ms | 0 |
| Render all 80 documents | 175.7 ms | 80 |
| Render the first 10 documents | 26.4 ms | 10 |
| Render the first document | 6.0 ms | 1 |
| Render the first 10 using the experimental passage index | 7.3 ms | 10 |

Only 40 of the 80 fixed opening prefixes contained the phrase. The passage
index took about 229 ms to build for the corpus and occupied 536 KiB
including its primary key. These are local measurements on repetitive
text. They do not predict production response times or incremental write
costs.

## 4. Hybrid search

The keyword search and the semantic search start together. Rendering
previews inside keyword search used to overlap with encoding the query
and scoring vectors. Rendering after rank fusion adds the time for the
selected previews to whichever branch finishes last.

We tested `repo review` through the authenticated console HTTP endpoint
on local PostgreSQL 18.7. A temporary test fixture used 240 long notes
with 60 keyword hits near the end, 2,160 filenames, 44 extracted pages
and 5,232 synthetic vectors. A local encoder returned the same query
vector with either zero or 130 ms of added delay. Each build ran twice
in opposite build orders. The table gives median response times in ms
across 14 requests per case, excluding a warm-up in each run.

| Added encoder delay | Rows | v0.1.0 | Attachment index only | Index and deferred previews |
| ---: | ---: | ---: | ---: | ---: |
| 0 ms | 8 | 158.5 | 160.2 | 38.0 |
| 0 ms | 30 | 162.2 | 164.2 | 67.5 |
| 130 ms | 8 | 156.6 | 160.1 | 164.2 |
| 130 ms | 30 | 163.4 | 167.5 | 195.2 |

Ordered titles and snippets matched for each page size across all three
builds. Deferring previews made the larger page faster with a fast
encoder. With the added delay, losing the overlap cost about 28 ms on
that page compared with the index alone. These results exclude browser
rendering. Real encoder latency, vector scoring and document lengths
can change which branch finishes last.

The [command palette](../../server/myctx-console/ui/src/components/CommandPalette.svelte)
requests the full first page and displays a subset.
[Search all](../../server/myctx-console/ui/src/lib/documentSearch.ts)
can reuse that request. Requesting only the visible rows would save
preview work, but changing the URL for Search all would trigger another
search. Measure both interactions together before changing the request.

## 5. What would justify a passage index?

Measure representative query latency and edit cost on mixed document
lengths. Compare the actual highlighted text as well as hit counts.
A fixed boundary can split a word or a quoted phrase. The first passage
with one matching word can also be less helpful than a later passage with
all the terms. Test these cases with multiple languages, typo expansion
and distant matches before changing how excerpts are selected.

Any persisted passage index would need the parent document's access
controls, invalidation on edits and rebuilding when search languages
change. Keyword search must keep working without embedding enrollment.

## 6. Reproduce the SQL experiment

Run the following from the repository root with `psql` connected to a
disposable, migrated test database as the test administrator. The script
rolls back its data and settings.

```sh
psql -X -f tests/benchmarks/search_previews.sql
```
