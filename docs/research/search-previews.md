# When to generate document previews

## 1. Decision

[Decision 0006](../decisions/0006-search-execution.md#24-how-matches-become-results)
keeps the full ranking window and renders previews for the selected page.
A fixed opening paragraph is cheap to display but can miss the only match.
For long notes, PostgreSQL saves a small map of the words in each block
to narrow the text passed to the highlighter. Sections 2 through 4 describe
the earlier experiments. Section 5 measures the implemented map.

## 2. Experiment

The [PostgreSQL benchmark](https://github.com/ownrun/myctx/blob/7ee2529d61399fd9d8463b369ec0640b461fa8ec/postgres/benchmarks/search_previews.sql)
created 80 synthetic engineering notes with the phrase `repo review` near
the beginning of half and near the end of the rest. Every run ranked the
same documents. The benchmark checked how many snippets contained a highlight
and how many opening prefixes contained the phrase.

For the passage experiment, a temporary table stored a start offset and
an English full-text vector for each non-overlapping 1,600-character
passage. For each selected document the query found the earliest matching
passage and highlighted that part of the original body. This used no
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

The [command palette](../../webapp/myctx-console/src/components/command_palette.rs)
requests the full first page and displays a subset.
[Search all](../../webapp/myctx-console/src/search_preview.rs)
can reuse that request. Requesting only the visible rows would save
preview work, but changing the URL for Search all would trigger another
search. Measure both interactions together before changing the request.

## 5. Persisted passage maps

The [implemented map](https://github.com/ownrun/myctx/blob/7ee2529d61399fd9d8463b369ec0640b461fa8ec/postgres/migrations/20261220000030_search_execution.up.sql)
uses whitespace boundaries and keeps neighboring text around matches.
It stores character offsets and sets of words from the raw text. It
skips short notes, possible tags, literal highlight markers, custom
language configurations and bodies without safe breaks or enough
context. These cases retain the original highlighting path.

The [comparison](../../crates/myctx-schema/sql/benchmarks/preview_passages.sql) ranks 80
synthetic long notes in PostgreSQL 18.7 and checks the ten returned
snippets against the original highlighter. Each row reports the median
of five timed runs after one warm-up. All snippets matched in this fixture.

| Query | Where the terms occur | Original | With map |
| --- | --- | ---: | ---: |
| `repo review` | One area near the beginning or end | 13.36 ms | 4.12 ms |
| `project` | Throughout the body, full fallback | 16.33 ms | 16.46 ms |
| `engineering` | Title only, opening excerpt | 21.18 ms | 1.88 ms |

The map trigger took 236 ms across 80 inserts and another 236 ms across
80 body edits, about 3 ms per write. The map rows totaled 129,600 bytes
before table and index overhead. These repetitive notes have small
vocabularies. More distinct words and more languages can increase storage
and write cost. The transactional migration builds existing maps before
releasing its lock on document writes. Allow for that work during upgrades.

The [regression suite](../../crates/myctx-schema/sql/rules/11_search.tests/previews.sql) also checks
phrases across boundaries, distant matches, typo expansion, accents,
language changes and revocation. Real documents can have different
surrounding words in a shortened excerpt.

## 6. Reproduce the comparison

Run the following from the repository root with `psql` connected to a
disposable, migrated test database as the test administrator. The
script rolls back its data and settings.

```sh
psql -X -f crates/myctx-schema/sql/benchmarks/preview_passages.sql
```
