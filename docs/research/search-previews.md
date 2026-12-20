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

## 4. What would justify a passage index?

Measure representative query latency and edit cost on mixed document
lengths. Compare the actual highlighted text as well as hit counts.
A fixed boundary can split a word or a quoted phrase. The first passage
with one matching word can also be less helpful than a later passage with
all the terms. Test these cases with multiple languages, typo expansion
and distant matches before changing how excerpts are selected.

Any persisted passage index would need the parent document's access
controls, invalidation on edits and rebuilding when search languages
change. Keyword search must keep working without embedding enrollment.

## 5. Reproduce

Run the following from the repository root with `psql` connected to a
disposable, migrated test database as the test administrator. The script
rolls back its data and settings.

```sh
psql -X -f tests/benchmarks/search_previews.sql
```
