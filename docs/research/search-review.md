# Keeping search simple

Review date 2026-12-23

The overall approach holds up. PostgreSQL matches, ranks and checks access
in one place, and semantic search is optional. The complexity came from
keeping earlier versions and from matching attachment text differently
from everything else. Both are now fixed. See the
[design](../decisions/0006-search-execution.md) for how search works.

<!-- contents -->
**Contents** &nbsp; [1. Fixed: two keyword rankers](#1-fixed-two-keyword-rankers) | [2. Fixed: attachment pages needed the exact text](#2-fixed-attachment-pages-needed-the-exact-text) | [3. Fixed: the Files list was slow](#3-fixed-the-files-list-was-slow) | [4. Fixed: one cutoff for every embedding model](#4-fixed-one-cutoff-for-every-embedding-model) | [5. Fixed: previews of long files](#5-fixed-previews-of-long-files) | [6. Later](#6-later) | [7. Checking relevance](#7-checking-relevance)
<!-- /contents -->

## 1. Fixed: two keyword rankers

The app ranked with `context.keyword_window`. An older copy of the same
ranking stayed behind `context.search`, with its own attachment search and
spelling helpers. Only tests, benchmarks and the demo called it. Most SQL suites
checked the old copy, so every ranking change had to be made twice.

The old copy could not simply be dropped because several of the 21 layered
grant functions named it. A
[migration](../../postgres/migrations/20261223000002_single_search_path.up.sql)
merges those layers, removes the old copy and makes `context.search` a
wrapper over the app's search. The suites check what users get.

## 2. Fixed: attachment pages needed the exact text

Page text had to contain the query's exact characters in order. Notes match
by words, stems and unaccented letters. A
[migration](../../postgres/migrations/20261223000003_page_words.up.sql)
now matches pages by words too, in both document search and Files. One test
page contained "Annual rental", a line break, "agreement for the Café in
Zürich", "Total  amount due" with two spaces, and "Policy DEMO-1042".

| Query | Exact text (before) | Words (now) |
| --- | --- | --- |
| `annual rental`, `DEMO-1042`, `1042` | Found | Found |
| `rental agreement`, `agreement rental`, `rental agreements` | Missed | Found |
| `cafe`, `zurich`, `total amount` | Missed | Found |
| `MO-104`, `greemen` | Found | Missed |

Only fragments that start or end inside a word are lost. The page probe
with its 64-page budget is gone. The read cost hint had to stay: without
it, PostgreSQL still read every long page.

We timed document search on 600 files with 20 synthetic pages of 2.5 kB
each, using the median of 12 local runs:

| Query | Before | Now |
| --- | --- | --- |
| Word on every page | 18-24 ms | 15 ms |
| Word on one page in seven | 83-106 ms | 6 ms |
| Word on one page | 4-5 ms | 3 ms |
| Absent word | 3-4 ms | 3 ms |

The page table with its indexes grew from 89 MB to 110 MB. The migration
took 28 seconds for these 12,000 pages on a busy laptop.

## 3. Fixed: the Files list was slow

The Files list took about 0.7 seconds on the 12,000 pages above. The missing
index was not the main cause. The access policy looked up the parent
document again for every page. The [list](../../server/myctx-store/src/lib.rs)
now resolves the caller's documents once, as document search already did,
and takes about 65 ms. The policies are unchanged.

It still reads the words of every page the caller can see, so the time
grows with the number of pages. A lookup through the index would need
another privileged function. Clients with only `vault:read` keep the slower
check per page.

Names, descriptions and titles now also match without accents or
punctuation, so `resume` finds `Résumé.pdf`.

## 4. Fixed: one cutoff for every embedding model

Semantic search dropped matches beyond one fixed distance. Distances are not
comparable between models, so another model could return too much or nothing.
Each registered model can now have its
[own cutoff](../operations/search.md#manage-embedding-models). Existing
installations keep the previous value.

## 5. Fixed: previews of long files

One live search for two common words took about 0.7 seconds on a server with
two cores. Its log showed 474 ms waiting for a hosted encoder, 145 ms on
previews and 85 ms on semantic ranking. Repeats waited 170 to 250 ms for the
encoder.

A text file is stored as one page, and a preview read all of it. A
[migration](../../postgres/migrations/20261224000002_page_sections.up.sql)
now stores the words of each part of a long page. A preview picks the best part
from them and reads only that part: first one with the words together, then one
with all of them, then one with any. For 16 made-up files with 1.8 million
characters this took 13 ms instead of 44 ms on a laptop, and 5 ms instead of
21 ms for the longest. The stored words take about twice the space of the
compressed text. Which files match has not changed.

Document and file vectors are already stored in advance. Ranking 2,000 of them
exactly takes about 6 ms on a laptop, with the vectors stored inside or outside
the table's rows, so neither a [vector index](embedding-retrieval.md) nor
another storage layout is worth adding. The query is new text, so its vector
cannot be prepared. `fallback` mode skips the encoder when keywords match.
The wait depends on [who hosts the model](embedding-hosts.md).

## 6. Later

- **A common title word can beat a rare word in the text.** With several
  notes titled "... visit", `visit lisbon` lists them above the only note
  about Lisbon. The relevance suite records this as a known miss.

## 7. Checking relevance

The [quality study](search-quality.md) ran in a lab on private data and
cannot be repeated here. The [relevance suite](../../postgres/tests/35_relevance.sql)
holds a small fictional library and the document a person would expect first
for each query. It runs with the other SQL suites. Add a query there before
tuning the ranking. It is too small to compare two good rankings, and it
does not cover semantic search.
