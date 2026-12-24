# Keeping search simple

Review date 2026-12-23

The overall approach holds up. PostgreSQL matches, ranks and checks access
in one place, and semantic search is optional. The complexity came from
keeping earlier versions and from matching attachment text differently
from everything else. See the [design](../decisions/0006-search-execution.md)
for how search works.

## 1. Fixed: two keyword rankers

The app ranked with `context.keyword_window`. An older copy of the same
ranking stayed behind `context.search`, with its own attachment search and
spelling helpers. Only tests, benchmarks and the demo called it. Most SQL suites
checked the old copy, so every ranking change had to be made twice.

The old copy could not be dropped because each migration that added grants
wrapped the previous grant function. A
[migration](../../postgres/migrations/20261223000002_single_search_path.up.sql)
now lists all static grants in one function, removes the old copy and makes
`context.search` a wrapper over the app's search. The suites check what
users get.

## 2. Next: match attachment pages by words

Page text needs the exact characters in order. Notes match by words,
stems and unaccented letters. We compared both on one page containing
"Annual rental", a line break, "agreement for the Café in Zürich",
"Total  amount due" with two spaces, and "Policy DEMO-1042".

| Query | Exact text (today) | Words |
| --- | --- | --- |
| `annual rental`, `DEMO-1042`, `1042` | Found | Found |
| `rental agreement`, `agreement rental`, `rental agreements` | Missed | Found |
| `cafe`, `zurich`, `total amount` | Missed | Found |
| `MO-104`, `greemen` | Found | Missed |

Word matching would lose only fragments that start or end inside a word.
It would also remove the trigram index, the page probe with its 64-page
budget and the read cost hint. On 3,000 synthetic pages of 2.5 kB, a word
index took 3 MB and its stored vectors 18 MB. The trigram index took 10 MB.

This changes what users can find, so decide it separately. Rank pages by
the same rules as notes and keep protected pages behind the same checks.

## 3. Later

- **One cutoff for every embedding model.** Semantic search drops matches
  beyond a [fixed distance](../../server/myctx-store/src/embeddings/rank.sql).
  Distances are not comparable between models, so another model can return
  too much or nothing. Store the cutoff with the registered model.
- **The Files list has its own rules.** It [matches](../../server/myctx-store/src/lib.rs)
  without normalizing accents and reads pages without an index. The same
  query can find a file in the main search and miss it in Files. Share the
  page matching once it works by words.
- **Relevance has no repeatable check.** The [quality study](search-quality.md)
  ran in a lab on private data. The SQL suites pin a few orders. Add a small
  set of fictional queries with expected results before tuning the ranking.
