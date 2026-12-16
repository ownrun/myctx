# Search quality on a bilingual corpus

Study date 2026-12-15

<!-- contents -->
| Contents | Jump to |
| --- | --- |
| [1. What the results measure](#1-what-the-results-measure) |  |
| [2. Method](#2-method) | [2.1 Lab](#21-lab) &middot; [2.2 Query set](#22-query-set) &middot; [2.3 Scoring](#23-scoring) |
| [3. Results](#3-results) | [3.1 Overall, held-out (554 queries)](#31-overall-held-out-554-queries) &middot; [3.2 Top 10 by query kind, held-out](#32-top-10-by-query-kind-held-out) &middot; [3.3 Rank 1 by query kind, held-out](#33-rank-1-by-query-kind-held-out) &middot; [3.4 Implemented engine by query language, held-out](#34-implemented-engine-by-query-language-held-out) |
| [4. Findings per approach](#4-findings-per-approach) | [4.1 Where the baseline engine is weak](#41-where-the-baseline-engine-is-weak) &middot; [4.2 Built-in rework](#42-built-in-rework) &middot; [4.3 Aliases](#43-aliases) &middot; [4.4 Embeddings](#44-embeddings) &middot; [4.5 BM25 and rum](#45-bm25-and-rum) &middot; [4.6 Attachment metadata](#46-attachment-metadata) |
| [5. Validation and limits of the ranking migration](#5-validation-and-limits-of-the-ranking-migration) | [5.1 How the review findings were handled](#51-how-the-review-findings-were-handled) &middot; [5.2 Review of the implementation](#52-review-of-the-implementation) &middot; [5.3 Limitations observed in the experiment](#53-limitations-observed-in-the-experiment) |
| [6. Limits of the evidence](#6-limits-of-the-evidence) |  |
| [7. Reproducing](#7-reproducing) |  |
<!-- /contents -->

## 1. What the results measure

We compared retrieval methods on one English and Russian corpus. Changing lexical
ranking improved the first result for natural-language questions. In the lab,
aliases improved cross-language matching and encoders helped with paraphrases.
The [overall results](#31-overall-held-out-554-queries) distinguish three cases.

- **Baseline** is the PostgreSQL function before the ranking change.
- **Implemented** is the [ranking migration](../../migrations/20261215000004_search_ranking_rework.up.sql)
  measured under the application role with row security, before the alias
  migration and optional semantic search.
- **Built-in** is a lab prototype. It used file metadata and language-specific
  rules that the measured migration omitted. The alias and embedding variants
  of this prototype had full alias coverage.

The encoder measurements cover only the lab setup.
See the [decision](../decisions/0004-search-architecture.md) for the choice of
architecture and the [search guide](../architecture.md#search-and-version-history)
for current behavior.

## 2. Method

### 2.1 Lab

The lab is a PostgreSQL 18 container with `vector` (pgvector), `pg_textsearch` 1.2.0 and `rum` 1.3 next to the built-in `pg_trgm`, `unaccent` and `fuzzystrmatch`. It holds the production schema, item text, item-circle links and attached-file metadata (file name, description, type) copied read-only from one deployment. File contents, secrets, the audit log and user tables were not copied.

The bilingual corpus contained 249 active items in English and Russian, including notes, imported emails and documents. Bodies reached about 42,000 characters. All 2,150 active attachments had descriptions.

### 2.2 Query set

Six agents wrote queries for each active item without running a search. Three auditors removed 15 queries, corrected or relabelled 179 and found no incorrect targets. Each query had one target and, where appropriate, a list of equally acceptable alternatives.

| Kind | What it tests |
|---|---|
| `kw_en`, `kw_ru` | Keywords in English or Russian (Russian also against English items) |
| `nl_en`, `nl_ru` | A natural-language question passed to search verbatim |
| `typo` | Keywords with one misspelling in the main word |
| `partial` | A prefix, or a fragment of an identifier, domain, email or name |
| `deep` | A fact that occurs only late in a long body |
| `file` | Words that occur only in an attached file's name or description |
| `translit` | A name written in the other script than the item uses |
| `paraphrase` | Synonyms that avoid the item's own words |

Queries were split by target item into 775 tuning queries and 554 held-out queries. The held-out queries were kept in a separate database while variants were built and tuned.

### 2.3 Scoring

Every variant exposes `search(q, k)` returning ranked item ids. A query is a hit when the target or an accepted alternative is in the top 10. "Top 10" is the share of queries with a hit; "First" is the share where it is at rank 1. All numbers below are on the held-out queries unless marked as tuning-set numbers.

## 3. Results

### 3.1 Overall, held-out (554 queries)

| Variant | Top 10 | First | New dependency |
|---|---|---|---|
| Baseline `context.search` | 72% | 45% | none |
| BM25 arm (`pg_textsearch`) | 79% | 62% | third-party extension, preloaded |
| Small embeddings + baseline lexical engine | 90% | 72% | pgvector, model runtime |
| Aliases + baseline engine | 92% | 77% | none |
| **Implemented `context.search`** (ranking migration) | 80% | 67% | none |
| Same with a Russian-specific cross-script key and month names (measured, not shipped) | 87% | 74% | none |
| Built-in rework (lab prototype, with file search) | 90% | 79% | none |
| Large embeddings + baseline lexical engine | 96% | 83% | pgvector, model runtime |
| Built-in rework + aliases, no file search | 96% | 86% | none |
| Built-in rework + aliases | 96% | 88% | none |
| Built-in rework + aliases + small embeddings | 97% | 90% | pgvector, model runtime |
| Built-in rework + aliases + large embeddings | 98% | 92% | pgvector, model runtime |

For every variant the held-out top-10 score is within two points of its tuning-set score and the rank-1 score is equal or higher, which gives some evidence against overfitting on this corpus.

### 3.2 Top 10 by query kind, held-out

| Kind | n | Baseline | Implemented | BM25 | Built-in | + aliases | + small emb. | + large emb. |
|---|---|---|---|---|---|---|---|---|
| deep | 18 | 94% | 100% | 100% | 100% | 100% | 100% | 100% |
| file | 30 | 53% | 57% | 57% | 100% | 100% | 100% | 100% |
| kw_en | 70 | 90% | 100% | 97% | 100% | 100% | 100% | 100% |
| kw_ru | 60 | 90% | 95% | 95% | 97% | 100% | 100% | 100% |
| nl_en | 81 | 79% | 98% | 96% | 99% | 100% | 100% | 100% |
| nl_ru | 55 | 67% | 78% | 78% | 85% | 98% | 98% | 98% |
| paraphrase | 51 | 20% | 20% | 16% | 29% | 67% | 69% | 80% |
| partial | 57 | 91% | 98% | 96% | 98% | 98% | 100% | 100% |
| translit | 69 | 42% | 48% | 46% | 93% | 100% | 100% | 99% |
| typo | 63 | 94% | 98% | 95% | 98% | 98% | 100% | 100% |

### 3.3 Rank 1 by query kind, held-out

| Kind | Baseline | Implemented | Built-in | + aliases | + small emb. | + large emb. |
|---|---|---|---|---|---|---|
| deep | 89% | 100% | 100% | 94% | 94% | 94% |
| file | 23% | 27% | 97% | 90% | 97% | 97% |
| kw_en | 71% | 97% | 97% | 97% | 97% | 96% |
| kw_ru | 53% | 78% | 85% | 97% | 93% | 98% |
| nl_en | 49% | 88% | 88% | 98% | 96% | 99% |
| nl_ru | 18% | 53% | 60% | 85% | 87% | 91% |
| paraphrase | 0% | 4% | 2% | 25% | 37% | 51% |
| partial | 81% | 97% | 98% | 98% | 100% | 95% |
| translit | 19% | 25% | 80% | 96% | 97% | 97% |
| typo | 57% | 87% | 87% | 90% | 95% | 95% |

### 3.4 Implemented engine by query language, held-out

| Query language | n | Top 10 before | Top 10 after | First before | First after |
|---|---|---|---|---|---|
| English | 358 | 76% | 85% | 53% | 76% |
| Russian | 144 | 59% | 67% | 28% | 46% |
| Mixed | 52 | 83% | 87% | 38% | 63% |

Russian queries had the lowest top-10 rate after the migration. Many targeted English records without shared vocabulary. When the lab used only the database default configuration (English), the overall rates were 79% in the top 10 and 64% at rank 1.

## 4. Findings per approach

### 4.1 Where the baseline engine is weak

- The baseline rewarded repeated mentions of one word over coverage of several query words. This hurt the rank of natural-language questions.
- A name written in Cyrillic could miss its Latin equivalent and vice versa.
- File queries depended on text in the parent record because the baseline omitted attachment metadata.
- Queries using synonyms or another language depended on the writer including matching terms in the record.
- Typos, partial words and facts deep in long bodies were already strengths of the baseline.

### 4.2 Built-in rework

The prototype replaces the fused arms with one scorer and needs no new extension. Effects below are tuning-set differences when a mechanism is switched off. The implementation keeps the language-neutral rows; the cross-script key and month canonicalisation were measured here and then left out because they encode specific languages.

| Mechanism | Effect when removed |
|---|---|
| Score = sum over query words of rarity x `ts_rank`, times the share of the query the item covers | First -9 points; deep, file and question kinds drop most |
| Cross-script phonetic key (SQL transliteration, stored per vocabulary word) | Top 10 -8 points; `translit` 99% to 40% |
| Token splitting of URLs, emails and identifiers before `to_tsvector` | First -5 points; `partial` top 10 97% to 78% |
| Fuzzy matching through a vocabulary table, only for query words no item contains | First -4 points; `partial` top 10 97% to 65% |
| Stop-word removal from the query | First -3 points; Russian questions drop most |
| Month canonicalisation (month names and ISO dates to one token) | First -2 points |
| Log-length normalisation | First -2 points |
| Per-file vectors over file name and description | `file` top 10 100% to 54% |

Tried and dropped, with no gain or a loss: fuzzy matching for every word, prefix and infix expansion, trigram matching on phonetic keys, a proximity bonus, field-weight tuning, and trigram matching over uncapped body text (77 ms per word against about 1 ms through the vocabulary table).

A cheaper change was also measured: ranking the previous OR-partial arm with `ts_rank` in place of `ts_rank_cd` moved tuning-set mean reciprocal rank from 0.519 to 0.608 with no schema change. It was not adopted because the rework replaces that arm.

### 4.3 Aliases

An alias line is 25 to 60 words per item: topic keywords in English and Russian, everyday synonyms, names in both scripts, and expanded and collapsed identifier forms. Two agents wrote one for every item without seeing the queries. About half of each line's words are vocabulary the item itself does not contain.

Aliases improved paraphrase and Russian question recall. Applying tag weight, using a separate text vector and varying the weight from 0.3 to 0.8 produced similar results.

### 4.4 Embeddings

Document text was embedded in overlapping chunks, with one chunk per attached-file description. Chunking mattered more than model choice. Plain reciprocal rank fusion with the lexical engine was worse than a score-aware fusion in which the vector arm counts more when the lexical top result covers few query words.

| Model | Disk | Memory serving queries | Query embedding, CPU, 2 threads |
|---|---|---|---|
| multilingual-e5-small, fp32 | 470 MB | 0.9 to 1.1 GB | 4.6 ms |
| multilingual-e5-small, int8 ONNX | 118 MB | 0.7 to 1.1 GB | 1.5 ms |
| multilingual-e5-base | 1.1 GB | 1.1 to 1.5 GB | 11.9 ms |
| bge-m3 | 2.2 GB | 2.0 to 2.5 GB | 34 ms |

These timings are from Apple Silicon. Relative to the built-in prototype with aliases, the small model retrieved three additional targets in the top 10 and ranked 11 more first. The large model retrieved eight more and ranked 21 more first. Most of the gain came from paraphrases.

### 4.5 BM25 and rum

- **rum** ranks identically to GIN with `ts_rank_cd` on all-word queries and matches built-in `ts_rank` on any-word queries. Speed is equal at this corpus size.
- **BM25** ranks any-word queries better than `ts_rank`, but most of the baseline's gap closes with the `ts_rank` swap above. The best BM25 variant scores below the built-in rework.
- **Operational caveats seen in `pg_textsearch` 1.2.0:** with two BM25 indexes on one column the planner scanned one regardless of the index named in the query, returning rows in the wrong order with no error. There are no multicolumn indexes, field weights, phrase or all-word queries, and the extension must be preloaded.

### 4.6 Attachment metadata

With aliases present, adding file names and descriptions raised top-10 recall
on file queries from 87% to 100%. The overall gain was 0.4 percentage points
in the top 10 and 2 points at rank 1. The prototype added about 35 ms per
query under row security. Folding file metadata into an ordinary record's
index would disclose matches to readers without vault access.

## 5. Validation and limits of the ranking migration

### 5.1 How the review findings were handled

Three adversarial reviews of the lab prototypes covered evaluation honesty, robustness, and fit with this codebase. The reported numbers reproduced exactly, no variant read the query tables or carried query-specific rules, and on 59 fresh queries the prototype scored at or above its tuning-set level. The findings that blocked a drop-in replacement, and what the implementation does about each:

| Finding on the prototype | Resolution |
|---|---|
| `-word` was treated as a positive term; phrases and `OR` were ignored | Parsed before scoring; covered by `tests/11_search_ranking.sql` |
| Only ranking was built: no browse mode, filters, snippets, `match_type`, recency tie-break | Kept inside the existing function contract |
| The vocabulary is built from all items, and candidates were cut before any visibility check, so a user could detect words in items they cannot read | App roles have no grant on the table. The `SECURITY DEFINER` helper requires the `context:read` scope, keeps only words that occur in an item the caller can read, and cuts after that check. A test asserts that another user's words change neither expansions nor results |
| 83 ms per search under the application role (policy evaluated per row on several scans) | One scan of visible rows; median 20 ms, 95th percentile 48 ms on the lab corpus with two languages, against 39 ms and 75 ms for the previous engine |
| The phonetic key fired at full weight for words the corpus contains, pulling in false friends | The cross-script key is not shipped |
| A catch-all exception handler turned any internal error into an empty result | Removed; hostile input is handled by normalisation and covered by a test |
| Vocabulary and index were one-off snapshots | The item trigger maintains both; the vocabulary is insert-only and a stale word is ignored because no readable item contains it |
| Month canonicalisation rewrote ordinary words and names | Month names are not shipped |

### 5.2 Review of the implementation

A separate adversarial review of the migration itself found the following; each fix is in the migration and, where a test can hold it, in `tests/11_search_ranking.sql`.

| Finding | Resolution |
|---|---|
| The `SECURITY DEFINER` helper resolved type names through the caller's temporary schema, so a caller-made temporary type could run the caller's code as the owner role | The definer functions list `pg_temp` last in `search_path` and qualify their casts. A test builds the shadowing type and asserts it is never resolved. Earlier functions were outside this review |
| The helper's "is this word known" probe scanned every item's access check before the index, about 86 ms per query word at 8,000 items | The probe takes its query as a parameter, so the index applies first. With 8,000 synthetic items, half unreadable to the caller, searches took 133 to 440 ms against 408 to 598 ms for the previous engine |
| Writers of the same new word waited on each other through the vocabulary's unique index (lock timeouts, and deadlocks in multi-item transactions) | The vocabulary is not unique; a rare duplicate row is harmless because readers group by word |
| The function grants were not covered by tests | Added assertions that nothing new is executable by PUBLIC or `lifecontext_mcp`. The cross-script tier, also untested then, is no longer shipped |

### 5.3 Limitations observed in the experiment

The measured migration struggled with cross-script names and paraphrases.
Its stop-word handling could also discard a meaningful term in one language
when the same term was a stop word in another. The [per-query results](#32-top-10-by-query-kind-held-out)
show the impact of omitting the prototype's extra matching paths.

- **Cost grows with the number of rows the caller can read**, as it did before, because of the row-level-security scan.
- **Timing can reveal that a similar word exists somewhere.** The helper finds candidate words in the global vocabulary and then checks each against the caller's readable items, so a query word resembling a word that occurs only in other users' items takes measurably longer, in proportion to how many such items contain it. Results are unaffected. A vocabulary keyed by space or circle is one possible mitigation.
- **A writer can bloat the vocabulary.** Many spelling variants of one word slow other users' searches for that word, and the table is insert-only. A cap per write and pruning would bound it.
- **The helper repeats the items select policies** (`context:read` scope and `context.my_item_access`) because a `SECURITY DEFINER` function runs outside row-level security. A policy that becomes stricter must update the helper too; `tests/11_search_ranking.sql` guards the property.

## 6. Limits of the evidence

- Language models wrote and audited all queries. The evaluation set contains no real user queries.
- The same model family wrote the queries and aliases. Vocabulary overlap could inflate the alias scores. Independent queries would help quantify this effect.
- Evaluation is known-item: one target per query, plus listed alternatives. It does not measure result-list quality beyond the first acceptable hit.
- The synthetic scaling check in Section 5.2 covers the lexical path. The experiment did not measure large-scale vector scans.
- Latency figures are from the lab host as superuser unless stated. The implemented function and the engine it replaces were timed under the application role, as one user who can read every item.
- The implemented engine was measured on one English and Russian corpus. No other language has been measured.
- Partial alias coverage was not evaluated.

## 7. Reproducing

The private corpus, labelled queries, prototype functions and embedding scripts remain outside this repository. To repeat the method with a new corpus, use the [lab setup](#21-lab), split by target before tuning and [score](#23-scoring) all variants on the same held-out queries. Apply the ranking migration on a separate copy and run the comparison under the application role. Exact reproduction requires the original lab data.
