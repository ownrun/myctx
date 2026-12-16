# RFC 0009: Search Quality: Measured Baseline, Lab Experiment & Ranking Rework

- **RFC:** 0009
- **Status:** Ranking rework implemented (migration `20261215000004_search_ranking_rework`); optional agent-supplied aliases added in a follow-up (Section 5.5). [Optional semantic search](../operations.md#optional-semantic-search) implemented separately. Attached-file search remains a proposal
- **Date:** 2026-12-15
- **Applies to:** `context.search`, `context.trg_items_before_write`, `context.search_settings`, `context.search_vocab`, the `search-languages` CLI command, `tests/11_search_ranking.sql`, the Web Console related-items lookup; proposals touch the `search_items` / `save_item` MCP tools
- **Builds on:** RFC 0001 (search function and triggers), RFC 0002 (row-level security on items), RFC 0004 (tool and instruction budgets), RFC 0007 (scope-gated row-level security)

---

## 1. Summary

A lab experiment on a copy of a real deployment's text measured the current `context.search` and nine alternatives on 1,329 labelled queries. On the 554 held-out queries the current engine puts the right item in the top 10 for 72% of queries and first for 45%.

- A rework that uses only what the project already depends on (built-in full-text search, `pg_trgm`, `unaccent`) reaches 90% / 79% as a lab prototype.
- Adding an assistant-written alias line per item reaches 96% / 88%.
- Embeddings on top of that add 1 to 2 points in the top 10 and 2 to 4 points at rank 1, almost all on paraphrase queries. The small model needs about 1 GiB of memory and a background worker; the large model needs about 2 GiB.
- BM25 (`pg_textsearch`) and `rum` do not earn a third-party dependency.

This change implements the built-in rework inside `context.search` (Section 5) with no language named in code: the languages are a deployment setting, each one a PostgreSQL text search configuration. Measured under the application role with row-level security and English plus Russian configured, it reaches 80% / 67% on the held-out queries, with a median of 20 ms per search against 39 ms before. It leaves out attached-file search and any matching across scripts. The implemented ranking scores predate optional agent-supplied aliases (Section 5.5).

## 2. Method

### 2.1 Lab

The lab is a PostgreSQL 18 container with `vector` (pgvector), `pg_textsearch` 1.2.0 and `rum` 1.3 next to the built-in `pg_trgm`, `unaccent` and `fuzzystrmatch`. It holds the production schema, item text, item-circle links and attached-file metadata (file name, description, type) copied read-only from one deployment. File contents, secrets, the audit log and user tables were not copied.

The corpus is small and bilingual: 249 active items (notes, imported emails, documents) in mixed English and Russian, bodies up to about 42,000 characters, and 2,150 active attached files that all carry a description.

### 2.2 Query set

Six agents wrote queries for every active item without calling any search function. Three auditors then checked every query against its target item; they deleted 15 and corrected 179 (rewording or relabelling), and found no wrong target. Each query has one target item and, where other items answer it equally well, a list of acceptable alternatives.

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
| Current `context.search` | 72% | 45% | none |
| BM25 arm (`pg_textsearch`) | 79% | 62% | third-party extension, preloaded |
| Small embeddings + current lexical engine | 90% | 72% | pgvector, model runtime |
| Aliases + current engine | 92% | 77% | none |
| **Implemented `context.search`** (this change, under the application role, English and Russian configured, no file search) | 80% | 67% | none |
| Same with a Russian-specific cross-script key and month names (measured, not shipped) | 87% | 74% | none |
| Built-in rework (lab prototype, with file search) | 90% | 79% | none |
| Large embeddings + current lexical engine | 96% | 83% | pgvector, model runtime |
| Built-in rework + aliases, no file search | 96% | 86% | none |
| Built-in rework + aliases | 96% | 88% | none |
| Built-in rework + aliases + small embeddings | 97% | 90% | pgvector, model runtime |
| Built-in rework + aliases + large embeddings | 98% | 92% | pgvector, model runtime |

For every variant the held-out top-10 score is within two points of its tuning-set score and the rank-1 score is equal or higher, so the variants are not fitted to the queries they were tuned on.

### 3.2 Top 10 by query kind, held-out

| Kind | n | Current | Implemented | BM25 | Built-in | + aliases | + small emb. | + large emb. |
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

| Kind | Current | Implemented | Built-in | + aliases | + small emb. | + large emb. |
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

Russian queries gain least because many of them target items written in English, and nothing in the implemented engine links the two (Section 5.4). With only the database's default configuration (English here) the totals are 79% / 64%.

## 4. Findings per approach

### 4.1 Where the current engine is weak

- **Ranking of any-word matches.** The OR-partial arm ranks with `ts_rank_cd`, which rewards one repeated word over matching more of the query. This is why natural-language questions find the item but rarely rank it first (Russian questions: 67% top 10, 18% first).
- **Names across scripts.** A name in Cyrillic does not match its Latin spelling and the reverse (42% top 10).
- **Attached files.** File names and descriptions are not searched at all (53% top 10, and only because some words also occur in the item).
- **Synonyms and cross-language vocabulary.** A query that shares no word with the item cannot match (20% top 10). The MCP instructions ask writers to lead a body with English and Russian aliases, but imported items do not have them.
- **Not weak in practice:** typos, partial words and facts deep in long bodies already score above 90% in the top 10. The character cap on `search_text` matters less for realistic queries than synthetic probes suggested.

### 4.2 Built-in rework

The prototype replaces the fused arms with one scorer and needs no new extension. Effects below are tuning-set differences when a mechanism is switched off. The implementation keeps the language-neutral rows; the cross-script key and month canonicalisation were measured here and then left out because they encode specific languages (Section 5).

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

Merged into the item vector at tag weight, aliases lift `paraphrase` from 29% to 67% in the top 10 and Russian questions from 85% to 98%. Placement was insensitive: tag weight, an own vector, and weights from 0.3 to 0.8 were within noise of each other.

### 4.4 Embeddings

Document text was embedded in overlapping chunks, with one chunk per attached-file description. Chunking mattered more than model choice. Plain reciprocal rank fusion with the lexical engine was worse than a score-aware fusion in which the vector arm counts more when the lexical top result covers few query words.

| Model | Disk | Memory serving queries | Query embedding, CPU, 2 threads |
|---|---|---|---|
| multilingual-e5-small, fp32 | 470 MB | 0.9 to 1.1 GB | 4.6 ms |
| multilingual-e5-small, int8 ONNX | 118 MB | 0.7 to 1.1 GB | 1.5 ms |
| multilingual-e5-base | 1.1 GB | 1.1 to 1.5 GB | 11.9 ms |
| bge-m3 | 2.2 GB | 2.0 to 2.5 GB | 34 ms |

Timings were taken on Apple Silicon cores; a small VPS will be slower. On top of the built-in rework with aliases, the small model finds 3 more of the 554 held-out queries and ranks 11 more first; the large model finds 8 more and ranks 21 more first. Almost all of the gain is on `paraphrase`.

A production version needs pgvector, a chunk-vector table with row-level security mirroring items, an asynchronous embedding worker (SQL cannot run the model, so the trigger can only mark an item stale), and a query vector passed in by the application.

### 4.5 BM25 and rum

- **rum** ranks identically to GIN with `ts_rank_cd` on all-word queries and matches built-in `ts_rank` on any-word queries. Speed is equal at this corpus size.
- **BM25** ranks any-word queries better than `ts_rank`, but most of the baseline's gap closes with the `ts_rank` swap above. The best BM25 variant scores below the built-in rework.
- **Operational caveats seen in `pg_textsearch` 1.2.0:** with two BM25 indexes on one column the planner scanned one regardless of the index named in the query, returning rows in the wrong order with no error. There are no multicolumn indexes, field weights, phrase or all-word queries, and the extension must be preloaded.

## 5. What is implemented

Migration `20261215000004_search_ranking_rework` re-houses the built-in scorer inside `context.search`. The signature, browse mode, filters, output columns and `match_type` values are unchanged, so the Rust callers and the Web Console need no change. The exact thresholds and limits live in the migration.

### 5.1 Design

The shape follows Lucene and Solr, where an analyzer chain (tokenizer plus filters) is configured per language and the engine names none. PostgreSQL's equivalent of an analyzer is a text search configuration: a parser plus a chain of dictionaries for stop words, synonyms and stemming.

- **Languages are a deployment setting.** `context.search_settings` lists the text search configurations to apply on top of the unstemmed `simple` one. The migration seeds it from the database's own default configuration, and the `search-languages` CLI command (see `lifecontext --help`) shows or replaces the list and reindexes. No language is named in the functions.
- **Text processing plugs in by name.** Any configuration the database has can be listed, including one a self-hoster defines with their own dictionaries. Nothing in this repository changes when a language is added.
- **One normalisation for index and query.** `context.search_norm` lowercases, strips accents and splits everything that is not a letter or digit. `context.search_vector` builds `search_tsv` from it: the unstemmed vector plus one per configured language. The trigger and the reindex both call it.
- **Scoring.** Each query word is matched as written and as its stem in every configured language. A row's score is the sum over matched words of rarity x `ts_rank`, multiplied by the share of the query's rarity it covers. Rarity is counted over the rows the caller can see. Ties break on recency. A word is treated as a stop word when a configured language discards it, unless the query has nothing else.
- **Row-level security once per row.** Non-leakproof operators such as `@@` cannot use an index below a row-level-security policy, so every engine here scans the visible rows. The function does that scan once, keeps the rows that match any query term, and scores only those.
- **Typos and prefixes.** `context.search_vocab` holds every search lexeme. `context.my_search_expansions` returns, for a query word that no readable item contains, its closest trigram matches.
- **Query syntax.** Quoted phrases must match in order, `-word` and `-"a phrase"` exclude, and unquoted words match any-of, which also covers `OR`.
- **Match types.** `title+fts` and `fts` mean every query word matched as written or by stem (in title or tags, or anywhere); `partial` means some words did; `fuzzy` means at least one word matched only through an expansion. `title` is no longer produced.

### 5.2 How the review findings were handled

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

### 5.3 Review of the implementation

A separate adversarial review of the migration itself found the following; each fix is in the migration and, where a test can hold it, in `tests/11_search_ranking.sql`.

| Finding | Resolution |
|---|---|
| The `SECURITY DEFINER` helper resolved type names through the caller's temporary schema, so a caller-made temporary type could run the caller's code as the owner role | The definer functions list `pg_temp` last in `search_path` and qualify their casts. A test builds the shadowing type and asserts it is never resolved. No earlier `SECURITY DEFINER` function in `migrations/` lists `pg_temp` either; they have not been audited here |
| The helper's "is this word known" probe scanned every item's access check before the index, about 86 ms per query word at 8,000 items | The probe takes its query as a parameter, so the index applies first. With 8,000 synthetic items, half unreadable to the caller, searches took 133 to 440 ms against 408 to 598 ms for the previous engine |
| Writers of the same new word waited on each other through the vocabulary's unique index (lock timeouts, and deadlocks in multi-item transactions) | The vocabulary is not unique; a rare duplicate row is harmless because readers group by word |
| The function grants were not covered by tests | Added assertions that nothing new is executable by PUBLIC or `lifecontext_mcp`. The cross-script tier, also untested then, is no longer shipped |

### 5.4 Known limits

- **Nothing links languages or scripts.** A query in one language does not find an item written in another, and a name typed in Cyrillic does not find its Latin spelling. On the lab corpus that is the gap to the 87% / 74% variant, concentrated in `translit` (48% against 90% in the top 10) and in Russian questions about English items. Aliases (Section 6) address it without language-specific code.
- **A stop word of any configured language is dropped from every query.** With several languages a word that is content in one and a stop word in another is ignored unless it is the whole query.
- **Changing the languages reindexes every item in one transaction**, which holds row locks for its duration.
- **Attached files are not searched.** `file` queries stay at 63% in the top 10.
- **Paraphrases stay out of reach** without aliases or embeddings (25% in the top 10).
- **Cost grows with the number of rows the caller can read**, as it did before, because of the row-level-security scan.
- **Timing can reveal that a similar word exists somewhere.** The helper finds candidate words in the global vocabulary and then checks each against the caller's readable items, so a query word resembling a word that occurs only in other users' items takes measurably longer, in proportion to how many such items contain it. Results are unaffected. Closing this needs a vocabulary keyed by space or circle.
- **A writer can bloat the vocabulary.** Many spelling variants of one word slow other users' searches for that word, and the table is insert-only. A cap per write and pruning would bound it.
- **`context.items.search_text` and its trigram index are no longer read** by `context.search`. They are still maintained so that the down migration only restores functions and `search_tsv`; dropping them is a follow-up.
- **The helper repeats the items select policies** (`context:read` scope and `context.my_item_access`) because a `SECURITY DEFINER` function runs outside row-level security. A policy that becomes stricter must update the helper too; `tests/11_search_ranking.sql` guards the property.

### 5.5 Follow-up: agent-supplied aliases

The [alias migration](../../migrations/20261215000005_item_search_aliases.up.sql) stores search terms on the item under its existing row policies. Both writes and language reindexing pass the phrases through the same unstemmed, tag-weighted vector input. They can produce a `title+fts` hit without appearing in the catalog, tag filters or body. Search terms are derived metadata, excluded from article timestamps, versions and audit snapshots.

The MCP instructions ask the writing agent to generate aliases in the requested languages or infer languages from the article and conversation. PostgreSQL configuration names stay server-side. [Operational guidance](../operations.md#add-multilingual-search-terms) covers language choice, edit behavior and manual backfill. The field is optional for older clients and source imports. The lab rows with aliases used a different ranking prototype and full coverage. They do not measure this follow-up.

## 6. Proposed next steps

1. **Alias evaluation.** Compare partial and full coverage against the deployed scorer, including independent queries for articles that have no aliases.
2. **Attached-file search.** Decide the access model (Section 7), then add per-file vectors in `vault` for callers who can read it.
3. **Regression fixture for ranking quality.** `tests/11_search_ranking.sql` asserts behaviours, not scores. A small synthetic bilingual corpus with labelled queries would let CI measure ranking changes; the lab query set contains private text and cannot be committed.
4. **Search telemetry.** Log hit count and match types per search (not query text) so real misses can be seen. Today nothing records searches.
5. **Cleanup.** Drop `search_text` and `idx_items_search_trgm` once the rework has settled.
6. **Cross-script matching as a plugin.** A text search configuration whose dictionary transliterates one script into another could be listed like any language and would restore matching across scripts with no change here. Not built or measured.
7. **Vocabulary by space.** Key the vocabulary by space or circle so candidates are filtered before any item is touched; that removes the timing channel and bounds the flooding cost.
8. **Audit `SECURITY DEFINER` search paths.** Earlier definer functions do not list `pg_temp`; check each for unqualified type or relation names.
9. **Embeddings.** Revisit only if telemetry or user reports show paraphrase misses persisting after aliases.

## 7. Open decisions

- **Attached-file metadata.** File names and descriptions live in `vault.files`, which `lifecontext_user` cannot read. Options: search them only for vault-capable callers from a vault-side table (no new exposure, no benefit for other users); or fold them into the item vector (best scores and half the latency, but lets non-vault users detect file metadata through search hits). In the lab, with aliases present, the file arm took `file` queries from 87% to 100% in the top 10, which is 0.4 points overall and 2 points at rank 1, and cost about 35 ms per search under row-level security as prototyped.
- **Unattended enrichment.** Decide whether to run a worker for imports, and whether to support persistent personal or circle language preferences alongside automatic language selection.
- **Third-party extensions.** Embeddings would be the first non-built-in dependency for every self-hoster. If adopted they should be optional, with search degrading to the lexical engine when absent.

## 8. Limits of the evidence

- All queries were written and audited by language-model agents. There are no real user queries, because searches are not logged.
- Aliases and queries were written by the same model family, so their vocabulary overlaps more than a person's would. The alias gain is real only where a query word coincides with an alias word; treat the "Built-in rework" row as the floor and the alias rows as optimistic. On truly independent queries `paraphrase` could land anywhere between the two.
- Evaluation is known-item: one target per query, plus listed alternatives. It does not measure result-list quality beyond the first acceptable hit.
- One corpus, 249 items. Index and ranking choices that are free at this size (exact vector scans, per-query document frequencies) were not tested at scale.
- Latency figures are from the lab host as superuser unless stated. The implemented function and the engine it replaces were timed under the application role, as one user who can read every item.
- The implemented engine was measured on one English and Russian corpus. No other language has been measured.
- Alias rows describe a corpus where every item has an alias line; no migration can write them.

## 9. Reproducing

The lab database, the query set and the variant functions live outside this repository because they contain private text. The prototype definitions (schema only) and the embedding scripts are kept with the lab. The implemented function was scored there by applying this migration to a copy of the lab database and running the same queries as the application role. To rebuild from scratch: start PostgreSQL 18 with the extensions in Section 2.1, load a schema-only dump plus `context.items` and file metadata, generate and audit a query set as in Section 2.2, and score each `search(q, k)` function for rank of the first acceptable item.
