# Choose a search plan for each kind of match

**Proposed**

## 1. Context

[Decision 0004](0004-search-architecture.md) keeps search in PostgreSQL.
The same query can find a document by its title, a phrase on a PDF page,
or a passage with a similar meaning. These matches need different indexes
and permission checks. A small result limit alone does little to reduce
the work of finding and ranking candidates.

## 2. Decision

Keep the [search coordinator](../../server/myctx-store/src/documents.rs)
shared by the console and MCP. Use the following paths for a plain query
such as `repo review`.

| Source | How a match is found |
| --- | --- |
| Document | Rank full-text matches and check title words and prefixes independently. A title such as "Review a repository" can match. |
| File | Check normalized names and descriptions. Search extracted text for the literal substring in order, ignoring case. Return the first matching page per file. |
| Protected source | Search permitted names and top-level field keys. Check permission to search protected page text separately. Never return a protected excerpt or a secret value. |
| Enrolled passages | Use pgvector to compute exact cosine distances over visible embeddings for the configured model. A paraphrase can match without sharing words. |

The [keyword query](../../server/myctx-store/src/search_documents.sql)
groups evidence by document. In fallback mode an empty keyword result
triggers semantic search. In hybrid mode the two searches run concurrently
for eligible queries. The [fusion step](../../server/myctx-store/src/embeddings/mod.rs)
combines rank positions before pagination and favors exact titles.
Keyword results remain available if the encoder fails.

## 3. Finding the first matching page

Use a [trigram GIN index](../../migrations/20261220000029_attachment_index.up.sql)
on lowercased page text to find candidate files for selective substrings.
The index covers text. Vector scoring stays on the
[semantic path](../../server/myctx-store/src/embeddings/rank.sql).

1. For a narrow document filter or a query without a usable trigram, use the
   ordered page lookup directly.
2. Otherwise, probe for matching pages of readable ordinary files. Escape
   pattern characters so a literal percent sign or underscore keeps its meaning.
   An empty candidate set skips page reads while preserving filename matches.
3. If the probe reaches its budget, discard the partial set and search all
   eligible files. A common word must never truncate the results.
4. Within each candidate file, check the current checksum and extractor,
   stop at the first literal match, and build its excerpt. Imported OCR can
   supply text without a physical page number.

## 4. Access and freshness

[Batched read policies](../../migrations/20261220000027_keyword_search.up.sql)
resolve live direct and circle grants with the caller's agent restrictions.
The transaction flag selects a plan. It conveys no grants. Keyword search
remains available independently of embedding enrollment.

PostgreSQL could not use the trigram index for a direct `LIKE` filter
behind page row-level security in our tests. A narrowly scoped owner
function checks both read scopes, live grants, current files and active
parents before returning candidate IDs. It excludes protected files and
returns no text. The caller reads winning pages through row-level security.
Keep the [protected file approval path](../sharing.md#vault-access-and-attachments)
separate.

## 5. Trade-offs and verification

An ordered lookup alone can visit every page for a missing phrase.
Collecting and sorting every matching page wastes work when the first
page of each file already matches. The bounded probe adds work for
common terms and the GIN index costs storage and ingestion time.
The probe budget bounds the number of eligible matches collected.
It does not bound the size of the index scan.

Check [early exit](../../tests/23_keyword_search.sql),
[index use and visibility](../../tests/24_attachment_index.sql) and
[ranking work](../../server/myctx-e2e/tests/e2e_pg18/search_workload.rs)
using database operation counts. Revisit the plan if rare searches
start scanning unrelated pages or common searches lose early exit.
