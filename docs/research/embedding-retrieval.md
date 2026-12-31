# Exact and indexed similarity under document permissions

## 1. Decision

Keep exact cosine ranking for [semantic search](../decisions/0006-search-execution.md#24-how-matches-become-results).
A global approximate nearest neighbor index can spend most of its search
budget on passages the caller cannot read. PostgreSQL still enforces access,
but a short candidate list can omit the best readable documents. Returning
a full page does not establish that the right documents were found.

## 2. Experiment

Run the [benchmark](../../crates/myctx-schema/sql/benchmarks/embedding_retrieval.sql) with
`psql -X -f crates/myctx-schema/sql/benchmarks/embedding_retrieval.sql` as the test administrator
on an empty migrated PostgreSQL database with native pgvector storage.
The transaction rolls back. Check that both plans use the HNSW index.

The fixture contains 2,048 documents with eight passages each and one model
with 1,024 dimensions. Eight synthetic queries run as the owner and then
as an agent restricted to 24 documents. Both paths use the application
role and live row-level security. Exact ranking takes the closest passage
per eligible document. HNSW requests 100 passages with an initial search
width of 100 before grouping. Both use the same distance cutoff, document
tie break and top ten. Recall is the fraction of the 80 exact query and
document pairs also returned by the indexed path.

## 3. Results

One local run on PostgreSQL 18.7 with pgvector 1.0.0 produced these totals
for eight queries per row. The partial index took 8.9 seconds to build
and occupied 128 MB. Both plans used the index for approximate retrieval.

| Caller | Method | Time in ms | Results | Exact pairs recovered | Unauthorized results |
| --- | --- | ---: | ---: | ---: | ---: |
| Owner | Exact | 327 | 80 | 80 | 0 |
| Owner | HNSW | 54 | 80 | 48 | 0 |
| Owner | HNSW with strict iterative scan | 35 | 80 | 48 | 0 |
| Selected agent | Exact | 16 | 80 | 80 | 0 |
| Selected agent | HNSW | 11 | 8 | 8 | 0 |
| Selected agent | HNSW with strict iterative scan | 250 | 80 | 60 | 0 |

Iterative scanning continued through the graph until enough visible
candidates survived. It filled the restricted page but missed a quarter
of the exact pairs and took longer than exact scoring.

The random vectors test agreement with exact ranking. They cannot measure
human relevance or predict production latency. Timings include writing
small temporary result sets and depend on run order, graph construction
and warm buffers. Before changing retrieval, repeat with representative
embeddings, repeated queries in alternating order, different visibility
fractions, filters, passage counts and search widths. Include attachment
hits and measure the cost of maintaining a separate index per model.
