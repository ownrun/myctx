# Keep search and ranking in PostgreSQL

**Accepted**

<!-- contents -->
**Contents** &nbsp; [1. Context](#1-context) | [2. Decision](#2-decision) | [3. Consequences](#3-consequences)
<!-- /contents -->

<a name="context"></a>

## 1. Context

A search should find an English record from another language or a paraphrase
without disclosing a private match. A separate search service would need
to track changes to records, permissions and circle membership. The
[search experiment](../research/search-quality.md) found that better lexical
ranking and aliases accounted for much of the improvement on the test corpus.
Encoders helped most with paraphrases.

<a name="decision"></a>

## 2. Decision

Keep retrieval and ranking alongside the [access policies](0001-access-model.md).
Let the writing agent supply multilingual aliases when it has enough context.
Make semantic search optional so a deployment can run without an encoder.
Keep inference outside database transactions and associate stored passages
with the model that produced them.

<a name="consequences"></a>

## 3. Consequences

Keyword search remains available during an encoder outage. Indexing can lag
behind writes. Providers introduce a [data disclosure boundary](../operations.md#optional-semantic-search).
Exact similarity comparisons cost more as the visible corpus grows. Revisit
indexing strategy if measurements under real permissions show unacceptable
latency.

See [the query path](../architecture.md#search-and-version-history).
