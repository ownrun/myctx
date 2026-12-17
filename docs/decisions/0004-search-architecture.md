# Keep search and ranking in PostgreSQL

**Accepted**

<!-- contents -->
**Contents** &nbsp; [1. Context](#1-context) | [2. Decision](#2-decision) | [3. Alternatives considered](#3-alternatives-considered) | [4. Consequences](#4-consequences)
<!-- /contents -->

<a name="context"></a>

## 1. Context

Search must match records across languages and paraphrases without disclosing private matches. In the [search experiment](../research/search-quality.md), lexical ranking and aliases gave much of the gain.

<a name="decision"></a>

## 2. Decision

Keep retrieval and ranking in PostgreSQL beside the [access policies](0001-access-model.md). Writing agents supply multilingual aliases. Semantic search (`pgvector`) is optional. Inference runs outside transactions; stored passages record their model.

<a name="alternatives-considered"></a>

## 3. Alternatives considered

- **External search engine:** another stateful service to keep synchronized with permission changes.
- **Mandatory embeddings:** self-hosters must run inference or send notes to a third party.
- **ANN index (pgvector HNSW):** RLS filters rows after the index picks global nearest neighbors, so results can be empty or incomplete when those belong to others. Exact cosine distance over RLS-filtered rows stays accurate.

<a name="consequences"></a>

## 4. Consequences

Keyword search survives encoder outages. Indexing can lag writes. External encoders add a [data disclosure boundary](../architecture.md#trust-boundaries). Exact comparison cost grows with the visible corpus; revisit indexing if measured latency becomes unacceptable. See [architecture](../architecture.md#search-and-version-history) and [operations](../operations/search.md).
