# Which embedding model, and who hosts it

Checked 2026-12-24

## 1. Decision

Keep BGE-M3 and support several hosts for it. The model decides search
quality and what is stored. The host only decides speed, price and where the
text goes. Hosts of one open model produce matching vectors, so changing host
needs no indexing. Every proprietary model ties the stored vectors to
one company.

## 2. What search needs from a model

| Need | Why | BGE-M3 |
| --- | --- | --- |
| Many languages in one space | Notes and queries can use different languages | Yes |
| Open weights | Another host or a local encoder can replace the first | Yes, MIT license |
| Same input for queries and passages | The OpenAI request format cannot tell them apart | Yes |
| At least 2,000 tokens | A passage is up to 1,600 characters after its title | 8,192 |
| Moderate vector size | PostgreSQL compares the query with every permitted vector | 1,024 numbers |
| Fast queries | A search waits a limited time, then uses keywords | Depends on the host |

In the [quality study](search-quality.md#31-overall-held-out-554-queries) the
prototype with aliases and BGE-M3 found the right record in the top 10 for 98%
of queries. The same prototype without a model found 96%.

**Qwen3-Embedding** is the main open alternative. Its authors report higher
[multilingual scores](https://qwenlm.github.io/blog/qwen3-embedding/), and it has
several hosts. It expects an instruction before each query, the larger versions
return longer vectors, and changing would encode everything again.
It has not been measured on our queries, so there is no evidence yet that
the change is worth it.

## 3. Hosts

No source publishes usage figures for embedding hosts. This list has hosts that
document BGE-M3 as a pay-per-use service with its exact model name.

| Host | Setting | Evidence |
| --- | --- | --- |
| [Cloudflare](https://developers.cloudflare.com/workers-ai/models/bge-m3/) | `MYCTX_CLOUDFLARE_ACCOUNT_ID` | In use |
| [DeepInfra](https://deepinfra.com/BAAI/bge-m3) | `deepinfra` | Public model list, 8,192 tokens |
| [Novita](https://novita.ai/docs/api-reference/model-apis-llm-create-embeddings) | `novita` | API reference |
| [OpenRouter](https://openrouter.ai/baai/bge-m3) | `openrouter` | Public model list, sends requests on to DeepInfra or Parasail |
| [OVHcloud](https://www.ovhcloud.com/en/public-cloud/ai-endpoints/catalog/bge-m3/) | `ovhcloud` | Public model list, 8,192 tokens, one call without a key succeeded |
| [SiliconFlow](https://docs.siliconflow.com/en/api-reference/embeddings/create-embeddings) | `siliconflow` | API reference, 8,192 tokens |

OpenRouter is a broker, not a host. One key reaches several hosts, and it uses
another one if the first is down. The text passes through one more company and
the extra step takes time. myctx asks it to use only hosts that do not
collect data. If none qualifies, requests fail and search uses keywords.
`myctx embeddings check` tests only the host that OpenRouter picks for that call.

Left out: Parasail sells BGE-M3 but its documentation does not name the model
ID, so it is available only through OpenRouter. Fireworks runs it only on a rented GPU. OpenAI, Google, Cohere, Voyage and
Jina sell their own models. OpenAI works through its
[endpoint URL](../server-installation.md#embeddings-and-semantic-search) at the full vector size.

## 4. Checking a host

`myctx embeddings check` encodes fixed sentences and compares their distances
with those from the published weights. The [reference values](../../server/myctx-search/src/embeddings/provider.rs)
were computed once on a laptop. In that run, cutting input at 512 tokens moved
the long passage from 0.24 to 0.63, and averaging the words
instead of using the first one moved the others by 0.06 and 0.20. The check
allows 0.01.

Without a key only the addresses could be tested. Run the check
with yours before relying on a new host.
