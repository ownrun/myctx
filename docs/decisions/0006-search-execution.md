# Batch access checks and preserve the first matching page

**Proposed**

<!-- contents -->
**Contents** &nbsp; [1. Context](#1-context) | [2. Decision](#2-decision) | [3. Alternatives considered](#3-alternatives-considered) | [4. Consequences](#4-consequences)
<!-- /contents -->

## 1. Context

[Decision 0004](0004-search-architecture.md) keeps retrieval in PostgreSQL.
In [keyword search](../architecture.md#search-and-version-history),
`repo review` can match a title with the words in either order. A page
match requires the contiguous phrase, ignoring case.

For a common phrase, reading the first page of each file may be enough.
For an absent phrase, the same strategy can read every page. Repeating
the parent access check on each page makes both cases more expensive.
The result limit alone cannot tell us which files to skip.

## 2. Decision

Resolve document grants in batches. Use a trigram index to skip files
only when it yields a complete list of candidates. For every eligible
file, the result must agree with reading its pages in order and stopping
at the first literal match.

### 2.1 Keep access independent of the plan

[Search policies](../../migrations/20261220000027_keyword_search.up.sql)
combine live direct and circle grants, then apply the agent's restrictions.
The transaction setting `myctx.keyword_search` selects the batched checks.
They must give the same read access as point lookups. Vault-only reads
keep their existing parent check and cannot use this document search.

Semantic search shares the grant calculation. Its
[request filters](../../server/myctx-store/src/embeddings/scope.sql)
in `myctx.embedding_search` can only narrow visibility. Enrollment and
`no-embed` govern vector search independently of keyword access.

### 2.2 Use the index to select ordinary files

The [GIN index and lookup](../../migrations/20261220000029_attachment_index.up.sql)
operate on lowercased page text. If the document filter already selects
few documents or the term has no usable trigram, search pages in order.
Otherwise, the index probe collects a file ID for each readable matching
page before the caller applies document filters.

| Probe outcome | What the caller does |
| --- | --- |
| No matching pages | Skip further page reads. Still check filenames and descriptions. |
| Complete list below the budget | Check pages only in the listed files that pass the request filters. |
| Budget reached | Discard the partial list and check every eligible file. |

**The budget counts matching pages.** A single PDF can exhaust it. Keeping that
partial list would hide matches in later files. The ordered lookup checks
the current file checksum and supported extractors, stops at the first
literal match per file and builds the excerpt there. Imported OCR may
supply text without a physical page number.

### 2.3 Restrict what the index lookup can disclose

A direct `LIKE` filter under page row-level security (RLS) did not use
the index in our tests. PostgreSQL cannot freely move `LIKE` ahead of
security checks because the operator is not leakproof.

The probe runs with owner privileges (`SECURITY DEFINER`). Its result
must be safe even when called directly. It checks both document and
vault read scopes, live grants, active parents and current ordinary files
before a page counts toward the budget. It returns only eligible file IDs
or a signal to search all eligible files. The caller reads page text and
builds excerpts under RLS.

[Protected file search](../sharing.md#vault-access-and-attachments)
checks permission to match page text separately. Protected matches never
include an excerpt. Permission to discover a name conveys no right to
read its contents.

## 3. Alternatives considered

- **Full-text search on pages** would lose literal fragments such as part
  of a reference number.
- **Scanning every file in page order** makes rare matches and misses expensive.
- **Sorting all matching pages** loses early exit on common terms.
  A long file can contribute many rows when only one page will be shown.

## 4. Consequences

The index adds storage and write cost. Common terms can incur both the
probe and the ordered lookup. The index covers the whole page table,
including protected text. PostgreSQL can build a bitmap and recheck rows
outside the caller's readable set. Even with a fixed budget, scan time
can depend on matches in other accounts.

When access rules change, check the owner lookup and caller policies
together. Verify [visibility and index use](../../tests/24_attachment_index.sql),
[early exit](../../tests/23_keyword_search.sql) and
[ranking work](../../server/myctx-e2e/tests/e2e_pg18/search_workload.rs)
with operation counts. Revisit the strategy if a few large files routinely
exhaust the budget or rare searches start reading unrelated pages.
