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

Two rules govern changes to the search plan.

- **Same access.** Changing the plan must preserve exactly which documents,
  names and contents the requesting agent can search.
- **Same keyword match.** For each eligible ordinary file, return the same
  page and excerpt as an ordered scan that stops at the first literal match.
  [Semantic search](../architecture.md#semantic-search) ranks by similarity
  and can select a different passage.

### 2.1 Keep access independent of the plan

Start with an enabled account and document read scope. An agent's selection
can narrow the user's grants. It can never add a document the user cannot read.

```mermaid
flowchart TD
    accTitle: What the requesting agent can search
    accDescr: Apply agent restrictions to the user's grants. Ordinary files require file access. Discovering a protected name does not authorize matching the file contents.
    U["Direct grants and active circle grants"]
    U --> A["Keep documents allowed for this agent"]
    A --> D["Document title and body"]
    A -->|File read scope| F["Ordinary files and page excerpts"]
    A -->|Secret search enabled| N["Protected filenames and field keys"]
    N -->|Always allow for this file| T["Protected page match without excerpt"]
```

Ordinary filenames, descriptions and pages require file access. With
secret search enabled, a document reader can discover protected filenames
and top-level field names. A console reader can also match protected page
text. An agent needs [**Always allow**](../sharing.md#vault-access-and-attachments)
for that specific file. **Allow once** covers an explicit download only.
Neither search path returns protected excerpts or secret field values.

[Keyword policies](../../migrations/20261220000027_keyword_search.up.sql)
resolve live grants in sets. Several stages can each evaluate a batch.
The transaction setting `myctx.keyword_search` selects this plan and
grants no access. A vault-only token keeps its restricted parent lookup
and cannot run document search.

Semantic search starts with the same grants. Enrollment, `no-embed`,
model compatibility and [request filters](../../server/myctx-store/src/embeddings/scope.sql)
further restrict which vectors can be scored. Keyword search works
independently of enrollment.

### 2.2 Find the first keyword match in an ordinary file

Check filenames and descriptions independently of page matches. When a
document filter selects few documents or the query lacks a usable trigram,
read pages in order. Otherwise, probe the
[trigram GIN index](../../migrations/20261220000029_attachment_index.up.sql)
on lowercased page text. Only a complete list can rule out files.

```mermaid
flowchart TD
    accTitle: Choosing which ordinary files need page reads
    accDescr: A complete probe narrows the search to matching file IDs. An empty probe skips further page reads. If the probe is skipped or fills its budget, check all eligible files in page order.
    Q{"Use the index?"}
    Q -->|No| A["All eligible files"]
    Q -->|Yes| I{"Index probe result"}
    I -->|Budget reached| A
    I -->|Below budget with hits| C["Listed files passing request filters"]
    I -->|No hits| N["Skip further page reads"]
    A --> P["Read in order and stop at the first match per file"]
    C --> P
```

**The budget counts matching pages.** Each readable matching page
contributes a file ID before document filters apply. A single long PDF
can exhaust the budget. In that case, discard the partial list and
check all eligible files so later matches survive. An empty list still
allows a match by filename or description.

The ordered lookup checks the current checksum and supported extractors.
It builds the excerpt from the first matching page. Imported OCR can
supply text without a physical page number.

### 2.3 Restrict what the index lookup can disclose

A direct `LIKE` filter under page row-level security (RLS) did not use
the index in our tests. PostgreSQL restricts moving `LIKE` ahead of
security checks because the operator is not leakproof.

The probe runs with owner privileges (`SECURITY DEFINER`). **Its output
must be safe even when called directly.** Before counting a page toward
the budget, the helper checks document and vault read scopes, live user
and agent access, an active parent and a current, unprotected file.
It can return only eligible file IDs or a signal to use the ordered
lookup for all eligible files. The caller reads the matching pages and
builds excerpts under RLS.

## 3. Alternatives considered

- **Full-text search on pages** would lose literal fragments such as part
  of a reference number.
- **Scanning every file in page order** makes rare matches and misses expensive.
- **Sorting all matching pages** loses early exit on common terms.
  A long file can contribute many rows when only one page will be shown.

## 4. Consequences

The index adds storage and write cost. Common terms can incur both the
probe and the ordered lookup. The page budget limits the matches the
helper collects. It cannot bound the work PostgreSQL does to find them.

The physical index covers the whole page table, including protected text.
PostgreSQL can build a bitmap and recheck rows outside the caller's
readable set. Only authorized ordinary files can enter the candidate
list, but scan time can depend on matches in other accounts.

When access rules change, check the owner lookup and caller policies
together. Verify [visibility and index use](../../tests/24_attachment_index.sql),
[early exit](../../tests/23_keyword_search.sql) and
[ranking work](../../server/myctx-e2e/tests/e2e_pg18/search_workload.rs)
with operation counts. Revisit the strategy if a few large files routinely
exhaust the budget or rare searches start reading unrelated pages.
