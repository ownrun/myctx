# Enforce record access in PostgreSQL

**Accepted**

<!-- contents -->
**Contents** &nbsp; [1. Context](#1-context) | [2. Decision](#2-decision) | [3. Alternatives considered](#3-alternatives-considered) | [4. Consequences](#4-consequences)
<!-- /contents -->

<a name="context"></a>

## 1. Context

Records are shared directly, through several circles, or both; folders cannot express that. Link placeholders and autocomplete can reveal private records.

<a name="decision"></a>

## 2. Decision

Enforce grants on records with PostgreSQL row-level security and stable user identities. Separate circle administration from record ownership. Links are statements on their source and cannot share their target.

<a name="alternatives-considered"></a>

## 3. Alternatives considered

- **Application-layer checks:** one missed `WHERE` on any query path leaks across users.
- **Folders:** one container per record cannot express overlapping shares; listings leak existence.
- **Per-space schemas:** block cross-circle search, make moves costly, and still need cross-space checks.

<a name="consequences"></a>

## 4. Consequences

Console, MCP, and background jobs share one rule set. Membership changes apply on the next read without copying or reindexing. Costs: query-time work, and every derivation must preserve visibility, including the history of both link endpoints.

See [Architecture](../architecture.md#from-sign-in-to-a-database-transaction) and [Sharing and access](../sharing.md).
