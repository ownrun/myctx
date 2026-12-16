# Enforce record access in PostgreSQL

**Accepted**

<!-- contents -->
**Contents** &nbsp; [1. Context](#1-context) | [2. Decision](#2-decision) | [3. Consequences](#3-consequences)
<!-- /contents -->

<a name="context"></a>

## 1. Context

A family can share a policy while keeping related correspondence private. A
record may be shared directly, through several circles, or both. A single
folder permission cannot express those relationships. Even a link placeholder
or an autocomplete suggestion can reveal the existence of a private record.

<a name="decision"></a>

## 2. Decision

Use stable user identities and evaluate grants on the records themselves
through PostgreSQL row-level security. Keep circle administration separate
from ownership of the records in the circle. Treat a link as a statement
made on its source, with no authority to share its target.

<a name="consequences"></a>

## 3. Consequences

The console, MCP and background jobs can share the same authorization rules.
Membership changes affect subsequent reads without copying records or
rewriting a search index for each reader. The cost is more work at query time.
Every new way of deriving data from records must preserve visibility, including
the history of both endpoints of a link.

See [how access works](../architecture.md#how-access-works).
