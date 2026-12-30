# Architecture decisions

These records explain why we chose a design. For current behavior see
[architecture](../architecture.md). For changes see [contributing](../../CONTRIBUTING.md#propose-a-design).

**Proposed** &nbsp; [Unified, permission-aware search](0006-search-execution.md)

**Proposed** &nbsp; [Deliver large files as resumable downloads](0009-large-file-delivery.md)

**Proposed** &nbsp; [Plugins: per-plugin access, proxy files, email chains and write-back](0022-plugins.md)

<a name="accepted-decisions"></a>

## 1. Accepted decisions

- [Enforce record access in PostgreSQL](0001-access-model.md)
- [Delegate sign-in and token issuance](0002-external-authorization.md)
- [Share application-level encryption across blob stores](0003-blob-encryption.md)
- [Keep search and ranking in PostgreSQL](0004-search-architecture.md)
- [Keep server instances stateless](0007-stateless-server.md)
- [Give each person their own document keys](0008-document-keys.md)
- [Set up the database once, then leave the administrator out](0010-database-setup.md)
- [Keep access rules in PostgreSQL, move the rest out](0011-database-boundary.md)
- [Ask before access to secrets grows](0012-permission-changes.md)
- [Keep the current SQL in files, migrate only tables and data](0013-sql-layout.md)
- [Decide by ID, not by a name someone typed](0014-ids-not-names.md)
- [Store contents once, apart from the files](0015-shared-contents.md)
- [Lock in the database, and store files so that they need no lock](0018-locking.md)
- [Keep documents and files in one table](0019-standalone-files.md)
- [Let assistants do what the console does, and ask the person for what matters](0020-console-and-assistant-actions.md)
- [Give each crate one question and one promise](0021-crate-layering.md)

Replaced by [Keep documents and files in one table](0019-standalone-files.md):

- [Approve secret reads per client and key](0005-secret-read-approvals.md)
- [Give files and secret fields one entry and exact versions](0016-vault-entries-and-versions.md)

<a name="earlier-rfcs"></a>

## 2. Earlier RFCs

Older source comments and migrations cite RFC numbers. The links below open
the original documents at the last revision before the move. Their commands
and file paths are historical. The decision numbers above are independent.

| Original RFC | Where to look now |
| --- | --- |
| [0001 Remote MCP server](https://github.com/ownrun/myctx/blob/780cad6ed609354cd53a17b04ce2c93eb73b94ac/docs/rfc/0001-remote-mcp-server.md) | [Request flow](../architecture.md#from-sign-in-to-a-database-transaction) |
| [0002 Circles and ownership](https://github.com/ownrun/myctx/blob/780cad6ed609354cd53a17b04ce2c93eb73b94ac/docs/rfc/0002-circles-and-item-ownership.md) | [Access model](0001-access-model.md) |
| [0003 Users and administration](https://github.com/ownrun/myctx/blob/780cad6ed609354cd53a17b04ce2c93eb73b94ac/docs/rfc/0003-sql-users-oidc-and-admin.md) | [External authorization](0002-external-authorization.md) |
| [0004 MCP tools](https://github.com/ownrun/myctx/blob/780cad6ed609354cd53a17b04ce2c93eb73b94ac/docs/rfc/0004-mcp-tool-surface.md) | [Contributor rules](../../CONTRIBUTING.md#rules-for-routes-and-tools) |
| [0005 Record links](https://github.com/ownrun/myctx/blob/780cad6ed609354cd53a17b04ce2c93eb73b94ac/docs/rfc/0005-record-links.md) | [Access model](0001-access-model.md) |
| [0006 S3 storage](https://github.com/ownrun/myctx/blob/780cad6ed609354cd53a17b04ce2c93eb73b94ac/docs/rfc/0006-s3-blob-store.md) | [Blob encryption](0003-blob-encryption.md) |
| [0007 External authorization server](https://github.com/ownrun/myctx/blob/780cad6ed609354cd53a17b04ce2c93eb73b94ac/docs/rfc/0007-external-as-and-scoped-auth.md) | [External authorization](0002-external-authorization.md) |
| [0008 Local encrypted storage](https://github.com/ownrun/myctx/blob/780cad6ed609354cd53a17b04ce2c93eb73b94ac/docs/rfc/0008-local-encrypted-blob-store.md) | [Blob encryption](0003-blob-encryption.md) |
| [0009 Search quality](https://github.com/ownrun/myctx/blob/780cad6ed609354cd53a17b04ce2c93eb73b94ac/docs/rfc/0009-search-quality.md) | [Experiment](../research/search-quality.md) |
