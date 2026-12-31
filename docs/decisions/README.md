# Decisions

Each page says what we decided, why, and what else we looked at. How myctx works today is in [architecture](../architecture.md) and
[permissions](../permissions.md). How to propose a decision is in [contributing](../../CONTRIBUTING.md#propose-a-design).

<a name="accepted-decisions"></a>

## 1. Accepted decisions

The top of each page says what is built and what a later decision changed.

| Topic | Decision |
| --- | --- |
| **Access** | [0001 Enforce record access in PostgreSQL](0001-access-model.md) |
| | [0011 Keep access rules in PostgreSQL, move the rest out](0011-database-boundary.md) |
| | [0012 Ask before access to secrets grows](0012-permission-changes.md) |
| | [0014 Decide by ID, not by a name someone typed](0014-ids-not-names.md) |
| **Sign-in** | [0002 Delegate sign-in and token issuance](0002-external-authorization.md) |
| **Assistants** | [0020 Let assistants do what the console does, and ask the person for what matters](0020-console-and-assistant-actions.md) |
| | [0022 Let assistants work with connected accounts](0022-connected-accounts.md) |
| **Documents and files** | [0008 Give each person their own document keys](0008-document-keys.md) |
| | [0015 Store contents once, apart from the files](0015-shared-contents.md) |
| | [0019 Keep documents and files in one table](0019-standalone-files.md) |
| **Search** | [0004 Keep search and ranking in PostgreSQL](0004-search-architecture.md) |
| **Database** | [0010 Set up the database once, then leave the administrator out](0010-database-setup.md) |
| | [0013 Keep the current SQL in files, migrate only tables and data](0013-sql-layout.md) |
| | [0018 Lock in the database, and store files so that they need no lock](0018-locking.md) |
| **Server and code** | [0003 Share application-level encryption across blob stores](0003-blob-encryption.md) |
| | [0007 Keep server instances stateless](0007-stateless-server.md) |
| | [0021 Give each crate one question and one promise](0021-crate-layering.md) |

## 2. Proposed decisions

These are not decided yet:

- [0006 Unified, permission-aware search](0006-search-execution.md)
- [0009 Deliver large files as resumable downloads](0009-large-file-delivery.md)

## 3. Replaced decisions

Decision [0019](0019-standalone-files.md) replaced both:

- [0005 Approve secret reads per client and field or file](0005-secret-read-approvals.md)
- [0016 Give files and secret fields one entry and exact versions](0016-vault-entries-and-versions.md)
