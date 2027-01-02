# Decisions

Why myctx is built as it is. [Contributing](../../CONTRIBUTING.md#propose-a-design) says how to propose a decision.

<a name="accepted-decisions"></a>

| Number | Decision | Status |
| --- | --- | --- |
| 0001 | [Enforce record access in PostgreSQL](0001-access-model.md) | Accepted |
| 0002 | [Delegate sign-in and token issuance](0002-external-authorization.md) | Accepted |
| 0003 | [Share application-level encryption across blob stores](0003-blob-encryption.md) | Accepted |
| 0004 | [Keep search and ranking in PostgreSQL](0004-search-architecture.md) | Accepted |
| 0005 | [Approve secret reads per client and field or file](0005-secret-read-approvals.md) | Replaced |
| 0006 | [Unified, permission-aware search](0006-search-execution.md) | Proposed |
| 0007 | [Keep server instances stateless](0007-stateless-server.md) | Accepted |
| 0008 | [Give each person their own document keys](0008-document-keys.md) | Accepted |
| 0009 | [Deliver large files as resumable downloads](0009-large-file-delivery.md) | Proposed |
| 0010 | [Set up the database once, then leave the administrator out](0010-database-setup.md) | Accepted |
| 0011 | [Keep access rules in PostgreSQL, move the rest out](0011-database-boundary.md) | Accepted |
| 0012 | [Ask before access to secrets grows](0012-permission-changes.md) | Accepted |
| 0013 | [Keep the current SQL in files, migrate only tables and data](0013-sql-layout.md) | Accepted |
| 0014 | [Decide by ID, not by a name someone typed](0014-ids-not-names.md) | Accepted |
| 0015 | [Store contents once, apart from the files](0015-shared-contents.md) | Accepted |
| 0016 | [Give files and secret fields one entry and exact versions](0016-vault-entries-and-versions.md) | Replaced |
| 0018 | [Lock in the database, and store files so that they need no lock](0018-locking.md) | Accepted |
| 0019 | [Keep documents and files in one table](0019-standalone-files.md) | Accepted |
| 0020 | [Let assistants do what the console does, and ask the person for what matters](0020-console-and-assistant-actions.md) | Accepted |
| 0021 | [Give each crate one question and one promise](0021-crate-layering.md) | Accepted |
| 0022 | [Let assistants work with connected accounts](0022-connected-accounts.md) | Accepted |
| 0023 | [Give assistants one search, and say what is slow](0023-tools-for-assistants.md) | Accepted |
| 0024 | [Keep the settings and secrets of the server in one file](0024-one-settings-file.md) | Accepted |
| 0025 | [Encrypt the config, and bring its key at each start](0025-key-from-outside.md) | Accepted |
| 0026 | [Separate database responsibilities and move clean-up into the worker](0026-clean-up-in-the-worker.md) | Accepted |
