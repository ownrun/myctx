# Keep access rules in PostgreSQL, move the rest out

**Accepted.** Built so far: the refusal of a missing assistant, the list of
allowed functions, the rules for sources and the encryption of secret values.
Since [decision 0019](0019-standalone-files.md#8-encryption-of-sensitive-texts), there are no secret fields:
the whole text of a sensitive record is encrypted, and a main key and a restore key open it

## 1. Context

PostgreSQL decides who can read or change a record
([decision 0001](0001-access-model.md)). Over time it also took on workflows,
quotas, links and sign-in. Many of its functions run with the rights of the
database owner. Each of those bypasses the access rules and has to be right on
its own.

Should the rules leave the database as well?

- Most queries rely on them and have no access filter of their own. With every
  policy replaced by one that allows everything, API tests leaked private
  documents, lists, links and approval requests to other users.
- They do not protect against someone who controls the server or its database
  password. The server tells PostgreSQL who the user is.
- Secret values and their history were stored as readable JSON. A database backup
  contained them, wherever access is checked.

## 2. Decision

- **PostgreSQL decides who can read or change a record.** One set of rules covers
  the console, MCP and background jobs.
- **Each kind of data has one place that decides access.** A check anywhere else
  may only refuse earlier, for example to give a clearer error. It never allows
  more.
- **A missing assistant is refused.** Each transaction says whether it acts for
  the console, an assistant or background work. PostgreSQL refuses an assistant
  without its ID. The console is known by its own scope, and background work by a
  label that only the server's workers set.
- **New logic goes in Rust.** A function with owner rights needs one of these
  reasons: a policy depends on it, it protects ownership or sharing, it writes
  the audit log, or it must see something the caller may not. A
  [test](../../crates/myctx-schema/sql/rules/01_access.tests/owner_functions.sql) keeps the list of allowed
  functions. It also names the ones that have no such reason yet.
- **Existing functions are removed or lose owner rights** where they add no
  protection. Others move only when their feature changes anyway.
- **Rules cover records and mail and Paperless sources.** Sessions, sign-ins,
  linked identities, invites, links and uploads in progress stay with the
  server, because it uses them before it knows the person or without one.
- **Secret values are encrypted before they reach PostgreSQL**, with a key kept
  outside it, as connector passwords already are. Field names stay readable, so
  search and approvals keep working.
  - The key grants no access. Rust decrypts only what PostgreSQL returned under
    its rules or for an approval.
  - Each value is bound to its document and field, so a copy elsewhere cannot be
    decrypted.
  - Saving keeps the encrypted text of unchanged fields as it was, so their
    approvals stay. PostgreSQL no longer compares it: a save names the fields
    that it changes ([decision 0016](0016-vault-entries-and-versions.md)).
  - PostgreSQL refuses a value that is not encrypted. An owner command of
    v0.1.10 converts existing values, and the upgrade to a later version stops
    while one remains. This leaves one way to store and read them.
  - Each value names its key, and the server does not start with a different
    one. Replacing the key is not possible yet.

## 3. Alternatives

- **Check access in Rust only.** Every query would need its own filter, and one
  mistake would show private records to others. It stops no additional threat.
- **One database per user or space.** Documents are shared directly and through
  several circles at once, and search crosses them.
- **A policy engine such as Cedar or OpenFGA.** It answers questions but does not
  stop a query that forgot to ask, and needs a second copy of the sharing data.
- **Keys per user, held only during a request.** Search, embeddings and mail import
  need to read the text on the server.

## 4. Consequences

- The database keeps a good part of its functions, mostly for ownership, the
  audit log and the rules themselves.
- Losing the key for secrets means losing the secrets. It must be backed up
  apart from the database. Older backups still contain readable values.
- Notes and extracted text stay readable in the database, so backups need
  encryption of their own.
- Reconsider if myctx has to run on a database without row-level security, or if
  users must not have to trust whoever runs the server.
