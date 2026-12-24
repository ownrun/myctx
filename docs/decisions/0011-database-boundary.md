# Keep access rules in PostgreSQL, move the rest out

**Proposed**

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
- Secret values and their history are stored as readable JSON. A database backup
  contains them, wherever access is checked.

## 2. Decision

- **PostgreSQL decides who can read or change a record.** One set of rules covers
  the console, MCP and background jobs. Rust may check early to give a clearer
  error.
- **New logic goes in Rust.** A function with owner rights needs one of these
  reasons: a policy depends on it, it protects ownership or sharing, it writes
  the audit log, or it must see something the caller may not. A test keeps the
  list of allowed functions.
- **Existing functions are removed or lose owner rights** where they add no
  protection. Others move only when their feature changes anyway.
- **Rules cover every table with personal data**, including mail and Paperless
  sources, which rely on filters in Rust today.
- **Secret values are encrypted before they reach PostgreSQL**, with a key kept
  outside it, as connector passwords already are. Field names stay readable, so
  search and approvals keep working.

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
