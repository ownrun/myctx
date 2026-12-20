# Keep server instances stateless

**Proposed**

## 1. Context

An agent creates an upload link through one server. A browser opens it through
another. Restarting either server should leave the link usable until it expires
or is consumed. Today, file links, link issuance counters and connector setup
drafts live in the issuing process. Losing that process loses the workflow.

## 2. Decision

PostgreSQL owns the application state needed to continue a workflow across
requests. Any instance with the same configuration, keys and access to the
same database and blob stores can handle the next request. This applies to
the console, MCP, file links and background work.

- Store token digests and expiry times. Bind each operation to its intended
  user and scope. Preserve [database access checks](0001-access-model.md)
  and [approval semantics](0005-secret-read-approvals.md) at use time.
- Apply issuance limits across replicas. Claim single-use actions atomically.
  Bind upload completion to the current claim in the same transaction as
  publication. A cancelled request or expired worker must never undo a
  committed result. Recover abandoned claims without relying on a destructor.
- Keep file bytes in the configured [blob storage](0003-blob-encryption.md).
  Replicas need access to those bytes. Separate local disks are insufficient.
- Keep connection pools, per-process resource limits and disposable caches
  local. A cold cache must be safe. A cached answer cannot replace a required
  live permission check. Local locks may reduce duplicate work only if the
  database still enforces correctness across instances.

A Rust reference count describes ownership inside a process. Share a resource
when independent tasks need it and borrow it for the duration of an operation.

## 3. Alternatives considered

Sticky sessions lose continuity on restart. A second shared store adds
another recovery path and cannot participate in the file publication
transaction. Persisting every cache fill would add database work to requests
that can safely reload provider metadata or public keys.

## 4. Consequences

Database operations add latency and require bounded retention. A database
failure must be distinguishable from a missing or expired link. Previously
issued in-memory links cannot be carried through a restart. Drain old
instances or ask users to request fresh links during the transition.

Test with independently constructed servers sharing only external services.
Issue on one, redeem on another, race two consumers, and restart between
steps. Verify that the issue budget survives a restart, abandoned work can
be retried, and a late writer cannot publish twice. A dropped stream may
need a client retry. Statelessness does not make an active TCP connection
transferable.
