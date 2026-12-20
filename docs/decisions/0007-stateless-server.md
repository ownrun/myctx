# Keep server instances stateless

**Proposed**

<!-- contents -->
**Contents** &nbsp; [1. Context](#1-context) | [2. Decision](#2-decision) | [3. Alternatives considered](#3-alternatives-considered) | [4. Consequences](#4-consequences)
<!-- /contents -->

## 1. Context

An agent asks server A for an upload link. The browser sends the file
to server B. Today the upload fails because only A knows the link.
A restart also clears retry counts, link issuance history and setup drafts.
The [MCP transport](../../server/myctx-mcp/src/lib.rs) already runs
without server sessions.

## 2. Decision

**Any healthy server can handle the next request, even if the first
server shuts down.** All servers use the same configuration, keys,
PostgreSQL database and blob storage.

```mermaid
flowchart TB
    accTitle: One upload link, two servers
    accDescr: An agent requests a link from server A. A records it in PostgreSQL. A browser uses the link on server B. B checks the link and permissions in the same database and writes the file to blob storage.
    Agent["MCP agent"] -->|1. Request a link| A["Server A"]
    Browser["Browser"] -->|2. Use the link| B["Server B"]
    A -->|Record link| PG[("PostgreSQL")]
    B -->|Check link and access| PG
    B -->|Write file| Store[("Blob storage")]
```

### 2.1 What moves to PostgreSQL?

- **File links.** Keep download activations, approval references, upload
  claims and retry counts with the link.
- **Limits.** Count issued and active links across all servers.
- **Connector setup.** Let the owner redeem a draft once on any server.

<details>
<summary>Records, service ownership, limits and cleanup</summary>

File services own issuing, activating, claiming and redeeming file links.
Source services own setup drafts and cursor updates. HTTP and MCP call
these operations without managing locks or retry counters. Keep database
access out of the standalone blob engine.

Use separate short-lived records for file links, issuance history and
drafts. Index by digest for lookup, owner and issue time for budgets, and
expiry for cleanup. Keep the durable audit independent of pruning. Apply
document and vault permissions inside the existing user transaction.

| State held by the issuing process | Durable replacement |
| --- | --- |
| [Download links](../../server/myctx-files/src/capability.rs) | Store the token digest, file, caller, agent, original scopes, issue time and expiry. The latest activation replaces the browser nonce digest. Check the current cookie and access on every read, including ranges. |
| [Approved file links](../../server/myctx-mcp/src/tools/secrets.rs) | Keep the approval reference and original verified client binding. The browser presents a bearer link. Its POST does not prove client identity. |
| [Upload reservations](../../server/myctx-files/src/capability.rs) | Persist the caller, target document and replacement, description, audit reason, retry count, claim and expiry. Apply the same rules to forms, raw uploads and multipart initialization. |
| [Issuance windows and capacity](../../server/myctx-files/src/capability.rs) | Serialize issuance per owner in a short transaction. Keep timestamped issuance records through the rate window even after redemption, eviction or expiry. Count active links across replicas. |
| [Connector setup drafts](../../server/myctx-sources/src/draft.rs) | Store non-secret fields, owner, digest and expiry. Delete and return the draft in one owner-checked statement. A wrong account cannot consume it. |

Use database time for expiry and limits. Lock the owner first and check
their budget. Then take a transaction-scoped lock for the shared capacity
limit, count live entries and insert before releasing it. At capacity a
new download or draft may replace the owner's oldest entry of the same
kind. Reject other requests. Never evict an upload or another owner's work.

Store only digests of link tokens and activation cookies. Keep credentials
and file bytes out of these records. Expose narrow operations to the
application role. At redemption, intersect the original scopes with live
[database permissions](0001-access-model.md) and check revocation.
If PostgreSQL is unavailable, return HTTP 503 so the caller can retry.
Never report an expired link or fall back to local state on an outage. Prune in
bounded batches from the [existing cleanup loop](../../server/myctx/src/main.rs).
Expiry must work even when cleanup stops.

</details>

### 2.2 When is a link spent?

The middle step spends the link in one PostgreSQL transaction.
A failed secret download after that point needs a fresh link. A multipart
upload can continue using its existing session.

```mermaid
flowchart LR
    accTitle: When each single-use link is spent
    accDescr: For a secret download the link is spent before streaming. For a single upload it is spent when the file is published. For multipart uploads it is spent when the session opens.
    D["Secret download"] --> DC[["Use grant and log read"]] --> DS["Stream file"]
    U["Single upload"] --> UC[["Publish staged file"]] --> US["Return file ID"]
    M["Multipart upload"] --> MC[["Open upload session"]] --> MS["Send parts"]
```

<details>
<summary>Transaction boundaries, retries and interrupted transfers</summary>

**Secret download.** Acquire a local transfer slot before spending anything.
Revalidate the [approval](0005-secret-read-approvals.md) and original binding,
consume the link, apply any single-read grant and record the read audit in
one transaction. Stream only after commit. A broken stream then requires a
fresh link. A persistent grant retains its own lifetime.

**Single upload.** Claim the link with an attempt ID and deadline. Stage each
attempt under a unique object key without holding a database connection.
Renew the lease on progress. Release only the matching claim on a definite
failure. Count confirmed client errors against the retry budget. An abandoned
lease expires without charging a restart as an attempt. Verify the live claim
and permissions, publish the file and consume the link in one transaction.

**Multipart upload.** Consume the link when the [durable session](../../server/myctx-files/src/multipart/session.rs)
opens. After a lost response, look up the session by the link digest.
If the session is open and the file declaration matches, return its ID.
Otherwise report a conflict. Never start a second session. Later parts
use the session's existing lease. Verify the recorded part identifiers
against storage at completion. If a delayed write changed a part, fail the
completion and reconcile it.

For uncertain commits, inspect the durable outcome before retrying. A late
worker cannot release a newer claim or publish. Clean up abandoned staged
bytes separately. A database rollback cannot undo an object-store write.

</details>

### 2.3 How does indexing recover?

[Embedding jobs](0006-search-execution.md#25-when-changes-become-searchable)
survive in PostgreSQL. A local wakeup just shortens the wait for the next
poll. A lease gives one worker a limited time to finish a job.

```mermaid
sequenceDiagram
    accTitle: Another worker recovers an abandoned embedding job
    accDescr: A queues a job. B claims it and stops. Once the lease expires, C can poll PostgreSQL, claim the job and publish current vectors. B can no longer finish the job.
    participant B as Worker B
    participant DB as PostgreSQL
    participant C as Worker C
    Note over DB: Server A saves an edit<br/>and queues the job
    B->>DB: Claim job
    DB-->>B: Grant lease
    Note over B: Worker stops
    Note over DB: Lease expires
    C->>DB: Poll and claim job
    DB-->>C: Grant new lease
    C->>DB: Save vectors and finish
```

After C takes over, B's old claim cannot publish vectors or clear the job.

[PDF extraction](../../server/myctx/src/pdf.rs) uses periodic scans for
files missing current text. A later scan recovers missed work. Recheck
the file revision before publishing so repeated scans are safe.

### 2.4 Can a cache change search results?

An IMAP search can include extra messages if the same server handled an
earlier unfiltered request. Build each thread from the current query so
the same search works on a fresh server.

<details>
<summary>Search results, feed caches and mailbox synchronization</summary>

| Current dependency | Required change |
| --- | --- |
| [IMAP search](../../server/myctx-sources/src/sync/feed.rs) can add thread members from a previous unfiltered request. | Build filtered groups from the same bounded query on cold and warm servers. Remove the sibling cache and its merge step. This may show fewer unrelated messages. |
| [Feed summaries](../../server/myctx-sources/src/sync/cache.rs) are invalidated only on the replica that sees the change. | Read the current source selection and configuration revisions on each request. Include them and the owner in the cache key. Bypass the cache if a revision is unavailable. Keep import and dismissal checks live. |
| [Source sync](../../server/myctx-sources/src/sync/scheduler.rs) can outlive its advisory lock connection. | Check the source revision in the same transaction as the write. Advance a folder cursor only if the previous mailbox generation and UID still match. Reject stale inserts after a reset. Stop on conflict. Existing external-key uniqueness prevents duplicate active documents. |

</details>

### 2.5 What can stay local?

An `Arc` can share a pool or client. A mutex can limit work inside one
process. To check whether state belongs in PostgreSQL, imagine a restart
between requests. Would it change what the caller can do or lose pending
work? If so, store that state in PostgreSQL.

<details>
<summary>Existing storage, local resources and background work</summary>

| Resource | Why it can stay |
| --- | --- |
| Sign-in transactions, web sessions, logout replay records, grants, audit, source schedules and cursors | Already in PostgreSQL. Keep the existing authorities. |
| [OIDC metadata and public keys](../../server/myctx-oauth/src/broker/oidc.rs) | Refresh locally with bounded lifetimes. A cold start reloads public data. Continue verifying each token. |
| [Upload locks](../../server/myctx-files/src/multipart/upload.rs) and [sync locks](../../server/myctx-sources/src/sync/locks.rs) | Local guards reject redundant work early. Database claims or advisory locks coordinate processes. Local guards cannot be required for correctness. |
| [Multipart cleanup](../../server/myctx-files/src/multipart/sweeper.rs) and [auth pruning](../../server/myctx-oauth/src/broker/session.rs) | Each replica may schedule cleanup. Coordinate destructive operations in PostgreSQL and tolerate repeated cleanup. |
| Pools, HTTP clients, stream buffers, transfer slots and inference limits | Recreate on restart. Each process protects its own resources. |
| [S3 conditional write support](../../server/myctx-blobs/src/s3_store.rs) | A replica can rediscover provider capabilities on its first write. Every staging attempt still needs its own object key. |
| [Blob storage](../operations/storage.md) and [maintenance locks](../../server/myctx-blobs/src/safe_fs/locks.rs) | Use shared S3 across hosts. Local stores require a common persistent root and operating-system locks on one host. Never put local encrypted stores on a network share. |

</details>

## 3. Alternatives considered

Sticky sessions lose continuity on restart. A second shared store adds
another recovery path and cannot participate in the file publication
transaction. Persisting every cache fill would add database work to requests
that can safely reload provider metadata or public keys.

## 4. Consequences

Database operations add latency and require bounded retention. Existing
in-memory links and drafts cannot survive a restart. Drain old instances
or ask users to request fresh links during the transition.

### 4.1 Acceptance tests

Use independent servers sharing PostgreSQL and blob storage. Route
consecutive requests to different servers and restart the issuer.
For indexing, use a separate worker to recover the abandoned job.

<details>
<summary>Recovery and concurrency test cases</summary>

| Exercise | Required result |
| --- | --- |
| Activate a download twice and use range requests on both servers | Only the current cookie works. A disabled user or revoked grant stops working on both. |
| Race approved download POSTs, then drop the winning stream | One redemption and one read audit. A fresh link is needed after the failure. |
| Race form and raw uploads, kill a worker, resume after expiry | At most one publication. A late attempt cannot commit, release the successor or change published bytes. |
| Lose the multipart initialization response and retry elsewhere | One durable session. The same link recovers its ID. Parts continue on either server. A changed declaration conflicts. |
| Redeem a draft as a different owner, then race the owner on both servers | No consumption by the wrong owner. Exactly one successful owner response. |
| Mint up to the limit, redeem, prune, restart both servers and mint again | The budget holds through the rolling window. Two owners racing for the last slot cannot exceed capacity or evict each other's work. |
| Disconnect PostgreSQL during a claim | A service error, no local fallback and no duplicate effect after recovery. |
| Change a source on A and search on B with a warm cache | Obsolete headers are absent. Thread membership for unchanged inputs matches a cold server. |
| Drop the sync lock connection, reset the mailbox and let the old worker finish | No duplicate active import or stale cursor update. |
| Save on A, disconnect B after it claims the embedding job and start C without a wakeup | C waits for lease expiry, indexes the current revision and clears the job. A late completion from B has no effect. |
| Lose a PDF extraction wakeup and run competing scans | A later scan finds the file. Only current results are visible. |

</details>
