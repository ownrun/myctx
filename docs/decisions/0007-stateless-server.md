# Keep server instances stateless

**Accepted.** Since [decision 0019](0019-standalone-files.md), a "secret" file is a sensitive one. An approval
lasts for some time instead of one read. A download uses up neither the approval nor the link, so it
can be repeated until the link ends.

## 1. Context

Previously, only server A could recognize an upload link it issued.
Restarting A cleared links, retry counts, issuance history and setup
drafts. The [MCP transport](../../server/myctx-mcp/src/lib.rs) already
ran without server sessions.

## 2. Decision

Any healthy server can handle the next request, even if
the first server shuts down. All servers use the same configuration,
keys, PostgreSQL database and blob storage.

```mermaid
flowchart TB
    accTitle: One upload link, two servers
    accDescr: An agent requests a link from server A. A records it in PostgreSQL, returns the link and stops. The agent gives the link to the browser, which uploads to B. B checks the link and permissions in the same database and writes the file to blob storage.
    Agent["1. Agent requests link"] --> A["Server A<br/>Returns link, then stops"]
    Browser["2. Browser uses link"] --> B["Server B<br/>Handles upload"]
    A -->|Record link| PG[("PostgreSQL")]
    B -->|Check link and access| PG
    B -->|Write file| Store[("Blob storage")]
```

### 2.1 What moves to PostgreSQL?

- **File links.** Keep download tokens, approval references, upload
  claims and retry counts with the link.
- **Limits.** Count issued and active links across all servers.
- **Connector setup.** Let the owner redeem a draft once on any server.

If PostgreSQL is unavailable, return HTTP 503. The caller can retry.

<details>
<summary>Records, service ownership, limits and cleanup</summary>

File services own issuing, claiming and redeeming file links.
Source services own setup drafts and cursor updates. HTTP and MCP call
these operations without managing locks or retry counters. Keep database
access out of the standalone blob engine.

Use separate short-lived records for file links, issuance history and
drafts. Index by digest for lookup, owner and issue time for budgets, and
expiry for cleanup. Keep the durable audit independent of pruning. Apply
document and vault permissions inside the existing user transaction.

| State held by the issuing process | Durable replacement |
| --- | --- |
| [Download links](../../server/myctx-transfers/src/capability.rs) | Store the token digest, file, caller, agent, original scopes, issue time and expiry. Check the token header and access on every read, including ranges. |
| Approved file links | Store the approval ID and the verified agent identity and connection binding captured when MCP issued the link. |
| [Upload reservations](../../server/myctx-transfers/src/capability.rs) | Persist the caller, target document and replacement, description, audit reason, retry count, claim and expiry. Apply the same rules to forms, raw uploads and multipart initialization. |
| [Issuance windows and capacity](../../server/myctx-transfers/src/capability.rs) | Serialize issuance per owner in a short transaction. Keep timestamped issuance records through the rate window even after redemption, eviction or expiry. Count active links across replicas. |
| [Connector setup drafts](../../crates/myctx-database/src/connected_accounts/drafts.rs) | Store non-secret fields, owner, digest and expiry. Delete and return the draft in one owner-checked statement. A wrong account cannot consume it. |

Use database time for expiry and limits. Lock the owner first and check
their budget. Then take a transaction-scoped lock for the shared capacity
limit, count live entries and insert before releasing it. At the shared
limit, reject new upload links. A new download link or setup draft can
replace the same owner's oldest entry of its own kind. If there is no
such entry, reject issuance. Never evict another owner's work.

Store only digests of link tokens. Keep credentials
and file bytes out of these records. Expose narrow operations to the
application role. At redemption, intersect the original scopes with live
[database permissions](0001-access-model.md) and check revocation.
Never treat an outage as link expiry or use local state as a fallback.
Use the [existing cleanup loop](../../server/myctx-server/src/run.rs) to prune
expired rows in bounded batches.
Expiry must work even when cleanup stops.

</details>

### 2.2 Which links can I reuse?

Programs can repeat an ordinary download until its token expires, while access
lasts. They send the token
[in a header](0009-large-file-delivery.md#221-outside-the-browser). A person's
file link holds no token. It opens with their sign-in.

The steps with a double border consume the link in the
same transaction as the action shown.

```mermaid
flowchart LR
    accTitle: Reusing a link after an interruption
    accDescr: Ordinary downloads allow repeat reads. Secret downloads spend the link before streaming. A single upload can retry before publication within its limits. Multipart retries resume the same session.
    O["Ordinary download"] --> OC["Check token header and access"] --> Read["Repeat until expiry"]
    D["Secret download"] --> DC[["Apply approval, log read"]] --> DS["Stream fails?<br/>Get a new link"]
    U["Single upload"] --> ST["Stage file"]
    ST -->|Success| UC[["Publish file"]]
    ST -->|Failure| UR["Retry within limits"]
    M["Multipart upload"] --> MC[["Open upload session"]] --> MS["Resume same session"]
```

**Single upload.** Start before the link expires. A transfer making
progress can finish after expiry. If staging fails, retry while the link is valid and
attempts remain. After a lost response, the server checks whether the
file was already published before accepting a retry.

**Secret download.** Anyone holding the link can present it. PostgreSQL
checks the saved agent identity against the approval. The browser
does not authenticate as the agent.

<details>
<summary>Transaction boundaries, retries and interrupted transfers</summary>

**Secret download.** Reserve a local transfer slot first. Check current
file access, the original connection's expiry and the exact
[approval](0005-secret-read-approvals.md) for this user, agent and file.
A one-time approval must also match the original connection binding.
In the same transaction, spend the link, consume any one-time approval
and log the read. Stream only after commit. A failed stream requires a
new link. A persistent approval keeps its own lifetime.

**Single upload.** Claim the link with an attempt ID and deadline. Stage each
attempt under a unique object key without holding a database connection.
Renew the lease on progress. Release only the matching claim on a definite
failure. Count confirmed client errors against the retry budget. An abandoned
lease expires without charging a restart as an attempt. Verify the live claim
and permissions, publish the file and consume the link in one transaction.

**Multipart upload.** Consume the link when the [durable session](../../server/myctx-transfers/src/multipart/session.rs)
opens. After a lost response, look up the session by the link digest.
Return the open session's ID for a matching file declaration. A changed
declaration conflicts. If opening rolled back, release the link and queue
the storage upload for cleanup. Never start a second session for a link
that already opened one. Later parts
use the session's existing lease. Verify the recorded part identifiers
against storage at completion. If a delayed write changed a part, fail the
completion and reconcile it.

For uncertain commits, inspect the durable outcome before retrying. A late
worker cannot release a newer claim or publish. Clean up abandoned staged
bytes separately. A database rollback cannot undo an object-store write.

</details>

### 2.3 How does indexing recover?

The server handles requests only. `myctx worker` runs all
[background jobs](../operations.md#background-jobs), so indexing takes
no memory or connections from requests, and each can restart alone. A small installation can run both in one
process, but has to ask for it with `serve --with-worker`.

**All work that a request leaves for later is a row in PostgreSQL:** the
[jobs for vectors and for the text of files](0006-search-execution.md#25-when-changes-become-searchable),
and the time of the next sync of a connected account. A worker that has nothing to do looks for due
rows every two seconds, or as often as `poll_interval` in `[worker]` says. Nothing in memory tells it to look, so it
makes no difference whether the worker runs in the same process as the server. A lease reserves a job for one worker,
and a [claim](0018-locking.md#22-slow-work) reserves a connected account for one sync.

The clean-up of expired sessions, links and uploads has no jobs. It runs on a timer, because nothing
waits for it and the expired rows are the list of its work.

```mermaid
sequenceDiagram
    accTitle: Another worker recovers an abandoned embedding job
    accDescr: B stalls while encoding. C claims the expired job. PostgreSQL rejects B's old claim and ignores its late completion. C locks the job, saves the vectors and then finishes the job.
    participant B as Worker B
    participant DB as PostgreSQL
    participant C as Worker C
    Note over DB: Server A saves an edit<br/>and queues the job
    B->>DB: Claim job
    DB-->>B: Grant lease
    Note over B: Worker stalls
    Note over DB: Lease expires
    C->>DB: Poll and claim job
    DB-->>C: Grant new lease
    B->>DB: Try to lock job with old claim
    DB-->>B: Reject publication
    B->>DB: Finish with old claim
    DB-->>B: Ignore late completion
    C->>DB: Lock job with current claim
    DB-->>C: Claim valid
    C->>DB: Save vectors and commit
    C->>DB: Finish with current claim
```

The [indexer](../../server/myctx-search/src/embeddings/index.rs) holds no
database locks while the encoder runs. It encodes a long text in
[steps that end well within a lease](0006-search-execution.md#25-when-changes-become-searchable)
and saves each one, so the next claim goes on from there. Before saving
vectors, it rechecks the source and the writer's access. PostgreSQL
then locks the job and verifies that the lease is still live for that
writer, record and model. An expired or replaced claim fails even if
the source is unchanged.

The lock prevents another worker from claiming the job until the write
commits or rolls back. If the worker crashes before acknowledging the
job, the next worker can reuse any committed vectors after the lease
expires. During a rolling upgrade, this guarantee applies to all writes
once every indexer runs the new claim check.

[Text extraction](../../server/myctx-search/src/text.rs) protects two things:

- **The pages.** It checks the version of the file and the access again when it saves them.
- **The job.** Each claim has a ticket, and only with it can a worker finish the job or try again later. A new version or a
  new claim takes the ticket away. So a worker that ends late cannot delete the job of a newer version.

### 2.4 What changes for email search and sync?

Previously, past IMAP requests could change which messages appeared in a
thread. Cached headers could outlive a source removed on another server.

For the same inputs, return the same threads with or
without a cache. Check the selected sources and their configuration
before reusing headers. Reject stale sync updates after a mailbox reset.

<details>
<summary>Search results, feed caches and mailbox synchronization</summary>

| Previous dependency | Decision |
| --- | --- |
| [IMAP search](../../server/myctx-connector-host/src/sync/feed.rs) can add thread members from a previous unfiltered request. | Build filtered groups from the same bounded query on cold and warm servers. Remove the sibling cache and its merge step. This may show fewer unrelated messages. |
| [Feed summaries](../../server/myctx-connector-host/src/sync/cache.rs) are invalidated only on the replica that sees the change. | Read the current source selection and configuration revisions on each request. Include them and the owner in the cache key. Bypass the cache if a revision is unavailable. Keep import and dismissal checks live. |
| [Source sync](../../server/myctx-connector-host/src/sync/scheduler.rs) can outlive its claim. | Load the source after claiming it. Check the source revision in the same transaction as the write. Advance a folder cursor only if the previous mailbox generation and UID still match. Reject stale inserts after a reset. Stop on conflict. Existing external-key uniqueness prevents duplicate active documents. |

</details>

### 2.5 What can stay local?

A server can recreate pools, clients and locks. An `Arc` can share a
pool within a process. If a restart changes permissions or loses pending
work, the decision belongs in PostgreSQL.

<details>
<summary>Existing storage, local resources and background work</summary>

| Resource | Why it can stay |
| --- | --- |
| Sign-in transactions, web sessions, logout replay records, grants, audit, source schedules and cursors | Already in PostgreSQL. Keep the existing authorities. |
| [OIDC metadata and public keys](../../server/myctx-identity/src/broker/oidc.rs) | Refresh locally with bounded lifetimes. A cold start reloads public data. Continue verifying each token. |
| [Upload locks](../../server/myctx-transfers/src/multipart/part.rs) | Local guards reject redundant work early. Database claims or advisory locks coordinate processes. Local guards cannot be required for correctness. |
| [Multipart cleanup](../../server/myctx-transfers/src/multipart/sweeper.rs) and [auth pruning](../../server/myctx-identity/src/broker/session.rs) | Each worker may schedule cleanup. Coordinate destructive operations in PostgreSQL and tolerate repeated cleanup. |
| Pools, HTTP clients, stream buffers, transfer slots and inference limits | Recreate on restart. Each process protects its own resources. |
| [Blob storage](../operations/storage.md) | Use shared S3 across hosts. Local stores require a common persistent root on one host. Never put local encrypted stores on a network share. |

</details>

## 3. Alternatives considered

Sticky sessions fail on restart. A separate store such as Redis cannot
join the file publication transaction. Persisting every cache adds work
for data the server can reload, such as public keys.

For the [work of the worker](#23-how-does-indexing-recover):

- **A signal in memory after each save.** We had this. It reached only a worker in the same process, so a
  separate worker still waited for its next look, up to 30 seconds. Every service that saves
  something had to remember to send it.
- **`LISTEN` and `NOTIFY` of PostgreSQL** would also reach a separate worker. But each worker needs a connection that it never gives
  back, a message is lost while that connection is down, and so the regular look has to stay as well. It would only save
  the wait until the next look, which is cheap: with 2,000 mailboxes and nothing to do, a look into all three queues
  took less than a millisecond.
- **Search all files of each person for missing texts,** without jobs. We had this. It costs more with every
  file, so it cannot run every two seconds, and the worker had to remember in memory which files it could not read.
- **One table for all kinds of jobs.** The jobs for vectors belong to a model and a record, those for texts only
  to a record. Retries and claims differ too. One table would need columns that only one kind uses.

## 4. Consequences

Database operations add latency and require bounded retention. Existing
in-memory links and drafts cannot survive a restart. Drain old instances
or ask users to request fresh links during the transition.

### 4.1 Acceptance tests

Route requests to different servers sharing PostgreSQL and blob storage.
Restart the issuer and test recovery on another worker.

<details>
<summary>Recovery and concurrency test cases</summary>

| Exercise | Required result |
| --- | --- |
| Use one download token for range requests on both servers | Both serve it. A disabled user or revoked grant stops working on both. |
| Revoke the saved agent's approval after issuing a secret file link | The browser cannot redeem that link. No secret read is recorded. |
| Race approved download POSTs, then drop the winning stream | One redemption and one read audit. A fresh link is needed after the failure. |
| Interrupt a single upload before publication, then lose the response to a successful retry | The first attempt can be retried within limits. Checking the committed result prevents a second publication. |
| Race form and raw uploads, kill a worker, resume after expiry | At most one publication. A late attempt cannot commit, release the successor or change published bytes. |
| Lose the multipart initialization response and retry elsewhere | One durable session. The same link recovers its ID. Parts continue on either server. A changed declaration conflicts. |
| Redeem a draft as a different owner, then race the owner on both servers | No consumption by the wrong owner. Exactly one successful owner response. |
| Mint up to the limit, redeem, prune, restart both servers and mint again | The budget holds through the rolling window. Two owners racing for the last slot cannot exceed capacity or evict each other's work. |
| Disconnect PostgreSQL during a claim | A service error, no local fallback and no duplicate effect after recovery. |
| Change a source on A and search on B with a warm cache | Obsolete headers are absent. Thread membership for unchanged inputs matches a cold server. |
| Let the claim of a sync run out, reset the mailbox and let the old worker finish | No duplicate active import or stale cursor update. |
| Save on A, disconnect B after it claims the embedding job and start C | C waits for lease expiry, indexes the current revision and clears the job. B cannot clear C's job or publish vectors, even for an unchanged document. |
| Stop a worker while it reads the text of a file, and replace the file before another one takes the job | The other worker reads the new contents. Nothing saves the old text. |
| Read version 1 on A, save version 2, then let A finish | The job of version 2 stays, and the next claim reads version 2. |

</details>
