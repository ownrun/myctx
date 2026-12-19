# Approve secret reads per client and field or file

**Proposed**

> `home-agent` wants to read `wifi_password` from Home Wi-Fi.
>
> **Allow once** | **Always allow** | **Deny**

<!-- contents -->
**Contents** &nbsp; [1. Context](#1-context) | [2. Decision](#2-decision) | [3. Connection identity](#3-connection-identity) | [4. Approval flow](#4-approval-flow) | [5. Enforcement](#5-enforcement) | [6. Alternatives and release checks](#6-alternatives-and-release-checks)
<!-- /contents -->

## 1. Context

Before this change, enabling [secrets](../sharing.md#vault-access-and-attachments) let an existing PDF reader call
[`get_secret`](../../crates/myctx-mcp/src/tools/secrets.rs) for the entire secret on a readable record.
Separate records can distinguish people. They cannot separate two agents acting for the same person.

## 2. Decision

Use **Agents** for document limits, requests and grants by agent. Use **Secrets** to review requests and see which of your agents can read each approved field or file. A review link opens just the matching request.
Existing clients can keep their OAuth scopes. The [agent access guide](../sharing.md#agent-access) covers narrower permissions.

| Choice | Effect |
| --- | --- |
| Allow once | Consume the grant on one successful read, even if the response is lost. |
| Always allow | Permit this OAuth client on the same account to read this field until revocation, loss of document access or a change to this field. |
| Deny | Remove the request. The original retry is refused. |

Pending requests and one-time grants expire. Persistent grants have no expiry. Audit requests, decisions, revocations
and reads in the same transaction. Correlate events with an independent audit ID. Count request events for the prompt limit even after denial.
The snapshot number of the last change to a top-level key identifies its revision. Invalidate approvals and pending requests for changed or deleted keys. Retain the others and audit the full snapshot number read. Recreating a key or restoring its former value never revives an old grant. Removing the last direct or circle access path
retires outstanding requests and grants. Sharing the same record again requires a new decision. Revocation cannot recall delivered values.

## 3. Connection identity

A stateless MCP server cannot observe a client closing a tab. The [verified access token](../../crates/myctx-oauth/src/broker/oidc.rs)
identifies the current authorization. A MAC keyed by the deployment binds the request to that exact token,
user, issuer, subject and client. A [client ID alone](https://www.rfc-editor.org/rfc/rfc6749.html#section-2.2)
does not identify an installation. No operator-maintained list of clients is required.

PostgreSQL generates the binding key once. Replicas load the current key through the auth role for
vault-capable requests. A retry can reach any replica serving the same database. If the key
is unavailable, secret reads fail closed and other tools remain usable.
Keep the request deadline independent of the approval timestamp. A persistent grant outlives
the original retry deadline.

Show the MCP name from initialization as a friendly label. Keep the raw self-reported name, issuer and OAuth client ID under **Details**. Store bounded, short-lived hints in PostgreSQL so another replica can handle the request. Record the reported name on the request only for the token that supplied it. A renewed token for the same agent can reuse its display label. A later initialization can replace a generic fallback without changing a custom name. Assign a stable default at the first request for each user, issuer, subject and OAuth client. Number repeated names in request order. Keep a user-chosen name separately so the user can restore the default. Retain these preferences after revocation until the user forgets the inactive agent. A token without a client ID gets no persistent name. Never use names for authorization.

Bind persistent access to the acting user, issuer, subject, OAuth client, document, field and field revision. Accept the client ID from the verified access token's `client_id` or `azp`. Missing or conflicting identifiers permit only one-time approvals.

**Always allow** deliberately covers every sign-in for that account and client ID, including other devices. A new registration with another ID needs its own approval. Only a fresh read without a retry handle can reuse a grant after token renewal. Choosing **Always allow** closes redundant pending requests for the same agent, document, key and version. Their retry handles are refused. Keep token fingerprints out of the primary views. When multiple requests came from one token, link to that subset under **Details**. Revoking a persistent grant from any view stops its use on other devices.

## 4. Approval flow

1. Check that secrets are enabled, the assistant has ordinary note access or existing vault access, and the record is within both the user and agent limits.
   Return only the requested key on a matching grant.
2. Otherwise return the same pending response for present and absent keys. Issue an unguessable request ID
   and a separate Console link. Both have a short deadline independent of repeat access. Deduplicate retries and rate-limit prompts.
3. The same user reviews the request in the Console. Show the record, exact key and whether it includes
   nested values. Only an explicit, CSRF-protected submission can approve. A missing or changed key cannot
   be approved. Return the same refusal to the client as a denial.
4. Retry with the request ID and original record and key. Check the binding again. Opening the link or
   possessing the ID alone grants nothing.

### 4.1 Protected attachments

Use the same approval flow for one file ID on a readable document. The filename is visible to note readers. The ID distinguishes attachments with identical names and keeps file approvals independent of field names. File access at sign-in does not bypass approval. The console remains available to document readers.

On approval, return a short-lived, single-use download URL. The agent must keep it private. Anyone holding the URL can start the transfer while it is valid. A POST to the file gateway checks the original client binding, current document access, file and exact grant under lock. It audits the read and consumes a one-time grant before streaming the full file. A failed transfer can consume the grant. Changes to a protected attachment retire its approvals. Each replacement or restore inherits protection, has a new file ID and stays in the same attachment history. File links and approvals refer to one exact revision.

## 5. Enforcement

Extend [the transaction context](../../crates/myctx-core/src/db.rs) with the verified identity and binding
from authentication. Ignore client-supplied identity fields. Require `console:full` through restrictive
[PostgreSQL policies](0001-access-model.md) for direct reads of current and historical secrets, secret writes
and approval decisions. MCP may request access but cannot mint grants.

Inside `with_user_tx`, use a narrow [security definer function](https://www.postgresql.org/docs/18/sql-createfunction.html#SQL-CREATEFUNCTION-SECURITY)
with a trusted search path and no public execution. Recheck enabled user, scope, live record access,
version visibility, identity, key, expiry and grant under lock. Return only the approved key. Consume
one-time access and audit every read atomically. Release the value only after commit. Keep values,
tokens, request IDs and links out of logs. Exclude token bindings and values from lifecycle events.

## 6. Alternatives and release checks

Separate OAuth scopes cannot express "this key once". Console-only reads prevent automation.
Existing clients must request one key or file ID. Retire whole-secret MCP reads, historical reads and MCP writes
in the same release. Keep those operations in the Console. File access and record sharing stay unchanged.

- Verify in SQL that vault scopes alone cannot read raw values or history, write secrets or grant approval.
- Race two retries. Exactly one may consume a one-time grant. An audit failure must roll back consumption.
- Test all choices, token refresh, identity mismatches, unknown keys, expiry, revocation, lost record access
  and a secret edited between approval and retry. Verify that a sibling key stays private.
