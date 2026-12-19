# Sharing and access

<!-- contents -->
**Contents** &nbsp; [1. Share one note](#1-share-one-note) | [2. Spaces and circles](#2-spaces-and-circles) | [3. Permissions for agents](#3-permissions-for-agents) | [4. Files and secrets](#4-files-and-secrets) | [5. Links and visibility](#5-links-and-visibility) | [6. What new members can see](#6-what-new-members-can-see)
<!-- /contents -->

<a name="share-one-note"></a>

## 1. Share one note

Ask the recipient to sign in to the same server first. Check the note, attachments and any secret before sharing. Put anything that needs a smaller audience on a separate record.

Ask your agent to share the [CSV export note](using.md#save-a-note). Replace `alex` with the recipient's username.

> Give alex read-only access to "CSV export" in myctx.

Alex can now ask their own agent about the decision. Changes to the note appear on the next lookup. To try this with two fictional accounts, use the [local sharing demo](../examples/integrations/rauthy-external-as/README.md#share-the-note).

In the web console, open **Document actions and views > Access**. Under **People with access**, select the username, choose **read** and click **Add**. Check **Shared circles** for any other access.

<a name="1-spaces-and-circles"></a>
<a name="spaces-and-circles"></a>

## 2. Spaces and circles

Use a **circle** to give a group access to several records. Create one in **Settings > Circles**. A record lives in your personal space or in a circle. New records in a circle give its writers permission to edit them. You can also share a personal record with a circle.

<a name="2-two-independent-locks"></a>
<a name="two-locks"></a>

## 3. Permissions for agents

![Different assistants connect to one server. PostgreSQL checks each person's access and the permissions granted to their assistant.](assets/shared-context.svg)

PostgreSQL checks both the person's role on the record and the permissions (OAuth scopes) granted to the agent.

| Operation | Person | Client scope |
| --- | --- | --- |
| Search and read notes | `read` | `context:read` |
| Create or edit notes, links, metadata | `write` | `context:read` + `context:write` |
| Search files, open attachments | `read` | `vault:read` (plus `context:read` for parent titles) |
| Request one secret field | `read` | `vault:read` plus [user approval](#vault-access-and-attachments) |
| Upload files | `write` | `vault:read` + `vault:write` (plus `context:read` + `context:write` to archive or restore files via `manage_item`) |
| Manage shares, circles, move space | `owner` (or circle `owner`) | `context:read` + `sharing:write` (plus `context:write` for `move_space`) |

The web console uses the full permissions of the signed-in person. For example, Alex can open a floor plan attached to a shared note. An assistant with only `context:read` can read the directions but cannot open the floor plan.

Ask the assistant to run `orient` and show `effective_scopes`. A client with `vault:read` can download attachments across the records you can read. Denying a secret request leaves that file access in place.

<a name="3-record-roles-and-circle-roles"></a>
<a name="record-roles-and-circle-roles"></a>

### 3.1 Record and circle roles

Each role includes the permissions of the previous role.

- **Read** lets you see a note and its available history. Circle readers can see linked records.
- **Write** lets you edit a note. Circle writers can create records and edit records shared with the circle for writing.
- **Owners** can share, move, archive or restore a record. Circle owners manage membership, roles and settings.

A record's creator owns it. Linking a record to a circle requires owning it and holding `write` in the circle.

Circle owners can unlink records. A circle link grants at most `write` unless joint ownership applies.

<a name="4-joint-ownership"></a>
<a name="joint-ownership"></a>

### 3.2 Joint ownership

Owners cannot remove or demote each other. An owner can step down only if another owner remains.

With `auto_co_own` enabled, giving a circle write access can make its current owners direct co-owners of the record.

<details>
<summary>Example from the browser demo</summary>

![Household circle and direct per-record sharing.](assets/family.svg)

When Mom gives the Household circle write access to Home insurance, Dad becomes a direct co-owner because he owns the circle too.

![The Access panel for Home insurance lists both joint owners and shows the attached policy PDF.](assets/console.svg)

</details>

- Granted roles persist after unlinking, archiving the circle, or disabling the setting.
- Adding circle owners, changing settings or upgrading an existing link leaves prior ownership unchanged.

<a name="5-when-permissions-overlap"></a>
<a name="when-permissions-overlap"></a>

### 3.3 When permissions overlap

Each circle grants the **lower** of the membership role and the record link level. Across circles and direct grants, the **strongest** permission wins. Here Lee can edit the checklist because of a direct grant.

```mermaid
flowchart LR
    lee["Lee"] -->|Circle role: write| circle["Billing"]
    circle -->|Checklist link: read| inherited["Via Billing: read"]
    lee -->|Direct share| direct["Direct: write"]
    inherited --> result["Effective access: write"]
    direct --> result
```

To revoke fully, check both **People with access** and **Shared circles**.

Archiving a circle suspends access through it only. When a member leaves and no owner of a linked record remains in the circle, the database unlinks and, if needed, rehomes it.

<a name="6-vault-access-and-attachments"></a>
<a name="vault-access-and-attachments"></a>

## 4. Files and secrets

Files and secrets follow the parent record's permissions. Anyone who can read the record can reveal its current secret in the web console when `server.allow_secrets = true`. Use a separate record for a smaller audience. The console handles secret edits and historical reads.

An agent with `vault:read` can request one top-level key with `get_secret`. Open **Secret access > Agents** and select the agent, or follow the returned link. Check the client, record and field. An object or array includes all its nested values. Choose **Deny** to stop the request. After **Allow once**, have the agent retry with the same `id`, `key` and returned `request_id`. Each successful read is audited.

**Always allow** lets the same OAuth client read that field across chats, token renewals and server restarts. This includes every device where you use the same account and client ID. Later reads omit the original `request_id`. Each read still requires a valid token and access to the document. Revoking the grant, editing the secret or losing your last route to the document ends access. Sharing the document again requires a fresh approval. Revocation cannot erase an answer already delivered.

Open **Details** to check the client ID, provider and self-reported name. Two registrations with the same reported name get separate defaults, such as **Pi** and **Pi 2**. Linked sign-ins get separate entries even when they use the same client ID. The number cannot tell you which machine sent a request.

Under **Secret access > Agents**, select the agent and choose **Rename**. You can also rename it in the request's **Details**. Use a name you recognize, such as **Pi on laptop**. Choose **Rename** again to restore the default. Names are private to your account and stay with the registration after revocation. Renaming never changes access. Open **Inactive agents** and choose **Forget** to release a saved name when the agent has no requests or grants left. This keeps its audit history.

Open **Secret access** beside **Files** to review your grants. Search by document, space, field, agent or issuer and select **View access**.

- **Agents** shows which fields each app can read. Select an agent to review pending requests and see its documents and access. Check that each request matches the chat you started.
- **Shared secrets** shows the agents with access to each field. Select a field here or in the document's locked vault panel. Neither view reveals secret values.

Select **One read** or **Always** to open a grant. Expand **Details** to find other requests made with the same token when available. Agent, field and grant links are bookmarkable and show only your own access.

**Revoke** removes one grant. **Revoke all** removes all grants in the selected agent, field or token view. The confirmation includes grants hidden by search. Revocation stops persistent access across devices. It leaves pending requests and sign-ins unchanged.

If the app cannot be identified, only **Allow once** and **Deny** are available. A client may retain values already delivered. See [the approval design](decisions/0005-secret-read-approvals.md).

- MCP tools reject sharing or moving a `has_secret: true` record without `confirm_share_secret`.
- Filenames become titles on new private uploads; avoid sensitive names.
- `vault:read` without `context:read` reaches permitted attachments, not note bodies or parent titles.

<a name="7-links-and-visibility"></a>
<a name="links-and-visibility"></a>

## 5. Links and visibility

Typed links (`supersedes`, `part_of`, `evidence_for`) never widen access.

- **Reading** a link needs `read` on both records.
- **Changing** a link needs `write` on the source and `read` on the target.
- Link events leave versions unchanged and appear only in both records' visible histories. Archiving preserves links.

<a name="8-what-new-members-can-see"></a>
<a name="what-new-members-can-see"></a>

## 6. What new members can see

How far back a reader can see depends on how they got access.

- **Direct share:** history starts at the share; earlier drafts and old vault values stay hidden.
- **Circle share:** history starts when the record was linked, not when the member joined.
- **Multiple grants:** the earliest cutoff wins.

Removing a direct share blocks future reads only if the person has no other access. Check [overlapping permissions](#when-permissions-overlap) before relying on revocation. Anyone who already downloaded a copy can keep it. See [trust boundaries](architecture.md#trust-boundaries).
