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
| Search files, open attachments, read secrets | `read` | `vault:read` (plus `context:read` for parent titles) |
| Upload files, update secrets | `write` | `vault:read` + `vault:write` (plus `context:read` + `context:write` to archive or restore files via `manage_item`) |
| Manage shares, circles, move space | `owner` (or circle `owner`) | `context:read` + `sharing:write` (plus `context:write` for `move_space`) |

The web console uses the full permissions of the signed-in person.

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

Attachments and secrets follow the parent record's permissions plus the vault scopes [above](#two-locks); secrets also need `server.allow_secrets = true`.

- Every reader with vault access sees them; use a separate record for a smaller audience.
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

Sharing exposes the current record, not earlier private history.

- **Direct share:** history starts at the share; earlier drafts and old vault values stay hidden.
- **Circle share:** history starts when the record was linked, not when the member joined.
- **Multiple grants:** the earliest cutoff wins.

Revocation blocks future reads. Anyone who already downloaded a copy can keep it. See [trust boundaries](architecture.md#trust-boundaries).
