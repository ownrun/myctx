# Sharing and access

[Documentation map](README.md) | [Using myctx](using.md) | [Architecture](architecture.md#from-sign-in-to-a-database-transaction)

Enforced by PostgreSQL row-level security on every request ([internals](architecture.md#from-sign-in-to-a-database-transaction)). Examples use demo accounts **Mom**, **Dad**, **Lee**, and **Harvey**.

<!-- contents -->
**Contents** &nbsp; [1. Spaces and circles](#1-spaces-and-circles) | [2. Two independent locks](#2-two-independent-locks) | [3. Record roles and circle roles](#3-record-roles-and-circle-roles) | [4. Joint ownership](#4-joint-ownership) | [5. When permissions overlap](#5-when-permissions-overlap) | [6. Vault access and attachments](#6-vault-access-and-attachments) | [7. Links and visibility](#7-links-and-visibility) | [8. What new members can see](#8-what-new-members-can-see)
<!-- /contents -->

<a name="spaces-and-circles"></a>

## 1. Spaces and circles

A **space** is a record's home: your private personal space or a **circle**, a shared group with roles (**Settings > Circles**). Records created in a circle are write-linked to it; personal records can be shared individually with people or circles.

![Household circle and direct per-record sharing.](assets/family.svg)

<a name="two-locks"></a>

## 2. Two independent locks

![Different assistants connect to one server. PostgreSQL checks each person's access and the permissions granted to their assistant.](assets/shared-context.svg)

Every request must pass both locks: the **person** holds a role on the record, and the OAuth 2.1 **client** holds the scope.

| Operation | Person | Client scope |
| --- | --- | --- |
| Search and read notes | `read` | `context:read` |
| Create or edit notes, links, metadata | `write` | `context:read` + `context:write` |
| Search files, open attachments, read secrets | `read` | `vault:read` (plus `context:read` for parent titles) |
| Upload files, update secrets | `write` | `vault:read` + `vault:write` (plus `context:read` + `context:write` to archive or restore files via `manage_item`) |
| Manage shares, circles, move space | `owner` (or circle `owner`) | `context:read` + `sharing:write` (plus `context:write` for `move_space`) |

Neither lock substitutes for the other. The Web Console has a full-session scope, so only person permissions apply there.

<a name="record-roles-and-circle-roles"></a>

## 3. Record roles and circle roles

Each role includes the previous, on records and circles alike:

- **Read:** read the note and permitted history; in a circle, read linked records.
- **Write:** edit the note; in a circle, create records and edit write-linked ones.
- **Owner:** manage sharing, moves, archive, restore; in a circle, manage membership, roles, settings.

A record's creator owns it. Linking a record to a circle requires owning it and holding `write` in the circle.

To [share one note through an agent](../examples/integrations/rauthy-external-as/README.md#share-the-note), grant a direct role. In the web console, open **Document actions and views > Access**. Under **People with access**, select the person's username, choose **read** and click **Add**. Check **Shared circles** for any other access they already have.

A circle link grants at most `write` unless joint ownership applies; a circle owner can unlink records, not own them.

<a name="joint-ownership"></a>

## 4. Joint ownership

Owners cannot remove or demote each other on a record or circle; an owner can step down only while another remains.

**Mom** and **Dad** own **Household** with opt-in `auto_co_own` enabled: when Mom write-links **Home insurance**, Dad becomes a direct co-owner.

![The Access panel for Home insurance lists both joint owners and shows the attached policy PDF.](assets/console.svg)

- Only write links grant ownership, and only to the circle's current owners.
- Granted roles persist after unlinking, archiving the circle, or disabling the setting.
- Nothing is retroactive: later circle owners, setting changes, or link upgrades leave existing records unchanged.

<a name="when-permissions-overlap"></a>

## 5. When permissions overlap

Per circle, access is the **lower** of circle role and link level; across circles and direct grants, the **strongest** wins. **Harvey** links a checklist to **Billing** as `read` and grants **Lee** direct `write`:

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

<a name="vault-access-and-attachments"></a>

## 6. Vault access and attachments

Attachments and secrets follow the parent record's permissions plus the vault scopes [above](#two-locks); secrets also need `server.allow_secrets = true`.

- Every reader with vault access sees them; use a separate record for a smaller audience.
- MCP tools reject sharing or moving a `has_secret: true` record without `confirm_share_secret`.
- Filenames become titles on new private uploads; avoid sensitive names.
- `vault:read` without `context:read` reaches permitted attachments, not note bodies or parent titles.

<a name="links-and-visibility"></a>

## 7. Links and visibility

Typed links (`supersedes`, `part_of`, `evidence_for`) never widen access.

- **Reading** a link needs `read` on both records.
- **Changing** a link needs `write` on the source and `read` on the target.
- Link events leave versions unchanged and appear only in both records' visible histories. Archiving preserves links.

<a name="what-new-members-can-see"></a>

## 8. What new members can see

Sharing exposes the current record, not earlier private history.

- **Direct share:** history starts at the share; earlier drafts and old vault values stay hidden.
- **Circle share:** history starts when the record was linked, not when the member joined.
- **Multiple grants:** the earliest cutoff wins.

Revoking blocks future reads only; see [Trust boundaries](architecture.md#trust-boundaries).
