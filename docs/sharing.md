# Sharing and access

<a name="share-one-note"></a>

## 1. Share one note

Ask the recipient to sign in to the same server first. Check the note, attachments and any secret before sharing. Put anything that needs a smaller audience on a separate document.

Ask your agent to share the [CSV export note](using.md#save-a-note). Replace `alex` with the recipient's username.

> Give alex read-only access to "CSV export" in myctx.

Alex can now ask their own agent about the decision. Changes to the note appear on the next lookup. To try this with two fictional accounts, use the [local sharing demo](../examples/integrations/rauthy-external-as/README.md#share-the-note).

In the web console, only an owner of the note can do this. Restore an archived note first.

1. Open the note.
2. Click the people icon, **Access and sharing**, above the note. On a phone, open the **Access** tab.
3. Under **People with access**, choose the person, leave the role on **read** and click **Add**.
4. Check **Shared circles** for anyone else who has access.

<a name="stop-sharing"></a>

### 1.1 Stop sharing

1. Open the note and click **Access and sharing**.
2. Under **People with access**, click **Remove** beside the person and confirm.
3. If the person is still listed with "Via" and a circle name, they also have access through that circle. Under **Shared circles**, click **Unlink** and confirm. Everyone who had access only through that circle loses it. To stop only this person, a circle owner can open the circle and click **Remove** beside their name under **Members**. They then lose every document shared only through that circle. If you unlink and the note lives in that circle, it moves to another linked circle or to an owner's personal space.
4. Check that the person is gone from the list. The list does not show people from a circle you are not in. If **Shared circles** still names such a circle, unlink it if the person may be in it.

They keep anything they already copied or downloaded. If they could see a door code, change it. You cannot remove another **owner**, so make someone an owner only if you want to share control for good.

<a name="1-spaces-and-circles"></a>
<a name="spaces-and-circles"></a>

## 2. Spaces and circles

Use a **circle** to share several documents with the same people, such as your household.

1. At the bottom of the side menu, click your name beside the gear icon to open **Settings**. Choose **Circles** and click **New circle**. Enter a name and click **Create circle**.
2. Open the circle. Under **Members**, choose a person and a role, then click **Invite**. They get access at once and do not need to accept.
3. Open a note you own and click **Access and sharing**. Under **Shared circles**, choose the circle, choose **read** or **write** and click **Link**. If the circle has **Joint ownership** on, a **write** link makes its owners owners of your note too, and unlinking does not undo that.

Both the member role and the link start at **write**. Choose **read** for people who should not edit.

Everyone in the circle can read its documents, including their secret fields in the web console. Keep a code that not everyone should see in a separate private note.

A document lives in your personal space or in a circle. New documents in a circle give its writers permission to edit them.

<a name="2-two-independent-locks"></a>
<a name="two-locks"></a>

## 3. Permissions for agents

![Different assistants connect to one server. PostgreSQL checks each person's access and the permissions granted to their assistant.](assets/shared-context.svg)

PostgreSQL checks both the person's role on the document and the permissions (OAuth scopes) granted to the agent. See the [permissions reference](permissions.md) for each action and tool.

| Operation | Person | Client scope |
| --- | --- | --- |
| Search and read notes | `read` | `context:read` |
| Create or edit notes, links, metadata | `write` | `context:read` + `context:write` |
| Search and open ordinary files | `read` | `vault:read` (plus `context:read` for parent titles) |
| Read one secret field or download one secret file | `read` | [Approval for this field or file](#vault-access-and-attachments) on a document the assistant can access |
| Upload files | `write` | `vault:read` + `vault:write` (plus `context:read` + `context:write` to archive or restore files via `manage_document`) |
| Create a circle | any | `context:read` + `context:write` |
| Manage shares, circles, move space | `owner` (or circle `owner`) | `context:read` + `sharing:write` (plus `context:write` for `move_space`, and `vault:write` if the document has a file or secret) |

The web console uses the full permissions of the signed-in person. For example, Alex can open a floor plan attached to a shared note. An assistant with only `context:read` can read the directions but cannot open the floor plan.

<a name="agent-access"></a>

### 3.1 Limit one assistant

Until you set a limit, an assistant that can read notes can reach every note you can read.

1. In the web console, open **Agents** and choose the assistant. If it is missing, ask it to run `orient`, then refresh the page.
2. Choose **Edit access**, then **Only selected documents and circles**. Tick what it may see. If you tick nothing, it sees no documents. A circle includes documents added to it later.
3. Clear **Allow ordinary files** if it should not search, open or upload files. It can still ask you for one secret field or file.
4. Choose **Save access**. Documents you left out lose their secret requests and approvals.
5. In a new chat, ask the assistant to find a note you left out. It should find nothing.

With a selection, the assistant cannot create notes, change sharing or use connectors. It can still edit the selected notes if it has write access. Earlier chat answers and copies stay where they are.

**Before you connect another assistant**, turn on **Limit new agents** at the top of the **Agents** page. New assistants then see no documents until you choose documents for them. Assistants that already connected keep their access.

**Sign-in and permissions** shows the provider, client ID and permissions on tokens seen by myctx that have yet to expire. A token can be revoked sooner. Run `orient` to check the current chat's `effective_scopes`.

Limits apply across devices using the same sign-in and client registration. Use **Rename** for a label you recognize. A new registration starts with its own sign-in permissions. **Unidentified apps** share one limit per sign-in and can only receive single-use secret approvals.

<a name="3-record-roles-and-circle-roles"></a>
<a name="record-roles-and-circle-roles"></a>

### 3.2 Document and circle roles

Each role includes the permissions of the previous role.

- **Read** lets you see a note and its available history. Circle readers can see linked documents.
- **Write** lets you edit a note. Circle writers can create documents and edit documents shared with the circle for writing.
- **Owners** can share, move, archive or restore a document. Circle owners manage membership, roles and settings.

The person who creates a document starts as its owner. Linking a document to a circle requires owning it and holding `write` in the circle.

Circle owners can unlink documents. A circle link grants at most `write`. [Joint ownership](#joint-ownership) is separate: it makes the circle's owners direct owners of the document.

<a name="4-joint-ownership"></a>
<a name="joint-ownership"></a>

### 3.3 Joint ownership

Owners cannot remove or demote each other. An owner can step down only if another owner remains.

With `auto_co_own` enabled, giving a circle write access can make its current owners direct co-owners of the document.

<details>
<summary>Example from the browser demo</summary>

![Household circle and direct per-document sharing.](assets/family.svg)

When Mom gives the Household circle write access to Home insurance, Dad becomes a direct co-owner because he owns the circle too.

![The Access panel for Home insurance lists both joint owners and shows the attached policy PDF.](assets/console.svg)

</details>

- Granted roles persist after unlinking, archiving the circle, or disabling the setting.
- Adding circle owners, changing settings or upgrading an existing link leaves prior ownership unchanged.

<a name="5-when-permissions-overlap"></a>
<a name="when-permissions-overlap"></a>

### 3.4 When permissions overlap

Each circle grants the **lower** of the membership role and the document link level. Across circles and direct grants, the **strongest** permission wins. Here Lee can edit the checklist because of a direct grant.

```mermaid
flowchart LR
    lee["Lee"] -->|Circle role: write| circle["Billing"]
    circle -->|Checklist link: read| inherited["Via Billing: read"]
    lee -->|Direct share| direct["Direct: write"]
    inherited --> result["Effective access: write"]
    direct --> result
```

To end someone's access, see [Stop sharing](#stop-sharing).

Archiving a circle suspends access through it only. When a member leaves and no owner of a linked document remains in the circle, the database unlinks and, if needed, rehomes it. An `external_key` is private to the person who set it and stops matching when the document leaves the space. See [document keys](decisions/0008-document-keys.md).

<a name="6-vault-access-and-attachments"></a>
<a name="vault-access-and-attachments"></a>

## 4. Files and secrets

Files and secrets follow the parent document's permissions. Anyone who can read the document can reveal its current secret in the web console when `server.allow_secrets = true`. Use a separate document for a smaller audience. The console handles secret edits and historical reads.

When secret requests are enabled, readers can search top-level field names and protected filenames on documents they can access. Agents also get both lists when they read the current version of a document that is not archived. Keep sensitive information out of names. Ordinary file matches and indexed page excerpts require file access. Search respects the [agent's document limits](#agent-access). Secret field values are never indexed, even after approval. They are [encrypted in the database](operations/secrets.md#what-is-encrypted).

In the main search, a protected file can match by its indexed text for a console reader or an agent with **Always allow** for that file. The result gives the filename and page without a text excerpt. **Allow once** stays available for one explicit download and leaves search unchanged. Revoking **Always allow** immediately stops content matches for that agent.

You do not need to enable secret access for each assistant at sign-in. An assistant that can read a note can ask for one field or file. Only your approval releases the value. Existing file-only clients can still request a field by document ID.

<a name="store-a-secret"></a>

### 4.1 Store a door code or password

Do not type the code into a chat or into the note text. Note text is searchable and is not encrypted in the database.

1. Ask your assistant to save a private note, for example "Front door". Leave the code out.
2. Open the note in the web console. Click the lock icon, **Vault secret**. On a phone, open the **Secret** tab.
3. Click **Add secret**. Enter a field name such as `door_code` and the code as its value.
4. Click **Save secret**.

No lock icon? You need write access to the note, and the person who runs the server must [turn on secrets](operations/secrets.md#enable-secrets).

Everyone who can read the note can see the code in the console and can find the field name in search. Keep the code out of the name.

<a name="protect-an-attachment"></a>

### 4.2 Protect an attachment

In a document's **Files** view or the Files library, choose a file and check **Secret file** before uploading. Replacements keep the current protection. To protect an ordinary file before replacing it, choose **Make secret** first. For an existing attachment, the document owner can choose **Make secret** beside the file. This stops ordinary downloads, previews and searches of its contents, including through previously issued links. Readers still see its filename. Choose a name without sensitive information.

People who can read the document can still open the file in the console. To limit who can open it, use a separate document. Marking an attachment secret cannot remove previously downloaded copies or text already included in the note.

Ask your assistant to open the file. Check the filename, document and assistant in the approval link. **Allow once** lets it start one download. If the transfer fails after it starts, a new request may be needed. **Always allow** covers only that file for the same agent on all devices using this account. Protection applies to the whole attachment history. [Replacing or restoring a version](using.md#replace-or-restore-a-file) keeps it protected and clears previous approvals. Agents can request only the current version. **Remove protection** makes the file available to assistants with ordinary file access.

### 4.3 Approve a field

1. Ask in chat: "What is the door_code in my Front door note?"
2. The assistant shows a link. Open it, or open **Secret access** in the web console and choose **Review**.
3. Check the assistant, the note and the field name. If the page shows an earlier title, make sure that it is the note you mean. A field that holds several values releases all of them. If you did not ask for this, choose **Deny**.
4. Choose **Allow once**.
5. Go back to the same chat and say "Approved. Try again."

The assistant can read the field one time. The value then stays in that chat and with the assistant's provider. If the retry fails, the request may have expired or the assistant may have renewed its sign-in. Ask for the code again to get a new link. See the [approval rules](permissions.md#53-approvals) for details.

**Always allow** lets the same OAuth client read that field across chats, token renewals and server restarts. This includes every device where you use the same account and client ID. Later reads omit the original `request_id`. Each read still requires a valid token and access to the document. Revoking the grant, changing that field or losing your last route to the document ends access. Editing another field preserves access. Deleting and recreating a field or restoring an earlier value requires a new decision. Sharing the document again requires a fresh approval. Revocation cannot erase an answer already delivered.

Open **Details** to check the client ID, provider and self-reported name. Two registrations with the same reported name get separate defaults, such as **Pi** and **Pi 2**. Linked sign-ins get separate entries even when they use the same client ID. The number cannot tell you which machine sent a request.

Open **Agents**, select an agent and choose **Rename** to give it a name you recognize. Names are private to your account. Renaming does not change access. **Forget** releases an unused name when the agent has no unexpired tokens, limits, requests or grants left. Its audit history stays intact.

If you own a document, open its **Vault secret** panel to see who read its secrets, when, and whether they used the console or an agent. It shows the latest reads since you got access. Opening a secret file in the console is not recorded. Other owners of the document see your reads too.

You can review your approvals from either direction. Neither view reveals secret values.

- **Agents** lists your agents. Select one to review document limits, pending requests and approved secrets. Saved approvals still apply when a disconnected agent signs in again.
- **Secret access** lists pending requests and the fields and files shared with your agents. Search by document, space, field, filename or agent and click the field or file name to see who has access. You can also follow the agent link on a protected attachment.

Select **One read** or **Always** to open a grant. Expand **Details** to find other requests made with the same token when available. Agent, field and grant links are bookmarkable and show only your own access.

**Revoke** removes one grant. When available, **Revoke all** removes all grants in the selected agent, field or token view. The confirmation includes grants hidden by search. Revocation stops persistent access across devices. It leaves pending requests and sign-ins unchanged.

If the app cannot be identified, only **Allow once** and **Deny** are available. A client may retain values already delivered. See [the approval design](decisions/0005-secret-read-approvals.md).

- MCP tools reject sharing or moving a `has_secret: true` document without `confirm_share_secret`. The same applies to inviting someone to a circle that holds such a document, or restoring it.
- Filenames become titles on new private uploads; avoid sensitive names.
- `vault:read` without `context:read` reaches permitted attachments, not note bodies or parent titles.

<a name="7-links-and-visibility"></a>
<a name="links-and-visibility"></a>

## 5. Links and visibility

Typed links (`supersedes`, `part_of`, `evidence_for`) never widen access.

- **Reading** a link needs `read` on both documents.
- **Changing** a link needs `write` on the source and `read` on the target.
- Changing a link does not create a new version. It is recorded in the audit log, but no screen shows it. Archiving keeps links.

<a name="8-what-new-members-can-see"></a>
<a name="what-new-members-can-see"></a>

## 6. What new members can see

How far back a reader can see depends on how they got access.

- **Direct share:** history starts at the share; earlier drafts and old vault values stay hidden.
- **Circle share:** history starts when both conditions hold. The document is linked and the person is a member. Someone who joins later sees the current content and future changes.
- **Multiple grants:** the earliest remaining access date wins. A file version that was current when access began remains available after replacement. Earlier versions cannot be downloaded or restored.

To end access, follow [Stop sharing](#stop-sharing). See [trust boundaries](architecture.md#trust-boundaries).
