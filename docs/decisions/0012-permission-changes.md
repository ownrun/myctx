# Ask before access to secrets grows

**Accepted.** All changes are built. Since [decision 0019](0019-standalone-files.md) they protect
[sensitive records](../permissions.md#files-and-secrets) instead of secrets, and an assistant needs an
approval to rename one. An assistant [does not confirm an invitation
itself any more](../actions.md#one-click): the person allows it on a page.

## 1. Context

Writing the [permissions reference](../permissions.md) showed places where the
rules work as built but can surprise the person they protect. Most of them
concern an assistant doing more than the person expected, or a secret reaching
more people without anyone being asked.

## 2. Decision

| Today | Change |
| --- | --- |
| An assistant with only `sources:write` can start a mail sync, or turn on automatic sync. The sync creates documents and files | Both also need `context:write`. If the source saves attachments, they need `vault:write` too |
| Inviting someone to a circle or restoring it gives access to its secrets without a question | Both ask for confirmation when the circle holds a document with a secret |
| An assistant can rename a document just before it asks for the secret | The approval request shows the earlier title if it changed since the secret was saved |
| When someone else's assistant reads a secret from a shared document, the owner cannot see it | Document owners see who read a secret, through which assistant and when |
| A new assistant starts without limits | Each person can choose that new assistants start limited to nothing until they select documents |
| Joint owners are added without an audit entry | Each added owner gets an entry |

These stay as they are:

- Joint owners remain owners after they leave the circle.
- A person with `read` can approve their own assistant. The owner is informed,
  not asked.

## 3. Alternatives

- **Ask the owner to approve every reader's assistant.** The reader can already
  see the secret in the console and copy it, so this would add work without
  protecting it.
- **Start every new assistant limited.** A first chat would find nothing, with no
  explanation in the assistant. A setting lets each person choose.
- **Stop assistants from renaming documents with a secret.** Renaming is ordinary
  work. Showing the earlier title is enough to notice a misleading one.

## 4. Consequences

- Assistants that sync mail with only the `sources` scopes stop working until they
  sign in with the extra scopes.
- Inviting to or restoring a circle can fail with
  `SECRET_SHARE_CONFIRMATION_REQUIRED`. Assistants have to ask the person and
  repeat the call.
- A reader's use of a secret becomes visible to the document's owners.
