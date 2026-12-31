# Give each person their own document keys

**Accepted.** [Decision 0020](0020-console-and-assistant-actions.md#archived-and-deleted) changed what happens to the key of a document that is archived or
moved. Sections 2 and 4 say how it is now.

## 1. Context

An agent can save a document under an `external_key` such as `journal`.
Its next save with that key and space updates the same document instead of
creating another.

The key used to be a column on the document. Others can change a document
or move it, so they could also decide where someone's next save went. Dad
could key a shared document `journal`, keep read access and get it into
Mom's personal space. Mom's next private save as `journal` then went into
the document Dad could read.

Clearing keys on some moves and refusing some writes closes the known
routes. Every new way to move or share a document would need the same care.

## 2. Decision

A key belongs to the person who set it. It is stored with that person, the
document and the space the document was in.

- **Save.** Look up only the caller's own key. Update that document if it
  is in use, still in that space and the caller can edit it. If it is
  archived or has left the space, refuse the save and name the document, as
  long as the caller can find it and it is not in the trash. Otherwise
  create a document and point the key at it.
- **Set.** Anyone who can edit a document can give it a key of their own.
  Nobody can see, set or change another person's key.
- **Move.** No save uses the key any more when its document has left the
  space, also not when it comes back, because it may then be shared with
  others. Set it again by document ID if you still want it.
- **Delete.** A key is free when its document is in the trash, or when the
  person can no longer find it. If another document has the key by the time
  of a restore, the restored one comes back without it.
- **Imports.** Email and Paperless keys stay on the document. They say
  where it came from, and only the owner of the source can set them.

PostgreSQL enforces these rules. See the [table](../../crates/myctx-schema/sql/tables/04_records.sql)
and the [policy and functions](../../crates/myctx-schema/sql/rules/04_records.sql) that read and set keys.

### 2.1 What happens in a circle?

Two members may use one key for the same shared document. If Mom saves as
`dossier` and only Dad uses that key there, a new document would be a
silent duplicate, and an update would let Dad choose where her text goes.

The save is refused instead. The error names the document and who can read
it. Mom can update it by ID and take the key for herself, or choose another
key. She only learns about documents she can already read. In a personal
space other people's keys are never considered.

### 2.2 What happens to existing keys?

Each key goes to the person who last set it, according to the audit log. A
planted key goes back to whoever planted it. If that person cannot be
identified, the key is dropped with a warning and the document stays.

Reverting the migration keeps at most one key per document, and only the
owner's key in a personal space. Keys set after the upgrade are not in the audit log. If you revert the
migration and upgrade again, each goes to the user who last set a key on that
document before the first upgrade, or else to its creator.

## 3. Alternatives considered

- **Keep the column and add guards.** Smaller, but safe only while every
  way to move or share a document is covered.
- **Warn after saving into a shared document.** The text is already shared.
- **Remove keys.** A retried save would create a duplicate.

## 4. Consequences

- Nobody else can redirect a save. Someone who co-owns a document can
  still share it further.
- Members of a circle no longer share a key automatically. Each member
  other than the one who set it is refused once and then takes the key.
- Setting or clearing a key does not create a document version or an audit
  record. The audit log is readable by others who can read the document.
- Clearing the key of an imported document also removes its import key, as
  before. That is an edit of the document. Since [decision 0021](0021-crate-layering.md#28-the-text-belongs-to-the-person)
  the next import still finds the document and adds no copy.
- When two accounts are merged and both use a key, the account that stays
  keeps its own. The other document stays without a key.
- A document can show a key to one person and none to another.
- Servers from before this change cannot save under a key after the
  migration.
