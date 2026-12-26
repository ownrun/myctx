# Erase secrets for good, and replace the key

**Proposed.** Nothing is built

## 1. Context

[Decision 0016](0016-one-table-for-vault-entries.md) keeps files and secret fields in
`vault.entries`. One row is one version, and old versions stay. Three things are missing:

| Missing | Example |
| --- | --- |
| Erase a value for good | Mom saves a password in the wrong document. She removes the field, but the value stays in the history. Everyone who had access then can still open it |
| Replace the key for secret fields | The key leaks. The [guide](../operations/secrets.md#back-up-the-key) says that myctx cannot replace it |
| Rename a field | Mom renames `pin` to `door_code`. That removes one field and adds another, and the history does not follow |

## 2. Decision

The tables stay as they are. Add **Erase**, one command that replaces the key, and a rename
that keeps the history. These are three separate changes, in this order.

### 2.1 Erase

**Remove** stays as it is: the entry goes to the history and can be restored. **Erase** destroys
the value and cannot be undone.

- **Only an owner of the document can erase, and only in the console.** An assistant cannot, and
  there is no MCP tool for it.
- An owner erases one version, or an entry with all its versions. The second also covers versions
  from before this owner got access, which they cannot see. The console says so, but not how many
  there are.
- It works for secret fields, secret files and ordinary files.
- **The row stays.** It loses its value or contents, and records who erased it and when. The name,
  the creator and the dates stay, so the history shows "Erased by Mom" instead of a gap.
- An erased version is never current and cannot be restored. Its approvals and open requests end.
- For a file, the page text, the search data, the description and the link to another system go
  too. It no longer counts against the quota.
- **The change log loses the checksum, the description and the link of the file.** A short text file
  can be guessed from its checksum. Nothing else ever changes old log records, and one function
  does it. The log never holds the value of a field.

The stored contents of a file are shared by all files that have them
([decision 0015](0015-shared-contents.md)). They stay until no file uses them and
`myctx gc-blobs` has run.

Before it erases, the console says what it cannot do:

- Backups keep the value until they are deleted.
- People and assistants may have copied it. **A password that leaked must still be changed.**
- If the file came from email or Paperless, importing it again brings it back.

In the database, `vault.entries` gets the columns `erased_at` and `erased_by`. The rule that a
field has a value and a file has contents applies only to rows that are not erased. One function
with the rights of the database owner checks the role and does all of this in one transaction. It
locks the document first, like a save.

### 2.2 Replace the key

Each stored value already names its key (`v1:<key id>:...`), so values of two keys can be told
apart. The format does not change.

1. The administrator creates a new key and keeps the old one as a second setting, only for reading.
2. The server writes with the new key and reads with both.
3. A command encrypts all values again with the new key, old versions included. It can be stopped
   and started again.
4. When it reports that no value uses the old key, the administrator removes the old setting.

The rows keep their IDs, so **Always allow** stays. Today a trigger refuses any change to a stored
value, and another ends the approvals of a changed entry. Both need an exception for this command,
which runs as the database owner and not as the server.

The old key is still needed for old backups. If the key leaked together with a copy of the
database, a new key does not help: the passwords themselves must be changed.

### 2.3 Rename a field

A rename saves the same value under the new name, as the next version of the same field. The server
has the key, so it encrypts the value for the new name.

- The history follows, and shows the name that each version had.
- **Always allow** ends, as with every new version. The person approved a request that showed the
  old name.
- The new name must be free, like the name of a new field.

This needs no change to the tables. Today the server refuses a new version with another name.

### 2.4 Limits of the table

- `vault.entries` holds only what one version of an entry needs. Large or repeated data gets its own
  table, like page text.
- A new kind needs a real use first. Most things that look like one are a field.
- The size check stays as it is. It adds up all fields again for each saved field, but that is fast
  enough: 100 new fields took 11 ms and 1000 took 190 ms on a development machine.

## 3. Upgrade

Erase needs one migration that adds two columns and changes one check. It changes no rows. After
something was erased, `myctx db revert` stops, because older versions have no place for a row
without a value. Replacing the key and renaming need no migration.

## 4. Alternatives

- **Delete the row.** Simpler to explain, but the history then hides that something existed, and
  the numbers of the versions have a gap that nobody can explain.
- **Erase old values after some time.** People would lose values that they need, for example an old
  passport number. It can be added later as a choice, on top of Erase.
- **Let everyone who can write erase.** Someone with write access could then destroy the history of
  a document that belongs to another person.
- **A key per document, and delete the key to erase.** The backup holds these keys too, so it
  protects no better, and it adds a key to manage for each document.
- **Encrypt a value for the ID of its field instead of its name.** A rename would then change only
  the name. But the name would no longer be protected: someone who can write to the database could
  give a bank password the name `wifi`, and an assistant would ask for `wifi`.
- **Separate tables for files and fields.** See [decision 0016](0016-one-table-for-vault-entries.md#4-alternatives).

## 5. Consequences

- "The history never changes" is no longer true. It becomes "only an owner can erase, and the
  history shows it".
- A name can be a secret too, and it stays. The console says this before it erases.
- An owner can destroy evidence, for example of what another person saved. The record of who erased
  it stays.
- The guides for [sharing](../sharing.md), [permissions](../permissions.md) and
  [secrets](../operations/secrets.md) change with each part.

### 5.1 Tests

- **Erase:** an owner can; a writer, a reader, an assistant and a stranger cannot. The value, page
  text, search data, checksum, description and link are gone from every table and the change log. A shared content stays for the other
  file.
- **Key:** stop the command halfway, read all values, start it again. **Always allow** still works.
- **Rename:** the history follows, the approval ends, and a name in use is refused.

## 6. Not part of this

- **A password in the text of a document.** The history of a document keeps the full text of each
  version in the change log. Erasing it needs its own design.
- Erasing whole documents or accounts.
- Replacing the key for the passwords of sources.
- One format for all encrypted values.
