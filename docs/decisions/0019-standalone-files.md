# Let files stand alone, and delete through a trash

**Proposed.** Nothing is built. It builds on the three tables of
[#318](https://github.com/ownrun/myctx/pull/318).

## 1. Context

A file belongs to exactly one document. Sharing, the space, search and approvals all follow that
document. This does not fit how people use files:

| Problem | Example |
| --- | --- |
| A file cannot be shared or moved alone | Mom keeps all scans of the house in one document. She wants to give Harvey only the lease |
| Using a file twice needs a copy | The scan of a passport belongs to "Dad's passport" and to "Visa application" |
| A field is always secret | The country of a passport is not secret, so it ends up in the text |
| Protection covers a part, not the whole | The passport number is locked, and the scan beside it shows it |
| Nothing can be deleted | A password saved in the wrong document stays in the history |
| A file cannot be renamed | It needs a new upload |

## 2. Decision

| Thing | What it is | Stands alone |
| --- | --- | --- |
| **Document** | What people write: title, text, tags, dates and fields | Yes |
| **File** | What they received or scanned: name, description, contents | Yes |
| **Field** | A detail of a document, such as `number` or `country` | No |

Documents and files are both **items**. Each item has its own space, people, circles, archive and
mark, under one set of rules. For example, "Dad's passport" is a document with a marked field
`number`, a plain field `country` and two attached scans. One scan is also attached to "Visa
application".

### 2.1 Attaching gives no access

An attachment says that a document and a file belong together, like a link between documents. A
file can be on no document, on one or on many. **Only the people and circles a file is shared with
can see it.** Someone who cannot see a file does not learn that it is attached.

Sharing is offered, and never done or preselected:

| When you | The console asks |
| --- | --- |
| Attach or upload a file to a shared document | "Bob can see this document but not this file. Share it with Bob?" |
| Share a document that has files | "It has 3 files that Bob cannot see. Share them too?" |
| Stop sharing a document | "Bob can still see 3 of its files. Stop sharing them too?" |

- A new file is private to the person who uploads it.
- Only an owner of a file can share it. The count in a question covers only files that the person
  who is asked can share.
- MCP tools say who cannot see the file. Sharing it is a separate call that the person asks for.
- An import has nobody to ask. Its documents and files both go to the place that the person chose
  for the source.
- An assistant that is limited to some documents can be limited to some files in the same way.

### 2.2 Versions and names

- **Only an explicit Replace makes a new version.** Every other upload is a new file, also when
  the name or the contents are the same.
- The name belongs to the file, not to a version. Replace keeps it. If the type changes, the
  ending follows.
- Renaming a file makes no new version.
- A person sees what was current when they got access, and everything after that, as today.

### 2.3 "Secret" becomes a mark for assistants

A document, a file or a field can be marked. An assistant sees its title or name, and must ask
before it reads the content. Each read is recorded. People with access see it in the console.

- Each mark stands for itself. Marking a document covers its text and fields, and offers to mark
  its files.
- Marked content is not in the search results or previews of assistants. It is not sent to another
  service for search by meaning.
- **The mark is not encryption.** It does not protect against someone with a copy of the database.
- Values of marked fields stay encrypted, because passwords are kept there. Plain fields are not
  encrypted. Files are encrypted by their store, as in [decision 0003](0003-blob-encryption.md).

### 2.4 Archive and delete

| | Archive | Delete |
| --- | --- | --- |
| Meaning | "Not in my way" | "It should be gone" |
| Kept | Forever | In the trash for a number of days, then gone. 30 days unless configured |
| Can be restored | Always | Until the days are over |
| Who sees it | As today | Only owners, in the trash |

- A document, a file, a field, or one earlier version of a file or field can be deleted.
- Only owners delete and restore, and only in the console. Assistants cannot.
- Approvals end at once, and a restore does not bring them back.
- Deleting a document offers to delete its files. They are not preselected.
- **Delete now** skips the days. From then on nobody can open or restore the item.
- The change log keeps the name, who deleted it and when. It loses texts, checksums and
  descriptions, because a short text can be guessed from its checksum.

**One command cleans up.** `myctx gc` replaces `gc-blobs`, which stays as another name for it:

1. Remove everything in the trash whose days are over, with its page text and search data.
2. Delete stored contents that nothing uses any more, with the same grace period as today.

It runs as the database owner, so neither the server nor the worker gets the right to delete. It
should run every day, but not during a backup. The Docker installations do not schedule `gc-blobs`
today, so they must get a schedule. If it does not run, the trash shows what is overdue.

The console says what deleting cannot do: backups keep a copy until they expire, people and
assistants may have copied it, and an import can bring it back. **A password that leaked must still
be changed.**

### 2.5 Tables

| Table | One row is | Compared with #318 |
| --- | --- | --- |
| `items` | A document or a file: space, mark, archived, deleted | New |
| `item_members`, `item_circles` | One person or circle with access | The sharing tables of documents |
| `documents` | Title, text, tags, dates | Space, mark and archive move to `items` |
| `files` | Name and description | The files of `vault.entries` |
| `fields` | Document, name, mark | The fields of `vault.entries` |
| `attachments` | A document and a file, who attached it and when | New |
| `file_versions`, `field_versions` | One version | Stay. The file name and description move to `files` |
| `document_versions` | An earlier text | Today in the change log |

`vault.entries` goes away. It was right while a file and a field both lived in a document.

## 3. Steps

Each step is its own pull request, after #318:

1. The name belongs to the file, and can be changed.
2. The trash and `myctx gc`.
3. Items and attachments, only in the database. Each file gets the space, people and circles of its
   document, with the same dates. Nobody gains or loses access. The limits of assistants are copied
   too.
4. Files without a document, attaching and sharing one file, in the console and in MCP tools.
5. Plain fields, as text.
6. Document versions in their own table, then the mark for a whole document.

## 4. Alternatives

- **Turn a file into its own document when it is needed alone.** Needs no new access rules. But a
  file still cannot be on two documents, and a folder of scans becomes many empty documents.
- **Attaching gives access.** Less to click, but adding a file to a shared document would show it
  to people nobody thought of, and access would depend on every document it is on.
- **Make every field its own encrypted document.** Its context would be in another document, and
  each search would need an exception for it.
- **Use a password manager for secrets.** An assistant works when nobody is there to unlock it.
- **Delete at once.** Simple, but a mistake could only be undone from a backup.
- **Let the worker empty the trash.** Runs everywhere without a schedule, but gives a process that
  is always running the right to delete, and the contents would still need the other command.

## 5. Consequences

- Step 3 changes the rule that decides who sees what. It needs a comparison of what each person and
  assistant can see before and after, on a database with real sharing.
- **Access can drift apart.** Bob can lose a document and still see its scans. The console needs one
  page with everything that a person can see.
- In a shared document, a new file is not visible to the others until it is shared.
- Each file has its own rows for sharing. Search and lists must be measured on a prototype before
  step 3 is built.
- One forgotten place could show marked text to an assistant: search, previews, search by meaning
  and the change log each need a test.
- `myctx db revert` cannot bring back what was deleted. After a file is on no document or on
  several, a revert of step 3 must stop.
- The trash replaces Erase, proposed in [#322](https://github.com/ownrun/myctx/pull/322). Replacing
  the key for fields is left for later.

## 6. Open questions

- How do the Docker installations run `myctx gc` every day?
- Until document versions have their own table, earlier texts are only in the change log. Can step 2
  delete a whole document but not one of its earlier versions?
