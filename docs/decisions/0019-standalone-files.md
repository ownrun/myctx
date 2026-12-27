# Let files stand alone, and delete through a trash

**Proposed.** Nothing is built. It builds on the entries and versions of
[decision 0016](0016-vault-entries-and-versions.md).

## 1. Context

A file belongs to exactly one document. Sharing, the space, search and approvals all follow that
document. This does not fit how people use files:

| Problem | Example |
| --- | --- |
| A file cannot be shared or moved alone | Mom keeps all scans of the house in one document. She wants to give Harvey only the lease |
| Using a file twice needs a copy | The scan of a passport belongs to "Dad's passport" and to "Visa application" |
| There is no place to sort things into | A document with hundreds of scans is used as a folder |
| Protection covers a part, not the whole | The passport number is locked in a field, and the scan beside it shows it. An assistant that needs three fields asks three times |
| Nothing can be deleted | A password saved in the wrong document stays in the history |
| A file cannot be renamed | It needs a new upload |

## 2. Decision

**Documents and files are two kinds of the same thing, an item.** One base table holds what they
share, and each kind adds its own part:

| Every item has | Only a document | Only a file |
| --- | --- | --- |
| Place: a space and a folder | Title, text, tags, dates | Name, description |
| People and circles it is shared with | Versions of the text | Versions of the contents |
| Mark, archive and trash | Attached files | Documents it is attached to |

For example:

```mermaid
flowchart TB
    accTitle: Folders, documents, files and attachments
    accDescr: Mom's space has the folders Travel and House. Travel holds the document Dad's passport, the document Visa application and the file scan-front.pdf. The file is attached to both documents. House holds the file lease.pdf, which is attached to nothing.
    subgraph S["Space: Mom"]
        subgraph T["Folder: Travel"]
            P["Document:<br>Dad's passport"]
            V["Document:<br>Visa application"]
            F(["File:<br>scan-front.pdf"])
        end
        subgraph H["Folder: House"]
            L(["File:<br>lease.pdf<br>(on no document)"])
        end
    end
    P ---|attached| F
    V ---|attached| F
    classDef document fill:#dbeafe,stroke:#1d4ed8,color:#111827
    classDef file fill:#dcfce7,stroke:#15803d,color:#111827
    classDef folder fill:#f3f4f6,stroke:#6b7280,color:#111827
    classDef space fill:#ffffff,stroke:#6b7280,color:#111827
    class P,V document
    class F,L file
    class T,H folder
    class S space
    linkStyle default stroke:#15803d
```

Documents are blue, files are green. A folder says where an item is. An attachment says what belongs
together, also across folders.

### 2.1 Attaching gives no access

An attachment says that a document and a file belong together, like a link between documents. A
file can be on no document, on one or on many. **Only the people and circles a file is shared with
can see it.** Someone who cannot see a file does not learn that it is attached.

```mermaid
flowchart LR
    accTitle: Attaching a file does not share it
    accDescr: Mom owns the document Dad's passport and the attached file scan-front.pdf. She shared the document with Bob. Bob sees the document but not the file, until Mom shares the file with him too.
    M["Mom"] -->|owns| D["Document:<br>Dad's passport"]
    M -->|owns| F(["File:<br>scan-front.pdf"])
    D ---|"attached, gives no access"| F
    D -->|shared with| B["Bob"]
    F -.->|"only if Mom shares it too"| B
    classDef document fill:#dbeafe,stroke:#1d4ed8,color:#111827
    classDef file fill:#dcfce7,stroke:#15803d,color:#111827
    class D document
    class F file
```

Sharing is offered, and never done or preselected:

| When you | The console asks |
| --- | --- |
| Attach or upload a file to a shared document | "Bob can see this document but not this file. Share it with Bob?" |
| Share a document that has files | "It has 3 files that Bob cannot see. Share them too?" |
| Stop sharing a document | "Bob can still see 3 of its files. Stop sharing them too?" |

- A new file goes to the place that the person picks, and to their own space if they pick none.
  Something placed in the space of a circle is shared with this circle, as today.
- Only an owner of a file can share it. The count in a question covers only files that the person
  who is asked can share.
- MCP tools say who cannot see the file. Sharing it is a separate call that the person asks for.
- An import has nobody to ask. Its documents and files both go to the place that the person chose
  for the source.
- An assistant that is limited to some documents can be limited to some files in the same way.

### 2.2 Versions and names

Documents and files each have their own versions. A version never changes. A new one is
added, and the one before it stays in the history.

| | Makes a new version | Makes none |
| --- | --- | --- |
| **Document** | Saving another title, text, tag or date | Sharing, attaching, marking, archiving or moving it. Today archiving and moving to another space make one |
| **File** | An explicit Replace, or restoring an earlier version | Renaming, a new description, sharing, attaching, moving or marking it |

For example, Mom replaces a lease with the signed one, and later goes back to the first:

```mermaid
flowchart LR
    accTitle: Versions of one file
    accDescr: The file lease.pdf has three versions. Version 2 replaced version 1. Restoring version 1 added version 3, which is current. Versions 1 and 3 use the same stored contents, version 2 uses other contents.
    subgraph L["File: lease.pdf (one name and one list of people for all versions)"]
        V1["Version 1<br>contents A"] -->|Replace| V2["Version 2<br>contents B"]
        V2 -->|"Restore version 1"| V3["Version 3, current<br>contents A"]
    end
    classDef document fill:#dbeafe,stroke:#1d4ed8,color:#111827
    classDef file fill:#dcfce7,stroke:#15803d,color:#111827
    classDef version fill:#ffffff,stroke:#15803d,color:#111827
    classDef current fill:#15803d,stroke:#15803d,color:#ffffff
    class L file
    class V1,V2 version
    class V3 current
    linkStyle default stroke:#15803d
```

- **Only an explicit Replace makes a new version of a file.** Every other upload is a new file, also
  when the name or the contents are the same.
- The name belongs to the file, not to a version. Replace keeps it. If the type changes, the
  ending follows.
- Equal contents are stored once, as in [decision 0015](0015-shared-contents.md). Here versions 1 and 3
  share theirs.
- A person sees what was current when they got access, and everything after that, as today.

### 2.3 "Secret" becomes a mark for assistants

A document or a file can be marked. An assistant sees its title or name, and must ask before it
reads the content. Each read is recorded. People with access see it in the console.

- Each mark stands for itself. Marking a document covers its text, and offers to mark its files.
- Marked content is not in the search results or previews of assistants. It is not sent to another
  service for search by meaning.
- The contents of files are encrypted by their store, as in
  [decision 0003](0003-blob-encryption.md), marked or not. The words read from a file for search are
  not encrypted, so they are not kept for a marked file.

**Secret fields go away.** A passport or a login is a document: the number is in its text, the expiry
is its end date, the scans are attached, and the whole document is marked. An assistant asks once and
reads what it needs.

- **The text of a marked document is encrypted in the database**, with the key that fields use today,
  also its earlier versions. This is the only case in which a stored version is rewritten. Otherwise
  passwords that are encrypted now would be readable in every backup. So search finds a marked
  document by its title and tags, not by its text. Titles and tags must not hold secrets.
- An approval is for one version of the document, as for a file today. **Always allow** ends when the
  text changes.
- **The upgrade moves the fields of a document into a new marked document**, linked to the old one. It
  has the same place, people and circles. The text that is open today stays open, and the values stay
  locked. Earlier values become earlier versions. People can merge the two later. The values must be
  decrypted for this, so a command with the key does it, not a migration.

### 2.4 Archive and delete

| | Archive | Delete |
| --- | --- | --- |
| Meaning | "Not in my way" | "It should be gone" |
| Kept | Forever | In the trash for a number of days, then gone. 30 days unless configured |
| Can be restored | Always | Until the days are over |
| Who sees it | As today | Only owners, in the trash |

```mermaid
stateDiagram-v2
    accTitle: Archive, trash and final deletion
    accDescr: An item in use can be archived and restored at any time. Deleting moves it to the trash, where owners can restore it for 30 days. After the days, or with Delete now, nobody can open or restore it. The next run of myctx gc removes it with its contents.
    InUse: In use
    Archived: Archived, kept forever
    Trash: In the trash, only owners see it
    Due: Closed, nobody can open or restore it
    [*] --> InUse
    InUse --> Archived: Archive
    Archived --> InUse: Restore
    InUse --> Trash: Delete
    Archived --> Trash: Delete
    Trash --> InUse: Restore
    Trash --> Due: 30 days are over, or Delete now
    Due --> [*]: Next run of myctx gc
```

- A document, a file, or one earlier version of either can be deleted.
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

### 2.5 Folders

A folder is a text on the item, like a prefix in S3. The console shows it as a tree.

| Space | Folder | Item |
| --- | --- | --- |
| Mom | `Travel/2026` | Visa application (document) |
| Mom | `Travel/2026` | scan-front.pdf (file) |
| Mom | `House` | lease.pdf (file) |
| Mom | empty | Shopping list (document) |

- **An item has one folder or none.** For everything else there are tags.
- **A folder gives no access.** It sorts the items of one space. Someone who got a single item from
  another space finds it under "Shared with me", without the name of the folder.
- A folder exists as long as something is in it. There are no empty folders.
- Renaming or moving a folder changes all items in it and below it, in one step. Everybody who can
  write in the space can do it.
- The console and the MCP tools suggest folders that exist, and `travel` finds `Travel`, so one
  folder does not become two.
- "Share everything in this folder" is offered as one action on the items that are in it now. It
  does not cover what is added later. For that, use the space of a circle.
- Moving an item to another space changes who can see it, and stays a separate action for owners.
- Search can be limited to a folder and what is below it, and results show the folder.

### 2.6 Tables

The picture shows the important columns, not all of them.

```mermaid
erDiagram
    accTitle: Tables for items, versions and contents
    accDescr: An item is a document or a file and holds place, access, mark, archive and trash. Documents have earlier versions. Attachments join documents and files. Files have versions that point to stored contents.
    items ||--o{ item_members : "shared with"
    items ||--o{ item_circles : "shared with"
    items ||--o| documents : "is a"
    items ||--o| files : "is a"
    documents ||--o{ attachments : has
    files ||--o{ attachments : "is on"
    documents ||--|{ document_versions : "all versions"
    files ||--|{ file_versions : "all versions"
    blobs |o--o{ file_versions : "contents of"
    items {
        uuid id PK
        text kind "document or file"
        text space
        text folder "such as Travel/2026"
        boolean ask_first "the mark"
        timestamp archived_at
        timestamp deleted_at "in the trash since"
    }
    item_members {
        uuid item_id FK
        uuid user_id FK
        text role "read, write or owner"
        timestamp added_at "history from here on"
    }
    item_circles {
        uuid item_id FK
        text circle FK
        text access
        timestamp added_at "history from here on"
    }
    documents {
        uuid item_id PK
        text title
        text body "encrypted if marked"
        text tags
        timestamp ends_on "for example expiry"
        integer version
    }
    files {
        uuid item_id PK
        text name "one for all versions"
        text description
    }
    attachments {
        uuid document_id FK
        uuid file_id FK
        uuid attached_by
        timestamp attached_at
    }
    document_versions {
        uuid id PK "exact version"
        uuid document_id FK
        integer version "1, 2, 3"
        text title
        text body "encrypted if marked"
        uuid created_by
        timestamp deleted_at
    }
    file_versions {
        uuid id PK "exact version"
        uuid file_id FK
        integer revision "1, 2, 3"
        text checksum FK
        text mime_type
        timestamp replaced_at "empty means current"
        timestamp deleted_at
    }
    blobs {
        text sha256 PK
        text uri "where it is stored"
    }
```

| Column | Why it matters |
| --- | --- |
| `items.id` | Sharing, place, the mark, archive and trash belong to it. They apply to all versions |
| `items.folder` | The place in the space. Only for sorting, so nothing is decided by this name |
| `file_versions.id`, `document_versions.id` | One exact version. An approval of an assistant points to it, so it ends with the next version |
| `replaced_at` | Empty for the current version. Only one version can be current |
| `added_at` | When a person or circle got access. Versions replaced before that stay hidden |
| `checksum` | Finds the stored contents. Files with the same contents share them |
| `deleted_at` | Starts the days in the trash. `myctx gc` goes by it |

Compared with today:

| Table | Change |
| --- | --- |
| `items`, `attachments` | New |
| `item_members`, `item_circles` | The sharing tables of documents, now also for files |
| `documents` | Space and archive move to `items`. The current text stays here, so search reads one table |
| `document_versions` | New. One row for each version, also the current one. Earlier texts are in the change log today |
| `files` | The files of `vault.entries` |
| `file_versions` | Stays. The file name and description move to `files` |
| `vault.entries`, `field_versions` | Go away, after the upgrade moved their values |

When this decision is accepted, decision 0016 gets a note: the name of a file no longer belongs to
the version, and fields and `vault.entries` go away.

## 3. Steps

Each step is its own pull request:

1. The name belongs to the file, and can be changed.
2. The trash and `myctx gc`.
3. Items and attachments, only in the database. Each file gets the space, people and circles of its
   document, with the same dates. Nobody gains or loses access. The limits of assistants are copied
   too.
4. Files without a document, attaching and sharing one file, in the console and in MCP tools.
5. Folders.
6. Document versions in their own table.
7. The mark for a whole document, with its text encrypted.
8. Move the fields into marked documents and remove them, also from the console and the MCP tools.

## 4. Alternatives

- **Turn a file into its own document when it is needed alone.** Needs no new access rules. But a
  file still cannot be on two documents, and a folder of scans becomes many empty documents.
- **Attaching gives access.** Less to click, but adding a file to a shared document would show it
  to people nobody thought of, and access would depend on every document it is on.
- **Separate tables for documents and files, without a base table.** Sharing, place, the mark,
  archive and trash would exist twice, and the two would grow apart.
- **A table of folders.** A folder could be empty, and a rename would change one row. But it is one
  more thing with its own rules for deleting, moving and loops. If a folder ever needs something of
  its own, such as a description, the table can be made from the texts.
- **Items inside items.** A document could then hold files and replace folders and attachments. But a
  scan could be in only one document, and someone may see an item without the one it is in.
- **Folders that give access.** Familiar from cloud drives, but moving an item would silently change
  who sees it. [Decision 0001](0001-access-model.md) rejected this too. A circle does it openly.
- **Keep secret fields.** An assistant would get one number instead of the whole text, and the text
  around it could stay open. But they are a second way to do the same thing, with their own tables,
  screens, history and approvals. Who wants the split can use two linked documents.
- **Mark a document without encrypting its text.** Less to build, and its text could be searched. But
  passwords would be readable in every copy of the database.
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
  the key for secrets is left for later.
- An approval gives the assistant, and the service it runs on, the whole text and not one value.
- Step 8 cannot be reverted exactly after people changed the new documents, so a revert must stop.
  MCP tools that ask for a field by name stop working.

## 6. Open questions

- How do the Docker installations run `myctx gc` every day?
- Until document versions have their own table, earlier texts are only in the change log. Can step 2
  delete a whole document but not one of its earlier versions?
