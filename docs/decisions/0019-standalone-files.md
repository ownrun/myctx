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
mark, under one set of rules. For example:

```mermaid
flowchart TB
    accTitle: Documents, files and fields
    accDescr: The document Dad's passport contains a plain field and a marked field. Two scans are attached to it. The front scan is also attached to the document Visa application. The file lease.pdf is attached to nothing.
    subgraph P["Document: Dad's passport"]
        direction LR
        P1["Field<br>country<br>(plain)"]
        P2["Field<br>number<br>(marked)"]
    end
    V["Document:<br>Visa application"]
    B(["File:<br>scan-back.pdf"])
    F(["File:<br>scan-front.pdf"])
    L(["File:<br>lease.pdf<br>(on no document)"])
    P ---|attached| B
    P ---|attached| F
    V ---|attached| F
    classDef document fill:#dbeafe,stroke:#1d4ed8,color:#111827
    classDef file fill:#dcfce7,stroke:#15803d,color:#111827
    classDef field fill:#fef9c3,stroke:#a16207,color:#111827
    class P,V document
    class B,F,L file
    class P1,P2 field
```

Documents are blue, files are green. The yellow fields are inside their document and cannot leave it.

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

- A new file is private to the person who uploads it.
- Only an owner of a file can share it. The count in a question covers only files that the person
  who is asked can share.
- MCP tools say who cannot see the file. Sharing it is a separate call that the person asks for.
- An import has nobody to ask. Its documents and files both go to the place that the person chose
  for the source.
- An assistant that is limited to some documents can be limited to some files in the same way.

### 2.2 Versions and names

A document, a file and a field each have their own versions. A version never changes. A new one is
added, and the one before it stays in the history.

| | Makes a new version | Makes none |
| --- | --- | --- |
| **Document** | Saving another title, text, tag or date | Sharing, attaching, marking, archiving or moving it. Today the last two make one |
| **File** | An explicit Replace, or restoring an earlier version | Renaming, a new description, sharing, attaching or marking it |
| **Field** | Saving another value | Saving the same value again |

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

The picture shows the important columns, not all of them.

```mermaid
erDiagram
    accTitle: Tables for items, fields, versions and contents
    accDescr: An item is a document or a file and holds access, mark, archive and trash. Documents have fields and earlier versions. Attachments join documents and files. Files have versions that point to stored contents. Fields have versions that hold a value.
    items ||--o{ item_members : "shared with"
    items ||--o{ item_circles : "shared with"
    items ||--o| documents : "is a"
    items ||--o| files : "is a"
    documents ||--o{ fields : contains
    documents ||--o{ attachments : has
    files ||--o{ attachments : "is on"
    documents ||--o{ document_versions : "earlier texts"
    fields ||--|{ field_versions : "all values"
    files ||--|{ file_versions : "all versions"
    blobs |o--o{ file_versions : "contents of"
    items {
        uuid id PK
        text kind "document or file"
        text space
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
        text body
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
    fields {
        uuid id PK
        uuid document_id FK
        text name
        boolean ask_first "the mark"
        timestamp archived_at
        timestamp deleted_at
    }
    document_versions {
        uuid document_id FK
        integer version
        text title
        text body
        uuid created_by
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
    field_versions {
        uuid id PK "exact version"
        uuid field_id FK
        integer revision "1, 2, 3"
        text value "encrypted if marked"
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
| `items.id` | Sharing, the mark, archive and trash point to it. They apply to all versions |
| `file_versions.id`, `field_versions.id` | One exact version. An approval of an assistant points to it, so it ends with the next version |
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
| `document_versions` | New. Earlier texts are in the change log today |
| `files`, `fields` | `vault.entries`, split in two |
| `file_versions`, `field_versions` | Stay. The file name and description move to `files` |

`vault.entries` was right while a file and a field both lived in a document. When this decision is
accepted, decision 0016 gets a note: the name of a file no longer belongs to the version, and files
and fields get separate tables.

## 3. Steps

Each step is its own pull request:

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
- A version never changes. When a plain field gets the mark, its earlier values are not encrypted.
  Are they encrypted in place, as an exception, or are all values encrypted from the start?
