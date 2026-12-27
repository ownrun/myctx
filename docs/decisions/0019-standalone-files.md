# Keep documents and files in one table

**Proposed.** Nothing is built. It changes parts of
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

**A document and a file are the same thing, an item, and are rows of one table.** Their versions are
rows of one table too. Only what a version holds is different: a text or a stored file.

| | Document | File |
| --- | --- | --- |
| Title | Title | File name |
| Text | What people write | Description |
| Space, prefix, tags, dates | Yes | Yes |
| People and circles it is shared with | Yes | Yes |
| Sensitive, archive, trash | Yes | Yes |
| A version holds | The text | The contents |

For example:

```mermaid
flowchart TB
    accTitle: Items with prefixes, and attachments
    accDescr: Mom's space has items with the prefixes Travel and House. Travel holds the document Dad's passport, the document Visa application and the file scan-front.pdf. The file is attached to both documents. House holds the file lease.pdf, which is attached to nothing.
    subgraph S["Space: Mom"]
        subgraph T["Prefix: Travel"]
            P["Document:<br>Dad's passport"]
            V["Document:<br>Visa application"]
            F(["File:<br>scan-front.pdf"])
        end
        subgraph H["Prefix: House"]
            L(["File:<br>lease.pdf<br>(on no document)"])
        end
    end
    P ---|attached| F
    V ---|attached| F
    classDef document fill:#dbeafe,stroke:#1d4ed8,color:#111827
    classDef file fill:#dcfce7,stroke:#15803d,color:#111827
    classDef prefix fill:#f3f4f6,stroke:#6b7280,color:#111827
    classDef space fill:#ffffff,stroke:#6b7280,color:#111827
    class P,V document
    class F,L file
    class T,H prefix
    class S space
    linkStyle default stroke:#15803d
```

Documents are blue, files are green. A prefix says where an item is. An attachment says what belongs
together, also across prefixes.

### 2.1 Attaching gives no access

An attachment is a link from a document to a file, like the links between documents today. A file
can be on no document, on one or on many. **Only the people and circles a file is shared with can
see it.** Someone who cannot see a file does not learn that it is attached.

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
- The rights of an assistant follow the kind, as today: documents need `context`, files need `vault`.
  An assistant without access to files finds none, not even their names.
- An import has nobody to ask. Its documents and files both go to the place that the person chose
  for the source.

### 2.2 Versions and names

A version never changes. A new one is added, and the one before it stays in the history.

| | Makes a new version | Makes none |
| --- | --- | --- |
| **Document** | Saving another title, text, tag or date | Sharing, attaching, archiving, moving, or making it sensitive |
| **File** | An explicit Replace, or restoring an earlier version | The same, and also a new name, description, tag or date |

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
- Replace keeps the name. If the type changes, the ending follows.
- Equal contents are stored once, as in [decision 0015](0015-shared-contents.md). Here versions 1 and 3
  share theirs.
- A person sees what was current when they got access, and everything after that. For files it is so
  today. For documents the text that was current that day is new in their history. They could read it
  then. What is hidden today because a document moved between spaces stays hidden.
- Each change of an item, also one that makes no version, counts up its `revision`. A save names the
  revision it is based on, so two people cannot overwrite each other, as today.

### 2.3 Sensitive items

A document or a file can be **sensitive**. This replaces "secret". It decides what an assistant may
find and when it must ask. It does not change how the item is stored.

| | Ordinary | Sensitive |
| --- | --- | --- |
| An assistant finds it by title, prefix and tags | Yes | Yes |
| An assistant finds it by its text | Yes | No |
| An assistant reads it | Yes | Asks the person first, and each read is recorded |
| Text goes to an outside service for search by meaning | If configured | Never |
| People with access search and read it in the console | Yes | Yes |

- An assistant cannot read the row of a sensitive item. The database gives it only title, prefix, tags
  and dates through one function, as for the names of secret files today. The change log, the history
  and previews follow the same rule. Only the console can make an item ordinary again.
- An approval is for one version. **Always allow** ends when there is a new one, or when the title or
  text of the item changes.
- Making an item sensitive deletes its vectors from outside models and its search aliases.
- Each item is sensitive for itself. Making a document sensitive offers the same for its files.
- **The text stays plain in the database**, like every other text. Contents of files are encrypted by
  their store, as in [decision 0003](0003-blob-encryption.md).

**Secret fields go away.** A passport or a login is a document: the number is in its text, the expiry
is its end date, the scans are attached, and it is sensitive. An assistant asks once and reads what
it needs.

The upgrade moves the fields of a document into a new sensitive document, linked to the old one, with
the same place, people and circles. The text that is open today stays open, and an assistant still
has to ask for the values.

- A command with the key decrypts them, not a migration. The migration that drops the old tables
  stops if one value was not moved.
- The new document gets one version for each time a field was saved or removed, with the original
  dates. So a password that was removed before Bob got access stays hidden from him.
- All approvals for fields end. Otherwise an approval for one field would open the whole document.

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

- An item or one of its earlier versions can be deleted.
- Only owners delete and restore, and only in the console. Assistants cannot.
- Approvals end at once, and a restore does not bring them back.
- Deleting a document offers to delete its files. They are not preselected.
- **Delete now** skips the days. From then on nobody can open or restore the item.
- The day on which an item goes is saved when it is deleted. A later change of the setting does not
  bring back what was already gone.
- The current version cannot be deleted alone, only an earlier one or the whole item.
- If another item has taken the import key in the meantime, a restored item loses its own.
- The change log keeps the title, who deleted it and when, for the people who owned it. It loses
  texts, checksums and descriptions, because a short text can be guessed from its checksum.

**One command cleans up.** `myctx gc` replaces `gc-blobs`, which stays as another name for it:

1. Remove everything in the trash whose days are over, with its shares, links, approvals, page text and
   search data. Give back its quota, and rebuild the list of words for typing errors.
2. Delete stored contents that nothing uses any more, with the same grace period as today. An upload
   always writes its contents again, so it never depends on an old copy that is about to go.

It runs once a day as the database owner, so neither the server nor the worker gets the right to
delete. It must not run during a backup. On a host, a timer starts it. The Compose files get a
service that does. If it does not run, the trash shows what is overdue.

The console says what deleting cannot do: backups keep a copy until they expire, people and
assistants may have copied it, and an import can bring it back. **A password that leaked must still
be changed.**

### 2.5 Prefixes

An item can have a prefix, like an object in S3. The console shows the prefixes as a tree, split at
each `/`.

| Space | Prefix | Item |
| --- | --- | --- |
| Mom | `Travel/2026` | Visa application (document) |
| Mom | `Travel/2026` | scan-front.pdf (file) |
| Mom | `House` | lease.pdf (file) |
| Mom | empty | Shopping list (document) |

- **An item has one prefix or none.** For everything else there are tags.
- **A prefix gives no access.** It sorts the items of one space. Someone who got a single item from
  another space finds it under "Shared with me", without the prefix.
- A prefix exists as long as an item has it.
- Renaming a prefix changes all items that have it or a longer one below it, in one step. If the
  person cannot write one of them, nothing changes.
- Lists, suggestions, counts and the filter use the prefix only for people who belong to the space.
  Otherwise searching for `Medical` would tell Bob where his item is.
- The console and the MCP tools suggest prefixes that exist, and `travel` finds `Travel`, so one
  prefix does not become two.
- "Share everything here" is offered as one action on the items that have the prefix now. It does
  not cover what is added later. For that, use the space of a circle.
- Moving an item to another space changes who can see it, and stays a separate action for owners. It
  loses its prefix, unless they pick a new one.
- Search can be limited to a prefix and what is below it, and results show the prefix.

### 2.6 Versions, pages and chunks

These are three different numbers. For example, `lease.pdf` was replaced once:

```mermaid
flowchart LR
    accTitle: From an item to a chunk
    accDescr: The file lease.pdf has two versions. Version 1 is replaced. It keeps its stored contents, but its pages and chunks are deleted. Version 2 is current and has page 1, which is cut into two chunks, and page 2, which is one chunk. Search uses only the chunks of version 2.
    I(["File:<br>lease.pdf"]) --> V1["Version 1<br>replaced"]
    I --> V2["Version 2<br>current"]
    V1 --> O["Stored contents only,<br>no pages or chunks,<br>not searched"]
    V2 --> P1["Page 1"]
    V2 --> P2["Page 2"]
    P1 --> C1["Chunk 1"]
    P1 --> C2["Chunk 2"]
    P2 --> C3["Chunk 1"]
    classDef file fill:#dcfce7,stroke:#15803d,color:#111827
    classDef current fill:#15803d,stroke:#15803d,color:#ffffff
    classDef old fill:#f3f4f6,stroke:#6b7280,color:#111827
    class I file
    class V2 current
    class V1,O old
    class P1,P2,C1,C2,C3 file
```

| Number | Counts | Changes when |
| --- | --- | --- |
| Version | How often the item was replaced or saved | Somebody replaces the file or saves the text |
| Page | The pages inside one version of a file. A document has only page 0, its title and text. For a file, page 0 is its name and description | Never. A new version has its own pages |
| Chunk | The pieces of one page, or of the title and text of an item. Each has one vector for each model | The text it was cut from changes |

- **Pages and chunks point to a version, and have no version of their own.** So a result always comes from exactly one
  version, and an old chunk cannot be taken for a new one.
- **A chunk is a fixed number of characters**, and starts a little before the end of the one before
  it, so a sentence at the edge is not lost. The [indexer](../../server/myctx-store/src/embeddings/index.rs)
  sets both sizes. For a document, the title goes to the model with each chunk. The row keeps only the positions
  and the vector, not the text.
- Chunks are made from the text and can be made again at any time. Nobody edits them.
- **Only the current version has pages and chunks**, as today. The save that makes a new version
  deletes those of the old one, and the worker makes new ones shortly after. Until then the item is found by its words,
  but not by meaning.
- If only tags or dates changed, the chunks move to the new version, and nothing is sent to the
  model. A new name or description of a file replaces only its page 0.
- An earlier version that is restored is read and cut again.
- **A chunk can have a vector from several models**, one row for each. That is how a new model is
  prepared while the old one still answers searches. One model is active at a time, because distances
  of different models cannot be compared.
- Long texts are cut like this already today. This stays, and becomes the same for every item. A result shows the page and the chunk that matched.
- The tag `no-embed` and the choice whether files are read stay in force. In the upgrade a file gets the
  tag from its document.
- Text that came with an import cannot be read again from the file, so it stays with its version.
- Sensitive items get vectors only from a model that runs on the same server, and assistants do not
  get matches from them.

### 2.7 Tables

`documents` becomes `items`, and each file becomes a row in it and keeps its ID. Sharing, links, the
limits of assistants and search point to that table already, so files use the same rules and only the
rights needed differ. The picture shows the important columns, not all of them.

```mermaid
erDiagram
    accTitle: Tables for items, sharing, versions, chunks and contents
    accDescr: All documents and files are rows of the table items, which holds title, text, place, sensitivity, archive and trash. People, circles and links belong to an item. An item has versions. The version of a document holds its text, the version of a file points to stored contents. Pages and chunks belong to a version.
    items ||--o{ item_members : "shared with"
    items ||--o{ item_circles : "shared with"
    items ||--o{ item_links : "from and to"
    items ||--|{ item_versions : "all versions"
    blobs |o--o{ item_versions : "contents of a file"
    item_versions ||--o{ item_pages : "if a file"
    item_versions ||--o{ item_chunks : "cut into"
    items {
        uuid id PK
        text kind "document or file"
        text title "or file name"
        text body "or description"
        text space
        text prefix "such as Travel/2026"
        text tags
        timestamp ends_on "for example expiry"
        boolean sensitive "assistants ask first"
        integer revision "counts each change"
        timestamp archived_at
        timestamp deleted_at "in the trash since"
        timestamp purge_at "gone from this day"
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
    item_links {
        uuid from_id FK
        uuid to_id FK
        text relation "attachment or another word"
    }
    item_versions {
        uuid id PK "exact version"
        uuid item_id FK
        text kind "same as the item"
        integer version "1, 2, 3"
        text title "document only"
        text body "document only"
        text tags "document only, also dates"
        text checksum FK "file only"
        text external_uri "file only, link instead of contents"
        text mime_type "file only"
        timestamp replaced_at "empty means current"
        timestamp purge_at "gone from this day"
    }
    item_pages {
        uuid version_id FK
        uuid item_id FK
        integer page_no
        integer extractor "how it was read"
        text body "words on the page"
    }
    item_chunks {
        uuid version_id FK
        uuid item_id FK
        text model "one row for each model"
        integer page_no "0 is the title and text"
        integer chunk_no "piece of that page"
        integer start_char "where it starts"
        integer end_char "where it ends"
        vector embedding
    }
    blobs {
        text sha256 PK
        text uri "where it is stored"
    }
```

| Column | Why it matters |
| --- | --- |
| `items.id` | Sharing, links, place, sensitivity, archive and trash belong to it. They apply to all versions |
| `items.kind` | Decides which rights are needed. Lists filter by it. It never changes, and the versions of an item must have the same one |
| `items.title` | 300 characters for a document and 1024 for a file, as today |
| `items.revision` | Finds two people who save at once, also when no version is made |
| `items.prefix` | The place in the space. Only for sorting, so nothing is decided by this name |
| `item_versions.id` | One exact version. Pages, chunks and the approvals of assistants point to it. An approval ends with the next version |
| `replaced_at` | Empty for the current version. Only one version can be current |
| `added_at` | When a person or circle got access. Versions replaced before that stay hidden |
| `checksum` | Finds the stored contents. Files with the same contents share them |
| `purge_at` | The day in the trash is over. `myctx gc` and every read go by it |
| `item_id` of a chunk | The same item as its version. It saves a join in each search |

Compared with today:

| Table | Change |
| --- | --- |
| `items` | `documents` with a new name, and a row for each file |
| `item_members`, `item_circles`, `item_links` | The tables of documents with a new name |
| `item_versions` | `file_versions`, and a row for each version of a document. Earlier texts are in the change log today. The name and description of a file move to `items` |
| `item_pages` | `file_pages` with a new name |
| `item_chunks` | The two tables for vectors, `document_embeddings` and `target_embeddings`, in one |
| `vault.entries`, `field_versions` | Go away |

## 3. Steps

**First a prototype that is thrown away.** On many files and shares it measures search, lists, the
number of rows and locks when someone leaves a circle, and what each person and assistant sees before
and after. If it is too slow, the design changes before anything is built.

Then each step is its own pull request:

1. One table, together with the server, the console and the MCP tools for sharing, attaching and
   renaming one file. It cannot be split: with the old console, Bob would keep the files of a document
   that is no longer shared with him, and nobody would notice. Secret files become sensitive files.
2. Prefixes.
3. Versions of documents in the table of versions. The change log stops keeping texts.
4. Sensitive documents.
5. Move the fields into sensitive documents and remove them, also from the console and the MCP tools.
6. The trash and `myctx gc`, with a service in the Compose files. It comes last, so it needs no rules
   for fields and for texts in the change log.

**What the first step copies** for each file:

- The space, people and circles of its document, with the dates of their access, and the limits of
  assistants.
- The tag `no-embed`.
- The archive. A file that was archived before someone got access stays hidden from them. A file of an
  archived document is archived too, on the day of the upgrade, so the same people can still open it.
- Its records in the change log, which then follow the file and not the document.

A file that becomes an item does not count as a document in the quota.

## 4. Alternatives

- **A base table, and a table each for documents and files.** No column would be empty. But a file
  has a name, a description, tags and dates too, so little is left that differs, and every list needs
  a join.
- **A table of versions for documents and one for files.** No column would be empty. But approvals,
  chunks and the trash all point to one exact version, and each would need two columns for it.
- **Turn a file into its own document when it is needed alone.** Needs no new access rules. But a
  file still cannot be on two documents, and a folder of scans becomes many empty documents.
- **Attaching gives access.** Less to click, but adding a file to a shared document would show it
  to people nobody thought of, and access would depend on every document it is on.
- **A table of folders.** A folder could be empty, and a rename would change one row. But it is one
  more thing with its own rules for deleting, moving and loops. If a folder ever needs something of
  its own, such as a description, the table can be made from the prefixes.
- **Items inside items.** A document could then hold files and replace prefixes and attachments. But a
  scan could be in only one document, and someone may see an item without the one it is in.
- **Prefixes that give access.** Familiar from folders in cloud drives, but moving an item would silently change
  who sees it. [Decision 0001](0001-access-model.md) rejected this too. A circle does it openly.
- **Keep secret fields.** An assistant would get one number instead of the whole text, and the text
  around it could stay open. But they are a second way to do the same thing, with their own tables,
  screens, history and approvals. Who wants the split can use two linked documents.
- **Encrypt the text of sensitive documents.** Passwords would stay unreadable in a copy of the
  database. But people could not search the text, and the server needs a key for it.
- **Delete at once.** Simple, but a mistake could only be undone from a backup.
- **Let the worker empty the trash.** Runs everywhere without a schedule, but gives a process that
  is always running the right to delete, and the contents would still need the other command.

## 5. Consequences

- Step 1 changes what the access rules work on. The comparison from the prototype runs again on a
  database with real sharing before it is merged.
- The order of locks in [decision 0018](0018-locking.md) becomes circle, items by ID, version. Actions
  on many items must follow it.
- Every list, search and tool for documents must leave out files, or show them on purpose. One
  forgotten place fills a list of documents with files.
- **Passwords that are encrypted in fields today become plain text** in the database and in its
  backups. The upgrade guide must say so, and backups should be encrypted.
- **Access can drift apart.** Bob can lose a document and still see its scans. The console needs one
  page with everything that a person can see.
- In a shared document, a new file is not visible to the others until it is shared.
- One forgotten place could show a sensitive text to an assistant: search, previews, search by
  meaning and the change log each need a test.
- An approval gives the assistant, and the service it runs on, the whole text and not one value.
- `myctx db revert` cannot bring back what was deleted. Step 1 can be reverted only while each file is
  on one document and has the same place, people and limits. Otherwise it stops. Step 5 cannot be
  reverted, because the values are no longer encrypted. The way back is a backup.
- MCP tools that ask for a field by name stop working after step 5.
- The trash replaces Erase, proposed in [#322](https://github.com/ownrun/myctx/pull/322).
- When this decision is accepted, decision 0016 gets a note: the name of a file no longer belongs to
  the version, and fields and `vault.entries` go away.
