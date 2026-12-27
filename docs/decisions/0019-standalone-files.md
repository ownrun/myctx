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

**A document and a file are the same thing, a record, and are rows of one table.** The console still
says document and file. Record is the word for both, in the code and in this text. Their versions are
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
    accTitle: Records with prefixes, and attachments
    accDescr: Mom's space has records with the prefixes Travel and House. Travel holds the document Dad's passport, the document Visa application and the file scan-front.pdf. The file is attached to both documents. House holds the file lease.pdf, which is attached to nothing.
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

Documents are blue, files are green. A prefix says where a record is. An attachment says what belongs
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
- Replace keeps the name and the description. If the type changes, the ending follows.
- The description of a file is the only part of a version that can change without a new one.
- Equal contents are stored once, as in [decision 0015](0015-shared-contents.md). Here versions 1 and 3
  share theirs.
- A person sees what was current when they got access, and everything after that. For files it is so
  today. For documents the text that was current that day is new in their history. They could read it
  then. What is hidden today because a document moved between spaces stays hidden.
- Each change of a record, also one that makes no version, counts up its `revision`. A save names the
  revision it is based on, so two people cannot overwrite each other, as today.

### 2.3 Sensitive records

A document or a file can be **sensitive**. This replaces "secret". It decides what an assistant may
find and when it must ask. It does not change how the record is stored.

| | Ordinary | Sensitive |
| --- | --- | --- |
| An assistant finds it by title, prefix and tags | Yes | Yes |
| An assistant finds it by its text | Yes | No |
| An assistant reads it | Yes | Asks the person first, and each read is logged |
| Text goes to an outside service for search by meaning | If configured | Never |
| People with access search and read it in the console | Yes | Yes |

- **An assistant can always find what it may ask for.** It gets the ID with the title, and asks with it.
  Without access to files, every file behaves like a sensitive one: the assistant finds its name and
  asks for this one file. Today it learns only the names of secret files.
- Two things stay hidden, because there is nobody it could ask or the person chose it: what the person
  cannot see, and, if the person limited the assistant to selected documents or circles, everything
  else.
- Finding and reading are [two layers](#28-access-rules) in the database. The text is not in the row
  that an assistant finds. Only the console can make a record ordinary again.
- An approval is for one version. **Always allow** ends when there is a new one, or when the title or
  text of the record changes.
- Making a record sensitive deletes its vectors from outside models and its search aliases.
- Each record is sensitive for itself. Making a document sensitive offers the same for its files.
- **The text stays plain in the database**, like every other text. Contents of files are encrypted by
  their store, as in [decision 0003](0003-blob-encryption.md).

**Secret fields go away.** A passport or a login is a document: the number is in its text, the expiry
is its end date, the scans are attached, and it is sensitive. An assistant asks once and reads what
it needs.

The upgrade moves the fields of a document into a new sensitive document, linked to the old one, with
the same place, people and circles. The text that is open today stays open, and an assistant still
has to ask for the values.

- `myctx db migrate` moves them in the same transaction as everything else. If the database has
  fields, it needs the key. If it cannot read one value, nothing changes.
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
    accDescr: A record in use can be archived and restored at any time. Deleting moves it to the trash, where owners can restore it for 30 days. After the days, or with Delete now, nobody can open or restore it. The next run of myctx gc removes it with its contents.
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

- A record or one of its earlier versions can be deleted.
- Only owners delete and restore, and only in the console. Assistants cannot.
- Approvals end at once, and a restore does not bring them back.
- Deleting a document offers to delete its files. They are not preselected.
- **Delete now** skips the days. From then on nobody can open or restore the record.
- The day on which a record goes is saved when it is deleted. A later change of the setting does not
  bring back what was already gone.
- The current version cannot be deleted alone, only an earlier one or the whole record.
- If another record has taken the import key in the meantime, a restored record loses its own.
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

A record can have a prefix, like an object in S3. The console shows the prefixes as a tree, split at
each `/`.

| Space | Prefix | Record |
| --- | --- | --- |
| Mom | `Travel/2026` | Visa application (document) |
| Mom | `Travel/2026` | scan-front.pdf (file) |
| Mom | `House` | lease.pdf (file) |
| Mom | empty | Shopping list (document) |

- **A record has one prefix or none.** For everything else there are tags.
- **A prefix gives no access.** It sorts the records of one space. Someone who got a single record from
  another space finds it under "Shared with me", without the prefix.
- A prefix exists as long as a record has it.
- **Each record has its own prefix**, and it is changed on that record, like its title. Nothing changes the
  prefix of several records at once.
- Lists, suggestions, counts and the filter use the prefix only for people who belong to the space.
  Otherwise searching for `Medical` would tell Bob where his record is.
- The console and the MCP tools suggest prefixes that exist, and `travel` finds `Travel`, so one
  prefix does not become two.
- Moving a record to another space changes who can see it, and stays a separate action for owners. It
  loses its prefix, unless they pick a new one.
- Search can be limited to a prefix and what is below it, and results show the prefix.

### 2.6 Versions, pages and chunks

These are three different numbers. For example, `lease.pdf` was replaced once:

```mermaid
flowchart LR
    accTitle: From a record to a chunk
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
| Version | How often the record was replaced or saved | Somebody replaces the file or saves the text |
| Page | The pages inside one version of a file. A document has only page 0, its title and text. For a file, page 0 is its name and description | Never. A new version has its own pages |
| Chunk | The pieces of one page, or of the title and text of a record. Each has one vector for each model | The text it was cut from changes |

- **Pages and chunks point to a version, and have no version of their own.** So a result always comes from exactly one
  version, and an old chunk cannot be taken for a new one.
- **A chunk is a fixed number of characters**, and starts a little before the end of the one before
  it, so a sentence at the edge is not lost. The [indexer](../../server/myctx-store/src/embeddings/index.rs)
  sets both sizes. For a document, the title goes to the model with each chunk. The row keeps only the positions
  and the vector, not the text.
- Chunks are made from the text and can be made again at any time. Nobody edits them.
- **Only the current version has pages and chunks**, as today. The save that makes a new version
  deletes those of the old one, and the worker makes new ones shortly after. Until then the record is found by its words,
  but not by meaning.
- If only tags or dates changed, the chunks move to the new version, and nothing is sent to the
  model. A new name or description of a file replaces only its page 0.
- An earlier version that is restored is read and cut again.
- **A chunk can have a vector from several models**, one row for each. That is how a new model is
  prepared while the old one still answers searches. One model is active at a time, because distances
  of different models cannot be compared.
- Long texts are cut like this already today. This stays, and becomes the same for every record. A result shows the page and the chunk that matched.
- The tag `no-embed` and the choice whether files are read stay in force. In the upgrade a file gets the
  tag from its document.
- Text that came with an import cannot be read again from the file, so it stays with its version.
- Sensitive records get vectors only from a model that runs on the same server, and assistants do not
  get matches from them.

### 2.7 Tables

`documents` becomes `records`, and each file becomes a row in it and keeps its ID. Sharing, links, the
limits of assistants and search point to that table already, so files use the same rules and only the
rights needed to read them differ. The picture shows the important columns, not all of them.

```mermaid
erDiagram
    accTitle: Tables for records, sharing, versions, chunks and contents
    accDescr: All documents and files are rows of the table records, which holds title, place, sensitivity, archive and trash. People, circles and links belong to a record. A record has versions. The version of a document holds its text, the version of a file holds its description and points to stored contents. Pages and chunks belong to a version.
    records ||--o{ record_members : "shared with"
    records ||--o{ record_circles : "shared with"
    records ||--o{ record_links : "from and to"
    records ||--|{ record_versions : "all versions"
    blobs |o--o{ record_versions : "contents of a file"
    record_versions ||--o{ record_pages : "if a file"
    record_versions ||--o{ record_chunks : "cut into"
    records {
        uuid id PK
        text kind "document or file"
        text title "or file name"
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
    record_members {
        uuid record_id FK
        uuid user_id FK
        text role "read, write or owner"
        timestamp added_at "history from here on"
    }
    record_circles {
        uuid record_id FK
        text circle FK
        text access
        timestamp added_at "history from here on"
    }
    record_links {
        uuid from_id FK
        uuid to_id FK
        text relation "attachment or another word"
    }
    record_versions {
        uuid id PK "exact version"
        uuid record_id FK
        text kind "same as the record"
        integer version "1, 2, 3"
        text title "document only"
        text body "or description of a file"
        text tags "document only, also dates"
        text checksum FK "file only"
        text external_uri "file only, link instead of contents"
        text mime_type "file only"
        timestamp replaced_at "empty means current"
        timestamp purge_at "gone from this day"
    }
    record_pages {
        uuid version_id FK
        uuid record_id FK
        integer page_no
        integer extractor "how it was read"
        text body "words on the page"
    }
    record_chunks {
        uuid version_id FK
        uuid record_id FK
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
| `records.id` | Sharing, links, place, sensitivity, archive and trash belong to it. They apply to all versions |
| `records.kind` | Decides which rights an assistant needs to read it without asking. Lists filter by it. It never changes, and the versions of a record must have the same one |
| `records.title` | 300 characters for a document and 1024 for a file, as today |
| `record_versions.body` | The text is only here, not in `records`. So finding a record never shows its text |
| `records.revision` | Finds two people who save at once, also when no version is made |
| `records.prefix` | The place in the space. Only for sorting, so nothing is decided by this name |
| `record_versions.id` | One exact version. Pages, chunks and the approvals of assistants point to it. An approval ends with the next version |
| `replaced_at` | Empty for the current version. Only one version can be current |
| `added_at` | When a person or circle got access. Versions replaced before that stay hidden |
| `checksum` | Finds the stored contents. Files with the same contents share them |
| `purge_at` | The day in the trash is over. `myctx gc` and every read go by it |
| `record_id` of a chunk | The same record as its version. It saves a join in each search |

Compared with today:

| Table | Change |
| --- | --- |
| `records` | `documents` with a new name, and a row for each file |
| `record_members`, `record_circles`, `record_links` | The tables of documents with a new name |
| `record_versions` | `file_versions`, and a row for each version of a document. The current text is in `documents` today, and earlier texts are in the change log. The name of a file moves to `records` |
| `record_pages` | `file_pages` with a new name |
| `record_chunks` | The two tables for vectors, `document_embeddings` and `target_embeddings`, in one |
| `blobs` | Stays as it is |
| `vault.entries`, `field_versions` | Go away |

**The schema `vault` goes away.** It is no longer a border: the same database role reads `context` and
`vault`, and the row rules protect both. Its other tables, for assistants and approvals, move to
`context` with their contents. Two names stay:

- The rights `vault:read` and `vault:write` in the tokens of assistants. Another name would disconnect
  every assistant.
- `vault.files` and similar names in old entries of the change log.

### 2.8 Access rules

The roles of the database stay: the server works as `myctx_user`, and PostgreSQL checks each row.
**The rules for people stay too**: read, write or owner, given to a person or through a circle. They
now look at the record itself, also for a file.

**There are two layers, and each is a set of tables.** PostgreSQL hides rows and not columns, so what
may be found and what may be read cannot be in one row.

| Layer | Tables | An assistant gets a row if |
| --- | --- | --- |
| Find | `records` with its links and tags, and the search index of titles | The person can see the record, and it is within the limits of the assistant |
| Read | `record_versions`, `record_pages`, `record_chunks`, `blobs`, and the search index of texts | It can find the record, **and** it has the right for this kind, the record is not sensitive, and the version was not replaced before the person got access |

- The rules of the second layer ask the first one, so a mistake in a query cannot skip it.
- For people in the console, both layers show the same records.
- A sensitive record is refused to every assistant in the second layer. An approved read goes through
  one function, which checks the approval and logs the read, as for secret files today.
- Finding needs `context:read`. A token that has only `vault:read` finds only files.

What changes:

| Rule | Today | New |
| --- | --- | --- |
| Who sees a file | Everybody who sees its document | Everybody the file is shared with |
| An assistant without `vault:read` | Sees no files, only names of secret ones | Finds each file by name and can ask for it |
| A sensitive document | Does not exist | An assistant reads it only with an approval |
| A sensitive file | The console, or an approval | The same |
| In the trash | Does not exist | Only owners, and nobody after the last day |
| Earlier versions of a document | Rules of the change log | The same rule as for files |
| Deleting rows for good | Nobody | Only the database owner, with `myctx gc` |

Each rule gets a test that allows and one that denies. [Permissions](../permissions.md) changes in the
same pull request.

## 3. Building and upgrading

**First a prototype that is thrown away.** On many files and shares it measures search, lists, the
number of rows and locks when someone leaves a circle, and what each person and assistant sees before
and after. If it is too slow, the design changes before anything is built.

**Then everything in one pull request**: the tables and rules, the server, the console, the MCP tools,
moving the fields, and the trash with `myctx gc` and its service in the Compose files. So there is one
upgrade, and no time in which half of the rules are old. With the old console, for example, Bob would
keep the files of a document that is no longer shared with him, and nobody would notice.

**What the upgrade copies** for each file:

- The space, people and circles of its document, with the dates of their access, and the limits of
  assistants.
- The tag `no-embed`.
- The archive. A file that was archived before someone got access stays hidden from them. A file of an
  archived document is archived too, on the day of the upgrade, so the same people can still open it.
- Its entries in the change log, which then follow the file and not the document.

A file that becomes a record does not count as a document in the quota.

## 4. Alternatives

- **A base table, and a table each for documents and files.** No column would be empty. But a file
  has a name, a description, tags and dates too, so little is left that differs, and every list needs
  a join.
- **A table of versions for documents and one for files.** No column would be empty. But approvals,
  chunks and the trash all point to one exact version, and each would need two columns for it.
- **Turn a file into its own document when it is needed alone.** Needs no new access rules. But a
  file still cannot be on two documents, and a folder of scans becomes many empty documents.
- **Title and text in one row, and a function that returns only the title.** Search would need no join.
  But each query, view and preview must remember to use the function.
- **A database role for each layer.** A forgotten row rule would then still be stopped. But one request
  often needs both, and [decision 0016](0016-vault-entries-and-versions.md) works with one role.
- **Attaching gives access.** Less to click, but adding a file to a shared document would show it
  to people nobody thought of, and access would depend on every document it is on.
- **A table of folders.** A folder could be empty, and renaming it would change one row. But it is one
  more thing with its own rules for deleting, moving and loops. If a folder ever needs something of
  its own, such as a description, the table can be made from the prefixes.
- **Records inside records.** A document could then hold files and replace prefixes and attachments. But a
  scan could be in only one document, and someone may see a record without the one it is in.
- **Prefixes that give access.** Familiar from folders in cloud drives, but moving a record would silently change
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

- One large pull request is harder to review. It is built in commits that can be read one by one.
- The upgrade changes what the access rules work on. The comparison from the prototype runs again on a
  database with real sharing before it is merged.
- The order of locks in [decision 0018](0018-locking.md) becomes circle, records by ID, version. Actions
  on many records must follow it.
- Search and previews need a join to get the text. The prototype measures it.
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
- **The upgrade cannot be reverted once it moved fields**, because the values are no longer encrypted,
  or once something was deleted, or a file is shared differently from its document. `myctx db revert`
  stops then. The way back is a backup, so the upgrade guide asks for one.
- MCP tools that ask for a field by name stop working after the upgrade.
- The trash replaces Erase, proposed in [#322](https://github.com/ownrun/myctx/pull/322).
- When this decision is accepted, decision 0016 gets a note: the name of a file no longer belongs to
  the version, and fields and `vault.entries` go away.
