# Keep documents and files in one table

**Accepted.** Built. It replaces the entries and secret fields of
[decision 0016](0016-vault-entries-and-versions.md) and the approvals of
[decision 0005](0005-secret-read-approvals.md). "Today" and "as today" in this text mean v0.1.10, the last
version before it. For the rules as they are now, see [permissions](../permissions.md). For the upgrade,
see the [changelog](../../CHANGELOG.md#upgrade-from-v0110).

**[Decision 0020](0020-console-and-assistant-actions.md#replaced) replaced some of its rules:** on versions of files,
archived files, quotas, approvals, levels, and what an assistant may do. That page lists the old rules. The text here has
the new ones.

If an earlier section and [what the prototype settled](#6-what-the-prototype-settled) or
[what the build settled](#7-what-the-build-settled) differ, the later one is right.

**Built in steps:** the [encryption of sensitive texts](#8-encryption-of-sensitive-texts).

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
see it.** Someone who cannot see a file does not learn that it is attached, also not from a count.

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
- An import has nobody to ask. Its documents and files both go to the space that the person or the
  assistant names for the import, and otherwise to the person's own space.

### 2.2 Versions and names

<a name="what-makes-a-version"></a>

A version never changes. A new one is added, and the one before it stays in the history.

| | Makes a new version | Makes none |
| --- | --- | --- |
| **Document** | Saving another title, text, tag or date | Sharing, attaching, archiving, moving, another prefix, or making it sensitive |
| **File** | The same, and an explicit Replace | The same |

For example, Mom replaces a lease with the signed one, and later goes back to the first:

```mermaid
flowchart LR
    accTitle: Versions of one file
    accDescr: The file lease.pdf has three versions. Version 2 replaced version 1. Restoring version 1 added version 3, which is current. Versions 1 and 3 use the same stored contents, version 2 uses other contents.
    subgraph L["File: lease.pdf (one list of people for all versions)"]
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

- **Only an explicit Replace gives a file new contents.** Every other upload is a new file, also
  when the name or the contents are the same.
- Replace keeps the name and the description. If the type changes, the ending follows.
- Equal contents are stored once, as in [decision 0015](0015-shared-contents.md). Here versions 1 and 3
  share theirs.
- A person sees what was current when they got access, and everything after that. For files it is so
  today. For documents the text that was current that day is new in their history. They could read it
  then. The change log leaves out some texts, because the document moved between spaces. The upgrade
  does not guess them, so these versions are missing in the history, as today.
- Each change of a record, also one that makes no version, counts up its `revision`. A save names the
  revision it is based on, so two people cannot overwrite each other, as today. A question in the console
  names the revisions of the document and of each ticked file, so it changes only what the person saw.

### 2.3 Sensitive records

A document or a file can be **sensitive**. This replaces "secret". It decides what an assistant may
find, when it must ask, and that the text is encrypted in the database.

| | Ordinary | Sensitive |
| --- | --- | --- |
| An assistant finds it by title, prefix and tags | Yes | Yes |
| An assistant finds it by its text | Yes | No |
| An assistant reads or changes it | As set for this assistant | Asks the person first, and each read is logged |
| Text goes to an outside service for search by meaning | If configured | Never |
| People with access read it in the console | Yes | Yes |
| People with access find it by its text | Yes | No, only by title, prefix, tags and dates |
| The text in the database and its backups | Readable | [Encrypted](#8-encryption-of-sensitive-texts) |

- **An assistant can always find what it may ask for.** It gets the ID with the title, and asks with it.
  An assistant that may not read files still finds their names, and asks for this one file. Today it learns only the names of secret files.
- Two things stay hidden, because there is nobody it could ask or the person chose it: what the person
  cannot see, and, if the person limited the assistant to selected documents or circles, everything
  else.
- Finding and reading are [two layers](#28-access-rules) in the database. The text is not in the row
  that an assistant finds. Only the person can make a record ordinary again, in the console or by
  [allowing one request](../actions.md#one-click).
- What a person can approve, and for how long, is in [2.9](#29-what-an-assistant-may-do).
- Making a record sensitive deletes its vectors and its search aliases.
- Each record is sensitive for itself. Making a document sensitive offers the same for its files.
- **The text is encrypted in the database**, see [section 8](#8-encryption-of-sensitive-texts). Contents of
  files are encrypted by their store, as in [decision 0003](0003-blob-encryption.md).

**Secret fields go away.** A passport or a login is a document: the number is in its text, the expiry
is its end date, the scans are attached, and it is sensitive. An assistant asks once and reads what
it needs.

The upgrade adds the fields of a document to the end of its text and marks the document as sensitive.
So there is one document for one thing, as for a new passport. The price is that an assistant has to
ask for the rest of the text too.

- `myctx db migrate` adds them in the same transaction as everything else. If the database has
  fields, it needs the key. If it cannot read one value, nothing changes.
- The history of the text and of the fields becomes one: a version for each time that either of them
  was saved, with the original dates. So a password that was removed before Bob got access stays hidden from him.
- A field that was removed is not in the current text, only in the earlier versions.
  A document with only removed fields is sensitive too, because its history can be read.
- All approvals for fields end. Otherwise an approval for one field would open the whole document.
  **Always allow** for a file stays, as reading until the person ends it.
- The values are bound to the ID of the document and the name of the field. So they are read with
  these, and compared once more before the old tables go away.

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
    accDescr: A record in use can be archived and restored at any time. Deleting moves it to the trash, where owners can restore it for 30 days, archived again if it was archived. After the days, or with Delete now, nobody can open or restore it. The next run of myctx gc removes it with its contents.
    InUse: In use
    Archived: Archived, kept forever
    Trash: In the trash, only owners see it
    Due: Closed, nobody can open or restore it
    [*] --> InUse
    InUse --> Archived: Archive
    Archived --> InUse: Restore
    InUse --> Trash: Delete
    Archived --> Trash: Delete
    Trash --> InUse: Restore, if it was in use
    Trash --> Archived: Restore, if it was archived
    Trash --> Due: 30 days are over, or Delete now
    Due --> [*]: Next run of myctx gc
```

- A record or one of its earlier versions can be deleted.
- Only owners delete and restore. An assistant can [ask the owner to delete](../actions.md#one-click), but it
  does not see the trash, also not that of its owner.
- What was archived is archived again after a restore.
- Approvals and open questions end at once, and a restore does not bring them back.
- Deleting a document offers to delete its files. They are not preselected.
- **Delete now** skips the days. From then on nobody can open or restore the record. It names the day that
  the person saw, so it does not hit a record that was restored and deleted again in the meantime. If
  another owner can restore it too, it stays until its days are over.
- The day on which a record goes is saved when it is deleted. A later change of the setting does not
  bring back what was already gone.
- The current version cannot be deleted alone, only an earlier one or the whole record.
- If another record has taken the import key in the meantime, a restored record loses its own.
- **The change log no longer holds texts, descriptions or checksums**, only what changed, who did it and
  when. The upgrade removes them from old entries, after it copied them to the versions. Otherwise a
  password would stay in the entry of the next change.
- After the last day, the log still tells the former owners the title, who deleted it and when. The
  entry keeps their IDs for that. No page shows it yet, only the database.

**One command cleans up.** `myctx gc` does two things:

1. Remove everything in the trash whose days are over, with its shares, links, approvals, page text and
   search data. Give back its quota, and rebuild the list of words for typing errors.
2. Delete stored contents that nothing uses any more, with the same grace period as today. An upload
   always writes its contents again, so it never depends on an old copy that is about to go.

**[0026](0026-clean-up-in-the-worker.md#4-worker-clean-up) proposes to change the next two paragraphs.** Then the worker cleans up.

Today's rules refuse to remove the last owner of a document, and move it when a circle is taken away.
So the first step is one function for the database owner. It removes a record with everything that
belongs to it, and checks again that its days are over. `--dry-run` shows both steps. `gc-blobs`
stays and does only the second one, so an old timer does not start to delete records.

It runs once a day as the database owner, so neither the server nor the worker gets the right to
delete. It must not run during a backup. On a host, a timer starts it. The Compose files get a
service that does. If it does not run, the trash shows how many records are overdue, without their titles.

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
  another space finds it under "Shared with me".
- A prefix exists as long as a record has it.
- **Each record has its own prefix**, and it is changed on that record, like its title. Nothing changes the
  prefix of several records at once.
- **Everybody who can see the record sees its prefix**, like its title. If Mom shares one blood test
  from `Medical/Oncology`, Bob sees that name too. The console shows the prefix when she shares it.
  People find only the prefixes of records they can see.
- The console and the MCP tools suggest prefixes that exist, and `travel` finds `Travel`, so one
  prefix does not become two.
- Moving a record to another space changes who can see it, and stays a separate action for owners. It
  keeps its prefix.
- Search can be limited to a prefix and what is below it, and results show the prefix.

### 2.6 Versions, pages and chunks

These are three different numbers. For example, `lease.pdf` was replaced once:

```mermaid
flowchart LR
    accTitle: From a record to a chunk
    accDescr: The file lease.pdf has two versions. Version 1 is replaced. It keeps its stored contents and its pages, but its chunks are deleted. Version 2 is current and has page 1, which is cut into two chunks, and page 2, which is one chunk. Search uses only the chunks of version 2.
    I(["File:<br>lease.pdf"]) --> V1["Version 1<br>replaced"]
    I --> V2["Version 2<br>current"]
    V1 --> O["Stored contents and<br>hidden pages, no chunks,<br>not searched"]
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
  it, so a sentence at the edge is not lost. The [indexer](../../crates/myctx-search/src/embeddings/index.rs)
  sets both sizes. For a document, the title goes to the model with each chunk. The row keeps only the positions
  and the vector, not the text.
- Chunks are made from the text and can be made again at any time. Nobody edits them.
- **Only the current version is searched and has chunks.** The save that makes a new version
  deletes those of the old one, and the worker makes new ones shortly after. Until then the record is found by its words,
  but not by meaning.
- **The pages of a file stay with their version,** hidden from search and reading, also while the file is archived. The
  server cannot read every file again, such as a PDF. Going back to a version copies them.
- If only tags or dates changed, the chunks move to the new version, and nothing is sent to the
  model. A new tag `no-embed` deletes them. A new name or description of a file replaces only its page 0.
- An earlier version that is restored is cut again.
- **A chunk can have a vector from several models**, one row for each. That is how a new model is
  prepared while the old one still answers searches. One model is active at a time, because distances
  of different models cannot be compared.
- Long texts are cut like this already today. This stays, and becomes the same for every record. A result shows the page and the chunk that matched.
- Words are cut in another way, into [long parts](0006-search-execution.md#213-how-a-long-text-is-cut). The save makes
  them. The [worker](../architecture.md#save-and-worker) makes the chunks.
- The tag `no-embed` and the choice whether files are read stay in force. In the upgrade a file gets the
  tag from its document.
- Sensitive records have no vectors, also not from a model on the same server.

### 2.7 Tables

`documents` becomes `records`, and each file becomes a row in it and keeps its ID. Sharing, links, the
limits of assistants and search point to that table already, so files use the same rules and only the
rights needed to read them differ. The picture shows the important columns, not all of them.

```mermaid
erDiagram
    accTitle: Tables for records, sharing, versions, chunks and contents
    accDescr: All documents and files are rows of the table records, which holds title, space, sensitivity, archive and trash. The current text is in a table of its own, and its words for search are in another one. People, circles and links belong to a record. A record has versions. The version of a document holds its text, the version of a file points to stored contents. Pages and chunks belong to a version.
    records ||--o{ record_members : "shared with"
    records ||--o{ record_circles : "shared with"
    records ||--o{ record_links : "from and to"
    records ||--|| record_texts : "current text"
    record_texts ||--o{ record_words : "found by"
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
    record_texts {
        uuid record_id PK
        text body "or description of a file"
    }
    record_words {
        uuid record_id PK
        integer part_no PK "a long text has several"
        tsvector terms "words of title, tags and text"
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
        text title "as it was then"
        text body "as it was then"
        text change_reason "also who and with which app"
        text tags "also dates"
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
        integer extractor "how it was read"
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
| `record_texts` | The text people see and search now. It is not in `records`, so finding a record never shows its text. For a document, the version keeps a copy, so versions never change |
| `records.revision` | Finds two people who save at once, also when no version is made |
| `records.prefix` | The place in the space. Only for sorting, so nothing is decided by this name |
| `record_versions.id` | One exact version. Pages and chunks point to it |
| `replaced_at` | Empty for the current version. Only one version can be current |
| `added_at` | When a person or circle got access. Versions replaced before that stay hidden |
| `checksum` | Finds the stored contents. Files with the same contents share them |
| `purge_at` | The day in the trash is over. `myctx gc` and every read go by it |
| `record_id` of a page or chunk | Must be the record of its version. A key over both columns checks it, so a text can never follow the sharing of another record |

Compared with today:

| Table | Change |
| --- | --- |
| `records` | `documents` with a new name, and a row for each file |
| `record_members`, `record_circles`, `record_links` | The tables of documents with a new name |
| `record_versions` | `file_versions`, and a row for each version of a document. Earlier texts are in the change log today. The name of a file moves to `records` |
| `record_texts` | New. The current text is in `documents` today |
| `record_pages` | `file_pages` with a new name |
| `record_chunks` | The two tables for vectors, `document_embeddings` and `target_embeddings`, in one |
| `record_grants` | `secret_approvals`. A row is for a record and not for a version, and has a level and an end |
| `blobs` | Stays as it is |
| `vault.entries`, `field_versions` | Go away |

**The schema `vault` goes away.** It is no longer a border: the same database role reads `context` and
`vault`, and the row rules protect both. Its other tables, for assistants and approvals, move to
`context` with their contents. Two names stay:

- The rights `vault:read` and `vault:write` in the tokens of assistants. Another name would disconnect
  every assistant.
- `vault.files` and similar names in old entries of the change log.

An upload in progress no longer needs a document.

### 2.8 Access rules

The roles of the database stay: the server works as `myctx_user`, and PostgreSQL checks each row.
**The rules for people stay too**: read, write or owner, given to a person or through a circle. They
now look at the record itself, also for a file.

**There are two layers, and each is a set of tables.** PostgreSQL hides rows and not columns, so what
may be found and what may be read cannot be in one row.

| Layer | Tables | An assistant gets a row if |
| --- | --- | --- |
| Find | `records` with its prefix, tags and links, and the search index of titles | The person can see the record, and it is within the limits of the assistant |
| Read | `record_texts`, `record_versions`, `record_pages`, `record_chunks`, `blobs`, and the search index of texts | It can find the record, **and** it may read this kind, the record is not sensitive, and the version was not replaced before the person got access |

- The rules of the second layer ask the first one, so a mistake in a query cannot skip it.
- For people in the console, both layers show the same records.
- What needs an approval is refused to every assistant in the second layer. An approved read goes
  through one function, which checks the approval and logs the read, as for secret files today. An
  approved change checks it in the same way.
- Search works with two lists: what the caller can find, and what it can read. Matches in a text,
  excerpts, suggestions for typing errors and search by meaning use only the second one. Words of
  sensitive texts are not in the list for typing errors.
- A note on a link belongs to the first layer, like a title. It is no place for a password.
- Finding needs `context:read`. A token that has only `vault:read` finds only files.

**Who may change what:** everybody with write access edits, and only owners share, move, archive, delete, or make a record
sensitive or ordinary. An assistant needs its [level](#29-what-an-assistant-may-do) and scopes too, and for some changes the
person. [The list of actions](../actions.md) has each of them, for the console and for assistants.

Sharing or moving a sensitive record asks for confirmation, as today.

What changes for reading and deleting:

| Rule | Today | New |
| --- | --- | --- |
| Who sees a file | Everybody who sees its document | Everybody the file is shared with |
| An assistant that may not read files | Sees only names of secret ones | Finds each file by name and can ask for it |
| A sensitive document | Does not exist | An assistant reads it only with an approval |
| A sensitive file | The console, or an approval | The same |
| In the trash | Does not exist | Only owners in the console, and nobody after the last day |
| A file archived before someone got access | Hidden from them | Opens for them, as a document does today |
| Archiving a file | Everybody who can write in its document | Only its owners, as for documents |
| Earlier versions of a document | Rules of the change log | The same rule as for files |
| Deleting rows for good | Nobody | Only the database owner, with `myctx gc` |

Each rule gets a test that allows and one that denies. [Permissions](../permissions.md) changes in the
same pull request.

### 2.9 What an assistant may do

There are three levels, and each includes the one before it:

| Level | The assistant can |
| --- | --- |
| **Find** | See title, prefix, tags and dates, and ask for more |
| **Read** | Also get the text or contents, with the history |
| **Edit** | Also change the text, title, tags, dates and prefix, replace a file, and attach |

**Without asking**, an assistant has what the person sets for it once, on its page in the console:

| | Without asking | More than that |
| --- | --- | --- |
| Ordinary documents and files | Find, read or edit | Asks |
| Sensitive records | Always only find | Asks |

At first this is what the sign-in allows. The setting replaces **Allow ordinary files**. So a
person who works with ordinary records is never asked.

**When it asks**, the person chooses the level, and one of three times:

| For how long | Meant for |
| --- | --- |
| This time: 10 minutes | One look. Long texts come in pages, and a download can fail, so it is a time and not one read |
| **One day**, preselected | A task, such as filling in a visa application |
| Until I end it | Something the assistant needs again and again |

The assistant asks for the level it needs. The person decides.

- **An approval is for the whole record, not for a version.** Another title, a new version or a
  replaced file does not end it. It covers the earlier versions that the person can see too.
- It ends when its time is over, when the person ends it, when the person or the assistant loses the
  record, when the record goes to the trash, or when an ordinary record becomes sensitive.
- An approval counts for one assistant of one person. It never gives more than the person has. To
  edit, the sign-in must allow writing too.
- So a password that was removed from the text is still in the history, and an approved assistant can
  read it there. Who does not want that deletes the earlier version.
- Sharing, moving and deleting are not part of **Edit**, and neither is making a record ordinary.
  [The list of actions](../actions.md) says what an assistant can ask for instead.
- The person can go back after an edit that [makes a version](#what-makes-a-version). The old prefix of a
  record is not kept.
- An app that cannot be identified gets only 10 minutes, as it gets only single reads today.

The question in the console says who asks, and why in the words of the assistant. It lists each record
with its own level and time:

> **home-agent asks for 3 records**
>
> The assistant says: "I will fill in your visa application, and replace the blurred scan with the new
> one you sent me."
>
> - [x] **Dad's passport.** It may: **Only read** | Read and edit. For: 10 minutes | **One day** | Until I end it
> - [x] **scan-front.pdf.** It may: Only read | **Read and replace**. For: 10 minutes | **One day** | Until I end it
> - [x] **Visa application.** It may: Only read | **Read and edit**. For: 10 minutes | **One day** | Until I end it
>
> **Allow all 3** | Deny all

- What the assistant asked for is chosen already, so most questions need one click. The person can
  choose the other level for each record.
- For a file, **Edit** is called **Read and replace**. An assistant can replace a sensitive file too,
  which only the console can today. The file before it stays as an earlier version.
- A record that is not ticked counts as denied.
- A question for one record is the same screen, without the box to tick.
- The words of the assistant are marked as its own, because myctx cannot check them.
- For a shared record, the question says with whom it is shared.

**So that nobody is asked every minute:**

- One question can hold several records. The assistant finds the
  names of attached files, so it can ask for them in the same question.
- An open question waits for one day. If the assistant asks again, it is the same question.
- After **Deny**, this assistant cannot ask for this record again for one day.

**Nothing is approved ahead of time.** An approval always answers a question, for records that are
named in it. There is no approval for everything, for a prefix, or for records that come later.

**The page of the assistant** shows what it may do without asking, and the approvals it used last. A
link opens the full list: each record, the level, until when, and when it was last read. One approval
or all of them can be ended there. The page of a record shows which of your assistants can open it.

## 3. Building and upgrading

**First a prototype that is thrown away.** It answers two questions, before anything is built:

- **Is it fast enough?** Search and lists with many files and long histories, a document with
  thousands of files, and the rows and locks when someone leaves a circle.
- **Does the upgrade keep everything?** What each person and assistant can find, read and see in the
  history before and after, and that deleting leaves no copy.

**Then everything in one pull request**: the tables and rules, the server, the console, the MCP tools,
moving the fields, and the trash with `myctx gc` and its service in the Compose files. So there is one
upgrade, and no time in which half of the rules are old. With the old console, for example, Bob would
keep the files of a document that is no longer shared with him, and nobody would notice.

**What the upgrade copies** for each file:

- The space, people and circles of its document, with the dates of their access, and the limits of
  assistants.
- The protection. A secret file becomes a sensitive one.
- The tag `no-embed`.
- The archive. A file of an archived document is archived too, on the day of the upgrade, so the same people can
  still open it. A file that was archived before someone got access stayed hidden from them until
  [decision 0020](0020-console-and-assistant-actions.md#replaced).
- Its entries in the change log, which then follow the file and not the document.

A file that becomes a record counts as a document in the quota, since decision 0020.

## 4. Alternatives

- **A base table, and a table each for documents and files.** No column would be empty. But a file
  has a name, a description, tags and dates too, so little is left that differs, and every list needs
  a join.
- **A table of versions for documents and one for files.** No column would be empty. But chunks and
  the trash point to one exact version, and each would need two columns for it.
- **Turn a file into its own document when it is needed alone.** Needs no new access rules. But a
  file still cannot be on two documents, and a folder of scans becomes many empty documents.
- **Title and text in one row, and a function that returns only the title.** Search would need no join.
  But each query, view and preview must remember to use the function.
- **A database role for each layer.** A forgotten row rule would then still be stopped. But one request
  often needs both, and [decision 0016](0016-vault-entries-and-versions.md) works with one role.
- **An approval for one version**, as today. The person sees exactly what they approve. But each change
  ends it, and in a record that changes often the person is asked again and again.
- **Approvals ahead of time**, for all sensitive records, a prefix, or one record before the assistant
  asks. Even fewer questions. But nobody can judge what is added later, and the mark would protect
  nothing from this assistant. One question for several records is enough for a task.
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
- **Keep the text of sensitive documents readable.** People could search it, and there would be no key to
  lose. But passwords that are encrypted today would become readable in every copy of the database.
- **Encrypt all texts.** PostgreSQL could not search them any more, and the key would still be on the server.
- **Encryption inside PostgreSQL.** PostgreSQL has none of its own. It would need another build of the server,
  and a dump would still be readable.
- **Delete at once.** Simple, but a mistake could only be undone from a backup.
- **Let the worker empty the trash.** Runs everywhere without a schedule, but gives a process that
  is always running the right to delete, and the contents would still need the other command.

## 5. Consequences

What people notice after the upgrade:

- Sharing a document no longer shares its files. The console offers it.
- Only owners of a file can archive it. Today everybody who can write in its document can.
- An assistant finds a sensitive file only by title, prefix, tags and dates. Today it also finds it by
  its text with **Always allow**.
- An approval stays when the record changes, and lasts 10 minutes, one day, or until it is ended.
- People see the text of a document that was current when they got access, also after it changed.
- Fields are gone. Their values are in the text of their document, which is sensitive.

What else follows:

- One large pull request is harder to review. It is built in commits that can be read one by one.
- The upgrade changes what the access rules work on. The comparison from the prototype runs again on a
  database with real sharing before it is merged.
- The [order of locks](0018-locking.md#order-of-locks) grows. Actions on many records must follow it.
- Search and previews need a join to get the text. The prototype measures it.
- Every list, search and tool for documents must leave out files, or show them on purpose. One
  forgotten place fills a list of documents with files.
- **If the main key and the restore key are both lost, the texts of sensitive records are lost.** Ordinary texts are still readable in the
  database, so backups should be encrypted too.
- **Access can drift apart.** Bob can lose a document and still see its scans. The console needs one
  page with everything that a person can see.
- In a shared document, a new file is not visible to the others until it is shared.
- One forgotten place could show a sensitive text to an assistant: search, previews, search by
  meaning and the change log each need a test.
- An approval gives the assistant, and the service it runs on, the whole text and not one value. **It
  also covers what is added later**, for example a password that Bob writes into a shared document. The
  page of the record shows which of your assistants can read it.
- **The upgrade can rarely be reverted.** `myctx db revert` stops as soon as the old tables cannot hold
  the new state: when fields were moved, something was deleted, or a file is on no document, on two, or
  shared differently. The way back is a backup, so the upgrade guide asks for one.
- The scripts that load the rules and check the database name `vault` today. They must work before and
  after the upgrade.
- MCP tools that ask for a field by name stop working after the upgrade.
- The trash replaces Erase, proposed in [#322](https://github.com/ownrun/myctx/pull/322).

## 6. What the prototype settled

The tables, the two layers and the upgrade work with made-up data. These details were open.

**Records and versions**

- `records.id` of a file is the ID that stayed the same for all its versions until now. The ID in old links
  is the ID of one version. Opening a file accepts both.
- A version keeps its author, app and reason, and for a file also the name and description of that day.
  They belong to the layer Read and go away with the version. The change log keeps no reason for a
  save, and points to the version with a column of its own.
- A version is visible if it was replaced **after** the person got access, not at the same moment. Removing
  a password and sharing the document in one save does not show the password.
- Texts, versions, prefix, sensitivity and trash change only through functions, never with a plain `UPDATE`.
- A save uses the spelling of a prefix that the space already has.

**Assistants**

- Levels are checked apart from the rights of the sign-in, and both must allow it. An approval
  works for a document with `context:read` and for a file with `vault:read`, to edit with the right to write.
- An approval goes on while the record is archived, but nobody can edit it before a restore.
- An assistant below **Edit** cannot create, upload or import. There is no record yet that it could ask for.
- To attach, it needs Edit for the document and Find for the file.
- It cannot invite people to a circle that holds sensitive records, because they could then open them, and
  it cannot restore such a circle. The person [allows that](../actions.md#one-click).
- An assistant limited to selected documents can add a file to one of them. The file joins the selection.
- One question holds at most 20 records, and an assistant can ask 20 questions in 10 minutes. The page of
  the assistant also shows what was denied, and can let it ask again.
- The change log of a record belongs to the layer Read, because a reason can hold something private.
- Opening a sensitive record in the console is logged too, and owners see who opened it, as for secrets
  today. The browser does not store a draft of a sensitive text.

**Files that come with something else**

- A new attachment for an imported message that is known already goes to the space where its document is
  now, and is sensitive if the document is. Other people get it only through that space.
- Moving, archiving or restoring a document offers the same for its files. It is not preselected.

**Upgrade**

- The fields come under the heading "Secret fields". Author, app, reason and dates of each change stay. The
  versions of these documents are counted again, and the revision grows, so nobody saves over the fields with a
  text from before the upgrade.
- **Always allow** stays for files that are in use. Every other approval and open question ends.
- Links between two documents that already use the word `attachment` get `attached_document`, with a number if
  the two have a link with that word too.
- It needs free disk space of about the size of the database, and again as much for its log.

**Speed and locks**

- Lists take the IDs of one page first, and then read texts for these. Opening one record checks one row.
  Without this the lists, long histories and documents with thousands of files are much slower than today.
- Lists, histories and documents with many files are then faster than today. **Search by words is up to
  about twice as slow** for a person with many records, and a search in one circle can take longer than that.
  A test counts the work.
- Leaving a circle locks the circle, the records that go home with the person, and their approvals, but not the
  other records of the circle. So giving an approval locks the circles of a record and then the record, in
  [the order for all locks](0018-locking.md#order-of-locks).

**What deleting leaves**

- `myctx gc` runs `VACUUM (ANALYZE)` after it removed records, because PostgreSQL keeps samples of texts
  for its plans. Free space in the files of the database, its log and backups still hold old bytes for a while.
- It can repeat daily by itself, because the image has no shell. Where one service cannot reach both the
  database as owner and the files, as on Railway, the two steps run apart.

## 7. What the build settled

<a name="asking-for-a-change"></a>

- **An approval does not let an assistant share or move a sensitive record.** It asks for that one change, and
  [the list of actions](../actions.md) says how.
- An assistant can go back to an earlier version of a record that it may edit. That adds a version and removes none.
- An answer allows no more than the person and the assistant can do at that moment. It gives no right to
  edit an archived record, also if the question still names it.
- If the sign-in misses a scope, the assistant gets that as an error, and no question is made.
- Lists leave out the description of a sensitive file, also for people, because only opening a file is
  logged.
- An archived file cannot be attached, and nothing can be attached to an archived document. An archived
  document still shows its archived files.
- A list has documents and files, unless a filter leaves one of them out.
- A link to upload holds no right to share. So the assistant hears who cannot see the file when it makes the
  link, not when the file arrives.
- An assistant finds a file without its description, because that is the text of the file.
- A document is no longer found by the text or the names of its files. Each file is a result of its own.
- An approval ends when the person or the assistant can no longer find the record. Letting
  someone edit a sensitive record who can read it already does not ask again.
- An import leaves out attachments that the assistant may not save, and says which.
- Contents that a file no longer uses are deleted by the same daily run, not before it.
- On Railway the clean-up empties only the trash. The files stay on the volume until someone
  [deletes them by hand](../../self-hosting/installer/providers/railway/README.md#1-how-the-native-template-works).
- If the key for the secret fields is lost, the owner of the database can
  [delete the fields](https://github.com/ownrun/myctx/blob/v0.2.0/docs/operations/secrets.md#if-the-key-is-lost) before the upgrade.

## 8. Encryption of sensitive texts

**Accepted, and built in steps.** The first version encrypts the texts and logins, has the two keys and commands
for them, and does the upgrade. **These parts are only proposed and come later.** For each of them, the text says
what must be settled before it is built:

- The [key keeper](#key-keeper)
- The page that [makes the restore key](#make-the-recovery-key)

The first plan was to keep these texts readable. Then the upgrade would turn passwords that are encrypted today into
readable text. An assistant never finds a sensitive record by its text, so the only thing that encryption takes away
is that people search inside it, by words or by meaning.

The rule: **PostgreSQL never gets a readable text of a sensitive record.**

### 8.1 What is encrypted

| Data | In the database |
| --- | --- |
| Text of a sensitive document, all versions | Encrypted |
| Description of a sensitive file, all versions, also of an upload that is not finished | Encrypted |
| Content of a sensitive file | Not in the database. In an [encrypted file store](0003-blob-encryption.md) it is encrypted. **In the normal local store it is readable** |
| What is made from a sensitive text or file: words for the search, previews, the text of pages, vectors | Not kept |
| Title, prefix, tags, dates and file name of every record | Readable, because they are how a record is found |
| Reason of a change and note on a link | Readable. They can hold something private, so the console says it where they are written |
| Texts of ordinary records | Readable |
| Logins of connected services | Encrypted, with the [same key](#keys) |

- The server encrypts before it saves and decrypts after PostgreSQL allowed the read. **The key gives no
  access**, as in [decision 0011](0011-database-boundary.md).
- Texts and logins get one format, which names the key of each value. The cipher is XChaCha20-Poly1305, as for
  files.
- A text is bound to its record. A login is bound to its source, the owner and the address of the service, so nobody
  can make the server send a password somewhere else by changing the database. A copy at another place cannot be
  decrypted. A text is not bound to the version, because a save that changes only the title copies it into a new version.
  So someone who can write to the database could put back an older text of the same record, or an older login of the
  same service.
- The encrypted text has a column of its own. PostgreSQL
  refuses a readable text for a sensitive record, and an encrypted one for an ordinary record.
- **The same text of the same record always looks the same when it is encrypted**, because the nonce is made from the
  text with a secret key. So PostgreSQL sees whether a save changed the text, without knowing it, and a bad random
  number cannot break the encryption. The price: someone with a copy of the database sees that a record has its old
  text again, but not what it says. They also see how long each text is. The quota counts this length.
- **No embedding model gets a sensitive text, also not one on the same server.** A vector says what a text is about, so
  it would have to be encrypted too, and then PostgreSQL could not search it.
- Making a record sensitive or ordinary changes all its versions in one transaction. An owner may not see the
  versions from before they got access. So a function of its own gives the server all of them, only for this,
  and the server never shows them. To compare, PostgreSQL gets each text readable and encrypted. If the record becomes
  sensitive, it had the readable text before. Text that came with an import is gone after that, also if the record
  becomes ordinary again. The console says so before.
- **The upgrade never gives PostgreSQL a readable field.** The server decrypts the fields, puts them into the texts
  and sends only encrypted ones.
- A server without a main key has no sensitive records and no connected sources, and one without a restore key has no
  sensitive records. The upgrade to v0.2.0 stops if there are secret fields or secret files without both keys, or sources without
  a main key, changes nothing, and says how to make them.
- This is built after the new tables. **An installation with secret fields is upgraded only when both are
  ready.** Encrypting later does not change the backups made in between.
- If the main key is missing later or is another one, the server does not start and says so. Once there is a
  [key keeper](#key-keeper), ordinary texts work without it. The server never saves a sensitive text
  readable instead. The owner of the database can delete texts that nobody can decrypt.

<a name="keys"></a>

### 8.2 Who holds the keys

**[0025](0025-key-from-outside.md) replaces this part,** but is not built yet. Then one main key opens only the config, and the keys for the data are in it. There is no restore key any more.

**The server holds a key for daily work. The person who runs it holds a restore key, offline.** It is the
method that [encrypted file stores](0003-blob-encryption.md) have today, now also for the database. The key for daily
work is the **main key**. In v0.2.0 it was called the server key, and the restore key was called the recovery key.

```mermaid
flowchart LR
    accTitle: Keys for sensitive texts, logins and files
    accDescr: The main key and the restore key each open the data key and the files key. The data key opens sensitive texts and logins, and the files key opens files.
    MK["Main key<br/>on the server"]
    RK["Restore key<br/>offline, with a person"]
    subgraph sealed["Sealed for both"]
        D["Data key"]
        G["Files key"]
    end
    MK --> D & G
    RK --> D & G
    D --> T["Sensitive texts"]
    D --> M["Logins of services"]
    G --> F["Files in encrypted stores"]
    classDef key fill:#dbeafe,stroke:#1d4ed8,color:#111827
    classDef offline fill:#fef3c7,stroke:#b45309,color:#111827
    classDef data fill:#dcfce7,stroke:#15803d,color:#111827
    class MK key
    class RK offline
    class T,M,F data
```

| Key | Type | Where it is |
| --- | --- | --- |
| Main key | `age` identity, MLKEM768-X25519 | A file on the server, or [handed over](#key-keeper) after each start. Never in the database or a backup |
| Restore key | `age` identity, MLKEM768-X25519 | With the person, in two places. The server has only its public half |
| Data key | 32 random bytes. The key for encryption and the one for nonces are made from it | In the database, sealed for the main key and the restore key |
| Files key | 32 random bytes | In the file store, sealed in the same way, as today |

- **`age` only seals the data key and the files keys, and XChaCha20-Poly1305 encrypts the data.** myctx uses no other encryption for
  data of its own. `age` cannot bind a text to its record, and it would add some kilobytes to every value.
- **One files key covers a whole store.** It opens the key that each file has of its own. The
  [storage guide](../operations/storage.md) and the commands call it the generation key, because a new
  generation replaces it after a leak.
- **The restore key is made on the device of the person**, not by the installer. There it would stay in logs or
  snapshots. [How](#make-the-recovery-key). The server has only its public half, **with one exception**: after a lost
  main key, `myctx db key reseal` reads the private half once. So it must run on a computer that the person trusts,
  and the file is deleted afterwards.
- The person opens the real sealed key once with the restore key. A key that was never saved would otherwise be noticed
  only when it is needed. Now this is a command, `myctx db key test`, and the guide asks for it. The
  [page](#make-the-recovery-key) will require it before the first record can be sensitive.
- Someone with an encrypted file store can use the same two keys.
- **The server proves that it sealed the data key.** Beside the sealed key is a proof that only the main key can
  make, and the server refuses a sealed key without it. So nobody who can write to the database can put in a key of
  their own. The proof does not say that a sealed key is the newest one. **So whenever the restore key or the data
  key is replaced, the main key is replaced too, and the server keeps only the new one.** Otherwise someone could put
  back the old row, and the server would accept it: with a leaked data key in it, or sealed for the old restore
  key, so that the new one does not open the next backup. Everything stays in one row, and no setting has to match it.
  File stores keep the commitments in their settings, as today. With only the restore key there is nothing to check the
  proof with, so after a lost main key the person has to trust the backup that they restore.
- The sealed data key lists inside for whom it is sealed. Otherwise nobody can see from outside whether the restore
  key can open it. File stores get the same later.
- **Texts and logins share one key.** A password and a passport number need the same protection, and the same
  server opens both. A second key would help only if logins were used by a separate process that cannot open
  texts. The worker already is a process of its own that uses logins, and the [key keeper](#key-keeper) can limit what
  each process opens without a second key. The price of one key: after a leak, texts and logins are both encrypted
  again. Each value names its key, so this can change later.
- `myctx db key new` makes the restore key, and the main key where the [setup does not](#server-key-by-default). The
  upgrade makes the data key.
- The keys of today are not needed after the upgrade. Old fields and all logins, also of sources that are
  turned off, are encrypted again with the data key. If a login cannot be opened, the upgrade names the source,
  stops and changes nothing. The person deletes that source in the old version and connects it again afterwards.
  Backups from before the upgrade still need the old keys.

| What happened | What to do | Data afterwards |
| --- | --- | --- |
| Main key lost | Make a new one and seal the data key and the files keys again with the restore key: `myctx db key reseal --restore-key-file` for the database, and [another command for each encrypted file store](../operations/storage.md#recover-a-lost-server-identity) | Readable |
| Restore key lost | Make a new one and a new main key, seal the data key and all files keys of every encrypted file store again, and make a new backup | Readable. Older backups can be opened only with the main key of their time |
| Both lost | Nothing helps | Sensitive texts, logins and encrypted files are lost |
| One of them leaked | Replace it, and the main key in any case. Make a new data key and new files keys, and encrypt the data again, [also in every file store](../operations/storage.md#respond-to-a-key-compromise). Change the passwords. Make a new backup and test it, and only then delete the old ones | Readable. Copies that were already taken stay open |

- **Sealing the data key for new keys does not lock a thief out.** The data key stays the same, so whoever opened it
  once, with a stolen key and a copy of the database, can open every copy, also a later one with the changed passwords
  in it. Only a [new data key](#new-data-key) helps. v0.2.0 could not make one.
- A backup from before a leak brings the leaked data key and files keys back, and only the old main key or the restore
  key of that time opens them. After restoring one, they are replaced again.

<a name="server-key-by-default"></a>
<a name="a-new-installation-makes-its-server-key"></a>

#### A new installation makes its main key

**Built.** In v0.2.0 the person made two keys by hand before anything could be encrypted. Until then nobody could connect
a mailbox or make a record sensitive, so a new installation started without both. **Now the setup makes the main key
itself, and only sensitive records need a restore key.**

| The server has | Mail and Paperless | Sensitive records |
| --- | --- | --- |
| No key | Off | Off |
| Only the main key. **A new installation starts here** | Work | Off, and the message says why |
| The main key and the restore key | Work | Work |

- **Why the two differ.** If the main key is lost and there is no restore key, everything that was encrypted is lost.
  People can enter a login again, but nothing brings back a text. So the data key may be sealed for the main key
  alone, but then it encrypts only logins.
- **Who makes the main key.** `myctx db bootstrap` or `myctx db migrate`, if the settings name a file for it and there
  is none. The container setups keep that file in a volume of its own, apart from the database, the files and their
  backup. A key that a person sets counts first. On a host and on Railway, people still make the key by hand.
- **A lost main key is not replaced silently.** If the database already has a key, the setup makes no new main key
  and says what is missing.
- **The restore key can come later.** The person sets its public half, and the next `myctx db migrate` seals the same
  data key for it too. After that the server needs a restart. A restore key that is not valid, or another one than the database has, is a
  warning and does not stop the upgrade.
- **Adding the first restore key does not replace the main key.** So someone who can write to the database could put
  back the row from before. The data key in it is the same, so they learn nothing. At its next start the server sees
  that the restore key is missing, refuses new sensitive texts and says so in its log. The next `myctx db migrate` adds
  the restore key again. Replacing one restore key by another still needs a new main key.
- **Mail and Paperless are on if the database has a key.** Nobody has to turn them on in the settings any more.
  `enabled = false` keeps them off.
- **The upgrade of old secret fields and secret files to v0.2.0 still needs both keys,** because they become sensitive.

If the main key is lost before there was a restore key, only the logins are lost. The person removes them together
with the data key, the setup makes new keys, and people connect their services again. Imported documents stay.

Not chosen:

- **Asking for the restore key during the setup.** Many people would skip it or save it on the server, and mail does
  not need it.
- **Making the restore key in the setup too.** It would stay in logs or snapshots of the server.
- **Allowing sensitive records with only the main key.** One lost volume would lose the texts for good.

Tested: several setup jobs at the same time make one key. A login can be saved without a restore key, and nothing can
become sensitive. A restore key that is added later opens the same data key. A lost main key is not replaced
while the database has a key.

<a name="new-data-key"></a>
<a name="new-database-key"></a>
<a name="a-new-database-key"></a>

#### A new data key

**Built.** Everything that writes is stopped: the server, the worker and the admin commands.
`myctx db key replace-data-key` makes a new data key, always for a new main key. It encrypts again: all texts and versions, the
senders of mails, all logins, the lists of password managers and the descriptions of unfinished uploads. It deletes the
upload and download links and the sign-ins that wait for a phone, because they last only minutes. The person makes and
tests a new backup before they delete the old ones.

- **An interruption at any step loses nothing, because everything changes in one transaction.** Before it ends, the
  command opens every value with the new key. The person makes the new main key first, as a file. Until the end the
  old one opens everything, and afterwards only the new one does. The price: the database needs space for a second copy
  of the texts, and nobody can use myctx meanwhile.
- **Afterwards PostgreSQL refuses every text and login of another data key.** A server that nobody stopped still has the old key
  in its memory, and would save texts that nobody can open. The command also refuses to run while another program is
  connected, but PostgreSQL shows only connections, and an idle server has none. So the command adds a rule to the type
  of all encrypted columns: the ID of the key, which each value names, must be the new one. PostgreSQL checks
  all values that are there when the rule is added, and a new encrypted column gets it too. An installation that never
  replaced its data key has no such rule. PostgreSQL does not check a value that goes from one of these columns into
  another one, so nobody can read them while the command runs. The rule also does not cover the description in an upload
  link, which is in JSON, but such a link just does not work and ends soon.
- **A new main key is required,** so the server refuses the row with the old data key if somebody puts it back.
- **The files keys are separate.** The person replaces the data key first and then the files keys, with [their own
  guide](../operations/storage.md#respond-to-a-key-compromise). The server can run in between, because neither needs the
  other.
- **PostgreSQL keeps the old encrypted rows in unused space and in its log for some time,** and the leaked key opens
  them. They say no more than an old backup. `VACUUM FULL` removes them from the files, and the guide says so. The
  command does not run it, because it needs as much free space as the largest table.

Not chosen: keeping both keys in the database until everything is encrypted again, so that the server can run
meanwhile. Every read would have to know two keys, for something that a home needs once in years, if at all.

Not chosen: a column with the ID beside the sealed key, and a trigger on each table that compares it. It needs a
migration, and somebody could forget the trigger of a new column.

Tested: a value that does not open stops the command after others were encrypted again, and everything stays as it was.
A connected program stops it. Afterwards every value opens with the new key and none with the old one, PostgreSQL
refuses a text and a login with the old key, and the sealed key from before is refused. A test fails if a new
encrypted column is not in the list.

<a name="key-keeper"></a>

#### The key keeper

**Proposed.** The web part of myctx talks to the internet, so it should not hold keys. **A small process of its own,
the key keeper, holds them.** It is the same program with its own system user and without a network. The web part asks
it over a local socket.

```mermaid
flowchart LR
    accTitle: The key keeper
    accDescr: The main key comes from a file or from the command myctx keys unlock. The key keeper opens the data key and the files keys with it and keeps them in memory. The web part asks the key keeper to open one text, login or file key at a time.
    F["Key file"] --> K["Key keeper<br/>data key and files keys in memory"]
    U["myctx keys unlock"] --> K
    W["Web part<br/>no keys"] -- "open one text" --> K
```

- It encrypts or opens one text, one login, or the key of one file. It never gives out the data key or a files key.
  The key of a single file does leave it, and opens every copy of that file.
- It writes a log without texts, and limits how much can be opened in a minute. **So someone who takes over the web part
  cannot take everything at once, and cannot take the data key or a files key away.** They can still ask for texts slowly, and they see
  everything that people save or open in that time.
- It does not check who may read a record. PostgreSQL does that before, as for every read.
- It reads the main key once, opens the data key and the files keys, and wipes the main key from memory.
- **The main key comes in one of two ways:** from a file at the start, or later from `myctx keys unlock`, which
  reads it from its input. With the second, the disk of the server holds no key. Another machine or a person brings it
  after each start. myctx does not fetch it, because the login for that would be on the same disk.
- Without the main key, ordinary texts work. Sensitive texts, encrypted files and imports wait for it.
- Where a platform cannot connect two processes, the web part holds the keys itself.

The first version opens all texts in one place in the code, still inside the web part. Then this place becomes a
process of its own. The stored data stays the same.

To settle before it is built:

- **Who may ask for what.** The web part, the worker, the admin commands and `myctx keys unlock` each get only the
  requests that they need, and the key keeper knows which of them is asking.
- **A limit for each kind of request.** There are only a few logins, so a limit made for texts would give all of them
  away in seconds. Encrypting needs a limit too: the same text always looks the same, so it can be used to try out a
  short code.
- **Changing a record with many versions.** It opens or encrypts all of them at once. It must not fail at the limit or
  keep rows locked while it waits, and one person must not use up the limit of the others.
- **Memory that reaches the disk.** Without protection against swap and crash dumps, the keys can end up on the disk.
- **A restart.** After a crash of the key keeper, sensitive texts wait until somebody brings the main key again.

<a name="make-the-recovery-key"></a>
<a name="making-the-recovery-key"></a>

#### Making the restore key

**Proposed.** In the first version, the person runs `myctx db key new` on their own computer and gives the server the
public half. But people should not need another program or a terminal for this. The browser makes the key:

1. The installer makes the main key and prints a link that works once and for a short time. A command prints a new
   one.
2. The page behind the link makes the restore key in the browser, also on a phone. The person saves it as a
   file or in a password manager, and prints it. It is one line of text.
3. The server gets only the public half, and seals the data key and the files keys for it.
4. The page asks for the saved key again and opens the sealed keys with it, still in the browser. Only when that worked,
   the new key counts, and records can be sensitive. Until then, an earlier restore key keeps working.

- The link is needed because the console does not know who runs the server.
- Until this is done, everything else works. Someone who wants to make a record sensitive reads what is missing.
- The page also replaces a restore key, with a new link. **It does not ask for the key again later as a test.** A
  server that was taken over in the meantime could steal it. That test stays on the own computer of the person, with
  `myctx db key test` and a backup.
- To settle before it is built: how the server knows that step 4 worked without getting the key, what happens if the
  page is closed in between, and that the page works only over HTTPS. If somebody else used the link first, the person
  must notice it and start again with new keys.
- `age` can be built for the browser. In a small test under Node, WebAssembly made a key of this type, and the
  `age` program opened what was sealed for it. It was not tried in a browser yet.
- A server that is taken over at that moment could send a page that steals the key. Whoever wants to exclude
  this makes the key with `age-keygen -pq` and gives the command only the public half.

**myctx does not make or encrypt backups.** The person chooses a tool for that, such as restic, and keeps its
password. Ordinary texts are readable in a dump, so the backup must be encrypted. The
[guide](../operations/backup-and-restore.md) says what an empty server needs:

- the database, which holds the sealed data key
- the settings, which hold the commitments of the file stores
- the files of all stores, together with their sealed keys
- the data of the bundled sign-in and its key

The main key is not needed, because the restore key replaces it. It must not be in the backup, or someone
who opens the backup can read everything in it.

### 8.3 What it protects

| Someone has | Can they read sensitive texts? |
| --- | --- |
| A copy of the database or a dump, without the key | No |
| A login that can only read the database | No |
| A login that can write to the database, such as the one of the server | **Yes.** They can give themselves access, and the server then decrypts the texts for them |
| The restore key and a copy of the database or a backup | Yes |
| The whole disk of the server | Yes, if the main key is in a file on it. No, if it is handed over after each start and memory never reaches the disk |
| Control of the web part of myctx | Yes. With the key keeper, only slowly, and what people save or open in that time |
| Control of the server | Yes |

This table is about texts. The content of a sensitive file is only as safe as its file store.

Copies from before a record became sensitive still hold its text in readable form. So do the log of PostgreSQL
and unused space in its files, until they are written over. **A password that leaked must still be changed.**

<a name="three-things"></a>

### 8.4 Three things that must come with it

A lost note is worse than a readable one. **Encryption is not released without all three.** All of them are there.

1. **The recovery is tested, not assumed.** Nothing can become sensitive without a restore key, and `myctx db key show`
   lists the public halves to compare with the paper copy. `myctx doctor` does the same later for file stores. Neither
   can know whether the person still has their key, so the guide asks them to test it regularly. A restore on an empty
   server is part of the tests.
2. **Search says what it leaves out.** If a person can see sensitive records, the results say that their texts
   were not searched. Otherwise it looks as if the note is gone.
3. **People know who can read it.** Where someone marks or shares a sensitive record, the console says that
   whoever runs the server can read it.

### 8.5 What we say about it

- The promise is that **an assistant needs an approval**. Encryption is explained in the security policy and
  the guide for secrets, not in the introduction.
- We do not call it a vault, end-to-end encrypted or zero-knowledge. It is none of these.
- myctx is no password manager, and an approved assistant sees the whole text. The guides suggest a password
  manager for passwords, and sensitive notes for things like a door code or a passport number.

### 8.6 Why the user does not hold the only key

- **End to end**, where only the devices of a person can decrypt. An assistant in the cloud connects from
  [the servers of its vendor](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp),
  so no device is there to decrypt an approved record. Products that do this have their own apps. myctx has
  a web page, and the server that delivers it could also deliver code that takes the key.
- **Unlocked on the server**, with a passphrase or a passkey. This is the best case against our choice: one
  stolen main key and a copy of the database open the sensitive texts of everybody, also those that nobody
  read for years. With keys of their own, only what is opened during the attack is lost. But an approval that
  lasts would wait for the next unlock, each person needs a key before something can be shared with them, and
  a lost key loses the notes. Signing in gives no key, because another service does it. Nextcloud had such
  keys and [chose a server key instead](https://github.com/nextcloud/server/pull/5174).
- Mail is fetched when nobody is signed in, so its logins need a key on the server in any case.

**So we accept that people trust whoever runs their server with their whole history.** We look at this again
if someone runs myctx for people who should not have to trust them, or if myctx gets an app of its own. The
server can then encrypt the texts again with new keys. Old backups would still open with the old ones.

### 8.7 Tests

- A dump of a database with a known sensitive text does not contain it: not in versions, pages, search
  words, vectors, the change log or after the upgrade.
- PostgreSQL refuses a readable text for a sensitive record, and the upgrade never sends it the value of a secret
  field, not even for a temporary table.
- An owner who was added later makes a record sensitive, and all its versions are encrypted.
- A save that changes only the title, and going back to an earlier version, keep the text readable for people.
- Without the keys, or with other ones, no text is lost and no readable text is saved.
- With only the restore key and a backup, an empty server works again, with its files and sign-in. With only the
  restore key and a dump, a sensitive text and a login can be read. With only the dump, neither.
- The private half of the restore key is in no request to the server.
- The web part cannot get the data key or a files key from the key keeper, and too many requests are refused.
- With the key keeper and without the main key, myctx starts, ordinary texts work, and nothing sensitive is saved.
  After `myctx keys unlock` everything works. Without both, myctx does not start.
- The worker cannot make a request to the key keeper that it does not need. A record with more versions than the limit
  can still become sensitive and ordinary.
- A new data key that is interrupted at any step leaves every text and login readable for the server.
- A sealed data key without the right proof is refused, also the one from before a new data key. So is a files
  key that does not match its commitment.
- After a lost main key, a new one opens everything. After a leak, the old data key and files keys open nothing new.
- Making a record sensitive and ordinary again keeps every version of its text.
