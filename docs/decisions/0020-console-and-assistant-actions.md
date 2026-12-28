# Let assistants do what the console does, and ask the person for what matters

**Proposed.** Sections 4, 6 and 7 say what to build. When it is built, the lists move to [permissions](../permissions.md) and the changelog, and this page keeps
the rules and the reasons.

What a person can do in the console, what an assistant can do over MCP, who confirms it, and the API that both use.

| If you want to know | Read |
| --- | --- |
| Who has to confirm what | [Section 2](#decision), one page |
| How the API works | [Section 3](#api), and "Calls and inputs" of each topic in section 4 |
| One certain action | [Section 4](#all-actions) |
| What happens when the person has to allow something | [Section 5](#one-click) |
| What changes for programs that use the API | [Section 7](#changes) |
| What is not possible | [Section 8](#limitations) |
| What a word means | [Section 11](#words) |

## 1. Context

A person can work in the console, or tell an assistant what to do. The two have grown apart:

- An assistant that should share a sensitive record can only answer that the person has to do it. The person then repeats by hand what
  they just asked for.
- An assistant can make somebody an owner of an ordinary record. No owner can remove another one, and nothing asks the person first.
- No page shows what an assistant shared, moved or archived. An action that can be undone helps nobody who does not notice it.
- The two APIs do the same work with other names and other calls. There are separate calls for one record and for several, and four ways to load the next page.

<a name="decision"></a>

## 2. Who confirms

**What the console can do, an assistant can do or ask for.** Only a few things are left to the person alone.

Sensitive is about assistants: they find such a record, but do not read it without the person. Which people can read it depends only on sharing.

**An assistant asks before it shows something sensitive to more people, gives somebody lasting power, or gives up what belongs to
the person.** People stop reading questions that come often, so everything else needs none.

```mermaid
flowchart LR
    accTitle: What happens when an assistant wants to do something
    accDescr: Five outcomes. Most things with ordinary records happen at once. Reading or editing something sensitive needs an approval. Showing something sensitive to more people, or what the person cannot take back, needs a click. Passwords are entered by the person on a page that the assistant links to. Deleting and answering requests is never possible.
    A(["An assistant wants to"])
    A --> F["Find any record<br/>Read, edit or share<br/>something ordinary<br/>Archive, or make sensitive"]
    A --> S["Read or edit<br/>something sensitive"]
    A --> K["Share something sensitive<br/>Make somebody an owner<br/>Give up the person's access<br/>Get more rights for itself"]
    A --> L["Connect a mailbox<br/>Show sign-ins and logs"]
    A --> D["Delete<br/>Answer a request<br/>Enter a password"]
    F --> YES["<b>yes</b><br/>It happens at once"]
    S --> APP["<b>approval</b><br/>The person allows it<br/>for some time"]
    K --> CLICK["<b>click</b><br/>The person allows<br/>this one change"]
    L --> LINK["<b>link</b><br/>The person does it<br/>in the console"]
    D --> NO["<b>no</b><br/>Only the person can"]
    classDef now fill:#dcfce7,stroke:#15803d,color:#111827
    classDef person fill:#fef3c7,stroke:#b45309,color:#111827
    classDef never fill:#fee2e2,stroke:#b91c1c,color:#111827
    class F,YES now
    class S,K,L,APP,CLICK,LINK person
    class D,NO never
```

The picture shows the usual cases. The tables have all of them.

| An assistant wants to | Ordinary | Sensitive |
| --- | --- | --- |
| Find a record | yes | yes, by title and tags |
| Read it, or change its text or details | yes | **approval** |
| Write something new | yes | yes |
| Share it, or raise a role | yes | **click** |
| Make somebody an owner | **click** | **click** |
| Take access away, but not from another owner | yes / **click** (1) | yes / **click** (1) |
| Give up the person's own access | **click** | **click** |
| Archive | yes | yes |
| Make it sensitive | yes | - |
| Make it ordinary | - | **click** |
| Delete, or use the trash | no | no |

1. **click** only if the person could not put it back.

| An assistant wants to | |
| --- | --- |
| Limit itself more, or end its own approvals | yes |
| Get more rights, or limit another assistant | **click** |
| See the person's assistants, latest sign-ins and logs, or sign out a session | **link** |
| Enter a password, answer a request, change the account | no |

<a name="answers"></a>

**What the words in the tables mean**

| Word | What happens |
| --- | --- |
| yes | It happens at once |
| asks | Only in the console: it shows what will happen and asks first |
| **approval** | The person allows reading or editing the named records for a time that they choose. This existed before |
| **click** | The person sees what one request would change, and allows it. Then the server does it, once. [How it works](#one-click) |
| **link** | The assistant gives a link to the page of the console. It learns nothing about what is there |
| no | An assistant cannot do it and cannot ask for it |
| yes / **click** | It depends. The note with the number says when it needs the click |
| - | This case does not exist |

### 2.1 What needs a click

1. **Showing something sensitive to more people, or letting them do more with it.**
   - Sharing it, raising a role, making it ordinary.
   - Moving it to a circle that it is not shared with yet. The owners of the circle can add people later.
   - Going back to an earlier version. People who got access later could then read that.
   - Restoring it, if somebody can open it who could not before.
   - For a circle that holds it: inviting somebody, raising a role, restoring the circle.
2. **What the person cannot take back alone, also for something ordinary.** Before, nobody was asked for these.
   - A new owner of a circle or of a record that exists, and turning on joint ownership, which makes new owners later.
   - Giving up ownership, and leaving.
   - Taking a record out of a place where the person cannot put it back.
3. **More rights for an assistant, or changing the limits or approvals of another one.** An assistant that was tricked could
   otherwise switch off the others. Restoring a record counts too if an approval of the person starts to work again.

### 2.2 What needs no click, although it matters

Except where 2.1 asks for a click:

- **Taking away access to something sensitive.** The person can give it back, but the others then do not see the earlier versions any more, and the
  approvals of their assistants have ended.
- **Archiving**, also many records at once. It gives nobody access and deletes nothing. People who could open a record still can.
- **Archiving a circle, or taking a record out of it.** Members can lose access, and so can assistants that are limited to the circle. Approvals
  that depended on it end.
- **Sharing, moving or writing something ordinary into a circle.** Assistants that a member limited to this circle can use it too.
- **Sharing something ordinary with one person.** This assumes that the people on the server know each other. Where they do not, limit assistants to a
  selection, or do not give them `sharing:write`.
- **Making something sensitive.** It protects the record at once, so nobody is asked, although two things are lost: the search aliases, and the text that
  Paperless read from a scan. The PDF stays, and so does the document in Paperless. It also ends the approvals of all assistants for it. The answer says all
  that, and that whoever runs the server can still read the record.
- **Writing something new in a circle.** The members see it at once, and with joint ownership the owners of the circle own it
  too. But nobody gets access to a record that was there before.
- **Changing the name, description, tags, prefix or search aliases.** For something sensitive it needs an approval, like the text. Some old
  values are [not kept](#limitations).

The person sees this afterwards in [the list of what assistants did](#actions-list), except changed search aliases.

<a name="limited"></a>

### 2.3 When the person has limited the assistant

- **A lower level:** with Find, reading and editing something ordinary needs an approval too. With Read, only editing does. Going back to an earlier version counts as
  editing. Every other change of a record or circle is refused. It can still ask for a higher level.
- **A selection of records and circles:** it can still read, edit, link, archive and restore these, and add a new file to a document in it. It cannot write
  new documents, share, move, change circles or use plugins. See also [the rules for a click](#click-rules).

<a name="api"></a>

## 3. One API for both

The console and assistants use the same calls with the same inputs. Only what one of them needs alone is different, and the tables say so.

| Rule | In detail |
| --- | --- |
| **Reading is `GET`, a change is `POST` with its name** | `POST /api/records/share` is `manage_record_access: share`. Files go up with `POST /api/files`, and a search in mail is a `POST`, because it asks other servers |
| **One word for one thing** | record, assistant, request, `role`, `query`, `text`, `document_id` |
| **One or many is the same call** | `ids`, in any order. A document and its attached files are named together. If one cannot be changed, nothing changes, and the error names all that failed. The schema gives the most that one call can name, and a larger call is refused before any work. If a document has more files than that, the console sends several calls |
| **What is already so is no error** | Most changes of something that exists can be repeated, and the answer says what changed. A call with `expected_revision` fails the second time with `VERSION_CONFLICT`, and leaving a second time with `NOT_FOUND`. An import finds what it imported before. Only a new document without `external_key` and a new file are there twice after a second call |
| **`share` never lowers a role** | It gives at least this role. `set_role` gives exactly this one |
| **One way to load more** | `limit` and `cursor`, answer `next_cursor`. It is missing at the end. The cursor is copied, not taken apart, and works only with the same inputs. Otherwise the call fails with `INVALID_INPUT` |
| **A change says what it is based on** | `expected_revision` is required to save, to replace a file and to go back to a version, and in the console to change the limits of an assistant. In the web API every call with `ids` also takes `expected_revisions?`, which maps an ID to the revision that the page showed. The console sends it. If one does not match, nothing changes |
| **One description of a change** | In the answer, in the question before it, and on the page of a request. See below |

`reason` says why, for the history and the page of a request. Every change of a record or circle and every import takes it, and over MCP also A4 and A5. It is
required over MCP and optional in the console. Others can read it too: everybody who can read the record, and for a circle all its members. It is not encrypted, also
not for something sensitive. So it must not hold a password, a number or something private from the conversation.

`member`, `circle` and `space` are names, because people type them. The administrator can rename a person, and their own space with them. A circle keeps its name.
Everything else has an ID.

The schemas that the server sends with its tools are the reference for the inputs.

### 3.1 The answer of a change

```json
{
  "records": [
    { "id": "01900000-0000-7000-8000-000000000003", "kind": "document", "title": "Travel insurance", "revision": 4, "changed": true }
  ],
  "effects": ["Dad (dad) can read it"],
  "files_left_out": [
    { "id": "01900000-0000-7000-8000-000000000004", "title": "policy.pdf", "sensitive": false }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `records` | Each record with its new `revision`. It has none if the person lost access |
| `effects` | Sentences for the person: who can do more or less now, and what followed, such as a new space or records that left a circle. Only if access changed. The words can change at any time, so a program uses the other fields |
| `kept` | For `share`: records where they already have a higher role |
| `files_left_out` | Attached files that were not named, but that the same change would affect. After `share` those that they cannot open yet, after `unshare` those that they still can. `cannot_change: true` if the person may not change it, or if the other one keeps access as an owner or through a circle |

### 3.2 When the server asks

The server makes the change, looks at the result, and undoes it if somebody has to confirm. The call fails with `PERSON_REQUIRED`.

- **An assistant** gets a link for the person and a `request_id` to ask for the result, as in [the example](#one-click). It does not get `records` and `effects`, because they can name what it may
  not see. No tool has an input to confirm.
- **The console** gets `records`, `effects` and `seen`. It shows them and repeats the call with `seen`, which allows exactly that.
  `seen` is copied, not taken apart. The console has one dialog for everything about access, with the words of the server.

So for access to records and circles both ask in the same cases. The tables show where else the console asks. It does not ask for A4 and A5.

<a name="all-actions"></a>

## 4. All actions

Each topic shows who confirms. The [words in the cells](#answers) are explained above, and a number points to the note below the table.
**Open "Calls and inputs" to see the routes, tools and inputs.** `?` means optional there.

### 4.1 Find and read

| | Action | Role | Console | Ordinary | Sensitive |
| --- | --- | --- | --- | --- | --- |
| F1 | Get an overview | `read` | yes | yes | yes |
| F2 | Search and browse | `read` | yes | yes | yes (1) |
| F3 | See what somebody else can open | `read` | yes | yes | yes |
| F4 | Read a document or a file, also an earlier version | `read` | yes | yes | **approval** |
| F5 | See links and attached files | `read` | yes | yes | yes (2) |
| F6 | List the versions | `read` | yes | yes | **approval** |

1. Only by title, prefix and tags.
2. With the notes on the links, but without the text.

<details>
<summary><b>Calls and inputs</b></summary>

| | Web | MCP | Inputs |
| --- | --- | --- | --- |
| F1 | `GET /api/overview` | `orient` | `space?` |
| F2 | `GET /api/records` | `search_records` | `query?`, `kind?`, `space?`, `prefix?`, `tags?`, `archived?`, `expiring_within_days?`, `file_type?`, `document_id?` |
| F3 | The same | The same | `shared_with` |
| F4 | `GET /api/records/{id}` | `get_record` | `id`, `version?`, `text_of?`, `text_offset?`, `max_text_chars?` |
| F4 | `GET /api/files/{id}` | `get_record` | The contents. Web: `version?`, `inline?`. MCP: `file_as?` |
| F5 | `GET /api/records/{id}/links`, `GET /api/records/{id}/attached` | `get_record` | `id` |
| F6 | `GET /api/records/{id}/versions` | `get_record` | MCP: `include_versions` |

**Search**

- `kind` is `document` or `file`. `archived` is `exclude` (without it), `include` or `only`. `file_type` is `pdf`, `image`, `text` or `other`.
- With `file_type` or `document_id` it finds only files, the newest first. Otherwise words bring the best matches first. These end after 100, and
  then `narrow_search: true` says that there may be more.
- `shared_with` is a person or a circle and goes only with `limit` and `cursor`. Your own name shows what others share with you.
- `file_type` leaves out files that need an approval, and `needs_approval_left_out: true` says so.
- Only the web API also has `attached?`, `sensitive?`, `origin?`, `plugin_id?` and `sort?`.

**Read**

- A document has one text. A file can have two: its `contents`, if it is a text file or an imported scan, and its `description`. `text_of` chooses one. Without it, the
  contents come if there are any. The answer says which it is.
- `file_as: download` also returns a link for programs that ends soon, `file_as: image` a small picture.
- An assistant can name a document by `space` and `external_key` instead of `id`.
- Without an approval, the answer has `needs_approval: true`, but not the text, the search aliases or the number of the version. For a file, its type,
  size, checksum and address are missing too.
- `orient` also returns the limits of the assistant with its selection and "Use plugins", the names of archived circles, recent and expiring documents, plugins, and the links to
  the pages of the console. Of the people to share with it returns the first ones, those from the circles of the person before others, and
  `people_truncated: true` if there are more. Sharing also takes a name that is not in the list.
- `GET /api/overview` also returns the prefixes, without `space` those of all spaces. F5 also returns related documents in the console.

</details>

### 4.2 Write

| | Action | Role | Console | Ordinary | Sensitive |
| --- | --- | --- | --- | --- | --- |
| W1 | Write a new document | `write` in the space | - | yes | yes |
| W2 | Change the text or the details | `write` | yes | yes | **approval** |
| W3 | Upload a file | `write` in the space (1) | asks | yes | yes / **approval** (2) |
| W4 | Replace a file | `write` | asks | yes | **approval** |
| W5 | Link two records, or attach a file | `write`, and `read` on the other | yes | yes | **approval** (3) |
| W6 | Remove a link, or detach a file | As for W5 | asks | yes | **approval** (3) |
| W7 | Go back to an earlier version | `write` | asks | yes | **click** |

1. And on the document, if it is attached to one.
2. **approval** to attach it to a sensitive document.
3. Only if the first record is sensitive.

<details>
<summary><b>Calls and inputs</b></summary>

| | Web | MCP | Inputs |
| --- | --- | --- | --- |
| W1 | - | `save_record` | `title`, `text?`, `space?`, `prefix?`, `tags?`, `starts_on?`, `ends_on?`, `search_aliases?`, `external_key?`, `sensitive?` |
| W2 | `POST /api/records/save` | `save_record` | `id`, `expected_revision`, what changes, `clear_fields?` |
| W3 | `POST /api/files` | `upload_file` or `create_upload_link` | `description?`, `space?`, `prefix?`, `document_id?`, `sensitive?` |
| W4 | The same | The same | `replace_file_id`, `expected_revision` |
| W5 | `POST /api/records/link` | `manage_record_links: link` | `from_id`, `to_id`, `relation`, `note?` |
| W6 | `POST /api/records/unlink` | `manage_record_links: unlink` | `from_id`, `to_id`, `relation` |
| W7 | `POST /api/records/restore_version` | `manage_record: restore_version` | `id`, `version`, `expected_revision` |

- **A new document in a circle:** `space` names the circle. Sharing it with somebody else is a second call.
- For a file, `text` is its description. What is left out stays, but a new title or text removes the search aliases unless they are sent again.
- The same `external_key` in the same `space` changes the document of the person that has it. That is W2, without `expected_revision`. If only another
  member of the circle uses this key, the call is refused.
- `search_aliases` and `sensitive` exclude each other. With `save_record`, only W1 takes `space` and `sensitive`. S7 and P1 change them later.
- `upload_file` takes `filename`, `mime_type?` and `content_text` or `content_base64`. `create_upload_link` returns a page for the person and an address for programs.
- W3 answers who can open the document but not the new file. Without `space`, a file goes to the person's own space.
- If an assistant attaches a new file to a sensitive document, the file becomes sensitive too. In the console the person chooses.
- `relation` is `attachment`, `part_of`, `evidence_for`, `supersedes` or `related_to`.
- The console sends a large file in parts: `POST /api/files/multipart/init`, `PUT /api/files/multipart/{upload_id}/parts/{part_number}`,
  `POST /api/files/multipart/{upload_id}/complete`. `GET /api/files/multipart/{upload_id}/status` tells where to go on, and
  `DELETE /api/files/multipart/{upload_id}` gives up.

</details>

### 4.3 Share and move

| | Action | Role | Console | Ordinary | Sensitive |
| --- | --- | --- | --- | --- | --- |
| S1 | Share with a person | `owner` | asks (1) | yes / **click** (2) | **click** |
| S2 | Share with a circle | `owner`, and `write` in the circle | asks (1) | yes / **click** (2) | **click** |
| S3 | Change a role | `owner` | asks (1) | yes / **click** (2) | yes / **click** (3) |
| S4 | Stop sharing with a person | `owner` | asks | yes | yes |
| S5 | Stop sharing with a circle | `owner`, or owner of the circle | asks | yes / **click** (4) | yes / **click** (4) |
| S6 | Give up your own access | Any | asks | **click** | **click** |
| S7 | Move to another space | `owner`, and `write` in the target | asks (1) | yes / **click** (2, 4) | yes / **click** (4, 5) |

1. Only where an assistant needs a click. Before a document with files moves, the console also shows the list of files.
2. **click** if somebody becomes an owner, or the person steps down.
3. **click** to raise the role or to step down.
4. **click** if the person could not put it back: they do not own it, it leaves a circle where they cannot write, or it leaves the own space of
   somebody else.
5. **click** unless it goes to the person's own space or to a circle that it is shared with already.

<details>
<summary><b>Calls and inputs</b></summary>

| | Web | MCP | Inputs |
| --- | --- | --- | --- |
| S1, S2 | `POST /api/records/share` | `manage_record_access: share` | `ids`, `member` or `circle`, `role` |
| S3 | `POST /api/records/set_role` | `manage_record_access: set_role` | `ids`, `member` or `circle`, `role` |
| S4, S5 | `POST /api/records/unshare` | `manage_record_access: unshare` | `ids`, `member` or `circle` |
| S6 | `POST /api/records/leave` | `manage_record_access: leave` | `ids` |
| S7 | `POST /api/records/move` | `manage_record_access: move` | `ids`, `space` |

</details>

- `role` is `read`, `write` or `owner`. A circle gets `read` or `write`.
- **Owners:** nobody can remove another owner or lower their role. They can only step down (S3) or leave (S6) themselves, if another owner stays.
- **Joint ownership:** the owners of a circle become owners of what is newly shared with it for writing. Raising an existing share to `write` does not
  do that.
- If a record leaves the circle that it is kept in, `effects` names its new space, and who can still open it in another way.

### 4.4 Sensitive, archive and trash

| | Action | Role | Console | Ordinary | Sensitive |
| --- | --- | --- | --- | --- | --- |
| P1 | Make sensitive | `owner` | asks | yes | - |
| P2 | Make ordinary | `owner` | asks | - | **click** |
| P3 | Archive | `owner` | asks (1) | yes | yes |
| P4 | Restore from the archive | `owner` | asks (1) | yes / **click** (2) | yes / **click** (2, 3) |
| P5 | Delete a record or an earlier version | `owner` | asks | no | no |
| P6 | See the trash, or restore from it | `owner` | yes / asks (4) | no | no |
| P7 | Delete for good now | `owner` | asks | no | no |

1. Not for a file, except where a click is needed for P4.
2. **click** if an approval that this person gave to one of their assistants starts to work again. Approvals of other people start again too, but nobody is
   asked: each person decides for their own assistants.
3. **click** if somebody can open it who could not before. That can happen for a file: people who got access after it was archived cannot open
   it until it is restored. Comparing roles does not show that, so a function in PostgreSQL decides it with the record locked.
4. asks only for something sensitive that somebody can open who could not before it was deleted. The same function decides it.

<details>
<summary><b>Calls and inputs</b></summary>

| | Web | MCP | Inputs |
| --- | --- | --- | --- |
| P1 | `POST /api/records/mark_sensitive` | `manage_record: mark_sensitive` | `ids` |
| P2 | `POST /api/records/mark_ordinary` | `manage_record: mark_ordinary` | `ids` |
| P3 | `POST /api/records/archive` | `manage_record: archive` | `ids` |
| P4 | `POST /api/records/restore` | `manage_record: restore` | `ids` |
| P5 | `POST /api/records/delete` | - | `ids`, `version?` |
| P6 | `GET /api/trash`, `POST /api/trash/restore` | - | `id`, `version_id?` |
| P7 | `POST /api/trash/delete_now` | - | `id`, `version_id?`, `purge_at` |

- P2 and P5 need `expected_revisions` for every ID in the web API.
- P5 with `version` takes one ID, and only that earlier version goes to the trash. The answer has `purge_at`: until then an owner can restore it.
- For P7, `purge_at` is the date that the trash showed. The call fails if somebody restored the record and deleted it again since.

</details>

### 4.5 Circles

"Sensitive" means here that the circle holds something sensitive that the change could open for somebody. An archived document counts, because new members can open
it too. An archived file counts only for C9, if a member could open it before the circle was archived.

| | Action | Role | Console | Ordinary | Sensitive |
| --- | --- | --- | --- | --- | --- |
| C1 | See circles and members | `read` | yes | yes | yes |
| C2 | Create a circle | - | yes | yes | - |
| C3 | Change the description or joint ownership | `owner` | asks (2) | yes / **click** (1) | yes / **click** (1) |
| C4 | Invite a person | `owner` | asks (2) | yes / **click** (3) | **click** |
| C5 | Change a role | `owner` | asks (2) | yes / **click** (3) | yes / **click** (4) |
| C6 | Remove a member | `owner` | asks | yes / **click** (5) | yes / **click** (5) |
| C7 | Leave | Any | asks | **click** | **click** |
| C8 | Archive | `owner` | asks | yes | yes |
| C9 | Restore | `owner` | asks (2) | yes | **click** |

1. **click** to turn on joint ownership. C2 needs none, because a new circle has only its creator.
2. Only where an assistant needs a click.
3. **click** if somebody becomes an owner, or the person steps down.
4. **click** to raise the role or to step down.
5. **click** if records leave the circle with them. Those are the ones without an owner among the members who stay.

<details>
<summary><b>Calls and inputs</b></summary>

| | Web | MCP | Inputs |
| --- | --- | --- | --- |
| C1 | `GET /api/circles` | `orient` | Web: `include_archived?` |
| C2 | `POST /api/circles/create` | `manage_circle: create` | `circle`, `description?`, `joint_ownership?` |
| C3 | `POST /api/circles/update` | `manage_circle: update` | `circle`, `description?`, `joint_ownership?` |
| C4 | `POST /api/circles/add_member` | `manage_circle: add_member` | `circle`, `member`, `role` |
| C5 | `POST /api/circles/set_role` | `manage_circle: set_role` | `circle`, `member`, `role` |
| C6 | `POST /api/circles/remove_member` | `manage_circle: remove_member` | `circle`, `member` |
| C7 | `POST /api/circles/leave` | `manage_circle: leave` | `circle` |
| C8 | `POST /api/circles/archive` | `manage_circle: archive` | `circle` |
| C9 | `POST /api/circles/restore` | `manage_circle: restore` | `circle` |

</details>

- The rules for owners are those of 4.3. C3 to C6 need a circle that is not archived.
- `add_member` never lowers a role, like `share`.

<a name="plugins-and-mail"></a>

### 4.6 Plugins: mail and Paperless

A plugin is one connection that a person made, such as the mailbox of Mom. Its `kind` says what it connects to: `imap` or `paperless`. Nobody installs one. The person
connects it, and it belongs only to them. If the server has plugins turned off, these routes answer "not found" and the four tools do not exist.

```mermaid
flowchart LR
    accTitle: How an assistant gets to mail
    accDescr: The person connects a mailbox once, and enters the password in the console. For each assistant the person turns on Use plugins with one click. Then the assistant can search the mailbox and import from it. Automatic sync, if it is on, saves documents without an assistant, and every assistant that can read documents can read these.
    C["The person connects<br/>a mailbox"] --> U{"Use plugins<br/>for this assistant?"}
    U -- "off, as at first" --> N["It sees no mail,<br/>but can ask for one click"]
    U -- "on" --> Y["It searches, reads<br/>and imports mail"]
    Y --> D["Saved documents,<br/>for every assistant that<br/>can read documents"]
    C -- "automatic sync, if it is on" --> D
    classDef now fill:#dcfce7,stroke:#15803d,color:#111827
    classDef person fill:#fef3c7,stroke:#b45309,color:#111827
    classDef never fill:#fee2e2,stroke:#b91c1c,color:#111827
    class C,U person
    class Y,D now
    class N never
```

| | Action | Console | Assistant |
| --- | --- | --- | --- |
| M1 | See the plugins | yes | yes |
| M2 | Search and browse | yes | yes |
| M3 | Look at one item without saving it | yes | yes |
| M4 | Import | yes | yes |
| M5 | Connect a plugin, or change its login | yes | **link** (1) |
| M6 | Change the name, or turn it or its automatic sync on or off | yes | yes / **link** (4) |
| M7 | Change the server, folders or rules | yes (3) | no |
| M8 | Test the connection | yes | yes |
| M9 | Sync now | yes | yes (2) |
| M10 | Hide items, or show them again | yes | yes |
| M11 | Delete a plugin | asks | no |

1. The assistant prepares it, and the person enters the password there. The link works once.
2. Only a plugin that syncs by itself.
3. For another server, the person enters the password or token again.
4. **link** to turn it or its automatic sync on. It is the link of M5, and the password stays.

- **Which assistants can use them:** those for which the person turned "Use plugins" on. It is off at first, because mail holds login codes, and anybody can send one. The assistant
  asks with A4, and one click turns it on for all plugins of the person, also later ones. It is always off for one with a [selection](#limited) and for an app that cannot be
  identified. The levels do not limit plugins, but M4 and M9 need `edit` for what they save. Nothing has to be set up at the sign-in provider.
- **Automatic sync** runs for the person, not for an assistant, and goes on when an assistant loses its rights. Every assistant that can read documents can read what it saved, also
  with "Use plugins" off.

<details>
<summary><b>Calls and inputs</b></summary>

| | Web | MCP | Inputs |
| --- | --- | --- | --- |
| M1 | `GET /api/plugins` | `orient` | - |
| M2 | `POST /api/plugins/search` | `search_plugin_items` | `plugin_id?`, `kind?`, `query?`, `folder?`, `from?`, `since?`, `before?`, `status?`. Web: `refresh?` |
| M3 | `POST /api/plugins/preview` | `get_plugin_item` | `item`, `max_text_chars?` |
| M4 | `POST /api/plugins/import` | `import_plugin_items` | `items`, `space?`, `prefix?`, `title?`, `tags?`, `save_files?`, `attachment_indices?`, `link_to_id?`, `link_relation?`, `link_note?` |
| M5 | `POST /api/plugins/open_draft`, `POST /api/plugins/save` | `manage_plugin: setup_link` | MCP: `kind?`, `name?`, `host_or_url?`, `username?`, `sync_mode?`, `enabled?`. For a new login, or to turn the plugin or its sync on, `plugin_id`, without `kind` and `host_or_url` |
| M6 | `POST /api/plugins/update` | `manage_plugin: update` | `plugin_id`, `name?`, `sync_mode?`, `enabled?`. Over MCP the last two only turn it off |
| M7 | `POST /api/plugins/save` | - | `plugin_id?`, all settings |
| M8 | `POST /api/plugins/test` | `manage_plugin: test` | `plugin_id` |
| M9 | `POST /api/plugins/sync` | `manage_plugin: sync` | `plugin_id` |
| M10 | `POST /api/plugins/dismiss`, `POST /api/plugins/undismiss` | `manage_plugin: dismiss`, `manage_plugin: undismiss` | `items` |
| M11 | `POST /api/plugins/delete` | - | `plugin_id` |

- **`item`** is a text that names one mail or Paperless document, with its plugin. The caller copies it and does not take it apart. It is neither secret nor signed:
  the server checks each time that the plugin belongs to the person.
- **A conversation** has the item of its newest mail, and one for each mail in `thread_messages`. One import takes one mail, one Paperless document, or the
  mails of one conversation, which become one document. Adding new replies to a saved conversation is an edit like W2.
- `attachment_indices` works for one mail and uses the `index` from M3. `save_files` is about all attachments, or the PDF of Paperless.
- `folder`, `from`, `since` and `before` work only for mailboxes. A plugin that cannot be reached is in the answer with its error.
- A page has a part of each plugin, and the cursor remembers the place in each of them.
- The description of each tool starts with the words mailbox and Paperless, because many apps have plugins of their own. No action is called install or enable.

</details>

### 4.7 Assistants, approvals and logs

All of this is about the person's own assistants. Only A6 also shows other people and their assistants.

| | Action | Console | Assistant |
| --- | --- | --- | --- |
| A1 | Ask to read or edit certain records | - | **approval** |
| A2 | See and answer what assistants ask | yes | no |
| A3 | See assistants, their limits and approvals | yes | **link** |
| A4 | Change what an assistant may do | yes | yes / **click** (1) |
| A5 | End approvals | yes | yes / **click** (2) |
| A6 | See who opened something sensitive that the person owns | yes | **link** |
| A7 | Let it ask again after a denial | yes | no |
| A8 | Rename an assistant | yes | no |
| A9 | Forget an assistant (3) | asks | no |
| A10 | Limit new assistants | yes | no |
| A11 | See [what assistants did](#actions-list) | yes | **link** |

1. yes if it only limits itself more.
2. yes for its own.
3. Only one that is not connected any more and has no limits, open requests, approvals or denials.

- **An assistant limits itself more** if no level goes up, `use_plugins` is not turned on, and it only removes records and circles from its selection or gets its first one. Adding one needs a click,
  also if it can reach it already. Otherwise it could keep a record that the person later takes out of a selected circle.

<details>
<summary><b>Calls and inputs</b></summary>

| | Web | MCP | Inputs |
| --- | --- | --- | --- |
| A1 | - | `create_approval_link` | `read_ids?`, `edit_ids?`, `reason` |
| A2 | `GET /api/requests`, `GET /api/requests/{id}`, `POST /api/requests/answer` | - | `id`, and `allow` or `seen` |
| A3 | `GET /api/assistants`, `GET /api/assistants/{id}/records`, `GET /api/assistants/{id}/approvals`, `GET /api/records/{id}/assistants` | `orient` | Records: `query?`, `all?` |
| A4 | `POST /api/assistants/set_access` | `manage_assistant: set_access` | Web: `assistant`. MCP: `assistant_name?`. Both: `document_level?`, `file_level?`, `use_plugins?`, `selected_only?`, `circles?`, `record_ids?` |
| A5 | `POST /api/assistants/end_approvals` | `manage_assistant: end_approvals` | Web: `assistant`. MCP: `assistant_name?`. Both: `record_id?` |
| A6 | `GET /api/records/{id}/reads` | `get_record` | `id` |
| A7 | `POST /api/assistants/allow_asking` | - | `assistant`, `record_id?` |
| A8 | `POST /api/assistants/rename` | - | `assistant`, `name` |
| A9 | `POST /api/assistants/forget` | - | `assistant` |
| A10 | `POST /api/assistants/set_default` | - | `selected_only` |
| A11 | `GET /api/assistants/actions` | `orient` | `assistant?`, `access_only?` |

- `assistant` is the ID, which stays when the person renames it. An assistant does not see IDs, so over MCP it is `assistant_name`, the name that the person
  sees. Without it the assistant means itself. If no assistant or more than one has that name, the call fails and nobody is asked.
- A level is `find`, `read` or `edit`. In A2, `allow` is a list of `id`, `level` and `time`, which is `ten_minutes`, `one_day` or `until_ended`. Without `allow` and
  `seen` the request is denied.
- **A4:** what is left out stays. `circles` or `record_ids` limits the assistant to a selection and replaces the old list. An empty list means none, not all.
  Only `selected_only: false` ends the limit. An assistant does not see the selection of another one, so there it can only set a new one.
- `GET /api/assistants` also returns the setting of A10, and which assistants can be forgotten.
- The web API sends `expected_revision` with A4. For A5 without `record_id`, all approvals of that assistant end. For A7 without it, all
  denials end, also those for circles.

</details>

### 4.8 Account

| | Action | Console | Assistant |
| --- | --- | --- | --- |
| U1 | See the latest sign-ins and events | yes | **link** |
| U2 | See the account, sessions and linked sign-ins | yes | no |
| U3 | Sign out here | yes | no |
| U4 | Sign out one session | asks | **link** |
| U5 | Sign out everywhere (1) | asks (2) | **link** |
| U6 | Link another sign-in | yes (2) | no |
| U7 | Remove a linked sign-in | asks (2) | no |

1. This also ends the access of all assistants until they connect again, and upload and download links.
2. With a new sign-in if the last one is not recent.

<details>
<summary><b>Calls and inputs</b></summary>

| | Web | Inputs |
| --- | --- | --- |
| U1, U2 | `GET /api/account`, `GET /api/me` | - |
| U3 | `POST /api/account/sign_out` | - |
| U4 | `POST /api/account/sign_out_session` | `id` |
| U5 | `POST /api/account/sign_out_everywhere` | - |
| U6 | `POST /api/account/link_sign_in` | `provider_id` |
| U7 | `POST /api/account/remove_sign_in` | `id` |

`GET /api/auth/providers` serves the sign-in page. The links for an assistant are in `orient`.

</details>

<a name="actions-list"></a>

### 4.9 What assistants did

A new page of the console lists what the person's assistants changed, the latest first. Each entry is one call:

```json
{
  "actions": [
    {
      "at": "2027-03-01T09:12:00Z",
      "assistant": { "id": "<ID>", "name": "Travel helper" },
      "action": "share",
      "records": [
        { "id": "01900000-0000-7000-8000-000000000003", "kind": "document", "title": "Travel insurance" }
      ],
      "member": "dad",
      "to": "read",
      "reason": "Mom wants Dad to have it for the trip",
      "allowed": false
    }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `assistant` | Which one did it. One that the person has forgotten has no name |
| `action` | The name of the action in MCP. A new record or file is `create`, an edit is `update` |
| `records`, `circle`, `member` | What and whom it was about |
| `other`, `relation` | For a link: the second record and the kind of link |
| `from`, `to` | The role or space before and after. For several records only `to`. For `create`, `to` is the space |
| `changed` | For `update`, the names of the changed fields. Never a text |
| `effects` | What followed, such as new owners. Made from the values in the log, not stored |
| `reason` | What the assistant wrote, or `null` if it is not kept any more |
| `allowed` | `true` if the person allowed it with a click |

- **Undo:** each entry links to its records or circle. If one call archived several records, the entry has **Restore all**.
- `access_only` shows only who can open what: sharing, moving, circles, new records in a circle, restoring, and making something sensitive or ordinary.
- The `title` is `null` if the person cannot find the record any more, for example because the assistant gave up their access.
- Only the person sees the list, only in the console, and only for their own assistants. What came through an upload link of an assistant counts too.
- What the assistant of somebody else changed in a shared record is not here. The history of the record shows its new versions, with the person and the app.

**What is not in it**

- What an assistant read. For something sensitive, A6 shows that.
- Changes of search aliases, of an `external_key` and of plugins, and what a sync brought in.
- Changed limits, ended approvals and requests. They are in U1.
- Records that were removed for good, and everything from before this is built.

**What has to be built**

- `context.audit_log` also stores the assistant, an ID that all entries of one call share, the action, and if the person allowed it.
- After a click, the server passes the assistant that asked in a setting of its own. The present setting would take away the rights of the person.
- A function returns the list to the console of that person. The present row rules would hide an entry when the person loses access to the record.

<a name="one-click"></a>

## 5. How one click works

```mermaid
sequenceDiagram
    accTitle: One click for one request
    accDescr: The assistant calls a tool. The server tries the change, undoes it and returns a link. The person allows it, the server makes the change, and the assistant asks for the result with the ID of the request.
    participant A as Assistant
    participant M as myctx
    participant P as Person, in the console
    A->>M: manage_record_access: share
    M->>M: Try it with the person's rights and undo it
    M-->>A: PERSON_REQUIRED with approval_url and request_id
    A->>P: Show the link
    P->>M: Open the page: who asks, why, what changes
    P->>M: Allow, with what the page showed
    M->>M: Make the change, only if it is still the same
    A->>M: The same call with request_id
    M-->>A: The result
```

1. The assistant calls the tool as usual. If it needs a click, the call fails with `PERSON_REQUIRED`, a link and a `request_id`. What cannot work is refused at
   once, and the person gets no question.
2. The page says who asks, why in the words of the assistant, and what would change for whom. It says so if the person cannot take it back.
3. When the person allows it, the server makes the change with the person's rights. If it would not do exactly what the page showed, nothing happens, and
   the page has to be loaded again. For a circle the person allows everything in it, now and later, and the page says so. W7 cannot be allowed any more if the
   record changed since the assistant asked.
4. The assistant repeats its call with `request_id` and gets the result. A call with `request_id` never changes anything, so it can be repeated safely.

The assistant does not get the right itself, except with A4, where the person changes its rights. Making a record ordinary is only checked and not tried, because PostgreSQL may not get a readable text for a look, not even
in a transaction that is undone.

### 5.1 Example

Mom asks her assistant to share the sensitive document "Safe code" with the circle `household`. It calls `manage_record_access`:

```json
{
  "action": "share",
  "ids": ["01900000-0000-7000-8000-000000000001"],
  "circle": "household",
  "role": "read",
  "reason": "Dad needs it while Mom travels"
}
```

The call fails, and nothing has changed:

```json
{
  "error": {
    "code": "PERSON_REQUIRED",
    "message": "Nothing happened yet, because only the person can allow this.",
    "details": {
      "request_id": "01900000-0000-7000-8000-000000000002",
      "approval_url": "https://myctx.example.com/a/01900000-0000-7000-8000-000000000002",
      "ends_at": "2027-03-02T09:00:00Z"
    }
  }
}
```

Mom opens the link. The page says that Dad could read "Safe code". Mom allows it, and the assistant repeats the first call with `request_id`:

```json
{
  "allowed": true,
  "records": [
    { "id": "01900000-0000-7000-8000-000000000001", "kind": "document", "title": "Safe code", "revision": 4, "changed": true }
  ]
}
```

This is the normal answer without `effects`, because they can name what the assistant may not see. `files_left_out` has only files that the assistant can find
now, and a record that it cannot find any more has only its `id`. The `revision` is the one from right after the change. If somebody changed the record since, the
next save fails with `VERSION_CONFLICT`.

<a name="click-rules"></a>

### 5.2 Rules

| Question | Answer |
| --- | --- |
| What does the assistant need to ask? | The level and scopes of the action itself. An approval does not replace them. For A4 and A5 only `context:read` or `vault:read`, at any level |
| Which call is the same request? | While it waits, the same action with the same values. `reason` and the order of a list do not matter |
| How long does a request stay open? | One day, or until the assistant is limited more. Turning "Use plugins" off counts too |
| How many can be open? | 5 for each assistant |
| Who can get the result, and how long? | Only the assistant that asked, for one day after the answer, as often as it asks. It also works after its limits changed. For everybody else and after that day, `request_id` is not found |
| What if it repeats the call without `request_id`? | That is a new call. What is already so mostly stays, and what the person undid needs a new click if it still needs one |
| When can it ask again after a denial? | After one day, or when the person allows it (A7). A denial counts for any change that needs a click and names one of these records, or changes the same circle. Sharing with a circle counts only for the records. For A4 and A5, for every request of the same kind |
| What can an assistant with a selection ask for? | P2, P4 and W7 with its records, and more rights for itself. Nothing for other assistants |
| What about an app that cannot be identified? | It cannot use A4 or A5, also not for itself, and cannot ask to make a record ordinary |

If one of several records needs a click, the whole call needs it. It is one request.

<a name="mcp-tools"></a>

## 6. The MCP tools

`manage_assistant` is new. Finding and reading documents and files is one tool each.

| Tool | Actions | Scopes |
| --- | --- | --- |
| `orient` | F1, C1, M1 (3), links to pages | `context:read` |
| `search_records` | F2, F3 | `context:read` or `vault:read` (1) |
| `get_record` | F4 to F6, link for A6 | `context:read` or `vault:read` (1) |
| `save_record` | W1, W2 | `context:write`. For a file `vault:write` |
| `manage_record` | W7, P1 to P4 | As for `save_record` |
| `manage_record_access` | S1 to S7 | `sharing:write`, and as for `save_record` |
| `manage_record_links` | W5, W6 | `context:write`. For a file also `vault:write` |
| `upload_file` | W3, W4 for a small file | `vault:write`. On a document also `context:write` |
| `create_upload_link` | W3, W4 for a large file, or one that the person has | As for `upload_file` |
| `create_approval_link` | A1 | For each record the scope to read or edit it |
| `manage_assistant` | A4, A5 | `context:read` or `vault:read` |
| `manage_circle` | C2 to C9 | C2: `context:write`. C7: `sharing:write`. Others: `sharing:write`, `context:write` and `vault:write` |
| `search_plugin_items` | M2 | `context:read` (3) |
| `get_plugin_item` | M3 | `context:read` (3) |
| `import_plugin_items` | M4 | `context:write` (3). For attachments also `vault:write` |
| `manage_plugin` | M5, M6, M8 to M10 | `context:write` (2, 3) |

1. With only `vault:read` they work only on files. `document_id` and `shared_with` are refused, and `get_record` leaves out who has access, links and circles instead of
   showing them empty. With only `context:read`, a file has no contents.
2. For M9 also `vault:write` if the plugin saves attachments.
3. And "Use plugins" is on for this assistant. The database checks it.

A write scope also needs its read scope, and `sharing:write` needs `context:read`.

A client can allow a tool forever by its name. So the search and read tools change nothing, and no rule about who confirms something depends on the client.
Each tool also has the standard hints of MCP. A tool that can change, replace or remove something is marked as destructive, even if some of its actions only add.

<a name="changes"></a>

## 7. What changes for programs

**What other programs can rely on**

- **MCP is the interface for other programs.** The web API belongs to the console and can change with every release. It needs the session of a browser, so a token
  of an assistant does not work there.
- **Before version 1.0** names can change. An old name is refused, not ignored, and the changelog says what to use instead.
- **From version 1.0 on** MCP only gets additions. Something is removed or gets another meaning only in a new major version, and the changelog announces it before.
- **An addition is no break.** A program has to expect new fields, actions and values in an answer, such as another `kind` or `role`, and must not treat an unknown one
  as one that it knows.

**With this change** assistants have to load the list of tools again. Some apps do this by themselves, others need a new chat, or a refresh in their settings.
Nobody has to sign in again. Saved prompts and lists of allowed tools need the new names.

### 7.1 MCP

| Before | After |
| --- | --- |
| `search_documents`, `search_files` | `search_records` |
| `get_document`, `get_file` | `get_record` |
| `save_document` | `save_record` |
| `manage_document` | `manage_record`. `move_space` is `manage_record_access: move` |
| `manage_document_access`: `add_member`, `link_circle` | `manage_record_access: share` |
| `set_member_role`, `set_circle_access` | `set_role` |
| `remove_member`, `unlink_circle` | `unshare` |
| `manage_document_links` | `manage_record_links` |
| `search_sources` | `search_plugin_items` |
| `get_source_document` | `get_plugin_item` |
| `import_source_document` | `import_plugin_items` |
| `manage_source` | `manage_plugin` |
| `manage_circle`: `invite`, `remove`, `list` | `add_member`, `remove_member`, and `orient` |

| Input before | After |
| --- | --- |
| `id`, `file_id`, `target_space`, `access` | `ids`, `id`, `space`, `role` |
| `body`, `body_offset`, `max_body_chars` | `text`, `text_offset`, `max_text_chars` |
| `include_archived` | `archived` in a search. Gone in `get_record`, which also opens what is archived |
| `kind` of `search_files` | `file_type`. `kind` is now `document` or `file` |
| `inline_image` | `file_as: image` |
| `source_id`, `folder`, `uid`, `uidvalidity`, `paperless_document_id`, `external_key` of a mail, `thread_messages` | `item` or `items` |
| `source_id` where the plugin itself is meant | `plugin_id` |
| `save_attachments` | `save_files` |
| `auto_co_own` | `joint_ownership` |
| `co_owners` and `circles` of `save_document` | Gone. Use `share` |
| `include_overdue`, `recent_limit`, `catalog_limit`, `expiring_days` | Gone |
| `expected_revision` to archive, restore or move | Gone |
| `role` for a circle was optional and meant `write` | Required |

**These calls worked at once before and need a click after:** what has a **click** in the column for something ordinary, and C3, C6, C7 and stepping down in C5 also for a circle with
something sensitive. Turning on a plugin or its automatic sync needs the link of M5.

### 7.2 Errors in MCP

An error is a normal result with `isError: true` and the JSON of [the example](#one-click). Programs use `code` and `details`. `message` is for people and can change.

| Code | What the assistant does |
| --- | --- |
| `APPROVAL_REQUIRED` | It asks with `create_approval_link`. `get_record` and searches do not fail, they answer with `needs_approval: true` |
| `PERSON_REQUIRED`, new | It shows `approval_url`, and repeats the call with `request_id` after the person says that they answered. It does not poll. If the person did not answer before `ends_at`, it has to ask again |
| `REQUEST_DENIED`, new | It stops and does not ask again before `ends_at`, unless the person says that they allowed it (A7) |
| `PLUGINS_OFF`, new | "Use plugins" is off, and the assistant may ask for it with `manage_assistant: set_access` and `use_plugins: true`. The message says so |
| `TOO_MANY_REQUESTS`, new | It asks the person to answer the open requests first |
| `WRITE_ACCESS_DENIED` | It stops. The level is too low, the person has no right to it, its [selection](#click-rules) does not allow it, or nobody can be asked for this call |

The codes that exist already stay, such as `INSUFFICIENT_SCOPE`, `VERSION_CONFLICT` and `NOT_FOUND`.

### 7.3 Web API

The console comes with the server, so both change together. **Whoever limits the size of requests by address in a proxy, as our example for Caddy does, has to change that
with the upgrade:** files go to `/api/files` and long texts to `/api/records/save`. The names change as in section 3, and these calls become one:

| Before | After |
| --- | --- |
| Four lists: search, documents, records shared with somebody, files | `GET /api/records` |
| A record, an earlier version, the text of a file | `GET /api/records/{id}` |
| Separate routes for one record, for several, and with attached files | One route for each action |
| The route for files that are not shared | `files_left_out` in the answer |
| `confirm_share_sensitive` | `seen` |
| Nine routes to preview, import and hide mail and Paperless documents | Four |
| Two searches in mail and Paperless | `POST /api/plugins/search` |
| Sessions, linked sign-ins and events | `GET /api/account` |

<a name="plugins"></a>

### 7.4 "Source" becomes "plugin" on all levels

The same thing was called source in the code and connector in the console. Now it has one word everywhere.

| Level | Before | After |
| --- | --- | --- |
| Console | Connectors, Sources, `/?tab=sources` | Plugins, `/?tab=plugins` |
| Scopes | `sources:read`, `sources:write` | None. `context:read` and `context:write`, and a [switch for each assistant](#plugins-and-mail) |
| Web API | `/api/sources`, `/api/draft/{tok}` | `/api/plugins` |
| Configuration | `[sources]`, `max_sources_per_user` | `[plugins]`, `max_plugins_per_user` |
| Commands | `sync-sources`, `upsert-source` | `sync-plugins`, `upsert-plugin` |
| Database | `ingest.sources`, `source_id`, `context.source_name`, `context.source_kind` | `ingest.plugins`, `plugin_id`, `context.plugin_name`, `context.plugin_kind` |
| Code | `myctx-sources`, `SourceKind` and the like | `myctx-plugins`, `PluginKind` and the like |
| New imported documents | The lines "Source" and "Source-ID" | "Plugin" and "Plugin-ID" |

In the code, the part that talks to one kind of server is a **connector**. So a plugin is always what a person connected.

**What keeps its name**

- The labels in the encryption of old logins, and the name of the old key for them. With other labels, logins in old backups could not be opened any more.
- Import keys such as `email:<ID>:...`, applied migrations, and old entries in the logs and the changelog.
- Documents that are imported already. The console reads the old and the new lines.

**The rename needs no extra steps.** The administrator installs the new version and runs `myctx db migrate`, as always.

- **Configuration and commands:** `[sources]`, `max_sources_per_user`, `sync-sources` and `upsert-source` still work and mean the new names. In `scopes_supported` and `required_scopes`
  the old scopes stay valid, but only as names, like `openid`. In `default_scopes` they are ignored. The changelog says what can be renamed or removed.
- **On without a setting:** plugins are on as soon as the database has its [encryption key](../operations/secrets.md#turn-on-encryption). `enabled = false` turns them off.
- **Mailboxes and Paperless:** the migration only renames the tables and columns, so the connections and their logins stay. Automatic sync goes on.
- **Assistants:** "Use plugins" starts off for all of them, also for those that could use mail before. The person turns it on in the console, or with one click when the assistant
  asks (A4). An app that cannot be identified cannot use plugins any more.
- **Old tokens:** the old scopes in a token give no rights. A token with old scopes and no other myctx scope is refused, and does not get `default_scopes` instead. The old scopes can
  stay at the sign-in provider, because some apps may still ask for them.

<a name="limitations"></a>

## 8. Limitations

**What an assistant cannot do**

- **On purpose:** delete, use the trash, answer requests, enter passwords, change the account, or read the lists of A3, A6, A11 and U1.
- **For now:** rename or forget an assistant, let it ask again, limit new ones, and change the server, folders and rules of a plugin.

**What the console cannot do for now:** write a new document, and change the search aliases or `external_key` of one.

**What nobody can take back**

- What a person or an assistant read. What an assistant gets goes to the service that runs it.
- The old name, description, tags and dates of a file, the old prefix of a record, and old search aliases. They are not kept.
- The search aliases and the text from Paperless of a record that was made sensitive, and approvals that ended.
- The history of a person who lost access. If they get it back, they do not see the earlier versions any more.

**What the rules do not prevent**

- An assistant that read something sensitive, or a mail, can write it into another record that more people can open, ordinary or sensitive. The server cannot see
  that it is a copy. A mail can also contain text that tricks the assistant into that.
- With an approval to edit, it can save the text of an earlier version as the new one. That has the same result as W7, without the click.
- An assistant that was tricked can share something ordinary with a person who has an account on the server, archive records, take away access, or make many records
  sensitive. The person can change most of that back, but gets no message. They have to open [the list](#actions-list).
- Over MCP only the calls that need `expected_revision` notice that a record changed since the assistant read it. Sharing and moving do not.
- An assistant that was tricked can also send the person a link. The page shows what would really happen, but cannot know whether the person wanted it.
- When a record becomes ordinary, the assistants of everybody who has access can read it without asking, with the earlier versions that this person can see.
- Whoever has an open console session can allow a request, as they can make the same change there.

**What can be a nuisance**

- An assistant cannot withdraw a request. If the person denies a mistaken one, they have to let it ask again (A7), or make the change themselves.
- Without the `request_id`, or after a day, the assistant has to look at the record to learn what happened.
- Apps that cannot be identified share their requests and denials.

## 9. Alternatives

**Who confirms**

- **Leave it to the console.** The person repeats by hand what they told the assistant.
- **Ask for more.** In a [test with 1,053 paid testers](https://claude.com/blog/auto-mode-default-in-claude-code), people stopped about 17% of the dangerous commands
  early in a session, and about 5% after 50 or more questions. That was about programming, but a question that comes often is read less here too.
- **Ask before something ordinary is shared with somebody new.** What they read cannot be taken back. But it would probably be the most frequent question, and only
  people with an account on the server can get the record. If the list shows wrong shares, a setting for each assistant is the next step.
- **Let the assistant learn the result by the same call, without an ID.** The server could not tell a question about the result from a new instruction.
- **Let the app of the person open the page itself.** MCP has this as URL mode elicitation, but not every client supports it, so the link has to work anyway. It can
  be added later for clients that declare it. The person still answers in the console.
- **Ask for a new sign-in before lasting changes.** Whoever has the open session can make the same changes in the console without one.
- **Let an approval to edit also cover sharing.** The person would allow access for others without seeing for whom.
- **Give the assistant the right for some minutes.** It could use it for something else than what the person saw.
- **Describe the effects without trying the change.** Triggers add owners, move records and end approvals. A second description of that would become wrong.

**The API**

- **Keep the word source, or use plugin only in the console.** Then people, assistants and contributors have several words for one thing. "Source" also does not fit a later
  kind that holds no documents, such as a password manager.
- **`search_plugins` as the name of the tool.** It sounds like a search for plugins to install.
- **Own scopes for plugins, such as `plugins:read`.** With the defaults, each administrator would have to add them at the sign-in provider and in the configuration, and each person
  would have to connect the assistants again. The configuration template never named the old ones, so by default no assistant could use mail. A switch does the same with one click.
- **"Use plugins" on from the start, or a question when a mailbox is connected.** Every new assistant could read login codes without a question. A question while connecting does not
  cover assistants that come later.
- **Keep two APIs and only align the names.** Each change would still be written, checked and tested twice.
- **One tool for all changes of a record.** Then a client that always allows archiving also always allows sharing. For the same reason `move` is in
  `manage_record_access`: it can show an ordinary record to more people without a click.
- **One `share` that sets exactly this role.** Sharing 12 notes for reading would take away the right to write where somebody had it.
- **`expected_revision` for every change.** An assistant would have to load each record before it archives it, and sharing had none before either.
- **Effects as data instead of sentences.** That is needed when the console gets translated. It can be added beside the sentences then, because no program may depend on
  the words.
- **A public web API with versions, tokens and an OpenAPI description.** It would be a second interface to keep stable. MCP covers
  reading, writing, sharing and importing, and describes its own inputs. The code does not have to rule it out for later.

## 10. Consequences

- The access rules stay in PostgreSQL, and no assistant gets a new right to sensitive contents.
- **One type describes a change.** MCP, the web API and a stored request read the same one, and one function makes the change, decides if somebody has to confirm it, and
  returns the description.
- The log stores which assistant made a change, and with which call. That needs a migration.
- **[Permissions](../permissions.md) is the list of all actions once this is built:** the role, the scopes and who confirms. A new tool action needs a row there, and a test fails if
  one is missing. It cannot check if the row is right. The code owns the routes and inputs. This decision does not change for later actions.
- The rules for contributors change: `expected_revision` is required over MCP only to save, to replace a file and to go back to a version. The console
  sends the revisions with every change of records.
- It replaces these parts of [decision 0019](0019-standalone-files.md): only the console makes a record sensitive or ordinary, or restores an earlier version, and an
  assistant cannot archive, restore, share or move something sensitive, or invite to a circle that holds it, raise a role there or restore it.
- [Decision 0012](0012-permission-changes.md) let an assistant confirm an invitation itself. Decision 0019 ended that. Now the person allows it with a click.

<a name="words"></a>

## 11. Words

| Word | Meaning |
| --- | --- |
| **Record** | A document or a file |
| **Sensitive** | A record that an assistant finds by its title, but does not read without the person. The server encrypts its text. Every other record is **ordinary** |
| **Role** | `read`, `write` (also change it) or `owner` (also share, move, archive and delete it) |
| **Circle** | A group of people that records are shared with. Its members have a role too |
| **Joint ownership** | A setting of a circle: its owners also become owners of what is newly shared with it for writing |
| **Step down** | An owner takes a lower role |
| **Space** | Where a record is kept: with one person, or in a circle |
| **Prefix** | A folder inside a space, such as `Travel/2026` |
| **Search aliases** | More words that a document is found by, such as translations |
| **`external_key`** | A name that an assistant gives a document, to find it again. Each person has their own keys in each space ([decision 0008](0008-document-keys.md)) |
| **Version** | An older or the current state of a text or of the contents of a file |
| **Revision** | A number that goes up with each change of a record |
| **Plugin** | One connection that a person made: a mailbox, or a Paperless server with scanned documents. `kind` says which. Before, it was called source or connector |
| **Level** | What the person lets one assistant do with ordinary records: find, read or edit. A new assistant starts with edit |
| **Selection** | The person can limit an assistant to some records and circles |
| **Scope** | What the sign-in of the assistant allows, such as `context:write` |
| **App that cannot be identified** | A program whose sign-in does not say which one it is. All of them count as one assistant |
