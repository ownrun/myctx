# Let assistants do what the console does, and ask the person for what matters

**Proposed**

This page is the specification of what a person can do in the console, what an assistant can do over MCP, who confirms it, and
which APIs both use.

| Section | Answers |
| --- | --- |
| [2](#decision) | Which rule decides who confirms something? |
| [3](#all-actions) | What can the console and an assistant do, and with which API call? |
| [4](#one-click) | What happens when the person has to allow something? |
| [5](#mcp-tools) | Which MCP tools are there, and what does each one need? |
| [6](#changes) | What changes for programs that use the APIs today? |
| [7](#limitations) | What is not possible? |

## 1. Context

A person can work in the console, or tell an assistant what to do. The two have grown apart:

- An assistant that should share a sensitive record can only answer that the person has to do it in the console. The person
  then repeats by hand what they just asked for.
- An assistant cannot mark something as sensitive or go back to an earlier version. Of a text file or a scan it gets a
  download link and short parts in a search, but not the whole text.
- Nobody can tell an assistant "let the other one only read". That takes a visit to the settings.
- An assistant can make somebody an owner of an ordinary record, and no owner can remove another one. Nothing asks the person
  first.
- No page shows what an assistant shared, moved or archived. An action that can be undone helps nobody who does not notice it.
- [Permissions](../permissions.md) lists roles and scopes. No page shows each web route beside its MCP tool, with who confirms it.

<a name="decision"></a>

## 2. Decision

**What the console can do, an assistant can do or ask for, unless a table below says that only the person can do it.** Both use
the same rules in PostgreSQL.

### 2.1 Words

| Word | Meaning |
| --- | --- |
| **Record** | A document or a file |
| **Sensitive** | A record that an assistant finds by its title, but does not read without the person. The server encrypts its text |
| **Ordinary** | Every other record |
| **Role** | What a person can do with a record or in a circle: `read`, `write` (also change it) or `owner` (also share, move, archive and delete it) |
| **Circle** | A group of people that records are shared with. Its members have a role too |
| **Joint ownership** | A setting of a circle: its owners also become owners of what is newly shared with it for writing |
| **Step down** | An owner takes a lower role |
| **Space** | Where a record is kept: with one person, or in a circle. In a circle, its members can open it |
| **Prefix** | A folder inside a space, such as `Travel/2026` |
| **Search aliases** | More words that a document is found by, such as translations |
| **`external_key`** | A name that an assistant gives a document, to find it again. It is unique in a space |
| **Version** | An older or the current state of a text or of the contents of a file |
| **Revision** | A number that goes up with each change of a record. It shows if somebody changed the record meanwhile |
| **Source** | A mailbox, or a Paperless server with scanned documents, that a person connected |
| **Level** | What the person lets one assistant do with ordinary records: Find, Read or Edit. A new assistant starts with Edit |
| **Selection** | The person can limit an assistant to some records and circles |
| **Scope** | What the sign-in of the assistant allows, such as `context:write` |
| **App that cannot be identified** | A program whose sign-in does not say which one it is. All of them count as one assistant |

### 2.2 Who confirms

| In the tables | What happens | When |
| --- | --- | --- |
| **No** | It happens at once | The person can take it back in the console, or it adds something new |
| **Dialog** | The console asks before it happens, in a window or on the page | A mistake would be annoying or would show something to others |
| **Approval** | The person allows reading or editing the named records, for a time that they choose. Then the assistant does it. This exists today | The contents of something sensitive |
| **One click** | The person sees what one request would change and allows it. Then the server does it, once. [This is new](#one-click) | See the rule below |
| **Link to the page** | The assistant gives a link to the page of the console that shows it. The person looks or decides there. The assistant learns nothing about it | Lists and logs about the person, and signing out |
| **Only the person** | An assistant cannot do it and cannot ask for it | It deletes something or is about the trash, needs a password, answers a request, or is about the person's account and sessions. Some actions are also just [not built yet](#limitations) |

**The rule: an assistant asks before it shows something sensitive to more people, gives somebody lasting power, or gives up what belongs to
the person.** People stop reading questions that come often, so everything else needs none. An assistant needs one click for:

1. **Showing something sensitive to more people, or letting them do more with it.** That is sharing it, raising a role, and making it
   ordinary. Going back to an earlier version of it counts too, because people who got access later could then read that. So do moving it to
   a circle that it is not shared with yet, because the owners of the circle can add people later, and inviting somebody to a circle that holds it, raising
   a role there and restoring that circle. Restoring a record from the archive counts only if somebody can open it who could not before.
2. **What the person cannot take back alone, also for something ordinary.** Today nobody is asked for these:
   - a new owner, and turning on joint ownership, which makes new owners later,
   - giving up ownership, and leaving,
   - taking a record out of a place where the person cannot put it back, for example because somebody else owns it.
3. **Giving an assistant more rights, or limiting another assistant.** Without a click, an assistant that was tricked could switch off the
   others. An approval of the person that starts to work again because a record is restored counts too, also for something ordinary.

**These need no click, although they change something important:**

- **Taking away access to something sensitive, or lowering it.** The person can give it back.
- **An assistant that limits itself**, or ends its own approvals.
- **Archiving something sensitive**, also many records at once. It gives nobody access and deletes nothing. People who could open it still can, but
  not change it. Approvals rest until somebody restores it.
- **Making something sensitive.** It protects the record at once. It also removes the search aliases and the text that
  Paperless read from a scan, for good. The contents stay. All other assistants, also those of other people, then need an approval to
  read it, and approvals that they had for it end. The answer has to say that, and that whoever runs the server can still read the record.
- **Creating something in a circle**, also if it is sensitive. The members see it at once, and with joint ownership the
  owners of the circle own it. But it is a new record, and nobody gets access to one that was there before.
- **Changing the name, description, tags, prefix or search aliases**, although the old values are [not kept](#limitations).

The person sees this afterwards in [the list of what assistants did](#actions-list), which also says what is missing there.

**The tables assume that the assistant has the level and scopes that the action needs.** If the person set a lower level, reading and editing
something ordinary needs an approval too, as today. Going back to an earlier version counts as editing there. Every other change of a
record or circle is refused, and it cannot ask for it. It can still ask for a higher level for itself.

If one call names several records and one of them needs a click, the whole call needs it, and it is one request.

<a name="all-actions"></a>

## 3. All actions

Each topic has two tables with the same IDs. The first compares who can do it and who confirms it. The second has the calls.

**How to read the first table**

- **Role** is what the person needs. It is the same in the console and for an assistant.
- **(new)** marks what an assistant cannot do today. Every **one click** is new. For something sensitive, the assistant is refused there
  today, except in C3, C6, C7 and for stepping down in C5. For something ordinary, nobody is asked today.

**How to read the second table**

- `{id}` in a route stands for a value. `manage_record: archive` names the tool and its `action`.
- After the colon come the inputs. `?` means optional. **New** marks what this API does not have today.
- `-` means that there is no such call, or that the case cannot happen.
- Changes of records and circles, and imports, also take a `reason` for the history: optional in the web API, required over MCP.
  P6 and P7 have none. `create_approval_link`, and `set_access` and `end_approvals` of `manage_assistant`, need a `reason`. The person sees it
  on the page of the request, if there is one.
- `expected_revision` is the revision that the caller saw. If the record has changed since, the call fails with `VERSION_CONFLICT`.
- `also` (web) and `file_ids` (MCP) name attached files that change together with their document. The caller has to own them. `also` is
  a list of `id` and `expected_revision`, `file_ids` a list of IDs.
- The web API answers `SENSITIVE_SHARE_CONFIRMATION_REQUIRED` if a call would show something sensitive to more people. The
  console asks, and repeats the call with `confirm_share_sensitive`.
- The answer names what matters. The code has all fields: the [web API](../../domain/myctx-wire/src/) and the
  [MCP tools](../../server/myctx-mcp/src/schema/).

The code comes with a test. It fails if this page does not name a route of the console or an action of a tool. It cannot check who
confirms something.

### 3.1 Find and read

| ID | Action | Role | Console | Assistant: ordinary | Assistant: sensitive |
| --- | --- | --- | --- | --- | --- |
| F1 | Get an overview: spaces, circles, tags, what is new | `read` | No | No | No |
| F2 | Search and browse documents and files | `read` | No | No | No, by title, prefix and tags only |
| F3 | See which records another person can open too | `read` | No | No **(new)** | No **(new)** |
| F4 | Search and browse files | `read` | No | No | No, by name, prefix and tags only |
| F5 | Open a document | `read` | No | No | Approval |
| F6 | Open or download a file | `read` | No | No | Approval |
| F7 | Read the text of a file | `read` | No | No **(new)** | Approval **(new)** |
| F8 | See links and attached files | `read` | No | No | No. It sees the notes on the links, but not the text of the record |
| F9 | Read an earlier version | `read` | No | No | Approval |
| F10 | List the versions | `read` | No | No **(new)** | Not possible, not even with an approval |

| ID | Web API | MCP | Answer |
| --- | --- | --- | --- |
| F1 | `GET /api/content/overview`: `space?`, `prefix?`, `tags?`. `GET /api/content/prefixes`: `space?` | `orient`: `space?`, `recent_limit?`, `tag_limit?`, `expiring_days?` | Spaces, circles, prefixes and tags with their counts. MCP also: the limits and scopes of the assistant (**new:** also its selected records and circles), people to share with, recent and expiring documents, sources |
| F2 | `GET /api/content/search`: `q`, `kind?`. `GET /api/content/documents`: `q?`, only documents. Both: `space?`, `prefix?`, `tag?`, `tags?`, `origin?`, `source_prefix?`, `expiring_days?`, `include_archived?`, `sort?`, `limit?`, `offset?` | `search_records`: `query?`, `space?`, `prefix?`, `tags?`, `expiring_within_days?`, `include_overdue?`, `include_archived?`, `limit?`. **New:** `kind?`, `offset?` | A list with ID, title, space, tags, dates and the part of the text that matches. `has_more` and `next_offset` for the next page. A search with words finds only the best matches, so its pages end early |
| F3 | `GET /api/content/records`: `with?`, `limit?`, `offset?` | `search_records`: `limit?`. **New:** `shared_with`, `offset?` | The same list. `shared_with` is a username. Your own shows what others share with you. It does not work together with words or filters. Web: `with` is a person or a circle. Without it, the list shows what others share with you |
| F4 | `GET /api/content/files`: `q?`, `kind?`, `space?`, `prefix?`, `document?`, `attached?`, `sensitive?`, `archived?`, `before?`, `limit?` | `search_files`: `query?`, `kind?`, `space?`, `prefix?`, `cursor?`, `limit?`. **New:** `document_id?`, `attached?`, `archived?` | A list with ID, name, type, size and the documents that it is attached to. `next_cursor` for the next page |
| F5 | `GET /api/content/records/{id}`: `body_offset?`, `max_body_chars?`, `include_archived?` | `get_record`: `id`, or `space` and `external_key`. `body_offset?`, `max_body_chars?` | The text in parts, tags, dates, `revision`, who has access, attached files. Without an approval, everything but the text and the number of the version, and `needs_approval: true`. The web API finds an archived record only with `include_archived` |
| F6 | `GET /api/content/files/{id}`: `version?`, `inline?` | `get_file`: `id`, `version?`, `inline_image?` | Web: the contents. MCP: details, a download link that ends soon, and a small JPEG, PNG, GIF or WebP directly |
| F7 | `GET /api/content/files/{id}/text`: `version?` | `get_file`: `id`, `version?`. **New:** `text_offset` | Web: the start of a text file, and `truncated` if there is more. Anything else is refused. MCP: the text of a text file, or what Paperless read from a scan. `text_offset` starts at 0 and counts characters. `next_text_offset` is missing at the end. A sensitive scan, any other PDF or image, and a very large file have no text. Then the answer has `text_skipped_reason` |
| F8 | `GET /api/content/records/{id}/relations`, `GET /api/content/records/{id}/attached` | `get_record`: `id` | Links in both directions and attached files. Only what the caller can find. `attached` lists only the files that the caller owns, with what `also` needs |
| F9 | A document: `GET /api/content/records/{id}/versions/{version}`: `body_offset?`, `max_body_chars?`. A file: as for F6 with `version` | `get_record` or `get_file`: `id`, `version` | As for F5 and F6, with who changed it and why |
| F10 | `GET /api/content/records/{id}/versions` | `get_record`: `id`. **New:** `include_versions` | Number, title, time, person, app and reason of each version |

### 3.2 Write

| ID | Action | Role | Console | Assistant: ordinary | Assistant: sensitive |
| --- | --- | --- | --- | --- | --- |
| W1 | Write a new document | `write` in the space | Not possible. Only an import creates one | No | No **(new)** |
| W2 | Change text, title, tags, dates or prefix, or the name and description of a file | `write` | No | No | Approval |
| W3 | Upload a new file | `write` in the space, and on the document if it is attached to one | The person confirms the chosen file | No | No **(new)**. Approval to attach it to a sensitive document |
| W4 | Replace a file with a new version | `write` | The person confirms the chosen file | No | Approval |
| W5 | Link two records, or attach a file | `write` on the first, `read` on the second | No | No | Approval if the first is sensitive. Otherwise No |
| W6 | Remove a link, or detach a file | As for W5 | Dialog. No on the page of the file | No | As for W5 |
| W7 | Go back to an earlier version | `write` | Dialog. No for a file | No **(new)** | One click |

| ID | Web API | MCP | Answer |
| --- | --- | --- | --- |
| W1 | - | `save_record`: `title`, `body?`, `space?`, `prefix?`, `tags?`, `search_aliases?`, `starts_on?`, `ends_on?`, `external_key?`, `circles?`. **New:** `sensitive?`, then without `search_aliases` and `circles` | `id`, `revision`, and if it was created or updated. The same `external_key` updates the document that has it |
| W2 | `PATCH /api/content/records/{id}`: `expected_revision`, `title?`, `body?`, `tags?`, `prefix?`, `starts_on?`, `ends_on?` | `save_record`: `id`, `expected_revision`, and what changes, as for W1 but without `space`, `circles` and `sensitive`. `clear_fields?` removes dates, key or prefix. A file has no `external_key` | The new `revision`. What is left out stays, but a new title or text removes the search aliases unless they are sent again |
| W3 | `POST /api/content/files`: the file, `description?`, `space?`, `prefix?`, `attach_to?`, `sensitive?`. In parts, see below | `upload_file`: `filename`, `content_text` or `content_base64`, `mime_type?`, `description?`, `space?`, `prefix?`, `document_id?`. For larger files `create_upload_link`: `space?`, `prefix?`, `description?`, `document_id?`. **New** in both: `sensitive?` | The ID and revision, and who has access to the document but not to the file (`cannot_see`). `create_upload_link`: a page for the person and an address for programs, for a short time. Without `space`, the file goes to your own space, also if it is attached to a shared document |
| W4 | As for W3: the file, `replace_file_id`, `expected_revision` | As for W3: the file, `replace_file_id`, `expected_revision`. **New** in `create_upload_link`: `expected_revision` | As for W3. The file stays where it is, so a space, prefix or document is refused |
| W5 | `POST /api/content/records/{id}/links`: `to_id`, `relation`, `note?` | `manage_record_links: link`: `from_id`, `to_id`, `relation`, `note?` | The link, and who cannot see the attached file. `relation` is `attachment`, `part_of`, `evidence_for`, `supersedes` or `related_to` |
| W6 | `DELETE /api/content/records/{id}/links`: `to_id`, `relation`, `direction?` | `manage_record_links: unlink`: `from_id`, `to_id`, `relation` | That it is removed. Without such a link, the call fails with `NOT_FOUND` |
| W7 | `POST /api/content/records/{id}/versions/{version}/restore`: `expected_revision` | `manage_record: restore_version` **(new)**: `id`, `version`, `expected_revision`. For something sensitive, `version` comes from the person or from F9 | The new `revision`. The old text becomes a new version |

A large file goes up in parts: `POST /api/content/files/multipart/init`, then `PUT /api/content/files/multipart/{upload_id}/parts/{part_number}` for
each part, then `POST /api/content/files/multipart/{upload_id}/complete`. `GET /api/content/files/multipart/{upload_id}/status` tells where to go
on, and `DELETE /api/content/files/multipart/{upload_id}` gives up.

`space` can be a circle. Then its members see the new record at once. To share it with somebody else is a second step (S1 or S5), if that
needs a click. So `save_record` refuses `sensitive` together with `circles`, and a circle in `circles` that would add an owner. For a
record that exists it refuses `circles` and `sensitive`, and with `id` also `space`. S5, S9 and P1 change those. With `external_key`, `space` says where to
look, and there is no `expected_revision`. Such an update is W2, also for who confirms it.

### 3.3 Share and move

| ID | Action | Role | Console | Assistant: ordinary | Assistant: sensitive |
| --- | --- | --- | --- | --- | --- |
| S1 | Share with a person | `owner` | Dialog for an owner or something sensitive. Afterwards it asks about attached files | No. **One click** for an owner | One click |
| S2 | Change what a person can do | `owner` | Dialog to make an owner or step down | No. **One click** to make an owner or to step down | No **(new)**. **One click** to raise it or to step down |
| S3 | Stop sharing with a person | `owner` | Dialog | No | No **(new)** |
| S4 | Give up your own access | Any. An owner only if another one stays | Dialog | **One click** | One click |
| S5 | Share with a circle | `owner`, and `write` in the circle | Dialog for something sensitive. Afterwards it asks about attached files | No. **One click** if joint ownership adds an owner | One click |
| S6 | Change what a circle can do | `owner` | No | No | No **(new)**. **One click** to raise it |
| S7 | Stop sharing with a circle | `owner`, or owner of the circle | Dialog | No. **One click** if the person does not own the record or cannot write in the circle | No **(new)**. **One click** as for something ordinary |
| S8 | See which attached files are not shared | `read` | No | No | No. After a click, `get_record` shows who has access to each file |
| S9 | Move to another space | `owner`, and `write` in the target | Dialog if it has files, or if it is sensitive and does not go to your own space | No. **One click** if joint ownership adds an owner, or if the person cannot move it back | No **(new)** to your own space or to a circle that it is shared with already. Otherwise, and as for something ordinary, **one click** |

| ID | Web API | MCP | Answer |
| --- | --- | --- | --- |
| S1 | `POST /api/content/records/{id}/members`: `member`, `role`, `confirm_share_sensitive?`. For several: `POST /api/content/records/access`: `ids`, `member`, `role`, `confirm_share_sensitive?` | `manage_record_access: add_member`: `id`, `member`, `role`. **New:** `ids` instead of `id` | Who has access now, and attached files that were not shared (`files_not_shared`). Over MCP also those that the caller cannot share. For `ids`: web `ok`, MCP which ones were shared already. Those keep their role |
| S2 | `PUT /api/content/records/{id}/members/{member}`: `role` | `manage_record_access: set_member_role`: `id`, `member`, `role` | Who has access now |
| S3 | `DELETE /api/content/records/{id}/members/{member}`. For several: `DELETE /api/content/records/access`: `ids`, `member` | `manage_record_access: remove_member`: `id`, `member`. **New:** `ids` instead of `id` | Who has access now. MCP also: attached files that are still shared (`files_still_shared`). For `ids`: web `ok`, MCP which ones were not shared |
| S4 | `DELETE /api/content/records/{id}/members/{member}` with yourself | `manage_record_access: leave`: `id` | If you can still open it, for example through a circle |
| S5 | `POST /api/content/records/{id}/circles`: `circle`, `access?`, `confirm_share_sensitive?`. For several: `POST /api/content/records/access`: `ids`, `circle`, `access?`, `confirm_share_sensitive?` | `manage_record_access: link_circle`: `id`, `circle`, `access?`. **New:** `ids` instead of `id` | As for S1. Without `access`, the circle gets `write` |
| S6 | `PUT /api/content/records/{id}/circles/{circle}`: `access` | `manage_record_access: set_circle_access`: `id`, `circle`, `access` | Who has access now |
| S7 | `DELETE /api/content/records/{id}/circles/{circle}`. For several: `DELETE /api/content/records/access`: `ids`, `circle` | `manage_record_access: unlink_circle`: `id`, `circle`. **New:** `ids` instead of `id` | As for S3 |
| S8 | `GET /api/content/records/{id}/unshared-files`: `member` or `circle` | In the answer to S1 and S5 | Web: the attached files that you can share, each with `shared` and `can_stop` |
| S9 | `PUT /api/content/records/{id}/space`: `space`, `expected_revision`, `also?`, `confirm_share_sensitive?` | `manage_record: move_space`: `id`, `target_space`, `expected_revision`. **New:** `file_ids?` | The new space and `revision`, and as for S1 |

In this topic, `ids` takes up to 100 records, all or none. `role` is `read`, `write` or `owner`. `access` is `read` or `write`.

Nobody can remove another owner or lower their role. Owners can only step down (S2) or leave (S4) themselves.

The person cannot move a record back if it leaves a circle where they cannot write, or the own space of somebody else.

With **joint ownership**, the owners of a circle become owners of what is newly shared with it for writing. Changing an existing share
from `read` to `write` (S6) does not do that.

### 3.4 Sensitive, archive and trash

| ID | Action | Role | Console | Assistant: ordinary | Assistant: sensitive |
| --- | --- | --- | --- | --- | --- |
| P1 | Make sensitive | `owner` | Dialog | No **(new)** | - |
| P2 | Make ordinary | `owner` | Dialog | - | One click |
| P3 | Archive | `owner` | Dialog. No for a file | No | No **(new)** |
| P4 | Restore from the archive | `owner` | Dialog. For a file only if it is sensitive and somebody new can open it (**new**) | No. **One click** if an approval of the person starts to work again | No **(new)**. **One click** if somebody new can open it, or an approval of the person starts to work again |
| P5 | Delete a record or an earlier version | `owner` | Dialog | Only the person | Only the person |
| P6 | See the trash, or restore from it | `owner` | No | Only the person | Only the person |
| P7 | Delete for good now | `owner` | Dialog | Only the person | Only the person |

| ID | Web API | MCP | Answer |
| --- | --- | --- | --- |
| P1 | `PUT /api/content/records/{id}/sensitive`: `sensitive: true`, `expected_revision`, `also?` | `manage_record: mark_sensitive` **(new)**: `id`, `expected_revision`, `file_ids?`. Or `ids`, up to 100, all or none | The new `revision`, attached files that are still ordinary, and what was removed |
| P2 | The same route: `sensitive: false`, `expected_revision`, `also?` | `manage_record: mark_ordinary` **(new)**: `id`, `expected_revision`, `file_ids?` | The new `revision` |
| P3 | `POST /api/content/records/{id}/archive`: `expected_revision`, `also?`. For several: `POST /api/content/records/bulk-archive`: `ids` | `manage_record: archive`: `id`, `expected_revision`. Or `ids`, up to 100. **New:** `file_ids?` | What was archived. With `ids`, it skips what it cannot archive and names it |
| P4 | `POST /api/content/records/{id}/restore`: `expected_revision`, `also?`. For several, **new:** `POST /api/content/records/bulk-restore`: `ids`. **New** in both: `confirm_share_sensitive?` | `manage_record: restore`: `id`, `expected_revision`. **New:** `file_ids?`, or `ids` instead of `id`, up to 100 | The new `revision`. With `ids`, what was restored. It skips what it cannot restore and names it |
| P5 | `POST /api/content/records/{id}/delete`: `expected_revision`, `also?`. `POST /api/content/records/{id}/versions/{version}/delete`: `expected_revision` | - | When it is removed for good |
| P6 | `GET /api/trash`. `POST /api/trash/{id}/restore`: `version_id?` | - | The deleted records and versions, with that time |
| P7 | `POST /api/trash/{id}/delete-now`: `purge_at`, `version_id?` | - | `ok` |

**Who is new after P4?** People who got access to a file after it was archived cannot open it until it is restored, unless they own it. Comparing
roles before and after does not show that, and the person cannot see the members of every circle. So a function in PostgreSQL decides it, with the
record locked. That people can change the record again does not count.

### 3.5 Circles

Here "sensitive" means that something sensitive is shared with the circle, also if it is archived.

| ID | Action | Role | Console | Assistant: ordinary | Assistant: sensitive |
| --- | --- | --- | --- | --- | --- |
| C1 | See circles and members | `read` | No | No | No |
| C2 | Create a circle | Anybody | No | No | - |
| C3 | Change the description or joint ownership | `owner` | No | No. **One click** to turn on joint ownership | The same |
| C4 | Invite a person | `owner` | Dialog for an owner or something sensitive | No. **One click** for an owner | One click |
| C5 | Change a role | `owner` | Dialog to make an owner or step down | No. **One click** to make an owner or to step down | No. **One click** to raise it or to step down |
| C6 | Remove a member | `owner` | Dialog | No. **One click** if records leave the circle with them | The same |
| C7 | Leave | Any. An owner only if another one stays | Dialog | **One click** | One click |
| C8 | Archive | `owner` | Dialog | No | No |
| C9 | Restore | `owner` | Dialog for something sensitive | No | One click |

| ID | Web API | MCP | Answer |
| --- | --- | --- | --- |
| C1 | `GET /api/circles`: `include_archived?` | `orient` | Each circle with your role, its size and its members, and the people that you can share with. `orient` gives only the names of archived circles. The web API lists archived circles only for their owners |
| C2 | `POST /api/circles`: `name`, `description?`, `auto_co_own?` | `manage_circle: create`: `circle`, `description?`. For joint ownership C3 | The circle. `auto_co_own` is joint ownership |
| C3 | `PUT /api/circles/{name}`: `description?`, `auto_co_own?` | `manage_circle: update`: `circle`, `description?`, `auto_co_own?` | The circle |
| C4 | `POST /api/circles/{name}/members`: `member`, `role`, `confirm_share_sensitive?` | `manage_circle: add_member`: `circle`, `member`, `role` | The circle with its members |
| C5 | `PUT /api/circles/{name}/members/{member}`: `role` | `manage_circle: set_member_role`: `circle`, `member`, `role` | The circle with its members |
| C6 | `DELETE /api/circles/{name}/members/{member}` | `manage_circle: remove_member`: `circle`, `member` | How many records left the circle with them. Those are the ones without an owner among the members who stay |
| C7 | The same route with yourself | `manage_circle: leave`: `circle` | How many records left the circle with you |
| C8 | `POST /api/circles/{name}/archive` | `manage_circle: archive`: `circle` | The circle |
| C9 | `POST /api/circles/{name}/restore`: `confirm_share_sensitive?` | `manage_circle: restore`: `circle` | The circle |

`role` is `read`, `write` or `owner`. Nobody can remove another owner or lower their role. An owner can step down only if another one stays.
C3 to C6 need a circle that is not archived.

### 3.6 Mail and Paperless

Each source belongs to one person, so there is no role. If the server has sources turned off, these routes answer "not found" and the four
tools do not exist.

| ID | Action | Console | Assistant |
| --- | --- | --- | --- |
| M1 | See the sources | No | No |
| M2 | Browse and search | No | No |
| M3 | Look at one message or document, without saving it | No | No |
| M4 | Import | No | No |
| M5 | Connect a source, or change its login | The person enters the password | It prepares a link, and the person enters the password there |
| M6 | Change the name, or turn it or its sync on or off | No | No |
| M7 | Change the server, folders or rules | No. For another server, the person enters the password again | Only the person |
| M8 | Test the connection | No | No **(new)** |
| M9 | Sync now | No | No, but only a source that syncs by itself |
| M10 | Hide an item, or show it again | No | No |
| M11 | Delete a source | Dialog | Only the person |

| ID | Web API | MCP | Answer |
| --- | --- | --- | --- |
| M1 | `GET /api/sources` | `orient` | Name, kind, folders, and if the last sync worked. Never a password |
| M2 | `POST /api/sources/feed`: `source_id?`, `kind?`, `folder?`, `query?`, `before?`, `limit?`, `refresh?`. `POST /api/sources/{id}/emails/search`: `folder?`, `query?`, `from?`, `subject?`, `since?`, `before?`, `unseen_only?`, `limit?` | `search_sources`: `source_id?`, `kind?`, `query?`, `folder?`, `from?`, `since?`, `before?`, `status?`, `limit?`. **New:** `before_uid?` | Messages by thread and Paperless documents, and if they were imported. For older ones: over MCP `next_before_uid` for one mailbox, in the web feed `next_before` |
| M3 | `POST /api/sources/{id}/emails/preview`: `folder`, `uid`, `uidvalidity`, `max_body_chars?`. `POST /api/sources/{id}/paperless/preview`: `doc_id`, `max_body_chars?` | `get_source_document`: `source_id`, and `folder`, `uid`, `uidvalidity` or `paperless_document_id`. `max_body_chars?` | The text and the list of attachments. Over MCP each has its `index` for M4. In the web API it is the place in the list, from 0 |
| M4 | All: `space?`, `prefix?`, `title?`, `tags?`, `link_to_id?`, `link_relation?`, `link_note?`. `POST /api/sources/{id}/emails/import`: the mail as for M3, `save_attachments?`, `attachment_indices?`. `POST /api/sources/{id}/emails/import-thread`: `messages`, `save_attachments?`. `POST /api/sources/{id}/paperless/import`: `doc_id`, `save_pdf?` | `import_source_document`: the item as for M3 or `thread_messages`, `space?`, `title?`, `tags?`, `save_attachments?`, `link_to_id?`, `link_relation?`, `link_note?`. **New:** `prefix?`, `attachment_indices?` (only for one mail) | The document, the saved files, and attachments that could not be added |
| M5 | `GET /api/draft/{tok}` opens the prepared link. `POST /api/sources` and `PUT /api/sources/{id}`: all settings, with the password | `manage_source: setup_link`: `kind?`, `name?`, `host_or_url?`, `username?`, `sync_mode?`, `enabled?`. To change the login: `source_id` and the same, but not `kind` and `host_or_url` | MCP: a link that works once, for a short time |
| M6 | `PUT /api/sources/{id}`: all settings. `POST /api/sources/{id}/toggle` | `manage_source: update`: `source_id`, `name?`, `sync_mode?`, `enabled?` | The source |
| M7 | `PUT /api/sources/{id}`: all settings | - | The source |
| M8 | `POST /api/sources/{id}/test` | `manage_source: test` **(new)**: `source_id` | The folders, or how many documents Paperless has |
| M9 | `POST /api/sources/{id}/sync` | `manage_source: sync`: `source_id` | How much was fetched, imported and skipped |
| M10 | `POST /api/sources/{id}/emails/dismiss` and `POST /api/sources/{id}/emails/undismiss`: `external_key`. `POST /api/sources/{id}/paperless/dismiss` and `POST /api/sources/{id}/paperless/undismiss`: `doc_id` | `manage_source: dismiss` and `manage_source: undismiss`: `source_id`, `external_key` | The new state |
| M11 | `DELETE /api/sources/{id}` | - | `deleted` |

### 3.7 Assistants, approvals and logs

All of this is about the person's own assistants. Only A6 also shows other people and their assistants.

| ID | Action | Console | Assistant |
| --- | --- | --- | --- |
| A1 | Ask to read or edit something sensitive | - | It gets a link for the person |
| A2 | See and answer what assistants ask | The answer is the confirmation | Only the person |
| A3 | See assistants, their limits and approvals | No | Link to the page **(new)** |
| A4 | Change what an assistant may do | No | No **(new)** if it only limits itself more. Otherwise **one click** |
| A5 | End approvals | No | No **(new)** for its own. **One click** for those of another assistant |
| A6 | See who opened something sensitive. Only its owners can | No | Link to the page **(new)** |
| A7 | Let it ask again to read or edit after a denial | No | Only the person |
| A8 | Rename an assistant | No | Only the person |
| A9 | Forget an assistant that is not connected any more and has no limits, open requests, approvals or denials | Dialog | Only the person |
| A10 | Limit new assistants | No | Only the person |
| A11 | See what assistants did | No **(new)** | Link to the page **(new)** |

| ID | Web API | MCP | Answer |
| --- | --- | --- | --- |
| A1 | - | `create_approval_link`: `read_ids?`, `edit_ids?` | `approval_url`, and for each record if it is allowed, waiting or denied |
| A2 | `GET /api/questions`, `GET /api/questions/{id}`. `POST /api/questions/{id}`: for an approval `allow`, a list of `id`, `level` and `time`. For one click `seen` | - | What the assistant asks and why. For one click also `change`: what would happen. To deny, the console leaves both out |
| A3 | `GET /api/agents`. `GET /api/agents/{agent}`: `q?`, `offset?`, `edit?`. `GET /api/agents/{agent}/approvals`: `limit?`. `GET /api/content/records/{id}/agents` | `manage_assistant: page_link` **(new)**: `page: assistants` | Web: ID, name, limits, approvals, and when it was last seen. MCP: `console_url` |
| A4 | `PUT /api/agents/{agent}`: `revision`, `documents`, `files`, `selected`, `records`, `circles` | `manage_assistant: set_access` **(new)**: `assistant?`, and one or more of `document_level`, `file_level`, `selected_only`, `circles`, `record_ids` | `ok`, over MCP that it is done |
| A5 | `DELETE /api/agents/{agent}/approvals`, `DELETE /api/agents/{agent}/approvals/{record}` | `manage_assistant: end_approvals` **(new)**: `assistant?`, `record_id?` | Web: how many. MCP: that it is done |
| A6 | `GET /api/content/records/{id}/reads` | `manage_assistant: page_link` **(new)**: `page: reads`, `record_id` | Web: who, when, which version, and with which assistant. MCP: `console_url` |
| A7 | `DELETE /api/agents/{agent}/denials/{record}` | - | How many |
| A8 | `PUT /api/agents/{agent}/name`: `name` | - | `ok` |
| A9 | `GET /api/agents/inactive`, `POST /api/agents/{agent}/forget` | - | `inactive` lists those that can be forgotten. `ok` |
| A10 | `GET /api/agent-defaults`. `PUT /api/agent-defaults`: `limited` | - | `limited` |
| A11 | `GET /api/agents/actions` **(new)**: `agent?`, `access_only?`, `before?`, `limit?` | `manage_assistant: page_link` **(new)**: `page: actions` | Web: [the list](#actions-list). MCP: `console_url` |

- A level is `find`, `read` or `edit`. In A2, `time` is `ten_minutes`, `one_day` or `until_ended`.
- `assistant` is the name that the person sees in the console. Without it, the assistant means itself. If no assistant or more than one has that
  name, the call fails and nobody is asked.
- In A4, over MCP what is left out stays. `circles` or `record_ids` limits the assistant to a selection and replaces the old list. An empty list means
  none, not all: with both empty, it reaches nothing. Only `selected_only: false` ends the limit, and it cannot come with a list. An assistant sees
  its own selection in `orient`. It cannot see that of another one, so there it can only set a completely new one.
- An assistant limits itself more if no level goes up, and it only removes records and circles from its selection, or gets a selection
  for the first time. Adding one needs a click, also if the assistant can reach it already. Otherwise it could keep a record that the person later
  takes out of a selected circle.
- In A5, without `record_id` all approvals of that assistant end.

### 3.8 Account

| ID | Action | Console | Assistant |
| --- | --- | --- | --- |
| U1 | See the latest sign-ins | No | Link to the page **(new)** |
| U2 | See your account, sessions and linked sign-ins | No | Only the person |
| U3 | Sign out here | No | Only the person |
| U4 | Sign out one session from the list | Dialog | Link to the page **(new)** |
| U5 | Sign out everywhere. This also ends the access of all assistants, and upload and download links | Dialog, and a new sign-in if the last one is not recent | Link to the page **(new)** |
| U6 | Link another sign-in | A sign-in with the other provider. Before that a new sign-in if the last one is not recent | Only the person |
| U7 | Remove a linked sign-in | Dialog, and a new sign-in if the last one is not recent | Only the person |

| ID | Web API | MCP | Answer |
| --- | --- | --- | --- |
| U1 | `GET /api/auth/activity` | `manage_assistant: page_link` **(new)**: `page: activity` | Web: the latest events of the account, also changed limits, ended approvals, requests of assistants and the answers. MCP: `console_url` |
| U2 | `GET /api/me`, `GET /api/auth`, `GET /api/auth/sessions`, `GET /api/auth/identities` | - | The account, sessions and linked sign-ins |
| U3 | `POST /api/auth/logout` or `POST /api/logout` | - | `ok` |
| U4 | `DELETE /api/auth/sessions/{id}` | `manage_assistant: page_link` **(new)**: `page: sessions` | Web: `ok`. MCP: `console_url` |
| U5 | `POST /api/auth/logout-all` | The same | Web: `ok` and how many sessions ended. MCP: as for U4 |
| U6 | `POST /api/auth/identities/link`: `provider_id` | - | The address of the other provider |
| U7 | `DELETE /api/auth/identities/{id}` | - | `ok` |

`GET /api/auth/providers` serves the sign-in page. `/api/auth/sessions/revoke-all` is an old address that answers "not found".

<a name="actions-list"></a>

### 3.9 What assistants did

A new page of the console lists what the person's assistants changed, the latest first. The page of the assistants and the link of A11
lead to it. `GET /api/agents/actions` serves it. Each entry is one call of an assistant:

```json
{
  "actions": [
    {
      "at": "2027-03-01T09:12:00Z",
      "assistant": { "id": "<ID from A3>", "name": "Travel helper" },
      "action": "add_member",
      "records": [
        { "id": "01900000-0000-7000-8000-000000000003", "kind": "document", "title": "Travel insurance" }
      ],
      "member": "dad",
      "to": "read",
      "reason": "Mom wants Dad to have it for the trip",
      "allowed": false
    }
  ],
  "next_before": null
}
```

| Field | Meaning |
| --- | --- |
| `assistant` | Which one did it. An assistant that the person has forgotten has no name |
| `action` | The name of the MCP action, such as `move_space`, `archive` or `restore_version`. A new record or file is `create`. An edit of its text, details or contents is `update` |
| `records`, `circle` | What it changed, up to 100 records. Sharing with a circle has both |
| `other`, `relation` | For a link: the second record and the kind of link |
| `member` | Whom it was about |
| `from`, `to` | The role, access or space before and after. For `create`, `to` is the space of the new record. `from` is missing for several records |
| `changed` | For `update`, the names of the changed fields. Never a text |
| `effects` | What followed from it, such as new joint owners, or records that left a circle with a member |
| `reason` | What the assistant wrote. After a click, "Asked by" and its name come before it, as in the version history. `null` if it is not kept any more |
| `allowed` | `true` if the person allowed it with one click |
| `next_before` | The value of `before` for older entries. `null` at the end |

- The `title` of a record is `null` if the person cannot find it any more, for example because the assistant gave up their access. This is checked
  for each record, also for `other`.
- `agent` shows only one assistant. `access_only` shows only who can open what: sharing, moving, circles, new records in a circle, restoring from the archive,
  and making something sensitive or ordinary.
- **Undo:** each entry links to its records or circle, where the person can change it back. If one call archived several records, the entry
  has **Restore all**, which uses P4 with `ids` and asks as P4 does.
- Only the person sees this list, only in the console, and only for their own assistants. An assistant gets the link, not the list.
- What came through an upload link that an assistant made counts as its action.

**What is not in the list**

- What an assistant read. For something sensitive, A6 shows that.
- Changes of search aliases, of the `external_key` of a document, and of sources.
- What a sync brought in, also if an assistant started it or turned it on. A mail that an assistant imported itself (M4) is there.
- Changed limits, ended approvals and requests. They are in the log of the account (U1).
- Records that were removed for good, and everything from before this is built. Today the log names the app, but not which assistant it was.

**What has to be built**

- `context.audit_log` also stores the ID of the assistant, an ID that all entries of one call share, the action that was called, and if the person
  allowed it with a click.
- After a click, the server passes the ID of the assistant that asked in a setting of its own. The present setting for the assistant would take
  away the rights that the person has in the console.
- A function in PostgreSQL returns the list, only to the console of that person. The present row rules stay as they are. They would
  hide an entry when the person loses access to the record.

<a name="one-click"></a>

## 4. How one click works

```mermaid
sequenceDiagram
    accTitle: One click for one request
    accDescr: The assistant calls a tool. The server tries the change, undoes it and returns a link. The person allows it, the server makes the change, and the assistant repeats its call to learn that it is done.
    participant A as Assistant
    participant M as myctx
    participant P as Person, in the console
    A->>M: manage_record_access: link_circle
    M->>M: Try it with the person's rights and undo it
    M-->>A: PERSON_REQUIRED with approval_url
    A->>P: Show the link
    P->>M: Open the page: who asks, why, what changes
    P->>M: Allow, with what the page showed
    M->>M: Make the change, only if it is still the same
    A->>M: The same call again
    M-->>A: status: done
```

1. The assistant calls the tool as usual. If it needs a click, the call fails with the new error `PERSON_REQUIRED` and a link.
2. Before that, the server tries the change with the person's rights and undoes it. What cannot work is refused at once, and the
   person gets no question. Making a record ordinary is only checked, because trying it would decrypt the text.
3. The page says who asks, why in the words of the assistant, what would change, and who gets or loses access. That
   includes the person themselves, circles that they are not in, and a move to another space. It says so if the person
   cannot take it back.
4. When the person allows it, the server makes the change with the person's rights, in the transaction of the answer. If it would
   not do exactly what the page showed, everything is undone, the request stays open, and the page has to be loaded again. Then it shows
   the record as it is now.
5. The assistant repeats its call and learns once that it is done. After that the same call is a new request.

The assistant never gets the right itself, not even for a moment. The text of a sensitive record is decrypted only after the
person allowed it. PostgreSQL may not get a readable text for a look, not even in a transaction that is undone.

### 4.1 Example

Mom asks her assistant to share the sensitive document "Safe code" with the circle `household`. It calls `manage_record_access`:

```json
{
  "action": "link_circle",
  "id": "01900000-0000-7000-8000-000000000001",
  "circle": "household",
  "access": "read",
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
      "status": "pending",
      "approval_url": "https://myctx.example.com/a/01900000-0000-7000-8000-000000000002",
      "ends_at": "2027-03-02T09:00:00Z"
    }
  }
}
```

Mom opens the link. The page says that Dad could read "Safe code". Mom allows it, and the console sends what the page showed:

```json
{ "seen": "<digest from GET /api/questions/{id}>" }
```

The assistant repeats the first call and gets:

```json
{ "status": "done", "note": "The person allowed this a moment ago, and it is done." }
```

### 4.2 Rules

| Rule | Value |
| --- | --- |
| What the assistant needs to ask | The same level and scopes as for the action itself. An approval does not replace them. For A4 and A5 only the scope `context:read` or `vault:read`, at any level |
| An assistant can ask for more rights for itself | Yes. The page shows its limits before and after |
| Which call is the same request | The same action with the same values. The reason, `expected_revision` and the order inside a list do not matter. So the call after the click gets `done`, although the revision is old or the person has no access any more |
| A request stays open | One day, or until the limits of the assistant change, also if it limits itself |
| Open requests of one assistant for one person | 5 |
| After the person allowed it, the assistant can collect the result | Once, within 10 minutes |
| After a denial it cannot ask again | One day, for any change that needs a click and names one of the records of that request, or its circle. Sharing with a circle counts for the record, not for the circle. For A4 and A5, every request of the same kind. It can still ask to read or edit the record |
| An assistant that is limited to a selection | Can ask for P2, P4 and W7 with its records, and for more rights for itself. It cannot share, move, change circles, or change other assistants |
| An app that cannot be identified | Cannot use A4 or A5, also not for itself, because that would change all such apps. Cannot ask to make a record ordinary |
| The history | Each request, answer and change is recorded, with the assistant that asked |

<a name="mcp-tools"></a>

## 5. The MCP tools

| Tool | For | Actions | Scopes |
| --- | --- | --- | --- |
| `orient` | The start of a session | F1, C1, M1 | `context:read`. For sources also `sources:read` |
| `search_records` | Finding documents and files | F2, F3 | `context:read` |
| `get_record` | Reading a document, and all about a record | F5, F8, F9, F10 | `context:read` |
| `save_record` | Writing a document, or the details of a file | W1, W2 | `context:write`. For a file `vault:write`. With `circles` other than the space also `sharing:write` |
| `manage_record` | Moving, archiving, versions, sensitive or not | W7, S9, P1 to P4 | `context:write` for documents, `vault:write` for files. To move also `sharing:write` |
| `manage_record_access` | Who can open a record | S1 to S8 | `sharing:write`, and as for `manage_record` |
| `manage_record_links` | Links and attached files | W5, W6 | `context:write`. For a file also `vault:write` |
| `search_files` | Finding files | F4 | `vault:read` or `context:read` |
| `get_file` | Reading a file | F6, F7, F9 | `vault:read` |
| `upload_file` | A small file | W3, W4 | `vault:write`. On a document also `context:write` |
| `create_upload_link` | A large file, or one that the person has | W3, W4 | As for `upload_file` |
| `create_approval_link` | Asking to read or edit | A1 | `context:read` or `vault:read`, and for each record the scope to read or edit it |
| `manage_assistant` **(new)** | What assistants may do, and links to pages | A3 to A6, A11, U1, U4, U5 | `context:read` or `vault:read` |
| `manage_circle` | Circles and their members | C2 to C9 | C2: `context:write`. C7: `sharing:write`. Others: `sharing:write`, `context:write` and `vault:write` |
| `search_sources` | Finding mail and Paperless documents | M2 | `sources:read` |
| `get_source_document` | Reading one of them | M3 | `sources:read` |
| `import_source_document` | Saving one of them | M4 | `sources:write` and `context:write`. For attachments also `vault:write` |
| `manage_source` | The sources themselves | M5, M6, M8 to M10 | `sources:write`. For M9, and for M6 if it turns on automatic sync, also `context:write`, and `vault:write` if the source saves attachments |

A write scope also needs its read scope, and `sharing:write` needs `context:read`.

<a name="changes"></a>

## 6. What changes for programs that use the APIs

<a name="new-names"></a>

### 6.1 New names in MCP

The tools work on documents and files, so those that take both are named after records. Tools that work only on files keep their
names. An old name is refused, not ignored. Assistants have to connect again, and saved prompts and lists of allowed tools need the
new names.

| Tool today | New |
| --- | --- |
| `search_documents` | `search_records` |
| `get_document` | `get_record` |
| `save_document` | `save_record` |
| `manage_document` | `manage_record` |
| `manage_document_access` | `manage_record_access` |
| `manage_document_links` | `manage_record_links` |
| `manage_circle`: `invite`, `set_role`, `remove` | `add_member`, `set_member_role`, `remove_member`, as for a record |
| `manage_circle`: `list` | Gone. `orient` lists the circles with their members. Archived ones are only names, in `archived_circles` |

| Tool | Input today | New |
| --- | --- | --- |
| `get_file` | `file_id` | `id` |
| `orient` | `catalog_limit` | `tag_limit` |
| `get_record` | `include_archived` | Gone. An ID also finds what is archived |
| `save_record` | `co_owners` | Gone. A new owner needs a click, so use S1 |
| `save_record` | `circles` could name any circle | One that would add an owner is refused, so use S5 |
| `manage_circle: create` | `auto_co_own` | Gone. Joint ownership needs a click, so use C3 |
| `manage_circle` | `include_archived` | Gone. `circle` and `reason` are required |
| `create_upload_link` | `reason` was optional | Required. With `replace_file_id` also `expected_revision` |

| Tool | Answer today | New |
| --- | --- | --- |
| `search_records` | `documents` | `records` |
| `orient` | `db_user`, `documents`, `files`, `catalog`, `catalog_truncated` | `username`, `document_level`, `file_level`, `tags`, `tags_truncated`. A tag no longer has `latest_update` and `next_expiry` |
| `manage_circle: list`, now `orient` | `known_users` as names | `known_users` as a list of `member` (the username) and `name` |
| Links, attached documents, `search_files`, `manage_record_access`, `import_source_document` | `document_id` or `file_id` | `id` |
| `create_upload_link` | `accepted_types` | Gone |
| `search_files`, and the files in `get_record` | The whole description | Only the start, with `description_truncated`. `get_file` still has all of it |
| `manage_record_access`, `manage_record: move_space` | `files_not_shared` had only files that the caller can share | All of them. `cannot_share: true` marks the others. `files_still_shared` changes in the same way, with `cannot_stop: true` |

**These calls work at once today and will need a click:** everything in the tables of section 3 with **one click** for something ordinary, and
C3, C6, C7 and stepping down in C5 also for something sensitive.

### 6.2 Errors in MCP

| Code | What the assistant does |
| --- | --- |
| `APPROVAL_REQUIRED`, as today | It asks with `create_approval_link`. `get_record`, `get_file` and searches do not fail. They answer without the text and with `needs_approval: true` |
| `PERSON_REQUIRED`, new | It depends on `status` in the `details` of the error |
| `WRITE_ACCESS_DENIED`, as today | The level is too low for this change, or the person has no right to it. It cannot ask |
| The same, new for an assistant that is limited to a selection | It cannot share, move, change circles or use sources. Today it gets `INSUFFICIENT_SCOPE`, but a new sign-in does not help. The person can change the limit |

For something sensitive that only the person can allow, `PERSON_REQUIRED` replaces `WRITE_ACCESS_DENIED`:

| `status` | Also in `details` | What the assistant does |
| --- | --- | --- |
| `pending` | `approval_url`, `ends_at` | It shows the link, and repeats the call after the person says that they answered. It does not poll. If it is too early, it gets the same answer. After `ends_at`, the call is a new request |
| `denied` | `ends_at` | It stops, and does not ask again before that time |
| `rate_limited` | - | It asks the person to answer the open requests first |
| Missing | - | Nobody can be asked for this call. The message says what to do instead |

After the click, a repeated change returns `status: done` and a note instead of its usual answer. The assistant loads the record
again for its new revision. With `ids`, the page and the note also name the records that were skipped.

### 6.3 The web API

There are two new routes: `GET /api/agents/actions` (A11) and `POST /api/content/records/bulk-restore` (P4). The page for requests uses the
routes for questions (A2):

| Route | Field | Meaning |
| --- | --- | --- |
| `GET /api/questions` | `records` can now be `null` | The question is about a change |
| `GET /api/questions/{id}` | `change` with `title`, `records`, `effects` and `seen` | What would happen. `null` for a question about reading or editing. `seen` stands for all of it, and is `null` if it cannot be done any more |
| `POST /api/questions/{id}` | `seen` | Allows exactly what the page showed. If that is no longer true, the call fails and the request stays open. Without `seen`, a change is denied. The answer is `{"allowed": []}` in both cases. An old page gets 409 `VERSION_CONFLICT`, a request that is answered or over 404 |

<a name="limitations"></a>

## 7. Limitations

**What an assistant cannot do**

- **On purpose:** deleting, the trash, answering requests, passwords, and seeing or changing the person's account, sessions
  and linked sign-ins. It also cannot see the lists of A3, A6, A11 and U1. It gives a link to them.
- **For now:** renaming or forgetting an assistant, letting it ask again, limiting new assistants, and the server, folders and rules
  of a source.
- It cannot list the versions of something sensitive. With an approval to read, it learns the number of the current one and can open earlier
  ones by number.

**What the console cannot do for now:** writing a new document, and changing the search aliases or `external_key` of one.

**What a click does not cover**

- For something sensitive, an approval to edit does not cover sharing, moving, restoring, going back to a version or making a record
  ordinary. If one of these needs a click, it needs its own.
- What an assistant or a person read in the meantime cannot be taken back. That is also true if a record was ordinary for a moment.
- An assistant that read something sensitive can write it into a new or shared ordinary record. The server cannot see that it is a copy, so nobody
  is asked.
- When a record becomes ordinary, nothing changes for people. But the assistants of everybody who has access can then read it without
  asking, with the earlier versions that this person can see.
- What an assistant gets goes to the service that runs the assistant.

**What can go wrong**

- Nobody gets a message when an assistant did something without a click. The person has to open [the list](#actions-list).
- An assistant that was tricked can share something ordinary with a person who has an account on the server, archive records, take away
  access, or make many records sensitive. The person can change that back, but making them ordinary goes one by one, and what somebody read cannot be taken back.
- A person who loses access and gets it back does not see the earlier versions any more. Their history starts again.
- The old prefix of a record, the old name, description, tags and dates of a file, and old search aliases are not kept. If an assistant changes them, the person can only
  write them again.
- An assistant that was tricked by a text it read can send the person a link. The page shows what would really happen, and marks
  the reason as the words of the assistant. It cannot know whether the person wanted it.
- Whoever has an open console session can allow a request, as they can make the same change there.
- The change happens at the click. If the assistant then loses the answer or comes too late, it has to look at the record. Repeating the
  call can ask the person again.
- An assistant cannot withdraw a request. If the person denies a mistaken one, it also cannot ask for the right one for a day. The
  person can lift a denial only for reading and editing (A7). They can still make the change themselves.
- Apps that cannot be identified share their requests and denials.
- If somebody else changes the same record or circle all the time, the page has to be loaded again.

## 8. Alternatives

- **Leave it to the console.** The person repeats by hand what they told the assistant.
- **Let an approval to edit also cover sharing.** The person would allow access for others without seeing for whom.
- **Give the assistant the right for some minutes.** It could use it for something else than what the person saw.
- **Save the preview and compare it later.** The page would show what was true when the assistant asked, not what is true now.
- **Describe the effects without trying the change.** Triggers add owners, move records and end approvals. A second
  description of that would become wrong.
- **Ask for every change of something ordinary too.** That is what the level Edit is for. A new assistant
  starts with it, and the person can lower it.
- **Ask for more.** In a [test with 1,053 paid testers](https://claude.com/blog/auto-mode-default-in-claude-code), people stopped about 17% of the
  dangerous commands early in a session, and about 5% after 50 or more questions. That was about programming, but a question that comes often is
  read less here too.
- **Ask before something ordinary is shared with somebody new.** What they read cannot be taken back. But it would probably be the most
  frequent question, and only people with an account on the server can get the record. If the list shows wrong shares, a setting for each
  assistant is the next step.
- **Show a list to the assistant after a click.** The person opens the console for the click, and the list is already there.
- **Ask for no change of something ordinary.** That is how it is today. But Edit is meant for work that the person can undo.
- **Ask for a new sign-in before lasting changes**, such as a new owner, a record made ordinary, or more rights for an assistant. Whoever
  has the open session can make the same changes in the console without one, so it would protect little. If this changes, it has to
  change for the console too.
- **Ask before many sensitive records are archived at once.** An assistant could archive them one by one instead.

## 9. Consequences

- The access rules stay in PostgreSQL, and no assistant gets a new right to sensitive contents.
- The log stores which assistant made a change, and with which call. That needs a migration.
- A new route or tool action needs a row here, and a decision about who confirms it.
- It replaces these parts of [decision 0019](0019-standalone-files.md): only the console makes a record sensitive or ordinary,
  or restores an earlier version, and an assistant cannot archive, restore, share or move something sensitive, or invite to a circle
  that holds it, raise a role there or restore it.
- [Decision 0012](0012-permission-changes.md) let an assistant confirm an invitation itself. Decision 0019 ended that. Now
  the person allows it with one click.
- The permissions page and the rules for contributors change together with the code.
