# Let assistants do what the console does, and ask the person for what matters

**Proposed**

## 1. Context

A person can work in the console, or tell an assistant what to do. The two have grown apart:

- An assistant that should share a sensitive record can only answer that the person has to do it in the console. The person
  then repeats by hand what they just asked for.
- An assistant cannot mark something as sensitive or go back to an earlier version. Of a text file or a scan it gets only a
  download link, not the text.
- Nobody can tell an assistant "let the other one only read". That takes a visit to the settings.
- An assistant can make somebody an owner of an ordinary record, and no owner can remove another one. Nothing asks the person
  first.
- [Permissions](../permissions.md) lists roles and scopes. No page shows each web route beside its MCP tool, with who confirms it.

This page proposes all of that together. The permissions page stays the reference for roles and scopes.

## 2. Decision

**What the console can do, an assistant can do or ask for, unless a table below says that only the person can do it.** Both use
the same rules in PostgreSQL.

| Word in the tables | What happens | When |
| --- | --- | --- |
| **No** | It happens at once | The person can take it back in the console |
| **Dialog** | The console asks before it happens, in a window or on the page | A mistake would be annoying or would show something to others |
| **Approval** | The person allows reading or editing the named records, for a time that they choose. Then the assistant does it. This exists today | The contents of something sensitive |
| **One click** | The person sees what one request would change and allows it. Then the server does it, once. [This is new](#one-click) | See the rule below |
| **Only the person** | An assistant cannot do it and cannot ask for it | It deletes something, needs a password, or is about the person's own sign-in and answers |

**An assistant needs one click for:**

1. Changing who can open something sensitive, moving or restoring it, going back to an earlier version of it, and making it
   ordinary. Letting more people into a circle that holds it counts too.
2. What the person cannot take back alone, **also for something ordinary**: a new owner, giving up ownership, and leaving.
3. What assistants may do, and logs.

**Two exceptions:**

- **Archiving something sensitive needs no click.** It gives nobody access and deletes nothing. People can still open it, but not
  change it. Approvals rest until the person restores it.
- **Making something sensitive needs no click.** It protects the record at once. It also removes the search aliases and the text that
  Paperless read from a scan, for good. The contents stay. The answer has to say that, and that whoever runs the server can still
  read the record.

**The tables assume that the assistant has the level and scopes that the action needs.** If the person set a lower level, reading and editing
something ordinary needs an approval too, as today. Everything else is refused, and it cannot ask for it.

If one call names several records and one of them needs a click, the whole call needs it, and it is one request.

<a name="all-actions"></a>

## 3. All actions

`{id}` and the like stand for a value. An MCP cell such as `manage_record: archive` names the tool and its `action`. The tools
have the [new names](#new-names). **(new)** marks what an assistant cannot do today. Every **one click** is new. For something sensitive,
the assistant is refused there today. For something ordinary, nobody is asked today.

The code comes with a test that reads these tables. It fails if a route of the console or an action of a tool is missing.

### 3.1 Find and read

| Action | Console | Assistant: ordinary | Assistant: sensitive | Server | MCP |
| --- | --- | --- | --- | --- | --- |
| Overview, tags and prefixes | No | No | No | `GET /api/content/overview`, `GET /api/content/prefixes` | `orient` |
| Search and browse | No | No | No, by title and tags only | `GET /api/content/search`, `GET /api/content/documents`, `GET /api/content/records` | `search_records` |
| Search and browse files | No | No | No, by name only | `GET /api/content/files` | `search_files` |
| Open a document | No | No | Approval | `GET /api/content/records/{id}` | `get_record` |
| Open a file, or read its text (the text over MCP is **(new)**) | No | No | Approval | `GET /api/content/files/{id}`, `GET /api/content/files/{id}/text` | `get_file` |
| See links and attached files | No | No | No, but without any text | `GET /api/content/records/{id}/relations`, `GET /api/content/records/{id}/attached` | `get_record` |
| Read an earlier version | No | No | Approval | `GET /api/content/records/{id}/versions/{version}` | `get_record`, `get_file` |
| List the versions | No | No | Not possible, not even with an approval | `GET /api/content/records/{id}/versions` | `get_record` **(new)** |

### 3.2 Write

| Action | Console | Assistant: ordinary | Assistant: sensitive | Server | MCP |
| --- | --- | --- | --- | --- | --- |
| Write a new document | Not possible. Only an import creates one | No | No **(new)** | - | `save_record` |
| Change text, title, tags, dates or prefix | No | No | Approval | `PATCH /api/content/records/{id}` | `save_record` |
| Upload or replace a file | The person confirms the chosen file | No | A new file: No **(new)**. Replacing one, or adding one to a sensitive document: Approval | `POST /api/content/files`, `POST /api/content/files/multipart/init`, `PUT /api/content/files/multipart/{upload_id}/parts/{part_number}`, `GET /api/content/files/multipart/{upload_id}/status`, `POST /api/content/files/multipart/{upload_id}/complete`, `DELETE /api/content/files/multipart/{upload_id}` | `upload_file`, `create_upload_link` |
| Link two documents, or attach a file | No | No | Approval, if the document that the link starts from is sensitive. Otherwise No | `POST /api/content/records/{id}/links` | `manage_record_links: link` |
| Remove a link, or detach a file | Dialog. No on the page of the file | No | The same | `DELETE /api/content/records/{id}/links` | `manage_record_links: unlink` |
| Go back to an earlier version | Dialog. No for a file | No | One click | `POST /api/content/records/{id}/versions/{version}/restore` | `manage_record: restore_version` **(new)** |

### 3.3 Share and move

| Action | Console | Assistant: ordinary | Assistant: sensitive | Server | MCP |
| --- | --- | --- | --- | --- | --- |
| Share with a person | Dialog for an owner, something sensitive, or attached files | No. **One click** for an owner | One click | `POST /api/content/records/{id}/members`, `POST /api/content/records/access` | `manage_record_access: add_member` |
| Change what a person can do | Dialog to make an owner or step down | No. **One click** to make an owner or to step down | One click | `PUT /api/content/records/{id}/members/{member}` | `manage_record_access: set_member_role` |
| Stop sharing with a person | Dialog | No | One click | `DELETE /api/content/records/{id}/members/{member}`, `DELETE /api/content/records/access` | `manage_record_access: remove_member` |
| Give up your own access | Dialog | **One click** | One click | `DELETE /api/content/records/{id}/members/{member}` | `manage_record_access: leave` |
| Share with a circle | Dialog for something sensitive or attached files | No. **One click** if joint ownership adds an owner | One click | `POST /api/content/records/{id}/circles`, `POST /api/content/records/access` | `manage_record_access: link_circle` |
| Change what a circle can do | No | No | One click | `PUT /api/content/records/{id}/circles/{circle}` | `manage_record_access: set_circle_access` |
| Stop sharing with a circle | Dialog | No | One click | `DELETE /api/content/records/{id}/circles/{circle}`, `DELETE /api/content/records/access` | `manage_record_access: unlink_circle` |
| See which attached files are not shared | No | No | - | `GET /api/content/records/{id}/unshared-files` | In the answer of `manage_record_access` |
| Move to another space | Dialog if it has files, or if it is sensitive and does not go to your own space | No. **One click** if joint ownership adds an owner | One click | `PUT /api/content/records/{id}/space` | `manage_record: move_space` |

With **joint ownership**, the owners of a circle become owners of what is shared with it for writing. Creating something in such
a circle does that too, without a question, because the text is new and the person set the circle up like this.

### 3.4 Sensitive, archive and trash

| Action | Console | Assistant: ordinary | Assistant: sensitive | Server | MCP |
| --- | --- | --- | --- | --- | --- |
| Make sensitive | Dialog | No | - | `PUT /api/content/records/{id}/sensitive` | `manage_record: mark_sensitive` **(new)** |
| Make ordinary | Dialog | - | One click | `PUT /api/content/records/{id}/sensitive` | `manage_record: mark_ordinary` **(new)** |
| Archive | Dialog. No for a file | No | No **(new)** | `POST /api/content/records/{id}/archive`, `POST /api/content/records/bulk-archive` | `manage_record: archive` |
| Restore from the archive | Dialog. No for a file | No | One click | `POST /api/content/records/{id}/restore` | `manage_record: restore` |
| Delete a record or an earlier version | Dialog | Only the person | Only the person | `POST /api/content/records/{id}/delete`, `POST /api/content/records/{id}/versions/{version}/delete` | - |
| See the trash, or restore from it | No | Only the person | Only the person | `GET /api/trash`, `POST /api/trash/{id}/restore` | - |
| Delete for good now | Dialog | Only the person | Only the person | `POST /api/trash/{id}/delete-now` | - |

### 3.5 Circles

Here "sensitive" means that something sensitive is shared with the circle.

| Action | Console | Assistant: ordinary | Assistant: sensitive | Server | MCP |
| --- | --- | --- | --- | --- | --- |
| See circles and members | No | No | No | `GET /api/circles` | `orient` |
| Create | No | No | - | `POST /api/circles` | `manage_circle: create` |
| Change the description or joint ownership | No | No | No | `PUT /api/circles/{name}` | `manage_circle: update` |
| Invite | Dialog for an owner or something sensitive | No. **One click** for an owner | One click | `POST /api/circles/{name}/members` | `manage_circle: add_member` |
| Change a role | Dialog to make an owner or step down | No. **One click** to make an owner or to step down | One click to raise it or to step down | `PUT /api/circles/{name}/members/{member}` | `manage_circle: set_member_role` |
| Remove a member | Dialog | No | No | `DELETE /api/circles/{name}/members/{member}` | `manage_circle: remove_member` |
| Leave | Dialog | **One click** | One click | `DELETE /api/circles/{name}/members/{member}` | `manage_circle: leave` |
| Archive | Dialog | No | No | `POST /api/circles/{name}/archive` | `manage_circle: archive` |
| Restore | Dialog for something sensitive | No | One click | `POST /api/circles/{name}/restore` | `manage_circle: restore` |

### 3.6 Mail and Paperless

| Action | Console | Assistant | Server | MCP |
| --- | --- | --- | --- | --- |
| See the sources | No | No | `GET /api/sources` | `orient` |
| Browse and search | No | No | `POST /api/sources/feed`, `POST /api/sources/{id}/emails/search` | `search_sources` |
| Look at one message or document | No | No | `POST /api/sources/{id}/emails/preview`, `POST /api/sources/{id}/paperless/preview` | `get_source_document` |
| Import | No | No | `POST /api/sources/{id}/emails/import`, `POST /api/sources/{id}/emails/import-thread`, `POST /api/sources/{id}/paperless/import` | `import_source_document` |
| Connect a source | The person enters the password | It prepares a link, and the person enters the password there | `POST /api/sources`, `GET /api/draft/{tok}` | `manage_source: setup_link` |
| Change the name, or turn it or its sync on or off | No | No | `PUT /api/sources/{id}`, `POST /api/sources/{id}/toggle` | `manage_source: update` |
| Change the server, folders or rules | No | Only the person | `PUT /api/sources/{id}` | - |
| Change the login | The person enters the password | It prepares a link, and the person enters the password there | `PUT /api/sources/{id}` | `manage_source: setup_link` |
| Test | No | No | `POST /api/sources/{id}/test` | `manage_source: test` **(new)** |
| Sync now | No | No, but only a source that syncs by itself | `POST /api/sources/{id}/sync` | `manage_source: sync` |
| Hide an item | No | No | `POST /api/sources/{id}/emails/dismiss`, `POST /api/sources/{id}/paperless/dismiss` | `manage_source: dismiss` |
| Show it again | No | No | `POST /api/sources/{id}/emails/undismiss`, `POST /api/sources/{id}/paperless/undismiss` | `manage_source: undismiss` |
| Delete a source | Dialog | Only the person | `DELETE /api/sources/{id}` | - |

### 3.7 Assistants, approvals and logs

| Action | Console | Assistant | Server | MCP |
| --- | --- | --- | --- | --- |
| Ask to read or edit something sensitive | - | It gets a link for the person | - | `create_approval_link` |
| See and answer what assistants ask | The answer is the confirmation | Only the person | `GET /api/questions`, `GET /api/questions/{id}`, `POST /api/questions/{id}` | - |
| See assistants, their limits and approvals | No | One click | `GET /api/agents`, `GET /api/agents/{agent}`, `GET /api/agents/{agent}/approvals`, `GET /api/content/records/{id}/agents` | `manage_assistant: list` **(new)** |
| Change what an assistant may do | No | One click | `PUT /api/agents/{agent}` | `manage_assistant: set_access` **(new)** |
| End approvals | No | One click | `DELETE /api/agents/{agent}/approvals`, `DELETE /api/agents/{agent}/approvals/{record}` | `manage_assistant: end_approvals` **(new)** |
| Let it ask again after a denial | No | Only the person | `DELETE /api/agents/{agent}/denials/{record}` | - |
| Rename an assistant | No | Only the person | `PUT /api/agents/{agent}/name` | - |
| Forget an assistant | Dialog | Only the person | `GET /api/agents/inactive`, `POST /api/agents/{agent}/forget` | - |
| Limit new assistants | No | Only the person | `GET /api/agent-defaults`, `PUT /api/agent-defaults` | - |
| See who opened something sensitive | No | One click | `GET /api/content/records/{id}/reads` | `manage_assistant: list_reads` **(new)** |

### 3.8 Account

| Action | Console | Assistant | Server | MCP |
| --- | --- | --- | --- | --- |
| See the latest sign-ins | No | One click | `GET /api/auth/activity` | `manage_assistant: list_sign_ins` **(new)** |
| See your account, sessions and linked sign-ins | No | Only the person | `GET /api/me`, `GET /api/auth`, `GET /api/auth/sessions`, `GET /api/auth/identities` | - |
| Sign out here | No | Only the person | `POST /api/auth/logout`, `POST /api/logout` | - |
| Sign out one session from the list | Dialog | It gives a link to the page | `DELETE /api/auth/sessions/{id}` | `manage_assistant: sign_out` **(new)** |
| Sign out everywhere | Dialog, and a new sign-in if the last one is not recent | It gives a link to the page | `POST /api/auth/logout-all` | `manage_assistant: sign_out` **(new)** |
| Link another sign-in | The person signs in with both | Only the person | `POST /api/auth/identities/link` | - |
| Remove a linked sign-in | Dialog, and a new sign-in if the last one is not recent | Only the person | `DELETE /api/auth/identities/{id}` | - |

`GET /api/auth/providers` serves the sign-in page. `/api/auth/sessions/revoke-all` is an old address that answers "not found".

<a name="one-click"></a>

## 4. How one click works

1. The assistant calls the tool as usual. If it needs a click, the call fails with the new error `PERSON_REQUIRED` and a link.
2. Before that, the server tries the change with the person's rights and undoes it. What cannot work is refused at once, and the
   person gets no question. Making a record ordinary is only checked, because trying it would decrypt the text.
3. The page says who asks, why in the words of the assistant, what would change, and who gets or loses access. That
   includes the person themselves, circles that they are not in, and a move to another space. It says so if the person
   cannot take it back.
4. When the person allows it, the server makes the change with the person's rights, in the transaction of the answer. If it would
   not do exactly what the page showed, everything is undone, the request stays open, and the page has to be loaded again.
5. The assistant repeats its call and learns once that it is done. After that the same call is a new request.

The assistant never gets the right itself, not even for a moment. The text of a sensitive record is decrypted only after the
person allowed it. PostgreSQL may not get a readable text for a look, not even in a transaction that is undone.

**For lists and logs** nothing is changed. The person allows one look. The server reads the list when the assistant repeats its call,
so it can hold entries from after the click. Nothing is stored in between.

| Rule | Value |
| --- | --- |
| What the assistant needs to ask | The same level and scopes as for the action itself. An approval does not replace them. For assistants and logs, the right to read |
| An assistant can ask for more rights for itself | Yes. The page shows its limits before and after |
| Which call is the same request | The same action with the same records and values. The reason and the order of the records do not matter |
| A request stays open | One day, or until the person changes what the assistant may do |
| Open requests of one assistant for one person | 5 |
| After the person allowed it, the assistant can collect the result | Once, within 10 minutes |
| After a denial it cannot ask again | One day, for any change of that record or circle. For lists, logs, limits and ending approvals, every request of the same kind. It can still ask to read or edit the record |
| An assistant that is limited to a selection | Can ask to restore its records, go back to an earlier version, make them ordinary, see who opened them, and list or change itself. It cannot share, move, change circles or ask for the sign-ins |
| An app that cannot be identified | Cannot ask about assistants or logs, or to make a record ordinary |
| The history | Each request, answer and change is recorded, with the assistant that asked |

## 5. What changes in the APIs

<a name="new-names"></a>

### 5.1 What breaks for MCP clients

The tools work on documents and files, so those that take both are named after records. Tools that work only on files keep their
names. An old name is refused, not ignored. Assistants have to connect again, and saved prompts and lists of allowed tools need the new names.

| Tool today | New |
| --- | --- |
| `search_documents` | `search_records` |
| `get_document` | `get_record` |
| `save_document` | `save_record` |
| `manage_document` | `manage_record` |
| `manage_document_access` | `manage_record_access` |
| `manage_document_links` | `manage_record_links` |
| `manage_circle`: `invite`, `set_role`, `remove` | `add_member`, `set_member_role`, `remove_member`, as for a record |
| `manage_circle`: `list` | `orient` lists the circles, their members, and the people to share with |

| Tool | Input today | New |
| --- | --- | --- |
| `get_file` | `file_id` | `id` |
| `orient` | `catalog_limit` | `tag_limit` |
| `get_record` | `include_archived` | Gone. An ID also finds what is archived |
| `manage_circle` | `include_archived` | Gone. `circle` and `reason` are required |
| `create_upload_link` | `reason` was optional | Required. With `replace_file_id` also `expected_revision`, as in `upload_file` |

| Tool | Answer today | New |
| --- | --- | --- |
| `search_records` | `documents` | `records` |
| `orient` | `db_user`, `documents`, `files`, `catalog`, `catalog_truncated` | `username`, `document_level`, `file_level`, `tags`, `tags_truncated` |
| Links, attached documents, `search_files`, `manage_record_access`, `import_source_document` | `document_id` or `file_id` | `id` |
| `create_upload_link` | `accepted_types` | Gone |

### 5.2 New inputs

| Tool | New input | What for |
| --- | --- | --- |
| `manage_record` | `version`, `file_ids` | The version to go back to. Attached files that change together with the document `id` |
| | `ids`, now also for `mark_sensitive` | Up to 100 records, all or none. `archive` still skips what it cannot archive |
| `manage_record_access` | `ids` | Up to 100 records, all or none, to add or remove a person or a circle |
| `save_record`, `upload_file`, `create_upload_link` | `sensitive` | Something new is sensitive from the start. It is shared in a second call, which asks the person |
| `search_records` | `kind`, `offset` | Only documents or files, and more pages |
| | `shared_with` | Which of the records that you see somebody else sees too. With your own username: what others share with you |
| `search_files` | `document_id`, `attached`, `archived` | The files on one document, on none, or in the archive |
| `get_record` | `include_versions` | The list of versions |
| `get_file` | `text_offset` | The text of a text file, or what Paperless read from a scan. It starts at 0 and counts characters. `next_text_offset` in the answer is missing at the end. A sensitive scan has no such text, and the answer says why |
| `search_sources` | `before_uid` | Older messages of one mailbox |
| `import_source_document` | `prefix`, `attachment_indices` | Where to save it, and only some attachments |
| `manage_source` | The action `test` | Checks the connection and lists the folders |
| `manage_assistant` | See below | A new tool |

`manage_assistant` takes an `action` and a `reason`, and:

| Action | Input | Answer after the click |
| --- | --- | --- |
| `list` | - | The assistants with their ID, name, limits, approvals and when they were last seen |
| `set_access` | `assistant`, and at least one of `document_level`, `file_level`, `selected_only`, `circles`, `record_ids` | That it is done |
| `end_approvals` | `assistant`, `record_id`. Without a record, all | That it is done |
| `list_reads` | `record_id` | Who opened the sensitive record, when, which version, and with which assistant |
| `list_sign_ins` | - | Time, kind of event and provider. Never session IDs, addresses or browsers |
| `sign_out` | - | Needs no click. It returns the link to the page in the console |

- `assistant` is an ID from `list`. Without it, the assistant means itself.
- In `set_access`, what is left out stays. `circles` and `record_ids` limit the assistant to a selection and replace the old lists, so
  send the whole list. An empty list removes all.

### 5.3 Errors

| Code | What the assistant does |
| --- | --- |
| `APPROVAL_REQUIRED`, as today | It asks with `create_approval_link` |
| `PERSON_REQUIRED`, new | It depends on `status` in the error |

`PERSON_REQUIRED` replaces `WRITE_ACCESS_DENIED` where a click can help:

| `status` | Also in the error | What the assistant does |
| --- | --- | --- |
| `pending` | `approval_url`, `ends_at` | It shows the link, and repeats the call after the person answered. It does not poll |
| `denied` | `ends_at` | It stops, and does not ask again before that time |
| `rate_limited` | - | It asks the person to answer the open requests first |
| Missing | - | Nobody can be asked for this call. The message says what to do instead |

After the click, the repeated call returns `status: done` and a note instead of its usual answer. The assistant loads the record
again for its new revision.

### 5.4 The web API

There are no new routes. The page for requests uses those for questions:

| Route | Field | Meaning |
| --- | --- | --- |
| `GET /api/questions` | `records` can now be `null` | The question is about a change |
| `GET /api/questions/{id}` | `change` with `title`, `records`, `effects` and `seen` | What would happen. `null` for a question about reading or editing. `seen` stands for all of it, and is `null` if it cannot be done any more |
| `POST /api/questions/{id}` | `seen` | Allows exactly what the page showed. If that is no longer true, the call fails and the request stays open. Without `seen`, a change is denied |

<a name="limitations"></a>

## 6. Limitations

**What an assistant cannot do**

- **On purpose:** deleting, the trash, answering requests, passwords, and changing the person's sign-ins and sessions.
- **For now:** renaming or forgetting an assistant, letting it ask again, limiting new assistants, and the server, folders and rules
  of a source.
- It cannot list the versions of something sensitive. To go back to one, it needs the number from the person.

**What the console cannot do for now:** writing a new document.

**What a click does not cover**

- An approval to edit does not cover sharing, moving, restoring, going back to a version or making a record ordinary. Each of
  these needs its own click.
- What an assistant or a person read in the meantime cannot be taken back. That is also true if a record was ordinary for a moment.
- Making a record ordinary opens all its versions to everybody who has access, and to their assistants.
- What an assistant gets, also a log, goes to the service that runs the assistant.

**What can go wrong**

- An assistant that was tricked by a text it read can send the person a link. The page shows what would really happen, and marks
  the reason as the words of the assistant. It cannot know whether the person wanted it.
- Whoever has an open console session can allow a request, as they can make the same change there.
- The change happens at the click. If the assistant then loses the answer or comes too late, it has to look at the record. Repeating the
  call can ask the person again.
- An assistant cannot withdraw a request. If the person denies a mistaken one, it also cannot ask for the right one for a day, until
  the person lets it ask again.
- Apps that cannot be identified share their requests and denials.
- If somebody else changes the same record or circle all the time, the page has to be loaded again.

## 7. Alternatives

- **Leave it to the console.** The person repeats by hand what they told the assistant.
- **Let an approval to edit also cover sharing.** The person would allow access for others without seeing for whom.
- **Give the assistant the right for some minutes.** It could use it for something else than what the person saw.
- **Save the preview and compare it later.** The page would show what was true when the assistant asked, not what is true now.
- **Describe the effects without trying the change.** Triggers add owners, move records and end approvals. A second
  description of that would become wrong.
- **Ask for every change of something ordinary too.** The person already chose the level Edit for that.

## 8. Open questions

1. **Should an ordinary record need a click for a new owner, giving up ownership and leaving?** Proposed: yes. Today nobody is asked, and
   the person cannot take these back alone.
2. **Should lasting changes need a new sign-in too?** That is about a new owner, making a record ordinary, and more rights for an assistant.
   Proposed: no. The same open session can make these changes in the console without one, so it would protect little. If yes, the
   console should ask for it too.
3. **Should archiving many sensitive records at once need a click?** Proposed: no. An assistant could archive them one by one instead, and the
   person can restore them.

## 9. Consequences

- The access rules stay in PostgreSQL, and no assistant gets a new right to sensitive contents.
- A new route or tool action needs a row here, and a decision about who confirms it.
- It replaces these parts of [decision 0019](0019-standalone-files.md): only the console makes a record sensitive or ordinary,
  or restores an earlier version, and an assistant cannot archive, restore, share or move something sensitive, or invite to a circle
  that holds it.
- [Decision 0012](0012-permission-changes.md) let an assistant confirm an invitation itself. Decision 0019 ended that. Now
  the person allows it with one click.
- The permissions page and the rules for contributors change together with the code.
