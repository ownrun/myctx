# What the console and assistants can do

This is the one place that compares the console with assistants. It lists every action as it works today: how a person does it
in the console, how an assistant does it, and who confirms it. [Permissions](permissions.md) says which role and scope each
action needs, and [sharing](sharing.md) explains the use. [Decision 0020](decisions/0020-console-and-assistant-actions.md) has
the reasons.

<a name="differences"></a>

**The differences at a glance:**

| | What |
| --- | --- |
| **Only in the console** | Enter a password, update the list of a password manager, change or delete a connected account, see the trash, restore from it and empty it, answer what assistants ask, manage other assistants, see logs, and manage sign-ins. An assistant can only give the person a link to the page |
| **Only an assistant** | Find an item of a password manager, and get one secret of it after a click and the phone |
| **At once in the console, but an assistant asks** | Open something sensitive or its history, edit it, link it, or add a file to it. Import mail that is saved as something sensitive. Change what this assistant may do |
| **The console asks, but an assistant does it at once** | Make something sensitive, archive, restore a record from the archive, and stop sharing with a person, or with a circle if the record is yours. For an ordinary record also remove a link, detach or replace a file, go back to an earlier version, or move it with its files |
| **Both ask** | Share or move something sensitive, make it ordinary, and for something sensitive also remove a link, detach or replace a file, or go back to an earlier version. Add an owner, step down, leave, remove a member, and delete. Turn on joint ownership of a circle, and invite to a circle with something sensitive or restore it |
| **Attached files** | If an assistant uploads or imports a new file to a sensitive document, the file becomes sensitive too. In the console the person chooses |
| **Search** | Both search the same records in the same way. Only the console filters by sensitive, by where a document came from and by connected account, and sorts in other ways. Only an assistant chooses the number of days until something ends, or lists only attached files |

For a link or an attached file, the document decides if it counts as sensitive, not the file.

## 1. Who confirms

**What the console can do, an assistant can do or ask for, or it gives the person a link to the page.** Both go
through the same functions and the same rules in PostgreSQL.

What confirms an action depends on what can go wrong:

| Word in the tables | What happens | When |
| --- | --- | --- |
| **At once** | Nobody is asked | The person can take most of it back, or it takes access away from others |
| **Dialog** | The console asks before it happens | A mistake would be annoying or would show something to others |
| **Approval** | The person allows reading or editing the named records, for a time that they choose. Then the assistant does it | The contents of something sensitive, or more than the assistant's level |
| **One click** | The person sees what one request would change and allows it. Then the server does it, once | It gives more people something sensitive, it adds an owner, somebody loses what they cannot take back, it deletes something, or an assistant wants other limits or a [secret](permissions.md#use-passwords) |
| **A link to the page** | An assistant cannot do it and cannot ask for it. It gives the person the address, and learns nothing about what is there | It cannot be undone, it needs a password, or it is about being asked |

- "Ordinary" and "Sensitive" in the tables are about the record. For an ordinary one the assistant needs the
  [level](permissions.md#levels) Edit and the scopes, and mostly nobody is asked. It is told to ask in the chat before it moves
  something, but nothing enforces that.
- With the level Find or Read, opening or editing something ordinary needs an approval. Editing means all of 2.2 except creating
  a document and uploading a new file. Every other change is refused, not asked. It can still ask for a higher level.
- With a [selection](permissions.md#limits-set-by-the-person) it can ask for clicks only about its own records and its own rights.
- An app that cannot be identified gets a link to the page instead of a click for making something ordinary and for other limits.
  The person does it there.
- If the server keeps deleted records for 0 days, every assistant gets only a link to delete something, because it is final then.
- If one record of a call needs a click, the whole call waits for it.
- Archiving something sensitive or restoring it from the archive needs no click. Neither changes who can open the record.
- To stop sharing something sensitive of yours needs no click either, and neither does raising an existing share from read to write.
- After a click to delete, everything goes to the trash. An assistant cannot see the trash, restore from it or empty it.

## 2. All actions

`{id}` and the like stand for a value. An MCP cell such as `manage_record: archive` names the tool and its `action`. A
[test](../crates/myctx-api-tests/tests/mcp/core_flows.rs) fails if the address of a console route or an action of a tool is missing here. It does not check the method, such as `DELETE`.

### 2.1 Find and read

| Action | Console | Assistant: ordinary | Assistant: sensitive | MCP | Server |
| --- | --- | --- | --- | --- | --- |
| Overview, tags and prefixes | At once | At once | At once | `orient` | `GET /api/content/overview` |
| Search and browse, also what somebody shares | At once | At once | At once, by title, tags and prefix only | `search` | `GET /api/content/records` |
| Open a document or the text of a file | At once | At once | Approval | `get_record` | `GET /api/content/records/{id}` |
| Open a file | At once | At once | Approval | `get_record`, for links with `file_as: download` | `GET /api/content/files/{id}` |
| See links and attached files | At once | At once | At once | `get_record` | `GET /api/content/records/{id}/relations`, `GET /api/content/records/{id}/attached` |
| Read the history | At once | At once | Approval | `get_record` | `GET /api/content/records/{id}/versions`, `GET /api/content/records/{id}` |

### 2.2 Write

| Action | Console | Assistant: ordinary | Assistant: sensitive | MCP | Server |
| --- | --- | --- | --- | --- | --- |
| Create a document | [New](using.md#write-in-console) in All records | At once | At once | `save_record` | `POST /api/content/records` |
| Change text, title, tags, dates, prefix, `external_key`, or search aliases, which only ordinary records have | At once | At once | Approval | `save_record` | `PATCH /api/content/records/{id}` |
| Upload or replace a file | At once. Dialog to replace one | At once. With a link, the person chooses the file | Approval to replace one, or to add one to a sensitive document | `upload_file` | `POST /api/content/files`, `POST /api/content/files/multipart/init`, `PUT /api/content/files/multipart/{upload_id}/parts/{part_number}`, `GET /api/content/files/multipart/{upload_id}/status`, `POST /api/content/files/multipart/{upload_id}/complete`, `DELETE /api/content/files/multipart/{upload_id}` |
| Link two documents, or attach a file | At once | At once | Approval | `manage_record_links: link` | `POST /api/content/records/{id}/links` |
| Remove a link, or detach a file | Dialog | At once | Approval | `manage_record_links: unlink` | `DELETE /api/content/records/{id}/links` |
| Go back to an earlier version | Dialog. It names who cannot read that version now | At once | Approval | `manage_record: restore_version` | `POST /api/content/records/{id}/versions/{version}/restore` |

### 2.3 Share and move

| Action | Console | Assistant: ordinary | Assistant: sensitive | MCP | Server |
| --- | --- | --- | --- | --- | --- |
| Share with a person | Dialog for a new owner or a new share of something sensitive | At once. One click for a new owner | One click for a new share or a new owner | `manage_record_access: share` | `POST /api/content/records/access` |
| Change what a person can do | Dialog to make an owner or step down | At once. One click for a new owner, or to step down | At once. One click for a new owner, or to step down | `manage_record_access: set_role` | `PUT /api/content/records/access` |
| Stop sharing with a person | Dialog | At once | At once | `manage_record_access: unshare` | `DELETE /api/content/records/access` |
| Give up your own access | Dialog | One click | One click | `manage_record_access: leave` | `POST /api/content/records/leave` |
| Share with a circle | Dialog for a new share of something sensitive or if it adds owners | At once. One click if it adds owners | One click for a new share or if it adds owners | `manage_record_access: share` | `POST /api/content/records/access` |
| Change what a circle can do | At once | At once | At once | `manage_record_access: set_role` | `PUT /api/content/records/access` |
| Stop sharing with a circle | Dialog | At once. One click if the person does not own the record | At once. One click if the person does not own the record | `manage_record_access: unshare` | `DELETE /api/content/records/access` |
| See which attached files are not shared | With the action | With the action, or after the click | With the action, or after the click | In the answer of `manage_record_access`, or in the result after a click | In the answers of the calls above |
| Move to another space | Dialog if it is sensitive, adds owners or has files | At once. One click if it adds owners | One click | `manage_record_access: move` | `PUT /api/content/records/space` |

Sharing gives at least the role that it names, in the console and over MCP. Who can do more already keeps that.
If somebody reads a sensitive record only through a circle, sharing it with them directly is a new share and needs a click. To lower a role,
change it with `set_role` or in the console. An assistant names up to 100 records in one call. If one of them cannot change, none
does, and the error names all that cannot.

Sharing with a circle for writing, or moving a record into it, can add owners: if the circle has
[joint ownership](sharing.md#joint-ownership), its owners become owners of the record.

In the console, the server says when to ask, and what the change does. It asks wherever an assistant needs a click for the same change, also in 2.4 and 2.5.

### 2.4 Sensitive, archive and trash

| Action | Console | Assistant: ordinary | Assistant: sensitive | MCP | Server |
| --- | --- | --- | --- | --- | --- |
| Make sensitive | Dialog | At once | - | `manage_record: mark_sensitive` | `PUT /api/content/records/sensitive` |
| Make ordinary | Dialog | - | One click | `manage_record: mark_ordinary` | `PUT /api/content/records/sensitive` |
| Archive | Dialog | At once | At once | `manage_record: archive` | `POST /api/content/records/archive` |
| Restore from the archive | Dialog, but not for **Restore all** in [what assistants did](sharing.md#what-assistants-did) | At once | At once | `manage_record: restore` | `POST /api/content/records/restore` |
| Delete a record or an earlier version | Dialog | One click | One click | `manage_record: delete` | `POST /api/content/records/delete`, `POST /api/content/records/{id}/versions/{version}/delete` |
| See the trash, or restore from it | Dialog to restore. It says who can open it then | It gives a link to the page | It gives a link to the page | `orient` | `GET /api/trash`, `GET /api/trash/{id}/who-can-open`, `POST /api/trash/{id}/restore` |
| Delete for good now | Dialog | It gives a link to the page | It gives a link to the page | `orient` | `POST /api/trash/{id}/delete-now` |

<a name="archived-and-deleted"></a>

**Where archived and deleted records appear.** Archiving hides a record from the everyday lists, but nobody loses access. Deleting
hides it from everybody. Only its owners still see it, in the trash.

| Where in the console | Archived record | Deleted record |
| --- | --- | --- |
| The list, and its search | Hidden. The filter **Archived** shows nothing else, **With archived** adds it to the others | Hidden |
| **Shared with me** | Hidden | Hidden |
| What is shared with a person or circle | Shown | Hidden |
| Linked records | Shown | Hidden |
| Files on a document, and documents of a file | Shown | Hidden |
| Its own page | Opens. Its owners can restore it | "Not found". Its owners see until when they can restore it, with a link to the trash |
| Feed of a connected account | Marked as archived | Shown as skipped. You can import it again |
| **Trash** | Hidden | Shown to its owners |

| MCP tool | Archived record | Deleted record |
| --- | --- | --- |
| `orient` | Hidden. Archived circles are shown by name | Hidden |
| `search` in `myctx` | Hidden. `archived` adds it to the others or shows nothing else. With `shared_with` it is shown for another person or a circle, and hidden for the person's own name | Hidden |
| `get_record` | Opens by ID, a document also by `external_key`, and is shown on other records | `NOT_FOUND` |
| `search` in `mail` and `connected_files` | Marked as `archived` | Left out. After the clean-up it is `dismissed` |
| `import_connected_items` | Changes nothing: `archived_skip`. A single mail of a sensitive conversation without an approval: `APPROVAL_REQUIRED` | `NOT_FOUND`. After the clean-up it imports it again |

<details>
<summary><b>Details and exceptions</b></summary>

- Approvals go on while a record is archived, and an assistant can ask for a new one to read. It cannot ask to edit it before a restore.
- Downloads work for an archived file too.
- Changing or ending the shares of an archived record, marking it as sensitive or ordinary, and deleting it need no restore. [Everything else does](permissions.md#archived-documents).
- Where an archived record is shown, it has a badge in the console and `archived_at` over MCP.
- With the filter for the archive, search finds a file by its name, tags, description and pages, but not by its meaning.
- A conversation with a new reply is shown as new, even if its record is archived.
- The dialog to delete a document also names its archived files.
- An assistant gets the same answer for a deleted record as for one that never existed.
- An earlier version that was deleted alone is only in the trash.
- A record restored from the trash comes back as it was: archived if it was archived.

</details>

### 2.5 Circles

Here "sensitive" means that something sensitive is shared with the circle, in use or archived.

| Action | Console | Assistant: ordinary | Assistant: sensitive | MCP | Server |
| --- | --- | --- | --- | --- | --- |
| See circles and members | At once | At once | At once | `orient` | `GET /api/circles` |
| Create | At once | At once | - | `manage_circle: create` | `POST /api/circles` |
| Change the description or joint ownership | At once. Dialog to turn joint ownership on | At once. One click to turn joint ownership on | At once. One click to turn joint ownership on | `manage_circle: update` | `PUT /api/circles/{name}` |
| Invite | Dialog for an owner or something sensitive | At once. One click for a new owner | One click | `manage_circle: add_member` | `POST /api/circles/{name}/members` |
| Change a role | Dialog to make an owner or step down | At once. One click for a new owner, or to step down | At once. One click for a new owner, or to step down | `manage_circle: set_role` | `PUT /api/circles/{name}/members/{member}` |
| Remove a member | Dialog | One click | One click | `manage_circle: remove_member` | `DELETE /api/circles/{name}/members/{member}` |
| Leave | Dialog | One click | One click | `manage_circle: leave` | `DELETE /api/circles/{name}/members/{member}` |
| Archive | Dialog | At once | At once | `manage_circle: archive` | `POST /api/circles/{name}/archive` |
| Restore | Dialog for something sensitive | At once | One click | `manage_circle: restore` | `POST /api/circles/{name}/restore` |

### 2.6 Mail and Paperless

For all but the first and **Add a connected account**, the account has to be [set to Allow](permissions.md#use-connected-accounts) for the assistant.

| Action | Console | Assistant | MCP | Server |
| --- | --- | --- | --- | --- |
| See the connected accounts | At once | At once | `orient` | `GET /api/connected-accounts` |
| Browse and search | At once | At once | `search` | `POST /api/connected-accounts/items/search` |
| Archive mails in the mailbox | - | At once. If a mail is saved as something sensitive: [approval](permissions.md#mail-and-paperless-sources) | `manage_mail: archive` | - |
| Move archived mails back | At once, under [what assistants did](sharing.md#what-assistants-did) | As to archive | `manage_mail: unarchive` | `POST /api/actions/{id}/move-back` |
| Confirm one outgoing mail (sending is off) | Review the sender, recipients, subject and whole text, then click **Send mail** | One click for each message | - | `POST /api/questions/{id}/send` |
| Move mails to the trash of the mailbox | [Choose mails](sharing.md#mail-trash) and click **Move to trash** | One click for each request | `manage_mail: delete` | `POST /api/questions/{id}/trash` |
| Save a draft in the mailbox | - | At once. An answer to a mail that is saved as something sensitive: [approval](permissions.md#mail-and-paperless-sources) | `save_mail_draft` | - |
| Upload a document or file from myctx to a connected account | - | At once. To read a sensitive record: [approval](permissions.md#approvals) | `save_connected_file` | - |
| Move documents and their versions to the trash of a connected account | [Choose documents](sharing.md#connected-file-trash) and click **Move to trash** | One click for each request | `manage_connected_file: delete`, then `manage_connected_file` with `request_id` | `POST /api/questions/{id}/file-trash` |
| See what assistants can change in a connected account | At once, by opening its page | It gives a link to the page | `orient` | `POST /api/connected-accounts/{id}/changes-explained`. Older pages only explain archive and drafts with `POST /api/connected-accounts/{id}/explained` |
| Look at one message or document | At once | At once. If it is saved as something sensitive: [approval](permissions.md#mail-and-paperless-sources) | `get_connected_item` | `POST /api/connected-accounts/items/preview` |
| Read the whole thread of a mail | One mail at a time | At once. If a mail of it is saved as something sensitive: [approval](permissions.md#mail-and-paperless-sources) | `get_connected_item` with `thread` | - |
| Import | At once | At once. If it is saved as something sensitive: [approval](permissions.md#mail-and-paperless-sources) | `import_connected_items` | `POST /api/connected-accounts/items/import` |
| Add a connected account | The person enters the password | It prepares a link, and the person enters the password there | `manage_connected_account: setup_link` | `POST /api/connected-accounts`, `GET /api/connected-accounts/draft/{tok}` |
| Change the name, or turn it or its sync on or off | At once | It gives a link to the page | `orient` | `PUT /api/connected-accounts/{id}`, `POST /api/connected-accounts/{id}/toggle` |
| Change the server, login, folders or rules | At once | It gives a link to the page | `orient` | `PUT /api/connected-accounts/{id}` |
| Test | At once | At once | `manage_connected_account: test` | `POST /api/connected-accounts/{id}/test` |
| Sync now, only if it syncs by itself | At once | At once | `manage_connected_account: sync` | `POST /api/connected-accounts/{id}/sync` |
| Hide an item | At once | At once with Edit | `manage_connected_account: dismiss` | `POST /api/connected-accounts/items/dismiss` |
| Show it again | At once | At once with Edit | `manage_connected_account: undismiss` | `POST /api/connected-accounts/items/undismiss` |
| Choose Allow, Ask or Deny for all assistants, or for one | At once | One click for itself, if the account is set to Ask. Otherwise it gives a link to the page | `manage_assistant: use_account`, `orient` | `PUT /api/connected-accounts/{id}/access`, `PUT /api/connected-accounts/{id}/assistants/{agent}` |
| Delete a connected account | Dialog | It gives a link to the page | `orient` | `DELETE /api/connected-accounts/{id}` |

An assistant can search a [password manager](permissions.md#password-managers) only if it is [set to Allow](permissions.md#use-connected-accounts) for it.

| Action | Console | Assistant | MCP | Server |
| --- | --- | --- | --- | --- |
| See when the list was read, and how many items it has | At once | Only when it was read | `search_passwords` | `GET /api/connected-accounts/{id}/passwords` |
| Update the list | The person approves on their phone | It gives a link to the page | `search_passwords` | `POST /api/connected-accounts/{id}/passwords/request`, `POST /api/connected-accounts/{id}/passwords/check` |
| Find an item, without its secrets | - | At once | `search_passwords` | - |
| Get one secret of an item, once | - | Only with a click and the phone, for each secret | `get_password` | `POST /api/questions/{id}/phone` |

### 2.7 Assistants, approvals and logs

| Action | Console | Assistant | MCP | Server |
| --- | --- | --- | --- | --- |
| Ask to read or edit something sensitive | - | It gets a link for the person | `create_approval_link` | - |
| See and answer what assistants ask | The answer is the confirmation | It gives a link to the page | `orient` | `GET /api/questions`, `GET /api/questions/{id}`, `POST /api/questions/{id}` |
| See assistants, their limits and approvals | At once | It gives a link to the page | `orient` | `GET /api/agents`, `GET /api/agents/{agent}`, `GET /api/agents/{agent}/approvals`, `GET /api/content/records/{id}/agents` |
| Change what an assistant may do | At once | One click for itself. For another one it gives a link to the page | `manage_assistant`, `orient` | `PUT /api/agents/{agent}` |
| End approvals | At once | It gives a link to the page | `orient` | `DELETE /api/agents/{agent}/approvals`, `DELETE /api/agents/{agent}/approvals/{record}` |
| Let it ask again, for all denials at once | At once | It gives a link to the page | `orient` | `DELETE /api/agents/{agent}/denials` |
| Rename an assistant | At once | It gives a link to the page | `orient` | `PUT /api/agents/{agent}/name` |
| Forget an assistant | Dialog | It gives a link to the page | `orient` | `GET /api/agents/inactive`, `POST /api/agents/{agent}/forget` |
| Limit new assistants | At once | It gives a link to the page | `orient` | `GET /api/agent-defaults`, `PUT /api/agent-defaults` |
| See what assistants did | At once | It gives a link to the page | `orient` | `GET /api/actions` |
| See who opened something sensitive | At once | It gives a link to the page, if the person owns the record | `get_record` | `GET /api/content/records/{id}/reads` |

### 2.8 Account

| Action | Console | Assistant | MCP | Server |
| --- | --- | --- | --- | --- |
| See your account, sessions, linked sign-ins and the latest sign-ins | At once | It gives a link to the page | `orient` | `GET /api/me`, `GET /api/auth` |
| Sign out here | At once | It gives a link to the page | `orient` | `POST /api/auth/logout`, `POST /api/logout` |
| Sign out another session | Dialog | It gives a link to the page | `orient` | `DELETE /api/auth/sessions/{id}` |
| Sign out everywhere | Dialog and a new sign-in | It gives a link to the page | `orient` | `POST /api/auth/logout-all` |
| Link another sign-in | A new sign-in | It gives a link to the page | `orient` | `POST /api/auth/identities/link` |
| Remove a linked sign-in | Dialog and a new sign-in | It gives a link to the page | `orient` | `DELETE /api/auth/identities/{id}` |

`GET /api/auth/providers` serves the sign-in page. `/api/auth/sessions/revoke-all` is an old address that answers "not found".

<a name="one-click"></a>

## 3. How one click works

1. The assistant calls the tool as for an ordinary record. If only the person can allow it, the call fails with `PERSON_REQUIRED`,
   a link and a `request_id`.
2. Before that, the server tries the change with the person's rights and undoes it. What cannot work, or is based on an old
   revision, is refused at once. Making a record ordinary is only checked, because trying it would decrypt the text. What an
   assistant may do is not tried, because a refusal would tell a limited assistant which circles and records there are. It
   always gets a link, and the page tells the person what is wrong.
3. The page says who asks, and first which records need the click and why. If an assistant changed a title in the last 7 days,
   the page shows the one from before too. Then it says who gets or loses access, and what the person cannot take back. That
   includes the person themselves, circles that they are not in, and a move to another space. The words of the assistant come
   last.
4. When the person allows it, the server makes the change with the person's rights, in the transaction of the answer. If it would
   not do exactly what the page showed, everything is undone and the page has to be loaded again.
5. The assistant repeats its call with `request_id` and gets the result, for one day after the answer. Such a call never
   changes anything. The same call without the ID is a new request.

The [limits of requests](permissions.md#requests) are listed with the permissions. The rules behind them:

- The assistant never gets the right itself, not even for a moment.
- A [secret of a password manager](permissions.md#use-passwords) is different. The click only lets the server ask the phone, and the
  assistant gets the secret once, after the person approved there too.
- The text of a sensitive record is decrypted only after the person allowed it. PostgreSQL may not get a readable text for a
  look, not even in a transaction that is undone.
- If the change is no longer possible, the page says so and the person can still deny it. Otherwise it would block a place among
  the open requests. Making a record ordinary and deleting are stricter: if the record changed since the assistant asked, the request is over.
- A request remembers people by their account, so a new username changes nothing and nobody can take over an old one.
- The result holds IDs and revisions. Titles are looked up when the assistant asks, so it gets none that it cannot find now.
  It names the records where a higher role stays (`kept`) and the files that the person could not change (`cannot_change`), as
  a change at once does. `effects` only come with a change at once, because here the page told the person.
- `APPROVAL_REQUIRED` means "ask with `create_approval_link`". `PERSON_REQUIRED` means "only the person can do this, here is
  the link". One code for both made assistants ask twice. After a denial it is `REQUEST_DENIED`, and with too many open
  requests `TOO_MANY_REQUESTS`. That code also means that there was too much at once, such as new links for files, and the message
  says what helps. `PERSON_REQUIRED` has no link for what the server cannot do later, such as adding owners to a
  sensitive record that is not saved yet.

## 4. What is left

The console creates a document in your personal space. You can then set, change or clear its `external_key` with **Edit**. An assistant can also save by key to update the document that the key names.
