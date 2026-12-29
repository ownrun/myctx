# What the console and assistants can do

This page lists every action as it works today: how a person does it in the console, how an assistant does it, and who
confirms it. [Permissions](permissions.md) says which role and scope each action needs, and [sharing](sharing.md) explains the
use. [Decision 0020](decisions/0020-console-and-assistant-actions.md) has the reasons, and says what changes next.

## 1. Who confirms

**What the console can do, an assistant can do or ask for, or it gives the person a link to the page.** Both go
through the same functions and the same rules in PostgreSQL.

What confirms an action depends on what can go wrong:

| Word in the tables | What happens | When |
| --- | --- | --- |
| **No** | It happens at once | The person can take most of it back, or it takes access away from others |
| **Dialog** | The console asks before it happens | A mistake would be annoying or would show something to others |
| **Approval** | The person allows reading or editing the named records, for a time that they choose. Then the assistant does it | The contents of something sensitive, or more than the assistant's level |
| **One click** | The person sees what one request would change and allows it. Then the server does it, once | It gives more people something sensitive, it adds an owner, somebody loses what they cannot take back, it deletes something, or an assistant wants other limits |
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
- To stop sharing something sensitive of yours needs no click either, and neither does letting somebody edit it who can read it already.
- After a click to delete, everything goes to the trash. An assistant cannot see the trash, restore from it or empty it.

## 2. All actions

`{id}` and the like stand for a value. An MCP cell such as `manage_record: archive` names the tool and its `action`. A
[test](../server/myctx-api-tests/tests/mcp/core_flows.rs) fails if the address of a console route or an action of a tool is missing here. It does not check the method, such as `DELETE`.

### 2.1 Find and read

| Action | Console | Assistant: ordinary | Assistant: sensitive | Server | MCP |
| --- | --- | --- | --- | --- | --- |
| Overview, tags and prefixes | No | No | No | `GET /api/content/overview` | `orient` |
| Search and browse, also what somebody shares | No | No | No, by title, tags and prefix only | `GET /api/content/records` | `search_records` |
| Open a document or the text of a file | No | No | Approval | `GET /api/content/records/{id}` | `get_record` |
| Open a file | No | No | Approval | `GET /api/content/files/{id}` | `get_record`, for links with `file_as: download` |
| See links and attached files | No | No | No | `GET /api/content/records/{id}/relations`, `GET /api/content/records/{id}/attached` | `get_record` |
| Read the history | No | No | Approval for one version. The list of versions stays closed | `GET /api/content/records/{id}/versions`, `GET /api/content/records/{id}` | `get_record` |

### 2.2 Write

| Action | Console | Assistant: ordinary | Assistant: sensitive | Server | MCP |
| --- | --- | --- | --- | --- | --- |
| Create a document | Not built | No | No | - | `save_record` |
| Change text, title, tags, dates, prefix, search aliases or `external_key` | No, without `external_key` | No | Approval | `PATCH /api/content/records/{id}` | `save_record` |
| Upload or replace a file | No | No | Approval to replace one, or to add one to a sensitive document | `POST /api/content/files`, `POST /api/content/files/multipart/init`, `PUT /api/content/files/multipart/{upload_id}/parts/{part_number}`, `GET /api/content/files/multipart/{upload_id}/status`, `POST /api/content/files/multipart/{upload_id}/complete`, `DELETE /api/content/files/multipart/{upload_id}` | `upload_file`, `create_upload_link` |
| Link two documents, or attach a file | No | No | Approval | `POST /api/content/records/{id}/links` | `manage_record_links: link` |
| Remove a link, or detach a file | Dialog | No | Approval | `DELETE /api/content/records/{id}/links` | `manage_record_links: unlink` |
| Go back to an earlier version | Dialog. It names who cannot read that version now | No | Approval | `POST /api/content/records/{id}/versions/{version}/restore` | `manage_record: restore_version` |

### 2.3 Share and move

| Action | Console | Assistant: ordinary | Assistant: sensitive | Server | MCP |
| --- | --- | --- | --- | --- | --- |
| Share with a person | Dialog for an owner or something sensitive | No. One click for a new owner | One click | `POST /api/content/records/access` | `manage_record_access: share` |
| Change what a person can do | Dialog to make an owner. Stepping down is not built | No. One click for a new owner, or to step down | No. One click for a new owner, or to step down | `PUT /api/content/records/access` | `manage_record_access: set_role` |
| Stop sharing with a person | Dialog | No | No | `DELETE /api/content/records/access` | `manage_record_access: unshare` |
| Give up your own access | Dialog, only for an owner beside another one | One click | One click | `POST /api/content/records/leave` | `manage_record_access: leave` |
| Share with a circle | Dialog for something sensitive, or if it adds owners | No. One click if it adds owners | One click | `POST /api/content/records/access` | `manage_record_access: share` |
| Change what a circle can do | No | No | No | `PUT /api/content/records/access` | `manage_record_access: set_role` |
| Stop sharing with a circle | Dialog | No. One click if the person does not own the record | No. One click if the person does not own the record | `DELETE /api/content/records/access` | `manage_record_access: unshare` |
| See which attached files are not shared | No | No | No | In the answers of the calls above | In the answer of `manage_record_access`, or in the result after a click |
| Move to another space | Dialog if it is sensitive, adds owners or has files | No. One click if it adds owners | One click | `PUT /api/content/records/space` | `manage_record_access: move` |

Sharing gives at least the role that it names, in the console and over MCP. Who can do more already keeps that. To lower a role,
change it with `set_role` or in the console. An assistant names up to 100 records in one call. If one of them cannot change, none
does, and the error names all that cannot.

Sharing with a circle for writing, or moving a record into it, can add owners: if the circle has
[joint ownership](sharing.md#joint-ownership), its owners become owners of the record.

In the console, the server says when to ask, and what the change does. It asks wherever an assistant needs a click for the same change.

### 2.4 Sensitive, archive and trash

| Action | Console | Assistant: ordinary | Assistant: sensitive | Server | MCP |
| --- | --- | --- | --- | --- | --- |
| Make sensitive | Dialog | No | - | `PUT /api/content/records/sensitive` | `manage_record: mark_sensitive` |
| Make ordinary | Dialog | - | One click | `PUT /api/content/records/sensitive` | `manage_record: mark_ordinary` |
| Archive | Dialog | No | No | `POST /api/content/records/archive` | `manage_record: archive` |
| Restore from the archive | Dialog, but not for **Restore all** in [what assistants did](sharing.md#what-assistants-did) | No | No | `POST /api/content/records/restore` | `manage_record: restore` |
| Delete a record or an earlier version | Dialog | One click | One click | `POST /api/content/records/delete`, `POST /api/content/records/{id}/versions/{version}/delete` | `manage_record: delete` |
| See the trash, or restore from it | Dialog to restore. It says who can open it then | It gives a link to the page | It gives a link to the page | `GET /api/trash`, `GET /api/trash/{id}/who-can-open`, `POST /api/trash/{id}/restore` | `orient` |
| Delete for good now | Dialog | It gives a link to the page | It gives a link to the page | `POST /api/trash/{id}/delete-now` | `orient` |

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
| Its own page | Opens. Its owners can restore it | "Not found", even for its owners |
| Feed of a plugin | Marked as archived | Shown as skipped. You can import it again |
| **Trash** | Hidden | Shown to its owners |

| MCP tool | Archived record | Deleted record |
| --- | --- | --- |
| `orient` | Hidden. Archived circles are shown by name | Hidden |
| `search_records` | Hidden. `archived` adds it to the others or shows nothing else. With `shared_with` it is shown for another person or a circle, and hidden for the person's own name | Hidden |
| `get_record` | Opens by ID, a document also by `external_key`, and is shown on other records | `NOT_FOUND` |
| `search_plugin_items` | Marked as `archived` | Left out. After the clean-up it is `dismissed` |
| `import_plugin_items` | Changes nothing: `archived_skip`. A single mail of a sensitive conversation without an approval: `APPROVAL_REQUIRED` | `NOT_FOUND`. After the clean-up it imports it again |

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

| Action | Console | Assistant: ordinary | Assistant: sensitive | Server | MCP |
| --- | --- | --- | --- | --- | --- |
| See circles and members | No | No | No | `GET /api/circles` | `orient` |
| Create | No | No | - | `POST /api/circles` | `manage_circle: create` |
| Change the description or joint ownership | No | No. One click to turn joint ownership on | No. One click to turn joint ownership on | `PUT /api/circles/{name}` | `manage_circle: update` |
| Invite | Dialog for an owner or something sensitive | No. One click for a new owner | One click | `POST /api/circles/{name}/members` | `manage_circle: add_member` |
| Change a role | Dialog to make an owner or step down | No. One click for a new owner, or to step down | No. One click for a new owner, or to step down | `PUT /api/circles/{name}/members/{member}` | `manage_circle: set_role` |
| Remove a member | Dialog | One click | One click | `DELETE /api/circles/{name}/members/{member}` | `manage_circle: remove_member` |
| Leave | Dialog | One click | One click | `DELETE /api/circles/{name}/members/{member}` | `manage_circle: leave` |
| Archive | Dialog | No | No | `POST /api/circles/{name}/archive` | `manage_circle: archive` |
| Restore | Dialog for something sensitive | No | One click | `POST /api/circles/{name}/restore` | `manage_circle: restore` |

### 2.6 Mail and Paperless

An assistant can do these only if the person turned on [**Use plugins**](permissions.md#use-plugins) for it.

| Action | Console | Assistant | Server | MCP |
| --- | --- | --- | --- | --- |
| See the plugins | No | No | `GET /api/plugins` | `orient` |
| Browse and search | No | No | `POST /api/plugins/items/search` | `search_plugin_items` |
| Look at one message or document | No | No. If it is saved as something sensitive: [approval](permissions.md#mail-and-paperless-sources) | `POST /api/plugins/items/preview` | `get_plugin_item` |
| Import | No | No. If it is saved as something sensitive: [approval](permissions.md#mail-and-paperless-sources) | `POST /api/plugins/items/import` | `import_plugin_items` |
| Connect a plugin | The person enters the password | It prepares a link, and the person enters the password there | `POST /api/plugins`, `GET /api/plugins/draft/{tok}` | `manage_plugin: setup_link` |
| Change the name, or turn it or its sync on or off | No | It gives a link to the page | `PUT /api/plugins/{id}`, `POST /api/plugins/{id}/toggle` | `orient` |
| Change the server, login, folders or rules | No | It gives a link to the page | `PUT /api/plugins/{id}` | `orient` |
| Test | No | No | `POST /api/plugins/{id}/test` | `manage_plugin: test` |
| Sync now | No | No, only if it syncs by itself | `POST /api/plugins/{id}/sync` | `manage_plugin: sync` |
| Hide an item | No | No | `POST /api/plugins/items/dismiss` | `manage_plugin: dismiss` |
| Show it again | No | No | `POST /api/plugins/items/undismiss` | `manage_plugin: undismiss` |
| Delete a plugin | Dialog | It gives a link to the page | `DELETE /api/plugins/{id}` | `orient` |

An assistant can search a [password manager](permissions.md#password-managers) only if the person turned on [**Use passwords**](permissions.md#use-passwords) for it.

| Action | Console | Assistant | Server | MCP |
| --- | --- | --- | --- | --- |
| See when the list was read, and how many items it has | No | Only when it was read | `GET /api/plugins/{id}/passwords` | `search_passwords` |
| Update the list | The person approves on their phone | Never | `POST /api/plugins/{id}/passwords/request`, `POST /api/plugins/{id}/passwords/check` | - |
| Find an item, without its secrets | - | No | - | `search_passwords` |
| Get one secret of an item, once | - | Only with a click and the phone, for each secret | `POST /api/questions/{id}/phone` | `get_password` |

### 2.7 Assistants, approvals and logs

| Action | Console | Assistant | Server | MCP |
| --- | --- | --- | --- | --- |
| Ask to read or edit something sensitive | - | It gets a link for the person | - | `create_approval_link` |
| See and answer what assistants ask | The answer is the confirmation | It gives a link to the page | `GET /api/questions`, `GET /api/questions/{id}`, `POST /api/questions/{id}` | `orient` |
| See assistants, their limits and approvals | No | It gives a link to the page | `GET /api/agents`, `GET /api/agents/{agent}`, `GET /api/agents/{agent}/approvals`, `GET /api/content/records/{id}/agents` | `orient` |
| Change what an assistant may do, also **Use plugins** and **Use passwords** | No | One click for itself. For another one it gives a link to the page | `PUT /api/agents/{agent}` | `manage_assistant`, `orient` |
| End approvals | No | It gives a link to the page | `DELETE /api/agents/{agent}/approvals`, `DELETE /api/agents/{agent}/approvals/{record}` | `orient` |
| Let it ask again, for all denials at once | No | It gives a link to the page | `DELETE /api/agents/{agent}/denials` | `orient` |
| Rename an assistant | No | It gives a link to the page | `PUT /api/agents/{agent}/name` | `orient` |
| Forget an assistant | Dialog | It gives a link to the page | `GET /api/agents/inactive`, `POST /api/agents/{agent}/forget` | `orient` |
| Limit new assistants | No | It gives a link to the page | `GET /api/agent-defaults`, `PUT /api/agent-defaults` | `orient` |
| See what assistants did | No | It gives a link to the page | `GET /api/actions` | `orient` |
| See who opened something sensitive | No | It gives a link to the page, if the person owns the record | `GET /api/content/records/{id}/reads` | `get_record` |

### 2.8 Account

| Action | Console | Assistant | Server | MCP |
| --- | --- | --- | --- | --- |
| See the latest sign-ins | No | It gives a link to the page | `GET /api/auth/activity` | `orient` |
| See your account, sessions and linked sign-ins | No | It gives a link to the page | `GET /api/me`, `GET /api/auth`, `GET /api/auth/sessions`, `GET /api/auth/identities` | `orient` |
| Sign out here | No | It gives a link to the page | `POST /api/auth/logout`, `POST /api/logout` | `orient` |
| Sign out another session | Dialog | It gives a link to the page | `DELETE /api/auth/sessions/{id}` | `orient` |
| Sign out everywhere | Dialog and a new sign-in | It gives a link to the page | `POST /api/auth/logout-all` | `orient` |
| Link another sign-in | A new sign-in | It gives a link to the page | `POST /api/auth/identities/link` | `orient` |
| Remove a linked sign-in | Dialog and a new sign-in | It gives a link to the page | `DELETE /api/auth/identities/{id}` | `orient` |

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
  requests `TOO_MANY_REQUESTS`. `PERSON_REQUIRED` has no link for what the server cannot do later, such as adding owners to a
  sensitive record that is not saved yet.

## 4. What is left

- **Not built in the console:** creating a document, changing its `external_key`, stepping down as an owner of a record, and
  leaving a record that you do not own.
- **Not built for assistants:** renaming or forgetting an assistant, letting it ask again, and limiting new assistants.
  [Decision 0020](decisions/0020-console-and-assistant-actions.md) plans a link to the console for these. For the folders and
  rules of a plugin it can already make one with `manage_plugin: setup_link`.
