# Let assistants do what the console does, and ask the person for what matters

**Proposed.** This page says what to build. What works today is in [the list of actions](../actions.md). Each part moves there once it is built, and the renames
to the changelog. The rules and reasons stay here.

[Decision](#decision) | [Side by side](#all-actions) | [How a click works](#one-click) | [API](#api) | [What changes](#changes) | [Limits](#limitations) |
[Alternatives](#alternatives) | [Words](#words)

<a name="decision"></a>

## 1. Decision

Before, the console and assistants had two APIs with different names. The person often had to repeat by hand what they had just asked an assistant for. An
assistant could make somebody an owner without a question, although nobody can undo that. And no page showed what an assistant did.

1. **One function for each change.** The console calls it over the web, assistants over MCP, with the same inputs and the same rules.
   Only what one of them needs alone is different, and the tables say so. [A document and a file](#documents-and-files) have the same rules too.
2. **An assistant can start everything that the console can do.** Nothing is refused only because it comes from an assistant, except [two edits](#22-write) for now. Most of it happens at once.
3. **What matters does not happen silently.** The tool then changes nothing, and the person decides in the console. Five rules say when:

   | | What | Answer |
   | --- | --- | --- |
   | 1 | Work with ordinary records, archive anything or restore a record from the archive, stop sharing, and use mail and Paperless or find a login once the person has turned that on | It happens at once |
   | 2 | Read or edit something sensitive | **approval:** the person allows it for a time that they choose. A new sensitive record needs none |
   | 3 | Give somebody more: share or move something sensitive, invite somebody to a circle that holds it, restore such a circle, make it ordinary, add an owner to a record or circle that exists, turn on joint ownership of a circle that exists. Or change the rights of the assistant, or show it one secret of a password manager | **click:** the page shows this one change, and the person allows or denies it |
   | 4 | Lose something: delete, leave, step down as an owner, remove a member of a circle, or take a record that the person does not own out of a circle | **click** |
   | 5 | Passwords, settings of plugins, everything else about assistants, the trash, logs and the account | **link:** the person does it there |

4. **Nothing else asks**, because people stop reading questions that come often.
5. **The person can see [what their assistants did](#actions-list).**

```mermaid
flowchart LR
    accTitle: What happens when an assistant calls a tool
    accDescr: When an assistant calls a tool, there are three outcomes. Finding records, reading, editing and sharing what is ordinary, archiving and making something sensitive happen at once. For what is sensitive, new owners, leaving, deleting and the rights of the assistant, the tool returns a link and the person allows it in the console. For passwords, plugins, the trash, deleting for good, other assistants, logs and the account, the tool returns a link and the person does it in the console.
    A(["Assistant<br/>calls a tool"])
    A --> B["<b>It happens at once</b><br/>Find records<br/>Read, edit and share<br/>what is ordinary<br/>Archive, make sensitive"]
    A -- "returns a link" --> K["<b>The person allows it</b><br/>Read or edit what is<br/>sensitive, for some time<br/>Share it, once<br/>Make somebody an owner<br/>Leave, or delete<br/>Change its own rights"]
    A -- "returns a link" --> L["<b>The person does it</b><br/>Enter a password<br/>Set up a plugin<br/>Restore from the trash<br/>Delete for good<br/>Manage other assistants<br/>See logs and sign-ins<br/>Change the account"]
    K --> C(["Console"])
    L --> C
    classDef now fill:#dcfce7,stroke:#15803d,color:#111827
    classDef person fill:#fef3c7,stroke:#b45309,color:#111827
    classDef link fill:#dbeafe,stroke:#1d4ed8,color:#111827
    class B now
    class K person
    class L link
```

The picture shows the usual cases. The tables have all of them. The console does not have everything yet: only an assistant can write a new document, or change
the `external_key` of one.

**Sensitive** is about assistants: they find such a record by its title, but do not read it without the person. Which people can read it depends only on sharing.
The server encrypts its text. Every other record is **ordinary**.

<a name="all-actions"></a>

## 2. Console and MCP side by side

Each row is one action. On the left is the console, on the right the assistant with its MCP tool.

<a name="answers"></a>

| Word | What happens |
| --- | --- |
| yes | It happens at once |
| asks | The console shows what will happen and asks first |
| **approval** | The person lets the assistant read or edit the named records for a time that they choose |
| **click** | The tool returns a link. The page shows what this one request would change, and the person allows it. [How it works](#one-click) |
| **link** | The assistant gives the person the address of a page in the console, and the person does it there. `orient` returns the addresses of the pages, and `get_record` that of a record. The assistant learns nothing about what is there |
| - | This case does not exist, or there is no call for it |

Open "Inputs" for the details. `?` means optional. Over MCP most changes also take `reason` ([API rules](#api)), and one that can need a click takes
`request_id?`. [The list of actions](../actions.md) has the web address of each action. They stay as they are, except [where several become one](#changes).

### 2.1 Find and read

For everybody who can read the record.

| | Action | Console | MCP tool | Assistant: ordinary | Assistant: sensitive |
| --- | --- | --- | --- | --- | --- |
| F1 | Get an overview | yes | `orient` | yes | yes |
| F2 | Search and browse | yes | `search_records` | yes | yes, by title, prefix and tags |
| F3 | See what somebody else can open | yes | `search_records` | yes | yes |
| F4 | Read a record, a file or an earlier version | yes | `get_record` | yes | **approval** |
| F5 | See links and attached files | yes | `get_record` | yes | yes, with the notes on the links |
| F6 | List the versions | yes | `get_record` | yes | **approval** |

<details>
<summary><b>Inputs</b></summary>

| | Inputs |
| --- | --- |
| F1 | `space?` |
| F2 | `query?`, `kind?`, `space?`, `prefix?`, `tags?`, `archived?`, `expiring_within_days?`, `file_type?`, `document_id?`, `attached?`. Only the console: `sensitive?`, `origin?`, `plugin_id?`, `sort?` |
| F3 | `shared_with`: a person or a circle. Goes only with `limit`, `cursor` and `archived`. Your own name shows what others share with you. For any other name, `archived` is `include` without it |
| F4 | `id`, `version?`, `text_of?`, `text_offset?`, `max_text_chars?`. For the contents of a file, over MCP: `file_as?` |
| F5 | `id` |
| F6 | `id`. MCP: `include_versions` |

- `kind` is `document` or `file`. `archived` is `exclude` (without it), `include` or `only` ([where archived records appear](#archived-and-deleted)). `file_type` is `pdf`, `image`, `text` or `other`.
- Without `kind`, a list or search has both, and documents and files are sorted together. `file_type`, `document_id` and `attached` find only files. Without words, the last changed come first. With words, the best matches come first. These end after 100, and then
  `narrow_search: true` says that there may be more.
- `file_type` leaves out files that need an approval, and `needs_approval_left_out: true` says so.
- A document has one text. A file can have its `contents`, if it is a text file or an imported scan, and its `description`. `text_of` chooses one. Without it, the
  contents come if there are any. The answer says which it is.
- `file_as: download` also returns a link for programs that ends soon, `file_as: image` a small picture.
- An assistant can name a document by `space` and `external_key` instead of `id`.
- Without an approval, the answer has `needs_approval: true`, but not the text, the search aliases or the number of the version. For a file, its type, size, checksum
  and address are missing too.
- `orient` also returns the limits of the assistant with its selection and "Use plugins", the names of archived circles, recent and expiring records, and
  plugins. It names the first people to share with, those from the circles of the person before others, and `people_truncated: true` says that there are more.
  Sharing also takes a name that is not in the list.
- `orient` also returns `console_pages` with the addresses of the trash, plugins, requests, assistants, actions and account. Every assistant gets them, also a
  limited one, because they only open a page. Plugins are missing if the server has them turned off.
- In the console the overview also returns the prefixes, without `space` those of all spaces. F5 also returns related documents there.

</details>

### 2.2 Write

For everybody who can `write` the record, or in the space for something new.

| | Action | Console | MCP tool | Assistant: ordinary | Assistant: sensitive |
| --- | --- | --- | --- | --- | --- |
| W1 | Write a new document | not yet | `save_record` | yes | yes |
| W2 | Change the text or the details | yes, but not the `external_key` | `save_record` | yes | **approval** |
| W3 | Upload a file, alone or on a document (1) | asks | `upload_file`, `create_upload_link` | yes | yes. **approval** if the document is sensitive |
| W4 | Replace a file | asks | `upload_file`, `create_upload_link` | yes | **approval** |
| W5 | Link two records, or attach a file (2) | yes | `manage_record_links: link` | yes | **approval** |
| W6 | Remove a link, or detach a file (2) | asks | `manage_record_links: unlink` | yes | **approval** |
| W7 | Go back to an earlier version | asks | `manage_record: restore_version` | yes | **approval** |

1. On a document, the person needs `write` there too.
2. The person needs `read` on the other record. Only the first record counts as ordinary or sensitive.

Detaching a sensitive file, and changing or removing an import key, are edits like the others. The server does not need them to find the original mail or scan, because
[it remembers by itself what it imported](0021-crate-layering.md#28-the-text-belongs-to-the-person).

If an assistant attaches a new file to a sensitive document, the file becomes sensitive too. In the console the person chooses.

<details>
<summary><b>Inputs</b></summary>

| | Inputs |
| --- | --- |
| W1 | `title`, `text?`, `space?`, `prefix?`, `tags?`, `starts_on?`, `ends_on?`, `search_aliases?`, `external_key?`, `sensitive?` |
| W2 | `id`, `expected_revision`, what changes, `clear_fields?` |
| W3 | `title?`, `text?`, `space?`, `prefix?`, `tags?`, `starts_on?`, `ends_on?`, `search_aliases?`, `document_id?`, `sensitive?` |
| W4 | `replace_file_id`, `expected_revision` |
| W5 | `from_id`, `to_id`, `relation`, `note?` |
| W6 | `from_id`, `to_id`, `relation` |
| W7 | `id`, `version`, `expected_revision` |

- `space` can name a circle. Sharing a new document with somebody else is a second call. Without `space`, a file goes to the person's own space.
- For a file, `text` is its description and `title` its name. A text that is too long is refused, never cut. What is left out stays, also the search aliases.
- The same `external_key` in the same `space` changes the document of the person that has it. That is W2, without `expected_revision`. If only another member of
  the circle uses this key, the call is refused.
- If a document is archived or moved to another space, its key stays taken where it was: a save with it is refused, and names that document if the
  person can still find it. Deleting the document frees the key. If another document has the key by the time of a restore, the restored one comes back without it.
- A save with `sensitive: true` that would change an ordinary document is refused too.
- `search_aliases` and `sensitive` exclude each other. With `save_record`, only W1 takes `space` and `sensitive`. S7 and P1 change them later.
- `relation` is `attachment` (from a document to a file), `part_of`, `evidence_for`, `supersedes` or `related_to`.
- `upload_file` is for a small file, `create_upload_link` for a large one or one that the person has. `upload_file` takes `filename`, `mime_type?` and
  `content_text` or `content_base64`. In W3, `filename` is the title if there is no `title`. W4 keeps the title and text, and only the ending of the title follows a new type. `create_upload_link` returns a page for the person and an address for programs.
- W3 answers who can open the document but not the new file.
- W7 is an edit. It brings back all that the version holds: title, text, tags and dates, and the contents of a file. The page of an approval to edit says that it can also bring back an earlier text, which everybody who can open the record can then read. The
  console names those who cannot read that version now.

</details>

### 2.3 Share and move

For owners of the record. S2 also needs `write` in the circle, and S7 in the target. An owner of the circle can do S5 too, and everybody S6.

| | Action | Console | MCP tool | Assistant: ordinary | Assistant: sensitive |
| --- | --- | --- | --- | --- | --- |
| S1 | Share with a person | asks (1) | `manage_record_access: share` | yes. **click** for a new owner | **click** |
| S2 | Share with a circle | asks (1) | `manage_record_access: share` | yes. **click** if it adds owners | **click** |
| S3 | Change a role | asks (1) | `manage_record_access: set_role` | yes. **click** for a new owner, or to step down | yes. **click** for a new owner, or to step down |
| S4 | Stop sharing with a person | asks | `manage_record_access: unshare` | yes | yes |
| S5 | Stop sharing with a circle | asks | `manage_record_access: unshare` | yes. **click** if the person does not own the record | yes. **click** if the person does not own the record |
| S6 | Give up your own access | asks | `manage_record_access: leave` | **click** | **click** |
| S7 | Move to another space | asks (1) | `manage_record_access: move` | yes. **click** if it adds owners | **click** |

In these tables, "role" means the role on this record, and in [2.5](#25-circles) the role in the circle.

1. Only where an assistant needs a click. Before a document with files moves, the console also shows the list of files.

- **Owners:** nobody can remove another owner or lower their role. They can only step down (S3) or leave (S6) themselves, if another owner stays.
- **Joint ownership:** the owners of such a circle become owners of what is newly shared with it for writing. Changing an existing share from `read` to `write` does not do that.

<details>
<summary><b>Inputs</b></summary>

| | Inputs |
| --- | --- |
| S1, S2, S3 | `ids`, `member` or `circle`, `role` |
| S4, S5 | `ids`, `member` or `circle` |
| S6 | `ids` |
| S7 | `ids`, `space` |

- `role` is `read`, `write` or `owner`. A circle gets `read` or `write`.
- `share` gives at least this role and never lowers one. `set_role` gives exactly this one, and fails if there is no share yet.
- If a record leaves the circle that it is kept in, `effects` names its new space, and who can still open it in another way.

</details>

### 2.4 Sensitive, archive and trash

For owners of the record.

| | Action | Console | MCP tool | Assistant: ordinary | Assistant: sensitive |
| --- | --- | --- | --- | --- | --- |
| P1 | Make sensitive | asks | `manage_record: mark_sensitive` | yes | - |
| P2 | Make ordinary | asks | `manage_record: mark_ordinary` | - | **click** |
| P3 | Archive | asks (1) | `manage_record: archive` | yes | yes |
| P4 | Restore from the archive | asks (1) | `manage_record: restore` | yes | yes |
| P5 | Delete a record or an earlier version | asks | `manage_record: delete` | **click** | **click** |
| P6 | See the trash, or restore from it | yes. asks before it restores (2) | `orient` | **link** | **link** |
| P7 | Delete for good now | asks | `orient` | **link** | **link** |

1. Only for several records, or for a document with files, to choose which files follow.
2. It shows who can open the record then.

<details>
<summary><b>Inputs</b></summary>

| | Inputs |
| --- | --- |
| P1 to P4 | `ids` |
| P5 | `ids`, `version?` |
| P6 | `id`, `version_id?` |
| P7 | `id`, `version_id?`, `purge_at` |

- P5 does not delete the files on a document. The page and `files_left_out` name them, and they can be named in the same call.
- If the server is set to keep deleted records for 0 days, P5 is final. Then it is a **link** to the record.
- P5 with `version` takes one ID, and only that earlier version goes to the trash. The answer has `purge_at`: until then an owner can restore it. With 0 days it is final too.
- For P7, `purge_at` is the date that the trash showed. The call fails if somebody restored the record and deleted it again since.
- P7 is refused while another owner can still restore the record or that version. They have these days for it.

</details>

### 2.5 Circles

For owners of the circle. Members can do C1 and C7, and everybody C2.

"Sensitive" means here that something sensitive is shared with the circle, in use or archived. What is in the trash does not count.

| | Action | Console | MCP tool | Assistant: ordinary | Assistant: sensitive |
| --- | --- | --- | --- | --- | --- |
| C1 | See circles and members | yes | `orient` | yes | yes |
| C2 | Create a circle | yes | `manage_circle: create` | yes | - |
| C3 | Change the description or joint ownership | asks (1) | `manage_circle: update` | yes. **click** to turn joint ownership on | yes. **click** to turn joint ownership on |
| C4 | Invite a person | asks (1) | `manage_circle: add_member` | yes. **click** for a new owner | **click** |
| C5 | Change a role | asks (1) | `manage_circle: set_role` | yes. **click** for a new owner, or to step down | yes. **click** for a new owner, or to step down |
| C6 | Remove a member | asks | `manage_circle: remove_member` | **click** (2) | **click** (2) |
| C7 | Leave | asks | `manage_circle: leave` | **click** (2) | **click** (2) |
| C8 | Archive | asks | `manage_circle: archive` | yes | yes |
| C9 | Restore | asks (1) | `manage_circle: restore` | yes | **click** |

1. Only where an assistant needs a click.
2. Records without an owner among the members who stay leave with them. The page names these.

C2 needs no click, also with joint ownership, because a new circle has only its creator.

The rules for owners are those of [2.3](#23-share-and-move). C3 to C6 need a circle that is not archived.

<details>
<summary><b>Inputs</b></summary>

| | Inputs |
| --- | --- |
| C1 | None. Archived circles are in the answer, marked. `orient` has their names |
| C2, C3 | `circle`, `description?`, `joint_ownership?` |
| C4, C5 | `circle`, `member`, `role`. `add_member` never lowers a role. `set_role` fails for somebody who is not a member |
| C6 | `circle`, `member` |
| C7 to C9 | `circle` |

</details>

<a name="plugins-and-mail"></a>

### 2.6 Plugins: mail and Paperless

A plugin is one connection that a person made, such as the mailbox of Mom. Its `kind` says what it connects to: `imap`, `paperless` or a [password manager](#password-managers). Nobody installs one. The
person connects it, and it belongs only to them.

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

| | Action | Console | MCP tool | Assistant with "Use plugins" on |
| --- | --- | --- | --- | --- |
| M1 | See the plugins | yes | `orient` | yes |
| M2 | Search and browse | yes | `search_plugin_items` | yes |
| M3 | Look at one item without saving it | yes | `get_plugin_item` | yes. **approval** if it is saved as sensitive (1) |
| M4 | Import | yes | `import_plugin_items` | yes. **approval** if it is saved as sensitive (1) |
| M5 | Connect a plugin, or change its login | yes | `manage_plugin: setup_link` | **link**. The person enters the password there. It works once. The page says what the assistant filled in, above all the server and automatic sync |
| M6 | Change the name, or turn it or its automatic sync on or off | yes | `orient` | **link** |
| M7 | Change the server, folders or rules | yes, with the password again for another server | `manage_plugin: setup_link` | **link** of M5. The assistant cannot fill in another server |
| M8 | Test the connection | yes | `manage_plugin: test` | yes |
| M9 | Sync now (2) | yes | `manage_plugin: sync` | yes |
| M10 | Hide items, or show them again | yes | `manage_plugin: dismiss`, `undismiss` | yes |
| M11 | Delete a plugin | asks | `orient` | **link** |

1. The approval to read the saved record also covers its original. If only an attached file is sensitive, the approval is for that file. While the record is
   archived, this works as for the record itself. While any imported record is in the trash, an assistant does not see its item: M2 leaves it out, also with
   `dismissed`, and M3, M4 and M10 answer "not found".
2. Only a mailbox with automatic sync, in the console too. From the others and from Paperless, only what somebody picks is imported (M4).

- **"Use plugins" is off at first for each assistant**, because mail holds login codes, and anybody can send one. The assistant asks with A4, and one click
  turns it on for all mailboxes and Paperless servers of the person, also later ones. A [password manager](#password-managers) is not included and
  has a switch of its own. It is always off for an assistant with a [selection](#limited) and for an app that cannot be
  identified. The level does not limit plugins, but M4 and M9 need `edit` for what they save. Nothing has to be set up at the sign-in
  provider.
- **Automatic sync** runs for the person, not for an assistant, and goes on when an assistant loses its rights. Every assistant that can read documents can read what
  it saved, also with "Use plugins" off.
- If the server has plugins turned off, the console does not show them and the tools for them do not exist.

<details>
<summary><b>Inputs</b></summary>

| | Inputs |
| --- | --- |
| M2 | `plugin_id?`, `kind?`, `query?`, `folder?`, `from?`, `since?`, `before?`, `status?`. Console: `refresh?` |
| M3 | `item`, `max_text_chars?` |
| M4 | `items`, `space?`, `prefix?`, `title?`, `tags?`, `save_files?`, `attachment_indices?`, `link_to_id?`, `link_relation?`, `link_note?` |
| M5 | MCP: `kind?`, `name?`, `host_or_url?`, `username?`, `sync_mode?`, `enabled?`. For a new login only `plugin_id`. The rest is for a new plugin |
| M6 | `plugin_id`, `name?`, `sync_mode?`, `enabled?` |
| M7 | Console: `plugin_id?`, all settings. MCP: `plugin_id` |
| M8, M9, M11 | `plugin_id` |
| M10 | `items` |

- **`item`** is a text that names one mail or Paperless document, with its plugin. The caller copies it and does not take it apart. It is neither secret nor
  signed: the server checks each time that the plugin belongs to the person.
- **A conversation** has the item of its newest mail, and one for each mail in `thread_messages`. One import takes one mail, one Paperless document, or the
  mails of one conversation, which become one document. Adding new replies to a saved conversation is an edit like W2, so a sensitive one needs an approval to edit.
- `attachment_indices` works for one mail and uses the `index` from M3. `save_files` is about all attachments, or the PDF of Paperless.
- `folder`, `from`, `since` and `before` work only for mailboxes. A plugin that cannot be reached is in the answer with its error.
- `status` is `new`, `imported`, `archived` or `dismissed`. Deleting an imported record hides its item: while the record is in the trash, an assistant does not see it at all (1). After that it is `dismissed`.
- A page has a part of each plugin, and the cursor remembers the place in each of them.
- The description of each tool starts with the words mailbox and Paperless, because many apps have plugins of their own. No action is called install or enable.

</details>

<a name="password-managers"></a>

**Password managers** are plugins too, with the kind `bitwarden`. For the person nothing there is without a click on their phone. An assistant can find an item, and
ask for one of its secrets.

| | Action | Console | MCP tool | Assistant with "Use passwords" on |
| --- | --- | --- | --- | --- |
| V1 | Update the list | yes, and the person approves on their phone | - | no |
| V2 | Find an item | no, the web vault does that | `search_passwords` | yes. It sees names, websites, usernames, folders and which secrets there are |
| V3 | Get one secret | no | `get_password` | **click** for each secret, and then the phone |

- **"Use passwords" is a switch of its own and off at first for each assistant.** Who lets an assistant read mail did not agree to show it all their logins. The
  assistant asks with A4, and one click turns it on. Like "Use plugins", it is always off with a [selection](#limited) and for an app that cannot be identified.
- **V2 searches the list that V1 saved.** The answer says when that was, and has the page where the person updates it. The server never asks the phone for a
  search. The database cannot read the list, so the server searches it, and it logs neither the words nor the names.
- **V3 needs both, the click and the phone.** The click names the assistant, the item and the kind of secret. Only then the server asks the phone, and the page
  shows the five words and can ask the phone again. The phone opens the vault, and the server forgets the key right after. The assistant calls again with
  `request_id` and gets the secret once. The log says which item, which kind of secret, which assistant and when, but not the name. The click counts
  only for the item as it was in the list when the assistant asked, because a field that the person added is known only by its position.
- **No secret of an item that asks for the master password again** goes to an assistant. The person marked it as more important than the others.
- An assistant cannot connect, change, pause or delete a password manager, and not start V1. For all of that `orient` has the page.

### 2.7 Assistants, approvals and logs

For the person's own assistants. Only A6 also shows other people and their assistants.

| | Action | Console | MCP tool | Assistant |
| --- | --- | --- | --- | --- |
| A1 | Ask to read or edit certain records | - | `create_approval_link` | **approval** |
| A2 | See and answer what assistants ask | yes | `orient` | **link** |
| A3 | See assistants, their limits and approvals | yes | `orient` | **link** |
| A4 | Change what an assistant may do | yes | `manage_assistant`, `orient` | **click** for itself. **link** for another one |
| A5 | End approvals | yes | `orient` | **link** |
| A6 | See who opened something sensitive that the person owns | yes | `get_record` | **link** |
| A7 | Let it ask again after a denial | yes | `orient` | **link** |
| A8 | Rename an assistant | yes | `orient` | **link** |
| A9 | Forget an assistant (1) | asks | `orient` | **link** |
| A10 | Limit new assistants | yes | `orient` | **link** |
| A11 | See [what assistants did](#actions-list) | yes | `orient` | **link** |

1. Only one that is not connected any more and has no limits, open requests, approvals or denials.

<details>
<summary><b>Inputs</b></summary>

| | Inputs |
| --- | --- |
| A1 | `read_ids?`, `edit_ids?`, `reason` |
| A2 | `id`, and exactly one of `allow`, `seen` and `deny: true` |
| A3 | Records: `query?`, `all?` |
| A4 | `level?`, `use_plugins?`, `use_passwords?`, `selected_only?`, `circles?`, `record_ids?`. Console: `assistant`, `expected_revision` |
| A5 | `assistant`, `record_id?` |
| A6 | `id` |
| A7 | `assistant` |
| A8 | `assistant`, `name` |
| A9 | `assistant` |
| A10 | `selected_only` |
| A11 | `assistant?`, `access_only?` |

- `assistant` is the ID, which stays when the person renames it. Over MCP, A4 is always about the assistant itself.
- A level is `find`, `read` or `edit`, and holds for documents and files. In A2, `allow` is a list of `id`, `level` and `time`, which is `ten_minutes`, `one_day` or `until_ended`.
  An app that [cannot be identified](#limited) gets only `ten_minutes`, so the page shows no choice.
- **A4:** what is left out stays. `circles` or `record_ids` limits the assistant to a selection and replaces the old list. An empty list means none, not all. Only
  `selected_only: false` ends the limit.
- For A5 without `record_id`, all approvals of that assistant end.
- A7 ends all denials of that assistant and its pause. The page lists what the person denied.

</details>

### 2.8 Account

| | Action | Console | MCP tool | Assistant |
| --- | --- | --- | --- | --- |
| U1 | See the latest sign-ins and events | yes | `orient` | **link** |
| U2 | See the account, sessions and linked sign-ins | yes | `orient` | **link** |
| U3 | Sign out here | yes | `orient` | **link** |
| U4 | Sign out one session | asks | `orient` | **link** |
| U5 | Sign out everywhere (1) | asks (2) | `orient` | **link** |
| U6 | Link another sign-in | yes (2) | `orient` | **link** |
| U7 | Remove a linked sign-in | asks (2) | `orient` | **link** |

1. This also ends the access of all assistants until they connect again, and upload and download links.
2. With a new sign-in if the last one is not recent.

U4 and U7 take `id`, U6 takes `provider_id`.

## 3. The rules behind the tables

The five rules are in [the decision](#decision). This section says what else follows from them.

### 3.1 What needs no click, although it matters

The person sees all of it afterwards in [the list](#actions-list), except changed search aliases.

- **Stopping to share something sensitive.** The person can share it again, but the others then do not see the earlier versions any more, and the approvals of
  their assistants have ended. The same goes for taking a record that the person owns out of a circle where they can only read: they still own it, but cannot
  put it back there alone.
- **Letting somebody edit something sensitive that they can read already.** They see nothing new, an earlier text stays in the history, and an owner can take the
  right back.
- **Archiving**, also many records at once. It deletes nothing, and people who could open a record still can. But when a circle is archived or a record is taken out
  of it, members can lose access, and so can assistants that are limited to the circle. Approvals that depended on it end.
- **Sharing something ordinary with one person.** This assumes that the people on the server know each other. Where they do not, limit assistants to a
  selection, or do not give them `sharing:write`.
- **Sharing, moving or writing something ordinary into a circle.** The members see it at once, and assistants that a member limited to this circle can use it
  too. With joint ownership the owners of the circle own what is written there.
- **Making something sensitive.** It protects the record at once, but the search aliases are lost, and the text that Paperless read from a scan. The PDF stays,
  and so does the document in Paperless. It also ends the approvals of all assistants for it. The answer says all that, and that whoever runs the server can
  still read it.

<a name="limited"></a>

### 3.2 When the person has limited the assistant

- **A lower level:** with Find, reading and editing something ordinary needs an approval too. With Read, only editing does. Editing means W2 and
  W4 to W7. Every other change of a record or circle is refused. It can still ask for a higher level. There is one level for documents and files. What an
  assistant should not read without asking can be sensitive, no matter which of the two it is.
- **A selection of records and circles:** it can still read, edit, link, archive, restore and make these sensitive, and add a new file to a document in it. The file joins the selection. It cannot write new
  documents, share, move, change circles or use plugins and passwords. It can ask for a click only for P2 and P5 with its records, and for its own rights.
- **An app that cannot be identified** cannot use plugins or passwords. For P2 and A4 it always gets a **link** to the page, because all such apps count as one assistant.
  For the same reason an approval lasts 10 minutes at most, and works only for the connection that asked.

The level and the selection are a choice of the person, so a call beyond them is refused. The assistant can ask for more rights with A4.

<a name="archived-and-deleted"></a>

### 3.3 Where archived and deleted records appear

1. **Archiving only hides a record from the everyday lists.** Nobody loses access, and everything about it can still be read. Who gets access later, for example
   as a new member of a circle, can open it too, no matter if it is a document or a file. So restoring it opens it for nobody new.
2. **To change an archived record, restore it first.**
3. **Deleting hides a record from everybody.** Only its owners still see it, and only in the console. An assistant does not learn that it is in the trash.
4. **Restoring from the trash brings a record back as it was.** If it was archived, it is archived again.

| Where | Archived record | Deleted record |
| --- | --- | --- |
| Lists, search, overview and **Shared with me** (F1 to F3) | Hidden. In F2 and F3 the filter `archived` shows it | Hidden |
| What another person or a circle can open (F3) | Shown | Hidden |
| On other records: links, attached files, the documents of a file (F5) | Shown | Hidden |
| Its own address or ID (F4) | Opens | Its owners in the console see until when they can restore it. Everybody else and every assistant: "Not found" |
| Mail and Paperless it was imported from (M2) | Marked as `archived` | Hidden, like an item that the person dismissed |
| Trash (P6) | Hidden | Shown to its owners |
| What assistants did (A11) | Shown | Shown, with a link to the trash |

Where an archived record is shown, it is marked: with a badge in the console, and with `archived_at` over MCP.

<details>
<summary><b>Details and exceptions</b></summary>

**Archived**

- **Still possible without a restore:** S3 to S6, P1, P2 and P5, for the same people as always.
- **Assistants:** approvals go on, and an assistant can ask for a new one to read. Downloads work too. The record stays archived.
- **Links** belong to the record that they start from. A record in use can link to an archived one, or remove that link. It can also detach an archived file. To
  attach a file, both must be in use.
- **Search** with the filter finds an archived record by the same texts as before, also by the pages of a file. Archiving deletes none of them.
- **New replies** to an archived conversation are not added until it is restored.
- **The overview** says how many documents and files are archived.
- **Archived circles** are shown to all their members, but give no access.

**Deleted**

- **"Not found"** has the same text for a deleted record and one that never existed. An assistant that knows the
  address of the record can still give it to the person, and its owners see there until when they can restore it.
- **Imported mail** stays hidden after its last day in the trash, so neither the sync nor an assistant that looks for new mail brings it back. Whoever wants it
  can import it again.
- **Approvals** end, and a restore does not bring them back. An assistant that is limited to certain records has the record again after a restore.
- **An earlier version** can be deleted alone. It is then only in the trash.

</details>

<a name="documents-and-files"></a>

### 3.4 Documents and files

**Both are records and follow the same rules,** except where one has contents that are uploaded.

| | Rule for both |
| --- | --- |
| **Versions** | Every saved change of the title, text, tags, dates or contents makes one. A new version without new contents uses the stored ones again, with the text that was read from them |
| **Lists** | One list and one search. Tags, recent records and what ends soon cover both. Recent records leave out files that are on a document, because one mail can bring ten |
| **Archive** | It hides a record from the everyday lists and deletes nothing, also not the text that was read from a file |
| **Adding one** | The same details: title, text, tags, dates, search aliases, space and prefix |
| **Limits** | The title and the text count in the quota, and both count as records. Contents are counted apart. If several versions of a file have the same contents, these count once, until the last of them is gone |
| **Console** | One list with a filter for the kind, one layout for the page of a record, and the same dialogs |

**What stays different:**

- **Contents** are uploaded, replaced and downloaded, and a text is edited.
- **`external_key`** is only for documents. No assistant has needed one for a file so far.
- **Search by meaning** covers files only if the administrator turns that on, because their text goes to a model.
- **The scopes** `context:*` and `vault:*` stay apart. With one pair, a sign-in from before would give an assistant more than the person agreed to.

<a name="one-click"></a>

## 4. How one click works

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

- **The page** says who asks, why in the words of the assistant, what would change for whom, and if the person cannot take it back. For a circle the person allows
  everything in it, now and later, and the page says so.
- **It names what matters first:** the records that need the click with the reason, such as "sensitive", and then the others. It links to each record or earlier
  version, says when an assistant last changed it, and shows the title or name from before that change if it was recent and the person can open that version.
- **The server makes the change itself**, with the rights of the person. The assistant does not get the right, except with A4. If the change would not do
  exactly what the page showed, nothing happens, and the page has to be loaded again. P2 and P5 cannot be allowed any more if the record changed since the
  assistant asked.
- **A request remembers the account, not the name.** If a person is renamed before the answer, the page shows the new name. Nobody else can get the access by
  taking the old one ([decision 0014](0014-ids-not-names.md)).
- **What cannot work is refused at once**, and the person gets no question. Only for A4 the assistant always gets a link, also for a circle or record that
  does not exist. Otherwise a limited assistant could find out what it may not see. The page tells the person.
- **A call with `request_id` only returns the result.** It never changes anything, so it can be repeated safely.
- **For making a record ordinary**, the page says that assistants can then read it and share it with anybody on the server without asking.
- **Making a record ordinary is only checked and not tried**, because PostgreSQL may not get a readable text for a look, not even in a transaction that is undone.

<a name="click-rules"></a>

| Question | Answer |
| --- | --- |
| What does the assistant need to ask? | The level and scopes of the action itself. An approval replaces only the level, and only for reading and editing. For A4 only `context:read` or `vault:read`, at any level |
| Which call is the same request? | While it waits, the same action with the same values. `reason` and the order of a list do not matter |
| How long does it stay open? | One day, or until the person changes the limits of the assistant |
| How many can be open? | 5 for each assistant. After 5 denied requests in one day it cannot ask for anything for a day. A page with several records counts once, and only if the person allowed nothing on it |
| Who can get the result? | Only the assistant that asked, for one day after the answer, also after its limits changed. For everybody else and after that day, `request_id` is not found |
| What does a call with `request_id` return? | `PERSON_REQUIRED` while it waits, the result once the person allowed it, `REQUEST_DENIED` after a denial, and `NOT_FOUND` if it ended, or for P2 and P5 if the record changed before the person answered |
| What if it repeats the call without `request_id`? | That is a new call. What is already so mostly stays, and what the person undid needs a new click if it still needs one |
| When can it ask again after a denial? | After one day, or when the person lets it (A7). Until then it cannot ask for anything about the same records, no matter if for an approval or a click. If the request named no record, that counts for the same circle, or for its own rights |
| What if one of several records needs a click? | Then the whole call needs it. It is one request |

<details>
<summary><b>Example with the messages</b></summary>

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
now, and a record that it cannot find any more has only its `id`. The `revision` is the one from right after the change. If somebody changed the record since,
the next save fails with `VERSION_CONFLICT`.

</details>

<a name="actions-list"></a>

## 5. What assistants did

A new page of the console (A11) lists what the person's assistants changed, the latest first. Each entry is one call: when, which assistant, what it did to which
record, circle or person, why in its own words, what followed, and if the person allowed it with a click.

- **Undo:** each entry links to its records or circle, or to the trash if they were deleted. If one call archived several records, the entry has **Restore all**.
- **A filter** (`access_only`) shows only who can open what: sharing, moving, circles, new records in a circle, restoring, and making something sensitive or
  ordinary.
- Only the person sees the list, only in the console, and only for their own assistants. What came through an upload link of an assistant counts too. What the
  assistant of somebody else changed in a shared record is not here. The history of the record shows its new versions, with the person and the app.
- **Not in the list:** what an assistant read (A6 shows that for something sensitive). Changes of search aliases, of an `external_key` and of plugins, and what
  a sync brought in. Changed limits, ended approvals and requests, which are in U1. Records that were removed for good, and everything
  from before this is built.

<details>
<summary><b>The answer of the call, and what has to be built</b></summary>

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
| `records`, `circle`, `member` | What and whom it was about. `title` is `null` if the person can neither find the record nor see it in the trash |
| `other`, `relation` | For a link: the second record and the kind of link |
| `from`, `to` | The role or space before and after. For several records only `to`. For `create`, `to` is the space |
| `changed` | For `update`, the names of the changed fields. Never a text |
| `effects` | What followed, such as new owners. Made from the values in the log, not stored |
| `reason` | What the assistant wrote, or `null` if it is not kept any more |
| `allowed` | `true` if the person allowed it with a click |

- `context.audit_log` also stores the assistant, an ID that all entries of one call share, the action, and if the person allowed it. That needs a migration.
- After a click, the server passes the assistant that asked in a setting of its own. The present setting would take away the rights of the person.
- A function returns the list to the console of that person. The present row rules would hide an entry when the person loses access to the record.

</details>

<a name="api"></a>

## 6. API rules

| Rule | In detail |
| --- | --- |
| **One word for one thing** | record, assistant, request, `role`, `query`, `text`, `document_id` |
| **One or many is the same call** | `ids`, in any order. A document and its attached files are named together. If one cannot be changed, nothing changes, and the error names all that failed. The schema gives the most that one call can name, and a larger call is refused before any work. One confirmation is one call: if somebody selects more, the console says so before it asks, and changes nothing |
| **Repeating a change is safe** | Most changes that are already so succeed, and the answer says what changed. But a call with `expected_revision` fails the second time with `VERSION_CONFLICT`, and leaving with `NOT_FOUND`. An import finds what it imported before. Only a new document without `external_key` and a new file are there twice |
| **One way to load more** | `limit` and `cursor`, answer `next_cursor`. It is missing at the end. The caller copies `cursor` and `seen` and does not take them apart. The cursor works only with the same inputs, otherwise the call fails with `INVALID_INPUT` |
| **A change says what it is based on** | `expected_revision` is required to save (except by `external_key`), to replace a file and to go back to a version, and in the console to change the limits of an assistant. In the console every call with `ids` also takes `expected_revisions?`, which maps an ID to the revision that the page showed. P2 and P5 need it. If one does not match, nothing changes. A repeated call with nothing left to change succeeds without this check |
| **`reason` says why** | Every change of a record or circle and every import takes it, and over MCP also A4. It is required over MCP and optional in the console. **Others can read it:** everybody who can read the record, and for a circle all its members. It is not encrypted, also not for something sensitive, so it must not hold a password, a number or something private from the conversation |
| **Names and IDs** | `member`, `circle` and `space` are names, because people type them. The administrator can rename a person, and their own space with them. A circle keeps its name. Everything else has an ID |

The schemas that the server sends with its tools are the reference for the inputs.

**When somebody has to confirm,** the server tries the change and undoes it (making a record ordinary is only [checked](#one-click)). The call fails with
`PERSON_REQUIRED`.

- **An assistant** gets the link and a `request_id`. It does not get `records` and `effects`, because they can name what it may not see. No tool has an input to
  confirm.
- **The console** gets `title`, `records`, `effects`, `lasting`, `files_left_out` and `seen`. It shows them in one dialog, with the words of the server, and repeats
  the call with `seen`, which allows exactly that. If something changed since then, nothing happens and the call answers with the new text. So for records and
  circles it asks wherever an assistant needs a click, and in some more cases. The console does not ask for A4.
  To share right after an upload, it makes one call for each person or circle. If a later one fails, it says who has the file already.

<details>
<summary><b>The answer of a change</b></summary>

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
| `files_left_out` | Attached files that were not named, but that the same change would affect. After `share` those that they cannot open yet, after `unshare` those that they still can, and after `delete` those that stay. `cannot_change: true` if the person may not change it, if it has to be restored first, or if the other one keeps access as an owner or through a circle. This and `effects` count only circles whose members the caller may see. For any other circle they always say that others may have access through it |

</details>

<details>
<summary><b>Errors in MCP</b></summary>

An error is a normal result with `isError: true` and the JSON of [the example](#one-click). Programs use `code` and `details`. `message` is for people and can
change.

| Code | What the assistant does |
| --- | --- |
| `APPROVAL_REQUIRED` | It asks with `create_approval_link`. `get_record` and searches do not fail, they answer with `needs_approval: true` |
| `PERSON_REQUIRED`, now with `request_id` | It shows `approval_url`, and repeats the call with `request_id` after the person says that they answered. It does not poll. If the person did not answer before `ends_at`, it has to ask again. Without a `request_id` the answer is a **link**: the person does it on that page, and the assistant does not repeat the call |
| `REQUEST_DENIED`, new | It stops and does not ask again before `ends_at`, unless the person says that they allowed it (A7). `details` has the link for that |
| `RECORD_ARCHIVED`, before `DOCUMENT_ARCHIVED` | It asks the person if it should restore the record (P4). If they do not own it, only an owner can |
| `PLUGINS_OFF`, new | "Use plugins" is off, and the assistant may ask for it with `manage_assistant` and `use_plugins: true`. The message says so. Where it is [always off](#plugins-and-mail), the answer is `WRITE_ACCESS_DENIED` |
| `PASSWORDS_OFF`, new | The same for "Use passwords", with `use_passwords: true` |
| `TOO_MANY_REQUESTS`, new | It asks the person to answer the open requests first. `details` has the link to them |
| `WRITE_ACCESS_DENIED` | It stops. The level is too low, the person has no right to it, or its [selection](#limited) does not allow it |

The codes that exist already stay, such as `INSUFFICIENT_SCOPE`, `VERSION_CONFLICT` and `NOT_FOUND`.

</details>

<a name="mcp-tools"></a>

<details>
<summary><b>Scopes of the MCP tools</b></summary>

| Tool | Scopes |
| --- | --- |
| `orient` | `context:read` or `vault:read` (1) |
| `search_records`, `get_record` | `context:read` or `vault:read` (1) |
| `save_record`, `manage_record` | For a document `context:write`, for a file `vault:write` |
| `manage_record_access` | `sharing:write`, and as for `save_record` |
| `manage_record_links` | `context:write`. For a file also `vault:write` |
| `upload_file`, `create_upload_link` | `vault:write`. On a document also `context:write` |
| `create_approval_link` | For each record the scope to read or edit it |
| `manage_assistant` | `context:read` or `vault:read` |
| `manage_circle` | C2: `context:write`. C7: `sharing:write`. Others: `sharing:write`, `context:write` and `vault:write` |
| `search_plugin_items`, `get_plugin_item` | `context:read` (2) |
| `search_passwords`, `get_password` | `context:read` (3) |
| `import_plugin_items` | `context:write` (2). For attachments also `vault:write` |
| `manage_plugin` | `context:write` (2). For M9 also `vault:write` if the plugin saves attachments |

1. With only `vault:read` they work only on files. `document_id` and `shared_with` are refused, and `get_record` leaves out who has access, links and circles
   instead of showing them empty. `orient` then returns only the limits of the assistant without its selection, and `console_pages`. With only `context:read`, a file can be found but not read.
2. And "Use plugins" is on for this assistant, also for the plugins in `orient`. The database checks it.
3. And "Use passwords" is on for this assistant. The database checks that too.

A write scope also needs its read scope, and `sharing:write` needs `context:read`.

A client can allow a tool forever by its name. So the search and read tools change nothing, and no rule about who confirms something depends on the client. Each
tool also has the standard hints of MCP. A tool that can change, replace or remove something is marked as destructive, even if some of its actions only add.

</details>

<a name="changes"></a>

## 7. What changes

- **For assistants:** they load the list of tools again. Some apps do this by themselves, others need a new chat, or a refresh in their settings. An
  assistant has to sign in again if its sign-in has scopes for mail but not those for documents that [the tools](#mcp-tools) need now. Saved prompts and lists of allowed tools need the new names. Some calls that worked at once need a click now, also for something
  ordinary: a new owner, joint ownership, leaving, stepping down, removing a member, and taking a record that the person does not own out of a circle. The
  settings of a plugin are a link now.
- **One level for each assistant** instead of one for documents and one for files. The upgrade takes the lower of the two, so no assistant can do more than
  before. If one can then do too little, the person raises its level. The changelog says so.
- **A file has a version for every saved change,** also of its name, description, tags and dates. Old descriptions then stay in its history until somebody deletes
  the version. The upgrade saves the present state of each file as its newest version, so the first change after it can be undone. Older versions have no tags and
  dates, and going back to one of them leaves these as they are.
- **Files count in the quota for records,** and their titles and descriptions with the texts. The upgrade counts the files that are there. Whoever is over the limit then
  keeps everything, but cannot add more until there is room again or the administrator raises it. The changelog says how to check that before.
- **An archived file opens for everybody who has access to it,** as an archived document does. If a sensitive one would open for somebody new through a circle,
  the upgrade stops sharing it with that circle, as S5 does. Its owners keep it, and can restore it and share it again. The changelog says how to list these files
  before the upgrade.
- **For other programs, MCP is the interface.** The web API belongs to the console and can change with every release. It needs the session of a browser, so a
  token of an assistant does not work there.
- **Before version 1.0** names can change. An old name is refused, not ignored, and the changelog says what to use instead. **From 1.0 on** MCP only gets
  additions. Something is removed or gets another meaning only in a new major version, announced before. A program has to expect new fields, actions and values,
  and must not treat an unknown one as one that it knows.
- **Web addresses** change only where several become one, and where "source" becomes "plugin". The addresses for files and for saving a text stay, so nobody has to
  change a proxy.
- **Archived records:** **Shared with me** leaves them out like the other lists. The filter **Archived** has the same three choices for documents and files. An archived
  file stays on its documents, with a badge. Approvals go on while a record is archived.
- **The upgrade ends all approvals and open requests,** because an approval allows more now: it goes on while a record is archived.

<a name="plugins"></a>

**"Source" becomes "plugin" on all levels.** The same thing was called source in the code and connector in the console. In the code, the part that talks to one
kind of system is a **plugin crate**, such as `myctx-plugin-imap`. Everywhere else, a plugin is what a person connected. The rename needs no extra steps: the
administrator installs the new version and runs `myctx db migrate`, as always.

- **Configuration and commands:** `[sources]`, `max_sources_per_user`, `sync-sources` and `upsert-source` still work and mean the new names. The changelog says
  what can be renamed or removed.
- **On without a setting:** plugins are on as soon as the database has its [encryption key](../operations/secrets.md#turn-on-encryption). `enabled = false`
  turns them off.
- **Mailboxes and Paperless** stay connected, with their logins. Automatic sync goes on.
- **Assistants:** "Use plugins" starts off for all of them, also for those that could use mail before. An app that cannot be identified cannot use plugins any more.
- **The scopes `sources:read` and `sources:write` are gone.** In a token they give no rights. A token with old scopes and no other myctx scope is refused, and
  does not get `default_scopes` instead. In `scopes_supported` and `required_scopes` they stay valid, but only as names, like `openid`. In `default_scopes` they
  are ignored. They can stay at the sign-in provider, because some apps may still ask for them.

<details>
<summary><b>All new names</b></summary>

"Before" is what `main` has. The [changelog](../../CHANGELOG.md) has the names that changed there since v0.2.0.

| MCP before | After |
| --- | --- |
| `search_files` | `search_records` |
| `get_file` | `get_record` |
| `manage_record: move_space` | `manage_record_access: move` |
| `manage_record_access`: `add_member`, `link_circle` | `share` |
| `manage_record_access`: `set_member_role`, `set_circle_access` | `set_role` |
| `manage_record_access`: `remove_member`, `unlink_circle` | `unshare` |
| `manage_circle: set_member_role` | `set_role` |
| `manage_assistant: set_access` | `manage_assistant`, without `action` |
| `manage_assistant`: `list`, `end_approvals`, `list_sign_ins`, `sign_out` | Gone. The addresses in `orient` |
| `manage_assistant`: `list_reads` | Gone. The address in `get_record` |
| `search_sources` | `search_plugin_items` |
| `get_source_document` | `get_plugin_item` |
| `import_source_document` | `import_plugin_items` |
| `manage_source` | `manage_plugin`, without `update` |

New is `delete` in `manage_record`.

| MCP input before | After |
| --- | --- |
| `file_ids`, `target_space`, `access` | `ids`, `space`, `role` |
| `body`, `body_offset`, `max_body_chars` | `text`, `text_offset`, `max_text_chars` |
| `description` of `upload_file` and `create_upload_link` | `text` |
| `id` to share, move, archive, restore or mark | `ids` |
| `offset`, `before_uid` | `cursor` |
| `include_archived` | `archived` |
| `archived: true` of `search_files` | `archived: only` |
| `kind` of `search_files` | `file_type`. `kind` is now `document` or `file` |
| No `kind` and no filter but `space` | Finds files too. For documents only, send `kind: document` |
| `inline_image` | `file_as: image` |
| `source_id`, `folder`, `uid`, `uidvalidity`, `paperless_document_id`, `external_key` of a mail, `thread_messages` | `item` or `items` |
| `source_id` where the plugin itself is meant | `plugin_id` |
| `save_attachments` | `save_files` |
| `auto_co_own` | `joint_ownership` |
| `co_owners` and `circles` of `save_record` | Gone. Use `share` |
| `sources_console_url` in `orient` | `console_pages` |
| `include_overdue`, `recent_limit`, `expiring_days`, `tag_limit` | Gone |
| `expected_revision` to archive, restore or move | Gone |
| No `access` in `link_circle`, which meant `write` | `role` is required |

| Web API before | After |
| --- | --- |
| Four lists: search, documents, records shared with somebody, files | One |
| A record, an earlier version, the text of a file | One |
| Separate addresses for one record, for several, and with attached files | One for each action |
| The address for files that are not shared | `files_left_out` in the answer |
| `confirm_share_sensitive` | `seen` |
| Nine addresses to preview, import and hide mail and Paperless documents | Four |
| Two searches in mail and Paperless | One |
| `DELETE /api/agents/{agent}/denials/{record}`, for one record | `DELETE /api/agents/{agent}/denials`, for all of them |
| Sessions, linked sign-ins and events | Gone. `GET /api/auth` has them already |

| "Source" before | After |
| --- | --- |
| Console: Connectors, Sources, `/?tab=sources` | Plugins, `/?tab=plugins` |
| Web API: `/api/sources`, `/api/draft/{tok}` | `/api/plugins` |
| Configuration: `[sources]`, `max_sources_per_user` | `[plugins]`, `max_plugins_per_user` |
| Commands: `sync-sources`, `upsert-source` | `sync-plugins`, `upsert-plugin` |
| Database: `ingest.sources`, `source_id`, `context.source_name`, `context.source_kind` | `ingest.plugins`, `plugin_id`, `context.plugin_name`, `context.plugin_kind` |
| Code: `myctx-sources`, `SourceKind` and the like | `myctx-plugins`, `PluginKind` and the like |

These keep their names:

- The labels in the encryption of old logins, and the name of the old key for them. With other labels, logins in old backups could not be opened any more.
- Import keys such as `email:<ID>:...`, applied migrations, and old entries in the logs and the changelog.
- The lines "Source" and "Source-ID" in imported documents. They get no new name, because
  [decision 0021](0021-crate-layering.md#28-the-text-belongs-to-the-person) moves such data out of the text.

</details>

<a name="limitations"></a>

## 8. Limits

**What nobody can take back**

- What a person or an assistant read. What an assistant gets goes to the service that runs it.
- The old prefix of a record and old search aliases. They are not kept. The same goes for changes of a file from before this is built, except for the name and
  description that it had at each upload.
- The search aliases and the text from Paperless of a record that was made sensitive, and approvals that ended.
- The history of a person who lost access. If they get it back, they do not see the earlier versions any more.

**What the rules do not prevent**

- An assistant that read something sensitive, or a mail, can write it into another record that more people can open. The server cannot see that it is a copy. A
  mail can also contain text that tricks the assistant into that.
- With an approval to edit, it can bring back an earlier text, for example one with an old password. Everybody who can open the record can then read it. To
  prevent that, delete the earlier version.
- Search aliases stay when the text changes. So a word that was taken out of the text can still find the record.
- An assistant that was tricked can share something ordinary with a person who has an account on the server, archive records, take away access, or make many records
  sensitive. The person can change most of that back, but gets no message. They have to open [the list](#actions-list).
- It can also send the person a link. The page shows what would really happen, but cannot know whether the person wanted it. A link can also lead to a copy of
  the console: check the address before you sign in or enter a password. Open requests are in the console too (A2).
- Over MCP only the calls that need `expected_revision` notice that a record changed since the assistant read it. Sharing and moving do not.
- When a record becomes ordinary, assistants can share it without asking, and the assistants of everybody who has access can read it, if their level allows
  reading, with the earlier versions that this person can see.
- Whoever has an open console session can allow a request, as they can make the same change there. That includes an assistant that controls the browser of the
  person.

**What can be a nuisance**

- An assistant cannot withdraw a request or end its own approval, and lowers its own level only with a click. If the person denies a mistaken one, they have to let it ask again (A7), or make the change themselves.
- Without the `request_id`, or after a day, the assistant has to look at the record to learn what happened.
- Apps that cannot be identified share their requests and denials.
- A link opens a page, but not always at the one plugin or entry that it is about.

**Left out for now, not on purpose:** the console cannot write a new document, or change the `external_key` of one.

<a name="alternatives"></a>

## 9. Alternatives

**Who confirms**

- **Ask for more.** In a [test with 1,053 paid testers](https://claude.com/blog/auto-mode-default-in-claude-code), people stopped about 17% of the dangerous
  commands early in a session, and about 5% after 50 or more questions. That was about programming, but a question that comes often is read less here too.
- **Ask before something ordinary is shared with somebody new.** It would probably be the most frequent question, and only people with an account on the server
  can get the record. If the list shows wrong shares, a setting for each assistant is the next step.
- **Refuse what only the person may decide.** The assistant would say that it cannot do it, and the person would have to find the page and start again.
- **Let an assistant delete without a click, because the trash keeps it.** Nobody may notice before the days are over, and the others lose the record at once.
- **One click to delete for good.** Nothing brings that back, so the person does it in the trash, where they see what is there. The same goes for a plugin: its
  login and the list of hidden items are gone, and a mailbox that is connected again can import the same mails twice.
- **One click to change, rename or forget another assistant.** The assistant that asks does not know the limits of the other one, and with another name it could
  look like one that the person trusts. The page shows all of it.
- **A click before a new sensitive document is written into a circle.** The assistant could write the same text as an ordinary one without a click, so this
  would only punish marking it.
- **A click before something is made sensitive, because search aliases and scan text are lost.** Until the person answers, assistants could go on reading it.
- **A tool that returns the link to a page.** It would open the page at the right entry, but be one more tool to learn. The assistant has to pick the page from a
  list either way.
- **A click only when the server finds that somebody new can open something, or that a record cannot come back.** That needs a comparison of dates, roles and all
  other ways to a record. Nobody could predict the question.
- **A click to share only if the others cannot open it yet.** The owners of a circle can add people later.
- **One level for documents and one for files.** They are the same kind of thing, and a passport can be either. What matters is if it is sensitive.
- **Let an assistant lower its own rights without a click.** It would need a rule for what is lower, for a case that is rare.
- **A denial that counts only for the same request.** The assistant could ask for almost the same thing again at once.
- **Give the assistant the right for some minutes, or let an approval to edit cover sharing.** It could use it for something else than what the person saw.
- **Let the assistant learn the result by the same call, without an ID.** The server could not tell a question about the result from a new instruction.
- **Let the app of the person open the page itself.** MCP has this as URL mode elicitation, but not every client supports it, so the link has to work anyway. It
  can be added later.
- **Ask for a new sign-in before lasting changes.** Whoever has the open session can make the same changes in the console without one.
- **Describe the effects without trying the change.** Triggers add owners, move records and end approvals. A second description of that would become wrong.

**Archived records**

- **Leave them out of what somebody else can open.** The page would then hide that this person can still open them.
- **Let approvals rest, or end, when a record is archived.** Then nobody could let an assistant read an old policy without putting it back into all lists, and
  an approval that starts again needs a question of its own. The person can end an approval at any time (A5).
- **Hide an archived file from people who got access later.** Documents never had this rule. It made restoring a question, because only then the file opened for them.
- **Free the `external_key` when a document is archived.** An assistant that writes a journal would start a second one without a word.
- **A status `deleted` for mail.** An assistant would learn what the person deleted, and after the last day in the trash the mail would look new again.

**Documents and files**

- **Versions only for new contents of a file.** Then nobody can undo a wrong name, description or date, also not after an assistant changed them.
- **Leave files out of a list without `kind`, because there are many.** The same search would find files as soon as somebody adds a tag. Whoever wants only
  documents says so.

**The API**

- **Keep two APIs and only align the names.** Each change would still be written, checked and tested twice.
- **A new web address for each action, with the name of the MCP action.** Only the console uses them, so nobody would notice, and every one of them would have to change.
- **One tool for all changes of a record.** Then a client that always allows archiving also always allows sharing. For the same reason `move` is in
  `manage_record_access`: it can show an ordinary record to more people without a click.
- **One `share` that sets exactly this role.** Sharing 12 notes for reading would take away the right to write where somebody had it.
- **`expected_revision` for every change.** An assistant would have to load each record before it archives it.
- **Effects as data instead of sentences.** That is needed when the console gets translated, and can be added beside the sentences then.
- **A public web API with versions, tokens and an OpenAPI description.** It would be a second interface to keep stable. The code does not have to rule it out
  for later.

**Plugins**

- **Keep the word source, or use plugin only in the console.** People, assistants and contributors would have several words for one thing. "Source" also does
  not fit a later kind that holds no documents, such as a password manager.
- **`search_plugins` as the name of the tool.** It sounds like a search for plugins to install.
- **Own scopes, such as `plugins:read`.** Each administrator would have to add them at the sign-in provider and in the configuration, and each person would have
  to connect the assistants again. A switch does the same with one click.
- **A click to sync a mailbox without automatic sync.** The person chose that not everything is imported. An assistant that needs more can import single items, or
  give the person the page to turn automatic sync on (M6).
- **"Use plugins" on from the start, or a question when a mailbox is connected.** Every new assistant could read login codes without a question. A question
  while connecting does not cover assistants that come later.
- **One switch for mail and password managers.** Everybody who turned it on for mail would have shown all their logins with it.
- **An approval for some time instead of a click for each secret.** One click would open many logins, and the person would no longer know which.

<a name="replaced"></a>

## 10. Consequences

- The access rules stay in PostgreSQL.
- **One type describes a change.** MCP, the web API and a stored request read the same one, and one function makes the change, decides if somebody has to
  confirm it, and returns the description.
- **[The list of actions](../actions.md) stays the list of what works and who confirms it**, and [permissions](../permissions.md) has the roles and scopes. The
  code owns the routes and inputs. A new tool action needs a row in the list, and a test fails if one is missing. It cannot check if the row is right. This
  decision does not change for later actions.
- The [rules for contributors](../../AGENTS.md#mcp-tools) change when this is built. `expected_revision` is required over MCP only to save, to replace a file and
  to go back to a version. `seen` replaces `confirm_share_sensitive`. An assistant can ask to delete.
- It replaces these parts of [decision 0019](0019-standalone-files.md):
  - Only the console deletes.
  - An assistant needs a click to restore something sensitive, to go back to an earlier version of it, and to raise a role in a circle that holds it.
  - An archived file stays hidden from people who got access later.
  - Documents and files have separate levels.
  - Only new contents make a version of a file, and going back brings back only the contents.
  - A file does not count as a document in the quota.
  - A new version of a file loses the text that was read from it.
  - A list without a filter has only documents.
- [3.3](#archived-and-deleted) says where archived records appear. It replaces that approvals rest and that nobody can give a new one while a record is
  archived, and that a restore from the trash always puts it in use. In [decision 0008](0008-document-keys.md) it replaces that a save with the key of a
  document that is archived or moved away makes a new one.

<a name="words"></a>

## 11. Words

| Word | Meaning |
| --- | --- |
| **Record** | A document or a file |
| **Role** | `read`, `write` (also change it) or `owner` (also share, move, archive and delete it) |
| **Circle** | A group of people that records are shared with. Its members have a role too |
| **Joint ownership** | A setting of a circle: its owners also become owners of what is newly shared with it for writing |
| **Step down** | An owner takes a lower role |
| **Space** | Where a record is kept: with one person, or in a circle |
| **Prefix** | A folder inside a space, such as `Travel/2026` |
| **Search aliases** | More words that a record is found by, such as translations |
| **`external_key`** | A name that an assistant gives a document, to find it again. Each person has their own keys in each space ([decision 0008](0008-document-keys.md)) |
| **Version** | An older or the current state of a record: its title, text, tags and dates, and the contents of a file |
| **Revision** | A number that goes up with each change of a record |
| **Level** | What the person lets one assistant do with ordinary documents and files: find, read or edit. A new assistant starts with edit |
| **Selection** | The person can limit an assistant to some records and circles |
| **Scope** | What the sign-in of the assistant allows, such as `context:write` |
| **App that cannot be identified** | A program whose sign-in does not say which one it is. All of them count as one assistant |
