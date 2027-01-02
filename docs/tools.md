# Assistant tools

Every tool that myctx gives to assistants over MCP: what it takes, what it returns and what it needs. For how to connect an assistant, see [Connect my agent](connect-assistant.md).

- **Built:** it works as described.
- **Changes:** it works, but its name, arguments or description will change.
- **Planned:** it does not exist yet. [Decision 0023](decisions/0023-tools-for-assistants.md) says why.

[Overview](#overview) | [Start](#start) | [Find](#find) | [Open](#open) | [Change what is in myctx](#change-records) | [Change a mailbox](#change-a-mailbox) | [Connected accounts](#connected-accounts) | [Share and ask](#share-and-ask) | [Later](#later)

<a name="overview"></a>

## 1. Overview

| To | Tools |
| --- | --- |
| Start | `orient` |
| Find | `search`, `search_passwords` |
| Open | `get_record`, `get_connected_item`, `get_password` |
| Change what is in myctx | `save_record`, `manage_record`, `manage_record_links`, `upload_file` |
| Change a mailbox | `manage_mail`, `save_mail_draft` |
| Work with connected accounts | `import_connected_items`, `save_connected_file`, `manage_connected_file`, `manage_connected_account` |
| Share and ask | `manage_record_access`, `manage_circle`, `create_approval_link`, `manage_assistant` |

The lines about rights are short. [Permissions](permissions.md#63-what-each-tool-needs) has the details, and [the list of actions](actions.md) says who confirms what. A write scope always needs its read scope too.
The `reason` is saved with the change.
For connected accounts, the person [sets each one](permissions.md#use-connected-accounts) to **Allow**, **Ask** or **Deny**. A tool uses only those that are set to Allow for the assistant.

<a name="start"></a>

## 2. Start

### `orient`

**Built.** The first call. It lists the spaces, circles, prefixes, tags, recent records and all connected accounts with their setting in `access`. An assistant with a selection and an app that cannot be identified get no accounts. `search_in` says which places of `search` this
person has, with the names of the accounts, and if they are fast or slow. Without a mailbox there is no `mail` in it.

| Argument | Needed | Type or values | Details |
| --- | --- | --- | --- |
| `space` | - | text | Only tags, prefixes and records of this space. |

**Rights:** `context:read`. With only `vault:read` it returns just the level of the assistant and the pages of the console.

<a name="find"></a>

## 3. Find

### `search`

**Built.** Finds documents, files and mail.

| `in` | Where | Speed |
| --- | --- | --- |
| `myctx`, also if left out | Documents and files in myctx | Fast |
| `connected_files` | Document servers, such as Paperless | Slow |
| `mail` | Mailboxes, such as Gmail | Slow |

The slow ones are asked live, and only if the assistant names them. The same search can give the same answer again for a short time. With `account_id` myctx always asks again. All places get the same `query`, but `"phrase"`, `OR` and `-exclude` are for `myctx`. A mail server
looks for the words as they are, and Paperless has rules of its own.

| Argument | Needed | Type or values | Details |
| --- | --- | --- | --- |
| `query` | - | text | Without it, the newest. In a connected account, up to 500 characters after trimming spaces. |
| `in` | - | list of `myctx`, `connected_files`, `mail` | Default `myctx`. |
| `account_id` | - | text | Only this account. Leave out `in`. |
| `cursor` | - | text | `next_cursor` of one group, with the same inputs. Continues only that group. |
| `limit` | - | number | For `myctx` and for each account, 1..=30 (default 10). |
| `from` | - | text | Only `mail`. The same limit as `query`. |
| `since` | - | text | Only `mail`. `YYYY-MM-DD`, inclusive. |
| `before` | - | text | Only `mail`. `YYYY-MM-DD`, exclusive. |
| `folder` | - | text | Only `mail`. |
| `status` | - | `all`, `new`, `imported`, `archived`, `dismissed` | Only `mail` and `connected_files`. About the copy in myctx: `archived` is not the archive of the mailbox. |
| `kind` | - | `document`, `file` | Default both. |
| `space` | - | text | The personal space or a circle. |
| `prefix` | - | text | This prefix and below. |
| `tags` | - | list of texts | All of them. |
| `archived` | - | `exclude`, `include`, `only` | Default `exclude`. With `shared_with` for somebody else, `include`. |
| `expiring_within_days` | - | number | 1..=3650. Also what has ended, except travel. |
| `file_type` | - | `pdf`, `image`, `text`, `other` | Leaves out files that need approval. |
| `document_id` | - | text | Files on this document. |
| `attached` | - | yes or no | Files on any document (true) or on none that you can find. |
| `shared_with` | - | text | Person or circle: what they can open. Your own name: what others share with you. Only in `myctx`, with `limit`, `cursor`, `archived`. |

The arguments from `kind` on are only for `myctx`. A filter limits only the places that have it, and the groups of the others name it in `ignored`. A call is refused if none of the places in `in` has it, and `shared_with` is refused with any other place than `myctx`.

**Rights:** for `myctx`, `context:read` or `vault:read`. With only `vault:read` it finds only files, and refuses the filters about documents and sharing. For the others, `context:read` and
the account set to [Allow](permissions.md#use-connected-accounts).

**The answer:**

- `groups`: one for `myctx` and one for each account, with `in`, `account_id`, `account_name`, `state`, `hits`, `next_cursor` and `ignored`. Results of different places are never mixed, because their
  order cannot be compared. The group of `myctx` also says if a narrower search is needed.
- `state`: `ok`, `timed_out`, `failed` or `not_allowed`. The other groups still have their hits. An account that is turned off, or removed during the search, is `failed`. `error` says why, and with `not_allowed` if the assistant can ask with `manage_assistant`.
- An assistant that may see no accounts gets no such groups. If it names a slow place or an `account_id`, the call is refused with the same text, whether the person has accounts or not.
- `folder`: the folder of a mailbox that was searched. Without the argument `folder` this is the first one that the person chose for the account.
- A group can have no hits and still a `next_cursor`. Then there is more to search.
- A hit has what opens it: `id` for `get_record`, or `item` for `get_connected_item`.
- `not_searched`: the slow places that this person has, that the assistant may see and that were left out, with the names of their accounts. So an assistant can say "it may be in Gmail" and look there.
- `not_connected`: places from `in` where the person has no account.

**Limits:** the slow places together may take two thirds of the time for the whole call. What is late is `timed_out`, and the others still answer. myctx asks four accounts at once, so only if
four are late, others can be too. An answer has up to 60 hits. With many accounts each
gives fewer, but at least one, so with very many it can be more. If the search in `myctx` fails, the whole call fails.
If a record is in the trash of myctx, its mail or document is not shown, and one deleted mail hides its whole conversation. Repeating a search is safe, because it changes nothing.

### `search_passwords`

**Built.** Finds entries in password managers. Give `query`, `kind` or both. For a credit card, use `kind: "card"` even if the card has another name.
It returns the first 30 matches and the total, without secrets. It stays separate from `search` so that allowing `search` alone cannot list logins.

| Argument | Needed | Type or values | Details |
| --- | --- | --- | --- |
| `query` | - | text | All words must match the name, website, username, folder or collection. |
| `kind` | - | `login`, `note`, `card`, `identity` | Only entries of this kind. |

**Rights:** `context:read`, and the account set to [Allow](permissions.md#use-connected-accounts). It names the others in `not_searched`.

<a name="open"></a>

## 4. Open

### `get_record`

**Built.** Opens a document or file in myctx.

| Argument | Needed | Type or values | Details |
| --- | --- | --- | --- |
| `external_key` | - | text | The own key of a document in its `space`. |
| `file_as` | - | `image`, `download` | `image`: see a JPEG, PNG, GIF or WebP file. `download`: get links to a file. |
| `id` | - | text | Pass `id`, or `space` + `external_key`. |
| `include_versions` | - | yes or no | Also list the earlier versions. |
| `max_text_chars` | - | number | 200..=40000 (default 12000). |
| `space` | - | text | The personal space or a circle. |
| `text_of` | - | `contents`, `description` | Of a file. Without it, the contents if there is a text, else the description. For a scan, only the current version has the text of its contents. |
| `text_offset` | - | number | Where to go on: `next_text_offset` of the last answer. |
| `version` | - | number | Read this earlier version. |

**Rights:** `context:read` for a document, `vault:read` for what is in a file. What is sensitive needs an approval.

### `get_connected_item`

**Built.** Opens a mail, the whole thread of a mail, or a document of Paperless.

| Argument | Needed | Type or values | Details |
| --- | --- | --- | --- |
| `item` | Yes | text | From a search. |
| `max_text_chars` | - | number | 100..=40000 in all (default 8000, for a thread 40000). |
| `thread` | - | yes or no | Only for a mail: its whole thread. |

**Rights:** `context:read`, and the account set to [Allow](permissions.md#use-connected-accounts). If the item, or a mail of the thread, is saved in myctx as something sensitive, it needs an approval.

**The answer with `thread`:**

- `messages`: the mails with their text, the oldest first. Each has `item`, `from`, `to`, `subject`, `date`, `folder`, `text`, `text_truncated`, `attachments` and `import_status`. If the texts are too long together, short ones stay whole and long ones are cut.
- `without_text`: `item`, `from`, `subject` and `date` of the mails without a text here, because they are not among the newest, too big, alone or together, or came too late. The assistant can try to open them one by one.
- `complete`: `false` if a text is missing, or if a mail of the folders below can be missing, for example because the mail server refused one or marks none for sent mails. A mail in any other folder is missing without a word.

**Where it looks:** in the folder of the mail, the inbox, the folders that the mail server marks for sent mails and as the archive, and the folders in the settings of the account. In Gmail it looks in the folder with all mails, if Gmail shows it to myctx, for the thread as Gmail sees it and for the IDs. Nobody has tried yet if Gmail finds all of these IDs, so a mail that Gmail puts into another thread can be missing without a word. It does not look in what the mail server marks as trash, spam or drafts.

**Limits with `thread`:** up to 100 mails, with the text of the `item` and the newest others, 25 in all. It may take two thirds of the time for the whole call, and then returns what it has. It fails if it has not found the `item` itself by then. Mails belong together by the IDs in their headers, and the same subject alone is not enough. Mails with the same ID, date, sender and subject count as one. Reading does not mark a mail as read.

If a mail of the answer is in the trash of myctx, the whole thread is not found. myctx checks this, and what is sensitive, for all these mails before it returns any of them. It cannot check a mail that has no ID and whose text is missing here, so it leaves that one out, and `complete` is `false`. If this is the `item` itself, the call fails.

### `get_password`

**Built.** Gets one secret of an item that `search_passwords` found, once. The first call returns `approval_url` and `request_id`. After the click and the phone, the same call with `request_id` returns the secret.
A credit card has several secrets, and each needs this. If the password manager wants the master password again for an item, the assistant never gets its secrets.

| Argument | Needed | Type or values | Details |
| --- | --- | --- | --- |
| `account_id` | Yes | text | From `search_passwords`. |
| `item_id` | Yes | text | From `search_passwords`. |
| `key` | Yes | text | Of one of its `secrets`. |
| `reason` | Yes | text | Why, shown to the person. |
| `request_id` | - | text | After the person allowed it. |

**Rights:** `context:read`, the account set to [Allow](permissions.md#use-connected-accounts), and for each secret a click of the person and their phone.

<a name="change-records"></a>

## 5. Change what is in myctx

### `save_record`

**Built.** Creates a document, or changes a document or file.

| Argument | Needed | Type or values | Details |
| --- | --- | --- | --- |
| `reason` | Yes | text | Why. |
| `clear_fields` | - | list of `starts_on`, `ends_on`, `external_key`, `prefix` | Update only. |
| `edits` | - | list of `old_text` and `new_text` | With `id` and `expected_revision`, instead of `text`. Each `old_text` must occur exactly once in the current text. An empty `new_text` deletes it. |
| `ends_on` | - | text | As `starts_on`, such as when a passport expires. |
| `expected_revision` | - | number | Needed with `id`: the revision that was read. If somebody changed the record since, the call is refused. |
| `external_key` | - | text | Your upsert slug, while it is in `space`. |
| `id` | - | text | Document or file to update. |
| `prefix` | - | text | Like `Travel/2026`. Reuse one from `orient`. |
| `search_aliases` | - | list of texts | Synonyms, translations, name variants. No secrets. Replaces all. Without it, they stay. Changing only these adds no version and no entry in the history. |
| `sensitive` | - | yes or no | Create only: encrypt the text. Later reads need approval. |
| `space` | - | text | Create only (default personal). |
| `starts_on` | - | text | `YYYY-MM-DD` or RFC 3339. |
| `tags` | - | list of texts | Lowercase. |
| `text` | - | text | Replaces all Markdown. For a file, its description or what it says. |
| `title` | - | text | Title or file name. Needed without `id`. |

To change parts of a text, read it with `get_record` first. For a file, read `text_of: "description"`. The file itself stays as it is.
Send 1 to 50 edits. For example, `"edits": [{"old_text": "Tea 2", "new_text": "Tea 4"}, {"old_text": "Milk 3", "new_text": ""}]` changes the price of tea and removes the milk entry.

All pieces refer to the text before the save. They cannot overlap. Copy the spaces, case, punctuation and line breaks.
The server also recognizes special spaces as spaces, separate accents as part of a letter, and pieces copied without soft hyphens or zero-width spaces.
A missing or ambiguous piece gives `INVALID_INPUT`. Send a longer piece if it occurs twice. On `VERSION_CONFLICT`, read the record again.
As in every save, invisible characters without a use are taken out of the whole text.
Those with a use stay next to a replaced piece, such as a word break in Thai.
A change makes one version. A refusal saves none of the changes, including other fields. An approved read [still counts](permissions.md#audit-logs).

**Rights:** `context:write`. For a file, `vault:write` is enough.

### `manage_record`

**Built.** Archives, restores, deletes or marks records in myctx.

| Argument | Needed | Type or values | Details |
| --- | --- | --- | --- |
| `action` | Yes | `archive`, `restore`, `restore_version`, `mark_sensitive`, `mark_ordinary`, `delete` | What to do with all `ids`. |
| `reason` | Yes | text | Why. |
| `expected_revision` | - | number | Only for `restore_version`, and needed there. |
| `id` | - | text | `restore_version` only, with `expected_revision` and `version`. |
| `ids` | - | list of texts | All or none, 1..=100. Not for `restore_version`. |
| `request_id` | - | text | Only get the result. |
| `version` | - | number | With `delete`, only this earlier version of one record goes. With `restore_version`, the one to bring back. |

**Rights:** `context:write` for documents, `vault:write` for files. Deleting, and making something ordinary, need a click.

### `manage_record_links`

**Built.** Links two documents, or attaches a file.

| Argument | Needed | Type or values | Details |
| --- | --- | --- | --- |
| `action` | Yes | `link`, `unlink` | - |
| `from_id` | Yes | text | The record that the link starts from. For an attachment, the document. |
| `reason` | Yes | text | Why. |
| `relation` | Yes | text | `attachment` (from a document to a file), `part_of`, `evidence_for`, `supersedes`, `related_to`. |
| `to_id` | Yes | text | The record that it leads to. For an attachment, the file. |
| `note` | - | text | Readable by all who see the link. |

**Rights:** `context:write`. For a file also `vault:write`.

### `upload_file`

**Built.** Stores a file or adds a version. There are two ways to send it.

- **A small file.** Send `filename` and exactly one of `content_text` and `content_base64`. The answer gives the file ID and revision, and the version if you can read it. If the file is too large, ask for a link.
- **A link.** Leave out `filename`, `mime_type`, `content_text` and `content_base64`. The person can open `upload_url` on a phone, or a program can PUT the file to `raw_upload_url`.
  The answer says when the link expires (`expires_at`) and how large the file can be (`max_bytes`). The file is saved only when someone uploads it. Find it with `search`.

Empty contents are refused. For a link, omit all four fields. Sending null does not ask for a link. Each request for a link makes a new one. Repeating a direct upload can make another file.
Tell the person who `cannot_see` the file.

| Argument | Needed | Type or values | Details |
| --- | --- | --- | --- |
| `reason` | Yes | text | Why. |
| `content_base64` | - | text | The file, or `content_text`. |
| `content_text` | - | text | UTF-8 text (or `content_base64`). |
| `document_id` | - | text | Attach to it. Sensitive if it is. |
| `ends_on` | - | text | As `starts_on`, such as when a passport expires. |
| `expected_revision` | - | number | The revision that was read. If somebody changed the record since, the call is refused. |
| `filename` | - | text | Required with contents. Include the ending. |
| `mime_type` | - | text | Only with contents, such as `application/pdf`. |
| `prefix` | - | text | Like `Travel/2026`. |
| `replace_file_id` | - | text | Add a version (needs `expected_revision`). The file keeps its place, title, tags and all other details, so leave them out. Change them with `save_record`. |
| `search_aliases` | - | list of texts | Other words to find it by. No secrets. |
| `sensitive` | - | yes or no | New file only. Later reads need approval. |
| `space` | - | text | The personal space or a circle. |
| `starts_on` | - | text | `YYYY-MM-DD` or RFC 3339. |
| `tags` | - | list of texts | Tags to set. |
| `text` | - | text | The description. For a PDF or scan, what it says, so that a search finds it. |
| `title` | - | text | Without it, `filename`. |

**Rights:** `vault:write`. For a file on a document also `context:write`.

<a name="change-a-mailbox"></a>

## 6. Change a mailbox

### `manage_mail`

**Built.** Changes mails in the mailbox itself, and not their copies in myctx. Nothing is deleted for good: `delete` moves to the trash of the mailbox.

| Argument | Needed | Type or values | Details |
| --- | --- | --- | --- |
| `action` | Yes | `archive`, `unarchive`, `delete` | `archive` moves to the archive, `unarchive` back to where it was, or else to the inbox. `delete` asks the person to move them to the trash. |
| `items` | Yes | list of texts | 1..=100, of one account, each only once. |
| `reason` | Yes | text | Why. |
| `request_id` | - | text | Only with `delete`: get the result of a request, and move nothing. |

**Rights:** `context:write`, the level Edit, and the account set to [Allow](permissions.md#use-connected-accounts). For a mailbox from before this tool, the person first opens its page in the console, which explains it. Until then the answer is `ACCOUNT_NOT_ALLOWED`. `delete` also needs a click for each request.

**The answer:** `results`, one for each item in the same order:

- `item`, and `result`: `done`, `failed` or `unknown`. After `unknown`, the assistant looks first and does not repeat the call. With `delete` there is also `kept`, if the person took the mail out of the list.
- `new_item`, if the mail moved and the mail server says where it is now.
- `error`, with the reason.

**`delete` first answers `PERSON_REQUIRED`** with `approval_url`, `request_id` and `ends_at`. The person [sees the list there](sharing.md#mail-trash), can take mails out and clicks **Move to trash**. The same call with
`request_id` then gets the results, until a day after the click. If the person denies it, the answer is `REQUEST_DENIED`, and for a day the assistant cannot ask about any mail of this mailbox.

While the mailbox is moving the chosen mails, the answer is `UNAVAILABLE`. Check later with the same `request_id`. Do not start a new move.

In Gmail a mail can have several labels. Include it only once. The move affects all its labels. myctx refuses Gmail drafts, even under another label, and mails whose draft status Gmail does not report.

If one mail of a `delete` is not found or is in the trash of the mailbox already, nothing asks. If a chosen mail changed or disappeared before the click, nothing moves. The person can leave that mail out and click again. If the trash folder changed, the assistant has to ask again.

If the mail server does not say which folder is the archive, nothing moves, and the answer says why. For `delete` it has to name exactly one trash folder and support the IMAP command `MOVE`. If not, nothing asks. The answer is `CONNECTED_ACCOUNT_FAILED` and has the folder, sender, subject and date of
each mail, so that the person can delete it by hand.

`archive` and `delete` refuse a mail with headers above 1 MB. `archive` also refuses one without an ID if the server does not report where a moved mail is. It also refuses a mail that is in the folder for sent mails, drafts, trash or spam, if the mail server marks these folders. So of a whole thread, the answers of the person stay where they are. In Gmail, only a mail in the inbox can be archived.
`unarchive` moves nothing if it finds several mails with the same ID.

The rules for reading count here and for `save_mail_draft` too: a mail that is in the trash of myctx is not found, and one that is sensitive there needs an approval. If one mail of a call needs it, no mail of the call moves.

### `save_mail_draft`

**Built.** Saves a draft in the mailbox. It sends nothing. Either `account_id` or `reply_to_item` is needed, and not both.

| Argument | Needed | Type or values | Details |
| --- | --- | --- | --- |
| `text` | Yes | text | Plain text. |
| `reason` | Yes | text | Why. |
| `account_id` | - | text | For a new mail. |
| `reply_to_item` | - | text | Or the mail that it answers. |
| `to` | - | list of texts | Only addresses, such as `bob@example.com`, without names. Needed for a new mail. For an answer, the address that the mail names for answers if left out. |
| `cc` | - | list of texts | The same. `to` and `cc` take 50 addresses together. |
| `subject` | - | text | At most 500 characters. For an answer, `Re:` and the subject of the mail if left out. |

**Rights:** the same as for `manage_mail`.

**The answer:** `account_name`, `folder`, `from`, `to`, `cc`, `subject`, `result` and `error`:

- `to` matters most for an answer: a stranger can name any address there, so the assistant tells the person who would get it.
- `from` is the username of the account. It is missing if that is no address, and the mail program then fills it in.
- `result` is `done`, `failed` or `unknown`. After `unknown` the draft can be there, and the person looks into the drafts first. A call that is repeated saves one more draft.

A draft is plain text without attachments. A line break in an address or subject is refused, because it could add a header. So is `=?`, because mail programs would show something else. Hidden characters are refused there and in the text.
If the mail server does not say which folder is for drafts, nothing is saved and the answer says why. An answer has the ID of the other mail and those of its conversation, so that mail programs show it there.

<a name="connected-accounts"></a>

## 7. Work with connected accounts

### `save_connected_file`

**Built.** Uploads one new file to a connected account. For a document it sends the current text as a plain text file, without its attachments. For a file it sends the contents, without its description. A link to a file stored elsewhere has no contents to send.

| Argument | Needed | Type or values | Details |
| --- | --- | --- | --- |
| `id` | Yes | text | The ID of a document or file in myctx. |
| `account_id` | Yes | text | The destination account. |
| `reason` | Yes | text | Why. |

**Rights:** [Changing connected files](permissions.md#connected-files). The upload itself needs no click.

**Answer:** `result` is `done` after the account confirms the new file, `failed` on refusal, or `unknown` if the answer is missing or the account is still working. After `unknown`, check there. Do not repeat the upload.

### `manage_connected_file`

**Built.** Ask the person which files to move to the trash of one connected account. They can choose some or say no. The account decides how long it keeps them. Copies in myctx stay where they are.

| Argument | Needed | Type or values | Details |
| --- | --- | --- | --- |
| `action` | - | `delete` | Required for a new request. |
| `items` | - | list of texts | For a new request, 1 to 100 different `item` values from a search of one account. |
| `reason` | - | text | For a new request, why. |
| `request_id` | - | text | Pass this alone after the person answers. |

**Rights:** [Changing connected files](permissions.md#connected-files). The person must confirm each request.

**Answer:** Give the person the `approval_url` from `PERSON_REQUIRED`. If the account has no confirmed trash, give them the `links` from `CONNECTED_ACCOUNT_FAILED` to check by hand. Nothing moved in either case.

Only the click starts the moves. While they run, `UNAVAILABLE` means to check later with the same `request_id`. After the answer, `request_id` returns `REQUEST_DENIED` or `results` in the original order, each with `item` and `result`. A file can be `kept` (left out), `done`, `failed` or `unknown`. For `unknown`, check in the account. Do not repeat the request.

### `import_connected_items`

**Built.** Copies a mail, a thread or a document of Paperless into myctx, where it is a record like any other.

| Argument | Needed | Type or values | Details |
| --- | --- | --- | --- |
| `items` | Yes | list of texts | One, or the mails of one thread as one document (max 25). |
| `reason` | Yes | text | Why. |
| `attachment_indices` | - | list of numbers | Save only these attachments of one mail, by `index` (up to 64 entries). An empty list saves none. With `save_files: false`, omit the list or send an empty one. |
| `link_note` | - | text | A note on the link to `link_to_id`. |
| `link_relation` | - | text | The kind of that link. |
| `link_to_id` | - | text | Document to link. |
| `prefix` | - | text | Like `Travel/2026`. |
| `save_files` | - | yes or no | Attachments, or the PDF of Paperless. Left out, a mail is saved with all its attachments, and Paperless uses the setting of the account. |
| `space` | - | text | The personal space or a circle. |
| `tags` | - | list of texts | Tags to set. |
| `title` | - | text | Its title in myctx. |

**Rights:** `context:write`, and the account set to [Allow](permissions.md#use-connected-accounts). To save files also `vault:write`.

### `manage_connected_account`

**Built.** Prepares a link where the person connects an account, tests one, or starts the sync of a mailbox that syncs by itself. `dismiss` hides an item from the list of new ones, only in myctx. It and `undismiss` need the level Edit.
`sync` and `test` need `account_id` and take nothing else.

| Argument | Needed | Type or values | Details |
| --- | --- | --- | --- |
| `action` | Yes | `setup_link`, `sync`, `test`, `dismiss`, `undismiss` | See above. |
| `account_id` | - | text | Not for `dismiss` and `undismiss`. With it, `setup_link` takes no other argument. |
| `enabled` | - | yes or no | For the new account of `setup_link`. |
| `host_or_url` | - | text | No secrets. |
| `items` | - | list of texts | To dismiss or undismiss, of one connected account. |
| `kind` | - | `imap`, `paperless` | For `setup_link`. |
| `name` | - | text | For `setup_link`. |
| `reason` | - | text | Only for `dismiss` and `undismiss`. The person sees it in [What assistants did](sharing.md#what-assistants-did). Leave out secrets. |
| `sync_mode` | - | `manual`, `auto` | Default `manual`. `auto` only if the person asks. |
| `username` | - | text | IMAP login, no passwords. |

**Rights:** `context:write`, and the account set to [Allow](permissions.md#use-connected-accounts), but not to connect a new one. To sync also the level Edit, and `vault:write` if the sync saves attachments.

<a name="share-and-ask"></a>

## 8. Share and ask

### `manage_record_access`

**Built.** Shares records, stops sharing them or moves them.

| Argument | Needed | Type or values | Details |
| --- | --- | --- | --- |
| `action` | Yes | `share`, `set_role`, `unshare`, `leave`, `move` | `share` gives at least `role`, `set_role` exactly it. `leave` is for the person. |
| `ids` | Yes | list of texts | All or none, 1..=100. |
| `reason` | Yes | text | Why. |
| `circle` | - | text | Instead of `member`. |
| `member` | - | text | Username, also one not in `known_users`. |
| `request_id` | - | text | Only get the result. |
| `role` | - | `read`, `write`, `owner` | `read` or `write` for a circle. |
| `space` | - | text | Where to `move`. |

**Rights:** `sharing:write`, plus `context:write` for a document or `vault:write` for a file.

### `manage_circle`

**Built.** Creates and changes circles and their members.

| Argument | Needed | Type or values | Details |
| --- | --- | --- | --- |
| `action` | Yes | `create`, `update`, `archive`, `restore`, `add_member`, `set_role`, `remove_member`, `leave` | - |
| `circle` | Yes | text | Its name. |
| `reason` | Yes | text | Why. |
| `description` | - | text | For `create` and `update`. |
| `joint_ownership` | - | yes or no | Owners of the circle also own what is shared with it for writing from then on. |
| `member` | - | text | Username, also one not in `known_users`. |
| `request_id` | - | text | Only get the result. |
| `role` | - | `read`, `write`, `owner` | For `add_member` and `set_role`. |

**Rights:** `context:write` to create one, `sharing:write` to leave one, and for the rest all three write scopes.

### `create_approval_link`

**Built.** Asks the person if the assistant may read or edit records that it cannot open or change now.

| Argument | Needed | Type or values | Details |
| --- | --- | --- | --- |
| `reason` | Yes | text | Why, shown to the person. |
| `edit_ids` | - | list of texts | Records to edit, and not only to read. |
| `read_ids` | - | list of texts | 1..=20 together with `edit_ids`. |

**Rights:** for each record the scopes that reading or editing it needs.

### `manage_assistant`

**Built.** Asks the person to change the limits of this assistant, for more or for less, or to let it use one connected account.

| Argument | Needed | Type or values | Details |
| --- | --- | --- | --- |
| `reason` | Yes | text | Why, shown to the person. |
| `circles` | - | list of texts | Limit the assistant to these circles. |
| `level` | - | `find`, `read`, `edit` | What an assistant may do with a record. Each level includes the one before it. |
| `record_ids` | - | list of texts | Limit it to these records. |
| `request_id` | - | text | Only get the result. |
| `selected_only` | - | yes or no | Only `circles` and `record_ids`. Naming some turns it on. Each of the two lists replaces only itself. |
| `use_account` | - | text | The ID of one account that is set to **Ask**. Goes alone, with `reason`. |

**Rights:** `context:read` or `vault:read`. For `use_account`, `context:read`. The person allows each change.

<a name="later"></a>

## 9. Later tools

These belong to later steps of [decision 0022](decisions/0022-connected-accounts.md#building). The names and arguments are a draft, and nothing is prepared for them.

| Tool | Does | Arguments | Asks |
| --- | --- | --- | --- |
| `send_mail` | Sends a mail | As `save_mail_draft`, and `request_id` | A click, each time |
| `save_password` | Saves a new login | `account_id`, `name`, `website`, `username`, `reason`, `request_id`. How the password gets there is open | A click and the phone, each time |

Google Drive would be one more place for `connected_files`, and 1Password one more list for `search_passwords`. Each needs a decision of its own, because of its sign-in.
