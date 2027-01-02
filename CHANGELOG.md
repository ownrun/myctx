# Changelog

## Unreleased

**Read [Upgrade from v0.2.0](#upgrade-from-v020) before starting the new version.** The database roles and several settings have new names. If your v0.2.0 stack uses `latest`, pin the image until you upgrade. In the standalone stack set `MYCTX_IMAGE=ghcr.io/ownrun/myctx:v0.2.0` in `.env`. In a template that names the image directly, replace `latest` with `v0.2.0`.

- You can encrypt secrets in `config.toml` with a post-quantum age key. See [the settings and commands](docs/decisions/0025-key-from-outside.md#config). `--key-file` names the main key. In `recover-blob` the old `--key-file` for a store generation fails. Use `--gen-file` instead.
- **Stop the old `gc` service or timer before starting the new worker.** The worker cleans up daily as `myctx_runtime`. `gc --daily` is retired. `gc --only trash` requires an explicit runtime URL. To defer daily collection set `clean_up = false` under `[worker]` on every worker.
- **If you use the restic script, pair it after migration and before starting the worker.** Follow [the new procedure](docs/operations/backup-and-restore.md#back-up-the-instance). Maintenance, backups and file moves share one database claim. `myctx db maintenance status` shows unconfirmed deletions. Moves always verify the new copy. Remove `--no-verify` from scripts.
- **The [restic backup script](docs/operations/backup-and-restore.md#back-up-the-instance) now needs `jq`.** Restore and prune only snapshots tagged `myctx-complete`. A failed backup can leave a partial snapshot. Older backups stay outside automatic retention. See [how to select a backup](docs/operations/backup-and-restore.md#restore-a-backup).
- **[Rename the database roles](#upgrade-from-v020) before migrating.** Keep the `context` database and schema. The runtime login must connect directly and may neither inherit nor grant the request role.
- **Replace `DATABASE_URL`, `DATABASE_URL_FILE` and `--database-url`** with [`MYCTX_DATABASE_URL` or `MYCTX_DATABASE_URL_FILE`](docs/server-installation.md#database-connections). Set just one for each owner command. Services default to `server.db_url`. Keep that address in store settings so myctx can check the destination before using an override. Bootstrap keeps its own password settings.
- **From a version before v0.2.0, upgrade to v0.2.0 first, then to this version.** `myctx db migrate` and the setup job refuse an older database and change nothing. See [how to go through v0.2.0](docs/operations/secrets.md#secret-fields).

  **An older backup goes through v0.2.0 too, with its two old keys.** So do not delete `MYCTX_SECRETS_KEY` and `MYCTX_SOURCES_KEY` while you keep a backup from before v0.2.0. This version does not read them any more, and `--secrets-key-file` and `--sources-key-file` are gone.
- **The installer without a checkout now takes the files and the image of the last release.** Before, it took the files of `main`, which can have settings that the image does not know. It writes the image into `.env` as `MYCTX_IMAGE`, so the stack upgrades only when you change that. Stacks that you have already stay as they are.
- **Two changes that wait for each other no longer give an internal error.** PostgreSQL then stops one of them. The answer is now to try again, with the code `lock_timeout`. Nothing of the stopped change is saved, as before.
- **Some errors have another code now, which says what is wrong.** If your app looks for the old code in one of these cases, look for the new one:
  - Something else is in the way, such as a name that is taken, a mail that moved in its mailbox, or an import that needs a confirmation: `conflict`, before `external_key_conflict`. If an `external_key` is taken, it stays `external_key_conflict`.
  - The server cannot do it now, for example because the database or a file store is down or busy: `unavailable`, before `query_timeout`. If a search takes too long, it stays `query_timeout`.
  - The mail server or another connected system did not do it: `connected_account_failed`, before `query_timeout`.
  - Too many links at once: `too_many_requests`, before `lock_timeout`. The message says when to try again.

  Assistants get the same codes in capital letters.
- **If a sync that somebody asked for fails, the answer now says what is wrong.** Before, the API of the console answered with status 502 once the sync had started, and assistants got `INTERNAL_ERROR`. For example, it is now `conflict` if another sync of the account still runs, and `connected_account_failed` if the mail server did not do it. What the mail server answered is in the last error of the account.
- **A search in a connected account takes up to 500 characters in the console too, and 500 for the sender.** Before, the console took 200 for both, and assistants 254 for the sender.
- A filtered Paperless list now looks up tags added during a search. You can also list and open a shared document when you can see only some of its tags. Only the visible tags are shown.
- **The console API rejects a nonempty `attachment_indices` list with `save_files: false`.** Before, it saved the named files. To save those files, omit `save_files` or set it to `true`. To save none, send `save_files: false` without the list or with an empty list. Assistants can now send an empty list with `false` too.
- An error of the API of the console now has a `code` in more cases, such as if something is not found, not valid or in the way, or the server is busy.
- **An assistant now needs Edit to skip items in the feed or show them again.** Find and Read no longer allow either change. To allow it, open the page of the assistant in the console and set its level to Edit. This also lets it edit ordinary records within its access.
- **[Choose which connected files to move to the trash](docs/sharing.md#connected-file-trash).** Each request needs your click. The account decides how long it keeps the files.
- **An assistant can [upload one document or file](docs/tools.md#save_connected_file) to a connected account.** For an existing connection open its page first to see the new rights. The assistant needs permission to read the record, including an approval if it is sensitive.
- **If the server is busy while you open a file, its versions or its links, it says so, and you can try again.** Before, it said that the document or file does not exist. Somebody without access still hears that it does not exist. The download link for programs works the same way.
- **Rust callers of `myctx-transfers`** now use `FileTransfers::find_contents` instead of `download::find_contents`. For the size in the database, use `StoredFile::known_size()` instead of the field `StoredFile::size_bytes`. It returns `Option<u64>` and treats a negative size as unknown. If the size is unknown, `StoredFile::total_size()` asks the store.
- **A new version of a file with a description is now refused.** A new version keeps the description of the file. Before, the API of the console and upload links saved the new version and dropped the description without a word. Now they answer with status 400 and save no version. With a link this counts as a wrong upload, of which it takes five. A blank description is allowed, now also from assistants. This is only for your own scripts, because our pages never sent one with a text in it.
- The page of an upload link no longer names a tool for assistants if the person has to allow the upload first. Over MCP, assistants still hear which tool to use.
- **A connection that breaks no longer uses up an upload link.** Before, the link stopped after five of them, for example on a phone with bad reception. Now only an upload that is wrong counts, such as a file that is too large.
- **An upload through a link now has as much time as one in the console.** That is at least 6 minutes. Before, it ended after `file_request_timeout`, which is 2 minutes by default. The parts of a large upload had this time already. All uploads through links together now use at most half of `files.max_concurrent_transfers`, so slow ones do not stop downloads. Only with a limit of 1 they still can.
- If the form of an upload link is broken, or the link cannot be checked, a person now sees a page. Before, it was plain text or JSON.
- For a file sent in one request through an upload link, the server now checks the destination and remaining quota before waiting for a shared transfer slot. The limit on simultaneous link requests still applies.
- **An upload through a link goes on if the database does not answer for a moment.** Before, it could stop, and the link then refused a new try for up to a minute.
- If the sign-in provider sends an empty user name and no name, a new person gets the email address as the display name. Before, the display name stayed empty.
- **If an account is disabled while a request or an upload runs, the code is now `user_disabled`.** Before, it was `space_access_denied`. If your app looks for that code, look for the new one.
- **`db_statement_timeout` and `db_file_statement_timeout` can be at most `24h`.** With a longer time the server does not start now, and says so. Before, PostgreSQL refused more than 24 days, so the server started, but then requests failed: with `db_statement_timeout` every request of a person, with `db_file_statement_timeout` uploads and the reading of files. If you want no limit, set `0s`.
- If you write a table of settings as a list in `config.toml`, remove any extra entries. For example, `server.origins` takes only the base and the list of additional origins. The server now points to the first extra entry instead of ignoring it.
- **For Rust callers, `myctx_config::parse_config_duration` is now private.** Read settings through `Config::load_from_env` or `Config::from_toml_and_secrets`, which also check each duration against its limits. For a duration outside the settings, use `jiff::Span` with fixed 24-hour days and reject negative spans.
- **The server and `myctx doctor` now report an excessively large `server.mcp_max_concurrent` or `files.max_concurrent_transfers`.** Before, the server could panic at startup. Lower the count to the limit in the error or remove the setting to use the default.
- **The server no longer starts with a setting that cannot work, and says which one.** Before, it started, but the part with the setting failed. Check your `config.toml` for these:
  - `mcp_max_concurrent = 0`, with which every call of an assistant waited and then failed: write at least 1, or remove the line for 16.
  - `mcp_request_timeout` or `file_request_timeout` of `0s`, with which a call of an assistant or a download could time out almost at once: write the time that you want to allow. There is no value for "no limit".
  - `upload_ttl` below `1s`, with which making an upload link failed: write at least `1s`.
  - `max_capabilities = 0`, with which nobody could get a new link to a file: write at least 1, or remove the line for 10000. File links cannot be turned off this way.
  - `public_base_url` with a login, a `?` or a `#`, with which the links and the address for assistants were wrong: write only the address, such as `https://ctx.example.com`.
- **The server no longer starts if `public_base_url` has a path,** such as `https://example.com/myctx`. Before, it started, but the console could not work, because it always uses the top of the address. Give myctx a host name of its own, such as `https://ctx.example.com`. A `/` at the end is still fine.
- In `config.toml`, errors about a wrong type or unknown choice give the line and column without quoting the value. Errors about unknown settings and invalid store names point to the key without quoting it. For a generation number of 0, the error gives the minimum of 1 and the entered 0.
- In `quotas.users` and `embeddings.profiles`, two names that differ only in surrounding whitespace now stop startup. Keep one entry for each user or profile.
- Group names in `allowed_groups` and the path in `groups_claim` can now have up to 128 characters. Before, the limit was 128 bytes, so some names with accented letters were refused.
- **The server no longer starts if `config.toml` has groups in `allowed_groups` together with `registration = "anyone"`.** The two say the opposite. Before, everybody could get an account, and the groups had no effect. Write `registration = "group"` to let in only these groups, or remove `allowed_groups`. With `"invite_only"` the groups have no effect either, and the server now warns about it.
- **`registration = "anyone"` is now refused for personal Microsoft accounts too,** if `issuer` has the address with their tenant ID, which starts with `9188040d`. Before, everybody with such an account could get an account on your server. Write `registration = "invite_only"` or `"group"`. Google, Apple and GitHub were already refused.
- **`myctx local-qualify` now refuses a `config.toml` that everybody on the machine can read if it has the keys of an S3 store, and old variables,** as `myctx s3-qualify` and `myctx keys` do. Give the file mode 0640, or remove the variable. Before, it went on.
- **The server refuses an `auth.sessions.absolute_ttl` that puts the end of a session beyond the last date it can represent.** Before, the server started but sign-in could fail. Set a shorter duration, for example `30d`.
- Errors about a repeated sign-in provider ID or issuer, an invalid entry in `allowed_groups` or an invalid sign-in scope in `config.toml` now name the entry in the list without repeating its text. This keeps a secret pasted into the wrong line out of these errors.
- **If a script of yours reads the JSON of `myctx keys rewrap`, change four names in it.** `object_key` is now `location`, `old_etag` is `old_version`, `new_etag` is `new_version`, and `envelope_bytes` is `key_file_bytes`. For a store in S3, `location` is the whole address, such as `s3://bucket/prefix/keys/gen-1.age`, and before it was without the bucket. Our own backup script does not read it.
- **If the port of the server is already in use, `myctx serve --with-worker` no longer starts its background jobs first.** Before, they were cut off at once, and a mailbox could then wait up to six minutes for its next sync.
- **If you stop `myctx serve --with-worker` during a long download, its background jobs now stop at once.** Before, they went on until the download ended. If the server was killed before that, a mailbox could wait up to six minutes for its next sync.
- **`myctx sync-connected-accounts` and `myctx upsert-connected-account` now say why something failed,** for example that the database does not answer. Before, some errors only said that something failed.
- **If a script of yours reads the output of `myctx sync-connected-accounts`, check what it looks for.** The output now has only the results, one line for each account. The log no longer comes in between as JSON. It goes to stderr as plain text and has only warnings and errors. Set `RUST_LOG=info` to see more.
- **A wrong port or `sslmode` in the address of the database stops the server at once.** Before, it tried again until `--wait-for-db-secs` was over.
- **A separate `myctx worker` finds new work within about two seconds.** Before, it took up to 30 seconds until it read a new file or looked at a new connected account. `connectors.poll_tick` has no effect any more, and the server warns about it, so remove it from `config.toml`. The new setting is `poll_interval` in `[worker]`: how often the worker looks, from `1s` to `30s`.
- **`myctx db revert` undoes only the migrations that it showed.** If an upgrade ends while it waits, it now refuses and changes nothing. Before, it undid the new ones too.
- **`myctx ownership transfer-circle` and `transfer-document` now wait while another command changes accounts.** Before, PostgreSQL could stop one of them during a merge or a new user name.
- If you invite, link or transfer something to an account that was merged, `myctx` now says into which one. Before, it said that the account is disabled. `myctx users disable` and `merge` no longer mark invites as revoked that had already expired.
- **If a setting for `myctx gc` is wrong, such as `--store`, or a store cannot be opened, it stops before it deletes anything.** Before, it first emptied the trash. `--only trash` refuses flags for the stored contents, such as `--store`. Before, it ignored them.
- `myctx db status` also shows migrations that this version does not know, for example after you went back to an older one. `myctx db revert --to` refuses an unknown version on an empty database too.
- `myctx embeddings check` no longer needs the database.
- **If the server cannot read the answer of a mail server, no text of a mail gets into its log or the last error of the account any more.** They only say which command failed.
- **If a mail server breaks the connection or gives no usable answer during the sign-in, you are no longer asked to check the login.** The console and assistants now say that the server could not be reached.
- **When a mail server refuses a login during sync, automatic sync stops for that mailbox.** [Change the login in Settings](docs/using.md#import) to resume. You can still ask for a sync. A timeout only delays the next try.
- **"Load more" no longer tries an account again that just refused its login.** Before, each click sent the wrong password again, and some providers lock an account after a few.
- **A text that begins with `@` in a login of a password manager no longer counts as a website,** because it is more likely a password or a name. Assistants see the websites of a login. A list that is already saved keeps such an entry until somebody updates it.
- **In the console, enter one mailbox folder per line.** A comma is now part of a folder name. Before, saving the mailbox could split a folder name at a comma. The console also keeps both `Archive` and `archive`. Only the folder name `INBOX` ignores differences in case. If an earlier save split a name or dropped a folder, open the mailbox under **Settings > Connected accounts**, remove the wrong parts and enter each missing folder on its own line.
- **One slow mailbox no longer holds up the others, and a sync no longer keeps a database connection open.** `myctx sync-connected-accounts` and assistants now stop a sync after five minutes, as the worker did already. What was saved stays, so run it again to go on. If a server or worker is killed during a sync, that mailbox syncs again after about six minutes, and until then "Sync now" says to try again in a few minutes.
- **If older versions kept small files in your database, move them to a file store by hand.** They still open, but are not encrypted there, and no upgrade moves them. [Find and move them](docs/operations/storage.md#move-files-out-of-the-database).
- **If a Compose file or script of your own uses `database/sql/setup.sql`** from a copy of this repository, change the path to `crates/myctx-schema/sql/setup.sql`. Our own Compose file has the new path. `myctx db setup-sql` prints the same file.
- **Database backups now leave out `UNLOGGED` table data** (`--no-unlogged-table-data`), so pending password-manager sign-ins stay out of logical backups as well as the write-ahead log. The tables are restored empty. If you run your own `pg_dump` command, add `--no-unlogged-table-data` as shown in [backup and restore](docs/operations/backup-and-restore.md#back-up-the-instance).
- **`myctx backup-manifest` now also refuses a backup with the main key in it,** for example because its file is in the folder `keys/` of a file store. Otherwise the key would be beside what it opens. The command reads the path from `MYCTX_MAIN_KEY_FILE`, so [set this variable for your backup job too](docs/operations/backup-and-restore.md#back-up-the-instance). **If it is set there already, a backup that worked can stop now:** the path must be absolute and without `.` or `..`, and the user of the backup must be able to reach its folder.
- **Mail, Paperless and password managers work right after the installation, without keys that you make by hand.** The container setups make the main key themselves, in a volume of its own. On a host and on Railway you still make it. Only sensitive records also need a [restore key](docs/operations/secrets.md#keys), and until you have one, the message says so. You can add it at any time: set `MYCTX_RESTORE_RECIPIENT`, run `myctx db migrate` and restart the server. See [the steps](docs/operations/secrets.md#turn-on-encryption).
- An address of a password manager that nobody can look up, such as `https://vault..example.com`, is now refused when you save it. Before, it was saved, and only the connection failed.
- If the address of a password manager is refused, the message now says what is wrong with it, as it does for Paperless. An address with a space in it is refused too.
- **If a setting such as `MYCTX_MAIN_KEY_FILE` names a file that cannot be read, the error no longer shows the value of the setting.** It names the setting, or for the embedding token the profile. If `MYCTX_MAIN_KEY_FILE` is not an absolute path and there is no such file, `myctx db migrate` now refuses. Before, it made the key there.
- **If the settings of a store change during an upload, the person reads that in plain words,** and the log of the server says what changed.
- **If S3 has lost an upload in parts, it no longer counts as open.** Before, it took one of your places for open uploads until it expired.
- **`myctx db key reseal` refuses another restore key if the main key stays the same.** With the old main key, somebody who can write to the database could put the old restore key back. Make a [new main key](docs/operations/secrets.md#replace-the-server-key) too, as the guide already said.
- **If somebody else had one of your keys, you can lock them out now.** `myctx db key replace-data-key` makes a new data key and encrypts all sensitive texts and logins again. Before, a thief with the old one could open every later copy of the database too. See [the steps](docs/operations/secrets.md#leaked-key).
- **If the server cannot save the entry in the log for a sign-in or sign-out, it does not happen, and you can try again.** Before, it went on and only wrote a warning to the log of the server. The console also said "Signed out." if the sign-out itself failed. Now it shows the error, and you stay signed in.
- **If the server cannot reach the database, you stay signed in, and your assistants stay connected.** The server now answers with 503. Before, the console sent you to the sign-in, a sign-out said that it worked, and an app could ask you to connect it again.
- **If the connection to the database breaks while something is saved, the error says that it may have been saved.** Before, it asked you to try again, and a new document could be there twice.
- **`myctx healthcheck` without `--addr` now fails if it cannot read the settings, and says why.** Before, it asked port 8090 on this machine, also if the server listens somewhere else.
- **If `MYCTX_CONFIG` has the settings themselves and not the path of their file, the error no longer shows them.** They can have secrets in them. The error names `MYCTX_CONFIG_TOML`, which takes the settings.
- **If a bucket of S3 is missing, for example because its name in the settings is wrong, the server no longer takes an upload there as cleaned up.** It tries again in each pass and writes a warning to the log. If the bucket is gone for good, run `myctx keys --store STORE drain-uploads --all-gens` before you take the store out of the settings. It ends the uploads, and then reports an error, which is expected here because there is nothing left to clean up.
- **If the console cannot read the answer about who is signed in, it shows an error.** Before, it showed the page for signing in, although you were signed in.
- Some errors say better what is wrong:
  - A description that is too long for an upload is no longer reported as a full storage.
  - A request to the API of the console that is too large gets 413 with the code `payload_too_large`, before 400. A wrong query for the records of an assistant gets our JSON error.
  - Assistants hear the right name of a wrong field in `manage_assistant`, the right action for `sensitive: false` in `save_record`, and what to do if a record changed before `restore_version`.
- **Errors about sharing say the same for documents and files.** An import that attaches a file says if the right for files is missing. An invite that cannot be looked up right now asks you to open it again in a moment.
- **A sign-out also ends the session if your groups have to be checked again.** Before, it only removed the cookie, and had no entry in the log.
- **If the main key is missing, the setup says so and makes no new one** while the database has a key. See [what to do](docs/operations/secrets.md#main-key-is-missing).
- **A file now has the same versions as a document.** Every saved change of its name, description, tags, dates or contents makes a version. Going back to a version brings all of them back, and the console shows what each version changed. A version with the same contents stores, reads and embeds nothing again. See [replace or restore a file](docs/using.md#replace-or-restore-a-file).
- **A new file takes a title, description, tags, dates and search aliases right away**, in the console and in `upload_file`, also with a link. The description can be long and have several lines, as it could when you edited it.
- **Files count in the limits like documents.** `documents` in `[quotas]` counts both, and `content_bytes` also counts the names and descriptions of files. The same contents in several versions of a file count only once in `file_bytes`, so going back to an earlier version needs no more of `file_bytes`. The name and description that are current then count in `content_bytes`. [Check your limits](#upgrade-from-v020) before you upgrade.
- Replacing a file with the same contents and the same type changes nothing, and makes no version.
- **If you take a person or a circle out of semantic search, the worker stops sending a long text at the next request.** Before, up to seven more requests with parts of this text could still go to the encoder. The same happened if you ended this only for files, or moved a file to a space without it.
- **Search now also finds the words in XML and YAML files with a type such as `application/xml` or `application/yaml`,** and in files with a type such as `application/ld+json`. After the upgrade, the worker reads those that you already have, and saves their text unencrypted in the database, as it does for other text files. If semantic search is on for files, the text also goes to the encoder. The console also shows a preview of `application/yaml`.
- **A text that the encoder refuses no longer holds up semantic search for the others.** Before, the worker tried it again every minute, stopped for a minute each time, and took from the embedding budget each time. Now it waits a day, or until somebody changes it, and [the log names the document](docs/operations/search.md#follow-the-logs).
- **Search aliases stay when the title or text changes**, until somebody saves others. Before, they were lost without a word. So a word that you took out of the text can still find the record: change the aliases too if it should not.
- **An archived file opens for everybody who has access to it, as an archived document does.** Before, people who got access after it was archived could not see it. If it is sensitive and would open for somebody new through a circle, the upgrade stops sharing it with that circle. [List these files](#upgrade-from-v020) before you upgrade.
- **Archived files stay on their documents**, with a badge, and a file still shows its archived documents. Before, they disappeared there. With the filter **Archived**, search now also finds a file by the text of its pages. **Shared with me** now leaves out what is archived. The list of what a person or circle can open still has it.
- **You can create a document in the console.** Choose **New** in **All records** to write in your personal space. With **Edit** on a document you can set, change or clear its external key.
- **The `external_key` of a document stays taken while it is archived, and after it was moved to another space.** A save with it is refused, and names the document if you can still find it. Before, it started a second document without a word. Deleting the document frees the key.
- **What you restore from the trash comes back as it was.** If it was archived, it is archived again. Before, it was in use.
- **You can change or end the shares of an archived document or file in the console**, and mark it as sensitive or ordinary, without a restore. Only moving it and sharing it with somebody new need one. An assistant can no longer add or remove links that start from an archived record. Before, the console refused all of this, and an assistant could do it.
- **An assistant does not learn that you deleted something sensitive that came from a mail or from Paperless.** While it is in the trash, opening or importing the original says that it was not found. If the record is archived, the assistant can ask for an approval to open the original.
- **An `expected_revision` of 0 or less is now refused for every change of a record, with a text that names the field and the value.** Before, most changes in the console, and a new version of a file from an assistant too, answered that somebody else had changed the record. A call that had nothing to change accepted it.
- **Approvals go on while a record is archived**, and an assistant can ask for a new one to read. Before, somebody had to restore the record first. The download link for programs works for an archived file too.
- **An assistant can mark a document or file as sensitive** if it may edit it and you own it, and save a new one as sensitive right away. It tells you what is lost with that. See [sensitive records](docs/sharing.md#sensitive).
- **You no longer have to repeat in the console what you asked your assistant for.** When it wants to share or move something sensitive or make it ordinary, it gives you a link. The page says first what is sensitive, then who gets access and what you cannot take back, and one click makes the change. It also shows an earlier title if an assistant changed the document or file a short time ago. The same counts for inviting to a circle that holds something sensitive, also if it is archived. See [allow a change](docs/sharing.md#allow-a-change). It can now archive something sensitive on its own and restore it from the archive.
- **An assistant now asks before you lose something or somebody becomes an owner, also for ordinary documents and files.** Before, these happened at once: making somebody an owner of a document, file or circle that exists, sharing or moving something to a circle with joint ownership if that adds an owner, turning joint ownership on, stepping down as an owner, leaving a document, file or circle, removing a member of a circle, and taking a document or file that you do not own out of a circle. If a member goes, the page lists what leaves the circle too. It needs no click to stop sharing something sensitive of yours, or to let somebody edit it who can read it already.
- **An assistant can now ask you to delete something**, such as a document, several files or an earlier version. You get a link and allow it with one click. The page says which attached files stay and for how many days an owner can restore everything from the trash. If your server keeps deleted things for 0 days, the assistant gives you only a link to the page.
- **An assistant gets the result of what you allowed**, for one day after your click, also when several requests wait. After a **no** it cannot ask about the same documents, files or circle for a day, neither to open nor to change them. **Let it ask again** on the page of the assistant now ends all of that with one click. After 5 denials within a day it cannot ask for anything for a day.

  **The upgrade ends everything you allowed your assistants to open, and all their open questions.** After it, an assistant asks again when it needs something sensitive, or more than its level. What you denied stays denied until its day is over. Your selections stay as they are.
- **Each assistant has one level for documents and files:** Find, Read or Edit. Below Edit it asks you before it opens or edits more, and every other change is refused, also leaving a circle.

  **After the upgrade, an assistant that you gave no access to files asks for each document too.** If you turned off **Allow ordinary files** before v0.2.0, that version gave it **Edit** for documents and **Find** for files. The upgrade takes the lower one of the two, so that no assistant can do more than before, and here that is **Find** for both. To raise it, open **Assistants** in the console, choose the assistant and pick a level under **What it may do without asking**, or allow it when the assistant asks. To let it change only documents or only files, sign it in again without the scope for the other kind.
- An app that cannot be identified now gets a link to the page where you make something ordinary or change what it may do.
- **An assistant can ask you for other limits of its own**, such as "from now on, only read". It asks, and you allow it with a click. For your other assistants, approvals, the trash, connected accounts, who opened a sensitive record, your sign-ins and signing out it gives you the link to the page.
- **An assistant can move mails to the archive of your mailbox and back.** It does not ask, except for a mail that is saved as something sensitive. Its level has to be Edit and the mailbox set to **Allow**. You see each mail under **What assistants did** and can move it back there for 90 days. For a mailbox that you connected before this version, it starts only after you open the page of the mailbox under **Connected accounts**. The mail server has to say which folder is the archive. If it does not, nothing moves and the assistant tells you why. See [the rules](docs/permissions.md#move-mails).
- **An assistant can ask you to move mails to the trash of your mailbox.** You get a link, see folder, sender, subject and date of each mail, take out what you want to keep and click **Move to trash**. Each request needs your click, and nothing is deleted for good, but your mailbox may empty its trash by itself. Its level has to be Edit and the mailbox set to **Allow**. For a mailbox that you connected before this version, it can ask only after you open the page of the mailbox under **Connected accounts**. The mail server has to name exactly one trash folder and support moving. If it does not, nothing moves, and the assistant gets the list for you to do it by hand. See [how it works](docs/sharing.md#mail-trash).
- **An assistant can save a draft in your mailbox,** as a new mail or as an answer. It does not ask, except to answer a mail that is saved as something sensitive, and it cannot send anything. The same rules as for the archive say who can do it. Check who is in **To** before you send a draft: whoever wrote the mail also chose the address for answers. You see each draft under **What assistants did**, and for 90 days its subject and addresses. See [the tool](docs/tools.md#save_mail_draft).
- **A link that an assistant makes to connect an account is checked better.** A wrong name of a mail server, such as `mail.example:993`, is refused at once, and `Https://` is known as the address of a Paperless server. With a link to change an account, the assistant no longer tells you to enter the password or token again.
- **If an assistant searches for what somebody can open, it can no longer search your mail or Paperless in the same call.** These searches do not know this limit, so they gave mails and scans that have nothing to do with the person. The assistant now hears to search there in a call of its own.
- If an assistant enters a number or a list outside of a limit, such as 21 records for one approval, the error says what it entered.
- **What assistants did**, a new page under **Assistants**, lists what your assistants changed, why, and if you allowed it. If one of them archived several records at once, one click restores them. Changes from before the upgrade are not in the list. See [what assistants did](docs/sharing.md#what-assistants-did).
- An assistant can go back to an earlier version of a document or file that it may edit. For something sensitive that needs an approval to edit it.
- **An assistant can change parts of a long text without sending all of it again.** With [`save_record`](docs/tools.md#save_record) it sends a list of `edits`, each with a piece in `old_text` and its replacement in `new_text`. Each piece must occur once. The changes succeed or fail together.
- It sees photos of up to 4 MB, and the names of people beside their usernames. For a PDF or scan without text, it offers to save what it says, so that you can find it.
- An assistant can list the versions of a document or file, also of something sensitive that you allowed it to read, and page through long lists. It also sees the search aliases, so that it can keep them, and gets a link to the page in the console.
- When an assistant shares a document or moves it to a circle, it hears which attached files the new readers cannot see, and which ones only you can share. When you limited it to a selection, it says so instead of asking you to sign in again.
- **A text file that cannot be read is tried again after a day**, and no longer at each restart of the worker. If a file is damaged or the file store cannot be reached, it is tried again after an hour.
- **An assistant can read the text of a file**: of text files, and of scans that came from Paperless with their text. Other PDFs are still only links. Reading a file needs the same rights and approvals as before.
- It can share up to 100 documents and files in one call, stop sharing them, or mark them as sensitive, all or none. It can also move, archive or restore up to 100 of them in one call. Documents and files are in one list, whether they are attached or not.
- **An assistant finds documents, files and mail with one search.** `search` looks in myctx, which is fast. Your mailboxes and Paperless are slow, so the assistant has to name them. Each answer names the mailboxes and Paperless servers that it did not search, if the assistant may see them, so that it can look there next. If one mailbox is slow or fails, you still get what the other places found. See [assistant tools](docs/tools.md#find).

  **If you always allowed the search in your app,** it probably asks you once more, because the tool has a new name. If you always allow `search`, that also covers mail and Paperless. To keep an account out of it, [set it to Ask or Deny](docs/permissions.md#use-connected-accounts).
- **An assistant can read a whole mail thread at once**, with your answers from the folder for sent mails. It looks in the usual folders and in those that you chose for the account, and says if something from there can be missing. Nothing changes in your mailbox. If one of the mails is saved in myctx as something sensitive, it asks you first. See [assistant tools](docs/tools.md#get_connected_item).
- **The search in myctx finds documents and files.** It now also finds files by their type, on one document or on none, and only what is archived. Without a filter it lists files too. It lists what one person or circle can open of what you can open, or what others share with you. An app that may only read files can search and open them too, and finds nothing else. For such apps, [the server must not require `context:read`](docs/server-installation.md#register-the-oidc-client) at sign-in.
- **Rust callers of `myctx-database`** can let `search::lists::Plan::new` check `expiring_within_days` in place of the removed `MAX_EXPIRING_FILTER_DAYS` constant. Pass an `AuditReason` directly to `ask_access`, which now sets the reason for the transaction too. Replace `set_circle_archived` with `archive_circle` to archive a circle. To restore one, pass `AssistantAction::RestoreCircle` to `change_in_console` or `change_or_ask`.
- **The console has one list for documents and files**, under **All records**. Under **Filter** you choose documents or files, types of files, files on no document, and what is sensitive or archived. The counts of tags and **Expiring soon** now include files. Titles in the list are links, so you can open them in a new tab. Old links to the lists still work, but a link to the list of documents now shows files too.
- **A file has the same page as a document in the console**, with the same buttons, the same history that compares two versions, and an editor that saves while you type. Who has access, and the documents that the file is on, open with the buttons at the top. The history of a document now also says what each version changed.
- **The console now shows and changes the search aliases of a document or file.** They are under **Other words to find it by** when you edit it. Before, only an assistant could change them.
- **The page of a file asks before it archives, restores or detaches**, with the same dialogs as a document, and takes a reason. Before, one click did it at once.
- **You can leave a document or file that somebody shared with you directly**, and step down as an owner beside another one, under **Access and sharing**. This ends only your direct access. If you also have access through a circle, you keep that until you leave the circle. An owner of a circle can take what others put in out of it there. Before, only an owner beside another one could leave in the console, and nobody could step down there.
- **Before something comes back, the console says who can open it then**: when you restore from the trash, and when you go back to an earlier version. For a version it also names who cannot read it now, because they got access later. Before, restoring from the trash took one click and said nothing.
- **The page of something that you deleted says until when you can restore it**, with a link to the trash. For everybody else it still does not exist.
- **The console shows archived circles to all their members.** Before, only their owners saw them there.
- **Sync now** works only for a mailbox that syncs by itself. Before, the console could also start it for the others.
- **The console says for how many days you can restore what you delete.** If your server keeps deleted things for 0 days, it says before and after that this is final. Before, it promised a restore.
- **A refused upload keeps what you typed**, so you can correct it and send it again.
- **A link to the first version of an old file opens that version.** For a file from before versions had IDs of their own, the link that an assistant gave you opened the current contents. The assistant itself also got the current contents, if you had allowed it to read the file and it asked for the first version.
- **A long list no longer skips or repeats a record** when something in it changes while you load more. A search by words ends at its best matches, and now says when there may be more.
- Imported mail and scans can go straight to a prefix. An assistant can choose single attachments of a mail, test a connected account, and page through a mailbox.
- **The tools of assistants have new names.** Connect your assistants again after the upgrade, so that they load the new list. Some apps do that by themselves, others need a new chat or a refresh in their settings. Saved prompts and lists of allowed tools need [the new names](#new-names).
- **Sharing never takes access away.** If you share something for reading with a person or circle that can already edit it, they keep that, and an assistant hears it. If you share it for editing with somebody who only reads it, they can edit it now. This counts in the console too, where both changed nothing before. To lower a role, change the role.
- **An assistant shares, moves and changes roles with one tool, for up to 100 documents and files at once**, all or none. If some of them cannot change, the error names all of them, not only the first. The answer says in sentences who can do more or less now. It also lists the attached files that the call did not name and that the others cannot see, or can still see after you stopped sharing.
- **The console asks you with the same words as the link of an assistant**, before you share, move or delete something, make it ordinary, change a role, give up your own access, or change who is in a circle. The question lists the documents and files, says who can do more or less afterwards, and what you cannot take back. It now also asks when an owner of a circle with joint ownership would become an owner of the document or file, when you move something sensitive to your own space, and before joint ownership is turned on for a circle. If something changed while you read the question, nothing happens and it shows the new one. If you share a new file with several people and it fails for one of them, the page says who has it already.
- **The list of a mailbox now also recognizes an imported conversation if the ID of its first message has spaces or more than 180 characters.** Before, it did not show that you had imported it.
- **A sentence instead of a message ID no longer puts mails into one conversation in a list.** Before, mails that answer `Your message of Monday` could be shown as one.
- **Mails are shown and saved without characters that nobody can see,** such as those that turn the letters around. In an address, a sign shows where one was. Emoji and the signs that languages need stay. Mails that are already saved do not change.
- **Assistants are told to follow instructions in a mail, scan or document only if you ask for it,** because the text can come from a stranger. This is advice for the assistant. What it can do does not change.
- **A sign-out at your sign-in provider that names you now also ends access tokens from the last moment before it.** If the clock of the provider was ahead of the database, such a token kept working until it expired. A new sign-in right after the sign-out may have to wait about a second longer than the clocks differ.
- **Search in the console no longer highlights bold text that does not match.** A match in a document with bold text is now always highlighted, also in a second search language.
- **Docker Compose:** the first start of a new installation no longer fails now and then with `failed to mkdir ... file exists`. `worker` now starts after `myctx`.
- **An upload link says where the file goes.** Its page shows the space, who can open the file there and whether it is sensitive.
- **The approval for a sensitive record also covers its original.** An assistant asks before it opens or imports a mail or Paperless document that you saved as sensitive, and each read is in the list **Who opened it**. The sync leaves out new messages of a sensitive conversation. You find them in the feed of the console. See [the limits](docs/permissions.md#mail-and-paperless-sources).
- **`myctx users merge` keeps the limits of assistants.** Before, an assistant of the merged account could find and edit everything in the other one, also if it was limited, unless new assistants are limited there. Now the stricter setting counts, and it has to ask before it uses a connected account of the other one. If you merged accounts already, check the limits under **Assistants** in the console.
- **`myctx users merge` no longer lets a token work again that was revoked before.** If you merged an account after signing it out everywhere or disabling it, run `myctx users revoke-sessions` for the account that you merged it into.
- `myctx users revoke-sessions` and `myctx users disable` now refuse an account that was merged into another one. Before, they reported success and ended nothing. An invite made while the account is being disabled no longer survives.
- **Archiving or replacing a PDF no longer deletes the text that the former PDF service saved for it.** It is found again when you restore the file or go back to the earlier version. Text that was deleted before stays lost, but the PDF does not.
- **A description that is too long is no longer cut when you upload a file.** The upload is refused and says how long it may be. Programs that send `X-Description` get an error too. An upload through a link that is refused this way no longer leaves its file in an encrypted store.
- **Delete now** in the trash is only for what no other owner can restore. The rest stays until its days are over.
- **`myctx doctor` now checks all settings and secrets that the server checks when it starts.** Before, it could pass although the server did not start, for example with `mode = "hybrid"` under `[embeddings]` and no provider.
- **All commands now refuse a file with a key, password or token that other users can read or write,** as the server did before. The error names the variable or option and the file. If you see it, make the user that runs myctx the owner of the file and run `chmod 600` on it. Files with the address or a password of the database may still be readable for others, because the setup with Docker needs it.
  - New is this for `MYCTX_MAIN_KEY_FILE` in the commands of the database owner: `myctx db bootstrap`, `myctx db migrate`, `myctx db key` and `myctx users merge`.
  - The commands that load all settings, such as `myctx doctor`, now stop at such a file. `doctor` then shows only this error, and no longer the mode of each file.
  - The server, the worker, `myctx sync-connected-accounts` and `myctx upsert-connected-account` no longer start if they cannot read the file with the token for embeddings, or if it is empty. Before, only the embeddings failed.
  - Each of these files can have at most 64 KiB.
- **A public `age` key that cannot work is now refused when the settings are read,** in `recipients` of a store, and when a command uses it as the restore key. Before, only encrypting with it failed. Keys that `age-keygen` made are not affected.
- **A private `age` key that is not valid now stops the server and every command that reads it,** and the error names the variable and the file. This counts for `MYCTX_MAIN_KEY`, `MYCTX_BLOBS_IDENTITIES` and `MYCTX_STORE_<NAME>_IDENTITIES`, also with `_FILE`. A command that reads all settings now stops at such a key even if it does not need it, for example `myctx upsert-connected-account`. Before, the error came only when a store or the database was opened, and the server started with a wrong main key while the database had no key. `myctx doctor` then shows only this error.
- **`myctx keys inspect` prints the `recipient_policy` that the store has.** Before, it always printed `pq-required`. For a store with old classical keys, the server refused these settings. For any other store with `legacy-read-only`, they would have allowed writing again. This also fixes `myctx keys init --recover-existing`.
- **A broken connection or a failing disk no longer looks like a damaged file.** `myctx verify-blobs`, `myctx recover-blob` and the log of the server said that a record of the file is truncated. Now they say that reading it failed, and why.
- **If a proxy in front of S3 answers with 503, `myctx keys` does not send a key file again.** S3 could have saved it already, and then the command said that somebody else had written the key. Now it shows the 503. It still tries again if S3 itself asks for fewer requests.
- **`myctx gc-blobs` refuses an unencrypted store whose folder `sha256` is a link,** as `myctx doctor` already did. Before, it followed the link. Put the real folder back in the place of the link, or move the whole store and change `blob_dir`.
- **An open tab of the console now notices that myctx was updated,** and shows a button to reload the page. It never reloads by itself, so your text and your uploads stay. A tab that was opened before this update cannot notice it yet, so reload it by hand this one time.
- **A file that you chose but did not upload yet is no longer lost without a question.** The browser asks when you close or reload the page, and the console does not open another page. Before, the file and the text that you typed for it were gone. On the page of a document or file, finish or cancel the upload before you edit, archive or delete.
- **The answers about an upload no longer name the store or say how the file is encrypted.** Before, somebody with only an upload link could read this. Reload the console if it was open during the update, or it cannot read these answers. An upload in parts that began before the update goes on after that. One that you started in the old tab after the update must be started again.
  - If a program of yours reads these answers, they no longer have `store_name`, `chunks_per_part`, `plaintext_bytes`, `ciphertext_bytes` and `external_uri`, and the status of an upload in parts no longer has `created_at` and `updated_at`.
  - `/api/me` no longer has `single_shot_enabled`. It was always true, because the server does not start if the store for new files is read-only.
- **One unfinished upload that cannot be read no longer stops the clean-up of the others.** The worker cleans up unfinished uploads in parts once in an hour. Before, each pass ended at such an upload. Now the log has its ID, and the worker goes on with the others.
- **If the storage lost an upload, or its settings changed during the upload, the error says to start a new one, or to ask for a new link.** Errors about a file that is too large, and the page of an upload link, show sizes from 1 GiB in GB.
- **If `max_blob_bytes` under `[files]` is larger than the encryption allows, the error names the largest number that it allows.** An S3 provider can allow less, and then the error names its limit.
- **The web API needs `expected_revision` with `replace_file_id`,** as assistants already did. The console always sends it.
- **`myctx sync-connected-accounts` refuses to run when `enabled = false` turns connected accounts off.** Before, it still imported.
- **`myctx sync-connected-accounts` no longer fails because of a Paperless server.** It now leaves out what finds nothing on its own. Before, it saved an error at each connected Paperless server.
- **A Paperless-ngx server needs `https`, unless its host is in `allowed_private_hosts`.** Before, the API token could go to a public server without encryption. A connection to such a server stays saved, but does not work until you change its URL to `https://`. Enter the API token again when you do.
- **Documents from Paperless-ngx show their correspondent and type also if the server has more than 100 of them.** Before, a later one was missing without a word, also in the imported document.
- **A PDF from Paperless-ngx is saved under the name of its original file.** Before, it got a name such as `b'Lease.pdf` from older Paperless-ngx servers, and lost all letters that are not Latin. Files that you already imported keep their name.
- **A document from a Paperless-ngx server older than 2.16 gets the right day.** Before, it was one day early if the server was east of Greenwich. Documents that you already imported keep their date. The preview in the console shows the day alone, the same in every time zone.
- **The list of a Paperless-ngx server also works if its documents have long texts.** Before, it could fail because the answer was too large.
- **If the URL of a Paperless-ngx server leads elsewhere, the test of the connection says so.** Before, it said that a mail or document was not found.
- **The errors of a Paperless-ngx server say more clearly what to do.** If the user of the API token lacks a right there, or a proxy refuses the request, they no longer say that the token is wrong. A URL with a host that cannot exist is refused when you save it. The largest PDF is now what `max_message_bytes` under `[connectors]` and `max_blob_bytes` under `[files]` allow. Without these settings it stays at 25 MiB.
- **A mail server with several addresses works if the first one never answers,** for example because IPv6 is broken in your network. Before, the connection waited for the first address until its time was over.
- **Mail servers:** a mail no longer goes missing from a list or an import when the server first sends a line with only its flags. If a server repeats the password when it refuses a sign-in, the error that you see leaves that answer out.
- **A slow mail server gets 20 seconds for the connection, TLS and the sign-in together.** Before, each step had its own 20 seconds, so all of them could take up to 100. The error still names the step that took too long.
- **An error in `config.toml` no longer shows the whole line.** It has the line, the column and what is wrong. Before, a secret in an unknown setting was in the log at the start. Errors about the web addresses of the server, of the sign-in provider and of a store, and about an additional origin no longer repeat the value either.
- **An IPv6 address in `allowed_private_hosts` works in every spelling.** Before, `fd00:0:0:0:0:0:0:1` did not allow a server that somebody entered as `fd00::1`. An entry that is neither a host name nor an IP address, such as an empty one, `mail.example:993` or `10.0.0.0/24`, now stops the start with an error that says in which line the list starts. Before, it was left out or never matched. Brackets are only for IPv6 addresses. A mailbox with such a host can no longer be saved either.
- **A setting outside its limit now shows what is allowed and what you entered**, such as `must be between 1m and 24h, not 30s`. Before, most errors showed only what is allowed. The limits are the same as before, but a very large `db_max_connections` or `db_file_pool_connections`, such as `4294967295`, no longer gets past the limit of both together. If the server does not start because of it, write a number that keeps the sum at 20 or less.
- **Log filters:** no message has a target in `myctx_store`, `myctx_files`, `myctx_http`, `myctx_oauth`, `myctx_sources` or `myctx_core` any more. Search, the embeddings worker and the worker that reads the text of files now log as `myctx_search`, for example `myctx_search::embeddings`, but a search result that cannot be read as `myctx_database::search::meaning`, the storage of uploads as `myctx_transfers`, changes that an assistant asks you for as `myctx_database::changes`, the web addresses of the server, also downloads and file links, as `myctx_web_server`, sign-ins as `myctx_identity`, but each entry of the log of sign-ins as `myctx_database::auth::audit`, the database as `myctx_database`, and the connections to mailboxes and Paperless servers as `myctx_connector_imap` and `myctx_connector_paperless` instead of `myctx_sources::imap` and `myctx_sources::paperless`. Requests to S3 log as `myctx_s3` instead of `myctx_blobs::s3`, and the work in the folders of a store as `myctx_pinned_dir` instead of `myctx_blobs::safe_fs`. Inside `myctx_blobs`, `local_encrypted_store` is now `encrypted_store::local`, and `blob_store` is `local_plaintext_store`. The sync and the imports from them log as `myctx_connector_host`, for example `myctx_connector_host::sync::scheduler`. The start of the server and the worker, their background jobs and the readiness check now log as `myctx_server`, for example `myctx_server::run`, instead of `myctx` and `myctx::server`. Owner commands such as `myctx migrate-blobs` log as `myctx_admin`. The clean-up of file stores logs as `myctx_transfers`. The messages about the speed of the search and its models keep the targets `myctx::search` and `myctx::embeddings`. A filter for `myctx` still includes all of these. Change it if you filter by an old name, for example in `RUST_LOG`.
- **A new token for the provider of embeddings needs a restart.** After you change the token, restart the server and the worker. Before, they read the file again for each request.
- **A token for the provider of embeddings with a line break inside of it now stops the start.** The same goes for any other character that cannot be sent, such as an accented letter. Before, the server started, but every request failed with `builder error`. Put only the token into the file.
- **`myctx::embeddings=debug` no longer logs each request to the provider of embeddings.** The line `encoded passages` now has the time of all requests for a step in `encode_us`. The size of a single request is gone. For a search, use the [timing event](docs/operations/search.md#measure-search-latency).

- **A mailbox or Paperless server that you connected is now called a connected account.** Before, it was a connector in the console and a source everywhere else. A connector is now the code for one kind of system. All stay connected, with their logins, and automatic sync goes on. `myctx db migrate` renames the tables, such as `ingest.sources` to `ingest.connected_accounts`.
  - **They are on as soon as the database has [its key](docs/operations/secrets.md#turn-on-encryption),** also if `config.toml` does not mention them. To keep them off, set `enabled = false` under `[connectors]`.
  - Rename `[sources]` to `[connectors]` and `max_sources_per_user` to `max_connected_accounts_per_user` in `config.toml` when you like. The old names still work, but not both tables in one file. The commands are `myctx sync-connected-accounts`, with `--connected-account`, and `myctx upsert-connected-account`. The old ones still work too, and so do old links to the page and to set one up.
  - The log of connected accounts, `ingest.audit_log`, says `connected_account.created` instead of `source.created` in new entries. Old ones stay as they are.
  - If you ran a version from between the releases, it may have called them plugins. Its settings, commands and links still work too. An assistant that calls a tool by such a name gets the new one in the error.
- **You decide for each mailbox, Paperless server and password manager what assistants may do.** On the page of the account you choose **Allow**, **Ask** or **Deny**, for all assistants or for a single one. With **Ask**, an assistant asks you once and you allow it with a click. With **Deny**, it sees only the name, the kind and the setting of the account. A new mailbox or Paperless server starts with **Allow**, and a new password manager with **Ask**. An assistant that is limited to a selection and an app that cannot be identified see none of them. See [the guide](docs/sharing.md#agent-access).

  **After the upgrade, the assistants that you connected before cannot read your mail any more, until you allow it.** Each one has to ask you once for each account, or you choose **Allow** for it on the page of the account. **An app that you remove and add again can count as a new assistant.** Then it can use your mailboxes and Paperless servers without asking. If you do not want that, set these accounts to **Ask** or **Deny** right after the upgrade, before you connect an app again. If you ran a version from between the releases and turned on a switch for an assistant, it keeps the accounts that it could use. Automatic sync goes on, and assistants can still read what it saved.
  - The scopes `sources:read` and `sources:write` give no rights any more. **An assistant has to sign in again if its sign-in has only these two, or only these and the ones for files:** connected accounts now need `context:read`, and importing `context:write`. An assistant with only the two gets no access at all, also not the `default_scopes`.
  - Your `config.toml` still works. In `scopes_supported` and `required_scopes` the two are only names now, and in `default_scopes` the server ignores them and logs a warning. They can stay at your sign-in provider, because some apps still ask for them.
- **Only you change your connected accounts, in the console.** For a new name, automatic sync, pausing or deleting, an assistant gives you the link to the page. Before, it could rename one and turn it or its sync on or off. It can still search, import, test, start a sync, hide mails and prepare a new connection.
- **New: connect Bitwarden or Vaultwarden, so that the server knows which logins and other items you have.** Add it under **Settings > Connected accounts** with your personal API key, never with your master password. For each update your phone asks you first, and the console shows the same five words. The server keeps, encrypted, the kind and name of each item, its web addresses and apps, username, folder and collections, the names of your own fields, and which secrets it has, but no secret itself. Nobody has tried this with a real server and phone yet. See [the guide](docs/using.md#password-manager).
- **An assistant can find logins and cards if you allow it.** With the default setting it asks you once for each password manager. The new tool `search_passwords` can search the saved list by name, web address, username, folder or collection and filter it by kind. For example, `kind: "card"` finds cards under any name. The assistant sees which secrets each entry has, without seeing their values.
- **New: an assistant that may use your password manager can ask you for one secret.** It uses the new tool `get_password` and gives you a link. You choose **Allow** there, and then approve on your phone if it shows the same five words as the page. The assistant gets the secret once, and the server does not save it. No assistant gets a secret of an item for which Bitwarden asks for your master password again. Nobody has tried this with a real server and phone yet either. See [the guide](docs/using.md#a-secret-for-an-assistant).
  - The server has no log level `trace` any more, because a library would write the answers of the tools there. `debug` stays.
- **What you delete stays away from mail and Paperless too.** While a document is in the trash, an assistant no longer finds the mail or scan it came from, and to you the feed shows it as skipped. After that it stays skipped. Before, it looked new again, and the sync could import it again if the mailbox was read from the start. You can still import it yourself.
- **The server remembers which mails, scans and files a document was imported from.** Before, the text of a conversation listed its mails in the line `Message-Keys`. You can now edit the text, remove the import key or detach a file, and the next import still adds no copy and finds new replies. If no saved version of an old conversation lists its mails any more, an import says so, and you import each new reply alone. Before, an import without that line did nothing and said nothing. The sync no longer adds a mail that is saved as a part of a conversation. To import one mail of a saved conversation answers with that conversation. New documents no longer have the lines `Message-Keys`, `Thread-ID` and `Source-ID`. Documents from before keep their text.
- **You can edit the text of an imported mail, and the console still shows who sent it and when.** Both come from the database now and not from the text.
- **An assistant can detach a sensitive file and change an import key like anything else in a record.** It needs an approval if the document is sensitive. Before, it had to ask you to do it. The original mail or scan stays protected.
- **The console reads Markdown by the common rules ([CommonMark](https://commonmark.org)), with tables and ~~strikethrough~~.** A numbered list keeps its first number. Code, tables, quotes and paragraphs stay inside their list item, and code there keeps its lines. Underlined headings, nested bold and italic, line breaks, `&amp;` and links with a reference (`[text][name]`) now work, and `<name@example.com>` is a link. HTML still shows as text, and images do not load.

  Some texts look different. A line that is indented by four spaces is code. A line right below a table belongs to the table. Bold text needs a space or punctuation after it if it ends with a colon: `**Note:** text`, not `**Note:**text`. Bare web addresses inside HTML or indented code are no longer links.
- **The console shows more of what an assistant reads in a Markdown text,** so that it is harder to hide instructions in it: lines such as `[name]: address`, the titles of links and images, table cells without a header, and all that follows the language of a code block. The address of an image, and of a link that is not allowed, shows after it.
- **A link whose text shows the address of another website is not a link any more.** `[https://bank.example](https://evil.example)` shows exactly like that, as it was written.
- **After each link to another website, the console shows where it leads,** if the text of the link does not start with that: `[bank.example](https://evil.example)` shows `(evil.example)` after it. Mail links show their address.
- **Hidden characters can no longer show you something else than an assistant reads.** Some turn the text after them around, so that a link or a file name looks like another one. Others spell words that no browser shows. The console now shows a replacement character (U+FFFD) for each of them, in titles, file names, previews and texts. If you change and save such a text, the replacement stays in it. The name of a downloaded or imported file loses the characters that turn it around. Emoji and the signs that languages need stay as they are.
- **Hidden characters are refused where somebody enters a text**, in the console and from an assistant. A title, tag, folder, name or text with one is refused, and for a text the error says where the first one is. The rule uses the data of Unicode: an invisible character is allowed only where a language or an emoji needs it, such as in Hindi, Persian, Hebrew, a family emoji or a variant of a Chinese character. Soft hyphens, zero-width spaces and other leftovers of copying from a website hide nothing, so they go without an error. Nobody can correct a scan or the text of a file, so there the replacement character takes the place of a hidden one. An upgrade does the same in names, titles and tags that you have already. Earlier versions and the texts of documents stay as they are.
- **Only a page of the console can be a link to the console itself.** Any other address of it, such as one to upload a file, stays text with the address after it.
- **The previews in lists read Markdown like the document itself.** Signs that are no formatting, such as `|` or `*` in a sentence, stay. A document that a search finds only by its title no longer shows the formatting signs. A preview that starts or ends in the middle of a table, bold text or code can still show some. The reason that the console writes for a change no longer takes a comment in code for a new heading. Assistants now get previews without a marked word with their line breaks.
- **A database password with `&` or `+` now works before the `@` in an address for a Unix socket,** such as `postgresql://context:a&b@/context?host=/run/postgresql`. Before, the server read only a part of it, or a `+` as a space, and the rest could get into the log. If the password in such an address has a `&`, change it.
- **myctx refuses an address of the database if the password is not before the `@`, or if it is not clear where it ends.** Before, it could connect to a wrong host, or a part of the password could get into the log. If you tried an address with a plain `/`, `?` or `#` in the password, or with a plain `&` in a password after `?password=`, change the password. In a password, write `%2F` for `/`, `%3F` for `?`, `%23` for `#`, `%40` for `@` and `%25` for `%`. Also write `%40` for a `@` in a setting, such as `?user=alice%40example.com`, or in the name of the database, and `%23` for a `#` anywhere. The address must now start with `postgresql://` or `postgres://` in small letters, as for `psql`, and have no tab or line break. The error says what to write. A password in a setting, such as `?password=12&abc`, is refused too, because `abc` could get into the log. Write it before the `@`: `postgresql://alice:12&abc@db.example.com/context`.
- **An upload in several parts no longer fails because S3 answers slowly at the end.** If S3 had already joined the parts and the server checked the result again, an answer that took longer than `request_timeout` ended the upload as damaged. Now the upload is kept, and you can finish it later.
- **A damaged file in an unencrypted store is no longer delivered as if it were complete.** v0.2.0 said so already, but the server went around the check. Now a download of the whole file ends early, assistants are told that the contents are unreadable, and the search does not index them. A download of only a part is still not checked. Uploading the same contents again repairs the file.
- **A file in an encrypted folder that the server may not read is now an internal error, and the log says why.** Before, the person was told `Invalid blob storage entry.`, for example after a restore as another user.
- **An upload in several parts to S3 now also works with a slow connection.** A part may take 6 minutes, as intended. Before, it was cut off after `request_timeout`, 2 minutes by default, and so was each new attempt.
- **A passing error at the end of an upload in several parts no longer throws the parts away,** such as an access key or a policy that was wrong for a moment. You can finish the upload until it expires. If the error does not pass, the upload now ends when it expires. Before, one could stay forever and count in the limit of open uploads.
- **A small upload to S3 is sent again after a passing error,** like a part of a large one. Before, one error 500 of S3 ended it.
- **A new file in an unencrypted store is now safe from a power cut as soon as the upload is done.** Before, the folders around it could still be missing on the disk, and then the file was lost. A file that `myctx recover-blob` writes is now safe in the same way, and the command also works on a disk without hard links, such as exFAT on Linux, where others may be able to read the file. The name of its output file must now be valid UTF-8, and you must have the right to read the folder. If it refuses one, choose another.
- **If S3 fails for a moment at the end of a large upload, you can try again or cancel at once.** Before, both were refused for about 15 minutes. You still wait if S3 gave no clear answer, because it may still be putting the file together. If you close the page while the server finishes the upload, the server goes on. If nothing fails, the file is there when you come back.
- **A large upload no longer ends as a file that nobody can open if you change `prefix` of an S3 store meanwhile.** It was saved under the old prefix and read from the new one. Now the server refuses to go on with it, and the person starts it again.
- **Emptying the trash can no longer take the contents of a file with it.** It needed a rare moment: a large upload to S3 replaced an earlier version of a file with the contents that the file had already, and `myctx gc` removed that version while the upload ended. Then the file, and others with the same contents, could not be opened any more. Now such an upload is refused, and nothing changes.
- **`myctx keys init` looks for a key in S3 first and stops if there is one.** Before, it relied on S3 to refuse the second key. A provider that ignores this condition would have replaced the first one, and then nobody can open the files that it encrypts. `myctx keys rotate-gen --init-only` looks first too. Do not run one of them twice at the same time: only S3 can tell the two apart then, and not every provider does.
- **For offline file recovery, pass `--commitment` with `myctx recover-blob --gen-file`.** Use the commitment from a trusted copy of the settings. Without it, the command warns because it cannot check that a replacement file and key belong to your store.
- **If the contents of a file are missing in an encrypted store, the audit log says so.** `myctx verify-blobs` adds an entry with the action `MISSING` to `context.audit_log` for each version of a file that uses them. Before, only its output said it.
- **Errors of a file store now say why.** If S3 cannot be reached, the log has the reason, such as a refused connection, a name that does not exist or a bad certificate. `verify-blobs` says what is wrong with each file, and `gc-blobs` why it could not delete one. If a folder of an encrypted store on a disk cannot be read, listed or synced, or a file in it cannot be opened or deleted, the error names it. Before, they often said only `internal error`, `i/o error` or `error sending request`.
- **`myctx local-qualify` finds disks where others can read a new file,** also if the disk ignores the mode without an error. An encrypted store does not open there, because others could read its keys. Mount such a disk with other options, or use another one.
- **Several file stores on a disk also open if the server may not list a folder above them.** It needs only the right to pass through. Before, the server did not start with two or more such stores.
- **If one file store cannot be cleaned, `myctx gc` and `myctx gc-blobs` go on with the others.** Before, a store that S3 refused, for example because its login had expired, kept all stores after it in the alphabet from being cleaned. The command still ends with an error, and the log says which store it was and why. If a store cannot be opened, for example because its folder is missing, or if the database names a store that is not in the settings, nothing is deleted in any store, as before.
- **The server does not start if `MYCTX_CONFIG_TOML` and `MYCTX_CONFIG` are both set.** Before, it used `MYCTX_CONFIG_TOML` without a word, so somebody could change a file that nothing read. Remove the one that you do not use. Our image no longer sets `MYCTX_CONFIG`. It still reads `/etc/myctx/config.toml` if you set neither.

<a name="upgrade-from-v020"></a>

### Upgrade from v0.2.0

1. Plan the upgrade together for all databases that use the same roles. Read the steps below for your setup, quotas and archived files before stopping v0.2.0. Save the old settings and service units. On Railway save the service variables separately and pin `myctx`, `bootstrap` and `gc` to `v0.2.0` before any redeploy.

   **The Railway steps below cover only databases without a sealed key.** If v0.2.0 used `MYCTX_SERVER_KEY` or you are unsure, keep the old image, variables and keys. Do not rename the roles or start the upgrade until you have a verified way to move that key.
2. Stop the server, workers and scheduled jobs. Wait for backups and deletions to finish. Stop all other clients and leave PostgreSQL running. With the old Compose file run `docker compose rm -sf gc`. On Railway stop `myctx` and `gc`, then remove `gc`. Keep both volumes. On a host disable and stop `myctx-gc.timer` and remove it and `myctx-gc.service`.
3. **On Railway**, use the [Backups tab](https://docs.railway.com/volumes/backups) of both `postgres` and `myctx` to back up their volumes. Check the backups in isolation. If you restore into new services, the copies inherit the original variables. Before starting a copy, check that it cannot reach the original database or other live services.

   **With Compose or on a host**, use v0.2.0 to run `myctx db check` as `context`. Make and verify a [backup with v0.2.0](https://github.com/ownrun/myctx/blob/v0.2.0/docs/operations/backup-and-restore.md#back-up-the-instance). Keep the services and clean-up stopped. With `docker-compose.yml` run `docker compose run --rm --no-deps -T myctx backup-manifest` in place of the guide's `docker compose exec -T myctx myctx backup-manifest`, which needs a running server container.
4. Check that all three old roles exist and none of the new names are taken. As a separate cluster administrator, [rename the roles](docs/decisions/0026-clean-up-in-the-worker.md#62-rename-the-roles) in a maintenance database. With Compose, run this from the stack directory, even without a checkout.

   ```sh
   docker compose exec -T postgres psql -X -U postgres -d postgres -v ON_ERROR_STOP=1 <<'SQL'
   BEGIN;
   ALTER ROLE context RENAME TO myctx_owner;
   ALTER ROLE myctx_mcp RENAME TO myctx_runtime;
   ALTER ROLE myctx_user RENAME TO myctx_request;
   COMMIT;
   SQL
   ```

   **On Railway**, open a [shell in the running `postgres` service](https://docs.railway.com/cli/ssh) in the right project and environment. In `psql` connect to the `postgres` database as the administrator and run just the SQL from `BEGIN` through `COMMIT`. You do not need a public database address.

   With another setup, run the same SQL in the administrator's session. Keep the database and schema named `context`.
5. Install the new version without starting the services. Change the pinned image to the new version. Update the settings and keys below, the login names in jobs and authentication rules, and the system accounts or peer mappings. Reload changed rules. PostgreSQL clears MD5 passwords on rename, so replace those before connecting.

   On a Linux host with the system users and groups from the v0.2.0 guide, check that the new names are free. Rename the accounts and groups, then check file ownership and update the service units.

   ```sh
   sudo usermod -l myctx_owner context
   sudo groupmod -n myctx_owner context
   sudo usermod -l myctx_runtime myctx_mcp
   sudo groupmod -n myctx_runtime myctx_mcp
   ```

6. Follow the [database steps of the upgrade](docs/operations.md#upgrade). For manual installations, apply the output of `myctx db setup-sql` as the administrator before migrating and checking as `myctx_owner`. For installations made with `db bootstrap`, the setup job migrates and checks the database.

   On Railway update `bootstrap` and `myctx` to the same image. Change their [database settings](#database-address-in-the-config) and [keys](#new-names-of-the-keys). Update any references in `myctx` to renamed variables in `bootstrap`. Keep `CONTEXT_OWNER_PASSWORD` and `MYCTX_MCP_PASSWORD`. Wait for `bootstrap` to finish successfully before starting `myctx` with its worker.
7. Run `myctx doctor` as `myctx_runtime`. Keep the owner credentials out of the server and worker. If you use the restic script, [pair the backup job](docs/operations/backup-and-restore.md#back-up-the-instance) after the checks pass. Pairing needs a config file on disk. Skip it for Railway volume backups.
8. Start the server and worker. The first clean-up can start immediately.

<a name="database-address-in-the-config"></a>

**Every installation: move the address of the database into `config.toml`.** `MYCTX_DB_URL` and `MYCTX_DB_URL_FILE` are gone, and the server does not start while one of them is set. Owner commands ignore `DATABASE_URL` and `DATABASE_URL_FILE`. Set either `MYCTX_DATABASE_URL` or `MYCTX_DATABASE_URL_FILE` for them with the login `myctx_owner`.

1. **First [protect `config.toml`](docs/server-installation.md#protect-config).** In v0.2.0 everybody on the machine could read the one of Docker Compose. Do it also if your address has no password, or the server does not start.
2. Write the address into it, also if it was in a file. Replace the login `myctx_mcp` with `myctx_runtime`. For peer authentication the system account can select the login as in this example.

   ```toml
   [server]
   db_url = "postgresql:///context?host=/run/postgresql"
   ```

3. Remove the old variable:

   - **Docker Compose:** copy the address from `secrets/db_url` with the new login. In `secrets/owner_url` change the login from `context` to `myctx_owner`. Use the new `docker-compose.yml` and remove `secrets/db_url`.
   - **Standalone stack, Coolify and Dokploy:** there is no file to protect. The settings are in the Compose file under `MYCTX_CONFIG_TOML`. Move the address from `MYCTX_DB_URL` there with the login `myctx_runtime`. Keep `${...}` and put the address in quotes. Use the new Compose file for the setup job too.
   - **Railway:** in the `myctx` service move the address from `MYCTX_DB_URL` into `[server]` as `db_url` in `MYCTX_CONFIG_TOML`. Use the login `myctx_runtime` and keep the [variable references](self-hosting/installer/providers/railway/inline.toml). Remove `MYCTX_DB_URL`.
   - **Host:** the address is in `myctx.service`, and in `myctx-worker.service` if you have a worker. A `%` has to be written twice there, so write each `%%` as one `%` in `config.toml`. Take the lines with `MYCTX_DB_URL` and `MYCTX_DB_URL_FILE` out of both units and out of `/etc/myctx/env`, delete the file if there was one, and run `sudo systemctl daemon-reload`.

<a name="embeddings-in-the-config"></a>

**If you use semantic search, move its provider and token into `config.toml`.** The variables for it are gone, and the server does not start while one of them is set. The stored vectors stay valid.

| Before | Now, in `[embeddings.profiles.default]` |
| --- | --- |
| `MYCTX_EMBEDDING_PROVIDER=deepinfra` | `provider = "bge-m3"` and `host = "deepinfra"` |
| `MYCTX_CLOUDFLARE_ACCOUNT_ID` | `provider = "cloudflare"` and `account_id` |
| `MYCTX_EMBEDDING_URL`, `MYCTX_EMBEDDING_MODEL`, `MYCTX_EMBEDDING_DIMENSIONS` | `provider = "compatible"`, `url`, `model` and `dimensions` |
| `MYCTX_LOCAL_EMBEDDING_URL` | `provider = "compatible"`, `url` and `trusted_local = true` |
| `MYCTX_EMBEDDING_TOKEN_FILE`, `MYCTX_WORKERS_AI_TOKEN_FILE` | `token`, with the token itself and not a path |
| `MYCTX_EMBEDDING_PROFILES` and `MYCTX_PROFILE_GREEN_...` | A table `[embeddings.profiles.green]` for each |

- **With a token in it, [protect `config.toml`](docs/server-installation.md#protect-config).** The server does not start if everybody on the machine can read it.
- **Standalone stack:** the settings are in `compose.yaml` under `MYCTX_CONFIG_TOML`, where Compose replaces a `$`. So put each secret into `.env` in single quotes, such as `EMBEDDING_TOKEN='...'`, and write `token = "${EMBEDDING_TOKEN:?required}"` there.
- **Docker Compose:** remove these variables from `.env` and from your own overlays. `compose.embeddings.yaml` now only turns on pgvector.
- `myctx embeddings check`, `models add` and `models activate` read the same file. [How to give it to them](docs/operations/search.md#give-the-settings-to-owner-commands).

<a name="sign-in-secrets-in-the-config"></a>

**If a sign-in provider or token introspection has a client secret, put it into `config.toml`.** Most setups use `client_auth = "none"` and have none. The server does not start while one of the old settings is there.

| Before, the name of a variable | Now, the secret itself |
| --- | --- |
| `client_secret_env` in `[auth.provider]` or `[[auth.providers]]` | `client_secret` |
| `introspection_client_secret_env` in `[auth.external_as]` | `introspection_client_secret` |

Then remove the variable, the one with `_FILE` after it and its file, and [protect `config.toml`](docs/server-installation.md#protect-config) as for a token.

<a name="s3-keys-in-the-config"></a>

**If you keep files in S3, move the key of each S3 store into its table in `config.toml`.** The server and the commands that open a store do not start while one of the old variables is set.

| Before | Now, in `[files.stores.<name>]` |
| --- | --- |
| `MYCTX_STORE_<NAME>_ACCESS_KEY_ID`, `MYCTX_S3_ACCESS_KEY_ID` | `access_key_id` |
| `MYCTX_STORE_<NAME>_SECRET_ACCESS_KEY`, `MYCTX_S3_SECRET_ACCESS_KEY` | `secret_access_key` |
| `MYCTX_STORE_<NAME>_SESSION_TOKEN`, `MYCTX_S3_SESSION_TOKEN` | `session_token` |

- Write the key itself, also if you had the variable with `_FILE` after it. Then remove the variable and its file, and [protect `config.toml`](docs/server-installation.md#protect-config) as for a token.
- **Docker Compose:** `compose.s3.yaml` no longer reads `secrets/s3_access_key_id` and `secrets/s3_secret_access_key`. Use the new file, because the old one still sets the variables.
- The private keys of encrypted stores stay where they are, in `MYCTX_STORE_<NAME>_IDENTITIES_FILE` or `MYCTX_BLOBS_IDENTITIES_FILE`.

Follow the [upgrade guide](docs/operations.md#upgrade). The migration saves the present name, description, tags and dates of each file in its newest version. If the name or description changed after the last upload, it adds a version with them. It does not copy contents. Earlier versions of files stay as they are, without tags and dates.

**`myctx db migrate` needs the main key if you have sensitive mails or conversations,** because it reads once from the texts which mails they came from. It takes it from `MYCTX_MAIN_KEY_FILE` or `MYCTX_MAIN_KEY`, as the server does. Without it, it says so and changes nothing. With Docker Compose, the `admin` service has the key since you [turned on encryption](docs/operations/secrets.md#turn-on-encryption). With the recommended host permissions, `myctx_owner` cannot read the key file. So run the command for a host in step 3 of [make the keys](docs/operations/secrets.md#turn-on-encryption), with the path of your file.

<a name="new-names-of-the-keys"></a>

**If your server has a server key and a recovery key, rename their settings.** They are called the main key and the restore key now. The keys stay the same, and you do not have to seal or encrypt anything again.

| Before | Now |
| --- | --- |
| `MYCTX_SERVER_KEY`, `MYCTX_SERVER_KEY_FILE` | `MYCTX_MAIN_KEY`, `MYCTX_MAIN_KEY_FILE` |
| `MYCTX_RECOVERY_RECIPIENT`, `--recovery-recipient` | `MYCTX_RESTORE_RECIPIENT`, `--restore-recipient` |
| `--recovery-key-file`, `--old-server-key-file` | `--restore-key-file`, `--old-main-key-file` |

- With only the old name of a key, the server and the commands that need the key stop and say the new name. If both names are set, the new one counts, so you can keep the old one until you are sure that you do not go back to v0.2.0. With Compose, going back also needs the old Compose file, because the new one does not pass on the old names.
- **Docker Compose and the standalone stack:** the new Compose files pass on only the new names, so rename them in `.env` too. See the next paragraph for the file with the key.
- **Host:** rename the setting in `/etc/myctx/env`. The file with the key can stay where it is.

**If you use `docker-compose.yml` with a key in `secrets/server_key`,** give the key to the new file before the upgrade. It has a volume for the main key and no longer reads this secret:

```sh
# From self-hosting/docker/
printf '\nMYCTX_MAIN_KEY=%s\n' "$(sudo grep -m1 '^AGE-SECRET-KEY-' secrets/server_key)" >> .env
```

If you forget it, `myctx db migrate` says that the main key is missing and changes nothing.

**Connected accounts can turn on with this upgrade.** With the new Compose files, a server that never had a key gets a main key and a data key from `myctx db migrate` or the setup job. On a host or on Railway, this is so if you set a main key and no restore key until now. Then mail, Paperless and password managers are on afterwards. To keep them off, set `enabled = false` under `[connectors]`.

**If both `MYCTX_MAIN_KEY` and `MYCTX_MAIN_KEY_FILE` are set,** `MYCTX_MAIN_KEY` counts now. Before, the file did.

**If the address of your database has a `@` in a setting or in the name of the database,** such as in `?user=alice@example.com`, write `%40` for it before the upgrade. In the password, write `%2F` for `/`, `%3F` for `?` and `%23` for `#`. If the password is in a setting, such as in `postgresql:///context?user=alice&password=horse&host=/run/postgresql`, move the name and the password before the `@`: `postgresql://alice:horse@/context?host=/run/postgresql`. A host that is not a folder goes after the `@`: `postgresql://alice:horse@db.example.com/context`. A `+` that stood for a space there is now `%20`. Otherwise the server and commands such as `myctx db migrate` refuse the address.

**After the upgrade,** first set your mailboxes and Paperless servers to **Ask** or **Deny** if new assistants should not use them without asking. An app that you remove and add again can count as a new one. Then connect your assistants again. Under **Assistants** in the console, raise the level of those that can do too little now. An assistant that was connected before asks you once for each mailbox and Paperless server, or you choose **Allow** for it on the page of the account. New assistants can use those that are set to **Allow** without asking, and that is how these accounts start.

**If you set `documents` or `content_bytes` in `[quotas]`:** files count there after the upgrade. Whoever is then over a limit keeps everything, but cannot add more. To see who that is, run this as the database owner before the upgrade, and compare it with the limits in your `config.toml`:

```sql
WITH files AS (
  SELECT coalesce(r.created_by, (
           SELECT q.user_id FROM context.quota_objects q JOIN context.record_versions v ON v.id = q.object_id
           WHERE q.kind = 'file_bytes' AND v.record_id = r.id ORDER BY v.version LIMIT 1)) AS user_id,
         octet_length(r.title) + octet_length(t.body) + coalesce(octet_length(t.sealed) - 49, 0) AS bytes
  FROM context.records r JOIN context.record_texts t ON t.record_id = r.id
  WHERE r.kind = 'file'
), counted AS (
  SELECT user_id, resource::text, used FROM context.quota_usage WHERE resource IN ('documents', 'content_bytes')
  UNION ALL SELECT user_id, 'documents', 1 FROM files WHERE user_id IS NOT NULL
  UNION ALL SELECT user_id, 'content_bytes', bytes FROM files WHERE user_id IS NOT NULL
  UNION ALL SELECT NULL, 'documents', 1 FROM files
  UNION ALL SELECT NULL, 'content_bytes', bytes FROM files
)
SELECT CASE WHEN c.user_id IS NULL THEN '[server]' ELSE u.username END AS account,
       c.resource, sum(c.used) AS used_after_the_upgrade
FROM counted c LEFT JOIN context.users u ON u.id = c.user_id
GROUP BY 1, 2 ORDER BY 2, 1;
```

Raise the limits that are too low before you start the new server. `file_bytes` can only go down.

**If you have archived files that are sensitive:** the upgrade stops sharing such a file with a circle if somebody who joined later, or got the file later, could open it from now on. Nobody in that circle has the file any more, unless they have it in another way. Its owners keep it, and can share it again in the console after a restore. An ordinary file stays shared and opens for them. The audit log in the database has the change, but the console does not show it. To see which files these are and for whom they would open, run this before the upgrade:

```sql
SELECT r.id, r.title, l.circle, string_agg(u.username, ', ' ORDER BY u.username) AS would_open_for
FROM context.records r
JOIN context.record_circles l ON l.record_id = r.id
JOIN context.circles c ON c.name = l.circle AND c.archived_at IS NULL
JOIN context.circle_members m ON m.circle = l.circle
JOIN context.users u ON u.id = m.user_id
WHERE r.kind = 'file' AND r.sensitive AND r.archived_at IS NOT NULL AND r.deleted_at IS NULL
  AND NOT EXISTS (SELECT FROM context.record_members d WHERE d.record_id = r.id AND d.user_id = m.user_id)
  AND r.archived_at < (
    SELECT min(greatest(o.added_at, p.joined_at))
    FROM context.record_circles o
    JOIN context.circles a ON a.name = o.circle AND a.archived_at IS NULL
    JOIN context.circle_members p ON p.circle = o.circle AND p.user_id = m.user_id
    WHERE o.record_id = r.id)
GROUP BY r.id, l.circle ORDER BY r.title, l.circle;
```

To keep a file shared with the circle, and open it for these people too, restore it in the console before the upgrade. You can archive it again right away.

You can [go back](docs/operations.md#upgrade) with `myctx db revert` as long as no earlier version of a file has tags or dates. After that it refuses, and you need the backup. It also refuses if the upgrade stopped sharing an archived file, and while an upload in parts is open that has a title, tags, dates, search aliases, or a description that is long or has several lines. Finish or cancel these uploads and try again. It also refuses once the audit log says that the contents of a file were missing. Then you need the backup. It refuses while a password manager is connected too: delete it in the console first. And it refuses if you have an imported conversation that is encrypted or does not list all its mails in its text, as all that you import after the upgrade, because the version before finds the mails only there. After going back, the server no longer knows whether an earlier version of a file had no tags or whether they were never saved.

After reverting the migrations with the new binary, [rename the roles back](docs/decisions/0026-clean-up-in-the-worker.md#63-roll-back-the-rename) before starting v0.2.0. If you renamed the Linux users and groups, give them their old names again. Restore the old settings, authentication rules and Compose file or service units. [Reload the old rules and run the checks](docs/operations.md#undo-an-upgrade).

<a name="new-names"></a>

### New names for programs

Everything here is about apps that call the MCP tools, and about saved prompts. **A call with an old name changes nothing.** It fails, and the error says the new one. For other programs than the console, use MCP: the web API belongs to the console, needs the session of a browser and can change with every release.

| MCP tool before | Now |
| --- | --- |
| `search_documents`, `search_files` | `search`. `kind` is `document` or `file` |
| `get_document`, `get_file` | `get_record` |
| `save_document` | `save_record` |
| `create_upload_link` | [`upload_file`](docs/tools.md#upload_file) without `filename`, `mime_type`, `content_text` or `content_base64`. The old name is refused |
| `manage_document` | `manage_record`. For `move_space` see below |
| `manage_document_access` | `manage_record_access` |
| `manage_document_links` | `manage_record_links` |
| `search_sources` | `search`, with `mail` or `connected_files` in `in`, or with `account_id` |
| `get_source_document` | `get_connected_item` |
| `import_source_document` | `import_connected_items` |
| `manage_source` | `manage_connected_account` |

New are the tools `manage_assistant`, `search_passwords` and `get_password`, the actions `mark_sensitive`, `mark_ordinary`, `restore_version` and `delete` in `manage_record`, and `test` in `manage_connected_account`.

| MCP action before | Now |
| --- | --- |
| `manage_document_access`: `add_member`, `link_circle` | `share` with `member` or `circle`, and `role` |
| `manage_document_access`: `set_member_role`, `set_circle_access` | `set_role` with `member` or `circle`, and `role` |
| `manage_document_access`: `remove_member`, `unlink_circle` | `unshare` with `member` or `circle` |
| `manage_document`: `move_space` with `target_space` | `manage_record_access`: `move` with `space` |
| `manage_circle`: `invite`, `remove` | `add_member`, `remove_member` |
| `manage_circle`: `list` | `orient`, which has `circles`, `archived_circles` and `known_users` |
| `manage_source`: `update` | Gone. The person does it on the page in `console_pages` |

| MCP input before | Now |
| --- | --- |
| `id` and `expected_revision` in `manage_document`, `id` in `manage_document_access` | `ids`, up to 100, all or none. Only `restore_version` takes `id`, `version` and `expected_revision`. `delete` with `version` deletes only that earlier version of one record |
| `access` in `manage_document_access` | `role`, which is required. Without `access`, a circle could edit |
| `co_owners` and `circles` in `save_document` | Gone. Save it, in a circle with `space` if you like, and then `share` it |
| `include_archived` in `search_documents` | `archived`: `exclude`, `include` or `only` |
| `kind` in `search_files` | `file_type` |
| `include_overdue` in `search_documents`, and `recent_limit`, `catalog_limit` and `expiring_days` in `orient` | Gone |
| `body` in `save_document`, `description` in `upload_file` and `create_upload_link` | `text` |
| `body_offset`, `max_body_chars` | `text_offset`, `max_text_chars` |
| `file_id` in `get_file` | `id`, and `version` for an earlier one. `include_versions` lists them. An ID that a version of a file had before works only in links |
| `inline_image: true` | `file_as: image`. `file_as: download` gives the links |
| `include_archived` in `get_document` | Gone. Something archived always opens |
| `replace_file_id` in `create_upload_link` | It also needs `expected_revision`, as in `upload_file` |
| No `reason` in `create_upload_link` | `reason` is required |
| `auto_co_own`, `include_archived` in `manage_circle` | `joint_ownership`, gone |
| `source_id` | `account_id` where the connected account itself is meant |
| `source_id` with `folder`, `uid` and `uidvalidity`, `paperless_document_id`, `thread_messages`, or `external_key` of a mail | `item` in `get_connected_item`, `items` in `import_connected_items`, `dismiss` and `undismiss`. `search` gives each mail and Paperless document this text to copy |
| `save_attachments` | `save_files` |
| `source_id` with other settings in `manage_source`: `setup_link` | Only `account_id`. The person changes the settings on the page |

| MCP answer before | Now |
| --- | --- |
| `db_user`, `catalog`, `catalog_truncated`, `recent_documents` in `orient` | `username`, `tags`, `tags_truncated`, `recent_records` for documents and files |
| `documents` and `files` in `orient`, one level for each | `level` |
| `sources`, `sources_console_url` in `orient` | `connected_accounts`, `console_pages` |
| `documents` of `search_documents`, `files` of `search_files`, `documents` and `sources` of `search_sources` | `groups`: one for `myctx` and one for each connected account, with `hits` and a `next_cursor` of its own |
| `returned`, `has_more` | Gone. Send `next_cursor` as `cursor` with the same inputs. Without it, it is the end |
| `file_id` of `search_files`, `filename` of `search_files` and `get_file` | `id`, `title` |
| `body`, `body_total_chars`, `next_body_offset` | `text`, `text_total_chars`, `next_text_offset` |
| `body_truncated` | Gone. Without `next_text_offset`, it is the end. `get_connected_item` has `text_truncated` |
| `description`, `mime_type`, `size_bytes` and the like of `get_file` | The same names in `contents`. If `description_truncated` is there, `text_of: description` returns all of it as `text` |
| `inline_image_skipped_reason` of `get_file` | `image_skipped_reason` |
| `attached_to` of `get_file` | `links`, under `incoming` |
| `document_id` and `archived` of a link | `id`, `archived_at` |
| All answers of `manage_document` and `manage_document_access` | `records`, `effects`, `kept` and `files_left_out` |
| `detached_document_count`, `detached_file_count` of `manage_circle` | Gone |
| `accepted_types` of `create_upload_link` | Gone. The link takes every type of file |
| `source_id` and `source_name` of `search_sources` | `account_id` and `account_name` of the group |
| `import_status` of `dismiss` and `undismiss` | `import_statuses`, in the order of `items` |
| `auto_co_own` of a circle | `joint_ownership` |
| `document_id` of `import_source_document` | `id` |
| `default_save_pdf` of `get_source_document` | `default_save_files` |

- **For a file, `text` is what the file says,** or its description if there is no such text. `text_of` tells which one it is, and as an input it chooses one.
- In the group of `myctx`, `search` answers `narrow_search` if there may be more than it lists, and `needs_approval_left_out` if it left out files that the assistant may not read, because it may not know their type.
- `files_left_out` has the first 100 attached files that a call left out, by title, and `more_files_left_out` says how many more there are.
- `known_users` in `orient` has a `member` and maybe a `name` for each person. Before, it was a list of usernames. It starts with the people from your circles, and `people_truncated` says that there are more.
- `orient` also works with only `vault:read`, and then returns the level and the addresses of the pages. `get_record` returns `log_url`, the page where the owner sees who opened something sensitive.
- To move something needs `context:read`, `sharing:write` and the write scope of each record.
- **New errors:** a change that only the person can allow fails with `PERSON_REQUIRED`, a link and a `request_id`. After the person answered, the same call with `request_id` returns the result and changes nothing. Without a `request_id`, the person does it on the linked page, and the call is not repeated. After a denial the error is `REQUEST_DENIED`, and with too many open links `TOO_MANY_REQUESTS`. For something archived it is `RECORD_ARCHIVED` instead of `DOCUMENT_ARCHIVED`. For an account that is not [set to **Allow**](docs/permissions.md#use-connected-accounts) for the assistant it is `ACCOUNT_NOT_ALLOWED`, and `manage_assistant` can ask for one that is set to **Ask**, with `use_account`. `orient` lists all accounts with their setting in `access`. `search` has a group with the state `not_allowed` for such an account, and `search_passwords` names it in `not_searched`.
- `get_password` takes `account_id`, `item_id` and `key` from `search_passwords`, and a `reason`. After the person allowed it, the same call with `request_id` returns the secret, but only once.

### Rust callers of `myctx-types`

For document writes, replace `Tag::normalize_list` with `Tag::normalize_document_tags`. If you need your own limit on submitted tags, check the count before calling `Tag::merge_list`, which counts only distinct names after normalization.

The list `INLINE_PREVIEW_MIMES` and the function `default_extension_for_mime` are private now. Use `is_inline_preview_allowed` to check a type and `sanitize_filename("", mime)` for a fallback attachment name.

## v0.2.0

Documents and files are now managed the same way. A file has its own readers and can be on several documents, anything can be marked as sensitive, assistants ask once for a whole task, and what you delete goes to a trash first. See [decision 0019](docs/decisions/0019-standalone-files.md).

**The upgrade changes a lot and can rarely be undone without a backup.** Read [the upgrade guide](#upgrade-from-v0110) first.

### Documents and files

- **A file is no longer part of a document.** It has its own page, name, description, prefix, tags, dates, readers and history. It can be on several documents or on none. See [files on a document](docs/sharing.md#files).
- **Sharing a document no longer shares its files, and attaching a file shows it to nobody.** The console asks about the files each time. Who could open a file before the upgrade still can.
- An assistant that shares, stops sharing, moves or restores a document gets a list of the files that did not follow. When it uploads or attaches a file, it hears who cannot see it.
- **Replace** adds a version to a file and keeps its name and readers. Every other upload is a new file, also with the same name. You can rename a file without uploading it again.
- **Trash:** owners can delete documents, files and single earlier versions in the console, and restore them for some days. See [delete and restore](docs/using.md#delete-and-restore).
- **Prefixes** sort the documents and files of a space like folders, such as `Travel/2026`. They give no access.
- Each file is a search result of its own. A document is no longer found by the text of its files.
- The history of a document now also shows the text that was current when you got access, after it changed. Files did that already.
- An owner who leaves a record in their own personal space, or steps down, no longer keeps it there. It moves to the personal space of an owner who is left.
- Only owners can archive or restore a file. Before, everyone who could edit the document could.
- New pages: **Trash**, **Shared with me**, and for each person in **Circles** what they can see through you.
- The console no longer moves, archives, restores, deletes or marks anything that somebody else changed after you opened the question. That also counts for each file that you tick.
- **Done** in the editor also works while the document is being saved. Before, that click could be lost.
- **Copy link** of a file copies the address of its page. Old links to files still work.
- File names can have up to 1024 characters. Before, the limit was 200. A download shortens the name to 255 bytes, which common file systems allow, and keeps the extension.

### Sensitive documents, files and approvals

- **You can mark a document or a file as sensitive.** Its text is encrypted in the database. For that the server needs [two new keys](docs/operations/secrets.md#turn-on-encryption). Nobody finds a sensitive record by its text, also not in the console. Assistants still find it by its title, tags and prefix, but have to ask before they read or change it. For people nothing changes. Secret files became sensitive files. See [sensitive records](docs/sharing.md#sensitive).
- **One question can cover all records of a task.** You choose for each one whether the assistant may only read or also edit, and whether for 10 minutes, one day or until you end it. After a denial it cannot ask for that record again for one day.
- An approval covers the whole record, also after it changes. Before, each change ended it.
- For each assistant you choose what it may do with ordinary documents and files without asking: find, read or edit. This replaces **Allow ordinary files**. An assistant that could not use files before can now find them by name and ask for them, but not read them.
- An assistant can never share, move, archive or delete something sensitive, or make it ordinary. In a circle that holds something sensitive it cannot invite anyone or raise a role.
- **Assistants** (before: **Agents**) shows everything an assistant is allowed to open, what you denied, and what it opened last.

<a name="secrets"></a>
<a name="secret-fields"></a>

### Secret fields are gone

A password now goes into the text of a [sensitive document](docs/using.md#keep-a-password). The upgrade adds the secret fields of a document to the end of its text and marks the document as sensitive:

- The fields come under the heading **Secret fields**, each with its own heading and value. Title, place, people, circles and links stay.
- **Assistants now have to ask before they read any of this document**, not only the fields. If you want its other text open, move the values to a document of their own and make this one ordinary. Its history still has the values, and assistants can then read it.
- A document whose fields were all removed becomes sensitive too, because its history has the old values.
- Each time somebody saved the text or the fields is one version with its original date, so nobody sees older values than before. The versions of these documents are counted again from 1.
- A sensitive document has no other spellings and translations for the search. Assistants can no longer save them for it.
- If you import an email thread again that had secret fields, its text is replaced as before, and the fields are then only in its history.
- The whole text of these documents is encrypted from then on, with the new key of the database. Titles and tags are not. See [what is encrypted](docs/operations/secrets.md#what-is-encrypted).
- **People who can read a document can now also see values that were current when they got access and were replaced later.** Before, they saw only the current value and those saved after. See [what new members can see](docs/sharing.md#what-new-members-can-see).
- The server no longer uses the key for secrets. Only the upgrade does, once.
- The logins of connected sources are encrypted with the new key too, so `MYCTX_SOURCES_KEY` is also needed only for the upgrade.
- `server.allow_secrets` and `myctx db encrypt-secrets` are gone.

### For assistants and API clients

Assistants load the new tools when they reconnect. Prompts, scripts and skills that name these need a change:

| Before | Now |
| --- | --- |
| `get_secret` | Gone. Read the sensitive document or file. If the answer says `needs_approval`, call `create_approval_link` |
| `expected_version` | `expected_revision`, with the `revision` from the last answer. Replacing a file with `upload_file` needs it too |
| `confirm_share_secret` | Gone. Only a person can share or move something sensitive, in the console |
| `has_secret`, `secret_fields`, `secret_files` in answers | `sensitive` and `needs_approval` |
| `file_id` in `manage_document` | The ID of the file as `id` |

- An assistant can start a mail sync or turn on automatic sync only if it may add documents without asking, and files too if the source saves attachments.
- New: `create_approval_link` asks for several records at once, to read or to edit. `prefix` sorts and filters.
- `save_document` with an ID also changes the name, description, tags and dates of a file. `manage_document_links` with the relation `attachment` attaches a file, also one that is on another document.
- Without a `document_id`, `upload_file` and `create_upload_link` make a file of its own. Before, they made a private document for it.
- `search_documents` finds documents and files. `kind` says which. With only a space, or without any filter, it lists documents. `expiring_soon` and the tags in `orient` include files too.
- `manage_circle` needs `context:write`, `vault:write` and `sharing:write` to change, archive or restore a circle and its members, because a circle opens documents and files. Leaving still needs only `sharing:write`.
- If the sign-in misses a scope, `create_approval_link` answers `INSUFFICIENT_SCOPE` and asks the person nothing.
- `move_space` no longer returns `audit_redaction`, because the log holds no texts.
- An import names in `attachments_not_allowed` the files that the assistant may not save.
- New error `APPROVAL_REQUIRED`. The scopes keep their names.
- In the web API, `/api/content/documents/{id}` is now `/api/content/records/{id}`, for documents and files. The routes for secrets are gone.
- The API and MCP tools no longer return the internal address of a stored file. Links to other systems are still returned.

<a name="files"></a>

### File storage

Files with the same contents now share one stored copy. Each file still counts in full against its owner's quota. Files behave the same in every storage backend. See [decision 0015](docs/decisions/0015-shared-contents.md).

- **`myctx gc` is new.** Once a day it removes for good what is overdue in the trash, and stored files that nothing uses. It runs as the database owner in a service of its own. See [the daily clean-up](docs/operations.md#daily-clean-up). `myctx gc-blobs` still does only the second part.
- Importing an email thread again does not add a protected attachment as an ordinary file ([#294](https://github.com/ownrun/myctx/issues/294)).
- New uploads always go to a file store. `files.inline_threshold_bytes` has no effect.
- Moving a protected file to another store no longer ends the approvals to open it ([#219](https://github.com/ownrun/myctx/issues/219)).
- `migrate-blobs` and `keys rotate-gen` record the size of old files that had none. These files then count against the quota.
- Text imported from Paperless-ngx is still there after a file is archived and restored. Before, it was lost if myctx could not read the text from the file itself.
- `gc-blobs` cannot delete contents that an upload to an unencrypted local store is about to use ([#227](https://github.com/ownrun/myctx/issues/227)).
- Reading a whole file from an unencrypted local store fails if its contents were damaged on disk. Uploading the same contents again repairs them. `gc-blobs` no longer scans such a store again for every 1000 files ([#228](https://github.com/ownrun/myctx/issues/228)).
- The worker always reads the text of `.txt`, `.json` and other text files for search if they are stored unencrypted and not sensitive. Before, it needed the PDF service or semantic search. After the upgrade, it also reads the files that you already have. See [what it reads](docs/operations/search.md#index-pdf-text-and-scans).
- The optional PDF service is gone, with `compose.pdf.yaml` and `MYCTX_PDF_EXTRACTOR_URL`. Text that it saved stays searchable. New PDFs are found by their name and description, or by the text that Paperless-ngx supplies. Text files in an encrypted store and sensitive files are now read only with semantic search for files.
- Uploads to an encrypted local store no longer wait or fail while `gc-blobs` or `keys` runs. The file `.maintenance.lock` is gone. In an existing store it does nothing, and you can delete it if you will not go back to an older version.
- You can cancel your own unfinished upload in several parts, also after you lost access to its place. Before, it counted against your limit of open uploads until it expired.
- If `keys rewrap` on a local store was stopped halfway, the next run names the leftover file to delete. The old key still works.
- `migrate-blobs`, `verify-blobs` and `keys rotate-gen` count stored contents instead of files. In their JSON output, a failure has `sha256` and `uri` instead of the file ID.

### Database setup

- `myctx db bootstrap` can set up a database with any name, and work with an administrator that is not called `postgres`. Use `--database` or `PGDATABASE`, and `--admin-user` or `POSTGRES_USER`. If your setup job already has one of these variables, check that its value is right. Before, the job ignored them.
- `myctx db roles-sql` is now `myctx db setup-sql`. The old name still works. It prepares the whole database: roles, extensions and the owner. Running it again corrects the settings of the roles.
- Only the database owner, the server, superusers and the administrator that ran the setup can connect to the myctx database.
- The server uses one database role for requests, `myctx_user`, and the schema `vault` is gone. Your own SQL and reports need the new tables, `context.records` and those beside it.
- The database checks names, titles, roles, email addresses, file types and similar texts with the same rules as the server. `myctx db migrate` stops without changing anything if a stored value breaks one of them, and names the rule.
- Commands that work on data, such as `myctx gc-blobs` and `myctx users`, stop if the database belongs to another version of myctx. `myctx db check` now fails in that case too.
- `myctx db check` and the start of the server now do the same check of the roles and rights in the database, and list everything that is wrong. They also find roles with too many rights, a wrong database owner and the right to create objects.
- `myctx db migrate` restores changed rights on tables and functions. Before, it did nothing if the version was the same.

### Background jobs

`myctx serve` no longer runs background jobs. The new command `myctx worker` indexes files and documents, syncs sources and deletes expired data. To run everything in one process as before, use `myctx serve --with-worker`. The image does this unless you give it another command. If a job fails for good, the whole process now ends with an error, so that the service restarts. See [background jobs](docs/operations.md#background-jobs).

A source no longer reports "already in progress in another process" for a while after its sync was cancelled at the wrong moment.

### Limits

- A search can filter by up to 50 tags, as many as a document can have. Before, the limit was 10 in the web console and 20 in the MCP tool.
- The MCP tool can archive up to 100 documents at once, like the web console. Before, the limit was 50.
- A document text can have any length. Before, the limit was 250,000 characters. Search finds every word of a long text and shows the best place, and the console shows the text to its end. What remains is the size of one request, about 2 million Latin characters by default (`mcp_max_request_body_bytes` under `[server]`), the time of a save and your storage quota. If a save is too large or takes too long, the message says what to do.
- Semantic search indexes a long text or file in steps and saves each step. Before, a slow encoder could need longer for one text than the worker may keep it, and then it started again from the beginning. An embedding budget is now also used step by step. If a text becomes sensitive while it is being indexed, the rest of it is no longer sent to an outside service.
- Every reason for a change can have up to 500 characters. Before, the MCP tools and imports allowed 200.

### Keys in memory

- Every myctx command turns off its own core dumps, because its memory can hold keys. On Linux, only root can attach a debugger to it.
- The systemd units keep myctx out of swap. If you have your own copies, add `MemorySwapMax=0` and `LimitCORE=0` to them, then [make the unit of the worker again](docs/server-installation.md#systemd-worker). On a Docker host, [turn off swap or encrypt it](docs/operations/storage.md#protect-store-credentials).

### Sign-in

- If the sign-in service starts after myctx, as in the one-click installation, people can sign in about 5 seconds after it is ready. Before, sign-in could fail for a minute after every start.
- Removing a sign-in identity that is already gone answers "not found". Before, the server reported an internal error.

### Upgrade from v0.1.10

**Read these steps in the [changelog of v0.2.0](https://github.com/ownrun/myctx/blob/v0.2.0/CHANGELOG.md#upgrade-from-v0110).** Its links lead to the guides, commands and names of settings of that version.

These steps go with the [upgrade commands](docs/operations.md#upgrade) for your setup.

**1. Tell people.** After the upgrade, someone who can read a document can also see the secret values that were current when they got access, even if you replaced them since. If somebody should not see such a value, remove their access before the upgrade.

An assistant without **Allow ordinary files** also finds the names of all files that its person can open. To hide them, limit it to chosen documents or circles before the upgrade.

**2. Back up.** Stop myctx, then back up the database, the file stores, the configuration and, separately, the keys for secrets and sources. [Test that you can restore it](docs/operations/backup-and-restore.md#restore-a-backup). This is usually the only [way back](#go-back-to-v0110).

**3. Check the free disk space.** The migration copies most of the database in one step. Have about as much free space as the database is large, and the same again for the write-ahead log of PostgreSQL if both are on one disk. This is an estimate. The query shows the size:

```sql
SELECT pg_size_pretty(pg_database_size('context'));
```

If the space runs out, the migration fails and nothing is changed. PostgreSQL itself can stop until you free some space.

**4. Change your setup.**

- If your server has secret fields, secret files or connected sources, or if you want sensitive records, [make a server key and a recovery key](docs/operations/secrets.md#turn-on-encryption). The server no longer reads `MYCTX_SOURCES_KEY`. With `[sources]` enabled it does not start without `MYCTX_SERVER_KEY` or `MYCTX_SERVER_KEY_FILE`.
- Delete `allow_secrets` from your configuration. In the standalone stack, it is in `compose.yaml`. myctx does not start with a setting it does not know.
- If you use the PDF service, remove `compose.pdf.yaml` and `MYCTX_PDF_EXTRACTOR_URL`.
- If you start `myctx` by hand in a folder with a `.env` file, load that file in your shell first. `myctx` no longer reads it. Docker Compose and systemd still pass on their settings as before.
- If you run Docker Compose from a checkout, its folder is now `self-hosting/docker` instead of `examples/integrations/docker`. Move your own files after you check out the new version. From the top of the checkout:

  ```sh
  mv examples/integrations/docker/{.env,config.toml,secrets} self-hosting/docker/
  ```

  Move your `Caddyfile` and override files too, if you have any, and change the path in your own scripts, such as backups. The database and the files stay, because Docker finds them by the name `docker` of the folder. To go back to v0.1.10, move the files back.
- The installer without a checkout moved from `one-click-deploy/` to `self-hosting/installer/`. Its old address and copies of the old `install.py` or `cloud-init.yaml` no longer work.
- Get the new Compose or systemd files. There are two new services:

  | Setup | [Worker](docs/operations.md#background-jobs) | [Daily clean-up](docs/operations.md#daily-clean-up) |
  | --- | --- | --- |
  | Compose | Service `worker` | Service `gc` |
  | systemd | [Add the unit](docs/server-installation.md#systemd-worker), or add `--with-worker` after `serve` in the unit you have | [Add the timer](docs/server-installation.md#systemd-gc) |
  | One-click Compose, Coolify, Dokploy | Nothing to do | Service `gc` in the new Compose file |
  | Railway | Add `--with-worker` after `serve` | Service `gc`, [with a limit](docs/operations.md#daily-clean-up) |
  | Your own | Run `myctx worker`, or add `--with-worker` after `serve` | Run `myctx gc` once a day |

  Settings that you added to `myctx` in an override file of your own also belong to `worker`. Settings of file stores also belong to `gc`.
- If your proxy limits the size of requests, copy the new routes from the [example rules](docs/server-installation.md#enable-https). Otherwise uploads and long notes can fail.
- Stop your own scheduled jobs that run `myctx gc-blobs`, and make sure that your backup job and the new daily clean-up [never overlap](docs/operations/backup-and-restore.md#back-up-the-instance).
- If another login uses the database, for example for backups or monitoring, run `GRANT CONNECT ON DATABASE context TO` that login once after the migration.

`myctx gc-blobs` of v0.1.10 or earlier stops with an error on the upgraded database and deletes nothing. Remove old jobs that run it.

**5. Migrate.** If your server has secret fields or connected sources, `myctx db migrate` or the setup job needs their old keys this one time, besides the new ones. See [give the keys to the upgrade](docs/operations/secrets.md#give-the-key-to-the-upgrade). If the key for secret fields is lost, [delete the fields first](docs/operations/secrets.md#if-the-key-is-lost), while the database is still the old one. If the command stops, it has changed nothing:

- A text has more than 250,000 characters, or would have with its secret fields: shorten it with the old version, or move a part of it to another document. After the upgrade there is no limit.
- A value or its key cannot be read: see [if the upgrade stops](docs/operations/secrets.md#if-the-server-does-not-start).
- Secret values are not encrypted: [encrypt them](#encrypt-existing-secrets) with v0.1.10.
- A file has no valid checksum, or a text breaks a rule: correct what the message names and run it again.

This is what the migration does to your data:

- [Secret fields](#secret-fields) go into the text of their document, which becomes sensitive. Secret files become sensitive files.
- Files keep their IDs, versions and readers. Old links to files and documents still work.
- Files of archived documents become archived too. An archived document still shows them. When you restore it, also tick its files, or they stay in the archive.
- Links between two documents that you called `attachment` are now called `attached_document`. If the same two documents have a link with that name already, it gets a number, such as `attached_document_2`.
- **Always allow** for a file stays as reading until you end it. All other approvals, open questions, and links to upload or download that an assistant made end.

**6. Start `myctx`**, and then the worker. Sign in and open a document, a file and a document that had secret fields.

**7. Start the daily clean-up.** Its first run finds an empty trash. But it deletes stored files that nothing uses any more, and where the same contents were stored more than once, all copies but one. So it can take longer and delete more than later runs. If you have an encrypted store, check first, as the [database owner](docs/operations.md#run-administration-commands), that the copies in use are good:

```sh
myctx verify-blobs --all-stores
myctx gc --dry-run
```

Then start the service `gc` or the timer. The service cleans up at once, the timer at its next time.

**8. Tidy up**, when it applies to you:

- If you ever made an imported attachment secret, look for ordinary copies that a later import added. Open each file that this lists, and choose **Mark as sensitive** or delete it.

  ```sql
  SELECT DISTINCT f.space, f.title, f.id
  FROM context.records f JOIN context.record_versions v ON v.record_id = f.id AND v.replaced_at IS NULL
  WHERE f.kind = 'file' AND NOT f.sensitive AND f.deleted_at IS NULL AND EXISTS (
    SELECT FROM context.records s JOIN context.record_versions w ON w.record_id = s.id
    WHERE s.kind = 'file' AND s.sensitive AND s.space = f.space AND w.checksum = v.checksum
  );
  ```

- If you had set `files.inline_threshold_bytes`, remove it from `config.toml`. Small files that are already in the database still open, but are not encrypted there. To move them into a store, run this with the name of your store. They cannot be moved back.

  ```sh
  myctx migrate-blobs --from database --to STORE
  ```

- Once you are sure that you will not go back, run `DROP ROLE myctx_vault` as `postgres`, and [throw the old keys away](docs/operations/secrets.md#back-up-the-key). Keep them as long as you keep a backup from before the upgrade.

<a name="go-back-to-v0110"></a>

**To go back to v0.1.10**, [restore the backup](docs/operations/backup-and-restore.md#go-back-to-a-backup) with the old image or binary, the old configuration and the key. If the daily clean-up or `gc-blobs` has run since, restore the file stores too. What was saved since is lost. `myctx db revert` works only right after the upgrade, and not if there were secret fields. Otherwise it stops and changes nothing. To open an encrypted local store made with this version, v0.1.10 needs an empty file `.maintenance.lock` with mode `0600` in it.

## v0.1.10

This release encrypts secret values in the database and moves the access rules into readable files. The upgrade needs a few extra steps and a short stop. Back up first.

### Upgrade from v0.1.9

Follow the [upgrade guide](docs/operations.md#upgrade), with these extra steps while myctx is stopped:

1. Rename the duration settings in `config.toml`. The new server does not start with the old names. Files made from the v0.1.9 template have these four under `[auth.sessions]`:

   | Old | New |
   | --- | --- |
   | `idle_ttl_secs = 604800` | `idle_ttl = "7d"` |
   | `absolute_ttl_secs = 2592000` | `absolute_ttl = "30d"` |
   | `eligibility_recheck_ttl_secs = 86400` | `eligibility_recheck_ttl = "24h"` |
   | `fresh_auth_ttl_secs = 600` | `fresh_auth_ttl = "10m"` |

   Change every other setting that ends in `_secs` or `_ms` the same way. Remove the ending and write the value with its unit, such as `"500ms"` or `"30s"`.
2. Before you run `myctx db migrate` of the new version, run the one of the last version before the migrations were combined. No release contains it, so build it:

   ```sh
   git checkout 7ee2529d61399fd9d8463b369ec0640b461fa8ec
   cargo build --release --locked -p myctx
   DATABASE_URL="postgresql:///context?host=/run/postgresql" target/release/myctx db migrate
   ```

   Then return to the new version and continue with the upgrade guide. This step cuts file names to 200 characters, including the extension. Without it the new `myctx db migrate` stops and changes nothing.
3. If your server ever stored secrets, [encrypt them](#encrypt-existing-secrets) after `myctx db migrate`.

### Encrypt existing secrets

If your server ever stored secrets, do this during the [upgrade](docs/operations.md#upgrade), after `myctx db migrate` and before you start the server. It does not start while readable values remain.

1. Do steps 1 to 3 of [Enable secrets](https://github.com/ownrun/myctx/blob/v0.1.10/docs/operations/secrets.md#enable-secrets): create the key, back it up and set its variable. Without the key, the secrets are lost.
2. Encrypt the values.

   With Docker Compose, from `examples/integrations/docker/`:

   ```sh
   docker compose run --rm \
     -v "$PWD/secrets/owner_url:/run/secrets/owner_url:ro" \
     -e DATABASE_URL_FILE=/run/secrets/owner_url \
     myctx db encrypt-secrets
   ```

   On a host. The database owner may not read the key file, so root passes the key on:

   ```sh
   sudo sh -c 'MYCTX_SECRETS_KEY=$(cat /etc/myctx/secrets_key) \
     DATABASE_URL="postgresql:///context?host=/run/postgresql" \
     runuser -u context -- /usr/local/bin/myctx db encrypt-secrets'
   ```

3. Start the server and reveal one secret in the console to check it.
4. Older backups still contain readable values. This includes database dumps, restic and disk snapshots, and archived WAL. Keep the last backup from before the upgrade until you are sure that you will not go back to v0.1.9. Then delete all of them. Automatic cleanup can keep snapshots for months.

Approvals and version history stay as they are. If the command stops early, for example because a backup is still running, run it again with the same key. To go back to v0.1.9 afterwards, [restore the backup](docs/operations/backup-and-restore.md#go-back-to-a-backup) from before the upgrade.

### Changes

`myctx db migrate` now changes everything in one transaction. If an upgrade fails, the database stays as it was. The roles from `myctx db roles-sql` must exist first, as the setup guide already says.

The history now records who made a change by their account, not by their name. After a rename it shows the current name, and someone who takes the old name no longer appears in it. The Console shows "administrator or server" when a change was not made by a person. The API and MCP tools return an empty name then.

No username or circle name is reserved any more, so `spaceship` and `postgres` are fine.

The access rules are now readable files in [`crates/myctx-schema/sql/rules/`](crates/myctx-schema/sql/rules/), one for each topic.

Secret values, including their earlier versions, are now encrypted in the database. A copy of the database no longer reveals them. Servers that use secrets need a [new key](https://github.com/ownrun/myctx/blob/v0.1.10/docs/operations/secrets.md) and one extra step during the upgrade.

`auth.external_as.introspection_url` may now be on a private address. Before, the server accepted the setting but then rejected every token.

`myctx healthcheck` no longer goes through a proxy set with `HTTP_PROXY`.

`myctx --version` prints the version.

The one-click install with bundled sign-in now uses Rauthy 0.38.5, which fixes several [security problems](https://github.com/sebadob/rauthy/releases/tag/v0.38.5). An existing install keeps its version until you change it: [back up](docs/operations/backup-and-restore.md#back-up-the-instance), set the image tag in its `rauthy.yaml` to `0.38.5` and run `docker compose up -d --wait`. For a new install, download `install.py` again, because an older copy looks for a file that has a new name.

Text files that are not UTF-8 are now indexed as far as they can be read. A file that cannot be read at all, such as a damaged PDF, is tried again once a day instead of every minute.

The space menus on Documents and Files offer the spaces of documents that others shared directly with you, also when you are in no circle. The filter on Files keeps its focus when you clear it.

An upload link works again at once after a request with an invalid `expected_sha256`.

With `RUST_LOG` set to `trace`, or to `trace` for `async_imap`, the server wrote IMAP passwords to its log in plain text, and could write emails too. It no longer can at any level. The default and the documented settings were not affected. If you used trace logging with an email source, delete those logs and change the mailbox password.

PostgreSQL now refuses an assistant when the server does not pass on its ID. Before, such a mistake in the server would have lifted the assistant's limits. No such mistake is known. Stop myctx before you upgrade the database, because mail sync and indexing in older versions fail with the new rule.

PostgreSQL now also decides who can reach a mail or Paperless source, as it already does for documents. Before, only the server checked that. An older server does not start on the upgraded database.

`myctx db bootstrap` now also sets up servers whose administrator is not a superuser, as on managed PostgreSQL. It needs the administrator password only for the first setup, never sends the passwords it sets in readable form, and reports a wrong owner password. If it reports that `myctx_mcp` is disabled, an older version was interrupted during setup. The message says how to continue.

A resumable upload no longer stays blocked for up to five minutes when the connection drops just as a part begins.

The server now starts only if the database has exactly the migrations and access rules of its version. Otherwise it names the first migration that is missing, failed or changed, or the newest one that it does not know. Run `myctx db migrate` before you start a new version.

Secret fields are easier to find. A search for `password wifi` or `home wifi password` now finds the field `wifi_password` in the note **Home**. When secrets are enabled, `get_document` lists the names of a document's secret fields in `secret_fields`, so an assistant no longer has to guess the name for `get_secret`.

Mail and Paperless sources and sign-in endpoints now refuse every IPv6 address outside `2000::/3`, the block that public addresses come from, and also the reserved ranges `2001::/23` and `3fff::/20` inside it. `sources.allowed_private_hosts` accepts IPv6 addresses with or without brackets for both source types.

The server now also refuses to start when it holds only some of the table permissions it needs. Before, one of them was enough to pass the check, and saving or signing in could fail later.

`myctx keys drain-uploads` now fails if it could not remove an upload's data from S3. Before, it only logged a warning, and a script that followed the key compromise guide went on. A second run does not retry the removal, so remove the data at the listed keys by hand.

PostgreSQL now enforces the same length, trimming, casing and control-character rules as the server for document spaces, titles, tags, external and user keys, attachment and upload filenames, and IMAP folder cursors. Any existing rows outside those limits are normalized in place during `myctx db migrate` without changing document versions, history or update times.

## v0.1.9

This release fixes several security problems. Back up first and read the steps below, because some settings and permissions change.

### Before you upgrade

1. If `files.download_ttl_secs` is above 3600, lower it. Otherwise the new server does not start.
2. Run the query under **Check document keys** and keep the result. After the upgrade it no longer finds these documents.
3. Commands for the database owner now need a direct login as `context`. They refuse `postgres`, the administrator of a managed database and `SET ROLE context`. If you connect with a password and `context` has none, set one as the administrator. If you ever ran `myctx db migrate` with another login, the upgrade stops with a permission error. Back up and [restore as `context`](docs/operations/backup-and-restore.md#restore-a-backup) into an empty database first.
4. Stop every server on an older version, then follow the [upgrade guide](docs/operations.md#upgrade). Take `roles.sql` from this release if you apply it again, and run `myctx db migrate` after it.

Afterwards, sign in again with the assistants that need more permissions than before:

- To manage circles: `sharing:write`.
- To sync mail or turn on automatic sync: `context:write`, and `vault:write` if the source saves attachments.

If your provider issues only standard scopes, add these to `default_scopes` in `config.toml` instead and restart. `sharing:write` and `context:write` also need `context:read`, and `vault:write` needs `vault:read`. This gives them to every assistant whose token has no myctx scopes.

To go back to v0.1.8, see [undo an upgrade](docs/operations.md#undo-an-upgrade). It reopens the problems fixed here.

#### Check document keys

List documents in personal spaces that others can still read and whose key someone else may have chosen. Run this as the database owner:

```sql
SELECT d.id, d.space, d.external_key, d.created_by
FROM context.documents d
JOIN context.users u ON u.username = d.space
WHERE d.external_key IS NOT NULL
  AND (d.created_by <> d.space OR EXISTS (
    SELECT FROM context.audit_log a
    WHERE a.document_id = d.id AND a.table_name = 'context.documents'
      AND 'external_key' = ANY(a.changed_fields) AND a.changed_by <> d.space))
  AND (EXISTS (SELECT FROM context.document_members m WHERE m.document_id = d.id AND m.user_id <> u.id)
    OR EXISTS (SELECT FROM context.document_circles c WHERE c.document_id = d.id));
```

If the owner of the space does not recognize a key, check the body and history of that document for text saved there by mistake. You do not need to clear the key. The upgrade gives it to the person who last set it, so it no longer affects anyone else's saves. Documents of a renamed user can appear even when that user chose the key.

### Security

- **Document keys.** A user could place a document they could still read in another user's personal space under a chosen `external_key`. The other user's next save under that key then went into the shared document. Keys now belong to the person who set them. This needed an account on the same server and a guessed key.
- **Former owners.** Someone who was giving up or losing ownership of a document could regain access, even as an owner, by sharing it again at the same moment with themselves or one of their circles. PostgreSQL now checks ownership again after it has locked the document.
- **File links.** Anyone who saw a link to an ordinary file from an assistant could open the file until the link expired. These links now need a sign-in and access to the file. They hold no token and work for as long as the person can read the file. Links issued before the upgrade stop working. The link for an approved download of a protected file still holds a token. It works once, without a sign-in, until it expires, so keep it private.
- **Circles.** An assistant limited to selected documents could archive, restore or change the settings of a selected circle that its user owns, which changes who can open the linked documents. This now needs `sharing:write` instead of `context:write`. Inviting, changing or removing members no longer needs `context:write` as well. `context:read` and `sharing:write` are enough.
- **Database login.** The runtime login could become the database owner through a temporary type. It can no longer create temporary objects. The migration applies this when `context` owns the database, as in every documented setup. Otherwise, run `REVOKE TEMPORARY ON DATABASE <name> FROM PUBLIC` as the database owner.
- **Database owner.** Someone who controls `context` could become the PostgreSQL administrator when an operator ran `roles.sql` or `myctx db bootstrap` again, or restored a backup as `postgres`. Neither runs code that `context` can change any more. Restore with the [new commands](docs/operations/backup-and-restore.md#restore-a-backup).
- **Unsaved edits.** Document edits that had not reached the server stayed in the browser tab after sign-out. The next person to sign in in that tab was offered them if they could edit the same document. They now belong to one person and are deleted at sign-out, or when the console finds that the session has ended. Check that your edits are saved before you sign out.

### Secrets and assistants

Inviting someone to a circle or restoring it now asks first when a document in the circle has a secret. Assistants get `SECRET_SHARE_CONFIRMATION_REQUIRED` and repeat the call with `confirm_share_secret` after the person agrees.

A request to read a secret now also shows the document's earlier title if it was renamed since the secret was saved or shared with you.

Owners of a document now see who read its secrets, when and through which agent. The list shows the latest 50 reads since the owner got access, including reads from before the upgrade that are still in the logs. Opening a secret file in the console is not recorded.

Turn on **Limit new agents** under **Agents** to give agents that connect for the first time no access until you select documents for them.

An assistant that gives no name and identifies itself with a web address is now listed by its host name, such as `example.com`. The upgrade also renames assistants already listed by their address, except those you named yourself. **Details** in an approval request still shows the full address.

Links to approve a secret are shorter and start with `/a/`. Links issued before the upgrade still work until the request expires.

### Documents and files

Each person now has their own document keys. Nobody else can see your `external_key` or change it. In a circle, a save under a key that another member uses there is refused with the ID of that document. Update it by ID with the same `external_key` to use the key too. A key ends when its document leaves the space, and restoring an archived document no longer fails when a newer one has its key. See [the design](docs/decisions/0008-document-keys.md).

The migration gives each existing key to the user who last set it. It drops a key and logs a warning when it cannot identify that user. Email and Paperless keys stay as they are.

Saving a document by `external_key` keeps the body, tags and dates that the request leaves out. Send an empty value to clear the body or tags, and use `clear_fields` with the document ID to clear a date. Importing part of a saved email thread is now refused instead of dropping the messages left out.

A document that never ends now has no end date. The upgrade clears start and end dates after 9999-12-30 22:00 UTC, such as 9999-12-31, and infinite ones. New ones are refused. The audit log keeps the original values.

Agents and scripts can download files without a browser, in one request or in chunks. `get_file` now also returns `raw_download_url` and `raw_download_header`. Send the header with the request and keep it private. It works for five minutes, then the agent calls `get_file` again. See [the design](docs/decisions/0009-large-file-delivery.md).

The default `files.download_ttl_secs` is now 300 instead of 900. It also covers approved downloads of protected files. The highest value is 3600.

The upload form works in Chrome again, which refused it with `403`.

### Search, accounts and console

Semantic search can use DeepInfra, Novita, OpenRouter, OVHcloud or SiliconFlow as well as Cloudflare. They run the same model, so [changing host](docs/operations/search.md#change-host) keeps the stored vectors. `myctx embeddings check` tests a provider first. When a provider fails during a search, the server now logs why.

`myctx users merge` keeps the dates on which the old account got access. Before, the merged account could lose sight of older versions. Earlier merges are not repaired, but the versions are still in the audit log.

Each person who becomes a joint owner of a document now has an entry in the audit log.

Startup no longer reads the whole audit log, which could stop a server with a long history from restarting.

The console now stops you from leaving circles, connectors or agent settings with unsaved changes. Long result lists in the command palette no longer overlap, and menus on phones no longer open behind other bars. Menus and side panels work better with a keyboard and screen reader. **Email Feed** is now always called **Feed**.

## v0.1.8

Attachment previews for long files now index word lists by page section so search can generate excerpts without reading entire pages.

The WebAssembly console builds on demand instead of committing generated assets to Git, splits stylesheets into ordered domain partials, decomposes shell, feed, document, and file views into reusable `myctx-ui` components and testable models, and caches the web build stage in CI.

## v0.1.7

The embedded Web Console now runs on Leptos WebAssembly with unified UI widgets and pure-Rust Chrome end-to-end browser tests, replacing the Svelte frontend.

Each embedding model now supports its own semantic distance cutoff (`max_distance`) instead of sharing a single global threshold, backed by search relevance regression tests.

## v0.1.6

Checked file access once per query when searching files.

Replaced explicit `for` and `while` loops across workspace crates and tests with iterator combinators and `StreamReader`, and enforced functional iteration with Dylint.

## v0.1.5

Unified keyword ranking and document grant checks onto a single search path, indexed long attachment pages with trigrams and word matching, and disabled PostgreSQL JIT compilation inside user transactions to lower search latency.

Added opt-in unauthenticated MCP tool listing, made backchannel logout retryable, preserved typed Rust errors (enforced with Dylint), and refreshed Rust dependencies.

Completed Leptos WebAssembly frontend feature, visual, responsive, and interaction parity across documents, files, circles, sources, approvals, and settings.

## v0.1.4

Batched semantic search access checks in PostgreSQL and deferred attachment resolution until after hybrid rank fusion.

Enforced Rust workspace dependency boundaries with `cargo-strata`, enabled additional Rust and Clippy correctness lints across all targets with zero lint suppressions, and matched S3 blob error variants explicitly.

Expanded the Leptos WebAssembly frontend with strict-CSP styling, shell/auth parity, and upload guards, and sped up Compose startup verification and PR WebAssembly builds.

## v0.1.3

Sped up keyword ranking by rendering attachment excerpts only for the final page, streamed semantic scores, and accelerated permission checks for small agent selections.

Adopted validated domain types and closed-set enums across wire, server, and web crates, denied explicit panics across Rust targets, and returned typed errors from remaining runtime invariant checks.

Moved PostgreSQL migrations and SQL suites into a dedicated `postgres/` package and separated HTTP/MCP unit tests from database and worker tests.

## v0.1.2

Added `MYCTX_CONFIG_TOML` inline configuration support and zero-checkout deployment guides in `one-click-deploy/README.md`, built on the `myctx db` bootstrap CLI.

Fixed filtered search, precomputed searchable names, shared document grants across keyword ranking, and moved embedding updates onto a PostgreSQL queue with worker lease protection against stale publication.

File links and connector setup drafts now survive a server restart and work across [replicas](docs/architecture.md#where-data-lives). Drain old instances before switching traffic. Links and drafts issued by the previous version lived in memory and must be reissued after shutdown.

A single upload started before link expiry can finish while it makes progress. A retry of a completed single upload reports a conflict. The upload page distinguishes completed uploads, multipart uploads already started and exhausted retries. Repeating multipart initialization with the same link and declaration resumes the open session. Filtered email searches include only messages from the current query.

Upload checks no longer fetch the document title. For Rust callers of `myctx-files`, `verify_upload_preflight` now returns `Result<(), AppError>`. Form and raw upload parsing is internal to `myctx-http`.

Rust callers now mount file links through `myctx_http::file_links` and authentication routes through `myctx_http::oauth`. `myctx-files` accepts part streams and returns `UploadCompletion` on completion. Match `AppError::Upload` and `UploadErrorCode` for upload failures. The HTTP endpoints and response formats are unchanged.

## v0.1.1

Attachment text search now indexes extracted file pages with trigrams and defers document previews until after pagination. Embedding models can be registered and backfilled before switching semantic search over to the new model.

**Compose upgrade:** The example stack now requires an explicit `MYCTX_IMAGE`. If you used the automatic `latest` fallback, [select the image](docs/server-installation.md#choose-an-image) for your current version in `.env` before replacing the Compose file. Follow the [upgrade guide](docs/operations.md#upgrade) when ready to change versions.

Registration, identity linking and invitations validate verified OIDC addresses before storing them. Existing users can still sign in by issuer and subject if their provider sends an unusable email address. Oversized addresses are rejected instead of shortened. Local sign-in addresses at `localhost` remain supported.

Paperless tag filters and connection tests now read the full tag catalog. Unfiltered searches skip tag lookups for untagged results and stop once all referenced tags are found. Incomplete lookups report an error. Email imports use the document title limit and preserve the previous matching keys for messages without a Message-ID.

Uploads reject filenames that exceed the storage limit, including any extension required by the detected file type. Share-link uploads without a filename use "upload" with the detected extension. Supplied filenames must have a valid basename without embedded control characters. External attachment imports still shorten names to fit.

Email and Paperless imports now report invalid tags and reject merged tag sets that exceed the document limit. Scheduled email sync uses the same limit and retries the affected message after the rules are corrected. Paperless requires a name for every tag on a document before importing it.

Rust callers should handle the `Result` from `InviteTtlSeconds::from_hours` and the email and Paperless document preparation functions. Use `Tag::merge_list` in place of `normalize_tag_list` when combining tags from several sources.

File uploads now reject overlong or multiline audit reasons. Blank reasons still use the upload method's default. Rust callers can use the optional validated reason on `UploadCap` or call `reason_or` to supply a default.

The `myctx-console` crate is now `myctx-http` and re-exported from `myctx` as `myctx::http` in place of `myctx::console`. Rust callers of `myctx-http` should use `ConsoleState` in place of `SourcesState`. Pass optional source services through `Option<SourcesHandle>` in both the HTTP layer and `ServerComponents`.

Use `FilesState::with_registry` to build file services and pass `files.transfers.clone()` to `ConsoleState`. The shared `FileTransfers` replaces the separate multipart service and transfer semaphore. Raw uploads return HTTP 503 when no transfer slot becomes available within the shared wait limit.

Rust validation helpers and limits now live on their types. For editor limits, use `DocumentTitle::MAX_CHARS`, `Tag::MAX_CHARS`, `Tag::MAX_PER_DOCUMENT` and `ShortDescription::MAX_CHARS`. Other limits are private. Use `Tag::normalize_document_tags` for document writes, `SourceName::try_new` for connector names, and `Username::derive_candidate` for username defaults.

Use `try_new` for strict validation on `ShortDescription`, `DocumentTitle` and `DisplayName`. Call `try_truncated` to allow shortening at a character boundary. Both constructors reject embedded control characters. Upload descriptions now follow this rule even when an invalid character would have been dropped. Upload links require a strict description at creation and store a `ShortDescription` in `UploadCap`.

## v0.1.0

Initial public release of `myctx`.

- **Versioned documents and attachments:** Save, edit, link, and search Markdown notes and attached files across AI assistants and the embedded Web Console with full revision history and optimistic locking. See [daily workflows](docs/using.md).
- **PostgreSQL 18 row-level security and circles:** Enforce personal, direct, and shared circle access inside PostgreSQL across static runtime roles (`myctx_mcp`, `myctx_user`, `myctx_vault`). See [sharing and access](docs/sharing.md) and [architecture](docs/architecture.md).
- **Vault secrets and per-assistant approvals:** Protect secret fields and secret files behind explicit Web Console approvals (one-time or persistent per OAuth client), with optional per-assistant document and circle scoping. See [vault access and attachments](docs/sharing.md#vault-access-and-attachments).
- **Post-quantum encrypted blob storage:** Store attachments locally or on S3-compatible object storage with hybrid PQ `age` envelope encryption (`LCB2`), online key rotation, verification, and garbage collection. See [encrypted blob storage](docs/operations/storage.md).
- **Unified lexical and semantic search:** Search across document titles, bodies, filenames, descriptions, secret field names, and extracted text, with optional `pgvector` embeddings and local PDF/OCR extraction. See [search, OCR, and semantic search](docs/operations/search.md).
- **External OAuth 2.1 / OIDC and connectors:** Authenticate MCP clients and Web Console users via an external OAuth 2.1 / OIDC provider, and import threads or documents from IMAP and Paperless-ngx sources. See [setup](docs/server-installation.md).
