# Keys for sensitive records

<a name="secret-values"></a>

[Operations hub](../operations.md) | [Sensitive notes and files](../sharing.md#vault-access-and-attachments) | [Upgrade](../operations.md#upgrade)

The text of a [sensitive](../sharing.md#sensitive) record and the logins of connected accounts are encrypted in the database, and so are the subject, sender and place of mails that were [moved in a mailbox](../permissions.md#move-mails), and the subject and addresses of drafts. For the logins and these mails the server needs one key, the main key, which the container setups make themselves. For sensitive records it also needs a restore key, which you make once.

<a name="what-is-encrypted"></a>
<a name="1-what-is-encrypted"></a>

## 1. What is encrypted

| Data | How it is stored |
| --- | --- |
| Texts of sensitive notes and descriptions of sensitive files, all versions | Encrypted |
| Text inside sensitive files | Not saved in the database |
| Passwords and tokens of [connected accounts](../operations.md#enable-imap-or-paperless-ngx) | Encrypted |
| A mail waiting for a click to send | The sender, recipients, subject, text, exact message and references to the original are encrypted together. The reason and IDs are readable. Answering removes the message from the request. Earlier backups can still contain it |
| The list of a [password manager](../using.md#password-manager), and a request that waits for the phone | Encrypted. Pending phone requests are stored in an `UNLOGGED` table and omitted from logical `pg_dump` backups (disk or volume snapshots still include them). The number of items is readable in the log of the connected accounts, and the IDs of the items that an assistant asked for in the log of the account. A secret that an assistant gets is not saved |
| Titles, tags, prefixes, dates, reasons for changes and notes on links, also of sensitive records | **Readable** in the database and its backups |
| Texts of ordinary notes and files | **Readable** in the database and its backups |
| Uploaded files, also sensitive ones | Readable in the default local store. Encrypted only in an [encrypted store](storage.md) |

This protects a copy of the database and its backups. It does not protect against somebody who controls the running server, because the server can open every text. Encrypt the disk and the backups too.

The same text always looks the same when it is encrypted for the same record. So somebody with a copy of the database can see that a record has its old text again, but not what it says.

<a name="keys"></a>

### 1.1 The keys

| Key | What it does | Where to keep it |
| --- | --- | --- |
| Main key | Opens the data key when myctx starts | On the server, outside the database and its backups |
| Restore key | Opens the same key without the server | **Not on the server.** In a password manager and on paper |
| Data key | Encrypts the texts and logins | In the database, sealed for the two keys above. myctx makes it |

If you lose the main key, the restore key replaces it. **If you lose both, nobody can open the sensitive texts and logins again.**

| The server has | Connected accounts | Sensitive records |
| --- | --- | --- |
| No key | Off | Off |
| Only the main key | Work | Off, and the message says why |
| Both keys | Work | Work |

**Why nothing can be sensitive without a restore key:** if you lose the main key, people can enter a login again, but nothing brings back a text. Everything else works without any key.

<a name="turn-on-encryption"></a>

## 2. Make the keys

**Containers:** the setup makes the main key in a volume of its own, `keys` in the standalone stack and `myctx_keys` in `docker-compose.yml`. So you only do steps 1, 3 and 4. A key in `.env` as `MYCTX_MAIN_KEY` counts before the one in the volume. **On a host or on Railway**, you also make the main key, in step 2.

1. Make the restore key **on your own computer**, not on the server. Use the [Linux binary](../../SECURITY.md#verify-a-linux-binary) or the image:

   ```sh
   docker run --rm --network none ghcr.io/ownrun/myctx:latest db key new
   ```

   It prints a public key (`age1pq1...`) and a private key (`AGE-SECRET-KEY-PQ-1...`). Save both in your password manager and print them. The server gets only the public one: in the container setups, put `MYCTX_RESTORE_RECIPIENT=age1pq1...` into `.env`. The terminal still shows the private key, so close it.

2. **Skip this step if your server has a main key already.** The saved logins and texts open only with that one.

   **Host:** make the main key and give it to myctx. The command does not replace a file.

   ```sh
   sudo sh -c 'set -C; umask 077; /usr/local/bin/myctx db key new > /etc/myctx/main_key'
   sudo chown myctx_runtime: /etc/myctx/main_key
   # Put MYCTX_MAIN_KEY_FILE=/etc/myctx/main_key into /etc/myctx/env.
   ```

   **Railway:** run the command of step 1 again. Set the private key as the secret variable `MYCTX_MAIN_KEY`, and the public part of the restore key as `MYCTX_RESTORE_RECIPIENT`.

3. Run `myctx db migrate`. It makes the data key and seals it for both. If the database has a data key from before you had a restore key, it seals the same one for the restore key too.

   ```sh
   # Docker Compose
   docker compose run --rm admin db migrate
   docker compose up -d
   docker compose restart myctx worker

   # Standalone stack, also with Coolify or Dokploy: deploy again, then restart myctx
   docker compose up -d
   docker compose restart myctx

   # Host. The database owner may not read the main key, so root passes it on.
   sudo sh -c 'MYCTX_MAIN_KEY=$(cat /etc/myctx/main_key) \
     MYCTX_DATABASE_URL="postgresql:///context?host=/run/postgresql" \
     runuser -u myctx_owner -- /usr/local/bin/myctx db migrate --restore-recipient age1pq1...'
   sudo systemctl restart myctx myctx-worker
   ```

   **The restart matters.** The server reads the keys only when it starts, and `docker compose up -d` leaves it running if only the restore key is new. If you have no restore key yet, leave it out. You can add it later in the same way.

   Look for a line that starts with `Warning:`. It says if the restore key was not added.

4. [Test the restore key](#test-the-recovery-key) before you rely on it.

<a name="test-the-recovery-key"></a>

## 3. Look after the keys

These commands need the [connection of the database owner](../operations.md#run-administration-commands). `show`, `reseal` and `replace-data-key` also need the main key, and so does `myctx users merge` when people have connected accounts.

| Command | What it does |
| --- | --- |
| `myctx db key show` | Shows which keys open the data key |
| `myctx db key test --restore-key-file FILE` | Checks that your saved restore key works |
| `myctx db key reseal` | Seals the data key again after you replaced one of the two |
| `myctx db key replace-data-key` | Makes a new data key and encrypts everything again, after [somebody else had a key](#leaked-key) |

An encrypted file store has sealed keys of its own, also if it uses the same two keys. These commands do not change them. Do the steps for a [lost](storage.md#recover-a-lost-server-identity) or [leaked](storage.md#respond-to-a-key-compromise) key there too.

**Test the restore key** after you made it and once a year. Restore a backup on your own computer and run the test there, so that the restore key never gets to the server. This also tests the backup. The file must belong to the user that runs the command and have mode `0600`.

<a name="replace-the-server-key"></a>

**Replace the main key.** Keep the old one until the end, because it opens the data key.

1. Make a new one.

   - **Containers:** run the command of step 1 [above](#turn-on-encryption), and put the private key into `.env` as `MYCTX_MAIN_KEY`. If there is one already, save it in a file `old_main_key` first.
   - **Host:** move the old key aside with `sudo mv /etc/myctx/main_key /etc/myctx/main_key.old`. Then do step 2 above.

2. Seal the data key for the new one.

   ```sh
   # Containers. In the standalone stack: bootstrap instead of admin
   docker compose run --rm admin db key reseal --old-main-key-file /var/lib/myctx-keys/main_key
   # The same, if the old key was in .env
   docker compose run --rm -T admin db key reseal --old-main-key-file /dev/stdin < old_main_key

   # Host. The database owner gets a copy of the old key for this command only.
   sudo install -o myctx_owner -m 0600 /etc/myctx/main_key.old /run/myctx_old_key
   sudo sh -c 'MYCTX_MAIN_KEY=$(cat /etc/myctx/main_key) MYCTX_DATABASE_URL="postgresql:///context?host=/run/postgresql" \
     runuser -u myctx_owner -- /usr/local/bin/myctx db key reseal --restore-recipient age1pq1... --old-main-key-file /run/myctx_old_key'
   sudo rm /run/myctx_old_key
   ```

3. Restart the server, with `docker compose up -d` in the container setups. When it runs, delete the old key. The one in the volume opens nothing any more, so it can stay.

<a name="lost-server-key"></a>

**The main key is lost,** for example after a restore on a new server. In the standalone stack, the setup job has made a new one already if `.env` had none. Otherwise make one as above. Then run the same command, but with the file of the restore key and `--restore-key-file` instead of `--old-main-key-file`. On a host, that file needs the same owner and mode as the old key above. The restore key opens everything, so use a computer that you trust, and delete the file afterwards. If you never had a restore key, [remove the logins](#main-key-is-missing).

```sh
# Docker Compose. In the standalone stack: bootstrap instead of admin
docker compose run --rm -T admin db key reseal --restore-key-file /dev/stdin < restore_key
```

**The restore key is lost.** Make a new one and set its public part as `MYCTX_RESTORE_RECIPIENT`. Then [replace the main key](#replace-the-server-key) too, with the new public part, and make a new backup. With the old main key, somebody who can write to the database could put back the row for the old restore key, and the server would not notice. Older backups open only with the main key of their time.

<a name="leaked-key"></a>

**Somebody else has one of the keys.** Making a new one is not enough. Whoever opened the data key once can open every copy of the database, also a later one. So replace the data key too:

1. [Make a backup](backup-and-restore.md#back-up-the-instance).
2. If it was the restore key, make a new one and set its public part as `MYCTX_RESTORE_RECIPIENT`.
3. Make a new main key in any case, as in step 1 of [replace the main key](#replace-the-server-key). Keep the old one.
4. Stop everything that uses the database: the server, the worker and backups. In Docker Compose, that is `docker compose stop myctx worker`, and in the standalone stack `docker compose stop myctx`. The command refuses to start while something is connected. A program with the old key that you forgot cannot save texts or logins afterwards, until you restart it with the new one.
5. Run the command of step 2 of [replace the main key](#replace-the-server-key) with `replace-data-key` instead of `reseal`. It encrypts all sensitive texts, logins, descriptions of uploads and details of moved mails and drafts again, and opens each of them with the new key before it saves. If it stops before the end, nothing has changed and the old keys still work. At the end it shows which keys open the new data key. If a key that leaked is there, start again at step 2. The database needs free space for a second copy of these texts.

   **If the connection is lost while it saves,** the error says so. Then either main key can be the right one. Keep both, and ask `myctx db key show` with each of them.

6. Start only the server and the worker, with the new main key. In Docker Compose, that is `docker compose up -d myctx worker`, and in the standalone stack `docker compose up -d myctx`. Open a sensitive document. Open upload and download links have ended. A password manager that was waiting for your phone asks again.
7. If you have an encrypted file store, [replace its keys too](storage.md#respond-to-a-key-compromise), but do its last step, which deletes old backups, only after step 9 here. The server can run in between. Then restart your backups.
8. Change the passwords that are in sensitive notes and connected accounts. The other person may have read them already.
9. Make a new backup, test it, and delete the old ones. **Old backups still open with the old keys.** If you restore one, replace the data key again.

PostgreSQL keeps the old encrypted rows for a while in unused space of its files. To remove them, run `VACUUM FULL` as the [database owner](../operations.md#run-administration-commands) while myctx is stopped. It needs as much free space as the largest table. WAL archives keep the old rows until you delete those.

<a name="main-key-is-missing"></a>

**The setup says that the main key is missing.** The database has a key, but the volume or the file with the main key is empty or gone. The setup makes no new main key then, because that would hide the loss.

- If you have the main key, put it back or set it as `MYCTX_MAIN_KEY`. With Docker Compose from v0.2.0, it is in `secrets/server_key` or in `.env` as `MYCTX_SERVER_KEY`.
- If you have the restore key, do the steps for a lost main key above.
- **If you never had a restore key,** only the logins of connected accounts and the details of moved mails and drafts are lost. Remove them together with the data key, as the [database owner](../operations.md#run-administration-commands) in `psql` while myctx is stopped. Imported documents and files stay. The next `myctx db migrate` makes new keys, and people connect their accounts again. The commands refuse to do this if something in the database is sensitive. After a restore, do the same if there is a new main key already.

  ```sql
  BEGIN;
  DO $$ BEGIN
    IF EXISTS (SELECT FROM context.record_versions WHERE sealed IS NOT NULL)
      OR EXISTS (SELECT FROM mcp.blob_uploads WHERE sealed_description IS NOT NULL) THEN
      RAISE EXCEPTION 'There are sensitive records or uploads. Look for the restore key';
    END IF;
  END $$;
  DELETE FROM ingest.connected_accounts;
  DELETE FROM mcp.database_key;
  COMMIT;
  ```

<a name="secret-fields"></a>

## 4. Upgrade from before v0.2.0

<a name="enable-secrets"></a>
<a name="give-the-key-to-the-upgrade"></a>
<a name="2-enable-secrets"></a>
<a name="21-docker-compose"></a>
<a name="22-host"></a>
<a name="23-standalone-stack"></a>
<a name="if-the-server-does-not-start"></a>
<a name="4-if-the-server-does-not-start"></a>
<a name="if-the-key-is-lost"></a>

### 4.1 Go through v0.2.0

Until v0.1.10 a document could have secret fields, encrypted with a key of their own, and connected accounts had another key. Only v0.2.0 can upgrade from them. So `myctx db migrate` and the setup job refuse an older database with `the database is from a version before v0.2.0`, and change nothing. If you only have an old backup, first [restore it](backup-and-restore.md#restore-a-backup) with the version that made it.

1. Upgrade to v0.2.0 with its own setup files. Some of them name the image `latest`, which is a newer version now. So set `MYCTX_IMAGE=ghcr.io/ownrun/myctx:v0.2.0` in `.env`. For Coolify, Dokploy and Railway, change `latest` to `v0.2.0` in the file. Follow [the guide of v0.2.0](https://github.com/ownrun/myctx/blob/v0.2.0/docs/operations/secrets.md#secret-fields). It says which old keys you need, and what to do if one is lost.
2. Then follow the [upgrade guide](../operations.md#upgrade) to this version. This version does not need the two old keys, but [keep them](#back-up-the-key) while you have a backup from before v0.2.0. [Some settings have new names](../../CHANGELOG.md#new-names-of-the-keys).

<a name="back-up-the-key"></a>
<a name="3-back-up-the-key"></a>

### 4.2 When you can throw the old keys away

A backup from before v0.2.0 holds the fields and logins encrypted with `MYCTX_SECRETS_KEY` and `MYCTX_SOURCES_KEY`. To use it, you need v0.2.0 and these keys. **Do not delete them while you keep such a backup.** Keep them apart from the backups. Once you have none left, delete the key files, and remove both settings and their `_FILE` variants.
