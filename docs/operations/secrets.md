# Keys for sensitive records

<a name="secret-values"></a>

[Operations hub](../operations.md) | [Sensitive notes and files](../sharing.md#vault-access-and-attachments) | [Upgrade](../operations.md#upgrade)

The text of a [sensitive](../sharing.md#sensitive) record and the logins of connected accounts are encrypted in the database. For the logins the server needs one key, the main key, which the container setups make themselves. For sensitive records it also needs a restore key, which you make once.

<a name="what-is-encrypted"></a>
<a name="1-what-is-encrypted"></a>

## 1. What is encrypted

| Data | How it is stored |
| --- | --- |
| Texts of sensitive notes and descriptions of sensitive files, all versions | Encrypted |
| Text inside sensitive files | Not saved in the database |
| Passwords and tokens of [connected accounts](../operations.md#enable-imap-or-paperless-ngx) | Encrypted |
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
   sudo chown myctx_mcp: /etc/myctx/main_key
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
     DATABASE_URL="postgresql:///context?host=/run/postgresql" \
     runuser -u context -- /usr/local/bin/myctx db migrate --restore-recipient age1pq1...'
   sudo systemctl restart myctx myctx-worker
   ```

   **The restart matters.** The server reads the keys only when it starts, and `docker compose up -d` leaves it running if only the restore key is new. If you have no restore key yet, leave it out. You can add it later in the same way.

   Look for a line that starts with `Warning:`. It says if the restore key was not added.

4. [Test the restore key](#test-the-recovery-key) before you rely on it.

<a name="test-the-recovery-key"></a>

## 3. Look after the keys

These commands need the [connection of the database owner](../operations.md#run-administration-commands). `show` and `reseal` also need the main key, and so does `myctx users merge` when people have connected accounts.

| Command | What it does |
| --- | --- |
| `myctx db key show` | Shows which keys open the data key |
| `myctx db key test --restore-key-file FILE` | Checks that your saved restore key works |
| `myctx db key reseal` | Seals the data key again after you replaced one of the two |

An encrypted file store has sealed keys of its own, also if it uses the same two keys. `reseal` does not change them. Do the steps for a [lost](storage.md#recover-a-lost-server-identity) or [leaked](storage.md#respond-to-a-key-compromise) key there too.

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
   sudo install -o context -m 0600 /etc/myctx/main_key.old /run/myctx_old_key
   sudo sh -c 'MYCTX_MAIN_KEY=$(cat /etc/myctx/main_key) DATABASE_URL="postgresql:///context?host=/run/postgresql" \
     runuser -u context -- /usr/local/bin/myctx db key reseal --restore-recipient age1pq1... --old-main-key-file /run/myctx_old_key'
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

**Somebody else has one of the keys.** **Making a new one does not lock them out.** Whoever opened the data key once can open every copy of the database, also a later one with the changed passwords in it. This version cannot replace that key. So keep every copy and backup away from them. If it was the restore key, make a new one. [Replace the main key](#replace-the-server-key) in any case. Change the passwords that are in sensitive notes and connected accounts. Then make a new backup, test it, and delete the old ones.

<a name="main-key-is-missing"></a>

**The setup says that the main key is missing.** The database has a key, but the volume or the file with the main key is empty or gone. The setup makes no new main key then, because that would hide the loss.

- If you have the main key, put it back or set it as `MYCTX_MAIN_KEY`. With Docker Compose from v0.2.0, it is in `secrets/server_key` or in `.env` as `MYCTX_SERVER_KEY`.
- If you have the restore key, do the steps for a lost main key above.
- **If you never had a restore key,** only the logins of connected accounts are lost. Remove them together with the data key, as the [database owner](../operations.md#run-administration-commands) in `psql` while myctx is stopped. Imported documents and files stay. The next `myctx db migrate` makes new keys, and people connect their accounts again. The commands refuse to do this if something in the database is sensitive. After a restore, do the same if there is a new main key already.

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

## 4. Upgrade from v0.1.10 or earlier

Until v0.1.10 a document could have secret fields, encrypted with a key of their own. The upgrade adds them to the text of their document, makes it sensitive and encrypts the text with the data key. It also encrypts the logins of connected accounts again. So it needs up to two old keys, once:

| Your server has | The upgrade needs |
| --- | --- |
| Secret fields | The [new keys](#turn-on-encryption) and `MYCTX_SECRETS_KEY` |
| Secret files | The new keys |
| Connected accounts, also paused ones | The main key and `MYCTX_SOURCES_KEY` |
| None of these | Nothing |

<a name="enable-secrets"></a>
<a name="give-the-key-to-the-upgrade"></a>
<a name="2-enable-secrets"></a>
<a name="21-docker-compose"></a>
<a name="22-host"></a>
<a name="23-standalone-stack"></a>

### 4.1 Give the keys to the upgrade

`myctx db migrate`, or the setup job `myctx db bootstrap`, needs the keys that your server used until now. First do steps 1 and 2 of [make the keys](#turn-on-encryption) with the new version. Then follow the [upgrade guide](../operations.md#upgrade) and use the command for your setup instead of the plain one.

```sh
# Docker Compose, from self-hosting/docker/
MYCTX_SECRETS_KEY=$(sudo cat secrets/secrets_key) MYCTX_SOURCES_KEY=$(sudo cat secrets/sources_key) \
  docker compose run --rm admin db migrate

# Host. The database owner may not read the key files, so root passes the keys on.
sudo sh -c 'MYCTX_SECRETS_KEY=$(cat /etc/myctx/secrets_key) MYCTX_SOURCES_KEY=$(cat /etc/myctx/sources_key) \
  MYCTX_MAIN_KEY=$(cat /etc/myctx/main_key) DATABASE_URL="postgresql:///context?host=/run/postgresql" \
  runuser -u context -- /usr/local/bin/myctx db migrate --restore-recipient age1pq1...'
```

Leave out a key that your server never had.

**Standalone stack:** the new `compose.yaml` passes the keys from `.env` to the setup job. Leave the old ones in `.env` until the upgrade is done.

If a key is missing or wrong, the command says for which document or connected account and changes nothing. PostgreSQL never gets a readable field or login.

The [changelog](../../CHANGELOG.md#secret-fields) says what becomes of the fields.

**Old copies on the disk.** Before the upgrade, texts of documents with secret fields, descriptions of secret files and texts that were read from them were readable. PostgreSQL can keep the old rows in its files. To remove them, run `VACUUM FULL` as the [database owner](../operations.md#run-administration-commands) while myctx is stopped. It needs as much free space as the largest table. Old backups and WAL archives keep them until you delete those.

<a name="back-up-the-key"></a>
<a name="3-back-up-the-key"></a>

### 4.2 When you can throw the old keys away

The new version does not use the old keys. You still need them to go back: a backup from before the upgrade holds the fields and logins encrypted with them. Delete them when all of this is true:

1. The upgrade is done, and you have opened a document that had fields in the console, and your connected accounts sync.
2. You will not go back to the old version.
3. You keep no backup from before the upgrade. Until then, keep the keys apart from the backups.

Then remove `MYCTX_SECRETS_KEY`, `MYCTX_SOURCES_KEY` and their `_FILE` variants, the key files and their mounts from your setup.

<a name="if-the-server-does-not-start"></a>
<a name="4-if-the-server-does-not-start"></a>

### 4.3 If the upgrade stops

Nothing was changed in any of these cases.

| Message | What to do |
| --- | --- |
| `Upgrade with the server key and the recovery key` | [Make the main key and the restore key](#turn-on-encryption). This message still has their old names. |
| `needs their key once`, `needs the old one once` | [Pass the old key](#enable-secrets). |
| `failed to read MYCTX_SECRETS_KEY_FILE` or `MYCTX_SOURCES_KEY_FILE` | Check the path. The user that runs the command must be able to read the file, and nobody else: make them its owner and set mode `0600`. |
| `invalid MYCTX_SECRETS_KEY` or `MYCTX_SOURCES_KEY` | The key is 32 bytes as 64 hex characters or base64. |
| `the secret value was encrypted with key ..., but MYCTX_SECRETS_KEY is key ...` | This is another key. Find the one that your server used. The two short codes identify the keys and are safe to share. |
| `secret values that are not encrypted` | A version before v0.1.10 saved them. [Encrypt them](../../CHANGELOG.md#encrypt-existing-secrets) with v0.1.10, then upgrade. |

<a name="if-the-key-is-lost"></a>

### 4.4 If the key for secret fields is lost

Search your password manager, backups and old servers first. Without the key nobody can read the fields, and the upgrade refuses to start. The old version has no command to remove them, because its console needs the key too. The database owner can delete them. Everything else stays.

**This deletes all secret fields and their earlier versions.** Stop myctx and [make a backup](backup-and-restore.md#back-up-the-instance) first. Keep it in case you find the key.

1. While the database is still the one of v0.1.10, open it as the owner.

   ```sh
   # Docker Compose
   docker compose exec postgres psql -U context -d context
   # Host
   sudo -u context psql -h /run/postgresql -d context
   ```

2. List the documents and the names of their fields, and save the list. It tells you which passwords to set again.

   ```sql
   SELECT d.space, d.title, d.id, array_agg(DISTINCT f.name) AS fields
   FROM (SELECT document_id, data FROM vault.secrets UNION ALL SELECT document_id, data FROM vault.secret_versions) s
   JOIN context.documents d ON d.id = s.document_id
   CROSS JOIN LATERAL jsonb_object_keys(s.data) f (name)
   GROUP BY d.id ORDER BY d.space, d.title;
   ```

3. Delete the fields.

   ```sql
   BEGIN;
   DELETE FROM vault.secrets;
   DELETE FROM vault.secret_versions;
   COMMIT;
   ```

4. Continue the upgrade without that key.

If only the key for connected accounts is lost, note their settings, delete the connected accounts in the old version and connect them again after the upgrade.
