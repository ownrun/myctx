# Keys for sensitive records

<a name="secret-values"></a>

[Operations hub](../operations.md) | [Sensitive notes and files](../sharing.md#vault-access-and-attachments) | [Upgrade](../operations.md#upgrade)

The text of a [sensitive](../sharing.md#sensitive) record and the logins of connected accounts are encrypted in the database, and so are the subject, sender and place of mails that were [moved in a mailbox](../permissions.md#move-mails), and the subject and addresses of drafts. The database key protects these values. To enable sensitive records on a new database, prove that you have a copy of the key. A database that already has sensitive records keeps them enabled.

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

| Key | What it opens | What to save apart from the backup |
| --- | --- | --- |
| Database key | Sensitive texts, connected accounts and their saved private data | A copy of the key file, or the main key if you encrypted this setting |
| [Store key](storage.md#protect-store-credentials) | The generation keys of one encrypted store | Its private key, or the main key if you encrypted this setting |
| Main key | The encrypted part of the settings | A copy of the private key. Keep the matching settings with the backup |
| [Transport key](key-from-another-machine.md#transport) | A delivery of the main key at startup | Save its public part on the sending machine. After a restore make a new pair |

With plain settings you need no main key. With encrypted settings **you need both the saved settings and the matching main key** to recover what you encrypted there. Keep the two in different places. Keep older keys while backups still need them. The database stores an ID to check the database key. The ID cannot replace the key.

<a name="turn-on-encryption"></a>

## 2. Make the keys

**Upgrading a database with a key already?** [Move that key](#move-database-key). A new one cannot open existing data.

### 2.1 Give the server a database key

For a new database, choose one way to make the key. Keep a private offline copy before you rely on it. Use the same key for the server and every worker.

- **Host:** on a trusted machine with the [verified binary](../../SECURITY.md#verify-a-linux-binary), save the output in a new private file.

  ```sh
  (umask 077 && set -C && myctx db key new-data-key > database_key)
  ```

  Transfer a copy securely to the host. Install it as `/etc/myctx/database_key`, mode `0600`, owner `myctx_runtime`. Under `[server]` set `database_key = { file = "/etc/myctx/database_key" }`. Keep it outside the stores.
- **Compose with a fresh database:** the [checkout setup](../server-installation.md#start-postgresql-and-myctx) and the [standalone installer](../../self-hosting/installer/README.md) request a new key on the private volume. The setup job uses `--create-database-key-file /var/lib/myctx-keys/database_key`. This creates the file only on an empty database and never overwrites one. The server and worker mount the volume read-only. If you set your own `server.database_key`, leave out the setup option and keep the file or encrypted setting you chose.

  After starting the server, copy the file to a private directory on a trusted machine. Run this example from the deployment directory.

  ```sh
  copy=$(mktemp -d) &&
    docker compose cp myctx:/var/lib/myctx-keys/database_key "$copy/database_key" &&
    chmod 600 "$copy/database_key"
  ```

  Move that copy to offline storage. Keep the volume out of backups of the application.
- **An existing installation without a database key:** leave it unchanged to keep running without a key. To add one, check the database and backups first. If it ever had a key, [recover that key](#main-key-is-missing). Otherwise use `myctx db key new-data-key` as for a host. Mount the private file where the server and worker can read it. Use its absolute path in `database_key = { file = "..." }`. The option for a fresh database does not recover a missing key.
- **Railway or another platform without key files:** make the key as for a host. Only in `MYCTX_CONFIG_TOML` can you set `database_key` directly to the quoted output under `[server]`. Give it to the app through private deployment settings. Anyone who can read that variable can read the key.

Start myctx with the setting. The first start registers the ID when the database has no key and no encrypted data. The key lets myctx save logins of [connected accounts](../operations.md#enable-imap-or-paperless-ngx). To enable sensitive records, [prove your copy](#test-the-recovery-key) and restart.

<a name="encrypted-settings"></a>

### 2.2 Encrypt settings

This is optional. The database key stays the same. On a trusted machine use [the list format and commands](../decisions/0025-key-from-outside.md#config). Mark each value you move with `{ encrypted = true }`, including `server.database_key` and each `store_key` that you want to protect. Test that the saved copy of the main key opens the new list before deploying. Keep the old key files until the new configuration passes all checks.

Choose one startup method for each service.

- **Key on the machine:** add `--key-file PATH` to the server and worker commands. Give each service a private read-only file. For example, in the [systemd unit](../../self-hosting/systemd/myctx.service) use the following drop-in for the server. Give the worker the same credential and keep its own command.

  ```ini
  [Service]
  LoadCredential=main.key:/etc/myctx/private/main.key
  ExecStart=
  ExecStart=/usr/local/bin/myctx serve --key-file ${CREDENTIALS_DIRECTORY}/main.key
  ```

  Protect the source file as root. A copy on the same disk does not protect against theft of that disk. Where the host supports TPM-bound systemd credentials, you can use `LoadCredentialEncrypted=` with a credential prepared for that host. Test recovery after a reboot with your offline copy available.
- **Key off the machine:** follow [Start myctx with a key from a second machine](key-from-another-machine.md). After a crash or restart each process waits for another delivery.

For a command that needs the encrypted settings, give the same main key with `--key-file`. Run this example from the trusted machine.

```sh
ssh -T server sudo -u myctx_runtime myctx doctor --key-file /dev/stdin < main.key
```

Pass only the path as an argument. `healthcheck` and `backup-manifest` do not need the main key. Keep swap disabled or encrypted and restrict access to the running service. A running process has the opened settings in memory.

<a name="test-the-recovery-key"></a>

## 3. Look after the keys

Run the following database commands with the [owner connection](../operations.md#run-administration-commands). A command that reads settings needs access to the matching config and any file it opens. For a plain database key on Linux, see [the owner commands below](#owner-key-commands).

**Prove a copy.** Start the server once to register the database key. On a trusted machine with the owner connection and the matching settings, run one of the following.

```sh
# Plain setting. Give a separate copy, not another name for the live file.
myctx db key prove --database-key-file /private/copy/database_key

# Database key in the encrypted part. Give the offline copy of the main key.
myctx db key prove --key-file /private/copy/main.key
```

If other settings are encrypted but `server.database_key` is plain, pass **both** `--key-file` for the main key and `--database-key-file` for the separate copy of the database key.

For the plain Compose volume above, run this in the deployment directory with the copy on standard input. The owner service mounts the volume but does not inherit the app settings. Give it just the path of the live key for this command. In the standalone stack replace `admin` with `bootstrap` and keep the `-e` option.

```sh
docker compose run --rm -T -e 'MYCTX_CONFIG_TOML=[server]
database_key = { file = "/var/lib/myctx-keys/database_key" }' \
  admin db key prove --database-key-file /dev/stdin < /private/copy/database_key
```

With encrypted settings, use the offline copy of the main key. The command cannot tell where you kept it. Check `myctx db key show` for the ID and proof status. Give it `--key-file` too if the settings are encrypted. Restart the server and workers. Test a restore in isolation too. Proof checks the database key. A restore drill also checks stored files and the rest of the backup.

<a name="owner-key-commands"></a>

### Owner commands on a Linux host

With [peer authentication](../server-installation.md#database-connections) the owner runs database commands, but only `myctx_runtime` can read the live key. For the plain file setup above, define this function in a root shell. It gives `myctx_owner` temporary private copies under `/run` and only the settings for this command. Leave the permissions of the originals alone.

```sh
owner_with_key() (
  set -eu
  input=$1
  shift
  dir=$(mktemp -d /run/myctx-owner.XXXXXXXX)
  trap 'rm -f -- "$dir/live" "$dir/input"; rmdir -- "$dir"' EXIT
  chgrp myctx_owner "$dir"
  chmod 0710 "$dir"
  install -m 0400 -o myctx_owner "$input" "$dir/input"
  if [ "$1 $2" != "key export" ]; then
    if [ "$input" -ef /etc/myctx/database_key ]; then exit 1; fi
    install -m 0400 -o myctx_owner /etc/myctx/database_key "$dir/live"
  fi
  runuser -u myctx_owner -- env -i USER=myctx_owner \
    MYCTX_DATABASE_URL='postgresql:///context?host=/run/postgresql' \
    MYCTX_CONFIG_TOML="server.database_key.file = '$dir/live'" \
    /usr/local/bin/myctx db "$@" "$dir/input"
)
```

To prove a copy after registration, mount your offline copy privately and run the following. Use the copy you saved away from this host. The command cannot check where it came from.

```sh
owner_with_key /private/copy/database_key key prove --database-key-file
```

<a name="move-database-key"></a>

### 3.1 Move an existing sealed database key

**On Railway, the template cannot upgrade a database with a sealed key yet.** If v0.2.0 used `MYCTX_SERVER_KEY` or you are unsure, stay on that release with its settings and keys. Do this before changing any roles.

Keep the old private keys, settings and a verified backup. Stop the clients and follow [the upgrade](../operations.md#upgrade) through the role and login changes. Use the new binary. If the database never had a sealed key, skip this move. You can [add a key later](#turn-on-encryption).

Use the old server key (`MYCTX_SERVER_KEY` or the file named by `MYCTX_SERVER_KEY_FILE` in v0.2.0). A later build may call it `MYCTX_MAIN_KEY` or `MYCTX_MAIN_KEY_FILE`. Alternatively, use the **private** recovery key. The public recipient in `MYCTX_RECOVERY_RECIPIENT` or `MYCTX_RESTORE_RECIPIENT` cannot open the sealed key. Remove the old variables and their file variants from the service settings once you have saved the keys.

#### Compose

Keep only PostgreSQL running. Use the new Compose file with the owner connection and writable key volume. For a checkout, apply `db setup-sql` as in the upgrade guide. In place of the ordinary migration, run this from the deployment directory as someone who can read `secrets/server_key`.

```sh
docker compose run --rm -T admin db migrate \
  --old-main-key-file /dev/stdin \
  --create-database-key-file /var/lib/myctx-keys/database_key < secrets/server_key
```

For a standalone stack, save just the value of `MYCTX_SERVER_KEY` from the old `.env` in a private file with mode `0600`. Leave `MYCTX_CREATE_DATABASE_KEY` unset until the import succeeds. Run this before the first ordinary bootstrap.

```sh
docker compose run --rm -T bootstrap db migrate \
  --old-main-key-file /dev/stdin \
  --create-database-key-file /var/lib/myctx-keys/database_key < /private/old.key
```

For either command, you can replace `--old-main-key-file` with `--restore-key-file` and redirect input from your private recovery key instead. Together with either old key option, `--create-database-key-file` imports only the existing sealed key. It fails without that key. It creates a private file with mode `0600`. On retry, the file must hold the same key, belong to the job and have mode `0400` or `0600`.

In a checkout set `database_key = { file = "/var/lib/myctx-keys/database_key" }` under `[server]` in `config.toml`. In the standard standalone stack set `MYCTX_CREATE_DATABASE_KEY=1` in the new `.env` so the app uses that path and bootstrap checks the imported file. Continue with `db check` in a checkout or the ordinary bootstrap in the standalone stack. Omit the old key option on later runs.

#### Linux host

Use [the function above](#owner-key-commands) in the same root shell. After `db setup-sql`, export into a new private file. Stop on any error. If `/etc/myctx/database_key` already exists, check it before continuing. The command refuses to replace it.

```sh
(
  set -eu
  tmp=$(mktemp /etc/myctx/.database_key.XXXXXXXX)
  trap 'rm -f -- "$tmp"' EXIT
  owner_with_key /etc/myctx/server_key key export --old-main-key-file > "$tmp"
  test -s "$tmp"
  chown myctx_runtime "$tmp"
  ln -T "$tmp" /etc/myctx/database_key
)
```

Set `database_key = { file = "/etc/myctx/database_key" }` under `[server]`. Run the migration, then continue with `db check`.

```sh
owner_with_key /etc/myctx/server_key migrate --old-main-key-file
```

To use the private recovery key, replace `/etc/myctx/server_key` with its path and `--old-main-key-file` with `--restore-key-file` in **both** commands.

#### Other settings

- If a later build already used `MYCTX_MAIN_KEY_FILE` with plain settings, give it to `db migrate` or `db bootstrap` for this move only. The job must own the private file and be able to write beside it. It writes `database_key` there and checks its contents. Set `server.database_key` to that file and remove the old variable.
- For a custom setup, export the existing key on a trusted machine with the owner connection.

  ```sh
  (umask 077 && set -C && myctx db key export --old-main-key-file /private/old.key > database_key)
  ```

  Set `server.database_key` to the file or put the value in [encrypted settings](#encrypted-settings). Give the job the same settings and run `myctx db migrate --old-main-key-file /private/old.key`. With encrypted settings also pass `--key-file` for the new main key. To use the private recovery key, use `--restore-key-file` and its path for both commands.

#### After the move

**Keep the backup from before the upgrade.** You cannot undo the key migration with `myctx db revert` after proving a copy, registering a new key, replacing the key or removing the old sealed copy. To go back then, [restore the backup](backup-and-restore.md#go-back-to-a-backup) with its original keys.

Save a separate copy and prove it, even if sensitive records already work. Check a restore before running `myctx db key remove-sealed` to remove the legacy sealed copy. Keep the old keys for backups and [move each encrypted store](storage.md#change-recipients) that still needs them.

<a name="replace-the-server-key"></a>

### 3.2 Replace a key

- **Main key:** encrypt the same list for a new main key. Test it, save its copy separately, install the new settings and restart with the new key. Run `myctx doctor` and prove your new copy.
- **Database key:** back up and stop all clients, including workers. Make a new key with `myctx db key new-data-key`. Set `server.database_key` to two lines, new key first and old key second, in its file or encrypted value. Run `myctx db key replace-data-key` as owner. This ends all upload and download links. If the connection breaks, use `myctx db key show` with those same settings to see which key is active. Do not guess. After success keep only the new key in the active setting. Prove a copy of the new key, restart and make a new backup.
- **Store key:** [change the recipients](storage.md#change-recipients) and verify recovery of the files.

<a name="lost-server-key"></a>
<a name="main-key-is-missing"></a>

### 3.3 A key is missing

Stop and find the matching offline copy. Check its path and permissions. For encrypted settings recover the settings of the same period as well as the main key. For an older database that still has a sealed copy, [export the key](#move-database-key) with the old main or recovery key. A newly generated key cannot recover lost data.

<a name="leaked-key"></a>

### 3.4 Somebody else has a key

Isolate the affected machines. Work from a trusted system. If somebody could open the encrypted settings, replace the passwords and tokens inside, the main key and the database key. Follow the [store compromise procedure](storage.md#respond-to-a-key-compromise) for every affected store. Changing only a wrapping key leaves copied data readable with old keys. Make a new backup and test it before you retire any copy needed for recovery.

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
2. On Railway, [stop at v0.2.0 if the database has a sealed key](#move-database-key). Otherwise follow the [upgrade guide](../operations.md#upgrade) to this version. This version does not need the two old keys, but [keep them](#back-up-the-key) while you have a backup from before v0.2.0. [Some settings have new names](../../CHANGELOG.md#new-names-of-the-keys).

<a name="back-up-the-key"></a>
<a name="3-back-up-the-key"></a>

### 4.2 When you can throw the old keys away

A backup from before v0.2.0 holds the fields and logins encrypted with `MYCTX_SECRETS_KEY` and `MYCTX_SOURCES_KEY`. To use it, you need v0.2.0 and these keys. **Do not delete them while you keep such a backup.** Keep them apart from the backups. Once you have none left, delete the key files, and remove both settings and their `_FILE` variants.
