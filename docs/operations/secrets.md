# Secret values

[Operations hub](../operations.md) | [Who can read a secret](../sharing.md#vault-access-and-attachments) | [Trust boundaries](../architecture.md#trust-boundaries)

Documents can hold secret fields, such as a password or a door code. The server encrypts their values with a key that you keep outside the database.

<a name="what-is-encrypted"></a>

## 1. What is encrypted

| Data | How it is stored |
| --- | --- |
| Values of secret fields, including earlier versions | Encrypted |
| Names of secret fields | Readable, because search and approvals need them |
| Notes, titles and text extracted from files | Readable, also for files marked as secret |
| Uploaded files, also those marked as secret | **Readable in the default local store.** Encrypted only in an [encrypted store](storage.md) |

Marking a file as secret limits who can open it. It does not encrypt the file.

| Who | Can read secret values |
| --- | --- |
| Someone with only a copy of the database or a backup | No |
| Someone who can log in to the running database as `myctx_mcp` or `context`, and can reach the console | Yes. They can create a console session for another person, and the server decrypts the values for it |
| Someone who controls the server | Yes. The server has the key |

<a name="enable-secrets"></a>

## 2. Enable secrets

Secrets are off until you create a key and set `allow_secrets`. Each server has one key. **Never replace a key that is in use**, because the secrets saved with it would be lost. The commands below never overwrite a key. If one reports that the file exists, keep that key.

**Check the version first.** v0.1.9 and older ignore the key and store the values in readable form. If `myctx db encrypt-secrets --help` reports an unknown command, do not enable secrets until you have a newer version.

### 2.1 Docker Compose

Run this from `examples/integrations/docker/`.

1. Create the key. The container runs as user `65532`, and only that user may read the file.

   ```sh
   sudo sh -c 'set -C; umask 077; openssl rand -hex 32 > secrets/secrets_key &&
     chown 65532:65532 secrets/secrets_key'
   ```

2. [Back up the key](#back-up-the-key).
3. In `docker-compose.yml`, uncomment `MYCTX_SECRETS_KEY_FILE` and both `secrets_key` entries.
4. In `config.toml`, set `allow_secrets = true` under `[server]`.
5. Restart and check.

   ```sh
   docker compose up -d --wait myctx
   docker compose exec myctx myctx doctor
   ```

### 2.2 Host

1. Create the key. Only the service user may read the file.

   ```sh
   sudo sh -c 'set -C; umask 077; openssl rand -hex 32 > /etc/myctx/secrets_key &&
     chown myctx_mcp:myctx_mcp /etc/myctx/secrets_key'
   ```

2. [Back up the key](#back-up-the-key).
3. Add `MYCTX_SECRETS_KEY_FILE=/etc/myctx/secrets_key` to `/etc/myctx/env`, a file owned by `root` with mode `0600`. In `/etc/systemd/system/myctx.service`, remove the `#` before `EnvironmentFile`. Then run `sudo systemctl daemon-reload`.
4. In `/etc/myctx/config.toml`, set `allow_secrets = true` under `[server]`.
5. Restart with `sudo systemctl restart myctx`, then run [`doctor`](../operations.md#check-the-service).

### 2.3 Standalone stack

Run this from the directory that holds `compose.yaml` and `.env`. Check that your version encrypts secrets. If this command fails, do not continue:

```sh
docker compose run --rm --no-deps bootstrap db encrypt-secrets --help
```

1. Create the key.

   ```sh
   unset MYCTX_SECRETS_KEY # Docker Compose would use an exported key instead of the one in .env
   grep -q '^MYCTX_SECRETS_KEY=' .env ||
     printf '\nMYCTX_SECRETS_KEY=%s\n' "$(openssl rand -hex 32)" >> .env
   ```

2. [Back up the key](#back-up-the-key).
3. In `compose.yaml`, add this line below `MYCTX_DB_URL` of the `myctx` service, with the same indentation:

   ```yaml
   MYCTX_SECRETS_KEY: ${MYCTX_SECRETS_KEY:?required}
   ```

4. In the same file, add `allow_secrets = true` below `[server]`, with the same indentation as the lines around it.
5. Restart and check.

   ```sh
   docker compose up -d --wait
   docker compose exec myctx myctx doctor
   ```

<a name="back-up-the-key"></a>

## 3. Back up the key

**Without the key, the secrets are lost.** Nobody can recover them, not even from a database backup.

1. Show the key.

   ```sh
   # Compose
   sudo cat secrets/secrets_key
   # Host
   sudo cat /etc/myctx/secrets_key
   # Standalone stack
   grep '^MYCTX_SECRETS_KEY=' .env
   ```

2. Save it in a password manager, or in another place apart from the server and the database backups. A backup that holds both the key and the database protects nothing.

Keep it for as long as you keep the server or any of its backups. After you restore a backup, `myctx doctor` fails if the key does not match the stored values.

If the key leaks together with a copy of the database, change the passwords and codes themselves. myctx cannot replace the key yet.

<a name="if-the-server-does-not-start"></a>

## 4. If the server does not start

Find the message in the [log](../operations.md#if-the-server-does-not-start).

| Message | What to do |
| --- | --- |
| `requires MYCTX_SECRETS_KEY_FILE or MYCTX_SECRETS_KEY` | If the key file exists, set the variable. If the file is missing, restore it from your copy. [Create a key](#enable-secrets) only if this server never had one. |
| `failed to read MYCTX_SECRETS_KEY_FILE` | Check the path and that the service user owns the file. |
| `invalid MYCTX_SECRETS_KEY` | The file must hold 32 bytes as 64 hex characters or base64. |
| `overly permissive` | Set the mode of the key file to `0400` or `0600`. |
| `secret values encrypted with key ..., but MYCTX_SECRETS_KEY is key ...` | Restore the earlier key. The two short codes identify the keys and are safe to share. |
| `secret values that are not encrypted` | An older version saved them. [Encrypt them](../../CHANGELOG.md#encrypt-existing-secrets) once. |

### 4.1 If the key is lost

Search your password manager, backups and old servers first. Without the key, the secrets cannot be recovered.

To run without secrets, remove `MYCTX_SECRETS_KEY_FILE` (on the standalone stack, the `MYCTX_SECRETS_KEY` line in `compose.yaml`) and set `allow_secrets = false`. Everything else keeps working. You cannot turn secrets on again with a new key, because the database still holds values from the old one and myctx cannot remove them yet.
