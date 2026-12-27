# Secret fields of older versions

<a name="secret-values"></a>

[Operations hub](../operations.md) | [Sensitive notes and files](../sharing.md#vault-access-and-attachments) | [Upgrade](../operations.md#upgrade)

Up to v0.1.10 a document could have secret fields, encrypted with a key of their own. They are gone. The first upgrade to a newer version adds them to the text of their document, makes it [sensitive](../sharing.md#sensitive) and needs the key once. If your server never had such a key, there is nothing to do here.

<a name="what-is-encrypted"></a>
<a name="1-what-is-encrypted"></a>

## 1. What is encrypted now

| Data | How it is stored |
| --- | --- |
| Notes, titles, descriptions and text extracted from files, also of sensitive records | **Readable** in the database and its backups |
| Uploaded files, also sensitive ones | Readable in the default local store. Encrypted only in an [encrypted store](storage.md) |
| Passwords and tokens of [connected sources](../operations.md#enable-imap-or-paperless-ngx) | Encrypted |

**Sensitive** says that an assistant has to ask. It does not encrypt anything. Use an encrypted disk for the server, encrypt your backups and protect both like the passwords in your notes.

<a name="enable-secrets"></a>
<a name="give-the-key-to-the-upgrade"></a>
<a name="2-enable-secrets"></a>
<a name="21-docker-compose"></a>
<a name="22-host"></a>
<a name="23-standalone-stack"></a>

## 2. Give the key to the upgrade

`myctx db migrate`, or the setup job `myctx db bootstrap`, needs the key that your server used until now. Follow the [upgrade guide](../operations.md#upgrade) and use the command for your setup instead of the plain one.

```sh
# Docker Compose, from examples/integrations/docker/
MYCTX_SECRETS_KEY=$(sudo cat secrets/secrets_key) docker compose run --rm admin db migrate

# Host. The database owner may not read the key file, so root passes the key on.
sudo sh -c 'MYCTX_SECRETS_KEY=$(cat /etc/myctx/secrets_key) \
  DATABASE_URL="postgresql:///context?host=/run/postgresql" \
  runuser -u context -- /usr/local/bin/myctx db migrate'
```

**Standalone stack:** the new `compose.yaml` passes `MYCTX_SECRETS_KEY` from `.env` to the setup job. Leave the line in `.env` until the upgrade is done.

If fields exist and the key is missing or wrong, the command names a document and changes nothing. If there are no fields, it does not look at the key.

The [changelog](../../CHANGELOG.md#secret-fields) says what becomes of the fields.

<a name="back-up-the-key"></a>
<a name="3-back-up-the-key"></a>

## 3. When you can throw the key away

The new version does not use the key. You still need it to go back: a backup from before the upgrade holds the fields in encrypted form. Delete the key when all of this is true:

1. The upgrade is done, and you have opened a document that had fields in the console.
2. You will not go back to the old version.
3. You keep no backup from before the upgrade. Until then, keep the key apart from the backups.

Then remove `MYCTX_SECRETS_KEY` or `MYCTX_SECRETS_KEY_FILE`, the key file and its mounts from your setup.

<a name="if-the-server-does-not-start"></a>
<a name="4-if-the-server-does-not-start"></a>

## 4. If the upgrade stops

Nothing was changed in any of these cases.

| Message | What to do |
| --- | --- |
| `needs their key once` | [Pass the key](#enable-secrets). |
| `failed to read MYCTX_SECRETS_KEY_FILE` | Check the path. The user that runs the command must be able to read the file. |
| `invalid MYCTX_SECRETS_KEY` | The key is 32 bytes as 64 hex characters or base64. |
| `the secret value was encrypted with key ..., but MYCTX_SECRETS_KEY is key ...` | This is another key. Find the one that your server used. The two short codes identify the keys and are safe to share. |
| `secret values that are not encrypted` | A version before v0.1.10 saved them. [Encrypt them](../../CHANGELOG.md#encrypt-existing-secrets) with v0.1.10, then upgrade. |

<a name="if-the-key-is-lost"></a>

### 4.1 If the key is lost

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

4. Continue the upgrade without a key.
