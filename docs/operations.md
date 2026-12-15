# Operating lifecontext

Use this guide after [first sign-in](setup.md#first-sign-in). Keep the release version, configuration, and backup location together in your deployment notes.

## Check the service

`healthcheck` probes the local HTTP endpoint. `doctor` checks the configuration, signing key, database roles, blob directory, and identity provider. Run it with the same configuration and secret files as the service.

For Compose, run these from `examples/integrations/docker/`.

```sh
docker compose exec lifecontext lifecontext healthcheck
docker compose exec lifecontext lifecontext doctor
```

These commands assume the [default systemd unit](../examples/integrations/systemd/lifecontext.service).

```sh
sudo systemctl status lifecontext
sudo -u lifecontext_mcp /usr/local/bin/lifecontext healthcheck
sudo -u lifecontext_mcp env LIFECONTEXT_CONFIG=/etc/lifecontext/config.toml \
  LIFECONTEXT_DB_URL='postgresql:///context?host=/run/postgresql' /usr/local/bin/lifecontext doctor
```

A successful local probe does not test the public proxy. Sign in through the public URL and [check an MCP connection](agent-setup.md#3-check-the-connection) after changes to DNS, HTTPS, or OIDC.

## Run administration commands

Use the database owner for offline administration. Check `lifecontext --help` for available commands. This example lists users on a host with peer authentication.

```sh
sudo -u context env DATABASE_URL='postgresql:///context?host=/run/postgresql' /usr/local/bin/lifecontext users list
```

With the [generated Compose files](setup.md#docker-compose), run `docker compose run --rm admin users list`. For older deployments without `secrets/owner_url`, export the owner `DATABASE_URL` in an administration shell, run `docker compose run --rm -e DATABASE_URL lifecontext users list`, then unset it.

## Manage people and sessions

In **Settings > People**, create an account and send the single-use invitation privately. The recipient opens the link and signs in with their own identity provider account. The CLI can create the same account and invitation.

```sh
lifecontext users add bob --display-name "Bob"
lifecontext users invite bob --public-base-url https://ctx.example.com
```

See `lifecontext users invite --help` for lifetime settings. Grant vault access separately from circle membership. For deployments that allow signup through the identity provider, review `auto_provision` and `allowed_email_domains` in the [configuration](../examples/config/config.toml).

| Situation | Action |
| --- | --- |
| Remove a single client | The user opens **Settings > AI Clients** and revokes that session. |
| Sign a user out everywhere | Run `lifecontext users revoke-sessions bob`. The account can sign in again. |
| Suspend access | Run `lifecontext users disable bob` to revoke sessions and pending invites. Use `lifecontext users enable bob` to re-enable the account. |

## Enable IMAP or Paperless-ngx

Set `enabled = true` under `[sources]`. Provide a random 32-byte key encoded as 64 hex characters or base64 through `LIFECONTEXT_SOURCES_KEY_FILE`. The file must be readable by the service with mode `0600` or stricter. Back up the key separately before adding accounts.

Restart the service and run `doctor`. Each user can add their own account under **Settings > Connectors**. Start with manual sync and review the feed before enabling automatic imports.

## Back up the instance

The database contains records, access rules, identities, vault data, and file references. The referenced uploads live on disk. Capture both while keeping `gc-blobs` out of the entire backup window.

1. Run `pg_dump -Fc` on the `context` database with access to all schemas. Wait for it to finish.
2. Copy `<blob_dir>/sha256`. The server writes each immutable blob before committing its database reference, so this order includes files referenced by the dump. Exclude partial uploads in `.tmp`.
3. Save the matching configuration. Keep the sources key and any provider credentials in a separate secret store. Without the original sources key, you cannot decrypt saved connector credentials.

Review the [restic script](../examples/integrations/restic/backup.sh) before scheduling it. It backs up the dump, blobs, and configuration, then prunes old snapshots. Set `RESTIC_REPOSITORY` and `RESTIC_PASSWORD_FILE` and verify the backup process can read the blob directory. With Compose, the files are inside the `lifecontext_state` volume. Check the snapshot contents before relying on it.

Run `lifecontext gc-blobs` separately with the owner database connection and filesystem access to the configured blob directory. On a peer-authenticated host the database owner's OS account may lack that access. Use a maintenance process with both permissions.

## Restore a backup

Test recovery on an isolated host with the same release. Keep the application stopped until the database and files are in place.

1. [Prepare PostgreSQL](setup.md#prepare-postgresql) through database ownership only. Skip migrations and bootstrap. The dump includes the migration history and user accounts.
2. Restore the archive into the empty database. For local peer authentication, run the following from the directory holding the dump.

   ```sh
   sudo -u postgres pg_restore --exit-on-error --no-owner --role=context -d context < context.dump
   ```

3. Restore `<blob_dir>/sha256`, configuration, and secret files. Verify the service account owns its writable state and blob directories. If the signing key is absent, the server generates a new one on startup.
4. Run `lifecontext check` as the database owner. Start the service, run `doctor`, sign in, and open a known attachment. Verify the expected sharing permissions before switching traffic.

## Upgrade

1. Read the [release notes](https://github.com/ykhrustalev/lifecontext/releases) and take a fresh backup. Record the running binary version or image digest.
2. Stop the application and keep PostgreSQL running. Install the [verified binary](../SECURITY.md#verify-a-linux-binary) or select the new image.
3. Apply the new binary's `roles-sql` output as a cluster administrator connected to `context`. With Compose, use `docker compose run --rm -T lifecontext roles-sql | docker compose exec -T postgres psql -U postgres -d context -v ON_ERROR_STOP=1`.
4. Run `lifecontext status`, `lifecontext migrate`, and `lifecontext check` as the database owner. Start the application and repeat the [service checks](#check-the-service).

If the upgrade fails, keep writes paused. Use `lifecontext revert --dry-run` to inspect the proposed rollback. Some migrations are irreversible. In that case, restore the pre-upgrade backup with the matching release.
