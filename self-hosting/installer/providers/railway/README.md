# Railway deployment

The native template is in development. A verified Railway share link is still pending. Before provisioning, check the [volume limit for your plan](https://docs.railway.com/volumes/reference#volume-limits-per-project). This stack needs separate persistent volumes for PostgreSQL and myctx in the same project.

## 1. How the native template works

Railway supplies the public domain and service discovery. The app reads its settings from a Railway variable. They have the password of its database login, which Railway fills in. The only user inputs are the issuer and public console client ID from [OIDC registration](../../../../docs/server-installation.md#register-the-oidc-client). Once Railway assigns a domain, register its exact callback at your provider.

The services can start in any order on first installation. The private [bootstrap job](../../../../docs/server-installation.md#database-bootstrap) initializes PostgreSQL and migrates the schema as the owner. The app retries database startup checks for a limited time and never receives the owner or administrator password. The app uses Railway's root UID setting for its [root-owned volume](https://docs.railway.com/volumes). Database access still runs as the restricted runtime role.

The setup job should exit successfully. Check its logs if the app times out. For upgrades, [back up first and pause writes](../../../../docs/operations.md#upgrade). Update all myctx image references together and run the bootstrap job before starting the new server.

**Deleted records.** The private `gc` service logs in as the owner and empties the trash once a day. A Railway volume belongs to one service, and the app must not have the owner's password. So `gc` cannot delete the files of these records. Nobody can open them in myctx any more, but they stay on the volume.

- **With an [encrypted S3 store](../../../../docs/operations/storage.md#operate-encrypted-s3-blob-stores)** there is no such limit. Remove `--only trash` from the start command of `gc`, and give it the app's `MYCTX_CONFIG_TOML`, which has the S3 key. It does not need the private key of the store.
- **With the volume**, delete them by hand while the app is stopped. Give the app the `MYCTX_DATABASE_URL` of `gc`, change its start command to `/usr/local/bin/myctx gc --only contents` and remove its health check. After it has finished, undo all three. Nobody has tried this on Railway yet.

Do neither during a [backup](../../../../docs/operations/backup-and-restore.md#back-up-the-instance).

## 2. Verify locally

Run from this directory with Node.js 24. No Railway login, API token or paid infrastructure is involved.

```sh
npm ci --ignore-scripts
npm test
```

The [server tests](../../../../crates/myctx/tests/ops/) cover the setup job and an app that starts before the database is ready.

## 3. Prepare a Railway draft

For maintainers only. Wait for a published myctx image with inline configuration, `myctx db bootstrap` and the database wait option in `serve --help`. [railway.ts](railway.ts) is a Railway infrastructure definition for authoring a project. It is not a marketplace ID.

### 3.1 Use the template editor without provisioning a server

From this directory, run `node composer.mjs` to list the service settings. Open [New Template](https://railway.com/workspace/templates) and [create the services from Docker images](https://docs.railway.com/templates/create#starting-from-scratch) with those exact names. Attach the listed volume paths and enable HTTP networking only on the app.

For each service, run `node composer.mjs SERVICE` with its name and copy the JSON values to the Variables editor. For example, `node composer.mjs bootstrap` shows private host references and password generators. This command reads local files only. Preserve the multiline TOML. Mark the blank OIDC inputs required and the other blank ones optional. Save the template as an unpublished draft.

### 3.2 Generate a draft from a live project instead

Use a fresh, empty Railway project. Applying a plan starts billable resources. Run from this directory after the local checks with the [Railway CLI](https://docs.railway.com/infrastructure-as-code). Authenticate locally. Keep account credentials out of Git and CI.

```sh
railway login
railway link
railway status
railway config plan --file railway.ts
```

Confirm the target project and review the plan. If it touches existing resources, stop and choose an empty project. To run a live rehearsal, apply the plan and generate a domain on the app only.

```sh
railway config apply --file railway.ts
railway domain --service myctx --port 8090
```

Set the app's OIDC inputs in the dashboard and redeploy it once the domain exists. Verify [public routing and sign-in](../../../../docs/server-installation.md#42-verify-the-public-endpoint), upload a fictional document and confirm it survives a redeploy. Check that the bootstrap job exited successfully and only the app has public networking.

Generate an [unpublished draft](https://docs.railway.com/cli/templates#railway-templates-create) in the linked project.

```sh
railway templates create
```

In the [template editor](https://railway.com/workspace/templates), remove the rehearsal issuer and client ID and mark both inputs required. Verify each password uses its own generator from the infrastructure definition. Check references, volume paths, app-only HTTP networking, health check and start commands against the source. Never share a draft containing resolved passwords or project-specific values.

Deploy the draft into another empty project and repeat verification before adding a deploy button with its actual share URL to the [installation guides](../../README.md). Remove test projects and their volumes after the rehearsal. Marketplace publication is a separate action.
