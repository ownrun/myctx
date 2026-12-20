# Railway deployment

The native template is in development. The [staged Compose import](../README.md#5-railway) targets the current published image. Keep using that path until the native template has a verified Railway share link.

## 1. How the native template works

Railway supplies the public domain, service discovery and separate persistent volumes for PostgreSQL and myctx. The app reads its public TOML directly from a Railway variable. The only user inputs are the issuer and public console client ID from [OIDC registration](../../../../docs/setup.md#register-the-oidc-client). Once Railway assigns a domain, register its exact callback at your provider.

The services can start in any order. The private bootstrap job creates the roles, holding the runtime login closed on a new cluster. A separate job connects as the owner and applies migrations. Bootstrap opens the login only after the expected migration succeeds. The app retries database startup checks for a limited time and never receives the owner or administrator password. The app uses Railway's root UID setting for its [root-owned volume](https://docs.railway.com/volumes). Database access still runs as the restricted runtime role.

The setup jobs should exit successfully. Check their logs if the app times out. For upgrades, [back up first and pause writes](../../../../docs/operations.md#upgrade). Update both myctx image references together and run the migration job before starting the new server. The login gate applies only on first installation.

## 2. Verify locally

Run from this directory with Node.js 24. No Railway login, API token or paid infrastructure is involved.

```sh
npm ci --ignore-scripts
npm test
```

For the startup test, run from the repository root with Docker and the local binary. Set `CONTAINER_ENGINE=podman` to use Podman. This test starts disposable PostgreSQL, launches the app before the database is initialized and checks that rerunning bootstrap respects a disabled login.

```sh
cargo build -p myctx --locked
bash tests/verify_railway.sh target/debug/myctx
```

## 3. Prepare a Railway draft

For maintainers only. Wait for a published myctx image with inline configuration and the database wait option in `serve --help` and `migrate --help`. Keep the [generated bootstrap](bootstrap.sh) and the image from the same release. [railway.ts](railway.ts) is a Railway infrastructure definition for authoring a project. It is not a marketplace ID.

### 3.1 Use the template editor without provisioning a server

From this directory, run `node composer.mjs` to list the service settings. Open [New Template](https://railway.com/workspace/templates) and [create the services from Docker images](https://docs.railway.com/templates/create#starting-from-scratch) with those exact names. Attach the listed volume paths and enable HTTP networking only on the app.

For each service, run `node composer.mjs SERVICE` with its name and copy the JSON values to the Variables editor. For example, `node composer.mjs bootstrap` shows the script, private host references and password generators. This command reads local files only. Preserve the multiline script and TOML. Mark the blank OIDC inputs required. Save the template as an unpublished draft.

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

Set the app's OIDC inputs in the dashboard and redeploy it once the domain exists. Verify [public routing and sign-in](../../../../docs/setup.md#42-verify-the-public-endpoint), upload a fictional document and confirm it survives a redeploy. Check that both jobs exited successfully and only the app has public networking.

Generate an [unpublished draft](https://docs.railway.com/cli/templates#railway-templates-create) in the linked project.

```sh
railway templates create
```

In the [template editor](https://railway.com/workspace/templates), remove the rehearsal issuer and client ID and mark both inputs required. Verify each password uses its own generator from the infrastructure definition. Check references, volume paths, app-only HTTP networking, health check and start commands against the source. Never share a draft containing resolved passwords or project-specific values.

Deploy the draft into another empty project and repeat verification before adding its actual share URL to the [Railway button](../../README.md). Remove test projects and their volumes after the rehearsal. Marketplace publication is a separate action.
