// Native Railway project for generating an unpublished template.
// The template editor adds a public domain only to myctx.
import { readFileSync } from "node:fs";
import { defineRailway, image, project, service, volume } from "railway/iac";

const postgres = image("postgres:18");
const myctx = image("ghcr.io/ownrun/myctx:latest");
const password = () => ({ generator: '${{secret(64, "abcdef0123456789")}}' });
const once = { restartPolicyType: "ON_FAILURE", restartPolicyMaxRetries: 3 } as const;

export default defineRailway(() => {
  const pgdata = volume("pgdata");
  const state = volume("state");

  const db = service("postgres", {
    source: postgres,
    env: { POSTGRES_DB: "context", POSTGRES_PASSWORD: password() },
    volumeMounts: { "/var/lib/postgresql": pgdata },
  });

  const bootstrap = service("bootstrap", {
    source: postgres,
    start: `/bin/bash -ec 'exec /bin/bash -e <<< "$BOOTSTRAP_SCRIPT"'`,
    deploy: once,
    env: {
      PGDATABASE: db.env.POSTGRES_DB,
      PGHOST: db.env.RAILWAY_PRIVATE_DOMAIN,
      PGUSER: "postgres",
      PGPASSWORD: db.env.POSTGRES_PASSWORD,
      OWNER_PASSWORD: password(),
      RUNTIME_PASSWORD: password(),
      BOOTSTRAP_SCRIPT: readFileSync(new URL("./bootstrap.sh", import.meta.url), "utf8"),
    },
  });

  const migrate = service("migrate", {
    source: myctx,
    start: "/usr/local/bin/myctx migrate --wait-for-db-secs 180",
    deploy: once,
    env: {
      DATABASE_URL: "postgresql://context:${{bootstrap.OWNER_PASSWORD}}@${{postgres.RAILWAY_PRIVATE_DOMAIN}}:5432/context",
    },
  });

  const app = service("myctx", {
    source: myctx,
    start: "/usr/local/bin/myctx serve --wait-for-db-secs 240",
    healthcheck: "/healthz",
    healthcheckTimeout: 300,
    env: {
      PORT: "8090",
      RAILWAY_RUN_UID: "0",
      OIDC_ISSUER: { description: "Exact HTTPS issuer for your OIDC provider", isOptional: false },
      OIDC_CLIENT_ID: { description: "Public console client ID", isOptional: false },
      MYCTX_DB_URL: "postgresql://myctx_mcp:${{bootstrap.RUNTIME_PASSWORD}}@${{postgres.RAILWAY_PRIVATE_DOMAIN}}:5432/context",
      MYCTX_CONFIG_TOML: readFileSync(new URL("./inline.toml", import.meta.url), "utf8"),
    },
    volumeMounts: { "/var/lib/myctx": state },
  });

  return project("myctx", { resources: [db, bootstrap, migrate, app, pgdata, state] });
});
