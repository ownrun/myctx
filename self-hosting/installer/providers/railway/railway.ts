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
    source: myctx,
    start: "/usr/local/bin/myctx db bootstrap",
    deploy: once,
    env: {
      PGHOST: db.env.RAILWAY_PRIVATE_DOMAIN,
      POSTGRES_PASSWORD: db.env.POSTGRES_PASSWORD,
      CONTEXT_OWNER_PASSWORD: password(),
      MYCTX_MCP_PASSWORD: password(),
      MYCTX_SERVER_KEY: { description: "Private server key for sensitive records, from myctx db key new", isOptional: true },
      MYCTX_RECOVERY_RECIPIENT: { description: "Public part of the recovery key for sensitive records", isOptional: true },
      MYCTX_SECRETS_KEY: { description: "Only to upgrade a version that still has secret fields", isOptional: true },
      MYCTX_SOURCES_KEY: { description: "Only to upgrade a version with connected sources from v0.1.10 or earlier", isOptional: true },
    },
  });

  // The volume with the files belongs to the app, which must not log in as the owner. So this job
  // empties only the trash. The README says how to delete the files.
  const gc = service("gc", {
    source: myctx,
    start: "/usr/local/bin/myctx gc --only trash --daily",
    env: {
      DATABASE_URL: "postgresql://context:${{bootstrap.CONTEXT_OWNER_PASSWORD}}@${{postgres.RAILWAY_PRIVATE_DOMAIN}}:5432/context",
    },
  });

  const app = service("myctx", {
    source: myctx,
    start: "/usr/local/bin/myctx serve --with-worker --wait-for-db-secs 240",
    healthcheck: "/healthz",
    healthcheckTimeout: 300,
    env: {
      PORT: "8090",
      RAILWAY_RUN_UID: "0",
      OIDC_ISSUER: { description: "Exact HTTPS issuer for your OIDC provider", isOptional: false },
      OIDC_CLIENT_ID: { description: "Public console client ID", isOptional: false },
      MYCTX_DB_URL: "postgresql://myctx_mcp:${{bootstrap.MYCTX_MCP_PASSWORD}}@${{postgres.RAILWAY_PRIVATE_DOMAIN}}:5432/context",
      MYCTX_SERVER_KEY: "${{bootstrap.MYCTX_SERVER_KEY}}",
      MYCTX_CONFIG_TOML: readFileSync(new URL("./inline.toml", import.meta.url), "utf8"),
    },
    volumeMounts: { "/var/lib/myctx": state },
  });

  return project("myctx", { resources: [db, bootstrap, gc, app, pgdata, state] });
});
