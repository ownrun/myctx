import assert from "node:assert/strict";
import test from "node:test";
import { createRailwayContext, project } from "railway/iac";
import config from "./railway.ts";

const spec = await config(createRailwayContext(), project);
const services = Object.fromEntries(spec.resources
  .filter(r => r.type === "service")
  .map(r => [r.name, r]));
const { postgres, bootstrap, gc, myctx } = services;

test("only the app needs a public HTTP domain and each volume belongs to one service", () => {
  assert.equal(postgres.volumeAttachments.pgdata.mountPath, "/var/lib/postgresql");
  assert.equal(myctx.volumeAttachments.state.mountPath, "/var/lib/myctx");
  assert.equal(myctx.deploy.healthcheckPath, "/healthz");
  for (const s of [postgres, bootstrap, gc]) {
    assert.equal(s.networking, undefined);
    assert.equal(s.variables.PORT, undefined);
  }
  assert.equal(bootstrap.deploy.restartPolicyType, "ON_FAILURE");
  assert.equal(bootstrap.volumeAttachments, undefined);
  assert.equal(bootstrap.deploy.startCommand, "/usr/local/bin/myctx db bootstrap");
  assert.deepEqual(Object.keys(services).sort(), ["bootstrap", "gc", "myctx", "postgres"]);
});

test("generate credentials inside Railway and isolate the runtime login", () => {
  for (const secret of [postgres.variables.POSTGRES_PASSWORD,
    bootstrap.variables.CONTEXT_OWNER_PASSWORD, bootstrap.variables.MYCTX_MCP_PASSWORD]) {
    assert.match(secret.value.generator, /^\$\{\{secret\(/);
    assert.equal(secret.value.value, undefined);
  }
  assert.equal(bootstrap.variables.POSTGRES_PASSWORD.resource, "service.postgres");
  assert.equal(bootstrap.variables.POSTGRES_PASSWORD.output, "POSTGRES_PASSWORD");
  assert.match(myctx.variables.MYCTX_DB_URL.value, /myctx_mcp:.*bootstrap\.MYCTX_MCP_PASSWORD/);
  assert.doesNotMatch(JSON.stringify(myctx), /OWNER_PASSWORD|POSTGRES_PASSWORD|PGPASSWORD/);
  assert.equal(myctx.source.image, bootstrap.source.image);
  assert.match(myctx.variables.MYCTX_CONFIG_TOML.value, /RAILWAY_PUBLIC_DOMAIN/);
  for (const key of ["OIDC_ISSUER", "OIDC_CLIENT_ID"]) {
    assert.equal(myctx.variables[key].value.isOptional, false);
    assert.ok(myctx.variables.MYCTX_CONFIG_TOML.value.includes("${{" + key + "}}"));
  }
});

test("each half of the clean-up has only the access it needs", () => {
  assert.equal(gc.deploy.startCommand, "/usr/local/bin/myctx gc --only trash --daily");
  assert.equal(gc.volumeAttachments, undefined);
  assert.deepEqual(Object.keys(gc.variables), ["DATABASE_URL"]);
  assert.match(gc.variables.DATABASE_URL.value, /context:.*bootstrap\.CONTEXT_OWNER_PASSWORD/);
  assert.equal(gc.source.image, myctx.source.image);
  for (const key of ["MYCTX_SERVER_KEY", "MYCTX_RECOVERY_RECIPIENT", "MYCTX_SECRETS_KEY", "MYCTX_SOURCES_KEY"]) {
    assert.equal(bootstrap.variables[key].value.isOptional, true);
  }
  assert.equal(myctx.variables.MYCTX_SERVER_KEY.value, "${{bootstrap.MYCTX_SERVER_KEY}}");
});

test("composer keeps references and generators unresolved", async () => {
  const { execFileSync } = await import("node:child_process");
  const inputs = name => JSON.parse(execFileSync(process.execPath, ["composer.mjs", name]));
  assert.equal(inputs("postgres").POSTGRES_PASSWORD, postgres.variables.POSTGRES_PASSWORD.value.generator);
  assert.equal(inputs("bootstrap").POSTGRES_PASSWORD, "${{postgres.POSTGRES_PASSWORD}}");
  const app = inputs("myctx");
  assert.equal(app.OIDC_ISSUER, "");
  assert.equal(app.OIDC_CLIENT_ID, "");
  assert.equal(app.MYCTX_CONFIG_TOML, myctx.variables.MYCTX_CONFIG_TOML.value);
});
