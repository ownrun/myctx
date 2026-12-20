import assert from "node:assert/strict";
import test from "node:test";
import { createRailwayContext, project } from "railway/iac";
import config from "./railway.ts";

const spec = await config(createRailwayContext(), project);
const services = Object.fromEntries(spec.resources
  .filter(r => r.type === "service")
  .map(r => [r.name, r]));
const { postgres, bootstrap, migrate, myctx } = services;

test("only the app needs a public HTTP domain and each volume belongs to one service", () => {
  assert.equal(postgres.volumeAttachments.pgdata.mountPath, "/var/lib/postgresql");
  assert.equal(myctx.volumeAttachments.state.mountPath, "/var/lib/myctx");
  assert.equal(myctx.deploy.healthcheckPath, "/healthz");
  for (const s of [postgres, bootstrap, migrate]) {
    assert.equal(s.networking, undefined);
    assert.equal(s.variables.PORT, undefined);
  }
  for (const s of [bootstrap, migrate]) {
    assert.equal(s.deploy.restartPolicyType, "ON_FAILURE");
    assert.equal(s.volumeAttachments, undefined);
  }
});

test("generate credentials inside Railway and isolate the runtime login", () => {
  for (const secret of [postgres.variables.POSTGRES_PASSWORD,
    bootstrap.variables.OWNER_PASSWORD, bootstrap.variables.RUNTIME_PASSWORD]) {
    assert.match(secret.value.generator, /^\$\{\{secret\(/);
    assert.equal(secret.value.value, undefined);
  }
  assert.equal(bootstrap.variables.PGPASSWORD.resource, "service.postgres");
  assert.equal(bootstrap.variables.PGPASSWORD.output, "POSTGRES_PASSWORD");
  assert.match(migrate.variables.DATABASE_URL.value, /context:.*bootstrap\.OWNER_PASSWORD/);
  assert.match(myctx.variables.MYCTX_DB_URL.value, /myctx_mcp:.*bootstrap\.RUNTIME_PASSWORD/);
  assert.doesNotMatch(JSON.stringify(myctx), /OWNER_PASSWORD|POSTGRES_PASSWORD|PGPASSWORD/);
  assert.equal(myctx.source.image, migrate.source.image);
  assert.match(myctx.variables.MYCTX_CONFIG_TOML.value, /RAILWAY_PUBLIC_DOMAIN/);
  for (const key of ["OIDC_ISSUER", "OIDC_CLIENT_ID"]) {
    assert.equal(myctx.variables[key].value.isOptional, false);
    assert.ok(myctx.variables.MYCTX_CONFIG_TOML.value.includes("${{" + key + "}}"));
  }
});

test("composer keeps references and generators unresolved", async () => {
  const { execFileSync } = await import("node:child_process");
  const inputs = name => JSON.parse(execFileSync(process.execPath, ["composer.mjs", name]));
  assert.equal(inputs("postgres").POSTGRES_PASSWORD, postgres.variables.POSTGRES_PASSWORD.value.generator);
  assert.equal(inputs("bootstrap").PGPASSWORD, "${{postgres.POSTGRES_PASSWORD}}");
  assert.equal(inputs("migrate").DATABASE_URL, migrate.variables.DATABASE_URL.value);
  const app = inputs("myctx");
  assert.equal(app.OIDC_ISSUER, "");
  assert.equal(app.OIDC_CLIENT_ID, "");
  assert.equal(app.MYCTX_CONFIG_TOML, myctx.variables.MYCTX_CONFIG_TOML.value);
});
