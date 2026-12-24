import assert from 'node:assert/strict';
import { test } from 'node:test';
import { browserPage } from '../browser.mjs';
import { EMPTY_OVERVIEW, SIGNED_IN_SECRETS_ME, AGENT_1, FIELD_1, CONN_1 } from './fixtures.mjs';

test('settings secrets tab resolves approval hash deep-link, details, reactive expiry, and #shared- redirect', async (t) => {
  const page = await browserPage(t);
  await page.clock.install();
  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_SECRETS_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({ json: EMPTY_OVERVIEW }));

  const approvalId = '55555555-5555-4555-8555-555555555555';
  const sharedGrantId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  const docId = '66666666-6666-4666-8666-666666666666';
  const now = await page.evaluate(() => Date.now());
  const shortExpiry = new Date(now + 4_000).toISOString();
  let decision = 'pending';
  let postedBody = null;

  await page.route(`**/api/secret-approvals/${approvalId}`, (route) => {
    assert.equal(route.request().method(), 'POST');
    assert.equal(route.request().headers()['x-csrf-token'], 'fixture');
    postedBody = route.request().postDataJSON();
    decision = postedBody.action;
    return route.fulfill({ json: { ok: true } });
  });
  await page.route('**/api/secret-approvals', (route) => route.fulfill({
    json: [
      {
        id: approvalId,
        document_id: docId,
        title: 'Router Credentials',
        space: 'alice',
        key: 'wifi_password',
        file_id: null,
        issuer: 'https://idp.example.com',
        client_id: 'dyn$bot',
        connection_id: CONN_1,
        agent_id: AGENT_1,
        access_agent_id: AGENT_1,
        default_name: 'Research Bot',
        custom_name: null,
        reported_name: 'Desktop Client',
        field_id: FIELD_1,
        can_remember: true,
        decision,
        requested_at: '2026-12-20T12:00:00Z',
        granted_at: decision === 'pending' ? null : '2026-12-20T12:01:00Z',
        expires_at: shortExpiry,
        available: true,
        nested: true,
      },
      {
        id: sharedGrantId,
        document_id: docId,
        title: 'Router Credentials',
        space: 'alice',
        key: 'wifi_password',
        file_id: null,
        issuer: 'https://idp.example.com',
        client_id: 'dyn$bot',
        connection_id: CONN_1,
        agent_id: AGENT_1,
        access_agent_id: AGENT_1,
        default_name: 'Research Bot',
        custom_name: null,
        reported_name: null,
        field_id: FIELD_1,
        can_remember: true,
        decision: 'always',
        requested_at: '2026-12-20T11:00:00Z',
        granted_at: '2026-12-20T11:01:00Z',
        expires_at: null,
        available: true,
        nested: false,
      },
    ],
  }));

  await page.goto(`http://127.0.0.1:4175/?tab=secrets#approval-${approvalId}`);
  await page.getByText('This includes all values inside the selected field.').waitFor();
  // Disambiguation details include provider, client ID, reported name, and same-token link.
  await page.locator('summary', { hasText: 'Details' }).click();
  await page.getByText('dyn$bot', { exact: true }).waitFor();
  await page.getByText('Desktop Client', { exact: true }).waitFor();
  await page.getByRole('link', { name: 'View requests from the same token' }).waitFor();

  await page.getByRole('button', { name: 'Allow once' }).click();
  await page.getByText('Approved. Go back to the chat and retry the request.').waitFor();
  assert.deepEqual(postedBody, { action: 'once', expected_ids: null });

  // Advance clock past `shortExpiry`: focused one-time grant expires reactively!
  await page.clock.runFor(5_000);
  await page.getByText('This request or approval expired.').waitFor();

  // `#shared-<uuid>` hashchange resolves and replaces route to `?tab=secrets&field=<FIELD_1>`.
  await page.evaluate((id) => {
    window.location.hash = `#shared-${id}`;
  }, sharedGrantId);
  await page.waitForFunction((field) => {
    return new URL(window.location.href).searchParams.get('field') === field;
  }, FIELD_1);
});
