import assert from 'node:assert/strict';
import { test } from 'node:test';
import { browserPage } from '../browser.mjs';
import { EMPTY_OVERVIEW, SIGNED_IN_SECRETS_ME, AGENT_1, AGENT_2, FIELD_1, CONN_1 } from './fixtures.mjs';

test('settings agents tab edits access limits, enforces optimistic revision, and keeps direct vs circle inclusion independent', async (t) => {
  const page = await browserPage(t);
  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_SECRETS_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({ json: EMPTY_OVERVIEW }));

  const docInCircle = '44444444-4444-4444-8444-444444444444';
  const docExcluded = '77777777-7777-4777-8777-777777777777';
  const futureExpiry = new Date(Date.now() + 3_600_000).toISOString();
  let agent = {
    id: AGENT_1,
    name: 'Research Bot',
    client: 'dyn$bot',
    issuer: 'https://idp.example.com',
    seen: '2026-12-20T12:00:00Z',
    revision: 3,
    selected: false,
    files: true,
    documents: [],
    circles: [],
    tokens: [{ until: futureExpiry, scopes: ['context:read', 'context:write'] }],
  };
  let savedPayload = null;
  let forceBrowseMismatch = false;

  await page.route('**/api/secret-agents/inactive', (route) => route.fulfill({ json: [] }));
  await page.route('**/api/secret-approvals*', (route) => route.fulfill({ json: [] }));
  await page.route(`**/api/agents/${AGENT_1}*`, async (route) => {
    if (route.request().method() === 'GET') {
      const params = new URL(route.request().url()).searchParams;
      const editMode = params.get('edit') === 'true';
      const docs = [
        {
          id: docInCircle,
          title: 'Tax Return',
          space: 'alice',
          role: 'owner',
          archived: false,
          has_secret: false,
          files: [],
          circles: ['family'],
        },
      ];
      if (editMode) {
        docs.push({
          id: docExcluded,
          title: 'Private Diary',
          space: 'alice',
          role: 'owner',
          archived: false,
          has_secret: false,
          files: [],
          circles: [],
        });
      }
      return route.fulfill({
        json: {
          revision: forceBrowseMismatch ? agent.revision + 5 : agent.revision,
          circles: ['family'],
          documents: docs,
        },
      });
    }
    assert.equal(route.request().method(), 'PUT');
    assert.equal(route.request().headers()['x-csrf-token'], 'fixture');
    savedPayload = route.request().postDataJSON();
    assert.equal(savedPayload.revision, agent.revision);
    agent = {
      ...agent,
      revision: agent.revision + 1,
      selected: savedPayload.selected,
      files: savedPayload.files,
      documents: savedPayload.documents,
      circles: savedPayload.circles,
    };
    return route.fulfill({ json: { ok: true } });
  });
  await page.route('**/api/agents', (route) => route.fulfill({ json: [agent] }));

  await page.goto('http://127.0.0.1:4175/?tab=agents');
  await page.getByRole('heading', { name: 'Agents', exact: true }).waitFor();
  await page.getByRole('link', { name: 'Research Bot' }).click();
  // Canonical permalink uses `agent=<digest>`.
  assert.equal(new URL(page.url()).searchParams.get('agent'), AGENT_1);
  await page.getByRole('link', { name: 'Tax Return' }).waitFor();
  assert.equal(await page.getByRole('link', { name: 'Private Diary' }).count(), 0);

  await page.getByRole('button', { name: 'Edit access' }).click();
  // Under "All documents", the selection table stays hidden until "Only selected documents and circles" is chosen.
  assert.equal(await page.getByRole('link', { name: 'Private Diary' }).count(), 0);
  await page.getByLabel('Only selected documents and circles').check();
  const privateDiaryLink = page.getByRole('link', { name: 'Private Diary' });
  await privateDiaryLink.waitFor();
  assert.equal(await privateDiaryLink.getAttribute('target'), '_blank');

  // Circle selection must NOT disable or auto-check the direct document checkbox.
  await page.getByLabel('family').check();
  const taxCheckbox = page.getByLabel('Include Tax Return');
  assert.equal(await taxCheckbox.isDisabled(), false);
  assert.equal(await taxCheckbox.isChecked(), false);
  await page.locator('tr', { hasText: 'Tax Return' }).getByText('family').waitFor();

  await taxCheckbox.check();
  await page.locator('tr', { hasText: 'Tax Return' }).getByText('family, Direct').waitFor();
  await page.getByRole('button', { name: 'Save access' }).click();

  await page.getByText('Agent access updated.').waitFor();
  assert.deepEqual(savedPayload, {
    revision: 3,
    selected: true,
    files: true,
    documents: [docInCircle],
    circles: ['family'],
  });

  // Browse revision mismatch must discard the `edit=true` page and never leak `Private Diary`.
  forceBrowseMismatch = true;
  await page.getByRole('button', { name: 'Edit access' }).click();
  await page.getByText(/Access changed in another session/).waitFor();
  assert.equal(await page.getByRole('button', { name: 'Private Diary' }).count(), 0);
});

test('settings agents tab disables edit during delayed refresh, clears browse loading on disconnected switch, and shares approvals without duplicate GETs', async (t) => {
  const page = await browserPage(t);
  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_SECRETS_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({ json: EMPTY_OVERVIEW }));

  const approvalId = '88888888-8888-4888-8888-888888888888';
  const docId = '99999999-9999-4999-8999-999999999999';
  const futureExpiry = new Date(Date.now() + 3_600_000).toISOString();
  let approvalsGetCount = 0;
  let agentsGetCount = 0;
  let approvalsList = [
    {
      id: approvalId,
      document_id: docId,
      title: 'Vault Key',
      space: 'alice',
      key: 'secret.api_key',
      file_id: null,
      issuer: 'https://idp.example.com',
      client_id: 'dyn$bot',
      connection_id: CONN_1,
      agent_id: AGENT_1,
      access_agent_id: AGENT_1,
      default_name: 'Connected Bot',
      custom_name: null,
      reported_name: null,
      field_id: FIELD_1,
      can_remember: true,
      decision: 'always',
      requested_at: '2026-12-20T12:00:00Z',
      granted_at: '2026-12-20T12:01:00Z',
      expires_at: null,
      available: true,
      nested: false,
    },
  ];

  let releaseStalledBrowse;
  const stalledBrowse = new Promise((resolve) => {
    releaseStalledBrowse = resolve;
  });
  let releaseDelayedRefresh;
  const delayedRefresh = new Promise((resolve) => {
    releaseDelayedRefresh = resolve;
  });
  t.after(() => {
    releaseStalledBrowse?.();
    releaseDelayedRefresh?.();
  });

  await page.route('**/api/secret-agents/inactive', (route) => route.fulfill({ json: [] }));
  await page.route(`**/api/secret-approvals/${approvalId}`, (route) => {
    assert.equal(route.request().method(), 'POST');
    assert.equal(route.request().headers()['x-csrf-token'], 'fixture');
    approvalsList = [];
    return route.fulfill({ json: { ok: true } });
  });
  await page.route('**/api/secret-approvals*', (route) => {
    approvalsGetCount += 1;
    return route.fulfill({ json: approvalsList });
  });
  await page.route(`**/api/agents/${AGENT_1}*`, async (route) => {
    await stalledBrowse;
    return route.fulfill({ json: { revision: 1, circles: [], documents: [] } });
  });
  await page.route('**/api/agents', async (route) => {
    agentsGetCount += 1;
    if (agentsGetCount === 2) {
      await delayedRefresh;
    }
    return route.fulfill({
      json: [
        {
          id: AGENT_1,
          name: 'Connected Bot',
          client: 'dyn$bot',
          issuer: 'https://idp.example.com',
          seen: '2026-12-20T12:00:00Z',
          revision: agentsGetCount >= 2 ? 2 : 1,
          selected: false,
          files: true,
          documents: [],
          circles: [],
          tokens: [{ until: futureExpiry, scopes: ['context:read'] }],
        },
        {
          id: AGENT_2,
          name: 'Offline Bot',
          client: 'dyn$offline',
          issuer: 'https://idp.example.com',
          seen: '2026-12-19T12:00:00Z',
          revision: 1,
          selected: false,
          files: true,
          documents: [],
          circles: [],
          tokens: [],
        },
      ],
    });
  });

  // Load Connected Bot directly (browse GET is stalled).
  await page.goto(`http://127.0.0.1:4175/?tab=agents&agent=${AGENT_1}`);
  await page.getByRole('heading', { name: 'Connected Bot' }).waitFor();
  await page.getByRole('heading', { name: 'Approved secrets' }).waitFor();
  // Embedded SecretApprovalsView shares parent state: only ONE GET /api/secret-approvals!
  assert.equal(approvalsGetCount, 1);

  // Revoke inside embedded view triggers exactly 1 shared refresh and clears approved secrets.
  await page.getByRole('button', { name: /Revoke/ }).click();
  await page.getByText('No secret approvals or pending requests.').waitFor();
  assert.equal(approvalsGetCount, 2);

  // Switch while Connected Bot's browse GET is STILL stalled to disconnected Offline Bot:
  // `Edit access` on Offline Bot must NOT stay stranded disabled!
  await page.getByRole('link', { name: 'All agents' }).click();
  await page.getByRole('link', { name: 'Offline Bot' }).click();
  const editBtn = page.getByRole('button', { name: 'Edit access' });
  await editBtn.waitFor();
  assert.equal(await editBtn.isDisabled(), false);

  // Delayed directory refresh must disable Edit access until refresh completes.
  await page.getByRole('button', { name: 'Refresh agents' }).click();
  assert.equal(await editBtn.isDisabled(), true);
  releaseDelayedRefresh();
  await page.waitForFunction(() => {
    const btns = Array.from(document.querySelectorAll('button'));
    const edit = btns.find((b) => b.textContent?.trim() === 'Edit access');
    return Boolean(edit && !edit.disabled);
  });
});
