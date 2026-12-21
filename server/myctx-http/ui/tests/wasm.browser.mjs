import assert from 'node:assert/strict';
import { test } from 'node:test';
import { browserPage } from './browser.mjs';

test('the release Wasm bundle boots and renders the signed-out session', async (t) => {
  const page = await browserPage(t);
  await page.route('**/api/me', (route) => route.fulfill({ json: {
    authenticated: false, sources_enabled: false, allow_secrets: false, oidc_display_name: 'Demo',
  } }));
  await page.goto('http://127.0.0.1:4175/');
  const link = page.getByRole('link', { name: 'Continue with Demo' });
  await link.waitFor();
  assert.match(await link.getAttribute('href'), /^\/login(?:\?return_to=.+)?$/);
});

test('text searches request relevance and browsing keeps the updated sort', async (t) => {
  const page = await browserPage(t);
  const requests = [];
  await page.route('**/api/me', route => route.fulfill({ json: {
    authenticated: true, sources_enabled: false, allow_secrets: false,
    user_id: '22222222-2222-4222-8222-222222222222', user: 'alice', display_name: 'Alice',
    target_space: 'alice', csrf_token: 'fixture', oidc_display_name: 'Demo', sources: [],
    uploads: { multipart_enabled: false, single_shot_enabled: false, upload_cutoff_bytes: 0, max_blob_bytes: 0 },
  } }));
  await page.route('**/api/content/overview*', route => route.fulfill({ json: {
    allowed_spaces: ['alice'], can_access_vault: false, total_documents: 0, email_count: 0,
    archived_count: 0, expiring_soon_count: 0, circles: [], spaces: [], tags: [],
  } }));
  await page.route('**/api/content/documents*', route => {
    const params = new URL(route.request().url()).searchParams;
    const q = params.get('q');
    const sort = params.get('sort');
    requests.push([q, sort]);
    return route.fulfill({ json: {
      mode: q ? 'search' : 'browse', sort, documents: [], related_tags: [], has_more: false, next_offset: null,
    } });
  });
  const check = async (action, expected) => {
    const response = page.waitForResponse('**/api/content/documents*');
    await action();
    await response;
    assert.deepEqual(requests.splice(0), [expected]);
  };
  const sort = page.getByLabel('Sort order');
  await check(() => page.goto('http://127.0.0.1:4175/'), [null, 'updated']);
  await check(() => page.goto('http://127.0.0.1:4175/?q=repo+review'), ['repo review', 'relevance']);
  assert.equal(await sort.inputValue(), 'relevance');
  await check(() => sort.selectOption('title'), ['repo review', 'title']);
  await check(() => sort.selectOption('relevance'), ['repo review', 'relevance']);
});

const SIGNED_IN_ME = {
  authenticated: true,
  sources_enabled: false,
  allow_secrets: false,
  user_id: '22222222-2222-4222-8222-222222222222',
  user: 'alice',
  display_name: 'Alice',
  target_space: 'alice',
  csrf_token: 'fixture',
  oidc_display_name: 'Demo',
  sources: [],
  uploads: {
    multipart_enabled: false,
    single_shot_enabled: false,
    upload_cutoff_bytes: 0,
    max_blob_bytes: 0,
  },
};

const EMPTY_OVERVIEW = {
  allowed_spaces: ['alice', 'family'],
  can_access_vault: false,
  total_documents: 0,
  email_count: 0,
  archived_count: 0,
  expiring_soon_count: 0,
  circles: [],
  spaces: [],
  tags: [],
};

test('stalled circles GET times out cleanly and recovers on retry', async (t) => {
  const page = await browserPage(t);
  await page.clock.install();
  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({ json: EMPTY_OVERVIEW }));

  let circlesCalls = 0;
  let releaseStalledGet;
  const stalledGet = new Promise((resolve) => {
    releaseStalledGet = resolve;
  });
  t.after(() => releaseStalledGet?.());

  await page.route('**/api/circles*', async (route) => {
    if (route.request().method() !== 'GET') {
      return route.continue();
    }
    circlesCalls += 1;
    if (circlesCalls === 1) {
      await stalledGet;
      return route.abort().catch(() => {});
    }
    return route.fulfill({
      json: {
        circles: [
          {
            name: 'family',
            description: 'Shared household docs',
            auto_co_own: false,
            my_role: 'owner',
            document_count: 1,
            members: [
              { member: 'alice', role: 'owner', joined_at: '2026-12-20T00:00:00Z' },
            ],
            created_at: '2026-12-20T00:00:00Z',
            archived_at: null,
          },
        ],
        known_users: ['alice', 'bob'],
      },
    });
  });

  await page.goto('http://127.0.0.1:4175/?tab=circles');
  await page.getByText('Loading circles...').waitFor();

  // Advance past the default 35s api_read timeout.
  await page.clock.runFor(36_000);
  await page.getByText('Refresh failed: Request timed out.').waitFor();

  await page.getByRole('button', { name: 'Retry' }).click();
  await page.getByRole('cell', { name: /family/ }).waitFor();
  assert.equal(circlesCalls, 2);
});

test('stalled circle mutation times out into reconciliation lock and unlocks after follow-up GET', async (t) => {
  const page = await browserPage(t);
  await page.clock.install();
  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({ json: EMPTY_OVERVIEW }));

  let getCount = 0;
  let releaseStalledPut;
  const stalledPut = new Promise((resolve) => {
    releaseStalledPut = resolve;
  });
  let releaseReconcileGet;
  const reconcileGetGate = new Promise((resolve) => {
    releaseReconcileGet = resolve;
  });
  t.after(() => {
    releaseStalledPut?.();
    releaseReconcileGet?.();
  });

  await page.route('**/api/circles/family', async (route) => {
    if (route.request().method() === 'PUT') {
      await stalledPut;
      return route.abort().catch(() => {});
    }
    return route.continue();
  });

  await page.route('**/api/circles', async (route) => {
    if (route.request().method() !== 'GET') {
      return route.continue();
    }
    getCount += 1;
    if (getCount === 1) {
      return route.fulfill({
        json: {
          circles: [
            {
              name: 'family',
              description: 'Initial',
              auto_co_own: false,
              my_role: 'owner',
              document_count: 1,
              members: [
                { member: 'alice', role: 'owner', joined_at: '2026-12-20T00:00:00Z' },
              ],
              created_at: '2026-12-20T00:00:00Z',
              archived_at: null,
            },
          ],
          known_users: ['alice', 'bob'],
        },
      });
    }
    await reconcileGetGate;
    return route.fulfill({
      json: {
        circles: [
          {
            name: 'family',
            description: 'Server authoritative description',
            auto_co_own: false,
            my_role: 'owner',
            document_count: 1,
            members: [
              { member: 'alice', role: 'owner', joined_at: '2026-12-20T00:00:00Z' },
            ],
            created_at: '2026-12-20T00:00:00Z',
            archived_at: null,
          },
        ],
        known_users: ['alice', 'bob'],
      },
    });
  });

  await page.goto('http://127.0.0.1:4175/?tab=circles&circle=family');
  const descInput = page.getByLabel('Description');
  await descInput.waitFor();
  assert.equal(await descInput.inputValue(), 'Initial');

  await descInput.fill('Updated');
  const reconcileReq = page.waitForRequest(
    (req) => req.url().endsWith('/api/circles') && req.method() === 'GET',
  );
  await page.getByRole('button', { name: 'Save' }).click();

  // Advance past the default 40s api_mutation timeout.
  await page.clock.runFor(41_000);
  await reconcileReq;

  // Circle must stay locked with an uncertain-outcome banner until reconciliation GET completes.
  const reconcileBanner = page.locator('.sheet').getByText(/Verifying authoritative circle state/);
  await reconcileBanner.waitFor();
  assert.equal(await descInput.isDisabled(), true);

  // Now allow the post-timeout GET to complete and verify unlock + authoritative description.
  releaseReconcileGet();
  await reconcileBanner.waitFor({ state: 'detached' });
  assert.equal(await descInput.isDisabled(), false);
  assert.equal(await descInput.inputValue(), 'Server authoritative description');
});

const SIGNED_IN_SECRETS_ME = {
  ...SIGNED_IN_ME,
  allow_secrets: true,
};

const AGENT_1 = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const AGENT_2 = '1111111111111111111111111111111111111111111111111111111111111111';
const FIELD_1 = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const CONN_1 = 'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210';

test('settings account tab filters linked providers, handles ordinary 403 vs fresh_auth_required, and revokes sessions', async (t) => {
  const page = await browserPage(t);
  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_SECRETS_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({ json: EMPTY_OVERVIEW }));

  const currentSessionId = '11111111-1111-4111-8111-111111111111';
  const otherSessionId = '33333333-3333-4333-8333-333333333333';
  let sessions = [
    {
      id: currentSessionId,
      provider_id: 'dex',
      issuer: 'https://idp.example.com',
      user_agent: 'Chrome Desktop',
      created_at: '2026-12-20T00:00:00Z',
      last_seen_at: '2026-12-20T12:00:00Z',
      idle_expires_at: '2026-12-21T12:00:00Z',
      absolute_expires_at: '2026-12-27T00:00:00Z',
      is_current: true,
    },
    {
      id: otherSessionId,
      provider_id: 'dex',
      issuer: 'https://idp.example.com',
      user_agent: 'Mobile Browser',
      created_at: '2026-12-19T00:00:00Z',
      last_seen_at: '2026-12-20T10:00:00Z',
      idle_expires_at: '2026-12-21T10:00:00Z',
      absolute_expires_at: '2026-12-26T00:00:00Z',
      is_current: false,
    },
  ];
  let revokeAttempts = 0;

  await page.route('**/api/auth', (route) => route.fulfill({
    json: {
      user: 'alice',
      user_id: SIGNED_IN_SECRETS_ME.user_id,
      target_space: 'alice',
      mcp_url: 'https://myctx.example.com/mcp',
      external_as_issuer: 'https://idp.example.com',
      current_session_id: currentSessionId,
      authenticated_at: '2026-12-20T00:00:00Z',
      fresh_auth_until: '2026-12-20T13:00:00Z',
      sessions,
      identities: [
        {
          id: 'id-1',
          provider_id: 'dex',
          issuer: 'https://idp.example.com',
          subject: 'sub-alice',
          email: 'alice@example.com',
          email_verified: true,
          created_at: '2026-12-01T00:00:00Z',
          last_login_at: '2026-12-20T00:00:00Z',
        },
        {
          id: 'id-2',
          provider_id: 'backup',
          issuer: 'https://backup.example.com',
          subject: 'sub-alice-2',
          email: 'alice+backup@example.com',
          email_verified: true,
          created_at: '2026-12-02T00:00:00Z',
          last_login_at: null,
        },
      ],
      audit_log: [
        {
          id: 42,
          occurred_at: '2026-12-20T12:00:00Z',
          action: 'login',
          actor: 'alice',
          provider_id: 'dex',
          session_id: currentSessionId,
          details: { provider: 'dex' },
        },
        {
          id: 43,
          occurred_at: '2026-12-20T12:05:00Z',
          action: 'identity_linked',
          actor: 'alice',
          provider_id: 'backup',
          session_id: null,
          details: { provider: 'backup' },
        },
      ],
    },
  }));
  await page.route('**/api/auth/providers', (route) => route.fulfill({
    json: {
      providers: [
        { id: 'dex', display_name: 'Demo', registration: 'open' },
        { id: 'github', display_name: 'GitHub', registration: 'open' },
      ],
    },
  }));
  await page.route(`**/api/auth/sessions/${otherSessionId}`, (route) => {
    assert.equal(route.request().method(), 'DELETE');
    assert.equal(route.request().headers()['x-csrf-token'], 'fixture');
    revokeAttempts += 1;
    if (revokeAttempts === 1) {
      // Ordinary 403 (e.g. CSRF error) must NOT kick user out to sign-in screen.
      return route.fulfill({
        status: 403,
        json: { error: { message: 'CSRF token mismatch', code: 'csrf_invalid' } },
      });
    }
    sessions = sessions.filter((s) => s.id !== otherSessionId);
    return route.fulfill({ json: { ok: true } });
  });
  await page.route('**/api/auth/logout-all', (route) => {
    assert.equal(route.request().method(), 'POST');
    assert.equal(route.request().headers()['x-csrf-token'], 'fixture');
    return route.fulfill({
      status: 403,
      json: {
        error: {
          message: 'Please re-verify your sign-in.',
          code: 'fresh_auth_required',
          reauth_url: '/login?provider=dex&fresh=1',
        },
      },
    });
  });

  await page.goto('http://127.0.0.1:4175/?tab=auth');
  await page.getByRole('heading', { name: 'Account & Security' }).waitFor();
  await page.getByText('Mobile Browser').waitFor();
  await page.getByText('alice@example.com').waitFor();
  // Already-linked `dex` must be filtered out; unlinked `github` is offered.
  await page.getByRole('button', { name: 'Link GitHub (github)' }).waitFor();
  assert.equal(await page.getByRole('button', { name: /Link Demo/ }).count(), 0);

  // Activity filter updates URL and filters table rows.
  await page.getByRole('button', { name: 'Identities', exact: true }).click();
  await page.getByText('identity_linked').waitFor();
  assert.equal(new URL(page.url()).searchParams.get('audit'), 'identities');

  // Ordinary 403 stays in-page with a flash banner; retry succeeds.
  const otherRow = page.locator('.list-row', { hasText: 'Mobile Browser' });
  await otherRow.getByRole('button', { name: 'Sign out' }).click();
  await page.getByText(/CSRF token mismatch/).waitFor();
  await otherRow.getByRole('button', { name: 'Sign out' }).click();
  await page.getByText('Mobile Browser').waitFor({ state: 'detached' });

  // 403 fresh_auth_required transitions to Re-verify sign-in preserving Settings return_to.
  await page.getByRole('button', { name: 'Sign out all sessions' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Sign out all' }).click();
  const reauthLink = page.getByRole('link', { name: 'Re-verify sign-in' });
  await reauthLink.waitFor();
  const reauthHref = await reauthLink.getAttribute('href');
  assert.match(reauthHref, /^\/login\?provider=dex&fresh=1&return_to=/);
  assert.ok(decodeURIComponent(reauthHref).includes('/?tab=auth&audit=identities'));
});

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
  await page.getByRole('heading', { name: 'Agent access' }).waitFor();
  await page.locator('tr', { hasText: 'Research Bot' }).getByRole('button', { name: 'Manage' }).click();
  // Svelte canonical permalink uses `agent=<digest>`.
  assert.equal(new URL(page.url()).searchParams.get('agent'), AGENT_1);
  await page.getByRole('button', { name: 'Tax Return' }).waitFor();
  assert.equal(await page.getByRole('button', { name: 'Private Diary' }).count(), 0);

  await page.getByRole('button', { name: 'Edit access' }).click();
  await page.getByRole('button', { name: 'Private Diary' }).waitFor();
  await page.getByRole('button', { name: 'Selected documents & circles' }).click();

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
  await page.getByText('Approved secret access (1)').waitFor();
  // Embedded SecretApprovalsView shares parent state: only ONE GET /api/secret-approvals!
  assert.equal(approvalsGetCount, 1);

  // Revoke inside embedded view triggers exactly 1 shared refresh and updates count to 0.
  await page.getByRole('button', { name: 'Revoke', exact: true }).click();
  await page.getByText('Approved secret access (0)').waitFor();
  assert.equal(approvalsGetCount, 2);

  // Switch while Connected Bot's browse GET is STILL stalled to disconnected Offline Bot:
  // `Edit access` on Offline Bot must NOT stay stranded disabled!
  await page.getByRole('button', { name: 'All agents' }).click();
  await page.locator('tr', { hasText: 'Offline Bot' }).getByRole('button', { name: 'Manage' }).click();
  const editBtn = page.getByRole('button', { name: 'Edit access' });
  await editBtn.waitFor();
  assert.equal(await editBtn.isDisabled(), false);

  // Delayed directory refresh must disable Edit access until refresh completes.
  await page.getByRole('button', { name: 'Refresh' }).click();
  assert.equal(await editBtn.isDisabled(), true);
  releaseDelayedRefresh();
  await page.waitForFunction(() => {
    const btns = Array.from(document.querySelectorAll('button'));
    const edit = btns.find((b) => b.textContent?.trim() === 'Edit access');
    return Boolean(edit && !edit.disabled);
  });
});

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
  await page.getByText('This includes all nested values inside the selected field.').waitFor();
  // Disambiguation details include provider, client ID, reported name, and same-token link.
  await page.locator('summary', { hasText: 'Details' }).click();
  await page.getByText('dyn$bot', { exact: true }).waitFor();
  await page.getByText('Desktop Client', { exact: true }).waitFor();
  await page.getByRole('button', { name: 'View requests from the same token' }).waitFor();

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

test('sources settings consumes ?draft= setup link, connects Paperless-ngx, discovers tags, and toggles/deletes', async (t) => {
  const page = await browserPage(t);

  const createdId = '01950000-0000-7000-8000-00000000c001';
  let draftConsumed = false;
  let createdPayload = null;
  let testCalls = 0;
  let toggled = false;
  let deleted = false;

  await page.route('**/api/**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    if (url.pathname === '/api/me') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          authenticated: true,
          sources_enabled: true,
          allow_secrets: false,
          user_id: '01950000-0000-7000-8000-000000000001',
          user: 'alice',
          display_name: 'Alice',
          target_space: 'alice',
          csrf_token: 'csrf-sources',
          oidc_display_name: 'Dex',
          uploads: { multipart_enabled: false, single_shot_enabled: false, upload_cutoff_bytes: 0, max_blob_bytes: 0 },
          defaults: { max_initial_messages: 50, poll_interval_secs: 300 },
          sources: [],
        }),
      });
      return;
    }
    if (url.pathname === '/api/content/overview') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          total_documents: 0,
          allowed_spaces: ['alice'],
          can_access_vault: false,
          email_count: 0,
          archived_count: 0,
          expiring_soon_count: 0,
          spaces: [{ space: 'alice', document_count: 0 }],
          circles: [],
          tags: [],
        }),
      });
      return;
    }
    if (url.pathname === '/api/draft/tok-setup-123' && req.method() === 'GET') {
      draftConsumed = true;
      await new Promise((r) => setTimeout(r, 150));
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          draft: {
            kind: 'paperless',
            name: 'Home Paperless',
            base_url: 'https://paperless.example.com',
            default_tags: ['paperless'],
            save_pdf: false,
          },
        }),
      });
      return;
    }
    if (url.pathname === '/api/sources' && req.method() === 'POST') {
      createdPayload = JSON.parse(req.postData() ?? '{}');
      await route.fulfill({
        status: 201,
        contentType: 'application/json',
        body: JSON.stringify({
          source: {
            id: createdId,
            kind: 'paperless',
            name: createdPayload.name,
            host: '',
            port: 0,
            tls_mode: 'implicit',
            username: '',
            folders: [],
            default_tags: createdPayload.default_tags,
            sender_rules_text: '',
            only_matching_rules: false,
            save_attachments: false,
            max_initial_messages: 0,
            poll_interval_secs: 0,
            sync_mode: 'manual',
            base_url: createdPayload.base_url,
            include_tags: createdPayload.include_tags,
            save_pdf: createdPayload.save_pdf,
            enabled: true,
            last_sync_at: null,
            last_success_at: null,
            next_sync_at: null,
            last_sync_count: 0,
            consecutive_errors: 0,
            last_error: null,
          },
        }),
      });
      return;
    }
    if (url.pathname === `/api/sources/${createdId}/test` && req.method() === 'POST') {
      testCalls += 1;
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          ok: true,
          document_count: 14,
          tags: ['medical', 'tax'],
        }),
      });
      return;
    }
    if (url.pathname === `/api/sources/${createdId}/toggle` && req.method() === 'POST') {
      toggled = true;
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ enabled: false }),
      });
      return;
    }
    if (url.pathname === `/api/sources/${createdId}` && req.method() === 'DELETE') {
      deleted = true;
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ deleted: true }),
      });
      return;
    }
    await route.abort();
  });

  await page.goto('http://127.0.0.1:4175/?draft=tok-setup-123', { waitUntil: 'domcontentloaded' });
  // Draft token must be stripped synchronously BEFORE /api/draft resolves.
  await page.waitForFunction(() => new URL(window.location.href).searchParams.get('draft') === null);
  assert.equal(new URL(page.url()).searchParams.get('draft'), null);
  await page.getByText('Pre-filled by your AI agent').waitFor();
  assert.equal(draftConsumed, true);
  assert.equal(new URL(page.url()).searchParams.get('tab'), 'sources');

  assert.equal(await page.locator('#pl-name').inputValue(), 'Home Paperless');
  assert.equal(await page.locator('#pl-url').inputValue(), 'https://paperless.example.com');

  await page.locator('#pl-token').fill('pl-secret-token');
  await page.getByRole('button', { name: 'Connect Paperless-ngx' }).click();

  await page.getByText('14 documents accessible (2 tags)').waitFor();
  assert.equal(createdPayload?.api_token, 'pl-secret-token');
  assert.equal(testCalls, 1);
  // Discovered tag chips appear immediately after auto-test.
  await page.getByRole('button', { name: '#medical' }).waitFor();

  await page.getByRole('button', { name: 'Back to Connectors' }).click();
  await page.getByRole('button', { name: 'Pause' }).click();
  await page.getByText('"Home Paperless" paused.').waitFor();
  assert.equal(toggled, true);

  await page.getByRole('button', { name: 'Delete' }).click();
  await page.getByRole('button', { name: 'Delete connector' }).click();
  await page.getByText('Deleted "Home Paperless".').waitFor();
  assert.equal(deleted, true);
});

test('sources feed previews IMAP email and Paperless doc, imports with attachments, and skips with undo', async (t) => {
  const page = await browserPage(t);

  const imapId = '01950000-0000-7000-8000-00000000c010';
  const plId = '01950000-0000-7000-8000-00000000c011';
  const importedDocId = '01950000-0000-7000-8000-00000000d099';
  let importReqBody = null;
  let dismissedPl = false;
  let undismissedPl = false;

  await page.route('**/api/**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    if (url.pathname === '/api/me') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          authenticated: true,
          sources_enabled: true,
          allow_secrets: false,
          user_id: '01950000-0000-7000-8000-000000000001',
          user: 'alice',
          display_name: 'Alice',
          target_space: 'alice',
          csrf_token: 'csrf-feed',
          oidc_display_name: 'Dex',
          uploads: { multipart_enabled: false, single_shot_enabled: false, upload_cutoff_bytes: 0, max_blob_bytes: 0 },
          defaults: { max_initial_messages: 50, poll_interval_secs: 300 },
          sources: [
            {
              id: imapId,
              kind: 'imap',
              name: 'Personal Gmail',
              host: 'imap.gmail.com',
              port: 993,
              tls_mode: 'implicit',
              username: 'alice@example.com',
              folders: ['INBOX'],
              default_tags: ['email'],
              sender_rules_text: '',
              only_matching_rules: false,
              save_attachments: true,
              max_initial_messages: 50,
              poll_interval_secs: 300,
              sync_mode: 'manual',
              enabled: true,
              last_sync_at: null,
              last_success_at: null,
              next_sync_at: null,
              last_sync_count: 0,
              consecutive_errors: 0,
              last_error: null,
            },
            {
              id: plId,
              kind: 'paperless',
              name: 'Home Paperless',
              host: '',
              port: 0,
              tls_mode: 'implicit',
              username: '',
              folders: [],
              default_tags: ['paperless'],
              sender_rules_text: '',
              only_matching_rules: false,
              save_attachments: false,
              max_initial_messages: 0,
              poll_interval_secs: 0,
              sync_mode: 'manual',
              base_url: 'https://paperless.example.com',
              include_tags: [],
              save_pdf: false,
              enabled: true,
              last_sync_at: null,
              last_success_at: null,
              next_sync_at: null,
              last_sync_count: 0,
              consecutive_errors: 0,
              last_error: null,
            },
          ],
        }),
      });
      return;
    }
    if (url.pathname === '/api/content/overview') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          total_documents: 1,
          allowed_spaces: ['alice', 'family'],
          can_access_vault: false,
          email_count: 0,
          archived_count: 0,
          expiring_soon_count: 0,
          spaces: [{ space: 'alice', document_count: 1 }],
          circles: [],
          tags: [],
        }),
      });
      return;
    }
    if (url.pathname === '/api/sources/feed' && req.method() === 'POST') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          cached: false,
          sources: [
            { source_id: imapId, source_name: 'Personal Gmail', kind: 'imap', folder: 'INBOX', uidvalidity: 7, ok: true, error: null, hit_count: 1, new_count: 1 },
            { source_id: plId, source_name: 'Home Paperless', kind: 'paperless', folder: '', uidvalidity: 0, ok: true, error: null, hit_count: 1, new_count: 1 },
          ],
          counts: { new: 2, imported: 0, dismissed: 0, archived: 0, total: 2 },
          messages: [
            {
              source_id: imapId,
              source_name: 'Personal Gmail',
              kind: 'imap',
              folder: 'INBOX',
              uidvalidity: 7,
              uid: 42,
              from: 'Lee <lee@example.com>',
              to: 'alice@example.com',
              subject: 'Quarterly dental receipt',
              date: '2026-12-20T09:00:00Z',
              message_id: '<m1@example.com>',
              size_bytes: 2048,
              unseen: true,
              has_attachments: true,
              external_key: 'email:42',
              import_status: 'new',
              existing_document_id: null,
              existing_space: null,
              thread_id: null,
              thread_count: 1,
              thread_participants: [],
              thread_messages: [],
            },
            {
              source_id: plId,
              source_name: 'Home Paperless',
              kind: 'paperless',
              folder: '',
              uidvalidity: 0,
              uid: 99,
              from: '',
              to: '',
              subject: 'Clinic Lab Summary',
              date: '2026-12-19T12:00:00Z',
              message_id: null,
              size_bytes: 0,
              unseen: false,
              has_attachments: true,
              external_key: 'paperless:99',
              import_status: 'new',
              existing_document_id: null,
              existing_space: null,
              doc_id: 99,
              correspondent: 'City Clinic',
              document_type: 'Lab Report',
              paperless_tags: ['medical'],
              external_uri: 'paperless:doc/99',
              thread_id: null,
              thread_count: 1,
              thread_participants: [],
              thread_messages: [],
            },
          ],
          next_before: null,
          has_more: false,
        }),
      });
      return;
    }
    if (url.pathname === `/api/sources/${imapId}/emails/preview` && req.method() === 'POST') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          source_id: imapId,
          source_name: 'Personal Gmail',
          folder: 'INBOX',
          uid: 42,
          uidvalidity: 7,
          from: 'Lee <lee@example.com>',
          to: 'alice@example.com',
          subject: 'Quarterly dental receipt',
          date: '2026-12-20T09:00:00Z',
          external_key: 'email:42',
          import_status: 'new',
          body: 'Attached is the Q4 dental receipt.',
          body_total_chars: 34,
          body_truncated: false,
          attachments: [
            { filename: 'dental-q4.pdf', mime_type: 'application/pdf', size_bytes: 4096, importable: true, is_inline: false },
          ],
        }),
      });
      return;
    }
    if (url.pathname === `/api/sources/${imapId}/emails/import` && req.method() === 'POST') {
      importReqBody = JSON.parse(req.postData() ?? '{}');
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          outcome: 'created',
          document_id: importedDocId,
          space: 'alice',
          title: 'Quarterly dental receipt',
          external_key: 'email:42',
          attachments_saved: 1,
          link_added: false,
        }),
      });
      return;
    }
    if (url.pathname === `/api/sources/${plId}/paperless/preview` && req.method() === 'POST') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          source_id: plId,
          source_name: 'Home Paperless',
          doc_id: 99,
          title: 'Clinic Lab Summary',
          correspondent: 'City Clinic',
          document_type: 'Lab Report',
          tags: ['medical'],
          external_key: 'paperless:99',
          external_uri: 'paperless:doc/99',
          default_save_pdf: false,
          import_status: 'new',
          content: 'Routine panel: all markers within normal range.',
          content_total_chars: 47,
          content_truncated: false,
        }),
      });
      return;
    }
    if (url.pathname === `/api/sources/${plId}/paperless/dismiss` && req.method() === 'POST') {
      dismissedPl = true;
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          source_id: plId,
          doc_id: 99,
          external_key: 'paperless:99',
          import_status: 'dismissed',
        }),
      });
      return;
    }
    if (url.pathname === `/api/sources/${plId}/paperless/undismiss` && req.method() === 'POST') {
      undismissedPl = true;
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          source_id: plId,
          doc_id: 99,
          external_key: 'paperless:99',
          import_status: 'new',
        }),
      });
      return;
    }
    await route.abort();
  });

  await page.goto('http://127.0.0.1:4175/?tab=feed', { waitUntil: 'domcontentloaded' });
  await page.getByText('Quarterly dental receipt').waitFor();
  await page.getByText('Clinic Lab Summary').waitFor();

  // Click IMAP email -> preview body + attachment checkbox -> import from preview pane.
  await page.getByText('Quarterly dental receipt').click();
  await page.getByText('Attached is the Q4 dental receipt.').waitFor();
  await page.getByText('dental-q4.pdf (application/pdf, 4.0 KB)').waitFor();

  await page.getByRole('button', { name: 'Import', exact: true }).last().click();
  await page.getByText('Imported into alice').waitFor();
  assert.deepEqual(importReqBody?.attachment_indices, [0]);
  assert.equal(importReqBody?.save_attachments, true);

  // Click Paperless item -> preview OCR text -> Skip -> Undo restores to New.
  await page.getByText('Clinic Lab Summary').click();
  await page.getByText('Routine panel: all markers within normal range.').waitFor();
  await page.getByRole('button', { name: 'Skip', exact: true }).last().click();
  await page.getByText('Skipped item.').waitFor();
  assert.equal(dismissedPl, true);

  await page.getByRole('button', { name: 'Undo' }).click();
  await page.getByText('Undid skip.').waitFor();
  assert.equal(undismissedPl, true);
  await page.getByText('Clinic Lab Summary').first().waitFor();
});

test('sources feed isolates identical IMAP UIDs across folders, resolves missing external_key safely, and avoids refetch on status switch', async (t) => {
  const page = await browserPage(t);
  const imapId = '01950000-0000-7000-8000-00000000c020';
  let feedCalls = 0;
  const previewFolders = [];
  const dismissedKeys = [];

  await page.route('**/api/**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    if (url.pathname === '/api/me') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          authenticated: true,
          sources_enabled: true,
          allow_secrets: false,
          user_id: '01950000-0000-7000-8000-000000000001',
          user: 'alice',
          display_name: 'Alice',
          target_space: 'alice',
          csrf_token: 'csrf-iso',
          oidc_display_name: 'Dex',
          uploads: { multipart_enabled: false, single_shot_enabled: false, upload_cutoff_bytes: 0, max_blob_bytes: 0 },
          defaults: { max_initial_messages: 50, poll_interval_secs: 300 },
          sources: [
            {
              id: imapId,
              kind: 'imap',
              name: 'Personal Gmail',
              host: 'imap.gmail.com',
              port: 993,
              tls_mode: 'implicit',
              username: 'alice@example.com',
              folders: ['INBOX', 'Archive'],
              default_tags: ['email'],
              sender_rules_text: '',
              only_matching_rules: false,
              save_attachments: true,
              max_initial_messages: 50,
              poll_interval_secs: 300,
              sync_mode: 'manual',
              enabled: true,
              last_sync_at: null,
              last_success_at: null,
              next_sync_at: null,
              last_sync_count: 0,
              consecutive_errors: 0,
              last_error: null,
            },
          ],
        }),
      });
      return;
    }
    if (url.pathname === '/api/content/overview') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          total_documents: 0,
          allowed_spaces: ['alice'],
          can_access_vault: false,
          email_count: 0,
          archived_count: 0,
          expiring_soon_count: 0,
          spaces: [{ space: 'alice', document_count: 0 }],
          circles: [],
          tags: [],
        }),
      });
      return;
    }
    if (url.pathname === '/api/sources/feed' && req.method() === 'POST') {
      feedCalls += 1;
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          cached: false,
          sources: [
            { source_id: imapId, source_name: 'Personal Gmail', kind: 'imap', folder: 'INBOX', uidvalidity: 7, ok: true, error: null, hit_count: 2, new_count: 2 },
          ],
          counts: { new: 2, imported: 0, dismissed: 0, archived: 0, total: 2 },
          messages: [
            {
              source_id: imapId,
              source_name: 'Personal Gmail',
              kind: 'imap',
              folder: 'INBOX',
              uidvalidity: 7,
              uid: 42,
              from: 'Lee <lee@example.com>',
              to: 'alice@example.com',
              subject: 'Inbox Message 42',
              date: '2026-12-20T09:00:00Z',
              message_id: '<inbox-42@example.com>',
              size_bytes: 1024,
              unseen: true,
              has_attachments: false,
              external_key: 'email:inbox-42',
              import_status: 'new',
              existing_document_id: null,
              existing_space: null,
              thread_id: null,
              thread_count: 1,
              thread_participants: [],
              thread_messages: [],
            },
            {
              source_id: imapId,
              source_name: 'Personal Gmail',
              kind: 'imap',
              folder: 'Archive',
              uidvalidity: 7,
              uid: 42,
              from: 'Harvey <harvey@example.com>',
              to: 'alice@example.com',
              subject: 'Archive Message 42 No Key',
              date: '2026-12-19T09:00:00Z',
              message_id: null,
              size_bytes: 1024,
              unseen: false,
              has_attachments: false,
              external_key: null,
              import_status: 'new',
              existing_document_id: null,
              existing_space: null,
              thread_id: null,
              thread_count: 1,
              thread_participants: [],
              thread_messages: [],
            },
          ],
          next_before: null,
          has_more: false,
        }),
      });
      return;
    }
    if (url.pathname === `/api/sources/${imapId}/emails/preview` && req.method() === 'POST') {
      const body = JSON.parse(req.postData() ?? '{}');
      previewFolders.push(body.folder);
      const isArchive = body.folder === 'Archive';
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          source_id: imapId,
          source_name: 'Personal Gmail',
          folder: body.folder,
          uid: 42,
          uidvalidity: 7,
          from: isArchive ? 'Harvey <harvey@example.com>' : 'Lee <lee@example.com>',
          to: 'alice@example.com',
          subject: isArchive ? 'Archive Message 42 No Key' : 'Inbox Message 42',
          date: '2026-12-20T09:00:00Z',
          external_key: isArchive ? 'email:archive-42' : 'email:inbox-42',
          import_status: 'new',
          body: isArchive ? 'Archive body content' : 'Inbox body content',
          body_total_chars: 20,
          body_truncated: false,
          attachments: [],
        }),
      });
      return;
    }
    if (url.pathname === `/api/sources/${imapId}/emails/dismiss` && req.method() === 'POST') {
      const body = JSON.parse(req.postData() ?? '{}');
      dismissedKeys.push(body.external_key);
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          source_id: imapId,
          external_key: body.external_key,
          import_status: 'dismissed',
        }),
      });
      return;
    }
    await route.abort();
  });

  await page.goto('http://127.0.0.1:4175/?tab=feed', { waitUntil: 'domcontentloaded' });
  await page.getByText('Inbox Message 42').waitFor();
  await page.getByText('Archive Message 42 No Key').waitFor();

  // Preview INBOX UID 42 first.
  await page.getByText('Inbox Message 42').click();
  await page.getByText('Inbox body content').waitFor();

  // Click Quick Skip on Archive UID 42 (which has external_key: null).
  // Must fetch Archive preview and dismiss `email:archive-42`, NOT `email:inbox-42`!
  const archiveRow = page.locator('.section-card .section-card', { hasText: 'Archive Message 42 No Key' });
  await archiveRow.getByRole('button', { name: 'Skip', exact: true }).click();
  await page.getByText('Skipped item.').waitFor();
  assert.deepEqual(previewFolders, ['INBOX', 'Archive']);
  assert.deepEqual(dismissedKeys, ['email:archive-42']);

  // Switching status tabs must NOT trigger additional /api/sources/feed fetches.
  await page.getByRole('tab', { name: /Skipped/ }).click();
  await page.getByText('Archive Message 42 No Key').waitFor();
  await page.getByRole('tab', { name: /All/ }).click();
  await page.getByText('Inbox Message 42').first().waitFor();
  assert.equal(feedCalls, 1);
});
