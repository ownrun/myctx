import assert from 'node:assert/strict';
import { test } from 'node:test';
import { browserPage } from './browser.mjs';

test('the release Wasm bundle boots and renders the signed-out session', async (t) => {
  const page = await browserPage(t);
  await page.route('**/api/me', (route) => route.fulfill({ json: {
    authenticated: false, sources_enabled: false, allow_secrets: false, oidc_display_name: 'Demo',
  } }));
  await page.goto('http://127.0.0.1:4175/');
  const link = page.getByRole('link', { name: 'Continue to Demo' });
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

const ACCOUNT_URL = 'http://127.0.0.1:4175/?tab=auth';

for (const [source, selector] of [['sidebar', '.rail-nav-item'], ['account', '.sheet-header button']]) {
  test(`signing out from the ${source} clears local state before provider navigation`, async (t) => {
    const page = await browserPage(t);
    await page.route('**/api/me', route => route.fulfill({ json: SIGNED_IN_ME }));
    await page.route('**/api/content/overview*', route => route.fulfill({ json: EMPTY_OVERVIEW }));
    await page.route('**/api/auth', route => route.fulfill({ json: {
      ...SIGNED_IN_ME, mcp_url: 'https://myctx.example.com/mcp', external_as_issuer: 'https://idp.example.com',
      current_session_id: SIGNED_IN_ME.user_id, authenticated_at: '2026-12-20T00:00:00Z',
      fresh_auth_until: '2026-12-20T01:00:00Z', sessions: [], identities: [], audit_log: [],
    } }));
    await page.route('**/api/auth/providers', route => route.fulfill({ json: { providers: [] } }));
    // A fragment redirect keeps the same document alive so a reload cannot hide stale state.
    await page.route('**/api/auth/logout', route => route.fulfill({ json: {
      ok: true, logout_url: page.url() + '#provider-logout',
    } }));
    await page.goto(ACCOUNT_URL);
    await page.getByRole('heading', { name: 'Account & Security' }).waitFor();
    const uploads = 'myctx.multipart.uploads.v1';
    await page.evaluate(key => sessionStorage.setItem(key, '[]'), uploads);
    await page.locator(selector).filter({ hasText: /^Sign out$/ }).click();
    await page.waitForURL(url => url.hash === '#provider-logout');
    await page.getByRole('heading', { name: 'Sign in', exact: true }).waitFor();
    assert.equal(await page.evaluate(key => sessionStorage.getItem(key), uploads), null);
  });
}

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

  await page.goto(ACCOUNT_URL);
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

  // Ordinary 403 stays in-page with a flash banner; retry succeeds (both behind ConfirmModal).
  const otherRow = page.locator('.list-row', { hasText: 'Mobile Browser' });
  await otherRow.getByRole('button', { name: 'Sign out' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Sign out' }).click();
  await page.getByText(/CSRF token mismatch/).waitFor();

  // While >1 sessions exist, `Sign out all sessions` is visible; 403 fresh_auth_required redirects cleanly.
  await otherRow.getByRole('button', { name: 'Sign out' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Sign out' }).click();
  await page.getByText('Mobile Browser').waitFor({ state: 'detached' });
  // Once <= 1 session remains, `Sign out all sessions` hides.
  assert.equal(await page.getByRole('button', { name: 'Sign out all sessions' }).count(), 0);

  // Reload with 2 sessions again to verify 403 fresh_auth_required transitions to Re-verify sign-in.
  sessions = [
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
  await page.getByRole('button', { name: 'Refresh' }).click();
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
  // Canonical permalink uses `agent=<digest>`.
  assert.equal(new URL(page.url()).searchParams.get('agent'), AGENT_1);
  await page.getByRole('button', { name: 'Tax Return' }).waitFor();
  assert.equal(await page.getByRole('button', { name: 'Private Diary' }).count(), 0);

  await page.getByRole('button', { name: 'Edit access' }).click();
  // Under "All documents", the selection table stays hidden until "Selected documents & circles" is chosen.
  assert.equal(await page.getByRole('link', { name: 'Private Diary' }).count(), 0);
  await page.getByRole('button', { name: 'Selected documents & circles' }).click();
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

  // Importing auto-advances to the next Paperless item -> preview OCR text -> Skip -> Undo restores to New.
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

test('command palette live search hands off in-flight preview on Enter, reuses completed preview, and ignores whitespace edits', async (t) => {
  const page = await browserPage(t);
  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({
    json: {
      ...EMPTY_OVERVIEW,
      total_documents: 1,
      expiring_soon_count: 1,
      archived_count: 1,
      spaces: [{ space: 'alice', document_count: 1, latest_updated_at: '2026-12-20T00:00:00Z' }],
    },
  }));

  const searchCalls = [];
  let releaseFirstSearch;
  const firstSearchGate = new Promise((resolve) => {
    releaseFirstSearch = resolve;
  });
  t.after(() => releaseFirstSearch?.());

  await page.route('**/api/content/documents*', async (route) => {
    const params = new URL(route.request().url()).searchParams;
    const q = params.get('q');
    const origin = params.get('origin');
    if (!q) {
      return route.fulfill({
        json: {
          mode: 'browse',
          sort: 'updated',
          documents: [{
            id: '22222222-2222-4222-8222-222222222222',
            space: 'alice',
            title: 'Recent Note',
            snippet: 'Initial note',
            snippet_segments: null,
            tags: ['home'],
            external_key: null,
            starts_on: null,
            ends_on: null,
            days_left: null,
            version: 1,
            updated_at: '2026-12-20T00:00:00Z',
            archived_at: null,
            file_count: 0,
            has_secret: false,
            my_access: 'owner',
            score: null,
            match_type: null,
          }],
          related_tags: [],
          has_more: false,
          next_offset: null,
        },
      });
    }
    searchCalls.push({ q, origin });
    if (searchCalls.length === 1) {
      await firstSearchGate;
    }
    return route.fulfill({
      json: {
        mode: 'search',
        sort: 'relevance',
        documents: [{
          id: '33333333-3333-4333-8333-333333333333',
          space: 'alice',
          title: 'Result for ' + q,
          snippet: 'Matched ' + q,
          snippet_segments: [
            { text: 'Matched ', highlight: false },
            { text: q, highlight: true },
          ],
          tags: [],
          external_key: null,
          starts_on: null,
          ends_on: null,
          days_left: null,
          version: 1,
          updated_at: '2026-12-20T00:00:00Z',
          archived_at: null,
          file_count: 0,
          has_secret: false,
          my_access: 'owner',
          score: 0.9,
          match_type: 'keyword',
        }],
        related_tags: [],
        has_more: false,
        next_offset: null,
      },
    });
  });

  await page.goto('http://127.0.0.1:4175/');
  await page.getByText('Recent Note', { exact: true }).waitFor();

  // Open palette with Ctrl+K, verify Recent documents and Jump targets appear.
  await page.keyboard.press('Control+k');
  const palette = page.getByRole('dialog', { name: 'Quick jump and search' });
  const input = palette.getByRole('textbox', { name: 'Search all spaces or jump to view' });
  await input.waitFor();
  await palette.getByRole('option', { name: /Recent Note/ }).waitFor();
  await palette.getByRole('option', { name: /Expiring soon/ }).waitFor();

  // Type query, wait for debounced preview to start, then press Enter while STILL IN-FLIGHT.
  const firstReq = page.waitForRequest((req) => req.url().includes('/api/content/documents') && req.url().includes('q=repo+review'));
  await input.fill('repo review');
  await firstReq;
  await input.press('Enter');
  assert.equal(new URL(page.url()).searchParams.get('q'), 'repo review');
  // Release the single in-flight request: DocumentsView must reuse it with ZERO duplicate search calls!
  releaseFirstSearch();
  await page.getByText('Result for repo review', { exact: true }).waitFor();
  assert.deepEqual(searchCalls, [{ q: 'repo review', origin: null }]);

  // Re-open palette, search 'boiler', wait for results, add trailing space (no extra fetch), click Show all.
  await page.keyboard.press('Control+k');
  await input.waitFor();
  await input.fill('boiler');
  await palette.getByRole('option', { name: /Result for boiler/ }).waitFor();
  await input.fill('boiler   ');
  await page.waitForTimeout(250);
  assert.deepEqual(searchCalls, [
    { q: 'repo review', origin: null },
    { q: 'boiler', origin: null },
  ]);
  await palette.getByRole('option', { name: /Show all results for "boiler"/ }).click();
  await page.getByText('Result for boiler', { exact: true }).waitFor();
  assert.equal(searchCalls.length, 2);

  // Changing origin filter triggers a fresh search.
  const originResp = page.waitForResponse((res) => res.url().includes('origin=note'));
  await page.getByLabel('Origin filter').selectOption('note');
  await originResp;
  assert.deepEqual(searchCalls[2], { q: 'boiler', origin: 'note' });
});

test('command palette invalidates stale results on query extension and opens search match hits in Files panel', async (t) => {
  const page = await browserPage(t);
  const docId = '44444444-4444-4444-8444-444444444444';
  const fileId = '55555555-5555-4555-8555-555555555555';
  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({ json: EMPTY_OVERVIEW }));
  await page.route('**/api/content/documents*', (route) => {
    const q = new URL(route.request().url()).searchParams.get('q');
    if (!q) {
      return route.fulfill({
        json: { mode: 'browse', sort: 'updated', documents: [], related_tags: [], has_more: false, next_offset: null },
      });
    }
    return route.fulfill({
      json: {
        mode: 'search',
        sort: 'relevance',
        documents: [{
          id: docId,
          space: 'alice',
          title: 'Home Insurance',
          snippet: '',
          snippet_segments: null,
          tags: [],
          external_key: null,
          starts_on: null,
          ends_on: null,
          days_left: null,
          version: 1,
          updated_at: '2026-12-20T00:00:00Z',
          archived_at: null,
          file_count: 1,
          has_secret: false,
          my_access: 'owner',
          score: 0.95,
          match_type: 'semantic',
          matches: [{ kind: 'file', file_id: fileId, filename: 'policy-2026.pdf', page: 2, excerpt: 'Deductible schedule' }],
        }],
        related_tags: [],
        has_more: false,
        next_offset: null,
      },
    });
  });
  await page.route(`**/api/content/documents/${docId}*`, (route) => route.fulfill({
    json: {
      id: docId,
      space: 'alice',
      title: 'Home Insurance',
      body: 'Policy body text',
      body_total_chars: 16,
      body_offset: 0,
      body_truncated: false,
      next_body_offset: null,
      tags: ['insurance'],
      external_key: null,
      starts_on: null,
      ends_on: null,
      days_left: null,
      version: 1,
      created_at: '2026-12-20T00:00:00Z',
      updated_at: '2026-12-20T00:00:00Z',
      archived_at: null,
      has_secret: false,
      secret_version: null,
      can_reveal_secret: false,
      can_manage_secret: false,
      my_access: 'owner',
      members: [],
      circles: [],
      files: [{
        id: fileId,
        filename: 'policy-2026.pdf',
        mime_type: 'application/pdf',
        size_bytes: 2048,
        description: '',
        is_secret: false,
        storage_kind: 'managed',
        external_uri: null,
        downloadable: true,
        preview_kind: 'pdf',
        revision: 1,
        has_previous_versions: false,
        created_at: '2026-12-20T00:00:00Z',
      }],
    },
  }));

  await page.goto('http://127.0.0.1:4175/');
  await page.getByText('No documents yet').waitFor();

  // Extending a query and immediately pressing Enter must NOT open the previous selection.
  await page.keyboard.press('Control+k');
  const input = page.getByRole('textbox', { name: 'Search all spaces or jump to view' });
  await input.fill('policy');
  await page.getByRole('option', { name: /File: policy-2026\.pdf \(page 2\)/ }).waitFor();
  await input.fill('policy renewal');
  await input.press('Enter');
  await page.waitForFunction(() => new URL(window.location.href).searchParams.get('q') === 'policy renewal');
  assert.equal(new URL(page.url()).searchParams.get('document'), null);

  // Clicking a file match hit navigates to the document and opens its Files panel automatically.
  await page.getByRole('button', { name: /File: policy-2026\.pdf \(page 2\)/ }).click();
  await page.getByText('policy-2026.pdf').waitFor();
  assert.equal(new URL(page.url()).searchParams.get('document'), docId);
});

test('inline keyword filter responds to slash shortcut, ignores whitespace, and retries after error', async (t) => {
  const page = await browserPage(t);
  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({ json: EMPTY_OVERVIEW }));

  const queries = [];
  let failNext = true;
  await page.route('**/api/content/documents*', (route) => {
    const q = new URL(route.request().url()).searchParams.get('q');
    if (!q) {
      return route.fulfill({
        json: { mode: 'browse', sort: 'updated', documents: [], related_tags: [], has_more: false, next_offset: null },
      });
    }
    queries.push(q);
    if (failNext) {
      failNext = false;
      return route.fulfill({
        status: 503,
        json: { error: { message: 'Search unavailable' } },
      });
    }
    return route.fulfill({
      json: {
        mode: 'search',
        sort: 'relevance',
        documents: [{
          id: '66666666-6666-4666-8666-666666666666',
          space: 'alice',
          title: 'Recovered Search Hit',
          snippet: 'Matched text',
          snippet_segments: null,
          tags: [],
          external_key: null,
          starts_on: null,
          ends_on: null,
          days_left: null,
          version: 1,
          updated_at: '2026-12-20T00:00:00Z',
          archived_at: null,
          file_count: 0,
          has_secret: false,
          my_access: 'owner',
          score: 1.0,
          match_type: 'keyword',
        }],
        related_tags: [],
        has_more: false,
        next_offset: null,
      },
    });
  });

  await page.goto('http://127.0.0.1:4175/');
  await page.getByText('No documents yet').waitFor();

  // Pressing `/` focuses the inline filter input.
  await page.keyboard.press('/');
  const inline = page.locator('input[data-inline-filter="true"]');
  assert.equal(await inline.evaluate((el) => document.activeElement === el), true);

  // First query fails with 503.
  await inline.fill('warranty');
  await page.getByText('Search unavailable').waitFor();
  assert.deepEqual(queries, ['warranty']);

  // Typing surrounding whitespace after an error retries the same normalized query.
  await inline.fill(' warranty ');
  await page.getByText('Recovered Search Hit').waitFor();
  assert.deepEqual(queries, ['warranty', 'warranty']);

  // Typing more surrounding whitespace after success does NOT trigger another request.
  await inline.fill('  warranty  ');
  await page.waitForTimeout(250);
  assert.deepEqual(queries, ['warranty', 'warranty']);

  // Escape clears the inline filter.
  await inline.press('Escape');
  assert.equal(await inline.inputValue(), '');
});

test('shortcuts modal, sidebar collapse, document reader shortcuts, and mobile navigation drawer work end-to-end', async (t) => {
  const page = await browserPage(t);
  const docId = '77777777-7777-4777-8777-777777777777';
  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({ json: EMPTY_OVERVIEW }));
  await page.route('**/api/content/documents*', (route) => route.fulfill({
    json: { mode: 'browse', sort: 'updated', documents: [], related_tags: [], has_more: false, next_offset: null },
  }));
  await page.route(`**/api/content/documents/${docId}*`, (route) => route.fulfill({
    json: {
      id: docId,
      space: 'alice',
      title: 'Shortcut Test Doc',
      body: 'Body text for shortcuts',
      body_total_chars: 23,
      body_offset: 0,
      body_truncated: false,
      next_body_offset: null,
      tags: [],
      external_key: null,
      starts_on: null,
      ends_on: null,
      days_left: null,
      version: 1,
      created_at: '2026-12-20T00:00:00Z',
      updated_at: '2026-12-20T00:00:00Z',
      archived_at: null,
      has_secret: false,
      secret_version: null,
      can_reveal_secret: false,
      can_manage_secret: false,
      my_access: 'owner',
      members: [],
      circles: [],
      files: [],
    },
  }));
  await page.route(`**/api/content/documents/${docId}/versions`, (route) => route.fulfill({
    json: { document_id: docId, current_version: 1, hidden_earlier_versions: false, versions: [] },
  }));
  await page.route(`**/api/content/documents/${docId}/relations`, (route) => route.fulfill({
    json: { document_id: docId, outgoing: [], incoming: [] },
  }));

  await page.goto(`http://127.0.0.1:4175/?document=${docId}`);
  await page.getByRole('heading', { name: 'Shortcut Test Doc' }).waitFor();

  // `?` opens Shortcuts modal and `Esc` closes it.
  await page.keyboard.press('?');
  const shortcutsDialog = page.getByRole('dialog', { name: 'Keyboard shortcuts' });
  await shortcutsDialog.waitFor();
  await page.keyboard.press('Escape');
  await shortcutsDialog.waitFor({ state: 'detached' });

  // `[` collapses desktop sidebar and reveals the expand button, `[` again restores it.
  // Verify actual workspace geometry expands and mobile menu button is hidden on desktop.
  assert.equal(await page.getByRole('button', { name: 'Open navigation menu' }).isVisible(), false);
  const beforeBox = await page.locator('.main-col').boundingBox();
  await page.keyboard.press('[');
  await page.getByRole('button', { name: 'Show navigation sidebar' }).waitFor();
  const collapsedBox = await page.locator('.main-col').boundingBox();
  assert.ok(collapsedBox && beforeBox && collapsedBox.width > beforeBox.width + 100);
  await page.keyboard.press('[');
  await page.getByRole('button', { name: 'Show navigation sidebar' }).waitFor({ state: 'detached' });

  // Document reader shortcuts: `2` switches to History, `1` returns to Document, `e` enters edit mode.
  await page.keyboard.press('2');
  await page.getByText('History (current v1)').waitFor();
  await page.keyboard.press('1');
  await page.getByRole('heading', { name: 'Shortcut Test Doc' }).waitFor();
  await page.keyboard.press('e');
  await page.getByLabel('Document Markdown body').waitFor();

  // Desktop-collapsed -> mobile viewport: hamburger button still opens visible slide-over drawer.
  await page.getByRole('button', { name: 'Done' }).click();
  await page.keyboard.press('[');
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole('button', { name: 'Open navigation menu' }).click();
  const drawer = page.locator('.sidebar.sidebar-drawer-open');
  await drawer.waitFor();
  await page.waitForTimeout(250);
  const drawerBox = await drawer.boundingBox();
  assert.ok(drawerBox && drawerBox.x >= -1 && drawerBox.width >= 200);
  await page.keyboard.press('Escape');
  await drawer.waitFor({ state: 'detached' });
});

test('inline debounce type-and-revert cancels cleanly and failed replacement clears stale rows and pagination', async (t) => {
  const page = await browserPage(t);
  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({
    json: { ...EMPTY_OVERVIEW, can_access_vault: true },
  }));

  const docQueries = [];
  await page.route('**/api/content/documents*', (route) => {
    const q = new URL(route.request().url()).searchParams.get('q');
    docQueries.push(q);
    if (q === 'failme') {
      return route.fulfill({ status: 503, json: { error: { message: 'Search backend down' } } });
    }
    return route.fulfill({
      json: {
        mode: 'browse',
        sort: 'updated',
        documents: [{
          id: '11111111-1111-4111-8111-111111111111',
          space: 'alice',
          title: 'Initial Cached Row',
          snippet: 'Row body',
          snippet_segments: null,
          tags: [],
          external_key: null,
          starts_on: null,
          ends_on: null,
          days_left: null,
          version: 1,
          updated_at: '2026-12-20T00:00:00Z',
          archived_at: null,
          file_count: 0,
          has_secret: false,
          my_access: 'owner',
          score: null,
          match_type: null,
        }],
        related_tags: [{ tag: 'oldtopic', document_count: 1 }],
        has_more: true,
        next_offset: 20,
      },
    });
  });

  await page.goto('http://127.0.0.1:4175/');
  await page.getByText('Initial Cached Row', { exact: true }).waitFor();
  await page.getByRole('button', { name: 'Load more' }).waitFor();

  // Type 'abc' and revert to '' within the 180ms debounce window: ZERO search requests must fire!
  const inline = page.locator('input[data-inline-filter="true"]');
  await inline.fill('abc');
  await inline.fill('');
  await page.waitForTimeout(260);
  assert.deepEqual(docQueries, [null]);

  // Now fail a replacement search: stale rows, topics, Load more, AND empty-state card must all be hidden!
  await inline.fill('failme');
  await page.getByText('Search backend down').waitFor();
  assert.equal(await page.getByText('Initial Cached Row').count(), 0);
  assert.equal(await page.getByRole('button', { name: 'Load more' }).count(), 0);
  assert.equal(await page.getByRole('button', { name: /#oldtopic/ }).count(), 0);
  assert.equal(await page.getByText('No matching documents').count(), 0);
});

test('repeated e on truncated document triggers one full load and FilePreviewModal Escape keeps document open', async (t) => {
  const page = await browserPage(t);
  const docId = '88888888-8888-4888-8888-888888888888';
  const fileId = '99999999-9999-4999-8999-999999999999';
  let chunkCalls = 0;
  let releaseChunk;
  const chunkGate = new Promise((resolve) => {
    releaseChunk = resolve;
  });
  t.after(() => releaseChunk?.());

  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({ json: EMPTY_OVERVIEW }));
  await page.route(`**/api/content/files/${fileId}/text*`, (route) => route.fulfill({
    json: {
      id: fileId,
      filename: 'notes.txt',
      mime_type: 'text/plain',
      text: 'Previewable text file body',
      truncated: false,
      total_bytes: 26,
    },
  }));
  await page.route(`**/api/content/documents/${docId}*`, async (route) => {
    const offset = new URL(route.request().url()).searchParams.get('body_offset');
    if (offset) {
      chunkCalls += 1;
      await chunkGate;
      return route.fulfill({
        json: {
          id: docId,
          space: 'alice',
          title: 'Truncated Doc',
          body: ' + full tail',
          body_total_chars: 24,
          body_offset: 12,
          body_truncated: false,
          next_body_offset: null,
          tags: [],
          external_key: null,
          starts_on: null,
          ends_on: null,
          days_left: null,
          version: 1,
          created_at: '2026-12-20T00:00:00Z',
          updated_at: '2026-12-20T00:00:00Z',
          archived_at: null,
          has_secret: false,
          secret_version: null,
          can_reveal_secret: false,
          can_manage_secret: false,
          my_access: 'owner',
          members: [],
          circles: [],
          files: [],
        },
      });
    }
    return route.fulfill({
      json: {
        id: docId,
        space: 'alice',
        title: 'Truncated Doc',
        body: 'Initial head',
        body_total_chars: 24,
        body_offset: 0,
        body_truncated: true,
        next_body_offset: 12,
        tags: [],
        external_key: null,
        starts_on: null,
        ends_on: null,
        days_left: null,
        version: 1,
        created_at: '2026-12-20T00:00:00Z',
        updated_at: '2026-12-20T00:00:00Z',
        archived_at: null,
        has_secret: false,
        secret_version: null,
        can_reveal_secret: false,
        can_manage_secret: false,
        my_access: 'owner',
        members: [],
        circles: [],
        files: [{
          id: fileId,
          filename: 'notes.txt',
          mime_type: 'text/plain',
          size_bytes: 26,
          description: '',
          is_secret: false,
          storage_kind: 'managed',
          external_uri: null,
          downloadable: true,
          preview_kind: 'text',
          revision: 1,
          has_previous_versions: false,
          created_at: '2026-12-20T00:00:00Z',
        }],
      },
    });
  });

  await page.goto(`http://127.0.0.1:4175/?document=${docId}`);
  await page.getByRole('heading', { name: 'Truncated Doc' }).waitFor();

  // Open Files panel (`4`), preview `notes.txt`, verify rendered text, then press Escape:
  // closes preview modal WITHOUT leaving the document!
  await page.keyboard.press('4');
  await page.getByRole('button', { name: 'Preview', exact: true }).click();
  const previewDialog = page.getByRole('dialog', { name: 'Preview notes.txt' });
  await previewDialog.waitFor();
  await previewDialog.getByText('Previewable text file body').waitFor();
  await page.keyboard.press('Escape');
  await previewDialog.waitFor({ state: 'detached' });
  assert.equal(new URL(page.url()).searchParams.get('document'), docId);

  // Switch back to Document (`1`) and press `e` twice while full-body load is in flight:
  // only ONE chunk request must run!
  await page.keyboard.press('1');
  await page.keyboard.press('e');
  await page.keyboard.press('e');
  await page.waitForTimeout(100);
  assert.equal(chunkCalls, 1);
  releaseChunk();
  const editor = page.getByLabel('Document Markdown body');
  await editor.waitFor();
  assert.equal(await editor.inputValue(), 'Initial head + full tail');
});

test('command palette transitions to sign-in on 401 and preserves explicit selection when results arrive', async (t) => {
  const page = await browserPage(t);
  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({ json: EMPTY_OVERVIEW }));

  let mode = 'slow';
  let releaseSlow;
  const slowGate = new Promise((resolve) => {
    releaseSlow = resolve;
  });
  t.after(() => releaseSlow?.());

  await page.route('**/api/content/documents*', async (route) => {
    const q = new URL(route.request().url()).searchParams.get('q');
    if (!q) {
      return route.fulfill({
        json: { mode: 'browse', sort: 'updated', documents: [], related_tags: [], has_more: false, next_offset: null },
      });
    }
    if (mode === 'unauth') {
      return route.fulfill({
        status: 401,
        json: { error: { message: 'Session expired', code: 'unauthorized' } },
      });
    }
    await slowGate;
    return route.fulfill({
      json: {
        mode: 'search',
        sort: 'relevance',
        documents: [{
          id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
          space: 'alice',
          title: 'Account Guide',
          snippet: 'Profile steps',
          snippet_segments: null,
          tags: [],
          external_key: null,
          starts_on: null,
          ends_on: null,
          days_left: null,
          version: 1,
          updated_at: '2026-12-20T00:00:00Z',
          archived_at: null,
          file_count: 0,
          has_secret: false,
          my_access: 'owner',
          score: 0.9,
          match_type: 'keyword',
        }],
        related_tags: [],
        has_more: false,
        next_offset: null,
      },
    });
  });

  await page.goto('http://127.0.0.1:4175/');
  await page.getByText('No documents yet').waitFor();

  // Open palette, type 'account', arrow down explicitly to Show all results while preview is slow,
  // then let results arrive: selection must stay on Show all results!
  await page.keyboard.press('Control+k');
  const palette = page.getByRole('dialog', { name: 'Quick jump and search' });
  const input = palette.getByRole('textbox', { name: 'Search all spaces or jump to view' });
  await input.fill('account');
  await input.press('ArrowDown');
  const showAll = palette.getByRole('option', { name: /Show all results for "account"/ });
  assert.equal(await showAll.getAttribute('aria-selected'), 'true');
  releaseSlow();
  await palette.getByRole('option', { name: /Account Guide/ }).waitFor();
  assert.equal(await showAll.getAttribute('aria-selected'), 'true');

  // 401 from palette preview must trigger app auth redirect flow (not just inline error text).
  mode = 'unauth';
  await input.fill('expired');
  await page.getByRole('link', { name: 'Sign in' }).waitFor();
});

test('delayed full-body load does not wipe unsaved secret edits, Archive disables, and Discard releases guard', async (t) => {
  const page = await browserPage(t);
  const docId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
  let releaseChunk;
  const chunkGate = new Promise((resolve) => {
    releaseChunk = resolve;
  });
  t.after(() => releaseChunk?.());

  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_SECRETS_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({ json: EMPTY_OVERVIEW }));
  await page.route('**/api/content/documents*', (route) => route.fulfill({
    json: { mode: 'browse', sort: 'updated', documents: [], related_tags: [], has_more: false, next_offset: null },
  }));
  await page.route(`**/api/content/documents/${docId}*`, async (route) => {
    const offset = new URL(route.request().url()).searchParams.get('body_offset');
    if (offset) {
      await chunkGate;
      return route.fulfill({
        json: {
          id: docId,
          space: 'alice',
          title: 'Vault Truncated Doc',
          body: ' + tail',
          body_total_chars: 19,
          body_offset: 12,
          body_truncated: false,
          next_body_offset: null,
          tags: [],
          external_key: null,
          starts_on: null,
          ends_on: null,
          days_left: null,
          version: 1,
          created_at: '2026-12-20T00:00:00Z',
          updated_at: '2026-12-20T00:00:00Z',
          archived_at: null,
          has_secret: true,
          secret_version: 1,
          can_reveal_secret: true,
          can_manage_secret: true,
          my_access: 'owner',
          members: [],
          circles: [],
          files: [],
        },
      });
    }
    return route.fulfill({
      json: {
        id: docId,
        space: 'alice',
        title: 'Vault Truncated Doc',
        body: 'Initial head',
        body_total_chars: 19,
        body_offset: 0,
        body_truncated: true,
        next_body_offset: 12,
        tags: [],
        external_key: null,
        starts_on: null,
        ends_on: null,
        days_left: null,
        version: 1,
        created_at: '2026-12-20T00:00:00Z',
        updated_at: '2026-12-20T00:00:00Z',
        archived_at: null,
        has_secret: true,
        secret_version: 1,
        can_reveal_secret: true,
        can_manage_secret: true,
        my_access: 'owner',
        members: [],
        circles: [],
        files: [],
      },
    });
  });

  await page.route(`**/api/content/documents/${docId}/secret/versions`, (route) => route.fulfill({
    json: { document_id: docId, latest_version: 1, versions: [] },
  }));
  await page.route(`**/api/content/documents/${docId}/secret/reveal`, (route) => route.fulfill({
    json: {
      document_id: docId,
      space: 'alice',
      version: 1,
      latest_version: 1,
      is_historical: false,
      updated_by: 'alice',
      updated_at: '2026-12-20T10:00:00Z',
      data: { api_key: 'old-value' },
    },
  }));
  await page.route('**/api/secret-approvals*', (route) => route.fulfill({ json: [] }));

  await page.goto(`http://127.0.0.1:4175/?document=${docId}`);
  await page.getByRole('heading', { name: 'Vault Truncated Doc' }).waitFor();

  // Trigger delayed full-body load (`e`), switch to Secret, edit KV field, then release full-body.
  await page.keyboard.press('e');
  await page.getByRole('button', { name: 'Secret *', exact: true }).click();
  await page.getByRole('button', { name: 'Edit secret', exact: true }).click();
  const valInput = page.getByLabel('Secret field value').first();
  await valInput.waitFor();
  await valInput.fill('draft-value');
  releaseChunk();
  await page.waitForTimeout(150);

  // Secret panel must remain mounted with draft intact, Archive must be disabled, and Discard clears dirty guard.
  assert.equal(await valInput.inputValue(), 'draft-value');
  assert.equal(await page.getByRole('button', { name: 'Archive', exact: true }).isDisabled(), true);
  await page.getByRole('button', { name: 'Discard', exact: true }).click();
  assert.equal(await page.getByRole('button', { name: 'Archive', exact: true }).isDisabled(), false);
});

test('palette search resets origin filter, reuses preview in one request, and files retry recovers cleanly', async (t) => {
  const page = await browserPage(t);
  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({
    json: { ...EMPTY_OVERVIEW, can_access_vault: true },
  }));

  const docCalls = [];
  await page.route('**/api/content/documents*', (route) => {
    const params = new URL(route.request().url()).searchParams;
    const q = params.get('q');
    const origin = params.get('origin');
    docCalls.push({ q, origin });
    return route.fulfill({
      json: {
        mode: q ? 'search' : 'browse',
        sort: q ? 'relevance' : 'updated',
        documents: q ? [{
          id: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
          space: 'alice',
          title: 'Global Email Hit',
          snippet: 'From connector',
          snippet_segments: null,
          tags: [],
          external_key: 'email:1',
          starts_on: null,
          ends_on: null,
          days_left: null,
          version: 1,
          updated_at: '2026-12-20T00:00:00Z',
          archived_at: null,
          file_count: 0,
          has_secret: false,
          my_access: 'owner',
          score: 0.95,
          match_type: 'keyword',
        }] : [],
        related_tags: [],
        has_more: false,
        next_offset: null,
      },
    });
  });

  let filesFailOnce = true;
  const fileQueries = [];
  await page.route('**/api/content/files*', (route) => {
    const q = new URL(route.request().url()).searchParams.get('q');
    fileQueries.push(q);
    if (q === 'invoice' && filesFailOnce) {
      filesFailOnce = false;
      return route.fulfill({ status: 503, json: { error: { message: 'Files index busy' } } });
    }
    return route.fulfill({
      json: {
        files: q === 'invoice' ? [{
          id: 'dddddddd-dddd-4ddd-8ddd-dddddddddddd',
          document_id: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
          title: 'Invoice Doc',
          space: 'alice',
          page: null,
          excerpt: null,
          revision: 1,
          is_secret: false,
          filename: 'invoice-2026.pdf',
          description: '',
          mime_type: 'application/pdf',
          external_uri: null,
          size_bytes: 1024,
          downloadable: true,
          preview_kind: 'pdf',
          created_at: '2026-12-20T00:00:00Z',
        }] : [],
        next_cursor: null,
      },
    });
  });

  await page.goto('http://127.0.0.1:4175/');
  await page.getByText('No documents yet').waitFor();
  await page.getByLabel('Origin filter').selectOption('note');
  await page.waitForTimeout(100);
  docCalls.length = 0;

  // Open Command Palette while origin=note is selected: Show all must reset origin=all and reuse the single preview!
  await page.keyboard.press('Control+k');
  const palette = page.getByRole('dialog', { name: 'Quick jump and search' });
  const input = palette.getByRole('textbox', { name: 'Search all spaces or jump to view' });
  await input.fill('connector');
  await palette.getByRole('option', { name: /Global Email Hit/ }).waitFor();
  await palette.getByRole('option', { name: /Show all results for "connector"/ }).click();
  await page.getByText('Global Email Hit', { exact: true }).waitFor();
  assert.equal(await page.getByLabel('Origin filter').inputValue(), 'all');
  assert.deepEqual(docCalls, [{ q: 'connector', origin: null }]);

  // Navigate to Files: verify type-and-revert debounce cancellation, failure hides empty card, Retry recovers!
  await page.getByRole('button', { name: 'Files', exact: true }).click();
  await page.getByText('No files yet').waitFor();
  fileQueries.length = 0;

  const filesFilter = page.locator('input[data-inline-filter="true"]');
  await filesFilter.fill('tmp');
  await filesFilter.fill('');
  await page.waitForTimeout(260);
  assert.deepEqual(fileQueries, []);

  await filesFilter.fill('invoice');
  await page.getByText('Files index busy').waitFor();
  assert.equal(await page.getByText('No matching files').count(), 0);
  await page.getByRole('button', { name: 'Retry', exact: true }).click();
  await page.getByText('invoice-2026.pdf', { exact: true }).waitFor();
});

test('Wasm bundle boots cleanly under strict CSP with zero securitypolicyviolation events', async (t) => {
  const page = await browserPage(t);
  await page.addInitScript(() => {
    window.__cspViolations = [];
    window.addEventListener('securitypolicyviolation', (event) => {
      window.__cspViolations.push({
        directive: event.violatedDirective,
        blockedURI: event.blockedURI,
      });
    });
  });
  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({ json: EMPTY_OVERVIEW }));
  await page.route('**/api/content/documents*', (route) => route.fulfill({
    json: { mode: 'browse', sort: 'updated', documents: [], related_tags: [], has_more: false, next_offset: null },
  }));

  const STRICT_CSP = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; frame-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
  await page.route('http://127.0.0.1:4175/', (route) => route.fulfill({
    status: 200,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'content-security-policy': STRICT_CSP,
    },
    body: [
      '<!doctype html>',
      '<html lang="en"><head><meta charset="utf-8" /><title>myctx</title>',
      '<link rel="stylesheet" href="/style.css" />',
      '<script type="module" src="/csp-boot.js"></script>',
      '</head><body></body></html>',
    ].join(''),
  }));
  await page.route('http://127.0.0.1:4175/csp-boot.js', (route) => route.fulfill({
    status: 200,
    headers: { 'content-type': 'text/javascript; charset=utf-8' },
    body: 'import init from "/myctx-web.js"; init({ module_or_path: "/myctx-web_bg.wasm" });\n',
  }));

  await page.goto('http://127.0.0.1:4175/');
  await page.getByText('No documents yet').waitFor();
  await page.keyboard.press('Control+k');
  await page.getByRole('dialog', { name: 'Quick jump and search' }).waitFor();
  await page.keyboard.press('Escape');
  await page.keyboard.press('?');
  await page.getByRole('dialog', { name: 'Keyboard shortcuts' }).waitFor();
  await page.keyboard.press('Escape');
  assert.deepEqual(await page.evaluate(() => window.__cspViolations), []);
});

test('delayed attachment upload guards panel switches until upload persists and hides file input', async (t) => {
  const page = await browserPage(t);
  const docId = '01950000-0000-7000-8000-000000000901';
  const fileId = '01950000-0000-7000-8000-000000000902';
  let uploadedFile = null;
  let releaseUpload;
  const uploadStarted = new Promise((resolve) => {
    releaseUpload = resolve;
  });
  let allowFinish;
  const uploadGate = new Promise((resolve) => {
    allowFinish = resolve;
  });

  await page.route('**/api/me', (route) => route.fulfill({
    json: {
      ...SIGNED_IN_ME,
      uploads: {
        multipart_enabled: false,
        single_shot_enabled: true,
        upload_cutoff_bytes: 5 * 1024 * 1024,
        max_blob_bytes: 5 * 1024 * 1024,
      },
    },
  }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({
    json: { ...EMPTY_OVERVIEW, can_access_vault: true },
  }));
  await page.route(`**/api/content/documents/${docId}/files`, async (route) => {
    if (route.request().method() === 'POST') {
      releaseUpload();
      await uploadGate;
      uploadedFile = {
        id: fileId,
        filename: 'delayed-note.txt',
        mime_type: 'text/plain',
        size_bytes: 12,
        description: '',
        is_secret: false,
        storage_kind: 'managed',
        external_uri: null,
        downloadable: true,
        preview_kind: 'text',
        revision: 1,
        has_previous_versions: false,
        created_at: '2026-12-20T10:00:00Z',
      };
      return route.fulfill({
        status: 201,
        json: {
          file_id: fileId,
          document_id: docId,
          space: 'alice',
          filename: 'delayed-note.txt',
          description: '',
          mime_type: 'text/plain',
          size_bytes: 12,
          checksum: '0'.repeat(64),
          storage: 'blob',
          created_by: 'alice',
          created_at: '2026-12-20T10:00:00Z',
        },
      });
    }
    return route.continue();
  });
  await page.route(`**/api/content/documents/${docId}*`, (route) => route.fulfill({
    json: {
      id: docId,
      space: 'alice',
      title: 'Delayed Upload Doc',
      body: 'Body text',
      body_total_chars: 9,
      body_offset: 0,
      body_truncated: false,
      next_body_offset: null,
      tags: [],
      external_key: null,
      starts_on: null,
      ends_on: null,
      days_left: null,
      version: 1,
      created_at: '2026-12-20T10:00:00Z',
      updated_at: '2026-12-20T10:00:00Z',
      archived_at: null,
      has_secret: false,
      secret_version: null,
      can_reveal_secret: false,
      can_manage_secret: false,
      my_access: 'owner',
      members: [],
      circles: [],
      files: uploadedFile ? [uploadedFile] : [],
    },
  }));

  await page.goto(`http://127.0.0.1:4175/?document=${docId}`);
  await page.getByRole('heading', { name: 'Delayed Upload Doc', exact: true }).waitFor();
  await page.getByRole('button', { name: 'Attached files', exact: true }).click();

  const fileInput = page.getByLabel('Choose file to attach');
  const display = await fileInput.evaluate((el) => getComputedStyle(el).display);
  assert.equal(display, 'none', 'hidden file input with .u-hidden must compute to display: none');

  await fileInput.setInputFiles({
    name: 'delayed-note.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from('hello world!'),
  });
  await page.getByRole('button', { name: 'Confirm upload', exact: true }).click();
  await uploadStarted;

  // Filename appears in progress card immediately, before persistence completes.
  await page.getByText('delayed-note.txt', { exact: true }).first().waitFor();
  assert.equal(
    await page.getByRole('link', { name: 'Download delayed-note.txt', exact: true }).count(),
    0,
  );

  // Attempting to switch panels during an active upload is guarded rather than aborting silently.
  await page.getByRole('button', { name: 'Access and sharing', exact: true }).click();
  await page.getByText('Wait for or cancel the active upload before switching panels.').waitFor();

  // Once the upload resolves, the Download link appears and panel switching succeeds.
  allowFinish();
  await page.getByRole('link', { name: 'Download delayed-note.txt', exact: true }).waitFor();
  await page.getByRole('button', { name: 'Access and sharing', exact: true }).click();
  await page.getByRole('region', { name: 'People with access' }).waitFor();
});

test('theme preserves myctx_console_theme, tracks OS prefers-color-scheme in System mode, and keeps dark primary button contrast', async (t) => {
  const page = await browserPage(t);
  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({ json: EMPTY_OVERVIEW }));
  await page.route('**/api/auth', (route) => route.fulfill({
    json: {
      user: 'alice',
      user_id: SIGNED_IN_ME.user_id,
      target_space: 'alice',
      mcp_url: 'https://myctx.example.com/mcp',
      external_as_issuer: 'https://idp.example.com',
      current_session_id: '01950000-0000-7000-8000-000000000100',
      authenticated_at: '2026-12-20T00:00:00Z',
      fresh_auth_until: '2026-12-20T13:00:00Z',
      sessions: [],
      identities: [],
      audit_log: [
        {
          id: 1,
          occurred_at: '2026-12-20T00:00:00Z',
          action: 'session.login',
          actor: 'alice',
          provider_id: 'dex',
          session_id: '01950000-0000-7000-8000-000000000100',
          details: {},
        },
      ],
    },
  }));
  await page.route('**/api/auth/providers', (route) => route.fulfill({
    json: { providers: [{ id: 'dex', display_name: 'Demo', registration: 'open' }] },
  }));

  await page.route('**/api/content/documents*', (route) => route.fulfill({
    json: { mode: 'browse', sort: 'updated', documents: [], related_tags: [], has_more: false, next_offset: null },
  }));

  // 1. Existing myctx_console_theme="dark" preference is respected and dark .btn-primary has high contrast.
  await page.addInitScript(() => {
    if (!window.__themeTestSeeded) {
      window.__themeTestSeeded = true;
      localStorage.setItem('myctx_console_theme', 'dark');
    }
  });
  await page.goto('http://127.0.0.1:4175/?tab=auth');
  await page.getByRole('heading', { name: 'Account & Security' }).waitFor();
  await page.locator('.btn-primary').first().waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.getAttribute('data-theme')), 'dark');

  const contrast = await page.evaluate(() => {
    const btn = document.querySelector('.btn-primary');
    if (!btn) return 0;
    const parseRgb = (str) => str.match(/\d+/g).slice(0, 3).map(Number);
    const lum = ([r, g, b]) => {
      const ch = [r, g, b].map((v) => {
        const s = v / 255;
        return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
      });
      return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2];
    };
    const cs = getComputedStyle(btn);
    const l1 = lum(parseRgb(cs.color));
    const l2 = lum(parseRgb(cs.backgroundColor));
    return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
  });
  assert.ok(contrast >= 4.5, `expected dark .btn-primary contrast >= 4.5, got ${contrast.toFixed(2)}`);

  // 2. Switching to System via the segmented radio control removes data-theme and live-tracks OS colorScheme changes.
  await page.getByRole('radio', { name: 'System', exact: true }).click();
  assert.equal(await page.evaluate(() => document.documentElement.getAttribute('data-theme')), null);
  assert.equal(await page.evaluate(() => localStorage.getItem('myctx_console_theme')), null);

  await page.emulateMedia({ colorScheme: 'dark' });
  const darkBg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  await page.emulateMedia({ colorScheme: 'light' });
  const lightBg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  assert.notEqual(darkBg, lightBg, 'System theme must respond live to prefers-color-scheme changes');
});

test('narrow mobile viewports avoid horizontal overflow on feed and source rule forms', async (t) => {
  const page = await browserPage(t);
  const srcId = '01950000-0000-7000-8000-000000000950';
  const imapSource = {
    id: srcId,
    kind: 'imap',
    name: 'Household Mail',
    host: 'imap.example.com',
    port: 993,
    tls_mode: 'implicit',
    username: 'alice@example.com',
    folders: ['INBOX'],
    default_tags: ['email'],
    sender_rules_text: 'billing@utility.example=bills',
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
  };
  await page.route('**/api/me', (route) => route.fulfill({
    json: {
      ...SIGNED_IN_ME,
      sources_enabled: true,
      defaults: { max_initial_messages: 50, poll_interval_secs: 300 },
      sources: [imapSource],
    },
  }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({ json: EMPTY_OVERVIEW }));
  await page.route('**/api/sources/feed', (route) => route.fulfill({
    json: {
      cached: false,
      sources: [
        {
          source_id: srcId,
          source_name: 'Household Mail',
          kind: 'imap',
          folder: 'INBOX',
          uidvalidity: 7,
          ok: true,
          error: null,
          hit_count: 1,
          new_count: 1,
        },
      ],
      counts: { new: 1, imported: 0, dismissed: 0, archived: 0, total: 1 },
      messages: [
        {
          source_id: srcId,
          source_name: 'Household Mail',
          kind: 'imap',
          folder: 'INBOX',
          uidvalidity: 7,
          uid: 42,
          from: 'Billing <billing@utility.example>',
          to: 'alice@example.com',
          subject: 'Monthly utility bill statement with long subject line for mobile layout verification',
          date: '2026-12-20T09:00:00Z',
          message_id: '<m950@example.com>',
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
      ],
      has_more: false,
    },
  }));

  for (const width of [320, 375, 820]) {
    await page.setViewportSize({ width, height: 800 });
    await page.goto('http://127.0.0.1:4175/?tab=feed');
    await page.getByText('Monthly utility bill statement').waitFor();
    const feedOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    );
    assert.ok(
      feedOverflow <= 1,
      `feed overflowed at ${width}px by ${feedOverflow}px`,
    );

    await page.goto('http://127.0.0.1:4175/?tab=sources');
    await page.getByRole('button', { name: 'Edit', exact: true }).first().click();
    await page.getByPlaceholder('billing@utility.example').or(page.getByRole('button', { name: /Add rule/i })).first().waitFor();
    const sourceOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    );
    assert.ok(
      sourceOverflow <= 1,
      `sources form overflowed at ${width}px by ${sourceOverflow}px`,
    );
  }
});

test('multi-provider sign-in, URL error flash, and /api/me Retry recovery work', async (t) => {
  const page = await browserPage(t);
  let meAttempts = 0;
  await page.route('**/api/me', (route) => {
    meAttempts += 1;
    if (meAttempts === 1) {
      return route.fulfill({ status: 503, json: { error: { message: 'Gateway timeout' } } });
    }
    return route.fulfill({
      json: {
        authenticated: false,
        sources_enabled: false,
        allow_secrets: false,
        oidc_display_name: 'Demo',
      },
    });
  });
  await page.route('**/api/auth/providers', (route) => route.fulfill({
    json: {
      providers: [
        { id: 'dex', display_name: 'Demo', registration: 'open' },
        { id: 'github', display_name: 'GitHub', registration: 'invite' },
      ],
    },
  }));

  await page.goto('http://127.0.0.1:4175/?err=Session+expired');
  await page.getByRole('heading', { name: 'Unable to connect' }).waitFor();
  await page.getByRole('alert').getByText('Session expired').waitFor();
  await page.getByRole('button', { name: 'Retry', exact: true }).click();

  const demoLink = page.getByRole('link', { name: /Continue to Demo/ });
  const ghLink = page.getByRole('link', { name: /Continue to GitHub/ });
  await demoLink.waitFor();
  await ghLink.waitFor();
  assert.equal(await demoLink.getAttribute('href'), '/login?provider=dex');
  assert.equal(await ghLink.getAttribute('href'), '/login?provider=github');
});

test('rail expands space tags, switches to Settings rail with Back return, and shows live pending approvals badge', async (t) => {
  const page = await browserPage(t);
  const approvalId = '01950000-0000-7000-8000-000000000777';
  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_SECRETS_ME }));
  await page.route('**/api/content/overview*', (route) => {
    const space = new URL(route.request().url()).searchParams.get('space');
    const sharedOverview = {
      ...EMPTY_OVERVIEW,
      spaces: [
        { space: 'alice', document_count: 1, latest_updated_at: null },
        { space: 'family', document_count: 2, latest_updated_at: null },
      ],
      circles: [
        {
          circle: 'family',
          role: 'owner',
          auto_co_own: false,
          description: '',
          member_count: 2,
          document_count: 2,
        },
      ],
    };
    if (space === 'family') {
      return route.fulfill({
        json: {
          ...sharedOverview,
          tags: [
            { tag: 'insurance', document_count: 2 },
            { tag: 'home', document_count: 1 },
          ],
        },
      });
    }
    return route.fulfill({
      json: {
        ...sharedOverview,
        tags: [],
      },
    });
  });
  await page.route('**/api/content/documents*', (route) => route.fulfill({
    json: { mode: 'browse', sort: 'updated', documents: [], related_tags: [], has_more: false, next_offset: null },
  }));
  const futureExpiry = new Date(Date.now() + 3_600_000).toISOString();
  await page.route('**/api/secret-approvals', (route) => route.fulfill({
    json: [
      {
        id: approvalId,
        document_id: '01950000-0000-7000-8000-000000000888',
        title: 'Router Config',
        space: 'family',
        key: 'wifi_password',
        file_id: null,
        issuer: 'https://idp.example.com',
        client_id: 'dyn$claude',
        connection_id: CONN_1,
        agent_id: AGENT_1,
        access_agent_id: AGENT_1,
        default_name: 'Claude',
        custom_name: null,
        reported_name: null,
        field_id: FIELD_1,
        can_remember: true,
        decision: 'pending',
        requested_at: '2026-12-20T10:00:00Z',
        granted_at: null,
        expires_at: futureExpiry,
        available: true,
        nested: false,
      },
    ],
  }));
  await page.route('**/api/auth', (route) => route.fulfill({
    json: {
      user: 'alice',
      user_id: SIGNED_IN_SECRETS_ME.user_id,
      target_space: 'alice',
      mcp_url: 'https://myctx.example.com/mcp',
      external_as_issuer: 'https://idp.example.com',
      current_session_id: '01950000-0000-7000-8000-000000000100',
      authenticated_at: '2026-12-20T00:00:00Z',
      fresh_auth_until: '2026-12-20T13:00:00Z',
      sessions: [],
      identities: [],
      audit_log: [
        {
          id: 1,
          occurred_at: '2026-12-20T00:00:00Z',
          action: 'session.login',
          actor: 'alice',
          provider_id: 'dex',
          session_id: '01950000-0000-7000-8000-000000000100',
          details: {},
        },
      ],
    },
  }));
  await page.route('**/api/auth/providers', (route) => route.fulfill({
    json: { providers: [{ id: 'dex', display_name: 'Demo', registration: 'open' }] },
  }));

  await page.goto('http://127.0.0.1:4175/');
  // Live pending approvals badge appears in the AI access rail section.
  await page.locator('.rail-badge').getByText('1', { exact: true }).waitFor();

  // Expand the `family` space to reveal `#insurance` tag and click it.
  await page.getByRole('button', { name: 'Expand family topics', exact: true }).click();
  await page.getByRole('button', { name: '#insurance' }).click();
  assert.match(page.url(), /space=family.*tag=insurance/);

  // Clicking the account footer opens the dedicated Settings rail; Back returns to the prior route.
  await page.locator('.rail-account-trigger').click();
  await page.getByRole('heading', { name: 'Account & Security' }).waitFor();
  await page.getByRole('button', { name: 'Back', exact: true }).click();
  assert.match(page.url(), /space=family.*tag=insurance/);
});

test('documents list shows expiry banner, multi-tag filters, owner-only Select mode, and confirmed bulk archive with reason', async (t) => {
  const page = await browserPage(t);
  const ownedId = '01950000-0000-7000-8000-000000000911';
  const readOnlyId = '01950000-0000-7000-8000-000000000912';
  const bulkPayloads = [];
  const docQueries = [];

  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({
    json: {
      ...EMPTY_OVERVIEW,
      total_documents: 2,
      expiring_soon_count: 1,
    },
  }));
  await page.route('**/api/content/documents/bulk-archive', async (route) => {
    bulkPayloads.push(route.request().postDataJSON());
    return route.fulfill({
      json: {
        archived_ids: [ownedId],
        already_archived_ids: [],
        skipped_ids: [],
      },
    });
  });
  await page.route('**/api/content/documents*', (route) => {
    const sp = new URL(route.request().url()).searchParams;
    docQueries.push({
      tag: sp.get('tag'),
      tags: sp.get('tags'),
      sort: sp.get('sort'),
    });
    return route.fulfill({
      json: {
        mode: 'browse',
        sort: sp.get('sort') || 'updated',
        documents: [
          {
            id: ownedId,
            space: 'alice',
            title: 'Owned Policy',
            snippet: 'Coverage overview text',
            snippet_segments: null,
            tags: ['home', 'insurance'],
            external_key: null,
            starts_on: null,
            ends_on: '2026-12-31',
            days_left: 11,
            version: 3,
            updated_at: '2026-12-20T10:00:00Z',
            archived_at: null,
            has_secret: false,
            file_count: 0,
            my_access: 'owner',
            match_type: null,
            score: null,
          },
          {
            id: readOnlyId,
            space: 'family',
            title: 'Shared Read-Only Note',
            snippet: 'Read only notes',
            snippet_segments: null,
            tags: ['home'],
            external_key: null,
            starts_on: null,
            ends_on: null,
            days_left: null,
            version: 1,
            updated_at: '2026-12-19T10:00:00Z',
            archived_at: null,
            has_secret: false,
            file_count: 0,
            my_access: 'read',
            match_type: null,
            score: null,
          },
        ],
        related_tags: [
          { tag: 'home', document_count: 2 },
          { tag: 'insurance', document_count: 1 },
        ],
        has_more: false,
        next_offset: null,
      },
    });
  });

  await page.goto('http://127.0.0.1:4175/');
  await page.getByText('1 document expiring within 30 days').waitFor();
  await page.getByText('Showing 2 of 2').waitFor();
  // Checkboxes are hidden until Select mode is enabled.
  assert.equal(await page.locator('tbody input[type="checkbox"]').count(), 0);

  // Multi-tag filtering adds both tags to URL (?tags=home,insurance).
  await page.getByRole('button', { name: '#home (2)' }).click();
  await page.getByRole('button', { name: '#insurance (1)' }).click();
  assert.match(page.url(), /tags=home%2Cinsurance/);

  // Enter Select mode: only the owner row gets a checkbox; bulk archive requires confirmation and sends reason.
  await page.getByRole('button', { name: 'Select', exact: true }).click();
  assert.equal(await page.locator('tbody input[type="checkbox"]').count(), 1);
  await page.locator('tbody input[type="checkbox"]').first().check();
  await page.getByRole('button', { name: 'Archive selected', exact: true }).click();
  assert.equal(bulkPayloads.length, 0);
  await page.getByLabel('Archive reason').fill('Expired policy');
  await page.getByRole('button', { name: 'Confirm archive', exact: true }).click();
  await page.getByText(/Archived 1 document/).waitFor();
  assert.deepEqual(bulkPayloads, [{ ids: [ownedId], reason: 'Expired policy' }]);
});

test('document reader renders CSP-safe image text, email envelope, details inspector, inline secret bar, and owner-only archive confirm', async (t) => {
  const page = await browserPage(t);
  const docId = '01950000-0000-7000-8000-000000000921';
  const archivePayloads = [];

  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_SECRETS_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({
    json: { ...EMPTY_OVERVIEW, can_access_vault: true },
  }));
  await page.route(`**/api/content/documents/${docId}/secret/reveal`, (route) => route.fulfill({
    json: {
      document_id: docId,
      space: 'alice',
      version: 1,
      latest_version: 1,
      is_historical: false,
      updated_by: 'alice',
      updated_at: '2026-12-20T10:00:00Z',
      data: { wifi_pin: '884422' },
    },
  }));
  await page.route(`**/api/content/documents/${docId}/archive`, (route) => {
    archivePayloads.push(route.request().postDataJSON());
    return route.fulfill({
      json: {
        id: docId,
        version: 3,
        archived_at: '2026-12-20T11:00:00Z',
        changed: true,
      },
    });
  });
  await page.route(`**/api/content/documents/${docId}*`, (route) => route.fulfill({
    json: {
      id: docId,
      space: 'alice',
      title: 'Router Setup Email',
      body: [
        'Email from Lee <lee@example.com> - Router Setup',
        '',
        '- **From:** Lee <lee@example.com>',
        '- **To:** alice@example.com',
        '- **Date:** 2026-12-20T09:00:00Z',
        '',
        '---',
        '',
        '## Setup Steps',
        '',
        'See ![Wiring diagram](https://example.com/wire.png) for details.',
      ].join('\n'),
      body_total_chars: 210,
      body_offset: 0,
      body_truncated: false,
      next_body_offset: null,
      tags: ['network'],
      external_key: 'email:abc:42',
      starts_on: null,
      ends_on: null,
      days_left: null,
      version: 2,
      created_at: '2026-12-20T09:00:00Z',
      updated_at: '2026-12-20T10:00:00Z',
      archived_at: null,
      has_secret: true,
      secret_version: 1,
      can_reveal_secret: true,
      can_manage_secret: true,
      my_access: 'owner',
      members: [],
      circles: [],
      files: [],
    },
  }));

  await page.goto(`http://127.0.0.1:4175/?document=${docId}`);
  await page.getByRole('heading', { name: 'Router Setup Email' }).waitFor();

  // Image markdown renders as CSP-safe plain text placeholder, NOT an <a> link.
  await page.getByText('[Image: Wiring diagram]').waitFor();
  assert.equal(await page.locator('a[href*="wire.png"]').count(), 0);

  // Email envelope headers appear in the right Details inspector alongside TOC.
  const inspector = page.getByRole('complementary', { name: 'Document details' });
  await inspector.waitFor();
  await inspector.getByText('Setup Steps').waitFor();
  await inspector.getByText('Lee <lee@example.com>').waitFor();

  // `]` toggles the Details inspector closed and back open.
  await page.keyboard.press(']');
  await inspector.waitFor({ state: 'detached' });
  await page.keyboard.press(']');
  await inspector.waitFor();

  // Inline Vault secret bar reveals fields with countdown and hides cleanly.
  await page.getByRole('button', { name: 'Reveal secret' }).click();
  await page.getByText('wifi_pin', { exact: true }).waitFor();
  await page.getByText(/Hides in \d+s/).waitFor();
  await page.getByRole('button', { name: 'Hide', exact: true }).click();
  assert.equal(await page.getByText('wifi_pin', { exact: true }).count(), 0);

  // Archive opens inline confirmation bar and sends optional audit reason.
  await page.getByRole('button', { name: 'Archive', exact: true }).click();
  assert.equal(archivePayloads.length, 0);
  await page.getByLabel('Archive or restore reason').fill('Replaced router');
  await page.getByRole('button', { name: 'Confirm archive', exact: true }).click();
  await page.getByText('Document archived.').waitFor();
  assert.deepEqual(archivePayloads, [{ expected_version: 2, reason: 'Replaced router' }]);
});

test('access panel merges circle-inherited people with ConfirmModal, secret panel restores versions, and preview gallery steps with arrows', async (t) => {
  const page = await browserPage(t);
  const docId = '01950000-0000-7000-8000-000000000931';
  const file1 = '01950000-0000-7000-8000-000000000932';
  const file2 = '01950000-0000-7000-8000-000000000933';
  const secretPuts = [];

  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_SECRETS_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({
    json: { ...EMPTY_OVERVIEW, can_access_vault: true },
  }));
  await page.route('**/api/circles*', (route) => route.fulfill({
    json: {
      circles: [
        {
          name: 'family',
          description: 'Household',
          auto_co_own: false,
          my_role: 'owner',
          document_count: 1,
          members: [
            { member: 'alice', role: 'owner', joined_at: '2026-12-20T00:00:00Z' },
            { member: 'lee', role: 'write', joined_at: '2026-12-20T00:00:00Z' },
          ],
          created_at: '2026-12-20T00:00:00Z',
          archived_at: null,
        },
      ],
      known_users: ['alice', 'bob', 'lee'],
    },
  }));
  await page.route('**/api/secret-approvals*', (route) => route.fulfill({ json: [] }));
  await page.route(`**/api/content/documents/${docId}/secret/versions`, (route) => route.fulfill({
    json: {
      document_id: docId,
      latest_version: 2,
      versions: [
        { version: 2, changed_at: '2026-12-20T10:00:00Z', changed_by: 'alice' },
        { version: 1, changed_at: '2026-12-19T10:00:00Z', changed_by: 'alice' },
      ],
    },
  }));
  await page.route(`**/api/content/documents/${docId}/secret/reveal`, (route) => {
    const body = route.request().postDataJSON();
    const ver = body?.version || 2;
    return route.fulfill({
      json: {
        document_id: docId,
        space: 'family',
        version: ver,
        latest_version: 2,
        is_historical: ver !== 2,
        updated_by: 'alice',
        updated_at: '2026-12-20T10:00:00Z',
        data: ver === 1 ? { pin: '1111' } : { pin: '2222' },
      },
    });
  });
  await page.route(`**/api/content/documents/${docId}/secret`, (route) => {
    secretPuts.push(route.request().postDataJSON());
    return route.fulfill({
      json: {
        document_id: docId,
        version: 3,
        updated_by: 'alice',
        updated_at: '2026-12-20T11:00:00Z',
      },
    });
  });
  await page.route(`**/api/content/files/${file1}/text*`, (route) => route.fulfill({
    json: {
      id: file1,
      filename: 'one.txt',
      mime_type: 'text/plain',
      text: 'First file text content',
      truncated: false,
      total_bytes: 23,
    },
  }));
  await page.route(`**/api/content/files/${file2}/text*`, (route) => route.fulfill({
    json: {
      id: file2,
      filename: 'two.txt',
      mime_type: 'text/plain',
      text: 'Second file text content',
      truncated: false,
      total_bytes: 24,
    },
  }));
  await page.route(`**/api/content/documents/${docId}*`, (route) => route.fulfill({
    json: {
      id: docId,
      space: 'family',
      title: 'Shared Household Vault',
      body: 'Household notes',
      body_total_chars: 15,
      body_offset: 0,
      body_truncated: false,
      next_body_offset: null,
      tags: [],
      external_key: null,
      starts_on: null,
      ends_on: null,
      days_left: null,
      version: 2,
      created_at: '2026-12-19T10:00:00Z',
      updated_at: '2026-12-20T10:00:00Z',
      archived_at: null,
      has_secret: true,
      secret_version: 2,
      can_reveal_secret: true,
      can_manage_secret: true,
      my_access: 'owner',
      members: [
        { member: 'alice', role: 'owner', from_version: 1 },
        { member: 'bob', role: 'read', from_version: 1 },
      ],
      circles: [
        { circle: 'family', access: 'write', from_version: 1 },
      ],
      files: [
        {
          id: file1,
          filename: 'one.txt',
          mime_type: 'text/plain',
          size_bytes: 23,
          description: 'First note',
          is_secret: false,
          storage_kind: 'managed',
          external_uri: null,
          downloadable: true,
          preview_kind: 'text',
          revision: 1,
          has_previous_versions: false,
          created_at: '2026-12-20T10:00:00Z',
        },
        {
          id: file2,
          filename: 'two.txt',
          mime_type: 'text/plain',
          size_bytes: 24,
          description: 'Second note',
          is_secret: false,
          storage_kind: 'managed',
          external_uri: null,
          downloadable: true,
          preview_kind: 'text',
          revision: 1,
          has_previous_versions: false,
          created_at: '2026-12-20T10:01:00Z',
        },
      ],
    },
  }));

  await page.goto(`http://127.0.0.1:4175/?document=${docId}`);
  await page.getByRole('heading', { name: 'Shared Household Vault' }).waitFor();

  // 1. Access panel merges circle-inherited member `lee` and shows Home circle badge + ConfirmModal on unlink.
  await page.getByRole('button', { name: 'Access and sharing', exact: true }).click();
  await page.getByRole('cell', { name: 'lee', exact: true }).waitFor();
  await page.getByText('via family (write)').first().waitFor();
  await page.getByText('Home circle', { exact: true }).waitFor();
  await page.getByRole('button', { name: 'Unlink', exact: true }).click();
  await page.getByRole('dialog', { name: 'Unlink circle "family"?' }).waitFor();
  await page.getByRole('button', { name: 'Cancel', exact: true }).click();

  // 2. Secret panel auto-loads version history and restores v1 behind ConfirmModal.
  await page.getByRole('button', { name: 'Secret *', exact: true }).click();
  await page.getByText('Secret version history').waitFor();
  await page.getByRole('button', { name: 'Restore', exact: true }).click();
  await page.getByRole('dialog', { name: 'Restore secret from v1?' }).waitFor();
  await page.getByRole('button', { name: 'Restore v1', exact: true }).click();
  await page.getByText(/Restored vault secret from v1 as v3/).waitFor();
  assert.deepEqual(secretPuts, [{ data: { pin: '1111' }, expected_version: 2, reason: 'Restored secret from v1' }]);

  // 3. Attachments gallery preview steps from 1/2 -> 2/2 with ArrowRight.
  await page.getByRole('button', { name: 'Attached files', exact: true }).click();
  await page.getByRole('button', { name: 'Preview', exact: true }).first().click();
  await page.getByText('1 / 2', { exact: true }).waitFor();
  await page.getByText('First file text content').waitFor();
  await page.keyboard.press('ArrowRight');
  await page.getByText('2 / 2', { exact: true }).waitFor();
  await page.getByText('Second file text content').waitFor();
  await page.keyboard.press('Escape');
});

test('circles fallback invite, feed markdown & inline skip, approvals granted-key fix, agent capability summary, sources Fix, and account audit sentences', async (t) => {
  const page = await browserPage(t);
  const srcId = '01950000-0000-7000-8000-00000000e101';
  const docId = '01950000-0000-7000-8000-00000000e201';
  const futureExpiry = new Date(Date.now() + 3_600_000).toISOString();

  await page.route('**/api/me', (route) => route.fulfill({
    json: {
      ...SIGNED_IN_SECRETS_ME,
      sources_enabled: true,
      sources: [
        {
          id: srcId,
          kind: 'imap',
          name: 'Personal Mail',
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
          last_sync_at: '2026-12-20T09:00:00Z',
          last_success_at: null,
          next_sync_at: null,
          last_sync_count: 0,
          consecutive_errors: 1,
          last_error: 'Authentication failed',
        },
      ],
    },
  }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({ json: EMPTY_OVERVIEW }));
  await page.route('**/api/circles*', (route) => route.fulfill({
    json: {
      circles: [
        {
          name: 'family',
          description: 'Home docs',
          auto_co_own: true,
          my_role: 'owner',
          document_count: 1,
          created_at: '2026-12-20T00:00:00Z',
          archived_at: null,
          members: [
            { member: 'alice', role: 'owner', joined_at: '2026-12-20T00:00:00Z' },
            { member: 'bob', role: 'write', joined_at: '2026-12-20T00:00:00Z' },
          ],
        },
      ],
      known_users: ['alice', 'bob'],
    },
  }));
  await page.route('**/api/sources/feed', (route) => route.fulfill({
    json: {
      cached: false,
      sources: [{ source_id: srcId, source_name: 'Personal Mail', kind: 'imap', folder: 'INBOX', uidvalidity: 1, ok: true, error: null, hit_count: 2, new_count: 2 }],
      counts: { new: 2, imported: 0, dismissed: 0, archived: 0, total: 2 },
      messages: [
        {
          source_id: srcId, source_name: 'Personal Mail', kind: 'imap', folder: 'INBOX', uidvalidity: 1, uid: 10,
          from: 'Lee <lee@example.com>', to: 'alice@example.com', subject: 'Invoice Alpha',
          date: '2026-12-20T10:00:00Z', message_id: '<a@example.com>', size_bytes: 1024,
          unseen: true, has_attachments: true, external_key: 'email:10', import_status: 'new',
          existing_document_id: null, existing_space: null, thread_id: null, thread_count: 1,
          thread_participants: [], thread_messages: [],
        },
        {
          source_id: srcId, source_name: 'Personal Mail', kind: 'imap', folder: 'INBOX', uidvalidity: 1, uid: 11,
          from: 'Harvey <harvey@example.com>', to: 'alice@example.com', subject: 'Invoice Beta',
          date: '2026-12-20T09:00:00Z', message_id: '<b@example.com>', size_bytes: 1024,
          unseen: false, has_attachments: false, external_key: 'email:11', import_status: 'new',
          existing_document_id: null, existing_space: null, thread_id: null, thread_count: 1,
          thread_participants: [], thread_messages: [],
        },
      ],
      has_more: false,
      next_before: null,
    },
  }));
  await page.route(`**/api/sources/${srcId}/emails/preview`, (route) => {
    const body = route.request().postDataJSON();
    return route.fulfill({
      json: {
        source_id: srcId, source_name: 'Personal Mail', folder: 'INBOX', uid: body.uid, uidvalidity: 1,
        from: 'Lee <lee@example.com>', to: 'alice@example.com', cc: null, reply_to: 'billing@example.com',
        subject: body.uid === 10 ? 'Invoice Alpha' : 'Invoice Beta',
        date: '2026-12-20T10:00:00Z', message_id: '<a@example.com>',
        external_key: `email:${body.uid}`, import_status: 'new',
        existing_document_id: null, existing_space: null,
        body: '## Summary\n\nTotal due: **$42**', body_total_chars: 30, body_truncated: false,
        attachments: body.uid === 10 ? [
          { filename: 'bill.pdf', mime_type: 'application/pdf', size_bytes: 4096, importable: true, is_inline: false },
          { filename: 'sig.png', mime_type: 'image/png', size_bytes: 512, importable: true, is_inline: true },
        ] : [],
      },
    });
  });
  await page.route(`**/api/sources/${srcId}/emails/dismiss`, (route) => route.fulfill({
    json: { source_id: srcId, external_key: 'email:10', import_status: 'dismissed' },
  }));
  await page.route('**/api/secret-approvals*', (route) => route.fulfill({
    json: [
      {
        id: '01950000-0000-7000-8000-00000000e301', document_id: docId, title: 'Policy', space: 'family',
        key: 'policy_number', file_id: null, issuer: 'https://idp.example.com', client_id: 'dyn$bot',
        connection_id: CONN_1, agent_id: AGENT_1, access_agent_id: AGENT_1,
        default_name: 'Research Bot', custom_name: null, reported_name: 'codex-mcp-client',
        field_id: FIELD_1, can_remember: true, decision: 'pending',
        requested_at: '2026-12-20T12:00:00Z', granted_at: null, expires_at: futureExpiry,
        available: true, nested: false,
      },
      {
        id: '01950000-0000-7000-8000-00000000e302', document_id: docId, title: 'Policy', space: 'family',
        key: 'agent_pin', file_id: null, issuer: 'https://idp.example.com', client_id: 'dyn$bot',
        connection_id: CONN_1, agent_id: AGENT_1, access_agent_id: AGENT_1,
        default_name: 'Research Bot', custom_name: null, reported_name: null,
        field_id: FIELD_1, can_remember: true, decision: 'always',
        requested_at: '2026-12-20T11:00:00Z', granted_at: '2026-12-20T11:01:00Z', expires_at: null,
        available: true, nested: false,
      },
    ],
  }));
  await page.route('**/api/agents', (route) => route.fulfill({
    json: [
      {
        id: AGENT_1, name: 'Research Bot', client: 'dyn$bot', issuer: 'https://idp.example.com',
        seen: '2026-12-20T12:00:00Z', revision: 1, selected: false, files: true, documents: [], circles: [],
        tokens: [{ until: futureExpiry, scopes: ['context:read', 'context:write', 'vault:read', 'sources:read'] }],
      },
    ],
  }));
  await page.route(`**/api/agents/${AGENT_1}*`, (route) => route.fulfill({
    json: { revision: 1, circles: [], documents: [] },
  }));
  await page.route('**/api/secret-agents/inactive', (route) => route.fulfill({ json: [] }));
  await page.route('**/api/auth/providers', (route) => route.fulfill({ json: { providers: [] } }));
  await page.route('**/api/auth', (route) => route.fulfill({
    json: {
      user: 'alice', user_id: SIGNED_IN_SECRETS_ME.user_id, target_space: 'alice',
      mcp_url: 'https://myctx.example.com/mcp', external_as_issuer: 'https://idp.example.com',
      current_session_id: '11111111-1111-4111-8111-111111111111',
      authenticated_at: '2026-12-20T00:00:00Z', fresh_auth_until: futureExpiry,
      sessions: [], identities: [],
      audit_log: [
        { id: 1, occurred_at: '2026-12-20T12:00:00Z', action: 'invite.redeemed', actor: 'alice', provider_id: null, session_id: null, details: {} },
        { id: 2, occurred_at: '2026-12-20T11:00:00Z', action: 'user.provisioned', actor: 'alice', provider_id: 'dex', session_id: null, details: {} },
      ],
    },
  }));

  // 1. Circles: when all known_users are already members, free-text username invite input still renders.
  await page.goto('http://127.0.0.1:4175/?tab=circles&circle=family');
  await page.getByPlaceholder('Username to invite...').waitFor();

  // 2. Feed: Markdown body, inline attachment skipped by default, Select all, and auto-advance after Skip.
  await page.goto('http://127.0.0.1:4175/?tab=feed');
  await page.getByText('Invoice Alpha').click();
  await page.getByRole('heading', { name: 'Summary' }).waitFor();
  await page.getByText('1 of 2 selected').waitFor();
  await page.getByText('Inline', { exact: true }).waitFor();
  await page.getByText('Reply-To: billing@example.com').waitFor();
  await page.locator('.section-card').filter({ hasText: 'Invoice Alpha' }).last().getByRole('button', { name: 'Skip', exact: true }).click();
  await page.getByRole('heading', { name: 'Invoice Beta' }).waitFor();

  // 3. Secret Approvals: shared-secrets table picks granted `agent_pin`, NOT pending `policy_number`!
  await page.goto('http://127.0.0.1:4175/?tab=secrets');
  const sharedSection = page.getByRole('region', { name: 'Shared secrets directory' });
  await sharedSection.getByText('agent_pin', { exact: true }).waitFor();
  assert.equal(await sharedSection.getByText('policy_number').count(), 0);
  await sharedSection.getByRole('link', { name: 'Research Bot' }).waitFor();

  // 4. Agents: read-only 3-column capability summary + connected sources notice.
  await page.goto(`http://127.0.0.1:4175/?tab=agents&agent=${AGENT_1}`);
  await page.getByText('Read and edit', { exact: true }).waitFor();
  await page.getByText('1 approved', { exact: true }).waitFor();
  await page.getByText('Connected sources can be read.').waitFor();

  // 5. Sources: red Fix button opens edit, focuses password, shows edit-mode presets & connectionChanged warning.
  await page.goto('http://127.0.0.1:4175/?tab=sources');
  await page.getByRole('button', { name: 'Fix', exact: true }).click();
  await page.getByRole('button', { name: 'Fastmail', exact: true }).waitFor();
  assert.equal(await page.evaluate(() => document.activeElement?.id), 'imap-password');
  await page.locator('#imap-host').fill('imap.fastmail.com');
  await page.getByText('Re-enter password because host, port, or TLS mode changed.').waitFor();

  // 6. Account: Identities filter matches invite.redeemed & user.provisioned with human sentences.
  await page.goto('http://127.0.0.1:4175/?tab=auth&audit=identities');
  await page.getByText('Redeemed account invite').waitFor();
  await page.getByText('Provisioned account via dex').waitFor();
});
