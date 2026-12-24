import assert from 'node:assert/strict';
import { test } from 'node:test';
import { browserPage } from '../browser.mjs';
import { EMPTY_OVERVIEW, SIGNED_IN_ME, SIGNED_IN_SECRETS_ME } from './fixtures.mjs';

const ACCOUNT_URL = 'http://127.0.0.1:4175/?tab=auth';

for (const [source, viewport, navigateToTrigger, selector] of [
  ['sidebar', { width: 1440, height: 960 }, async (page) => {
    await page.goto(ACCOUNT_URL);
    await page.getByRole('heading', { name: 'Account', exact: true }).waitFor();
  }, '.rail-signout-btn, .rail-nav-item'],
  ['mobile settings directory', { width: 390, height: 844 }, async (page) => {
    await page.goto('http://127.0.0.1:4175/');
    await page.getByRole('button', { name: 'Open navigation menu' }).click();
    await page.getByRole('button', { name: /Settings and account/ }).click();
    await page.locator('.settings-dir-row', { hasText: /^Sign out$/ }).waitFor();
  }, '.settings-dir-row'],
]) {
  test(`signing out from the ${source} clears local state before provider navigation`, async (t) => {
    const page = await browserPage(t);
    await page.setViewportSize(viewport);
    await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_ME }));
    await page.route('**/api/content/overview*', (route) => route.fulfill({ json: EMPTY_OVERVIEW }));
    await page.route('**/api/content/documents*', (route) => route.fulfill({
      json: { documents: [], total: 0, limit: 20, offset: 0 },
    }));
    await page.route('**/api/auth', (route) => route.fulfill({
      json: {
        ...SIGNED_IN_ME,
        mcp_url: 'https://myctx.example.com/mcp',
        external_as_issuer: 'https://idp.example.com',
        current_session_id: SIGNED_IN_ME.user_id,
        authenticated_at: '2026-12-20T00:00:00Z',
        fresh_auth_until: '2026-12-20T01:00:00Z',
        sessions: [],
        identities: [],
        audit_log: [],
      },
    }));
    await page.route('**/api/auth/providers', (route) => route.fulfill({ json: { providers: [] } }));
    // A fragment redirect keeps the same document alive so a reload cannot hide stale state.
    await page.route('**/api/auth/logout', (route) => route.fulfill({
      json: {
        ok: true,
        logout_url: `${page.url()}#provider-logout`,
      },
    }));
    await navigateToTrigger(page);
    const uploads = 'myctx.multipart.uploads.v1';
    await page.evaluate((key) => sessionStorage.setItem(key, '[]'), uploads);
    await page.locator(selector).filter({ hasText: /^Sign out$/ }).first().click();
    await page.waitForURL((url) => url.hash === '#provider-logout');
    await page.getByRole('link', { name: 'Continue to Demo' }).waitFor();
    assert.equal(await page.evaluate((key) => sessionStorage.getItem(key), uploads), null);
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

  await page.goto('http://127.0.0.1:4175/?tab=auth');
  await page.getByRole('heading', { name: 'Account', exact: true }).waitFor();
  await page.getByText('Mobile Browser').waitFor();
  await page.getByText(/alice@example\.com/).waitFor();
  // Already-linked `dex` must be filtered out; unlinked `github` is offered via Link provider button.
  await page.getByRole('button', { name: 'Link provider' }).waitFor();

  // Activity filter updates URL and filters activity rows (expand Recent activity first).
  await page.getByRole('button', { name: /Recent activity/ }).click();
  await page.getByRole('button', { name: 'Identities', exact: true }).click();
  await page.getByText('Linked backup identity').waitFor();
  assert.equal(new URL(page.url()).searchParams.get('audit'), 'identities');

  // Ordinary 403 stays in-page with a flash banner; retry succeeds (both behind ConfirmModal).
  const otherRow = page.locator('.list-row', { hasText: 'Mobile Browser' });
  await otherRow.getByRole('button', { name: 'Sign out' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Sign out' }).click();
  await page.getByText(/CSRF token mismatch/).waitFor();

  // While >1 sessions exist, `Sign out all` is visible; 403 fresh_auth_required redirects cleanly.
  await otherRow.getByRole('button', { name: 'Sign out' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Sign out' }).click();
  await otherRow.waitFor({ state: 'detached' });
  // Once <= 1 session remains, `Sign out all` hides.
  assert.equal(await page.getByRole('button', { name: 'Sign out all' }).count(), 0);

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
  await page.reload();
  await page.getByRole('button', { name: 'Sign out all' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Sign out all' }).click();
  const reauthLink = page.getByRole('link', { name: 'Re-verify sign-in' });
  await reauthLink.waitFor();
  const reauthHref = await reauthLink.getAttribute('href');
  assert.match(reauthHref, /^\/login\?provider=dex&fresh=1&return_to=/);
  assert.ok(decodeURIComponent(reauthHref).includes('/?tab=auth&audit=identities'));
});
