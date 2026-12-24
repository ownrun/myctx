import assert from 'node:assert/strict';
import { test } from 'node:test';
import { browserPage } from '../browser.mjs';
import { SIGNED_IN_ME, EMPTY_OVERVIEW, SIGNED_IN_SECRETS_ME, AGENT_1, FIELD_1, CONN_1 } from './fixtures.mjs';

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
  const beforeBox = await page.locator('.workspace-body').boundingBox();
  await page.keyboard.press('[');
  await page.getByRole('button', { name: 'Show navigation sidebar' }).waitFor();
  const collapsedBox = await page.locator('.workspace-body').boundingBox();
  assert.ok(collapsedBox && beforeBox && collapsedBox.width > beforeBox.width + 100);
  await page.keyboard.press('[');
  await page.getByRole('button', { name: 'Show navigation sidebar' }).waitFor({ state: 'detached' });

  // Document reader shortcuts: `2` switches to History, `1` returns to Document, `e` enters edit mode.
  await page.keyboard.press('2');
  await page.getByText('Version history', { exact: true }).waitFor();
  await page.keyboard.press('1');
  await page.getByRole('heading', { name: 'Shortcut Test Doc' }).waitFor();
  await page.keyboard.press('e');
  await page.getByLabel('Document Markdown body').waitFor();

  // Desktop-collapsed -> mobile viewport: hamburger button still opens visible slide-over drawer.
  await page.getByRole('button', { name: 'Done' }).click();
  await page.keyboard.press('[');
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole('button', { name: 'Open navigation menu' }).click();
  const drawer = page.locator('.drawer-panel .app-rail-drawer');
  await drawer.waitFor();
  await page.waitForTimeout(250);
  const drawerBox = await drawer.boundingBox();
  assert.ok(drawerBox && drawerBox.x >= -1 && drawerBox.width >= 200);
  await page.keyboard.press('Escape');
  await drawer.waitFor({ state: 'detached' });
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
  await page.getByRole('heading', { name: 'Account', exact: true }).waitFor();
  // Verify dark mode is applied and check .btn-primary contrast on Circles.
  assert.equal(await page.evaluate(() => document.documentElement.getAttribute('data-theme')), 'dark');
  await page.goto('http://127.0.0.1:4175/?tab=circles');
  await page.locator('.btn-primary').first().waitFor();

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
  await page.goto('http://127.0.0.1:4175/?tab=auth');
  await page.getByRole('radio', { name: 'System', exact: true }).click();
  assert.equal(await page.evaluate(() => document.documentElement.getAttribute('data-theme')), null);
  assert.equal(await page.evaluate(() => localStorage.getItem('myctx_console_theme')), null);

  await page.emulateMedia({ colorScheme: 'dark' });
  const darkBg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  await page.emulateMedia({ colorScheme: 'light' });
  const lightBg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  assert.notEqual(darkBg, lightBg, 'System theme must respond live to prefers-color-scheme changes');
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
  await page.getByRole('heading', { name: 'Account', exact: true }).waitFor();
  await page.getByRole('button', { name: 'Back', exact: true }).click();
  assert.match(page.url(), /space=family.*tag=insurance/);
});
