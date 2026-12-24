import assert from 'node:assert/strict';
import { test } from 'node:test';
import { browserPage } from '../browser.mjs';
import { SIGNED_IN_ME, EMPTY_OVERVIEW } from './fixtures.mjs';

test('history panel toggles diff/snapshot without stale cmp, shows status metadata diff, and relations preloads/links/unlinks', async (t) => {
  const page = await browserPage(t);
  const docId = '01950000-0000-7000-8000-00000000f201';
  const doc2Id = '01950000-0000-7000-8000-00000000f202';
  let links = [];
  let createdLinks = 0;
  let deletedLinks = 0;

  const doc = {
    id: docId, space: 'alice', title: 'Boiler Guide', body: 'Line one\nLine two updated\n',
    body_total_chars: 26, body_offset: 0, body_truncated: false, next_body_offset: null,
    tags: ['home'], external_key: null, starts_on: '2026-02-01', ends_on: null, days_left: null,
    version: 2, created_at: '2026-12-20T00:00:00Z', updated_at: '2026-12-21T00:00:00Z',
    archived_at: null, has_secret: false, secret_version: null, can_reveal_secret: false,
    can_manage_secret: false, my_access: 'owner',
    members: [{ member: 'alice', role: 'owner', from_version: 1 }], circles: [], files: [],
  };
  const v1 = {
    document_id: docId, version: 1, changed_at: '2026-12-20T00:00:00Z', changed_by: 'alice',
    actor_app: null, change_reason: 'Initial', changed_fields: ['title', 'body'],
    space: 'alice', title: 'Boiler Guide', body: 'Line one\nLine two\n',
    body_total_chars: 18, body_offset: 0, body_truncated: false, next_body_offset: null,
    tags: [], starts_on: null, ends_on: '2026-01-01', archived_at: null,
  };
  const v2 = {
    document_id: docId, version: 2, changed_at: '2026-12-21T00:00:00Z', changed_by: 'alice',
    actor_app: null, change_reason: 'Updated body', changed_fields: ['body', 'tags', 'archived_at'],
    space: 'alice', title: 'Boiler Guide', body: 'Line one\nLine two updated\n',
    body_total_chars: 26, body_offset: 0, body_truncated: false, next_body_offset: null,
    tags: ['home'], starts_on: '2026-02-01', ends_on: null, archived_at: '2026-12-21T01:00:00Z',
  };

  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({ json: EMPTY_OVERVIEW }));
  await page.route('**/api/circles', (route) => route.fulfill({ json: { circles: [], known_users: ['alice'] } }));
  await page.route('**/api/secret-approvals*', (route) => route.fulfill({ json: [] }));
  await page.route((url) => url.pathname === '/api/content/documents', (route) => route.fulfill({
    json: {
      mode: 'browse', sort: 'updated', has_more: false, next_offset: null, related_tags: [],
      documents: [{
        id: doc2Id, space: 'alice', title: 'Plumber Invoice', snippet: 'Paid receipt',
        tags: ['home'], days_left: null, version: 1, file_count: 0, has_secret: false,
        my_access: 'owner', updated_at: '2026-12-21T00:00:00Z',
      }],
    },
  }));
  await page.route(`**/api/content/documents/${docId}/versions/1*`, (route) => route.fulfill({ json: v1 }));
  await page.route(`**/api/content/documents/${docId}/versions/2*`, (route) => route.fulfill({ json: v2 }));
  await page.route(`**/api/content/documents/${docId}/versions*`, (route) => {
    const p = new URL(route.request().url()).pathname;
    if (p.endsWith('/versions/1')) return route.fulfill({ json: v1 });
    if (p.endsWith('/versions/2')) return route.fulfill({ json: v2 });
    return route.fulfill({
      json: {
        document_id: docId, current_version: 2, hidden_earlier_versions: false,
        versions: [
          { ...v2, body_chars: 26 },
          { ...v1, body_chars: 18 },
        ],
      },
    });
  });
  await page.route(`**/api/content/documents/${docId}/relations*`, (route) => route.fulfill({
    json: { document_id: docId, access: { members: doc.members, circles: [] }, links, related: [] },
  }));
  await page.route(`**/api/content/documents/${docId}/links*`, (route) => {
    if (route.request().method() === 'POST') {
      createdLinks += 1;
      links = [{
        direction: 'outgoing',
        relation: 'custom_dossier',
        note: 'Warranty',
        created_by: 'alice',
        created_at: '2026-12-22T00:00:00Z',
        document: {
          id: doc2Id, space: 'alice', title: 'Plumber Invoice', external_key: null,
          tags: ['home'], version: 1, archived_at: null,
          updated_at: '2026-12-21T00:00:00Z',
        },
      }];
      return route.fulfill({ json: { from_id: docId, to_id: doc2Id, relation: 'custom_dossier', note: 'Warranty', created_by: 'alice', created_at: '2026-12-22T00:00:00Z' } });
    }
    if (route.request().method() === 'DELETE') {
      deletedLinks += 1;
      links = [];
      return route.fulfill({ json: { deleted: true } });
    }
    return route.fulfill({ json: {} });
  });
  await page.route((url) => url.pathname === `/api/content/documents/${docId}`, (route) => route.fulfill({ json: doc }));

  // 1. History Diff shows normalized Status (Active -> Archived), Starts, Ends, and line diff.
  await page.goto(`http://127.0.0.1:4175/?document=${docId}&view=history&v=2&cmp=1`);
  await page.getByText('Status', { exact: true }).waitFor();
  await page.getByText('Active', { exact: true }).waitFor();
  await page.getByText('Archived', { exact: true }).waitFor();
  await page.getByText('Line two updated', { exact: true }).waitFor();

  // 2. Switching to Version (snapshot) mode drops stale `cmp` from the URL.
  await page.getByRole('button', { name: 'Version', exact: true }).click();
  await page.waitForFunction(() => {
    const p = new URL(location.href).searchParams;
    return p.get('hmode') === 'snapshot' && p.get('cmp') === null;
  });

  // 3. Relations panel: clicking Link document preloads recent candidates without typing, creates link with formatted custom relation, and unlinks via ConfirmModal.
  await page.getByRole('button', { name: 'Links', exact: true }).click();
  await page.getByRole('button', { name: 'Link document' }).click();
  await page.getByRole('option', { name: /Plumber Invoice/ }).click();
  await page.getByRole('button', { name: 'Link', exact: true }).click();
  await page.locator('.relation-pill', { hasText: 'custom dossier' }).waitFor();
  assert.equal(createdLinks, 1);

  await page.getByRole('button', { name: 'Unlink Plumber Invoice' }).click();
  await page.getByText('Remove link to "Plumber Invoice"?', { exact: true }).waitFor();
  await page.getByRole('button', { name: 'Remove Link', exact: true }).click();
  await page.getByText('No linked documents yet.').waitFor();
  assert.equal(deletedLinks, 1);
});

test('history rail Compare with v1 switches to diff view, and picker errors surface via flash banner', async (t) => {
  const page = await browserPage(t);
  const docId = '01950000-0000-7000-8000-00000000f701';
  const v2 = {
    document_id: docId, version: 2, space: 'alice', title: 'Policy', body: 'Updated body',
    body_total_chars: 12, body_offset: 0, body_truncated: false, next_body_offset: null,
    tags: ['home'], starts_on: null, ends_on: null, archived_at: null,
    changed_by: 'alice', actor_app: null, change_reason: 'Updated deductible',
    changed_fields: ['body'], changed_at: '2026-12-22T00:00:00Z',
  };
  const v1 = {
    document_id: docId, version: 1, space: 'alice', title: 'Policy', body: 'Initial body',
    body_total_chars: 12, body_offset: 0, body_truncated: false, next_body_offset: null,
    tags: ['home'], starts_on: null, ends_on: null, archived_at: null,
    changed_by: 'alice', actor_app: null, change_reason: 'Initial import',
    changed_fields: ['body'], changed_at: '2026-12-20T00:00:00Z',
  };

  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({ json: EMPTY_OVERVIEW }));
  await page.route((url) => url.pathname === `/api/content/documents/${docId}`, (route) => route.fulfill({
    json: {
      id: docId, space: 'alice', title: 'Policy', body: 'Updated body',
      body_total_chars: 12, body_offset: 0, body_truncated: false, next_body_offset: null,
      tags: ['home'], external_key: null, starts_on: null, ends_on: null, days_left: null,
      version: 2, created_at: '2026-12-20T00:00:00Z', updated_at: '2026-12-22T00:00:00Z', archived_at: null,
      has_secret: false, secret_version: null, can_reveal_secret: false, can_manage_secret: false,
      my_access: 'owner', members: [], circles: [], files: [],
    },
  }));
  await page.route((url) => url.pathname.startsWith(`/api/content/documents/${docId}/versions`), (route) => {
    const u = new URL(route.request().url());
    if (u.pathname.endsWith('/versions/2')) return route.fulfill({ json: v2 });
    if (u.pathname.endsWith('/versions/1')) return route.fulfill({ json: v1 });
    return route.fulfill({
      json: {
        document_id: docId,
        current_version: 2,
        hidden_earlier_versions: false,
        versions: [
          { ...v2, body_chars: 12 },
          { ...v1, body_chars: 12 },
        ],
      },
    });
  });
  await page.route(`**/api/content/documents/${docId}/relations*`, (route) => route.fulfill({
    json: { document_id: docId, access: { members: [], circles: [] }, links: [], related: [] },
  }));
  await page.route((url) => url.pathname === '/api/content/documents', (route) => route.fulfill({
    status: 500,
    json: { error: { message: 'Picker backend unavailable' } },
  }));

  // 1. Snapshot mode shows "Compare with v1" in Version History rail and switches to diff on click.
  await page.goto(`http://127.0.0.1:4175/?document=${docId}&view=history&hmode=snapshot`);
  const compareBtn = page.getByRole('button', { name: 'Compare with v1', exact: true });
  await compareBtn.waitFor();
  await compareBtn.click();
  await page.getByText('Comparing v1', { exact: false }).waitFor();

  // 2. Relations document picker surfaces 500 errors through the flash banner instead of failing silently.
  await page.goto(`http://127.0.0.1:4175/?document=${docId}&view=links`);
  await page.getByRole('button', { name: 'Link document', exact: true }).click();
  await page.getByText('Picker backend unavailable', { exact: true }).waitFor();
});
