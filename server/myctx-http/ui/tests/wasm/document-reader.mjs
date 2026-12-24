import assert from 'node:assert/strict';
import { test } from 'node:test';
import { browserPage } from '../browser.mjs';
import { SIGNED_IN_ME, EMPTY_OVERVIEW, SIGNED_IN_SECRETS_ME } from './fixtures.mjs';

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
  const previewDialog = page.getByRole('dialog', { name: 'notes.txt' });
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
        '',
        '## Troubleshooting',
        '',
        'Reboot the modem if needed.',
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

  // Email envelope appears in the reader byline and Email headers disclosure in the Details inspector.
  const inspector = page.getByRole('complementary', { name: 'Document details' });
  await inspector.waitFor();
  await inspector.getByText('Setup Steps').waitFor();
  await page.getByText('Lee <lee@example.com>').waitFor();
  await inspector.getByText('Email headers').click();
  await inspector.getByText('alice@example.com').waitFor();

  // `]` toggles the Details inspector closed and back open.
  await page.keyboard.press(']');
  await inspector.waitFor({ state: 'detached' });
  await page.keyboard.press(']');
  await inspector.waitFor();

  // Inline Vault secret bar reveals fields with countdown and hides cleanly.
  await page.getByRole('button', { name: 'Reveal', exact: true }).click();
  await page.getByText('wifi_pin', { exact: true }).waitFor();
  await page.getByText(/Hides in \d+s/).waitFor();
  await page.getByRole('button', { name: 'Hide', exact: true }).click();
  assert.equal(await page.getByText('wifi_pin', { exact: true }).count(), 0);

  // Archive opens inline confirmation bar and sends optional audit reason.
  await page.getByRole('button', { name: 'Archive document', exact: true }).click();
  assert.equal(archivePayloads.length, 0);
  await page.getByLabel('Audit reason (optional)').fill('Replaced router');
  await page.getByRole('button', { name: 'Confirm archive', exact: true }).click();
  await page.getByText('Document archived.').waitFor();
  assert.deepEqual(archivePayloads, [{ expected_version: 2, reason: 'Replaced router' }]);
});

test('document editor normalizes #tags, formats 409 conflicts, and enforces local draft version check', async (t) => {
  const page = await browserPage(t);
  const docId = '01950000-0000-7000-8000-00000000f101';
  let serverDoc = {
    id: docId,
    space: 'alice',
    title: 'Policy Notes',
    body: 'Initial line',
    body_total_chars: 12,
    body_offset: 0,
    body_truncated: false,
    next_body_offset: null,
    tags: ['home'],
    external_key: null,
    starts_on: null,
    ends_on: null,
    days_left: null,
    version: 2,
    created_at: '2026-12-20T00:00:00Z',
    updated_at: '2026-12-21T00:00:00Z',
    archived_at: null,
    has_secret: false,
    secret_version: null,
    can_reveal_secret: false,
    can_manage_secret: false,
    my_access: 'owner',
    members: [{ member: 'alice', role: 'owner', from_version: 1 }],
    circles: [],
    files: [],
  };
  const patches = [];
  let patchAttempt = 0;

  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({ json: EMPTY_OVERVIEW }));
  await page.route('**/api/circles', (route) => route.fulfill({ json: { circles: [], known_users: ['alice', 'bob'] } }));
  await page.route('**/api/secret-approvals*', (route) => route.fulfill({ json: [] }));
  await page.route(`**/api/content/documents/${docId}/relations*`, (route) => route.fulfill({
    json: { document_id: docId, access: { members: serverDoc.members, circles: [] }, links: [], related: [] },
  }));
  await page.route(`**/api/content/documents/${docId}*`, (route) => {
    if (route.request().method() === 'PATCH') {
      const body = route.request().postDataJSON();
      patches.push(body);
      patchAttempt += 1;
      if (patchAttempt === 1) {
        return route.fulfill({
          status: 409,
          json: {
            error: {
              code: 'version_conflict',
              message: 'Stale version',
              details: { current_version: 7, updated_by: 'bob' },
            },
          },
        });
      }
      if (patchAttempt === 2) {
        return route.fulfill({
          status: 409,
          json: { error: { code: 'item_archived', message: 'Item archived' } },
        });
      }
      serverDoc = { ...serverDoc, version: 8, title: body.title ?? serverDoc.title };
      return route.fulfill({ json: serverDoc });
    }
    return route.fulfill({ json: serverDoc });
  });

  // 1. Stale v1 draft in sessionStorage must NOT be offered for a v2 document.
  await page.addInitScript((id) => {
    const key = `lc_doc_draft:${id}`;
    if (!window.sessionStorage.getItem(key)) {
      window.sessionStorage.setItem(
        key,
        JSON.stringify({
          version: 1,
          title: 'Stale v1 draft',
          body: 'Stale body',
          tags: ['old'],
          tags_modified: false,
          saved_at_ms: Date.now(),
        }),
      );
    }
  }, docId);
  await page.goto(`http://127.0.0.1:4175/?document=${docId}`);
  await page.getByRole('heading', { name: 'Policy Notes', exact: true }).waitFor();
  assert.equal(await page.getByRole('button', { name: 'Restore draft' }).count(), 0);

  // 2. Matching v2 draft IS offered and restores into edit mode.
  await page.evaluate((id) => {
    window.sessionStorage.setItem(
      `lc_doc_draft:${id}`,
      JSON.stringify({
        version: 2,
        title: 'Recovered v2 title',
        body: 'Recovered line',
        tags: ['home'],
        tags_modified: false,
        saved_at_ms: Date.now(),
      }),
    );
  }, docId);
  await page.reload();
  await page.getByRole('button', { name: 'Restore draft' }).click();
  const titleInput = page.getByLabel('Document title');
  await titleInput.waitFor();
  assert.equal(await titleInput.inputValue(), 'Recovered v2 title');

  // 3. Adding `#Taxes` strips leading `#` (renders `#taxes`, never `##taxes`), deduplicates, and sends clean tags.
  const tagInput = page.getByLabel('Add tag');
  await tagInput.fill('  #Taxes  ');
  await tagInput.press('Enter');
  await page.getByText('#taxes', { exact: true }).waitFor();
  assert.equal(await page.getByText('##taxes').count(), 0);

  // 4. First Done -> 409 version_conflict formats current_version + updated_by with Copy draft & Reload latest.
  await page.getByRole('button', { name: 'Done', exact: true }).click();
  await page.getByText(/updated to v7 by bob/).waitFor();
  await page.getByRole('button', { name: 'Copy draft', exact: true }).waitFor();
  await page.getByRole('button', { name: 'Reload latest', exact: true }).waitFor();
  assert.deepEqual(patches[0].tags, ['home', 'taxes']);

  // 5. Second Done -> 409 item_archived renders conflict banner without generic Retry button.
  await titleInput.fill('Edited again');
  await page.getByRole('button', { name: 'Done', exact: true }).click();
  await page.getByText(/was archived and cannot be edited/).waitFor();
  assert.equal(await page.getByRole('button', { name: 'Retry', exact: true }).count(), 0);

  // 6. Reload latest opens confirm modal and reloads authoritative v7 document.
  serverDoc = { ...serverDoc, version: 7, title: 'Server v7 Title' };
  await page.getByRole('button', { name: 'Reload latest', exact: true }).click();
  await page.getByRole('button', { name: 'Discard & reload', exact: true }).click();
  await page.getByRole('heading', { name: 'Server v7 Title', exact: true }).waitFor();
});

test('reader expands parent H2 on H3 TOC click, caps secret fields, copies link, handles narrow Escape, filters Synced email hex prefix, and matches demo.browser.mjs selectors', async (t) => {
  const page = await browserPage(t);
  const docId = '01950000-0000-7000-8000-00000000f401';
  const fileId = '01950000-0000-7000-8000-00000000f402';
  let members = [{ member: 'alice', role: 'owner', from_version: 1 }];
  const docListRequests = [];

  await page.addInitScript(() => {
    window.__copiedText = '';
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: {
        writeText: async (text) => {
          window.__copiedText = text;
        },
      },
    });
  });

  const secretData = {};
  for (let i = 1; i <= 10; i++) {
    secretData[`field_${String(i).padStart(2, '0')}`] = i === 1 ? 'line-a\nline-b' : `val-${i}`;
  }
  const makeDoc = () => ({
    id: docId,
    space: 'alice',
    title: 'Travel Dossier',
    body: '## Section A\n\nIntro A.\n\n### Sub A1\n\nDeep detail text.\n\n## Section B\n\nIntro B.\n',
    body_total_chars: 78,
    body_offset: 0,
    body_truncated: false,
    next_body_offset: null,
    tags: ['travel'],
    external_key: 'email:0194F0A01111:42',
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
    members,
    circles: [],
    files: [{
      id: fileId,
      filename: 'camping-list.txt',
      mime_type: 'text/plain',
      size_bytes: 21,
      description: '',
      is_secret: false,
      storage_kind: 'blob',
      external_uri: null,
      downloadable: true,
      preview_kind: 'text',
      revision: 1,
      has_previous_versions: false,
      created_at: '2026-12-20T00:00:00Z',
    }],
  });

  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_SECRETS_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({
    json: { ...EMPTY_OVERVIEW, can_access_vault: true },
  }));
  await page.route('**/api/circles', (route) => route.fulfill({
    json: { circles: [], known_users: ['alice', 'demo_dad'] },
  }));
  await page.route('**/api/secret-approvals*', (route) => route.fulfill({ json: [] }));
  await page.route(`**/api/content/documents/${docId}/relations*`, (route) => route.fulfill({
    json: { document_id: docId, access: { members, circles: [] }, links: [], related: [] },
  }));
  await page.route(`**/api/content/documents/${docId}/secret/reveal`, (route) => route.fulfill({
    json: {
      document_id: docId,
      space: 'alice',
      version: 1,
      latest_version: 1,
      is_historical: false,
      updated_by: 'alice',
      updated_at: '2026-12-20T00:00:00Z',
      data: secretData,
    },
  }));
  await page.route(`**/api/content/documents/${docId}/members`, (route) => {
    if (route.request().method() === 'POST') {
      members = [...members, { member: 'demo_dad', role: 'read', from_version: 1 }];
    }
    return route.fulfill({ json: { document_id: docId, my_access: 'owner', members, circles: [], has_secret: true } });
  });
  await page.route((url) => url.pathname === `/api/content/documents/${docId}`, (route) => route.fulfill({ json: makeDoc() }));
  await page.route('**/api/content/documents?*', (route) => {
    docListRequests.push(new URL(route.request().url()).searchParams.get('source_prefix'));
    return route.fulfill({
      json: { mode: 'browse', sort: 'updated', has_more: false, next_offset: null, related_tags: [], documents: [] },
    });
  });

  await page.goto(`http://127.0.0.1:4175/?document=${docId}`);
  // 1. Inspector ACCESS shows Private (not Only you) for single-member doc.
  await page.getByText('Private', { exact: true }).waitFor();

  // 2. Collapsing Section A hides Sub A1; clicking Sub A1 in TOC expands Section A!
  await page.getByRole('button', { name: 'Collapse all', exact: true }).click();
  assert.equal(await page.getByText('Deep detail text.').isVisible(), false);
  await page.locator('.insp-toc-link', { hasText: 'Sub A1' }).click();
  await page.getByText('Deep detail text.').waitFor({ state: 'visible' });

  // 3. Inline revealed secret caps at 8 fields with Show all 10 fields + multiline class.
  await page.getByRole('button', { name: 'Reveal', exact: true }).click();
  await page.getByRole('button', { name: 'Show all 10 fields', exact: true }).waitFor();
  assert.equal(await page.locator('.vault-v2-row').count(), 6);
  await page.getByRole('button', { name: 'Show all 10 fields', exact: true }).click();
  assert.equal(await page.locator('.vault-v2-row').count(), 10);
  await page.getByRole('button', { name: 'Show field_01', exact: true }).click();
  await page.locator('.vault-v2-val-multi').waitFor();

  // 4. Copy link copies current permalink and flips inline aria-label without flash banner.
  await page.getByRole('button', { name: 'Copy link', exact: true }).click();
  await page.getByRole('button', { name: 'Link copied', exact: true }).waitFor();
  assert.equal(await page.evaluate(() => window.__copiedText), `http://127.0.0.1:4175/?document=${docId}`);
  assert.equal(await page.locator('.flash').count(), 0);

  // 5. Exact demo.browser.mjs selector contract: Access share + role + Files upload + download.
  await page.getByRole('button', { name: 'Access and sharing', exact: true }).click();
  const people = page.getByRole('region', { name: 'People with access' });
  await people.getByLabel('Select person to share with').click();
  await page.getByRole('option', { name: 'demo_dad' }).click();
  await people.getByRole('button', { name: 'Add', exact: true }).click();
  await page.getByRole('button', { name: 'Share secret', exact: true }).click();
  await people.getByLabel('Access role for demo_dad').waitFor();

  await page.getByRole('button', { name: 'Attached files', exact: true }).click();
  await page.getByRole('link', { name: 'Download camping-list.txt' }).waitFor();

  // 6. Narrow viewport (1000px): inspector drawer Escape closes ONLY the drawer, staying on document.
  await page.setViewportSize({ width: 1000, height: 860 });
  await page.locator('.reader-back-link', { hasText: 'Back to document' }).click();
  await page.getByRole('button', { name: 'Show details inspector' }).click();
  await page.locator('.reader-inspector-drawer').waitFor();
  await page.keyboard.press('Escape');
  assert.equal(await page.locator('.reader-inspector-drawer').count(), 0);
  assert.equal(new URL(page.url()).searchParams.get('document'), docId);

  // 7. Clicking Synced email provenance navigates with normalized lowercase hex source_prefix.
  await page.getByRole('button', { name: 'Show details inspector' }).click();
  await page.getByRole('button', { name: /Synced email/ }).click();
  await page.waitForFunction(() => new URL(location.href).searchParams.get('src') === '0194f0a01111');
  assert.equal(docListRequests.at(-1), '0194f0a01111');
});
