import assert from 'node:assert/strict';
import { test } from 'node:test';
import { browserPage } from '../browser.mjs';
import { EMPTY_OVERVIEW, SIGNED_IN_ME } from './fixtures.mjs';

test('files view shows Personal/Circle space menu details, Type filter chips, and 2-step dropzone upload flow', async (t) => {
  const page = await browserPage(t);
  const docId = '01950000-0000-7000-8000-00000000f801';
  const fileId = '01950000-0000-7000-8000-00000000f802';
  let uploadedCount = 0;

  await page.route('**/api/me', (route) => route.fulfill({
    json: {
      ...SIGNED_IN_ME,
      allow_secrets: true,
      uploads: {
        multipart_enabled: false,
        single_shot_enabled: true,
        upload_cutoff_bytes: 5 * 1024 * 1024,
        max_blob_bytes: 25 * 1024 * 1024,
      },
    },
  }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({
    json: {
      ...EMPTY_OVERVIEW,
      can_access_vault: true,
      allowed_spaces: ['alice', 'household'],
      spaces: [
        { space: 'alice', document_count: 1, latest_updated_at: '2026-12-20T00:00:00Z' },
        { space: 'household', document_count: 1, latest_updated_at: '2026-12-20T00:00:00Z' },
      ],
      circles: [
        { circle: 'household', role: 'owner', auto_co_own: true, description: '', member_count: 2, document_count: 1 },
      ],
    },
  }));
  await page.route('**/api/content/files*', async (route) => {
    if (route.request().method() === 'POST') {
      uploadedCount += 1;
      await route.fulfill({
        status: 201,
        json: {
          file_id: '01950000-0000-7000-8000-00000000f809',
          document_id: docId,
          space: 'alice',
          filename: 'receipt.pdf',
          description: '',
          mime_type: 'application/pdf',
          size_bytes: 12,
          checksum: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
          storage: 'blob',
          created_by: 'alice',
          created_at: '2026-12-22T00:00:00Z',
        },
      });
      return;
    }
    const u = new URL(route.request().url());
    const kind = u.searchParams.get('kind');
    const files = kind === 'image' ? [] : [{
      id: fileId,
      document_id: docId,
      space: 'household',
      title: 'Home insurance 2026',
      filename: 'home-policy-2026.pdf',
      mime_type: 'application/pdf',
      size_bytes: 245760,
      description: 'Signed renewal',
      is_secret: false,
      storage_kind: 'blob',
      external_uri: null,
      downloadable: true,
      preview_kind: 'pdf',
      revision: 1,
      has_previous_versions: false,
      created_at: '2026-12-20T00:00:00Z',
      page: 1,
      excerpt: 'Policy declarations',
    }];
    await route.fulfill({ json: { files, next_cursor: null } });
  });
  await page.route('**/api/content/documents*', (route) => route.fulfill({
    json: {
      mode: 'browse',
      sort: 'updated',
      has_more: false,
      next_offset: null,
      related_tags: [],
      documents: [{
        id: docId, space: 'household', title: 'Home insurance 2026', snippet: '',
        snippet_segments: null, tags: [], external_key: null, starts_on: null, ends_on: null,
        days_left: null, version: 1, updated_at: '2026-12-20T00:00:00Z', archived_at: null,
        file_count: 1, has_secret: false, my_access: 'owner', score: null, match_type: null,
      }],
    },
  }));

  await page.goto('http://127.0.0.1:4175/?tab=files');
  await page.getByText('home-policy-2026.pdf', { exact: true }).waitFor();

  // 1. Space menu shows Personal / Circle details matching Svelte.
  await page.getByRole('button', { name: 'Switch space scope' }).click();
  await page.getByRole('menuitem', { name: /alice.*Personal/ }).waitFor();
  await page.getByRole('menuitem', { name: /household.*Circle/ }).waitFor();
  await page.keyboard.press('Escape');

  // 2. Type menu filters and renders active chip with Clear all inside collection-canvas.
  await page.getByRole('button', { name: 'Filter files by type' }).click();
  await page.getByRole('menuitem', { name: 'Images', exact: true }).click();
  await page.locator('.collection-canvas .active-filter-pill', { hasText: 'Images' }).waitFor();
  await page.locator('.collection-active-chips').getByRole('button', { name: 'Clear all', exact: true }).click();
  await page.getByText('home-policy-2026.pdf', { exact: true }).waitFor();

  // 3. Clicking Upload shows Svelte's dashed dropzone first (NOT destination tabs before choosing a file).
  await page.getByRole('button', { name: 'Upload', exact: true }).click();
  await page.getByText('Drop a file here or click to select', { exact: true }).waitFor();
  assert.equal(await page.getByRole('tab', { name: 'New private document' }).count(), 0);

  // 4. Selecting a file stages it with picked-file-bar + destination tabs and submits privately.
  const fileInput = page.locator('input[aria-label="Choose a file to upload"]');
  await fileInput.setInputFiles({
    name: 'receipt.pdf',
    mimeType: 'application/pdf',
    buffer: Buffer.from('%PDF-1.4\ntest'),
  });
  await page.locator('.picked-file-name', { hasText: 'receipt.pdf' }).waitFor();
  await page.getByRole('tab', { name: 'New private document' }).waitFor();
  await page.getByRole('tab', { name: 'Attach to document' }).waitFor();
  await page.getByRole('button', { name: 'Upload privately', exact: true }).click();
  await page.getByText('Saved receipt.pdf as a private document.', { exact: true }).waitFor();
  assert.equal(uploadedCount, 1);
});
