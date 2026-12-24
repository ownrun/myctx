import assert from 'node:assert/strict';
import { test } from 'node:test';
import { browserPage } from '../browser.mjs';
import { SIGNED_IN_ME, EMPTY_OVERVIEW } from './fixtures.mjs';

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
      mode: q ? 'search' : 'browse',
      sort,
      documents: [{
        id: '33333333-3333-4333-8333-333333333333',
        space: 'alice',
        title: 'Repo Review Notes',
        snippet: 'Review summary',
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
        score: q ? 0.9 : null,
        match_type: q ? 'keyword' : null,
      }],
      related_tags: [],
      has_more: false,
      next_offset: null,
    } });
  });
  const check = async (action, expected) => {
    const response = page.waitForResponse('**/api/content/documents*');
    await action();
    await response;
    assert.deepEqual(requests.splice(0), [expected]);
  };
  await check(() => page.goto('http://127.0.0.1:4175/'), [null, 'updated']);
  await check(() => page.goto('http://127.0.0.1:4175/?q=repo+review'), ['repo review', 'relevance']);
  await check(
    () => page.locator('.col-sort-btn', { hasText: 'Title' }).click(),
    ['repo review', 'title'],
  );
  await check(
    () => page.locator('.col-sort-btn', { hasText: 'Updated' }).click(),
    ['repo review', 'updated'],
  );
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
  await page.getByText('No documents saved yet').waitFor();

  // Pressing `/` focuses the inline filter input.
  await page.keyboard.press('/');
  const inline = page.locator('input[data-inline-filter="true"]');
  await inline.waitFor();
  await page.waitForFunction(
    () => document.activeElement?.getAttribute('data-inline-filter') === 'true',
  );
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
  await page.keyboard.press('/');
  const inline = page.locator('input[data-inline-filter="true"]');
  await inline.waitFor();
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
  await page.getByText('No documents saved yet').waitFor();
  await page.getByRole('button', { name: 'Filter documents by keyword, status, origin, or tag' }).click();
  await page.getByRole('menuitem', { name: 'Notes & docs' }).click();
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
  assert.equal(new URL(page.url()).searchParams.get('origin'), null);
  assert.deepEqual(docCalls, [{ q: 'connector', origin: null }]);

  // Navigate to Files: verify type-and-revert debounce cancellation, failure hides empty card, Retry recovers!
  await page.getByRole('button', { name: 'Files', exact: true }).click();
  await page.getByText('No files attached yet').waitFor();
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
  assert.equal(await page.locator('.doc-table input[type="checkbox"]').count(), 0);

  // Multi-tag filtering adds both tags to URL (?tags=home,insurance).
  await page.getByRole('button', { name: '#home' }).first().click();
  await page.getByRole('button', { name: '#insurance' }).first().click();
  assert.match(page.url(), /tags=home%2Cinsurance/);

  // Enter Select mode: only the owner row gets a checkbox; bulk archive requires confirmation and sends reason.
  await page.getByRole('button', { name: 'Select', exact: true }).click();
  await page.getByRole('checkbox', { name: 'Select Owned Policy' }).waitFor();
  assert.equal(await page.getByRole('checkbox', { name: 'Select Shared Read-Only Note' }).count(), 0);
  await page.getByRole('checkbox', { name: 'Select Owned Policy' }).check();
  await page.getByRole('button', { name: /Archive selected/ }).click();
  assert.equal(bulkPayloads.length, 0);
  await page.getByLabel('Bulk archive reason (optional)').fill('Expired policy');
  await page.getByRole('button', { name: 'Confirm archive (1)', exact: true }).click();
  await page.getByText(/Archived 1 document/).waitFor();
  assert.deepEqual(bulkPayloads, [{ ids: [ownedId], reason: 'Expired policy' }]);
});
