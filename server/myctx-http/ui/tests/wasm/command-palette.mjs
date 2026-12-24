import assert from 'node:assert/strict';
import { test } from 'node:test';
import { browserPage } from '../browser.mjs';
import { SIGNED_IN_ME, EMPTY_OVERVIEW } from './fixtures.mjs';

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
  await page.getByRole('button', { name: 'Filter documents by keyword, status, origin, or tag' }).click();
  await page.getByRole('menuitem', { name: 'Notes & docs' }).click();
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
  await page.getByText('No documents saved yet').waitFor();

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
  await page.locator('.files-row-name', { hasText: 'policy-2026.pdf' }).waitFor();
  assert.equal(new URL(page.url()).searchParams.get('document'), docId);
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
  await page.getByText('No documents saved yet').waitFor();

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

test('fake-clock command palette and inline search handle >i32 timer cancel, Enter after extend, and late previews', async (t) => {
  const page = await browserPage(t);
  await page.addInitScript(() => {
    window.searches = [];
    const _origFetch = window.fetch.bind(window);
    window.fetch = async (input, options = {}) => {
      const reqUrl = typeof input === 'string' ? input : input.url;
      const sig = options?.signal ?? (typeof input === 'object' ? input.signal : undefined);
      const { pathname, searchParams } = new URL(reqUrl, location.href);
      if (!pathname.startsWith('/api/')) return _origFetch(input, options);
      if (pathname === '/api/me') {
        return Response.json({
          authenticated: true,
          user_id: '01950000-0000-7000-8000-000000000001',
          user: 'alice',
          display_name: 'Alice',
          target_space: 'alice',
          csrf_token: 'tok',
          sources_enabled: false,
          allow_secrets: false,
          oidc_display_name: 'Dex',
          uploads: { multipart_enabled: false, single_shot_enabled: true, upload_cutoff_bytes: 5242880, max_blob_bytes: 26214400 },
          defaults: null,
          sources: [],
        });
      }
      if (pathname === '/api/content/overview') {
        return Response.json({
          spaces: [], circles: [], tags: [], total_documents: 1, allowed_spaces: ['alice'],
          can_access_vault: true, email_count: 0, archived_count: 0, expiring_soon_count: 0,
        });
      }
      const q = searchParams.get('q');
      const payload = {
        mode: q ? 'search' : 'browse',
        sort: 'updated',
        related_tags: [],
        has_more: false,
        next_offset: null,
        documents: [{
          id: '22222222-2222-4222-8222-222222222222',
          space: 'alice',
          tags: [],
          title: q ? `Result for ${q}` : 'Recent',
          snippet: 'Example',
          days_left: null,
          version: 1,
          file_count: 0,
          has_secret: false,
          my_access: 'owner',
          updated_at: '2026-01-01T00:00:00Z',
        }],
      };
      if (!q) return Response.json(payload);
      const { promise, resolve, reject } = Promise.withResolvers();
      if (!window.deliverLate) {
        sig?.addEventListener('abort', () => reject(sig.reason), { once: true });
      }
      window.searches.push({
        q,
        signal: sig,
        finish: () => resolve(Response.json(payload)),
        fail: () => resolve(Response.json({ error: { message: 'Search unavailable' } }, { status: 503 })),
      });
      return promise;
    };
  });
  await page.clock.install({ time: new Date('2026-01-02T00:00:00Z') });
  await page.clock.pauseAt(new Date('2026-01-02T00:01:00Z'));
  await page.goto('http://127.0.0.1:4175/');
  await page.getByText('Recent', { exact: true }).first().waitFor();

  // 1. Late preview for earlier query cannot overwrite newer preview results.
  await page.keyboard.press('Control+k');
  const paletteInput = page.getByRole('textbox', { name: 'Search all spaces or jump to view' });
  await page.evaluate(() => { window.deliverLate = true; });
  await paletteInput.fill('repo');
  await page.clock.fastForward(1000);
  await paletteInput.fill('repo review');
  assert.equal(await page.evaluate(() => window.searches[0].signal?.aborted), true);
  await page.clock.fastForward(1000);
  await page.evaluate(() => window.searches[1].finish());
  await page.getByText('Result for repo review', { exact: true }).first().waitFor();
  await page.evaluate(() => window.searches[0].finish());
  assert.equal(await page.getByText('Result for repo', { exact: true }).count(), 0);

  // 2. Enter after extending query cancels pending >i32 debounce timer with zero panic and navigates.
  await page.evaluate(() => { window.deliverLate = false; });
  await paletteInput.fill('repo review extended');
  await paletteInput.press('Enter');
  await page.clock.fastForward(1000);
  assert.equal(new URL(page.url()).searchParams.get('q'), 'repo review extended');
  await page.evaluate(() => window.searches.at(-1).finish());
  await page.getByText('Result for repo review extended', { exact: true }).first().waitFor();
});
