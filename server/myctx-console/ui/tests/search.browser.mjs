import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';

import { chromium } from 'playwright-core';

let browser;
before(async () => {
  browser = await chromium.launch({ channel: 'chrome' });
});
after(async () => browser?.close());

// Only the API is simulated. Drive the built console with a paused clock so
// debounce windows and response order are independent of runner load.
async function consolePage(t) {
  const page = await browser.newPage({ viewport: { width: 1440, height: 960 } });
  t.after(() => page.close());
  page.setDefaultTimeout(5000);
  const errors = [];
  page.on('pageerror', (error) => errors.push(error.message));
  t.after(() => assert.deepEqual(errors, []));
  await page.route('**/*', (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === '/') return route.fulfill({ path: 'dist/index.html' });
    if (path.startsWith('/assets/')) return route.fulfill({ path: 'dist' + path });
    return route.abort();
  });
  await page.addInitScript(() => {
    window.searches = [];
    window.fetch = async (path, options) => {
      const { pathname, searchParams } = new URL(path, location.href);
      if (pathname === '/api/me') {
        return Response.json({ authenticated: true, user: 'alice', target_space: 'alice', sources_enabled: false });
      }
      if (pathname === '/api/content/overview') {
        return Response.json({ spaces: [], circles: [], tags: [], total_documents: 1 });
      }
      if (pathname !== '/api/content/documents') throw new Error('Unexpected request ' + path);
      const q = searchParams.get('q');
      const response = {
        mode: q ? 'search' : 'browse', has_more: false, next_offset: null,
        documents: [{
          id: '22222222-2222-4222-8222-222222222222', space: 'alice', tags: [],
          title: q ? 'Result for ' + q : 'Recent', snippet: 'Example', days_left: null,
          version: 1, file_count: 0, updated_at: '2026-01-01T00:00:00Z',
        }],
      };
      if (!q) return Response.json(response);
      const { promise, resolve, reject } = Promise.withResolvers();
      if (!window.deliverLate) {
        options.signal?.addEventListener('abort', () => reject(options.signal.reason), { once: true });
      }
      window.searches.push({
        q, signal: options.signal, origin: searchParams.get('origin'),
        // Use an already parsed body for the late delivery. It settles in
        // the same microtask checkpoint, before the next browser action.
        finish: () => resolve(window.deliverLate ? { ok: true, json: async () => response } : Response.json(response)),
        fail: () => resolve(Response.json({ error: { message: 'Search unavailable' } }, { status: 503 })),
      });
      return promise;
    };
  });
  await page.clock.install({ time: new Date('2026-01-02T00:00:00Z') });
  await page.clock.pauseAt(new Date('2026-01-02T00:01:00Z'));
  await page.goto('http://console.test/');
  await page.getByText('Recent', { exact: true }).first().waitFor();
  return page;
}

async function palette(t) {
  const page = await consolePage(t);
  await page.keyboard.press('Control+k');
  const input = page.getByRole('textbox', { name: 'Search all spaces or jump to view' });
  await input.waitFor();
  return { page, input };
}

const queries = (page) => page.evaluate(() => window.searches.map((r) => r.q));
const finish = (page, index) => page.evaluate((i) => window.searches[i].finish(), index);
const result = (page, q) => page.getByText('Result for ' + q, { exact: true }).first();

test('continuous typing and Enter during preview run one document search', async (t) => {
  const { page, input } = await palette(t);
  await input.pressSequentially('repo review');
  await page.clock.fastForward(1000);
  assert.deepEqual(await queries(page), ['repo review']);
  await input.press('Enter');
  await page.clock.fastForward(1000);
  assert.deepEqual(await queries(page), ['repo review']);
  assert.equal(await page.evaluate(() => window.searches[0].signal.aborted), false);
  await finish(page, 0);
  await result(page, 'repo review').waitFor();
});

test('Show all reuses completed results, but a filter change searches again', async (t) => {
  const { page, input } = await palette(t);
  await input.fill('repo review');
  await page.clock.fastForward(1000);
  await finish(page, 0);
  await result(page, 'repo review').waitFor();
  await input.fill('repo review ');
  await page.clock.fastForward(1000);
  assert.deepEqual(await queries(page), ['repo review']);
  await page.getByRole('option', { name: /Show all results/ }).click();
  await page.clock.fastForward(1000);
  assert.deepEqual(await queries(page), ['repo review']);
  await result(page, 'repo review').waitFor();
  await page.getByLabel('Filter documents by keyword, status, origin, or tag').click();
  await page.getByText('Notes & docs', { exact: true }).last().click();
  assert.deepEqual(await queries(page), ['repo review', 'repo review']);
  assert.equal(await page.evaluate(() => window.searches[1].origin), 'note');
});

test('a rejected abort leaves the next preview usable', async (t) => {
  const { page, input } = await palette(t);
  await input.fill('repo');
  await page.clock.fastForward(1000);
  await input.fill('repo review');
  assert.equal(await page.evaluate(() => window.searches[0].signal?.aborted), true);
  await page.clock.fastForward(1000);
  await finish(page, 1);
  await result(page, 'repo review').waitFor();
  assert.deepEqual(await queries(page), ['repo', 'repo review']);
});

test('a late preview cannot replace results for newer text', async (t) => {
  const { page, input } = await palette(t);
  await page.evaluate(() => { window.deliverLate = true; });
  await input.fill('repo');
  await page.clock.fastForward(1000);
  await input.fill('repo review');
  assert.equal(await page.evaluate(() => window.searches[0].signal?.aborted), true);
  await page.clock.fastForward(1000);
  await finish(page, 1);
  await result(page, 'repo review').waitFor();
  await finish(page, 0);
  assert.equal(await result(page, 'repo').count(), 0);
  assert.equal(await result(page, 'repo review').count(), 1);
});

test('Enter after extending a query never opens the previous selection', async (t) => {
  const { page, input } = await palette(t);
  await input.fill('repo');
  await page.clock.fastForward(1000);
  await finish(page, 0);
  await result(page, 'repo').waitFor();
  await input.fill('repo review');
  await input.press('Enter');
  await page.clock.fastForward(1000);
  assert.deepEqual(await queries(page), ['repo', 'repo review']);
  assert.equal(new URL(page.url()).searchParams.get('q'), 'repo review');
});

test('inline search ignores surrounding whitespace', async (t) => {
  const page = await consolePage(t);
  await page.keyboard.press('/');
  const input = page.locator('input[data-inline-filter]:visible');
  await input.fill('repo review');
  await page.clock.fastForward(1000);
  await input.fill(' repo review ');
  await page.clock.fastForward(1000);
  assert.deepEqual(await queries(page), ['repo review']);
});

test('inline search retries the same normalized query after a failure', async (t) => {
  const page = await consolePage(t);
  await page.keyboard.press('/');
  const input = page.locator('input[data-inline-filter]:visible');
  await input.fill('repo review');
  await page.clock.fastForward(1000);
  await page.evaluate(() => window.searches[0].fail());
  await page.getByText('Search unavailable', { exact: true }).waitFor();
  await input.fill('repo review ');
  await page.clock.fastForward(1000);
  assert.deepEqual(await queries(page), ['repo review', 'repo review']);
  await finish(page, 1);
  await result(page, 'repo review').waitFor();
  assert.equal(await page.getByText('Search unavailable', { exact: true }).count(), 0);
});
