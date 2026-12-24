import assert from 'node:assert/strict';
import { test } from 'node:test';
import { browserPage } from '../browser.mjs';
import { SIGNED_IN_ME, EMPTY_OVERVIEW } from './fixtures.mjs';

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
  await page.getByText('No documents saved yet').waitFor();
  await page.keyboard.press('Control+k');
  await page.getByRole('dialog', { name: 'Quick jump and search' }).waitFor();
  await page.keyboard.press('Escape');
  await page.keyboard.press('?');
  await page.getByRole('dialog', { name: 'Keyboard shortcuts' }).waitFor();
  await page.keyboard.press('Escape');
  assert.deepEqual(await page.evaluate(() => window.__cspViolations), []);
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
