import assert from 'node:assert/strict';
import { test } from 'node:test';
import { browserPage } from './browser.mjs';

test('the release Wasm bundle boots and renders the signed-out session', async (t) => {
  const page = await browserPage(t);
  await page.route('**/api/me', (route) => route.fulfill({ json: {
    authenticated: false, sources_enabled: false, allow_secrets: false, oidc_display_name: 'Demo',
  } }));
  await page.goto('http://127.0.0.1:4175/');
  const link = page.getByRole('link', { name: 'Continue with Demo' });
  await link.waitFor();
  assert.match(await link.getAttribute('href'), /^\/login(?:\?return_to=.+)?$/);
});
