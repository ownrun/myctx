import assert from 'node:assert/strict';
import { test } from 'node:test';
import { browserPage } from '../browser.mjs';

test('sources settings consumes ?draft= setup link, connects Paperless-ngx, discovers tags, and toggles/deletes', async (t) => {
  const page = await browserPage(t);

  const createdId = '01950000-0000-7000-8000-00000000c001';
  let draftConsumed = false;
  let createdPayload = null;
  let testCalls = 0;
  let toggled = false;
  let deleted = false;

  await page.route('**/api/**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    if (url.pathname === '/api/me') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          authenticated: true,
          sources_enabled: true,
          allow_secrets: false,
          user_id: '01950000-0000-7000-8000-000000000001',
          user: 'alice',
          display_name: 'Alice',
          target_space: 'alice',
          csrf_token: 'csrf-sources',
          oidc_display_name: 'Dex',
          uploads: { multipart_enabled: false, single_shot_enabled: false, upload_cutoff_bytes: 0, max_blob_bytes: 0 },
          defaults: { max_initial_messages: 50, poll_interval_secs: 300 },
          sources: [],
        }),
      });
      return;
    }
    if (url.pathname === '/api/content/overview') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          total_documents: 0,
          allowed_spaces: ['alice'],
          can_access_vault: false,
          email_count: 0,
          archived_count: 0,
          expiring_soon_count: 0,
          spaces: [{ space: 'alice', document_count: 0 }],
          circles: [],
          tags: [],
        }),
      });
      return;
    }
    if (url.pathname === '/api/draft/tok-setup-123' && req.method() === 'GET') {
      draftConsumed = true;
      await new Promise((r) => setTimeout(r, 150));
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          draft: {
            kind: 'paperless',
            name: 'Home Paperless',
            base_url: 'https://paperless.example.com',
            default_tags: ['paperless'],
            save_pdf: false,
          },
        }),
      });
      return;
    }
    if (url.pathname === '/api/sources' && req.method() === 'POST') {
      createdPayload = JSON.parse(req.postData() ?? '{}');
      await route.fulfill({
        status: 201,
        contentType: 'application/json',
        body: JSON.stringify({
          source: {
            id: createdId,
            kind: 'paperless',
            name: createdPayload.name,
            host: '',
            port: 0,
            tls_mode: 'implicit',
            username: '',
            folders: [],
            default_tags: createdPayload.default_tags,
            sender_rules_text: '',
            only_matching_rules: false,
            save_attachments: false,
            max_initial_messages: 0,
            poll_interval_secs: 0,
            sync_mode: 'manual',
            base_url: createdPayload.base_url,
            include_tags: createdPayload.include_tags,
            save_pdf: createdPayload.save_pdf,
            enabled: true,
            last_sync_at: null,
            last_success_at: null,
            next_sync_at: null,
            last_sync_count: 0,
            consecutive_errors: 0,
            last_error: null,
          },
        }),
      });
      return;
    }
    if (url.pathname === `/api/sources/${createdId}/test` && req.method() === 'POST') {
      testCalls += 1;
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          ok: true,
          document_count: 14,
          tags: ['medical', 'tax'],
        }),
      });
      return;
    }
    if (url.pathname === `/api/sources/${createdId}/toggle` && req.method() === 'POST') {
      toggled = true;
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ enabled: false }),
      });
      return;
    }
    if (url.pathname === `/api/sources/${createdId}` && req.method() === 'DELETE') {
      deleted = true;
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ deleted: true }),
      });
      return;
    }
    await route.abort();
  });

  await page.goto('http://127.0.0.1:4175/?draft=tok-setup-123', { waitUntil: 'domcontentloaded' });
  // Draft token must be stripped synchronously BEFORE /api/draft resolves.
  await page.waitForFunction(() => new URL(window.location.href).searchParams.get('draft') === null);
  assert.equal(new URL(page.url()).searchParams.get('draft'), null);
  await page.getByText('Pre-filled by your AI agent').waitFor();
  assert.equal(draftConsumed, true);
  assert.equal(new URL(page.url()).searchParams.get('tab'), 'sources');

  assert.equal(await page.locator('#pl-name').inputValue(), 'Home Paperless');
  assert.equal(await page.locator('#pl-url').inputValue(), 'https://paperless.example.com');

  await page.locator('#pl-token').fill('pl-secret-token');
  await page.getByRole('button', { name: 'Connect Paperless-ngx' }).click();

  await page.getByText('14 documents accessible (2 tags)').waitFor();
  assert.equal(createdPayload?.api_token, 'pl-secret-token');
  assert.equal(testCalls, 1);
  // Discovered tag chips appear immediately after auto-test.
  await page.getByRole('button', { name: '#medical' }).waitFor();

  await page.getByRole('button', { name: 'Pause' }).click();
  await page.getByText('"Home Paperless" paused.').waitFor();
  assert.equal(toggled, true);

  await page.getByRole('button', { name: 'Delete' }).click();
  await page.getByRole('button', { name: 'Delete connector' }).click();
  await page.getByText('Deleted "Home Paperless".').waitFor();
  assert.equal(deleted, true);
});
