import assert from 'node:assert/strict';
import { test } from 'node:test';
import { browserPage } from '../browser.mjs';
import { SIGNED_IN_ME, EMPTY_OVERVIEW } from './fixtures.mjs';

test('sources feed previews IMAP email and Paperless doc, imports with attachments, and skips with undo', async (t) => {
  const page = await browserPage(t);

  const imapId = '01950000-0000-7000-8000-00000000c010';
  const plId = '01950000-0000-7000-8000-00000000c011';
  const importedDocId = '01950000-0000-7000-8000-00000000d099';
  let importReqBody = null;
  let dismissedPl = false;
  let undismissedPl = false;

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
          csrf_token: 'csrf-feed',
          oidc_display_name: 'Dex',
          uploads: { multipart_enabled: false, single_shot_enabled: false, upload_cutoff_bytes: 0, max_blob_bytes: 0 },
          defaults: { max_initial_messages: 50, poll_interval_secs: 300 },
          sources: [
            {
              id: imapId,
              kind: 'imap',
              name: 'Personal Gmail',
              host: 'imap.gmail.com',
              port: 993,
              tls_mode: 'implicit',
              username: 'alice@example.com',
              folders: ['INBOX'],
              default_tags: ['email'],
              sender_rules_text: '',
              only_matching_rules: false,
              save_attachments: true,
              max_initial_messages: 50,
              poll_interval_secs: 300,
              sync_mode: 'manual',
              enabled: true,
              last_sync_at: null,
              last_success_at: null,
              next_sync_at: null,
              last_sync_count: 0,
              consecutive_errors: 0,
              last_error: null,
            },
            {
              id: plId,
              kind: 'paperless',
              name: 'Home Paperless',
              host: '',
              port: 0,
              tls_mode: 'implicit',
              username: '',
              folders: [],
              default_tags: ['paperless'],
              sender_rules_text: '',
              only_matching_rules: false,
              save_attachments: false,
              max_initial_messages: 0,
              poll_interval_secs: 0,
              sync_mode: 'manual',
              base_url: 'https://paperless.example.com',
              include_tags: [],
              save_pdf: false,
              enabled: true,
              last_sync_at: null,
              last_success_at: null,
              next_sync_at: null,
              last_sync_count: 0,
              consecutive_errors: 0,
              last_error: null,
            },
          ],
        }),
      });
      return;
    }
    if (url.pathname === '/api/content/overview') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          total_documents: 1,
          allowed_spaces: ['alice', 'family'],
          can_access_vault: false,
          email_count: 0,
          archived_count: 0,
          expiring_soon_count: 0,
          spaces: [{ space: 'alice', document_count: 1 }],
          circles: [],
          tags: [],
        }),
      });
      return;
    }
    if (url.pathname === '/api/sources/feed' && req.method() === 'POST') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          cached: false,
          sources: [
            { source_id: imapId, source_name: 'Personal Gmail', kind: 'imap', folder: 'INBOX', uidvalidity: 7, ok: true, error: null, hit_count: 1, new_count: 1 },
            { source_id: plId, source_name: 'Home Paperless', kind: 'paperless', folder: '', uidvalidity: 0, ok: true, error: null, hit_count: 1, new_count: 1 },
          ],
          counts: { new: 2, imported: 0, dismissed: 0, archived: 0, total: 2 },
          messages: [
            {
              source_id: imapId,
              source_name: 'Personal Gmail',
              kind: 'imap',
              folder: 'INBOX',
              uidvalidity: 7,
              uid: 42,
              from: 'Lee <lee@example.com>',
              to: 'alice@example.com',
              subject: 'Quarterly dental receipt',
              date: '2026-12-20T09:00:00Z',
              message_id: '<m1@example.com>',
              size_bytes: 2048,
              unseen: true,
              has_attachments: true,
              external_key: 'email:42',
              import_status: 'new',
              existing_document_id: null,
              existing_space: null,
              thread_id: null,
              thread_count: 1,
              thread_participants: [],
              thread_messages: [],
            },
            {
              source_id: plId,
              source_name: 'Home Paperless',
              kind: 'paperless',
              folder: '',
              uidvalidity: 0,
              uid: 99,
              from: '',
              to: '',
              subject: 'Clinic Lab Summary',
              date: '2026-12-19T12:00:00Z',
              message_id: null,
              size_bytes: 0,
              unseen: false,
              has_attachments: true,
              external_key: 'paperless:99',
              import_status: 'new',
              existing_document_id: null,
              existing_space: null,
              doc_id: 99,
              correspondent: 'City Clinic',
              document_type: 'Lab Report',
              paperless_tags: ['medical'],
              external_uri: 'paperless:doc/99',
              thread_id: null,
              thread_count: 1,
              thread_participants: [],
              thread_messages: [],
            },
          ],
          next_before: null,
          has_more: false,
        }),
      });
      return;
    }
    if (url.pathname === `/api/sources/${imapId}/emails/preview` && req.method() === 'POST') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          source_id: imapId,
          source_name: 'Personal Gmail',
          folder: 'INBOX',
          uid: 42,
          uidvalidity: 7,
          from: 'Lee <lee@example.com>',
          to: 'alice@example.com',
          subject: 'Quarterly dental receipt',
          date: '2026-12-20T09:00:00Z',
          external_key: 'email:42',
          import_status: 'new',
          body: 'Attached is the Q4 dental receipt.',
          body_total_chars: 34,
          body_truncated: false,
          attachments: [
            { filename: 'dental-q4.pdf', mime_type: 'application/pdf', size_bytes: 4096, importable: true, is_inline: false },
          ],
        }),
      });
      return;
    }
    if (url.pathname === `/api/sources/${imapId}/emails/import` && req.method() === 'POST') {
      importReqBody = JSON.parse(req.postData() ?? '{}');
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          outcome: 'created',
          document_id: importedDocId,
          space: 'alice',
          title: 'Quarterly dental receipt',
          external_key: 'email:42',
          attachments_saved: 1,
          link_added: false,
        }),
      });
      return;
    }
    if (url.pathname === `/api/sources/${plId}/paperless/preview` && req.method() === 'POST') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          source_id: plId,
          source_name: 'Home Paperless',
          doc_id: 99,
          title: 'Clinic Lab Summary',
          correspondent: 'City Clinic',
          document_type: 'Lab Report',
          tags: ['medical'],
          external_key: 'paperless:99',
          external_uri: 'paperless:doc/99',
          default_save_pdf: false,
          import_status: 'new',
          content: 'Routine panel: all markers within normal range.',
          content_total_chars: 47,
          content_truncated: false,
        }),
      });
      return;
    }
    if (url.pathname === `/api/sources/${plId}/paperless/dismiss` && req.method() === 'POST') {
      dismissedPl = true;
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          source_id: plId,
          doc_id: 99,
          external_key: 'paperless:99',
          import_status: 'dismissed',
        }),
      });
      return;
    }
    if (url.pathname === `/api/sources/${plId}/paperless/undismiss` && req.method() === 'POST') {
      undismissedPl = true;
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          source_id: plId,
          doc_id: 99,
          external_key: 'paperless:99',
          import_status: 'new',
        }),
      });
      return;
    }
    await route.abort();
  });

  await page.goto('http://127.0.0.1:4175/?tab=feed', { waitUntil: 'domcontentloaded' });
  await page.locator('.feed-split-row', { hasText: 'Quarterly dental receipt' }).waitFor();
  await page.locator('.feed-split-row', { hasText: 'Clinic Lab Summary' }).waitFor();

  // First IMAP email auto-previews body + attachment checkbox -> import from preview pane.
  await page.getByText('Attached is the Q4 dental receipt.').waitFor();
  await page.getByText('dental-q4.pdf').waitFor();

  await page.locator('.split-btn-main').click();
  await page.getByText('Imported into alice').waitFor();
  assert.deepEqual(importReqBody?.attachment_indices, [0]);
  assert.equal(importReqBody?.save_attachments, true);

  // Importing auto-advances to the next Paperless item -> preview OCR text -> Skip -> Undo restores to New.
  await page.getByText('Routine panel: all markers within normal range.').waitFor();
  await page.getByRole('button', { name: 'Skip', exact: true }).last().click();
  await page.getByText('Skipped document').waitFor();
  assert.equal(dismissedPl, true);

  await page.getByRole('button', { name: 'Undo' }).click();
  await page.getByText('Undid skip.').waitFor();
  assert.equal(undismissedPl, true);
  await page.locator('.feed-split-row', { hasText: 'Clinic Lab Summary' }).waitFor();
});

test('sources feed isolates identical IMAP UIDs across folders, resolves missing external_key safely, and avoids refetch on status switch', async (t) => {
  const page = await browserPage(t);
  const imapId = '01950000-0000-7000-8000-00000000c020';
  let feedCalls = 0;
  const previewFolders = [];
  const dismissedKeys = [];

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
          csrf_token: 'csrf-iso',
          oidc_display_name: 'Dex',
          uploads: { multipart_enabled: false, single_shot_enabled: false, upload_cutoff_bytes: 0, max_blob_bytes: 0 },
          defaults: { max_initial_messages: 50, poll_interval_secs: 300 },
          sources: [
            {
              id: imapId,
              kind: 'imap',
              name: 'Personal Gmail',
              host: 'imap.gmail.com',
              port: 993,
              tls_mode: 'implicit',
              username: 'alice@example.com',
              folders: ['INBOX', 'Archive'],
              default_tags: ['email'],
              sender_rules_text: '',
              only_matching_rules: false,
              save_attachments: true,
              max_initial_messages: 50,
              poll_interval_secs: 300,
              sync_mode: 'manual',
              enabled: true,
              last_sync_at: null,
              last_success_at: null,
              next_sync_at: null,
              last_sync_count: 0,
              consecutive_errors: 0,
              last_error: null,
            },
          ],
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
    if (url.pathname === '/api/sources/feed' && req.method() === 'POST') {
      feedCalls += 1;
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          cached: false,
          sources: [
            { source_id: imapId, source_name: 'Personal Gmail', kind: 'imap', folder: 'INBOX', uidvalidity: 7, ok: true, error: null, hit_count: 2, new_count: 2 },
          ],
          counts: { new: 2, imported: 0, dismissed: 0, archived: 0, total: 2 },
          messages: [
            {
              source_id: imapId,
              source_name: 'Personal Gmail',
              kind: 'imap',
              folder: 'INBOX',
              uidvalidity: 7,
              uid: 42,
              from: 'Lee <lee@example.com>',
              to: 'alice@example.com',
              subject: 'Inbox Message 42',
              date: '2026-12-20T09:00:00Z',
              message_id: '<inbox-42@example.com>',
              size_bytes: 1024,
              unseen: true,
              has_attachments: false,
              external_key: 'email:inbox-42',
              import_status: 'new',
              existing_document_id: null,
              existing_space: null,
              thread_id: null,
              thread_count: 1,
              thread_participants: [],
              thread_messages: [],
            },
            {
              source_id: imapId,
              source_name: 'Personal Gmail',
              kind: 'imap',
              folder: 'Archive',
              uidvalidity: 7,
              uid: 42,
              from: 'Harvey <harvey@example.com>',
              to: 'alice@example.com',
              subject: 'Archive Message 42 No Key',
              date: '2026-12-19T09:00:00Z',
              message_id: null,
              size_bytes: 1024,
              unseen: false,
              has_attachments: false,
              external_key: null,
              import_status: 'new',
              existing_document_id: null,
              existing_space: null,
              thread_id: null,
              thread_count: 1,
              thread_participants: [],
              thread_messages: [],
            },
          ],
          next_before: null,
          has_more: false,
        }),
      });
      return;
    }
    if (url.pathname === `/api/sources/${imapId}/emails/preview` && req.method() === 'POST') {
      const body = JSON.parse(req.postData() ?? '{}');
      previewFolders.push(body.folder);
      const isArchive = body.folder === 'Archive';
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          source_id: imapId,
          source_name: 'Personal Gmail',
          folder: body.folder,
          uid: 42,
          uidvalidity: 7,
          from: isArchive ? 'Harvey <harvey@example.com>' : 'Lee <lee@example.com>',
          to: 'alice@example.com',
          subject: isArchive ? 'Archive Message 42 No Key' : 'Inbox Message 42',
          date: '2026-12-20T09:00:00Z',
          external_key: isArchive ? 'email:archive-42' : 'email:inbox-42',
          import_status: 'new',
          body: isArchive ? 'Archive body content' : 'Inbox body content',
          body_total_chars: 20,
          body_truncated: false,
          attachments: [],
        }),
      });
      return;
    }
    if (url.pathname === `/api/sources/${imapId}/emails/dismiss` && req.method() === 'POST') {
      const body = JSON.parse(req.postData() ?? '{}');
      dismissedKeys.push(body.external_key);
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          source_id: imapId,
          external_key: body.external_key,
          import_status: 'dismissed',
        }),
      });
      return;
    }
    await route.abort();
  });

  await page.goto('http://127.0.0.1:4175/?tab=feed', { waitUntil: 'domcontentloaded' });
  await page.locator('.feed-split-row', { hasText: 'Inbox Message 42' }).waitFor();
  await page.locator('.feed-split-row', { hasText: 'Archive Message 42 No Key' }).waitFor();

  // First INBOX UID 42 auto-previews.
  await page.getByText('Inbox body content').waitFor();

  // Click Archive UID 42 (which has external_key: null) and Skip it from the preview toolbar.
  // Must fetch Archive preview and dismiss `email:archive-42`, NOT `email:inbox-42`!
  await page.locator('.feed-split-row', { hasText: 'Archive Message 42 No Key' }).click();
  await page.getByText('Archive body content').waitFor();
  await page.getByRole('button', { name: 'Skip', exact: true }).click();
  await page.getByText('Skipped message').waitFor();
  assert.deepEqual(previewFolders, ['INBOX', 'Archive']);
  assert.deepEqual(dismissedKeys, ['email:archive-42']);

  // Switching status filter must NOT trigger additional /api/sources/feed fetches.
  await page.getByRole('button', { name: 'Filter emails by keyword, status, folder, or attachments' }).click();
  await page.getByRole('menuitem', { name: /Skipped/ }).click();
  await page.locator('.feed-split-row', { hasText: 'Archive Message 42 No Key' }).waitFor();
  await page.getByRole('button', { name: 'Filter emails by keyword, status, folder, or attachments' }).click();
  await page.getByRole('menuitem', { name: /^All/ }).click();
  await page.locator('.feed-split-row', { hasText: 'Inbox Message 42' }).waitFor();
  assert.equal(feedCalls, 1);
});

test('narrow mobile viewports avoid horizontal overflow on feed and source rule forms', async (t) => {
  const page = await browserPage(t);
  const srcId = '01950000-0000-7000-8000-000000000950';
  const imapSource = {
    id: srcId,
    kind: 'imap',
    name: 'Household Mail',
    host: 'imap.example.com',
    port: 993,
    tls_mode: 'implicit',
    username: 'alice@example.com',
    folders: ['INBOX'],
    default_tags: ['email'],
    sender_rules_text: 'billing@utility.example=bills',
    only_matching_rules: false,
    save_attachments: true,
    max_initial_messages: 50,
    poll_interval_secs: 300,
    sync_mode: 'manual',
    enabled: true,
    last_sync_at: null,
    last_success_at: null,
    next_sync_at: null,
    last_sync_count: 0,
    consecutive_errors: 0,
    last_error: null,
  };
  await page.route('**/api/me', (route) => route.fulfill({
    json: {
      ...SIGNED_IN_ME,
      sources_enabled: true,
      defaults: { max_initial_messages: 50, poll_interval_secs: 300 },
      sources: [imapSource],
    },
  }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({ json: EMPTY_OVERVIEW }));
  await page.route('**/api/sources/feed', (route) => route.fulfill({
    json: {
      cached: false,
      sources: [
        {
          source_id: srcId,
          source_name: 'Household Mail',
          kind: 'imap',
          folder: 'INBOX',
          uidvalidity: 7,
          ok: true,
          error: null,
          hit_count: 1,
          new_count: 1,
        },
      ],
      counts: { new: 1, imported: 0, dismissed: 0, archived: 0, total: 1 },
      messages: [
        {
          source_id: srcId,
          source_name: 'Household Mail',
          kind: 'imap',
          folder: 'INBOX',
          uidvalidity: 7,
          uid: 42,
          from: 'Billing <billing@utility.example>',
          to: 'alice@example.com',
          subject: 'Monthly utility bill statement with long subject line for mobile layout verification',
          date: '2026-12-20T09:00:00Z',
          message_id: '<m950@example.com>',
          size_bytes: 2048,
          unseen: true,
          has_attachments: true,
          external_key: 'email:42',
          import_status: 'new',
          existing_document_id: null,
          existing_space: null,
          thread_id: null,
          thread_count: 1,
          thread_participants: [],
          thread_messages: [],
        },
      ],
      has_more: false,
    },
  }));

  for (const width of [320, 375, 820]) {
    await page.setViewportSize({ width, height: 800 });
    await page.goto('http://127.0.0.1:4175/?tab=feed');
    await page.getByText('Monthly utility bill statement').waitFor();
    const feedOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    );
    assert.ok(
      feedOverflow <= 1,
      `feed overflowed at ${width}px by ${feedOverflow}px`,
    );

    await page.goto('http://127.0.0.1:4175/?tab=sources');
    await page.locator('.source-row-trigger', { hasText: 'Household Mail' }).click();
    await page.getByRole('button', { name: /Add rule/i }).first().waitFor();
    const sourceOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    );
    assert.ok(
      sourceOverflow <= 1,
      `sources form overflowed at ${width}px by ${sourceOverflow}px`,
    );
  }
});

test('mid-breakpoint 1000px feed hides split toggle and uses Select mailbox, and capability empty states match Svelte', async (t) => {
  const page = await browserPage(t);
  const srcId = '01950000-0000-7000-8000-00000000f501';

  // 1. Empty documents with sources_enabled=false shows AI-only subtitle and primary MCP setup button.
  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({
    json: { ...EMPTY_OVERVIEW, can_access_vault: false },
  }));
  await page.route('**/api/content/documents*', (route) => route.fulfill({
    json: { mode: 'browse', sort: 'updated', has_more: false, next_offset: null, related_tags: [], documents: [] },
  }));
  await page.route('**/api/content/files*', (route) => route.fulfill({ json: { files: [], next_cursor: null } }));

  await page.goto('http://127.0.0.1:4175/');
  await page.getByText('Connect your AI assistant and ask it to save a note.', { exact: true }).waitFor();
  assert.equal(await page.getByRole('button', { name: 'Connect a source' }).count(), 0);
  const mcpBtn = page.getByRole('button', { name: 'MCP setup', exact: true });
  await mcpBtn.waitFor();
  assert.match(await mcpBtn.getAttribute('class') ?? '', /\bbtn-primary\b/);

  // 2. Vault-disabled Files view shows explicit vault notice.
  await page.goto('http://127.0.0.1:4175/?tab=files');
  await page.getByRole('heading', { name: 'Vault access required', exact: true }).waitFor();

  // 3. Feed at 1000px hides split toggle and uses Select mailbox for IMAP-only sources.
  await page.unroute('**/api/me');
  await page.route('**/api/me', (route) => route.fulfill({
    json: {
      ...SIGNED_IN_ME,
      sources_enabled: true,
      sources: [{
        id: srcId, kind: 'imap', name: 'Personal Mail', host: 'imap.example.com', port: 993,
        tls_mode: 'implicit', username: 'alice@example.com', folders: ['INBOX'],
        default_tags: ['email'], sender_rules_text: '', only_matching_rules: false,
        save_attachments: true, max_initial_messages: 50, poll_interval_secs: 300,
        sync_mode: 'manual', enabled: true, last_sync_at: '2026-12-22T09:00:00Z',
        last_success_at: '2026-12-22T09:00:00Z', next_sync_at: null, last_sync_count: 1,
        consecutive_errors: 0, last_error: null,
      }],
    },
  }));
  await page.route('**/api/sources/feed*', (route) => route.fulfill({
    json: {
      cached: false,
      counts: { new: 1, imported: 0, dismissed: 0, archived: 0, total: 1 },
      sources: [{ source_id: srcId, source_name: 'Personal Mail', kind: 'imap', folder: 'INBOX', uidvalidity: 7, ok: true, error: null, hit_count: 1, new_count: 1 }],
      messages: [{
        kind: 'imap', source_id: srcId, source_name: 'Personal Mail', folder: 'INBOX',
        uid: 42, uidvalidity: 7, from: 'Lee <lee@example.com>', subject: 'Dental receipt',
        date: '2026-12-23T09:00:00Z', has_attachments: false, import_status: 'new',
        existing_document_id: null, existing_space: null, external_key: 'email:42', thread_messages: [],
      }],
      has_more: false,
      next_before: null,
    },
  }));
  await page.setViewportSize({ width: 1000, height: 860 });
  await page.goto('http://127.0.0.1:4175/?tab=feed');
  await page.getByText('Dental receipt', { exact: true }).waitFor();
  await page.getByRole('button', { name: 'Select mailbox', exact: true }).waitFor();
  assert.equal(await page.getByRole('button', { name: 'Switch to full-width table' }).count(), 0);
  assert.equal(await page.getByRole('button', { name: 'Show split preview pane' }).count(), 0);
});

test('narrow Feed filter menu orders Folder before Attachments and renders active chips inside collection-canvas', async (t) => {
  const page = await browserPage(t);
  const srcId = '01950000-0000-7000-8000-00000000f599';
  await page.route('**/api/me', (route) => route.fulfill({
    json: {
      ...SIGNED_IN_ME,
      sources_enabled: true,
      sources: [{
        id: srcId, kind: 'imap', name: 'Personal Mail', host: 'imap.example.com', port: 993,
        tls_mode: 'implicit', username: 'alice@example.com', folders: ['INBOX', 'Receipts'],
        default_tags: ['email'], sender_rules_text: '', only_matching_rules: false,
        save_attachments: true, max_initial_messages: 50, poll_interval_secs: 300,
        sync_mode: 'manual', enabled: true, last_sync_at: '2026-12-22T09:00:00Z',
        last_success_at: '2026-12-22T09:00:00Z', next_sync_at: null, last_sync_count: 1,
        consecutive_errors: 0, last_error: null,
      }],
    },
  }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({ json: EMPTY_OVERVIEW }));
  await page.route('**/api/sources/feed*', (route) => route.fulfill({
    json: {
      cached: false,
      counts: { new: 1, imported: 0, dismissed: 0, archived: 0, total: 1 },
      sources: [{ source_id: srcId, source_name: 'Personal Mail', kind: 'imap', folder: 'INBOX', uidvalidity: 7, ok: true, error: null, hit_count: 1, new_count: 1 }],
      messages: [{
        kind: 'imap', source_id: srcId, source_name: 'Personal Mail', folder: 'INBOX',
        uid: 42, uidvalidity: 7, from: 'Lee <lee@example.com>', subject: 'Dental receipt',
        date: '2026-12-23T09:00:00Z', has_attachments: false, import_status: 'new',
        existing_document_id: null, existing_space: null, external_key: 'email:42', thread_messages: [],
      }],
      has_more: false,
      next_before: null,
    },
  }));

  await page.setViewportSize({ width: 720, height: 860 });
  await page.goto(`http://127.0.0.1:4175/?tab=feed&source=${srcId}`);
  await page.getByText('Dental receipt', { exact: true }).waitFor();

  await page.getByRole('button', { name: /Filter/ }).click();
  const groupLabels = await page.locator('.menu-popover .menu-group-label').allTextContents();
  assert.deepEqual(groupLabels, ['Status', 'Folder', 'Attachments']);
  const inboxItem = page.getByRole('menuitem', { name: 'INBOX', exact: true });
  assert.match(await inboxItem.getAttribute('class') ?? '', /\bmenu-item-checked\b/);
  await page.getByRole('menuitem', { name: 'Receipts', exact: true }).click();

  // Active filter chips must render inside .collection-canvas below .collection-filterbar, not in .feed-split-strip.
  assert.equal(await page.locator('.feed-split-strip').count(), 0);
  assert.equal(await page.locator('.collection-canvas .collection-active-chips').count(), 1);
  await page.locator('.collection-canvas .active-filter-pill', { hasText: 'Folder: Receipts' }).waitFor();

  // Switching to Skipped with no skipped items hides Select and uses Svelte's flush-empty-action + exact copy.
  await page.getByRole('button', { name: /Filter/ }).click();
  await page.getByRole('menuitem', { name: 'Skipped', exact: true }).click();
  await page.locator('.flush-empty-action').waitFor();
  await page.getByText('No skipped emails', { exact: true }).waitFor();
  await page.getByText('Messages you skip stay out of New and can be restored anytime.', { exact: true }).waitFor();
  assert.equal(await page.getByRole('button', { name: 'Select', exact: true }).count(), 0);
});

test('narrow Paperless feed reader uses single topbar, 2-radio attachment mode, mobile triage dock, and select-mode split import bar', async (t) => {
  const page = await browserPage(t);
  const srcPl = '01950000-0000-7000-8000-00000000f602';
  const importedPayloads = [];

  await page.route('**/api/me', (route) => route.fulfill({
    json: {
      ...SIGNED_IN_ME,
      sources_enabled: true,
      sources: [{
        id: srcPl, kind: 'paperless', name: 'Home Paperless', host: 'https://paperless.example.com', port: 443,
        tls_mode: 'implicit', username: 'token', folders: [],
        default_tags: ['paperless'], sender_rules_text: '', only_matching_rules: false,
        save_attachments: true, max_initial_messages: 50, poll_interval_secs: 300,
        sync_mode: 'manual', enabled: true, last_sync_at: '2026-12-22T09:00:00Z',
        last_success_at: '2026-12-22T09:00:00Z', next_sync_at: null, last_sync_count: 1,
        consecutive_errors: 0, last_error: null,
      }],
    },
  }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({
    json: {
      ...EMPTY_OVERVIEW,
      allowed_spaces: ['alice', 'household'],
      circles: [{ name: 'household', description: '', joint_ownership: true, my_role: 'owner', document_count: 0, member_count: 2 }],
    },
  }));
  await page.route('**/api/sources/feed*', (route) => route.fulfill({
    json: {
      cached: false,
      counts: { new: 1, imported: 0, dismissed: 0, archived: 0, total: 1 },
      sources: [{ source_id: srcPl, source_name: 'Home Paperless', kind: 'paperless', folder: 'paperless', uidvalidity: 0, ok: true, error: null, hit_count: 1, new_count: 1 }],
      messages: [{
        kind: 'paperless', source_id: srcPl, source_name: 'Home Paperless', folder: 'paperless',
        uid: 0, uidvalidity: 0, from: 'Riverview Clinic', subject: 'Clinic Lab Summary',
        date: '2026-12-21T00:00:00Z', has_attachments: true, import_status: 'new',
        existing_document_id: null, existing_space: null, external_key: 'paperless:doc/99',
        doc_id: 99, correspondent: 'Riverview Clinic', document_type: 'Lab Report',
        paperless_tags: ['health', 'insurance'], original_file_name: 'clinic-lab-summary.pdf',
        thread_messages: [],
      }],
      has_more: false,
      next_before: null,
    },
  }));
  await page.route(`**/api/sources/${srcPl}/paperless/preview*`, (route) => route.fulfill({
    json: {
      source_id: srcPl,
      source_name: 'Home Paperless',
      doc_id: 99,
      title: 'Clinic Lab Summary',
      correspondent: 'Riverview Clinic',
      document_type: 'Lab Report',
      tags: ['health', 'insurance'],
      created: '2026-12-21T00:00:00Z',
      added: '2026-12-21T00:00:00Z',
      original_file_name: 'clinic-lab-summary.pdf',
      external_uri: 'https://paperless.example.com/documents/99/',
      default_save_pdf: true,
      content: 'All routine panel values within normal reference range.',
      content_total_chars: 55,
      content_truncated: false,
      import_status: 'new',
      existing_document_id: null,
      existing_space: null,
      external_key: 'paperless:doc/99',
    },
  }));
  await page.route(`**/api/sources/${srcPl}/paperless/import*`, async (route) => {
    importedPayloads.push(route.request().postDataJSON());
    await route.fulfill({
      json: {
        outcome: 'created',
        document_id: '01950000-0000-7000-8000-00000000f699',
        space: 'alice',
        title: 'Clinic Lab Summary',
        external_key: 'paperless:doc/99',
        attachments_saved: 0,
        link_added: false,
      },
    });
  });

  // 1. Desktop Select mode shows quiet-checkbox and split destination Import button inside collection-canvas.
  await page.setViewportSize({ width: 1280, height: 860 });
  await page.goto('http://127.0.0.1:4175/?tab=feed');
  await page.getByText('Clinic Lab Summary', { exact: true }).first().waitFor();
  await page.getByRole('button', { name: 'Select', exact: true }).click();
  const batchRegion = page.getByRole('region', { name: 'Batch email actions' });
  await batchRegion.waitFor();
  assert.equal(await page.locator('.collection-canvas .feed-batch-bar').count(), 1);
  assert.equal(await batchRegion.locator('.split-btn-group').count(), 1);
  const rowCheckbox = page.getByRole('checkbox', { name: 'Select Clinic Lab Summary' });
  await rowCheckbox.click();
  assert.equal(await rowCheckbox.getAttribute('aria-checked'), 'true');
  await page.getByRole('button', { name: 'Clear', exact: true }).click();

  // 2. Narrow viewport (720px) focused Paperless reader: single canvas-topbar, NO mobile topbar, Tags/Created rows, 2-radio Attachment mode, sticky bottom dock.
  await page.setViewportSize({ width: 720, height: 860 });
  await page.goto('http://127.0.0.1:4175/?tab=feed');
  await page.getByText('Clinic Lab Summary', { exact: true }).first().click();
  await page.locator('.feed-kv-val', { hasText: 'Riverview Clinic' }).waitFor();
  assert.equal(await page.locator('header.mobile-topbar').count(), 0);
  assert.equal(await page.locator('header.canvas-topbar').count(), 1);
  assert.equal(await page.locator('.mobile-triage-dock').isVisible(), true);
  await page.getByText('#health', { exact: true }).waitFor();
  await page.getByText('#insurance', { exact: true }).waitFor();

  const radioGroup = page.getByRole('radiogroup', { name: 'Paperless PDF storage' });
  const refRadio = radioGroup.getByRole('radio', { name: /Reference only/ });
  const copyRadio = radioGroup.getByRole('radio', { name: /Also save PDF copy to vault/ });
  assert.equal(await copyRadio.getAttribute('aria-checked'), 'true');
  assert.equal(await refRadio.getAttribute('aria-checked'), 'false');
  await refRadio.click();
  assert.equal(await refRadio.getAttribute('aria-checked'), 'true');
  await page.locator('.mobile-triage-dock .split-btn-main').click();
  await page.getByText('Imported into alice', { exact: true }).waitFor();
  assert.equal(importedPayloads.length, 1);
  assert.equal(importedPayloads[0].save_pdf, false);
});
