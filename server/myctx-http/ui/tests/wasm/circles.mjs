import assert from 'node:assert/strict';
import { test } from 'node:test';
import { browserPage } from '../browser.mjs';
import { SIGNED_IN_ME, EMPTY_OVERVIEW, SIGNED_IN_SECRETS_ME, AGENT_1, FIELD_1, CONN_1 } from './fixtures.mjs';

test('stalled circles GET times out cleanly and recovers on retry', async (t) => {
  const page = await browserPage(t);
  await page.clock.install();
  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({ json: EMPTY_OVERVIEW }));

  let circlesCalls = 0;
  let releaseStalledGet;
  const stalledGet = new Promise((resolve) => {
    releaseStalledGet = resolve;
  });
  t.after(() => releaseStalledGet?.());

  await page.route('**/api/circles*', async (route) => {
    if (route.request().method() !== 'GET') {
      return route.continue();
    }
    circlesCalls += 1;
    if (circlesCalls === 1) {
      await stalledGet;
      return route.abort().catch(() => {});
    }
    return route.fulfill({
      json: {
        circles: [
          {
            name: 'family',
            description: 'Shared household docs',
            auto_co_own: false,
            my_role: 'owner',
            document_count: 1,
            members: [
              { member: 'alice', role: 'owner', joined_at: '2026-12-20T00:00:00Z' },
            ],
            created_at: '2026-12-20T00:00:00Z',
            archived_at: null,
          },
        ],
        known_users: ['alice', 'bob'],
      },
    });
  });

  await page.goto('http://127.0.0.1:4175/?tab=circles');
  await page.getByText('Loading circles...').waitFor();

  // Advance past the default 35s api_read timeout.
  await page.clock.runFor(36_000);
  await page.getByText('Refresh failed: Request timed out.').waitFor();

  await page.getByRole('button', { name: 'Retry' }).click();
  await page.locator('.settings-dir-row', { hasText: 'family' }).waitFor();
  assert.equal(circlesCalls, 2);
});

test('circles fallback invite, feed markdown & inline skip, approvals granted-key fix, agent capability summary, sources Fix, and account audit sentences', async (t) => {
  const page = await browserPage(t);
  const srcId = '01950000-0000-7000-8000-00000000e101';
  const docId = '01950000-0000-7000-8000-00000000e201';
  const futureExpiry = new Date(Date.now() + 3_600_000).toISOString();

  await page.route('**/api/me', (route) => route.fulfill({
    json: {
      ...SIGNED_IN_SECRETS_ME,
      sources_enabled: true,
      sources: [
        {
          id: srcId,
          kind: 'imap',
          name: 'Personal Mail',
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
          last_sync_at: '2026-12-20T09:00:00Z',
          last_success_at: null,
          next_sync_at: null,
          last_sync_count: 0,
          consecutive_errors: 1,
          last_error: 'Authentication failed',
        },
      ],
    },
  }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({ json: EMPTY_OVERVIEW }));
  await page.route('**/api/circles*', (route) => route.fulfill({
    json: {
      circles: [
        {
          name: 'family',
          description: 'Home docs',
          auto_co_own: true,
          my_role: 'owner',
          document_count: 1,
          created_at: '2026-12-20T00:00:00Z',
          archived_at: null,
          members: [
            { member: 'alice', role: 'owner', joined_at: '2026-12-20T00:00:00Z' },
            { member: 'bob', role: 'write', joined_at: '2026-12-20T00:00:00Z' },
          ],
        },
      ],
      known_users: ['alice', 'bob'],
    },
  }));
  await page.route('**/api/sources/feed', (route) => route.fulfill({
    json: {
      cached: false,
      sources: [{ source_id: srcId, source_name: 'Personal Mail', kind: 'imap', folder: 'INBOX', uidvalidity: 1, ok: true, error: null, hit_count: 2, new_count: 2 }],
      counts: { new: 2, imported: 0, dismissed: 0, archived: 0, total: 2 },
      messages: [
        {
          source_id: srcId, source_name: 'Personal Mail', kind: 'imap', folder: 'INBOX', uidvalidity: 1, uid: 10,
          from: 'Lee <lee@example.com>', to: 'alice@example.com', subject: 'Invoice Alpha',
          date: '2026-12-20T10:00:00Z', message_id: '<a@example.com>', size_bytes: 1024,
          unseen: true, has_attachments: true, external_key: 'email:10', import_status: 'new',
          existing_document_id: null, existing_space: null, thread_id: null, thread_count: 1,
          thread_participants: [], thread_messages: [],
        },
        {
          source_id: srcId, source_name: 'Personal Mail', kind: 'imap', folder: 'INBOX', uidvalidity: 1, uid: 11,
          from: 'Harvey <harvey@example.com>', to: 'alice@example.com', subject: 'Invoice Beta',
          date: '2026-12-20T09:00:00Z', message_id: '<b@example.com>', size_bytes: 1024,
          unseen: false, has_attachments: false, external_key: 'email:11', import_status: 'new',
          existing_document_id: null, existing_space: null, thread_id: null, thread_count: 1,
          thread_participants: [], thread_messages: [],
        },
      ],
      has_more: false,
      next_before: null,
    },
  }));
  await page.route(`**/api/sources/${srcId}/emails/preview`, (route) => {
    const body = route.request().postDataJSON();
    return route.fulfill({
      json: {
        source_id: srcId, source_name: 'Personal Mail', folder: 'INBOX', uid: body.uid, uidvalidity: 1,
        from: 'Lee <lee@example.com>', to: 'alice@example.com', cc: null, reply_to: 'billing@example.com',
        subject: body.uid === 10 ? 'Invoice Alpha' : 'Invoice Beta',
        date: '2026-12-20T10:00:00Z', message_id: '<a@example.com>',
        external_key: `email:${body.uid}`, import_status: 'new',
        existing_document_id: null, existing_space: null,
        body: '## Summary\n\nTotal due: **$42**', body_total_chars: 30, body_truncated: false,
        attachments: body.uid === 10 ? [
          { filename: 'bill.pdf', mime_type: 'application/pdf', size_bytes: 4096, importable: true, is_inline: false },
          { filename: 'sig.png', mime_type: 'image/png', size_bytes: 512, importable: true, is_inline: true },
        ] : [],
      },
    });
  });
  await page.route(`**/api/sources/${srcId}/emails/dismiss`, (route) => route.fulfill({
    json: { source_id: srcId, external_key: 'email:10', import_status: 'dismissed' },
  }));
  await page.route('**/api/secret-approvals*', (route) => route.fulfill({
    json: [
      {
        id: '01950000-0000-7000-8000-00000000e301', document_id: docId, title: 'Policy', space: 'family',
        key: 'policy_number', file_id: null, issuer: 'https://idp.example.com', client_id: 'dyn$bot',
        connection_id: CONN_1, agent_id: AGENT_1, access_agent_id: AGENT_1,
        default_name: 'Research Bot', custom_name: null, reported_name: 'codex-mcp-client',
        field_id: FIELD_1, can_remember: true, decision: 'pending',
        requested_at: '2026-12-20T12:00:00Z', granted_at: null, expires_at: futureExpiry,
        available: true, nested: false,
      },
      {
        id: '01950000-0000-7000-8000-00000000e302', document_id: docId, title: 'Policy', space: 'family',
        key: 'agent_pin', file_id: null, issuer: 'https://idp.example.com', client_id: 'dyn$bot',
        connection_id: CONN_1, agent_id: AGENT_1, access_agent_id: AGENT_1,
        default_name: 'Research Bot', custom_name: null, reported_name: null,
        field_id: FIELD_1, can_remember: true, decision: 'always',
        requested_at: '2026-12-20T11:00:00Z', granted_at: '2026-12-20T11:01:00Z', expires_at: null,
        available: true, nested: false,
      },
    ],
  }));
  await page.route('**/api/agents', (route) => route.fulfill({
    json: [
      {
        id: AGENT_1, name: 'Research Bot', client: 'dyn$bot', issuer: 'https://idp.example.com',
        seen: '2026-12-20T12:00:00Z', revision: 1, selected: false, files: true, documents: [], circles: [],
        tokens: [{ until: futureExpiry, scopes: ['context:read', 'context:write', 'vault:read', 'sources:read'] }],
      },
    ],
  }));
  await page.route(`**/api/agents/${AGENT_1}*`, (route) => route.fulfill({
    json: { revision: 1, circles: [], documents: [] },
  }));
  await page.route('**/api/secret-agents/inactive', (route) => route.fulfill({ json: [] }));
  await page.route('**/api/auth/providers', (route) => route.fulfill({ json: { providers: [] } }));
  await page.route('**/api/auth', (route) => route.fulfill({
    json: {
      user: 'alice', user_id: SIGNED_IN_SECRETS_ME.user_id, target_space: 'alice',
      mcp_url: 'https://myctx.example.com/mcp', external_as_issuer: 'https://idp.example.com',
      current_session_id: '11111111-1111-4111-8111-111111111111',
      authenticated_at: '2026-12-20T00:00:00Z', fresh_auth_until: futureExpiry,
      sessions: [], identities: [],
      audit_log: [
        { id: 1, occurred_at: '2026-12-20T12:00:00Z', action: 'invite.redeemed', actor: 'alice', provider_id: null, session_id: null, details: {} },
        { id: 2, occurred_at: '2026-12-20T11:00:00Z', action: 'user.provisioned', actor: 'alice', provider_id: 'dex', session_id: null, details: {} },
      ],
    },
  }));

  // 1. Circles: when all known_users are already members, free-text username invite input still renders.
  await page.goto('http://127.0.0.1:4175/?tab=circles&circle=family');
  await page.getByPlaceholder('Username to invite...').waitFor();

  // 2. Feed: Markdown body, inline attachment skipped by default, and auto-advance after Skip.
  await page.goto('http://127.0.0.1:4175/?tab=feed');
  await page.getByRole('heading', { name: 'Summary' }).waitFor();
  await page.getByText('1 of 2 selected').waitFor();
  await page.getByText('Inline image - skipped by default').waitFor();
  await page.locator('summary', { hasText: 'Details' }).click();
  await page.getByText('billing@example.com').waitFor();
  await page.getByRole('button', { name: 'Skip', exact: true }).click();
  await page.getByRole('heading', { name: 'Invoice Beta' }).waitFor();

  // 3. Secret Approvals: shared-secrets table picks granted `agent_pin`, NOT pending `policy_number`!
  await page.goto('http://127.0.0.1:4175/?tab=secrets');
  const sharedTable = page.locator('table.directory');
  await sharedTable.getByText('agent_pin', { exact: true }).waitFor();
  assert.equal(await sharedTable.getByText('policy_number').count(), 0);
  await sharedTable.getByRole('link', { name: 'Research Bot' }).waitFor();

  // 4. Agents: read-only 3-column capability summary + connected sources notice.
  await page.goto(`http://127.0.0.1:4175/?tab=agents&agent=${AGENT_1}`);
  await page.getByText('Read and edit', { exact: true }).waitFor();
  await page.getByText('1 approved', { exact: true }).waitFor();
  await page.getByText('Connected sources can be read.').waitFor();

  // 5. Sources: red Fix button opens edit, focuses password, shows edit-mode presets & connectionChanged warning.
  await page.goto('http://127.0.0.1:4175/?tab=sources');
  await page.getByRole('button', { name: 'Fix', exact: true }).click();
  await page.getByRole('button', { name: 'Fastmail', exact: true }).waitFor();
  assert.equal(await page.evaluate(() => document.activeElement?.id), 'src-password');
  await page.locator('summary', { hasText: 'Server settings' }).click();
  await page.locator('#src-host').fill('imap.fastmail.com');
  await page.getByText('Re-enter password because host, port, or TLS mode changed.').waitFor();

  // 6. Account: Identities filter matches invite.redeemed & user.provisioned with human sentences.
  await page.goto('http://127.0.0.1:4175/?tab=auth&audit=identities');
  await page.getByRole('button', { name: /Recent activity/ }).click();
  await page.getByText('Redeemed account invite').waitFor();
  await page.getByText('Provisioned account via dex').waitFor();
});

test('stalled circle mutation times out into reconciliation lock and unlocks after follow-up GET', async (t) => {
  const page = await browserPage(t);
  await page.clock.install();
  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({ json: EMPTY_OVERVIEW }));

  let getCount = 0;
  let releaseStalledPut;
  const stalledPut = new Promise((resolve) => {
    releaseStalledPut = resolve;
  });
  let releaseReconcileGet;
  const reconcileGetGate = new Promise((resolve) => {
    releaseReconcileGet = resolve;
  });
  t.after(() => {
    releaseStalledPut?.();
    releaseReconcileGet?.();
  });

  await page.route('**/api/circles/family', async (route) => {
    if (route.request().method() === 'PUT') {
      await stalledPut;
      return route.abort().catch(() => {});
    }
    return route.continue();
  });

  await page.route('**/api/circles', async (route) => {
    if (route.request().method() !== 'GET') {
      return route.continue();
    }
    getCount += 1;
    if (getCount === 1) {
      return route.fulfill({
        json: {
          circles: [
            {
              name: 'family',
              description: 'Initial',
              auto_co_own: false,
              my_role: 'owner',
              document_count: 1,
              members: [
                { member: 'alice', role: 'owner', joined_at: '2026-12-20T00:00:00Z' },
              ],
              created_at: '2026-12-20T00:00:00Z',
              archived_at: null,
            },
          ],
          known_users: ['alice', 'bob'],
        },
      });
    }
    await reconcileGetGate;
    return route.fulfill({
      json: {
        circles: [
          {
            name: 'family',
            description: 'Server authoritative description',
            auto_co_own: false,
            my_role: 'owner',
            document_count: 1,
            members: [
              { member: 'alice', role: 'owner', joined_at: '2026-12-20T00:00:00Z' },
            ],
            created_at: '2026-12-20T00:00:00Z',
            archived_at: null,
          },
        ],
        known_users: ['alice', 'bob'],
      },
    });
  });

  await page.goto('http://127.0.0.1:4175/?tab=circles&circle=family');
  const descInput = page.getByLabel('Description');
  await descInput.waitFor();
  assert.equal(await descInput.inputValue(), 'Initial');

  await descInput.fill('Updated');
  const reconcileReq = page.waitForRequest(
    (req) => req.url().endsWith('/api/circles') && req.method() === 'GET',
  );
  await page.getByRole('button', { name: 'Save' }).click();

  // Advance past the default 40s api_mutation timeout.
  await page.clock.runFor(41_000);
  await reconcileReq;

  // Circle must stay locked with an uncertain-outcome banner until reconciliation GET completes.
  const reconcileBanner = page.locator('.circles-view').getByText(/Verifying authoritative circle state/);
  await reconcileBanner.waitFor();
  assert.equal(await descInput.isDisabled(), true);

  // Now allow the post-timeout GET to complete and verify unlock + authoritative description.
  releaseReconcileGet();
  await reconcileBanner.waitFor({ state: 'detached' });
  assert.equal(await descInput.isDisabled(), false);
  assert.equal(await descInput.inputValue(), 'Server authoritative description');
});
