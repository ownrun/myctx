import assert from 'node:assert/strict';
import { test } from 'node:test';
import { browserPage } from '../browser.mjs';
import { EMPTY_OVERVIEW, SIGNED_IN_SECRETS_ME } from './fixtures.mjs';

test('delayed full-body load does not wipe unsaved secret edits, Archive disables, and Discard releases guard', async (t) => {
  const page = await browserPage(t);
  const docId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
  let releaseChunk;
  const chunkGate = new Promise((resolve) => {
    releaseChunk = resolve;
  });
  t.after(() => releaseChunk?.());

  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_SECRETS_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({ json: EMPTY_OVERVIEW }));
  await page.route('**/api/content/documents*', (route) => route.fulfill({
    json: { mode: 'browse', sort: 'updated', documents: [], related_tags: [], has_more: false, next_offset: null },
  }));
  await page.route(`**/api/content/documents/${docId}*`, async (route) => {
    const offset = new URL(route.request().url()).searchParams.get('body_offset');
    if (offset) {
      await chunkGate;
      return route.fulfill({
        json: {
          id: docId,
          space: 'alice',
          title: 'Vault Truncated Doc',
          body: ' + tail',
          body_total_chars: 19,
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
          has_secret: true,
          secret_version: 1,
          can_reveal_secret: true,
          can_manage_secret: true,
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
        title: 'Vault Truncated Doc',
        body: 'Initial head',
        body_total_chars: 19,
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
        has_secret: true,
        secret_version: 1,
        can_reveal_secret: true,
        can_manage_secret: true,
        my_access: 'owner',
        members: [],
        circles: [],
        files: [],
      },
    });
  });

  await page.route(`**/api/content/documents/${docId}/secret/versions`, (route) => route.fulfill({
    json: { document_id: docId, latest_version: 1, versions: [] },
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
      data: { api_key: 'old-value' },
    },
  }));
  await page.route('**/api/secret-approvals*', (route) => route.fulfill({ json: [] }));

  await page.goto(`http://127.0.0.1:4175/?document=${docId}`);
  await page.getByRole('heading', { name: 'Vault Truncated Doc' }).waitFor();

  // Trigger delayed full-body load (`e`), switch to Secret, edit KV field, then release full-body.
  await page.keyboard.press('e');
  await page.getByRole('button', { name: /Vault secret/i }).click();
  await page.getByRole('button', { name: 'Edit', exact: true }).click();
  const valInput = page.getByLabel('Field value').first();
  await valInput.waitFor();
  await valInput.fill('draft-value');
  releaseChunk();
  await page.waitForTimeout(150);

  // Secret panel must remain mounted with draft intact, Archive must be disabled, and Cancel clears dirty guard.
  assert.equal(await valInput.inputValue(), 'draft-value');
  assert.equal(await page.getByRole('button', { name: 'Archive document', exact: true }).isDisabled(), true);
  await page.getByRole('button', { name: 'Cancel', exact: true }).click();
  assert.equal(await page.getByRole('button', { name: 'Archive document', exact: true }).isDisabled(), false);
});

test('access panel merges circle-inherited people with ConfirmModal, secret panel restores versions, and preview gallery steps with arrows', async (t) => {
  const page = await browserPage(t);
  const docId = '01950000-0000-7000-8000-000000000931';
  const file1 = '01950000-0000-7000-8000-000000000932';
  const file2 = '01950000-0000-7000-8000-000000000933';
  const secretPuts = [];

  await page.route('**/api/me', (route) => route.fulfill({ json: SIGNED_IN_SECRETS_ME }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({
    json: { ...EMPTY_OVERVIEW, can_access_vault: true },
  }));
  await page.route('**/api/circles*', (route) => route.fulfill({
    json: {
      circles: [
        {
          name: 'family',
          description: 'Household',
          auto_co_own: false,
          my_role: 'owner',
          document_count: 1,
          members: [
            { member: 'alice', role: 'owner', joined_at: '2026-12-20T00:00:00Z' },
            { member: 'lee', role: 'write', joined_at: '2026-12-20T00:00:00Z' },
          ],
          created_at: '2026-12-20T00:00:00Z',
          archived_at: null,
        },
      ],
      known_users: ['alice', 'bob', 'lee'],
    },
  }));
  await page.route('**/api/secret-approvals*', (route) => route.fulfill({ json: [] }));
  await page.route(`**/api/content/documents/${docId}/secret/versions`, (route) => route.fulfill({
    json: {
      document_id: docId,
      latest_version: 2,
      versions: [
        { version: 2, changed_at: '2026-12-20T10:00:00Z', changed_by: 'alice' },
        { version: 1, changed_at: '2026-12-19T10:00:00Z', changed_by: 'alice' },
      ],
    },
  }));
  await page.route(`**/api/content/documents/${docId}/secret/reveal`, (route) => {
    const body = route.request().postDataJSON();
    const ver = body?.version || 2;
    return route.fulfill({
      json: {
        document_id: docId,
        space: 'family',
        version: ver,
        latest_version: 2,
        is_historical: ver !== 2,
        updated_by: 'alice',
        updated_at: '2026-12-20T10:00:00Z',
        data: ver === 1 ? { pin: '1111' } : { pin: '2222' },
      },
    });
  });
  await page.route(`**/api/content/documents/${docId}/secret`, (route) => {
    secretPuts.push(route.request().postDataJSON());
    return route.fulfill({
      json: {
        document_id: docId,
        version: 3,
        updated_by: 'alice',
        updated_at: '2026-12-20T11:00:00Z',
      },
    });
  });
  await page.route(`**/api/content/files/${file1}/text*`, (route) => route.fulfill({
    json: {
      id: file1,
      filename: 'one.txt',
      mime_type: 'text/plain',
      text: 'First file text content',
      truncated: false,
      total_bytes: 23,
    },
  }));
  await page.route(`**/api/content/files/${file2}/text*`, (route) => route.fulfill({
    json: {
      id: file2,
      filename: 'two.txt',
      mime_type: 'text/plain',
      text: 'Second file text content',
      truncated: false,
      total_bytes: 24,
    },
  }));
  await page.route(`**/api/content/documents/${docId}*`, (route) => route.fulfill({
    json: {
      id: docId,
      space: 'family',
      title: 'Shared Household Vault',
      body: 'Household notes',
      body_total_chars: 15,
      body_offset: 0,
      body_truncated: false,
      next_body_offset: null,
      tags: [],
      external_key: null,
      starts_on: null,
      ends_on: null,
      days_left: null,
      version: 2,
      created_at: '2026-12-19T10:00:00Z',
      updated_at: '2026-12-20T10:00:00Z',
      archived_at: null,
      has_secret: true,
      secret_version: 2,
      can_reveal_secret: true,
      can_manage_secret: true,
      my_access: 'owner',
      members: [
        { member: 'alice', role: 'owner', from_version: 1 },
        { member: 'bob', role: 'read', from_version: 1 },
      ],
      circles: [
        { circle: 'family', access: 'write', from_version: 1 },
      ],
      files: [
        {
          id: file1,
          filename: 'one.txt',
          mime_type: 'text/plain',
          size_bytes: 23,
          description: 'First note',
          is_secret: false,
          storage_kind: 'managed',
          external_uri: null,
          downloadable: true,
          preview_kind: 'text',
          revision: 1,
          has_previous_versions: false,
          created_at: '2026-12-20T10:00:00Z',
        },
        {
          id: file2,
          filename: 'two.txt',
          mime_type: 'text/plain',
          size_bytes: 24,
          description: 'Second note',
          is_secret: false,
          storage_kind: 'managed',
          external_uri: null,
          downloadable: true,
          preview_kind: 'text',
          revision: 1,
          has_previous_versions: false,
          created_at: '2026-12-20T10:01:00Z',
        },
      ],
    },
  }));

  await page.goto(`http://127.0.0.1:4175/?document=${docId}`);
  await page.getByRole('heading', { name: 'Shared Household Vault' }).waitFor();

  // 1. Access panel merges circle-inherited member `lee` and shows Home circle badge + ConfirmModal on unlink.
  await page.getByRole('button', { name: 'Access and sharing', exact: true }).click();
  await page.locator('.access-panel .row-title', { hasText: 'lee' }).waitFor();
  await page.getByText('Via family').first().waitFor();
  await page.getByText('Home circle', { exact: true }).waitFor();
  await page.getByRole('button', { name: 'Unlink', exact: true }).click();
  await page.getByRole('dialog', { name: 'Unlink circle "family"?' }).waitFor();
  await page.getByRole('button', { name: 'Cancel', exact: true }).click();

  // 2. Secret panel auto-loads version history and restores v1 behind ConfirmModal.
  await page.getByRole('button', { name: /Vault secret/i }).click();
  await page.getByText('Secret versions').waitFor();
  await page.getByRole('button', { name: 'Restore', exact: true }).click();
  await page.getByRole('dialog', { name: 'Restore secret from v1?' }).waitFor();
  await page.getByRole('button', { name: 'Restore v1', exact: true }).click();
  await page.getByText(/Restored vault secret from v1 as v3/).waitFor();
  assert.deepEqual(secretPuts, [{ data: { pin: '1111' }, expected_version: 2, reason: 'Restored secret from v1' }]);

  // 3. Attachments gallery preview steps from 1/2 -> 2/2 with ArrowRight.
  await page.getByRole('button', { name: 'Attached files', exact: true }).click();
  await page.getByRole('button', { name: 'Preview', exact: true }).first().click();
  await page.getByText(/1 \/ 2/).waitFor();
  await page.getByText('First file text content').waitFor();
  await page.keyboard.press('ArrowRight');
  await page.getByText(/2 \/ 2/).waitFor();
  await page.getByText('Second file text content').waitFor();
  await page.keyboard.press('Escape');
});
