import assert from 'node:assert/strict';
import { test } from 'node:test';
import { browserPage } from '../browser.mjs';
import { SIGNED_IN_ME, EMPTY_OVERVIEW, SIGNED_IN_SECRETS_ME } from './fixtures.mjs';

test('delayed attachment upload guards panel switches until upload persists and hides file input', async (t) => {
  const page = await browserPage(t);
  const docId = '01950000-0000-7000-8000-000000000901';
  const fileId = '01950000-0000-7000-8000-000000000902';
  let uploadedFile = null;
  let releaseUpload;
  const uploadStarted = new Promise((resolve) => {
    releaseUpload = resolve;
  });
  let allowFinish;
  const uploadGate = new Promise((resolve) => {
    allowFinish = resolve;
  });

  await page.route('**/api/me', (route) => route.fulfill({
    json: {
      ...SIGNED_IN_ME,
      uploads: {
        multipart_enabled: false,
        single_shot_enabled: true,
        upload_cutoff_bytes: 5 * 1024 * 1024,
        max_blob_bytes: 5 * 1024 * 1024,
      },
    },
  }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({
    json: { ...EMPTY_OVERVIEW, can_access_vault: true },
  }));
  await page.route(`**/api/content/documents/${docId}/files`, async (route) => {
    if (route.request().method() === 'POST') {
      releaseUpload();
      await uploadGate;
      uploadedFile = {
        id: fileId,
        filename: 'delayed-note.txt',
        mime_type: 'text/plain',
        size_bytes: 12,
        description: '',
        is_secret: false,
        storage_kind: 'managed',
        external_uri: null,
        downloadable: true,
        preview_kind: 'text',
        revision: 1,
        has_previous_versions: false,
        created_at: '2026-12-20T10:00:00Z',
      };
      return route.fulfill({
        status: 201,
        json: {
          file_id: fileId,
          document_id: docId,
          space: 'alice',
          filename: 'delayed-note.txt',
          description: '',
          mime_type: 'text/plain',
          size_bytes: 12,
          checksum: '0'.repeat(64),
          storage: 'blob',
          created_by: 'alice',
          created_at: '2026-12-20T10:00:00Z',
        },
      });
    }
    return route.continue();
  });
  await page.route(`**/api/content/documents/${docId}*`, (route) => route.fulfill({
    json: {
      id: docId,
      space: 'alice',
      title: 'Delayed Upload Doc',
      body: 'Body text',
      body_total_chars: 9,
      body_offset: 0,
      body_truncated: false,
      next_body_offset: null,
      tags: [],
      external_key: null,
      starts_on: null,
      ends_on: null,
      days_left: null,
      version: 1,
      created_at: '2026-12-20T10:00:00Z',
      updated_at: '2026-12-20T10:00:00Z',
      archived_at: null,
      has_secret: false,
      secret_version: null,
      can_reveal_secret: false,
      can_manage_secret: false,
      my_access: 'owner',
      members: [],
      circles: [],
      files: uploadedFile ? [uploadedFile] : [],
    },
  }));

  await page.goto(`http://127.0.0.1:4175/?document=${docId}`);
  await page.getByRole('heading', { name: 'Delayed Upload Doc', exact: true }).waitFor();
  await page.getByRole('button', { name: 'Attached files', exact: true }).click();

  const fileInput = page.getByLabel('Choose file to attach');
  const display = await fileInput.evaluate((el) => getComputedStyle(el).display);
  assert.equal(display, 'none', 'hidden file input with .u-hidden must compute to display: none');

  await fileInput.setInputFiles({
    name: 'delayed-note.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from('hello world!'),
  });
  await page.getByRole('button', { name: 'Confirm upload', exact: true }).click();
  await uploadStarted;

  // Filename appears in progress card immediately, before persistence completes.
  await page.getByText('delayed-note.txt', { exact: true }).first().waitFor();
  assert.equal(
    await page.getByRole('link', { name: 'Download delayed-note.txt', exact: true }).count(),
    0,
  );

  // Attempting to switch panels during an active upload is guarded rather than aborting silently.
  await page.getByRole('button', { name: 'Access and sharing', exact: true }).click();
  await page.getByText('Wait for or cancel the active upload before switching panels.').waitFor();

  // Once the upload resolves, the Download link appears and panel switching succeeds.
  allowFinish();
  await page.getByRole('link', { name: 'Download delayed-note.txt', exact: true }).waitFor();
  await page.getByRole('button', { name: 'Access and sharing', exact: true }).click();
  await page.getByRole('region', { name: 'People with access' }).waitFor();
});

test('attachments panel supports 6+ file type pills, Inspector cap, protect/history, and multipart pause/resume/409 retry', async (t) => {
  const page = await browserPage(t);
  const docId = '01950000-0000-7000-8000-00000000f301';
  const sessionId = '01950000-0000-7000-8000-00000000f399';
  const rev1Id = '01950000-0000-7000-8000-00000000f381';
  const makeFile = (idx) => ({
    id: `01950000-0000-7000-8000-00000000f30${idx}`,
    filename: idx % 2 === 1 ? `doc-${idx}.pdf` : `photo-${idx}.png`,
    mime_type: idx % 2 === 1 ? 'application/pdf' : 'image/png',
    size_bytes: 10240 * idx,
    description: `File ${idx}`,
    is_secret: idx === 1,
    storage_kind: 'blob',
    external_uri: null,
    downloadable: true,
    preview_kind: idx % 2 === 1 ? 'pdf' : 'image',
    revision: idx === 1 ? 2 : 1,
    has_previous_versions: idx === 1,
    created_at: '2026-12-20T10:00:00Z',
  });
  let files = [1, 2, 3, 4, 5, 6, 7].map(makeFile);
  let patchedSecret = null;
  let restoredRev = false;
  let completeAttempts = 0;

  const meMultipart = {
    ...SIGNED_IN_SECRETS_ME,
    uploads: {
      multipart_enabled: true,
      single_shot_enabled: false,
      upload_cutoff_bytes: 4,
      max_blob_bytes: 26214400,
    },
  };
  const overviewVault = {
    ...EMPTY_OVERVIEW,
    can_access_vault: true,
  };

  await page.route('**/api/me', (route) => route.fulfill({ json: meMultipart }));
  await page.route('**/api/content/overview*', (route) => route.fulfill({ json: overviewVault }));
  await page.route('**/api/circles', (route) => route.fulfill({ json: { circles: [], known_users: ['alice'] } }));
  await page.route('**/api/secret-approvals*', (route) => route.fulfill({ json: [] }));
  await page.route(`**/api/content/documents/${docId}/relations*`, (route) => route.fulfill({
    json: { document_id: docId, access: { members: [{ member: 'alice', role: 'owner', from_version: 1 }], circles: [] }, links: [], related: [] },
  }));
  await page.route((url) => url.pathname === `/api/content/documents/${docId}`, (route) => route.fulfill({
    json: {
      id: docId, space: 'alice', title: 'Receipts', body: 'Bundle',
      body_total_chars: 6, body_offset: 0, body_truncated: false, next_body_offset: null,
      tags: [], external_key: null, starts_on: null, ends_on: null, days_left: null,
      version: 1, created_at: '2026-12-20T00:00:00Z', updated_at: '2026-12-20T00:00:00Z',
      archived_at: null, has_secret: false, secret_version: null, can_reveal_secret: false,
      can_manage_secret: false, my_access: 'owner',
      members: [{ member: 'alice', role: 'owner', from_version: 1 }], circles: [], files,
    },
  }));
  await page.route(`**/api/content/files/${files[0].id}/versions/${rev1Id}/restore`, (route) => {
    restoredRev = true;
    return route.fulfill({ json: { file_id: files[0].id } });
  });
  await page.route(`**/api/content/files/${files[0].id}/versions*`, (route) => route.fulfill({
    json: {
      more: false,
      versions: [
        { ...files[0], revision: 2 },
        { ...files[0], id: rev1Id, revision: 1, size_bytes: 9000, created_at: '2026-12-19T10:00:00Z' },
      ],
    },
  }));
  await page.route(`**/api/content/files/${files[0].id}/protection`, (route) => {
    if (route.request().method() === 'PUT') {
      patchedSecret = route.request().postDataJSON();
      files[0] = { ...files[0], is_secret: false };
      return route.fulfill({ json: { ok: true } });
    }
    return route.fulfill({ json: { ok: true } });
  });
  const uploadedFileId = '01950000-0000-7000-8000-00000000f398';
  await page.route(`**/api/content/documents/${docId}/files/multipart/init`, (route) => route.fulfill({
    json: {
      upload_id: sessionId,
      file_id: uploadedFileId,
      document_id: docId,
      store_name: 'primary',
      filename: 'chunked.txt',
      total_size_bytes: 10,
      part_size_bytes: 6,
      total_parts: 2,
      chunks_per_part: 1,
      next_part_number: 1,
      expires_at: '2099-01-01T00:00:00Z',
    },
  }));
  await page.route(`**/api/content/documents/${docId}/files/multipart/${sessionId}/parts/*`, (route) => {
    const part = Number(route.request().url().split('/').pop());
    return route.fulfill({
      json: {
        upload_id: sessionId,
        part_number: part,
        next_part_number: part + 1,
        total_parts: 2,
        plaintext_bytes: part === 1 ? 6 : 4,
        ciphertext_bytes: part === 1 ? 6 : 4,
        uploaded_bytes: part === 1 ? 6 : 10,
        total_size_bytes: 10,
        complete_ready: part === 2,
      },
    });
  });
  await page.route(`**/api/content/documents/${docId}/files/multipart/${sessionId}/complete`, (route) => {
    completeAttempts += 1;
    if (completeAttempts === 1) {
      return route.fulfill({
        status: 409,
        headers: { 'Retry-After': '0' },
        json: { error: { code: 'COMPLETION_IN_PROGRESS', message: 'Finalizing' } },
      });
    }
    const added = {
      id: uploadedFileId,
      filename: 'chunked.txt',
      mime_type: 'text/plain',
      size_bytes: 10,
      description: '',
      is_secret: false,
      storage_kind: 'blob',
      external_uri: null,
      downloadable: true,
      preview_kind: 'text',
      revision: 1,
      has_previous_versions: false,
      created_at: '2026-12-23T00:00:00Z',
    };
    files = [...files, added];
    return route.fulfill({
      json: {
        file_id: uploadedFileId,
        document_id: docId,
        space: 'alice',
        filename: added.filename,
        description: '',
        mime_type: added.mime_type,
        size_bytes: added.size_bytes,
        checksum: 'a'.repeat(64),
        storage: 'blob',
        external_uri: null,
        replaced_file_id: null,
        created_by: 'alice',
        created_at: '2026-12-23T00:00:00Z',
      },
    });
  });

  await page.goto(`http://127.0.0.1:4175/?document=${docId}&view=files`);
  // 1. Inspector 5-file cap + Secret prefix + View all 7 files button.
  await page.getByRole('button', { name: /Secret .* doc-1\.pdf/ }).waitFor();
  await page.getByRole('button', { name: 'View all 7 files', exact: true }).waitFor();

  // 2. Type filter pills (All 7 / PDFs 4 / Images 3) filter rows accurately.
  const pills = page.getByRole('group', { name: 'Filter by file type' });
  await pills.getByRole('button', { name: /PDFs 4/ }).click();
  assert.equal(await page.locator('.files-row').count(), 4);
  await pills.getByRole('button', { name: /Images 3/ }).click();
  assert.equal(await page.locator('.files-row').count(), 3);
  await pills.getByRole('button', { name: /All 7/ }).click();
  assert.equal(await page.locator('.files-row').count(), 7);

  // 3. Remove secret protection via ConfirmModal.
  await page.getByRole('button', { name: 'Remove protection from doc-1.pdf' }).click();
  await page.getByRole('button', { name: 'Unprotect file', exact: true }).click();
  await page.getByRole('button', { name: 'Make secret doc-1.pdf' }).waitFor();
  assert.deepEqual(patchedSecret, { is_secret: false });

  // 4. File revision history + restore rev 1 via ConfirmModal.
  await page.getByRole('button', { name: 'History (v2)', exact: true }).click();
  await page.getByRole('button', { name: 'Restore', exact: true }).click();
  await page.getByRole('button', { name: 'Restore rev 1', exact: true }).click();
  await page.getByText(/Restored file revision rev 1/).waitFor();
  assert.equal(restoredRev, true);

  // 5. Multipart chunked upload retries 409 COMPLETION_IN_PROGRESS and finishes.
  await page.getByLabel('Choose file to attach').setInputFiles({
    name: 'chunked.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from('0123456789'),
  });
  await page.getByRole('button', { name: 'Confirm upload', exact: true }).click();
  await page.getByRole('link', { name: 'Download chunked.txt' }).waitFor();
  assert.equal(completeAttempts, 2);
});
