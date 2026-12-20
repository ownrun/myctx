import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import {
  MULTIPART_STORAGE_KEY,
  SingleShotUploadError,
  buildSingleShotFormData,
  buildSingleShotUploadUrl,
  calculateUploadProgress,
  canShowAttachmentUploader,
  classifyStatusFailure,
  computeRetryDelayMs,
  createUploadRunTracker,
  fetchJson,
  findStoredMultipartSession,
  isLeaseRetryCode,
  isRetryableHttpStatus,
  isTerminalUploadHttpStatus,
  isValidUploadedFileResult,
  listStoredMultipartSessionsForDocument,
  loadStoredMultipartSessions,
  parseMultipartErrorPayload,
  removeStoredMultipartSession,
  resolveAttachmentUploadMode,
  saveStoredMultipartSession,
  shouldUseChunkedMultipart,
  slicePartRange,
  uploadFileSingleShot,
  type StorageLike,
  type StoredMultipartSession,
} from './multipartUpload.ts';

function memoryStorage(): StorageLike {
  const map = new Map<string, string>();
  return {
    getItem(key: string): string | null {
      return map.get(key) ?? null;
    },
    setItem(key: string, value: string): void {
      map.set(key, value);
    },
    removeItem(key: string): void {
      map.delete(key);
    },
  };
}

describe('multipartUpload sessionStorage helpers', () => {
  it('keeps uploads separate when replacing different files with the same bytes', () => {
    const storage = memoryStorage();
    const file = { name: 'passport.pdf', size: 1024, lastModified: 123 };
    const original = { document_id: 'travel', filename: file.name, size: file.size,
      lastModified: file.lastModified, part_size_bytes: 512, total_parts: 2, upload_id: 'one' };
    const replacement = { ...original, upload_id: 'two', replaceFileId: 'a', isSecret: true };
    saveStoredMultipartSession(original, storage);
    saveStoredMultipartSession(replacement, storage);
    assert.deepEqual(findStoredMultipartSession('travel', file, storage), original);
    assert.equal(findStoredMultipartSession('travel', file, storage, 'b', true), null);
    assert.equal(findStoredMultipartSession('travel', file, storage, 'a', false), null);
    assert.deepEqual(findStoredMultipartSession('travel', file, storage, 'a', true), replacement);
  });

  it('saves, matches by document + file fingerprint, lists, and removes sessions', () => {
    const storage = memoryStorage();
    const s1: StoredMultipartSession = {
      upload_id: '01950a1b-0000-7000-8000-000000000001',
      document_id: 'doc-a',
      filename: 'archive.tar',
      size: 40_000_000,
      lastModified: 1700000000000,
      part_size_bytes: 16_777_216,
      total_parts: 3,
    };
    const s2: StoredMultipartSession = {
      upload_id: '01950a1b-0000-7000-8000-000000000002',
      document_id: 'doc-b',
      filename: 'archive.tar',
      size: 40_000_000,
      lastModified: 1700000000000,
      part_size_bytes: 16_777_216,
      total_parts: 3,
    };

    saveStoredMultipartSession(s1, storage);
    saveStoredMultipartSession(s2, storage);

    const foundA = findStoredMultipartSession(
      'doc-a',
      { name: 'archive.tar', size: 40_000_000, lastModified: 1700000000000 },
      storage,
    );
    assert.deepEqual(foundA, s1);

    // Different lastModified must NOT match
    const mismatch = findStoredMultipartSession(
      'doc-a',
      { name: 'archive.tar', size: 40_000_000, lastModified: 1700000000001 },
      storage,
    );
    assert.equal(mismatch, null);

    assert.deepEqual(listStoredMultipartSessionsForDocument('doc-b', storage), [s2]);

    removeStoredMultipartSession(s1.upload_id, storage);
    assert.equal(listStoredMultipartSessionsForDocument('doc-a', storage).length, 0);
    assert.equal(listStoredMultipartSessionsForDocument('doc-b', storage).length, 1);

    removeStoredMultipartSession(s2.upload_id, storage);
    assert.equal(storage.getItem(MULTIPART_STORAGE_KEY), null);
  });

  it('upgrades saved upload sessions without losing the document or replacement target', () => {
    const storage = memoryStorage();
    const fields = { filename: 'notes.txt', size: 10, upload_id: 'upload', lastModified: 12,
      part_size_bytes: 10, total_parts: 1, isSecret: true, replaceFileId: 'old-file' };
    storage.setItem(MULTIPART_STORAGE_KEY, JSON.stringify([{ ...fields, item_id: 'doc' }]));
    const expected = [{ ...fields, document_id: 'doc' }];
    assert.deepEqual(listStoredMultipartSessionsForDocument('doc', storage), expected);
    assert.deepEqual(JSON.parse(storage.getItem(MULTIPART_STORAGE_KEY) ?? 'null'), expected);
  });

  it('recovers cleanly from corrupt JSON in sessionStorage', () => {
    const storage = memoryStorage();
    storage.setItem(MULTIPART_STORAGE_KEY, '{not valid json');
    assert.deepEqual(loadStoredMultipartSessions(storage), []);
  });
});

describe('multipartUpload retry, framing, and error parsing', () => {
  it('checks chunked multipart threshold strictly against upload_cutoff_bytes', () => {
    const s3Caps = {
      multipart_enabled: true,
      upload_cutoff_bytes: 8 * 1024 * 1024,
      max_blob_bytes: 5 * 1024 * 1024 * 1024,
    };
    const localCaps = {
      multipart_enabled: false,
      upload_cutoff_bytes: 8 * 1024 * 1024,
      max_blob_bytes: 100 * 1024 * 1024,
    };
    assert.equal(shouldUseChunkedMultipart(s3Caps, 8 * 1024 * 1024), false);
    assert.equal(shouldUseChunkedMultipart(s3Caps, 8 * 1024 * 1024 + 1), true);
    assert.equal(shouldUseChunkedMultipart(localCaps, 50 * 1024 * 1024), false);
    assert.equal(shouldUseChunkedMultipart(null, 50 * 1024 * 1024), false);
  });

  it('respects Retry-After header and exponential backoff with jitter', () => {
    assert.equal(computeRetryDelayMs(0, '5', () => 0.5), 5250);
    assert.equal(computeRetryDelayMs(0, null, () => 0), 1000);
    assert.equal(computeRetryDelayMs(2, null, () => 0.5), 4250);
    assert.equal(computeRetryDelayMs(10, null, () => 0), 16000);
    assert.equal(isRetryableHttpStatus(408), true);
    assert.equal(isRetryableHttpStatus(503), true);
    assert.equal(isRetryableHttpStatus(429), true);
    assert.equal(isRetryableHttpStatus(409), false);
    assert.equal(isRetryableHttpStatus(403), false);

    // Status-check transient errors retain sessionStorage (pause); only 404/410 discard it.
    assert.equal(classifyStatusFailure(404), 'discard');
    assert.equal(classifyStatusFailure(410), 'discard');
    assert.equal(classifyStatusFailure(503), 'pause');
    assert.equal(classifyStatusFailure(429), 'pause');
    assert.equal(classifyStatusFailure(500), 'pause');
    assert.equal(classifyStatusFailure(502), 'pause');
    assert.equal(classifyStatusFailure(504), 'pause');
    assert.equal(classifyStatusFailure(408), 'pause');

    // Lease/timeout conflicts trigger /status polling retry.
    assert.equal(isLeaseRetryCode(409, 'PART_IN_FLIGHT'), true);
    assert.equal(isLeaseRetryCode(409, 'LEASE_EXPIRED'), true);
    assert.equal(isLeaseRetryCode(408, null), true);
    assert.equal(isLeaseRetryCode(409, 'COMPLETION_IN_PROGRESS'), true);
    assert.equal(isLeaseRetryCode(409, 'UPLOAD_ABORTED'), false);
    assert.equal(isLeaseRetryCode(409, 'UPLOAD_CONFLICT'), false);
    assert.equal(isLeaseRetryCode(409, 'ALREADY_COMMITTED'), false);
    assert.equal(isLeaseRetryCode(409, null), false);

    // Terminal 4xx statuses fail immediately without transient retries.
    for (const status of [400, 401, 403, 404, 410, 413, 415, 422]) {
      assert.equal(
        isTerminalUploadHttpStatus(status, null),
        true,
        `HTTP ${status} must be terminal`,
      );
    }
    assert.equal(isTerminalUploadHttpStatus(409, null), true);
    assert.equal(isTerminalUploadHttpStatus(409, 'UPLOAD_ABORTED'), true);
    assert.equal(isTerminalUploadHttpStatus(409, 'GENERATION_REVOKED'), true);
    assert.equal(isTerminalUploadHttpStatus(409, 'PART_IN_FLIGHT'), false);
    assert.equal(isTerminalUploadHttpStatus(409, 'LEASE_EXPIRED'), false);
    assert.equal(isTerminalUploadHttpStatus(409, 'COMPLETION_IN_PROGRESS'), false);
    assert.equal(isTerminalUploadHttpStatus(409, 'UPLOAD_CONFLICT'), true);
    assert.equal(isTerminalUploadHttpStatus(409, 'ALREADY_COMMITTED'), true);
    assert.equal(isTerminalUploadHttpStatus(409, 'PART_ALREADY_UPLOADED'), false);
    assert.equal(isTerminalUploadHttpStatus(408, null), false);
    assert.equal(isTerminalUploadHttpStatus(429, null), false);
    for (const status of [500, 502, 503, 504]) {
      assert.equal(
        isTerminalUploadHttpStatus(status, null),
        false,
        `HTTP ${status} must not be classified as terminal 4xx`,
      );
    }
  });

  it('rethrows AbortError from fetchJson body parsing instead of swallowing to null', async () => {
    const ctrl = new AbortController();
    const abortJsonFetch = (async () =>
      ({
        ok: true,
        status: 201,
        headers: new Headers(),
        json: async () => {
          ctrl.abort();
          throw new DOMException('Aborted', 'AbortError');
        },
      }) as unknown as Response) as typeof fetch;

    await assert.rejects(
      fetchJson('/api/test', { signal: ctrl.signal }, abortJsonFetch),
      (err: unknown) => err instanceof DOMException && err.name === 'AbortError',
    );

    // Non-abort malformed JSON on an HTTP error response still parses safely via fallback.
    const htmlErrorFetch = (async () =>
      new Response('<html>Bad Gateway</html>', {
        status: 502,
        headers: { 'Content-Type': 'text/html' },
      })) as typeof fetch;
    const htmlRes = await fetchJson('/api/test', {}, htmlErrorFetch);
    assert.equal(htmlRes.ok, false);
    assert.equal(htmlRes.status, 502);
  });

  it('parses structured multipart error responses with next_part_number', () => {
    const parsed = parseMultipartErrorPayload(
      {
        code: 'PART_ALREADY_UPLOADED',
        next_part_number: 3,
        error: {
          code: 'PART_ALREADY_UPLOADED',
          message: 'Part 2 was already uploaded.',
        },
      },
      409,
    );
    assert.equal(parsed.code, 'PART_ALREADY_UPLOADED');
    assert.equal(parsed.nextPartNumber, 3);
    assert.equal(parsed.message, 'Part 2 was already uploaded.');
  });

  it('computes exact byte ranges and progress snapshots', () => {
    const partSize = 16 * 1024 * 1024;
    const total = 35 * 1024 * 1024;
    assert.deepEqual(slicePartRange(total, 1, partSize), {
      start: 0,
      end: partSize,
    });
    assert.deepEqual(slicePartRange(total, 3, partSize), {
      start: 2 * partSize,
      end: total,
    });

    const prog = calculateUploadProgress(partSize, total, 2, 3);
    assert.equal(prog.percent, 46);
    assert.equal(prog.currentPart, 2);
    assert.equal(prog.totalParts, 3);
  });
});

describe('single-shot attachment upload fallback (RFC 0008 Section 6.4)', () => {
  it('resolves upload mode and gates visibility on canUpload, canAccessVault, and capabilities', () => {
    const s3Caps = {
      multipart_enabled: true,
      single_shot_enabled: true,
      upload_cutoff_bytes: 8 * 1024 * 1024,
      max_blob_bytes: 5 * 1024 * 1024 * 1024,
    };
    const localEncCaps = {
      multipart_enabled: false,
      single_shot_enabled: true,
      upload_cutoff_bytes: 8 * 1024 * 1024,
      max_blob_bytes: 100 * 1024 * 1024,
    };
    const readOnlyCaps = {
      multipart_enabled: false,
      single_shot_enabled: false,
      upload_cutoff_bytes: 8 * 1024 * 1024,
      max_blob_bytes: 100 * 1024 * 1024,
    };

    assert.equal(resolveAttachmentUploadMode(s3Caps), 'multipart');
    assert.equal(resolveAttachmentUploadMode(localEncCaps), 'single_shot');
    assert.equal(resolveAttachmentUploadMode(readOnlyCaps), 'none');
    assert.equal(resolveAttachmentUploadMode(null), 'none');

    // Visibility requires canUpload && canAccessVault && (multipart_enabled || single_shot_enabled).
    assert.equal(canShowAttachmentUploader(true, true, s3Caps), true);
    assert.equal(canShowAttachmentUploader(true, true, localEncCaps), true);
    assert.equal(canShowAttachmentUploader(true, false, localEncCaps), false);
    assert.equal(canShowAttachmentUploader(false, true, localEncCaps), false);
    assert.equal(canShowAttachmentUploader(true, true, readOnlyCaps), false);
    assert.equal(canShowAttachmentUploader(true, true, null), false);
  });

  it('builds single-shot URL and FormData with optional replace_file_id, description, and reason', () => {
    const documentId = '01950a1b-0000-7000-8000-000000000010';
    const replaceId = '01950a1b-0000-7000-8000-000000000099';

    assert.equal(
      buildSingleShotUploadUrl(documentId),
      `/api/content/documents/${documentId}/files`,
    );
    assert.equal(
      buildSingleShotUploadUrl(documentId, `  ${replaceId}  `),
      `/api/content/documents/${documentId}/files?replace_file_id=${replaceId}`,
    );

    const blob = new Blob(['%PDF-1.4\nhello'], { type: 'application/pdf' });
    const form = buildSingleShotFormData(blob, 'scan.pdf', {
      description: '  Receipt  ',
      reason: '  ',
    });
    assert.equal(form.has('file'), true);
    assert.equal(form.get('description'), 'Receipt');
    assert.equal(form.has('reason'), false);
  });

  it('submits a single POST FormData request with X-CSRF-Token and never auto-retries on ambiguous errors', async () => {
    const documentId = '01950a1b-0000-7000-8000-000000000010';
    const replaceId = '01950a1b-0000-7000-8000-000000000020';
    const file = new Blob(['%PDF-1.4\nbody'], { type: 'application/pdf' });

    // 1. Successful 201 Created response returns MultipartCompleteResponse.
    let calls = 0;
    let seenUrl = '';
    let seenCsrf = '';
    let seenMethod = '';
    let seenBodyIsFormData = false;
    const okFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      calls++;
      seenUrl = String(input);
      seenMethod = init?.method ?? '';
      seenCsrf =
        (init?.headers as Record<string, string> | undefined)?.['X-CSRF-Token'] ??
        '';
      seenBodyIsFormData = init?.body instanceof FormData;
      return new Response(
        JSON.stringify({
          file_id: '01950a1b-0000-7000-8000-000000000030',
          document_id: documentId,
          filename: 'scan.pdf',
          mime_type: 'application/pdf',
          size_bytes: 13,
          checksum: 'a'.repeat(64),
          storage: 'blob',
          replaced_file_id: replaceId,
        }),
        { status: 201, headers: { 'Content-Type': 'application/json' } },
      );
    }) as typeof fetch;

    const result = await uploadFileSingleShot({
      documentId,
      file,
      filename: 'scan.pdf',
      csrfToken: 'csrf-tok-123',
      replaceFileId: replaceId,
      fetchFn: okFetch,
    });
    assert.equal(calls, 1);
    assert.equal(seenMethod, 'POST');
    assert.equal(seenCsrf, 'csrf-tok-123');
    assert.equal(seenBodyIsFormData, true);
    assert.equal(
      seenUrl,
      `/api/content/documents/${documentId}/files?replace_file_id=${replaceId}`,
    );
    assert.equal(result.file_id, '01950a1b-0000-7000-8000-000000000030');
    assert.equal(result.storage, 'blob');
    assert.equal(result.replaced_file_id, replaceId);

    const personal = { documentId: null, file, filename: 'scan.pdf', csrfToken: 'csrf', fetchFn: okFetch };
    const created = await uploadFileSingleShot(personal);
    assert.equal(seenUrl, '/api/content/files');
    assert.equal(created.document_id, documentId);
    await assert.rejects(uploadFileSingleShot({ ...personal, replaceFileId: replaceId }), /cannot replace/);
    assert.equal(calls, 2);

    await uploadFileSingleShot({ ...personal, isSecret: true });
    assert.equal(seenUrl, '/api/content/files?is_secret=true');
    await uploadFileSingleShot({ ...personal, documentId, isSecret: true, replaceFileId: replaceId });
    assert.equal(seenUrl, `/api/content/documents/${documentId}/files?replace_file_id=${replaceId}&is_secret=true`);

    // 2. Definite 413 Payload Too Large parses JSON error and marks ambiguous=false.
    let err413Calls = 0;
    const err413Fetch = (async () => {
      err413Calls++;
      return new Response(
        JSON.stringify({
          error: {
            code: 'INVALID_INPUT',
            message: 'File exceeds maximum allowed size of 10 MiB.',
          },
        }),
        { status: 413, headers: { 'Content-Type': 'application/json' } },
      );
    }) as typeof fetch;

    await assert.rejects(
      uploadFileSingleShot({
        documentId,
        file,
        filename: 'huge.pdf',
        csrfToken: 'csrf-tok-123',
        fetchFn: err413Fetch,
      }),
      (err: unknown) => {
        assert.ok(err instanceof SingleShotUploadError);
        assert.equal(err.status, 413);
        assert.equal(err.code, 'INVALID_INPUT');
        assert.equal(err.ambiguous, false);
        assert.equal(err.message, 'File exceeds maximum allowed size of 10 MiB.');
        return true;
      },
    );
    assert.equal(err413Calls, 1);

    // 3. Ambiguous 503 / network error NEVER auto-retries and marks ambiguous=true.
    let err503Calls = 0;
    const err503Fetch = (async () => {
      err503Calls++;
      return new Response(
        JSON.stringify({
          error: { code: 'QUERY_TIMEOUT', message: 'Server busy.' },
        }),
        { status: 503, headers: { 'Content-Type': 'application/json' } },
      );
    }) as typeof fetch;

    await assert.rejects(
      uploadFileSingleShot({
        documentId,
        file,
        filename: 'scan.pdf',
        csrfToken: 'csrf-tok-123',
        fetchFn: err503Fetch,
      }),
      (err: unknown) => {
        assert.ok(err instanceof SingleShotUploadError);
        assert.equal(err.status, 503);
        assert.equal(err.ambiguous, true);
        return true;
      },
    );
    assert.equal(err503Calls, 1);

    let netCalls = 0;
    const netFetch = (async () => {
      netCalls++;
      throw new TypeError('Failed to fetch');
    }) as typeof fetch;

    await assert.rejects(
      uploadFileSingleShot({
        documentId,
        file,
        filename: 'scan.pdf',
        csrfToken: 'csrf-tok-123',
        fetchFn: netFetch,
      }),
      (err: unknown) => {
        assert.ok(err instanceof SingleShotUploadError);
        assert.equal(err.status, null);
        assert.equal(err.ambiguous, true);
        assert.equal(err.message, 'Failed to fetch');
        return true;
      },
    );
    assert.equal(netCalls, 1);

    // 4. AbortError propagates directly without being wrapped.
    const abortFetch = (async () => {
      throw new DOMException('Aborted', 'AbortError');
    }) as typeof fetch;

    await assert.rejects(
      uploadFileSingleShot({
        documentId,
        file,
        filename: 'scan.pdf',
        csrfToken: 'csrf-tok-123',
        fetchFn: abortFetch,
      }),
      (err: unknown) => err instanceof DOMException && err.name === 'AbortError',
    );

    // 5. 408 Request Timeout JSON envelope parses error.code + error.message and marks ambiguous=true.
    const timeoutFetch = (async () =>
      new Response(
        JSON.stringify({
          error: {
            code: 'request_timeout',
            message: 'Upload request timed out before completion.',
          },
          code: 'request_timeout',
        }),
        { status: 408, headers: { 'Content-Type': 'application/json' } },
      )) as typeof fetch;

    await assert.rejects(
      uploadFileSingleShot({
        documentId,
        file,
        filename: 'slow.pdf',
        csrfToken: 'csrf-tok-123',
        fetchFn: timeoutFetch,
      }),
      (err: unknown) => {
        assert.ok(err instanceof SingleShotUploadError);
        assert.equal(err.status, 408);
        assert.equal(err.code, 'request_timeout');
        assert.equal(err.ambiguous, true);
        assert.equal(err.message, 'Upload request timed out before completion.');
        return true;
      },
    );
  });

  it('rejects malformed or non-201 success JSON responses ({}, [], missing/invalid fields) as ambiguous errors', async () => {
    const documentId = '01950a1b-0000-7000-8000-000000000010';
    const file = new Blob(['%PDF-1.4\nbody'], { type: 'application/pdf' });
    const validPayload = {
      file_id: '01950a1b-0000-7000-8000-000000000030',
      document_id: documentId,
      filename: 'scan.pdf',
      mime_type: 'application/pdf',
      size_bytes: 13,
      checksum: 'a'.repeat(64),
      storage: 'blob',
    };

    assert.equal(isValidUploadedFileResult(validPayload, documentId), true);
    assert.equal(isValidUploadedFileResult({}, documentId), false);
    assert.equal(isValidUploadedFileResult([], documentId), false);
    assert.equal(isValidUploadedFileResult(null, documentId), false);

    const malformedCases: Array<{ label: string; status: number; body: unknown }> = [
      { label: '201 empty object {}', status: 201, body: {} },
      { label: '201 array []', status: 201, body: [] },
      { label: '200 array []', status: 200, body: [] },
      { label: '200 valid payload (not 201 Created)', status: 200, body: validPayload },
      {
        label: 'missing filename',
        status: 201,
        body: { ...validPayload, filename: undefined },
      },
      {
        label: 'invalid storage kind',
        status: 201,
        body: { ...validPayload, storage: 'unknown_store' },
      },
      {
        label: 'negative size_bytes',
        status: 201,
        body: { ...validPayload, size_bytes: -1 },
      },
      {
        label: 'string size_bytes',
        status: 201,
        body: { ...validPayload, size_bytes: '13' },
      },
      {
        label: 'mismatched document_id',
        status: 201,
        body: {
          ...validPayload,
          document_id: '01950a1b-0000-7000-8000-000000000099',
        },
      },
      {
        label: 'empty checksum',
        status: 201,
        body: { ...validPayload, checksum: '' },
      },
    ];

    for (const testCase of malformedCases) {
      const badFetch = (async () =>
        new Response(JSON.stringify(testCase.body), {
          status: testCase.status,
          headers: { 'Content-Type': 'application/json' },
        })) as typeof fetch;

      await assert.rejects(
        uploadFileSingleShot({
          documentId,
          file,
          filename: 'scan.pdf',
          csrfToken: 'csrf-tok-123',
          fetchFn: badFetch,
        }),
        (err: unknown) => {
          assert.ok(
            err instanceof SingleShotUploadError,
            `case "${testCase.label}" must reject with SingleShotUploadError`,
          );
          assert.equal(err.status, testCase.status);
          assert.equal(
            err.ambiguous,
            true,
            `case "${testCase.label}" must be marked ambiguous`,
          );
          return true;
        },
      );
    }
  });

  it('tracks pause vs cancel abort reasons cleanly in UploadRunTracker', () => {
    const tracker = createUploadRunTracker();

    assert.deepEqual(tracker.abort('cancel'), {
      aborted: false,
      wasSingleShotInFlight: false,
    });

    // Pause aborts the signal and records reason='pause' while keeping run current until cancelled.
    const mpRun = tracker.start('multipart');
    assert.equal(mpRun.abortReason(), null);
    assert.deepEqual(tracker.abort('pause'), {
      aborted: true,
      wasSingleShotInFlight: false,
    });
    assert.equal(mpRun.signal.aborted, true);
    assert.equal(mpRun.abortReason(), 'pause');
    assert.equal(mpRun.isCurrent(), true);

    // Subsequent cancel invalidates runSeq so any late pause catch bails silently.
    assert.deepEqual(tracker.abort('cancel'), {
      aborted: false,
      wasSingleShotInFlight: false,
    });
    assert.equal(mpRun.isCurrent(), false);
    mpRun.finish();

    // Finished single-shot run does not report wasSingleShotInFlight on later cancel.
    const doneRun = tracker.start('single_shot');
    doneRun.finish();
    assert.deepEqual(tracker.abort('cancel'), {
      aborted: false,
      wasSingleShotInFlight: false,
    });
  });
});
