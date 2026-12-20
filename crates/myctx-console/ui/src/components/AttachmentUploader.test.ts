import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import {
  createAttachmentUploadController,
  type AttachmentUploadContext,
} from '../lib/attachmentUploadController.ts';
import {
  SINGLE_SHOT_CANCEL_WARNING,
  listStoredMultipartSessionsForDocument,
  type StorageLike,
} from '../lib/multipartUpload.ts';
import type { MultipartCompleteResponse, UploadCapabilities } from '../types.ts';

interface FlashEntry {
  kind: 'ok' | 'err';
  text: string;
}

interface Deferred<T> {
  promise: Promise<T>;
  resolve: (value: T) => void;
  reject: (err: unknown) => void;
}

function createDeferred<T>(): Deferred<T> {
  let resolve!: (value: T) => void;
  let reject!: (err: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function flushEventLoop(): Promise<void> {
  return new Promise((resolve) => setImmediate(resolve));
}

function createMemoryStorage(): {
  storage: StorageLike;
  store: Map<string, string>;
} {
  const store = new Map<string, string>();
  return {
    store,
    storage: {
      getItem: (key) => store.get(key) ?? null,
      setItem: (key, value) => {
        store.set(key, value);
      },
      removeItem: (key) => {
        store.delete(key);
      },
    },
  };
}

const SINGLE_SHOT_CAPS: UploadCapabilities = {
  multipart_enabled: false,
  single_shot_enabled: true,
  upload_cutoff_bytes: 5 * 1024 * 1024,
  max_blob_bytes: 50 * 1024 * 1024,
};

const MULTIPART_CAPS: UploadCapabilities = {
  multipart_enabled: true,
  single_shot_enabled: false,
  upload_cutoff_bytes: 16,
  max_blob_bytes: 50 * 1024 * 1024,
};

function mountController(opts: {
  context: AttachmentUploadContext;
  fetchFn: typeof fetch;
  storage?: StorageLike | null;
  onUploaded: (result: MultipartCompleteResponse) => Promise<void> | void;
  onFlash: (kind: 'ok' | 'err', text: string) => void;
}) {
  const ctrl = createAttachmentUploadController({
    getContext: () => opts.context,
    fetchFn: opts.fetchFn,
    storage: opts.storage ?? null,
    onUploaded: opts.onUploaded,
    onFlash: opts.onFlash,
  });
  ctrl.syncContext();
  return ctrl;
}

describe('AttachmentUploadController lifecycle regressions', () => {
  it('does not flash cancellation or abort when unmounted during a delayed post-success single-shot refresh', async () => {
    const documentId = '01950a1b-0000-7000-8000-000000000010';
    const flashes: FlashEntry[] = [];
    const uploadedResults: MultipartCompleteResponse[] = [];
    const onUploadedEntered = createDeferred<void>();
    const refreshGate = createDeferred<void>();
    let capturedSignal: AbortSignal | undefined;

    const completedPayload: MultipartCompleteResponse = {
      file_id: '01950a1b-0000-7000-8000-000000000099',
      document_id: documentId,
      filename: 'sample.pdf',
      mime_type: 'application/pdf',
      size_bytes: 12,
      checksum: 'a'.repeat(64),
      storage: 'blob',
    };

    const mockFetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
      capturedSignal = init?.signal ?? undefined;
      return new Response(JSON.stringify(completedPayload), {
        status: 201,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as typeof fetch;

    const uploader = mountController({
      context: { documentId, csrfToken: 'csrf-tok-123', uploads: SINGLE_SHOT_CAPS },
      fetchFn: mockFetch,
      onFlash: (kind, text) => flashes.push({ kind, text }),
      onUploaded: async (result) => {
        uploadedResults.push(result);
        onUploadedEntered.resolve();
        await refreshGate.promise;
      },
    });

    try {
      const file = new File(['%PDF-1.4\nend'], 'sample.pdf', {
        type: 'application/pdf',
      });
      uploader.selectFile(file);

      // Wait until the 201 response has completed and entered the delayed onUploaded refresh.
      await onUploadedEntered.promise;
      assert.equal(uploadedResults.length, 1);
      assert.deepEqual(flashes, [{ kind: 'ok', text: 'Attached sample.pdf.' }]);
      assert.equal(uploader.getState().phase, 'idle');

      // Unmount while the post-success attachment refresh is still pending.
      uploader.destroy();

      assert.equal(capturedSignal?.aborted, false);
      assert.deepEqual(flashes, [{ kind: 'ok', text: 'Attached sample.pdf.' }]);

      // Resolving the delayed refresh afterward must not emit errors or extra flashes.
      refreshGate.resolve();
      await flushEventLoop();
      assert.deepEqual(flashes, [{ kind: 'ok', text: 'Attached sample.pdf.' }]);
      assert.equal(uploader.getState().errorText, null);
    } finally {
      refreshGate.resolve();
      uploader.destroy();
    }
  });

  it('aborts and warns when unmounted while a single-shot upload is still in flight', async () => {
    const documentId = '01950a1b-0000-7000-8000-000000000011';
    const flashes: FlashEntry[] = [];
    const uploadedResults: MultipartCompleteResponse[] = [];
    const fetchStarted = createDeferred<void>();
    let observedAbort = false;

    const mockFetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
      const signal = init?.signal;
      assert.ok(signal, 'single-shot fetch must receive AbortSignal');
      fetchStarted.resolve();
      return await new Promise<Response>((_resolve, reject) => {
        signal.addEventListener(
          'abort',
          () => {
            observedAbort = true;
            reject(new DOMException('Aborted', 'AbortError'));
          },
          { once: true },
        );
      });
    }) as typeof fetch;

    const uploader = mountController({
      context: { documentId, csrfToken: 'csrf-tok-123', uploads: SINGLE_SHOT_CAPS },
      fetchFn: mockFetch,
      onFlash: (kind, text) => flashes.push({ kind, text }),
      onUploaded: (result) => {
        uploadedResults.push(result);
      },
    });

    try {
      const file = new File(['%PDF-1.4\nend'], 'inflight.pdf', {
        type: 'application/pdf',
      });
      uploader.selectFile(file);
      await fetchStarted.promise;

      uploader.destroy();
      await flushEventLoop();

      assert.equal(observedAbort, true);
      assert.equal(uploadedResults.length, 0);
      assert.deepEqual(flashes, [
        { kind: 'err', text: SINGLE_SHOT_CANCEL_WARNING },
      ]);
    } finally {
      uploader.destroy();
    }
  });

  it('ignores stale multipart part response parsed after unmount', async () => {
    const documentId = '01950a1b-0000-7000-8000-000000000012';
    const flashes: FlashEntry[] = [];
    const uploadedResults: MultipartCompleteResponse[] = [];
    const seenUrls: string[] = [];
    const partJsonStarted = createDeferred<void>();
    const partJsonGate = createDeferred<unknown>();

    const mockFetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      seenUrls.push(url);
      if (url.endsWith('/init')) {
        return new Response(
          JSON.stringify({
            upload_id: 'up-part-stale',
            part_size_bytes: 8,
            total_parts: 1,
          }),
          { status: 201, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/parts/1')) {
        return {
          ok: true,
          status: 200,
          headers: new Headers(),
          json: () => {
            partJsonStarted.resolve();
            return partJsonGate.promise;
          },
        } as unknown as Response;
      }
      throw new Error(`Unexpected request after unmount: ${url}`);
    }) as typeof fetch;

    const uploader = mountController({
      context: { documentId, csrfToken: 'csrf-tok-123', uploads: MULTIPART_CAPS },
      fetchFn: mockFetch,
      onFlash: (kind, text) => flashes.push({ kind, text }),
      onUploaded: (result) => {
        uploadedResults.push(result);
      },
    });

    try {
      const file = new File(['12345678'], 'chunk.bin', {
        type: 'application/octet-stream',
      });
      uploader.selectFile(file);
      await partJsonStarted.promise;

      assert.equal(seenUrls.length, 2);
      assert.ok(seenUrls[1]?.includes('/parts/1'));

      // Unmount while the part response JSON is still resolving.
      uploader.destroy();

      partJsonGate.resolve({
        next_part_number: 2,
        uploaded_bytes: 8,
      });
      await flushEventLoop();

      // Must ignore the stale part response and never call /complete or update state.
      assert.equal(seenUrls.length, 2);
      assert.equal(uploader.getState().uploadedBytes, 0);
      assert.equal(uploader.getState().nextPartNumber, 1);
      assert.equal(flashes.length, 0);
      assert.equal(uploadedResults.length, 0);
    } finally {
      partJsonGate.resolve(null);
      uploader.destroy();
    }
  });

  it('ignores stale multipart complete response parsed after unmount', async () => {
    const documentId = '01950a1b-0000-7000-8000-000000000013';
    const flashes: FlashEntry[] = [];
    const uploadedResults: MultipartCompleteResponse[] = [];
    const completeJsonStarted = createDeferred<void>();
    const completeJsonGate = createDeferred<unknown>();

    const mockFetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/init')) {
        return new Response(
          JSON.stringify({
            upload_id: 'up-complete-stale',
            part_size_bytes: 8,
            total_parts: 1,
          }),
          { status: 201, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/parts/1')) {
        return new Response(
          JSON.stringify({
            next_part_number: 2,
            uploaded_bytes: 8,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/complete')) {
        return {
          ok: true,
          status: 201,
          headers: new Headers(),
          json: () => {
            completeJsonStarted.resolve();
            return completeJsonGate.promise;
          },
        } as unknown as Response;
      }
      throw new Error(`Unexpected request: ${url}`);
    }) as typeof fetch;

    const uploader = mountController({
      context: { documentId, csrfToken: 'csrf-tok-123', uploads: MULTIPART_CAPS },
      fetchFn: mockFetch,
      onFlash: (kind, text) => flashes.push({ kind, text }),
      onUploaded: (result) => {
        uploadedResults.push(result);
      },
    });

    try {
      const file = new File(['12345678'], 'final.bin', {
        type: 'application/octet-stream',
      });
      uploader.selectFile(file);
      await completeJsonStarted.promise;

      assert.equal(uploader.getState().phase, 'completing');

      // Unmount while the /complete response JSON is still resolving.
      uploader.destroy();

      completeJsonGate.resolve({
        file_id: '01950a1b-0000-7000-8000-000000000088',
        document_id: documentId,
        filename: 'final.bin',
        mime_type: 'application/octet-stream',
        size_bytes: 8,
        checksum: 'b'.repeat(64),
        storage: 'blob',
      });
      await flushEventLoop();

      // Must ignore the stale completion response cleanly.
      assert.equal(flashes.length, 0);
      assert.equal(uploadedResults.length, 0);
    } finally {
      completeJsonGate.resolve(null);
      uploader.destroy();
    }
  });

  it('does not persist stale multipart session state when unmounted during /init response parsing', async () => {
    const documentId = '01950a1b-0000-7000-8000-000000000014';
    const flashes: FlashEntry[] = [];
    const uploadedResults: MultipartCompleteResponse[] = [];
    const seenUrls: string[] = [];
    const initJsonStarted = createDeferred<void>();
    const initJsonGate = createDeferred<unknown>();
    const { storage, store } = createMemoryStorage();

    const mockFetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      seenUrls.push(url);
      if (url.endsWith('/init')) {
        return {
          ok: true,
          status: 201,
          headers: new Headers(),
          json: () => {
            initJsonStarted.resolve();
            return initJsonGate.promise;
          },
        } as unknown as Response;
      }
      throw new Error(`Unexpected request after unmount during /init: ${url}`);
    }) as typeof fetch;

    const uploader = mountController({
      context: { documentId, csrfToken: 'csrf-tok-123', uploads: MULTIPART_CAPS },
      fetchFn: mockFetch,
      storage,
      onFlash: (kind, text) => flashes.push({ kind, text }),
      onUploaded: (result) => {
        uploadedResults.push(result);
      },
    });

    try {
      const file = new File(['12345678'], 'stale-init.bin', {
        type: 'application/octet-stream',
      });
      uploader.selectFile(file);
      await initJsonStarted.promise;

      assert.equal(seenUrls.length, 1);
      assert.ok(seenUrls[0]?.endsWith('/init'));

      // Unmount while the /init JSON response is still resolving.
      uploader.destroy();

      initJsonGate.resolve({
        upload_id: 'up-init-stale',
        part_size_bytes: 8,
        total_parts: 1,
      });
      await flushEventLoop();

      // Must NOT persist stale session to sessionStorage, refresh savedSessions, or start parts.
      assert.equal(store.size, 0);
      assert.equal(listStoredMultipartSessionsForDocument(documentId, storage).length, 0);
      assert.equal(uploader.getState().savedSessions.length, 0);
      assert.equal(seenUrls.length, 1);
      assert.equal(flashes.length, 0);
      assert.equal(uploadedResults.length, 0);
    } finally {
      initJsonGate.resolve(null);
      uploader.destroy();
    }
  });

  it('pausing during /init JSON parse exits cleanly in paused state without null upload_id error (N4)', async () => {
    const documentId = '01950a1b-0000-7000-8000-000000000015';
    const flashes: FlashEntry[] = [];
    const uploadedResults: MultipartCompleteResponse[] = [];
    const seenUrls: string[] = [];
    const initJsonStarted = createDeferred<void>();
    const { storage, store } = createMemoryStorage();

    const mockFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      seenUrls.push(url);
      if (url.endsWith('/init')) {
        const signal = init?.signal;
        assert.ok(signal, '/init fetch must receive AbortSignal');
        return {
          ok: true,
          status: 201,
          headers: new Headers(),
          json: () =>
            new Promise<unknown>((_resolve, reject) => {
              initJsonStarted.resolve();
              signal.addEventListener(
                'abort',
                () => {
                  reject(new DOMException('Aborted', 'AbortError'));
                },
                { once: true },
              );
            }),
        } as unknown as Response;
      }
      throw new Error(`Unexpected request after pause during /init: ${url}`);
    }) as typeof fetch;

    const uploader = mountController({
      context: { documentId, csrfToken: 'csrf-tok-123', uploads: MULTIPART_CAPS },
      fetchFn: mockFetch,
      storage,
      onFlash: (kind, text) => flashes.push({ kind, text }),
      onUploaded: (result) => {
        uploadedResults.push(result);
      },
    });

    try {
      const file = new File(['12345678'], 'pause-init.bin', {
        type: 'application/octet-stream',
      });
      uploader.selectFile(file);
      await initJsonStarted.promise;

      assert.equal(uploader.getState().phase, 'initializing');

      // Pause while /init response body JSON is still streaming/parsing.
      uploader.pause();
      await flushEventLoop();
      await flushEventLoop();

      const st = uploader.getState();
      assert.equal(st.phase, 'paused');
      assert.equal(st.errorText, null);
      assert.equal(seenUrls.length, 1);
      assert.equal(store.size, 0);
      assert.equal(flashes.length, 0);
      assert.equal(uploadedResults.length, 0);
    } finally {
      uploader.destroy();
    }
  });

  it('fails immediately without retrying on terminal 4xx errors during part upload and complete (N5)', async () => {
    const documentId = '01950a1b-0000-7000-8000-000000000016';

    const terminalPartCases: Array<{
      status: number;
      code: string;
      message: string;
    }> = [
      {
        status: 415,
        code: 'UNSUPPORTED_MEDIA_TYPE',
        message: 'Unsupported file type.',
      },
      {
        status: 400,
        code: 'INVALID_INPUT',
        message: 'Invalid part payload.',
      },
      {
        status: 403,
        code: 'FORBIDDEN',
        message: 'Write access revoked.',
      },
      {
        status: 404,
        code: 'NOT_FOUND',
        message: 'Upload session not found.',
      },
      {
        status: 409,
        code: 'UPLOAD_ABORTED',
        message: 'Upload session was aborted.',
      },
      {
        status: 413,
        code: 'PAYLOAD_TOO_LARGE',
        message: 'Part exceeds maximum allowed size.',
      },
      {
        status: 422,
        code: 'CHECKSUM_MISMATCH',
        message: 'Part checksum validation failed.',
      },
    ];

    for (const tc of terminalPartCases) {
      const { storage } = createMemoryStorage();
      let partAttempts = 0;

      const mockFetch = (async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.endsWith('/init')) {
          return new Response(
            JSON.stringify({
              upload_id: `up-term-${tc.status}`,
              part_size_bytes: 8,
              total_parts: 1,
            }),
            { status: 201, headers: { 'Content-Type': 'application/json' } },
          );
        }
        if (url.includes('/parts/1')) {
          partAttempts++;
          return new Response(
            JSON.stringify({
              error: { code: tc.code, message: tc.message },
            }),
            { status: tc.status, headers: { 'Content-Type': 'application/json' } },
          );
        }
        throw new Error(`Unexpected request for HTTP ${tc.status}: ${url}`);
      }) as typeof fetch;

      const uploader = mountController({
        context: { documentId, csrfToken: 'csrf-tok-123', uploads: MULTIPART_CAPS },
        fetchFn: mockFetch,
        storage,
        onFlash: () => {},
        onUploaded: () => {},
      });

      try {
        const file = new File(['12345678'], `fail-${tc.status}.bin`, {
          type: 'application/octet-stream',
        });
        uploader.selectFile(file);
        await flushEventLoop();
        await flushEventLoop();

        const st = uploader.getState();
        assert.equal(
          partAttempts,
          1,
          `HTTP ${tc.status} on part upload must fail after 1 attempt without retrying`,
        );
        assert.equal(
          st.phase,
          'error',
          `HTTP ${tc.status} must transition immediately to error phase`,
        );
        assert.equal(st.errorText, tc.message);
        assert.equal(st.activeSession, null);
        assert.equal(listStoredMultipartSessionsForDocument(documentId, storage).length, 0);
      } finally {
        uploader.destroy();
      }
    }

    // Terminal 4xx on /complete (e.g. 422) must also fail after 1 attempt without retrying.
    const { storage: completeStorage } = createMemoryStorage();
    let completeAttempts = 0;
    const complete422Fetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/init')) {
        return new Response(
          JSON.stringify({
            upload_id: 'up-complete-422',
            part_size_bytes: 8,
            total_parts: 1,
          }),
          { status: 201, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/parts/1')) {
        return new Response(
          JSON.stringify({
            next_part_number: 2,
            uploaded_bytes: 8,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/complete')) {
        completeAttempts++;
        return new Response(
          JSON.stringify({
            error: {
              code: 'INTEGRITY_ERROR',
              message: 'Uploaded object size mismatch.',
            },
          }),
          { status: 422, headers: { 'Content-Type': 'application/json' } },
        );
      }
      throw new Error(`Unexpected request: ${url}`);
    }) as typeof fetch;

    const completeUploader = mountController({
      context: { documentId, csrfToken: 'csrf-tok-123', uploads: MULTIPART_CAPS },
      fetchFn: complete422Fetch,
      storage: completeStorage,
      onFlash: () => {},
      onUploaded: () => {},
    });

    try {
      const file = new File(['12345678'], 'complete-422.bin', {
        type: 'application/octet-stream',
      });
      completeUploader.selectFile(file);
      await flushEventLoop();
      await flushEventLoop();

      assert.equal(completeAttempts, 1);
      assert.equal(completeUploader.getState().phase, 'error');
      assert.equal(
        completeUploader.getState().errorText,
        'Uploaded object size mismatch.',
      );
      assert.equal(completeUploader.getState().activeSession, null);
      assert.equal(
        listStoredMultipartSessionsForDocument(documentId, completeStorage).length,
        0,
      );
    } finally {
      completeUploader.destroy();
    }
  });

  it('retries 409 COMPLETION_IN_PROGRESS on complete, then pauses and keeps the session', async (t) => {
    const documentId = '01950a1b-0000-7000-8000-000000000017';
    const { storage } = createMemoryStorage();
    let completeAttempts = 0;
    // No jitter: with `Retry-After: 0` every backoff is 0 ms.
    t.mock.method(Math, 'random', () => 0);

    const mockFetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/init')) {
        return new Response(
          JSON.stringify({
            upload_id: 'up-complete-busy',
            part_size_bytes: 8,
            total_parts: 1,
          }),
          { status: 201, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/parts/1')) {
        return new Response(
          JSON.stringify({ next_part_number: 2, uploaded_bytes: 8 }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/complete')) {
        completeAttempts++;
        return new Response(
          JSON.stringify({
            code: 'COMPLETION_IN_PROGRESS',
            error: {
              code: 'COMPLETION_IN_PROGRESS',
              message: 'Upload completion is already in progress.',
            },
          }),
          {
            status: 409,
            headers: { 'Content-Type': 'application/json', 'Retry-After': '0' },
          },
        );
      }
      throw new Error(`Unexpected request: ${url}`);
    }) as typeof fetch;

    const uploader = mountController({
      context: { documentId, csrfToken: 'csrf-tok-123', uploads: MULTIPART_CAPS },
      fetchFn: mockFetch,
      storage,
      onFlash: () => {},
      onUploaded: () => {},
    });

    try {
      uploader.selectFile(
        new File(['12345678'], 'complete-busy.bin', {
          type: 'application/octet-stream',
        }),
      );
      for (let i = 0; i < 200 && uploader.getState().phase !== 'paused'; i++) {
        await new Promise((resolve) => setTimeout(resolve, 5));
      }

      const st = uploader.getState();
      assert.equal(st.phase, 'paused');
      assert.equal(completeAttempts, 6, 'first attempt plus five retries');
      assert.equal(st.errorText, 'Upload completion is already in progress.');
      assert.equal(st.activeSession?.upload_id, 'up-complete-busy');
      assert.ok(st.activeFile, 'Resume needs the selected file');
      assert.equal(listStoredMultipartSessionsForDocument(documentId, storage).length, 1);
    } finally {
      uploader.destroy();
    }
  });
});
