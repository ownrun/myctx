import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import {
  MULTIPART_STORAGE_KEY,
  calculateUploadProgress,
  classifyStatusFailure,
  computeRetryDelayMs,
  findStoredMultipartSession,
  isLeaseRetryCode,
  isRetryableHttpStatus,
  listStoredMultipartSessionsForItem,
  loadStoredMultipartSessions,
  parseMultipartErrorPayload,
  removeStoredMultipartSession,
  saveStoredMultipartSession,
  shouldUseChunkedMultipart,
  slicePartRange,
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
  it('saves, matches by item + file fingerprint, lists, and removes sessions', () => {
    const storage = memoryStorage();
    const s1: StoredMultipartSession = {
      upload_id: '01950a1b-0000-7000-8000-000000000001',
      item_id: 'item-a',
      filename: 'archive.tar',
      size: 40_000_000,
      lastModified: 1700000000000,
      part_size_bytes: 16_777_216,
      total_parts: 3,
    };
    const s2: StoredMultipartSession = {
      upload_id: '01950a1b-0000-7000-8000-000000000002',
      item_id: 'item-b',
      filename: 'archive.tar',
      size: 40_000_000,
      lastModified: 1700000000000,
      part_size_bytes: 16_777_216,
      total_parts: 3,
    };

    saveStoredMultipartSession(s1, storage);
    saveStoredMultipartSession(s2, storage);

    const foundA = findStoredMultipartSession(
      'item-a',
      { name: 'archive.tar', size: 40_000_000, lastModified: 1700000000000 },
      storage,
    );
    assert.deepEqual(foundA, s1);

    // Different lastModified must NOT match
    const mismatch = findStoredMultipartSession(
      'item-a',
      { name: 'archive.tar', size: 40_000_000, lastModified: 1700000000001 },
      storage,
    );
    assert.equal(mismatch, null);

    assert.deepEqual(listStoredMultipartSessionsForItem('item-b', storage), [s2]);

    removeStoredMultipartSession(s1.upload_id, storage);
    assert.equal(listStoredMultipartSessionsForItem('item-a', storage).length, 0);
    assert.equal(listStoredMultipartSessionsForItem('item-b', storage).length, 1);

    removeStoredMultipartSession(s2.upload_id, storage);
    assert.equal(storage.getItem(MULTIPART_STORAGE_KEY), null);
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
    assert.equal(isLeaseRetryCode(409, 'UPLOAD_ABORTED'), false);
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
