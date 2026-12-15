import type { UploadCapabilities } from '../types.ts';

export const MULTIPART_STORAGE_KEY = 'lifecontext.multipart.uploads.v1';

export interface StoredMultipartSession {
  upload_id: string;
  item_id: string;
  filename: string;
  size: number;
  lastModified: number;
  part_size_bytes: number;
  total_parts: number;
}

export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

export interface ParsedMultipartError {
  message: string;
  code: string | null;
  nextPartNumber: number | null;
}

export interface UploadProgressSnapshot {
  percent: number;
  uploadedBytes: number;
  totalBytes: number;
  currentPart: number;
  totalParts: number;
}

function defaultStorage(): StorageLike | null {
  try {
    if (typeof window !== 'undefined' && window.sessionStorage) {
      return window.sessionStorage;
    }
  } catch {
    // Ignore storage access errors in restricted/private browser contexts.
  }
  return null;
}

function isValidStoredSession(value: unknown): value is StoredMultipartSession {
  if (!value || typeof value !== 'object') return false;
  const v = value as Record<string, unknown>;
  return (
    typeof v.upload_id === 'string' &&
    v.upload_id.length > 0 &&
    typeof v.item_id === 'string' &&
    v.item_id.length > 0 &&
    typeof v.filename === 'string' &&
    v.filename.length > 0 &&
    typeof v.size === 'number' &&
    Number.isFinite(v.size) &&
    v.size > 0 &&
    typeof v.lastModified === 'number' &&
    Number.isFinite(v.lastModified) &&
    typeof v.part_size_bytes === 'number' &&
    Number.isFinite(v.part_size_bytes) &&
    v.part_size_bytes > 0 &&
    typeof v.total_parts === 'number' &&
    Number.isInteger(v.total_parts) &&
    v.total_parts >= 1
  );
}

export function loadStoredMultipartSessions(
  storage: StorageLike | null = defaultStorage(),
): StoredMultipartSession[] {
  if (!storage) return [];
  try {
    const raw = storage.getItem(MULTIPART_STORAGE_KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(isValidStoredSession);
  } catch {
    return [];
  }
}

function writeStoredMultipartSessions(
  sessions: StoredMultipartSession[],
  storage: StorageLike | null = defaultStorage(),
): void {
  if (!storage) return;
  try {
    if (sessions.length === 0) {
      storage.removeItem(MULTIPART_STORAGE_KEY);
    } else {
      storage.setItem(MULTIPART_STORAGE_KEY, JSON.stringify(sessions.slice(-16)));
    }
  } catch {
    // Ignore quota or private-mode errors.
  }
}

export function saveStoredMultipartSession(
  session: StoredMultipartSession,
  storage: StorageLike | null = defaultStorage(),
): void {
  const existing = loadStoredMultipartSessions(storage).filter(
    (s) =>
      s.upload_id !== session.upload_id &&
      !(
        s.item_id === session.item_id &&
        s.filename === session.filename &&
        s.size === session.size &&
        s.lastModified === session.lastModified
      ),
  );
  existing.push(session);
  writeStoredMultipartSessions(existing, storage);
}

export function removeStoredMultipartSession(
  uploadId: string,
  storage: StorageLike | null = defaultStorage(),
): void {
  const next = loadStoredMultipartSessions(storage).filter(
    (s) => s.upload_id !== uploadId,
  );
  writeStoredMultipartSessions(next, storage);
}

export function findStoredMultipartSession(
  itemId: string,
  file: { name: string; size: number; lastModified: number },
  storage: StorageLike | null = defaultStorage(),
): StoredMultipartSession | null {
  const sessions = loadStoredMultipartSessions(storage);
  for (let i = sessions.length - 1; i >= 0; i--) {
    const s = sessions[i];
    if (!s) continue;
    if (
      s.item_id === itemId &&
      s.filename === file.name &&
      s.size === file.size &&
      s.lastModified === file.lastModified
    ) {
      return s;
    }
  }
  return null;
}

export function listStoredMultipartSessionsForItem(
  itemId: string,
  storage: StorageLike | null = defaultStorage(),
): StoredMultipartSession[] {
  return loadStoredMultipartSessions(storage).filter((s) => s.item_id === itemId);
}

export function shouldUseChunkedMultipart(
  uploads: UploadCapabilities | null | undefined,
  fileSize: number,
): boolean {
  return Boolean(
    uploads &&
      uploads.multipart_enabled &&
      Number.isFinite(fileSize) &&
      fileSize > uploads.upload_cutoff_bytes,
  );
}

export function isRetryableHttpStatus(status: number): boolean {
  return (
    status === 408 ||
    status === 429 ||
    status === 502 ||
    status === 503 ||
    status === 504
  );
}

/**
 * Decide whether a non-OK `GET .../status` response means the stored `sessionStorage`
 * upload session is permanently gone (`404`/`410` -> discard and allow fresh init) or
 * transiently unreachable (`503`/`429`/`5xx`/`408` -> retain session and pause so we
 * never orphan an open session into `TOO_MANY_OPEN_UPLOADS`).
 */
export function classifyStatusFailure(status: number): 'discard' | 'pause' {
  return status === 404 || status === 410 ? 'discard' : 'pause';
}

export function isLeaseRetryCode(status: number, code: string | null): boolean {
  return (
    status === 408 ||
    (status === 409 && (code === 'PART_IN_FLIGHT' || code === 'LEASE_EXPIRED'))
  );
}

export function computeRetryDelayMs(
  attempt: number,
  retryAfterHeader: string | null,
  randomFn: () => number = Math.random,
): number {
  const jitter = Math.floor(Math.max(0, Math.min(1, randomFn())) * 500);
  if (retryAfterHeader) {
    const parsedSecs = Number.parseFloat(retryAfterHeader.trim());
    if (Number.isFinite(parsedSecs) && parsedSecs >= 0) {
      const clampedMs = Math.min(Math.round(parsedSecs * 1000), 30_000);
      return clampedMs + jitter;
    }
  }
  const expMs = Math.min(1000 * Math.pow(2, Math.max(0, attempt)), 16_000);
  return expMs + jitter;
}

export function parseMultipartErrorPayload(
  data: unknown,
  status: number,
): ParsedMultipartError {
  let message = `Upload request failed (${status}).`;
  let code: string | null = null;
  let nextPartNumber: number | null = null;

  if (data && typeof data === 'object') {
    const obj = data as Record<string, unknown>;
    if (typeof obj.code === 'string' && obj.code.length > 0) {
      code = obj.code;
    }
    if (
      typeof obj.next_part_number === 'number' &&
      Number.isInteger(obj.next_part_number) &&
      obj.next_part_number >= 1
    ) {
      nextPartNumber = obj.next_part_number;
    }
    if (obj.error && typeof obj.error === 'object') {
      const errObj = obj.error as Record<string, unknown>;
      if (typeof errObj.message === 'string' && errObj.message.length > 0) {
        message = errObj.message;
      }
      if (!code && typeof errObj.code === 'string' && errObj.code.length > 0) {
        code = errObj.code;
      }
      if (
        nextPartNumber === null &&
        errObj.details &&
        typeof errObj.details === 'object'
      ) {
        const det = errObj.details as Record<string, unknown>;
        if (
          typeof det.next_part_number === 'number' &&
          Number.isInteger(det.next_part_number) &&
          det.next_part_number >= 1
        ) {
          nextPartNumber = det.next_part_number;
        }
      }
    }
  }

  return { message, code, nextPartNumber };
}

export function slicePartRange(
  totalSize: number,
  partNumber: number,
  partSizeBytes: number,
): { start: number; end: number } {
  const start = (partNumber - 1) * partSizeBytes;
  const end = Math.min(start + partSizeBytes, totalSize);
  return { start, end };
}

export function calculateUploadProgress(
  uploadedBytes: number,
  totalBytes: number,
  nextPartNumber: number,
  totalParts: number,
): UploadProgressSnapshot {
  const safeTotal = Math.max(1, totalBytes);
  const clampedUploaded = Math.max(0, Math.min(uploadedBytes, safeTotal));
  const percent = Math.min(100, Math.round((clampedUploaded / safeTotal) * 100));
  const safeTotalParts = Math.max(1, totalParts);
  const currentPart = Math.min(Math.max(1, nextPartNumber), safeTotalParts);
  return {
    percent,
    uploadedBytes: clampedUploaded,
    totalBytes: safeTotal,
    currentPart,
    totalParts: safeTotalParts,
  };
}
