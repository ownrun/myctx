import {
  isFileStorageKind,
  type MultipartCompleteResponse,
  type MultipartInitResponse,
  type UploadCapabilities,
} from '../types.ts';

export const SINGLE_SHOT_CANCEL_WARNING =
  'Upload cancelled. Cancelling an in-flight upload may not roll back an already-committed server write; reload to verify.';

export type ActiveUploadKind = 'single_shot' | 'multipart';
export type UploadAbortReason = 'pause' | 'cancel';

export interface UploadRunHandle {
  readonly seq: number;
  readonly signal: AbortSignal;
  isCurrent(): boolean;
  abortReason(): UploadAbortReason | null;
  finish(): void;
}

export interface UploadAbortResult {
  aborted: boolean;
  wasSingleShotInFlight: boolean;
}

export interface UploadRunTracker {
  start(kind: ActiveUploadKind): UploadRunHandle;
  abort(reason: UploadAbortReason): UploadAbortResult;
  isCurrent(seq: number): boolean;
}

/**
 * Tracks the active upload run sequence, AbortController, and abort reason
 * (`'pause' | 'cancel'`) across start, pause, cancel, document switch, and
 * component teardown (`onDestroy`) so unmounting cancels in-flight single-shot
 * uploads and invalidates stale async callbacks without overlapping boolean flags.
 */
export function createUploadRunTracker(): UploadRunTracker {
  let runSeq = 0;
  let active: {
    ctrl: AbortController;
    kind: ActiveUploadKind;
    setReason: (reason: UploadAbortReason) => void;
  } | null = null;

  return {
    start(kind: ActiveUploadKind): UploadRunHandle {
      const seq = ++runSeq;
      if (active) {
        active.setReason('cancel');
        active.ctrl.abort();
      }
      const ctrl = new AbortController();
      let reason: UploadAbortReason | null = null;
      active = {
        ctrl,
        kind,
        setReason: (next) => {
          reason = next;
        },
      };
      return {
        seq,
        signal: ctrl.signal,
        isCurrent: () => seq === runSeq,
        abortReason: () => reason,
        finish: () => {
          if (active?.ctrl === ctrl) {
            active = null;
          }
        },
      };
    },
    abort(reason: UploadAbortReason): UploadAbortResult {
      const aborted = active !== null;
      const wasSingleShotInFlight =
        reason === 'cancel' && active !== null && active.kind === 'single_shot';
      if (reason === 'cancel') {
        runSeq++;
      }
      if (active) {
        active.setReason(reason);
        active.ctrl.abort();
        active = null;
      }
      return { aborted, wasSingleShotInFlight };
    },
    isCurrent(seq: number): boolean {
      return seq === runSeq;
    },
  };
}

export type JsonFetchResult<T> =
  | { ok: true; status: number; headers: Headers; data: T }
  | {
      ok: false;
      status: number;
      headers: Headers;
      error: ParsedMultipartError;
    };

export async function fetchJson<T>(
  input: RequestInfo | URL,
  init?: RequestInit,
  fetchImpl: typeof fetch = fetch,
): Promise<JsonFetchResult<T>> {
  const res = await fetchImpl(input, init);
  let data: unknown = null;
  try {
    data = await res.json();
  } catch (err) {
    if (
      (err instanceof DOMException && err.name === 'AbortError') ||
      init?.signal?.aborted
    ) {
      throw err instanceof DOMException && err.name === 'AbortError'
        ? err
        : new DOMException('Aborted', 'AbortError');
    }
    data = null;
  }
  if (!res.ok) {
    return {
      ok: false,
      status: res.status,
      headers: res.headers,
      error: parseMultipartErrorPayload(data, res.status),
    };
  }
  return {
    ok: true,
    status: res.status,
    headers: res.headers,
    data: data as T,
  };
}

export function isValidMultipartInitResponse(
  value: unknown,
): value is MultipartInitResponse {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const v = value as Record<string, unknown>;
  return (
    typeof v.upload_id === 'string' &&
    v.upload_id.trim().length > 0 &&
    typeof v.part_size_bytes === 'number' &&
    Number.isFinite(v.part_size_bytes) &&
    v.part_size_bytes > 0 &&
    typeof v.total_parts === 'number' &&
    Number.isInteger(v.total_parts) &&
    v.total_parts >= 1
  );
}

export function isValidUploadedFileResult(
  value: unknown,
  expectedDocumentId?: string,
): value is MultipartCompleteResponse {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const v = value as Record<string, unknown>;
  if (
    typeof v.file_id !== 'string' ||
    v.file_id.trim().length === 0 ||
    typeof v.document_id !== 'string' ||
    v.document_id.trim().length === 0 ||
    typeof v.filename !== 'string' ||
    v.filename.trim().length === 0 ||
    typeof v.mime_type !== 'string' ||
    v.mime_type.trim().length === 0 ||
    typeof v.size_bytes !== 'number' ||
    !Number.isInteger(v.size_bytes) ||
    v.size_bytes < 0 ||
    typeof v.checksum !== 'string' ||
    v.checksum.trim().length === 0 ||
    !isFileStorageKind(v.storage)
  ) {
    return false;
  }
  if (
    v.replaced_file_id !== undefined &&
    v.replaced_file_id !== null &&
    (typeof v.replaced_file_id !== 'string' ||
      v.replaced_file_id.trim().length === 0)
  ) {
    return false;
  }
  if (expectedDocumentId !== undefined && v.document_id !== expectedDocumentId) {
    return false;
  }
  return true;
}

export type AttachmentUploadMode = 'multipart' | 'single_shot' | 'none';

export function resolveAttachmentUploadMode(
  uploads: UploadCapabilities | null | undefined,
): AttachmentUploadMode {
  if (!uploads) return 'none';
  if (uploads.multipart_enabled) return 'multipart';
  if (uploads.single_shot_enabled) return 'single_shot';
  return 'none';
}

export function canShowAttachmentUploader(
  canUpload: boolean,
  canAccessVault: boolean,
  uploads: UploadCapabilities | null | undefined,
): boolean {
  return Boolean(
    canUpload &&
      canAccessVault &&
      resolveAttachmentUploadMode(uploads) !== 'none',
  );
}

export function buildSingleShotUploadUrl(
  documentId: string,
  replaceFileId?: string | null,
): string {
  const base = `/api/content/documents/${encodeURIComponent(documentId)}/files`;
  const trimmedReplace = replaceFileId?.trim();
  if (trimmedReplace) {
    return `${base}?replace_file_id=${encodeURIComponent(trimmedReplace)}`;
  }
  return base;
}

export function buildSingleShotFormData(
  file: Blob,
  filename?: string,
  options?: { description?: string; reason?: string },
): FormData {
  const form = new FormData();
  if (filename !== undefined) {
    form.append('file', file, filename);
  } else {
    form.append('file', file);
  }
  const description = options?.description?.trim();
  if (description) {
    form.append('description', description);
  }
  const reason = options?.reason?.trim();
  if (reason) {
    form.append('reason', reason);
  }
  return form;
}

export class SingleShotUploadError extends Error {
  readonly status: number | null;
  readonly code: string | null;
  readonly ambiguous: boolean;

  constructor(
    message: string,
    opts: { status: number | null; code: string | null; ambiguous: boolean },
  ) {
    super(message);
    this.name = 'SingleShotUploadError';
    this.status = opts.status;
    this.code = opts.code;
    this.ambiguous = opts.ambiguous;
  }
}

export interface SingleShotUploadOptions {
  /** null explicitly creates a personal document with this attachment. */
  documentId: string | null;
  file: Blob;
  filename: string;
  csrfToken: string;
  replaceFileId?: string | null;
  isSecret?: boolean;
  description?: string;
  reason?: string;
  signal?: AbortSignal;
  fetchFn?: typeof fetch;
}

/**
 * Perform a single non-idempotent upload.
 * Never auto-retries on network/5xx/timeout errors so ambiguous completions cannot
 * duplicate an already-committed server write.
 */
export async function uploadFileSingleShot(
  opts: SingleShotUploadOptions,
): Promise<MultipartCompleteResponse> {
  const fetchImpl = opts.fetchFn ?? fetch;
  if (opts.documentId === null && opts.replaceFileId) {
    throw new Error('A new document cannot replace an attachment.');
  }
  const baseUrl = opts.documentId === null
    ? '/api/content/files'
    : buildSingleShotUploadUrl(opts.documentId, opts.replaceFileId);
  const url = opts.isSecret ? baseUrl + (baseUrl.includes('?') ? '&' : '?') + 'is_secret=true' : baseUrl;
  const body = buildSingleShotFormData(opts.file, opts.filename, {
    description: opts.description,
    reason: opts.reason,
  });

  let res: JsonFetchResult<unknown>;
  try {
    res = await fetchJson<unknown>(
      url,
      {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'X-CSRF-Token': opts.csrfToken,
        },
        body,
        signal: opts.signal,
      },
      fetchImpl,
    );
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw err;
    }
    const msg =
      err instanceof Error && err.message
        ? err.message
        : 'Network error during upload.';
    throw new SingleShotUploadError(msg, {
      status: null,
      code: null,
      ambiguous: true,
    });
  }

  if (!res.ok) {
    throw new SingleShotUploadError(res.error.message, {
      status: res.status,
      code: res.error.code,
      ambiguous: res.status === 408 || res.status >= 500,
    });
  }
  if (res.status !== 201 || !isValidUploadedFileResult(res.data, opts.documentId ?? undefined)) {
    throw new SingleShotUploadError(
      'Unexpected malformed response from upload endpoint.',
      {
        status: res.status,
        code: null,
        ambiguous: true,
      },
    );
  }
  return res.data;
}

export const MULTIPART_STORAGE_KEY = 'myctx.multipart.uploads.v1';

export interface StoredMultipartSession {
  replaceFileId?: string;
  isSecret?: boolean;
  upload_id: string;
  document_id: string;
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
    (v.replaceFileId === undefined || typeof v.replaceFileId === 'string') &&
    (v.isSecret === undefined || typeof v.isSecret === 'boolean') &&
    typeof v.upload_id === 'string' &&
    v.upload_id.length > 0 &&
    typeof v.document_id === 'string' &&
    v.document_id.length > 0 &&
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
    // Upgrade private-preview upload state on reload. The HTTP contract
    // accepts only document_id, including when resuming an existing upload.
    let migrated = false;
    const sessions = parsed.map((entry: unknown) => {
      if (entry && typeof entry === 'object' && 'item_id' in entry && !('document_id' in entry)) {
        const { item_id, ...fields } = entry;
        migrated = true;
        return { ...fields, document_id: item_id };
      }
      return entry;
    }).filter(isValidStoredSession);
    if (migrated) writeStoredMultipartSessions(sessions, storage);
    return sessions;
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
        s.document_id === session.document_id &&
        s.replaceFileId === session.replaceFileId &&
        !!s.isSecret === !!session.isSecret &&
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
  documentId: string,
  file: { name: string; size: number; lastModified: number },
  storage: StorageLike | null = defaultStorage(),
  replaceFileId?: string | null,
  isSecret = false,
): StoredMultipartSession | null {
  const sessions = loadStoredMultipartSessions(storage);
  for (let i = sessions.length - 1; i >= 0; i--) {
    const s = sessions[i];
    if (!s) continue;
    if (
      s.document_id === documentId &&
      s.replaceFileId === (replaceFileId ?? undefined) &&
      !!s.isSecret === isSecret &&
      s.filename === file.name &&
      s.size === file.size &&
      s.lastModified === file.lastModified
    ) {
      return s;
    }
  }
  return null;
}

export function listStoredMultipartSessionsForDocument(
  documentId: string,
  storage: StorageLike | null = defaultStorage(),
): StoredMultipartSession[] {
  return loadStoredMultipartSessions(storage).filter((s) => s.document_id === documentId);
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
    (status === 409 &&
      (code === 'PART_IN_FLIGHT' ||
        code === 'LEASE_EXPIRED' ||
        // Completion claim is held: retry, then pause and keep the session.
        code === 'COMPLETION_IN_PROGRESS'))
  );
}

/**
 * Returns `true` for HTTP 4xx responses that are terminal for the upload request
 * (e.g., `400`, `401`, `403`, `404`, non-lease `409`, `410`, `413`, `415`, `422`)
 * and must fail immediately instead of entering transient retry backoff.
 */
export function isTerminalUploadHttpStatus(
  status: number,
  code: string | null,
): boolean {
  if (status < 400 || status >= 500) {
    return false;
  }
  if (isRetryableHttpStatus(status) || isLeaseRetryCode(status, code)) {
    return false;
  }
  if (status === 409 && code === 'PART_ALREADY_UPLOADED') {
    return false;
  }
  return true;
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
