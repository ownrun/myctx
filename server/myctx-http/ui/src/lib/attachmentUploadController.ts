import {
  SINGLE_SHOT_CANCEL_WARNING,
  SingleShotUploadError,
  classifyStatusFailure,
  computeRetryDelayMs,
  createUploadRunTracker,
  fetchJson,
  findStoredMultipartSession,
  isLeaseRetryCode,
  isRetryableHttpStatus,
  isTerminalUploadHttpStatus,
  isValidMultipartInitResponse,
  listStoredMultipartSessionsForDocument,
  removeStoredMultipartSession,
  resolveAttachmentUploadMode,
  saveStoredMultipartSession,
  shouldUseChunkedMultipart,
  slicePartRange,
  uploadFileSingleShot,
  type JsonFetchResult,
  type StorageLike,
  type StoredMultipartSession,
  type UploadRunHandle,
} from './multipartUpload.ts';
import {
  formatBytes,
  type MultipartCompleteResponse,
  type MultipartInitResponse,
  type MultipartPartResponse,
  type MultipartStatusResponse,
  type UploadCapabilities,
} from '../types.ts';

export type UploadPhase =
  | 'idle'
  | 'initializing'
  | 'uploading'
  | 'completing'
  | 'paused'
  | 'error';

export interface AttachmentUploadState {
  phase: UploadPhase;
  activeFile: File | null;
  activeSession: StoredMultipartSession | null;
  uploadedBytes: number;
  nextPartNumber: number;
  statusNote: string | null;
  errorText: string | null;
  savedSessions: StoredMultipartSession[];
}

export interface AttachmentUploadContext {
  documentId: string;
  csrfToken: string;
  uploads: UploadCapabilities;
  replaceFileId?: string | null;
  isSecret?: boolean;
}

export interface AttachmentUploadControllerOptions {
  getContext: () => AttachmentUploadContext;
  onStateChange?: (state: AttachmentUploadState) => void;
  onUploaded: (result: MultipartCompleteResponse) => Promise<void> | void;
  onFlash: (kind: 'ok' | 'err', text: string) => void;
  fetchFn?: typeof fetch;
  storage?: StorageLike | null;
}

export interface AttachmentUploadController {
  getState(): AttachmentUploadState;
  syncContext(): void;
  selectFile(file: File | null): void;
  pause(): void;
  resume(): void;
  cancel(): Promise<void>;
  dismissSavedSession(uploadId: string): void;
  destroy(): void;
}

const MAX_PART_RETRIES = 5;

export function createInitialUploadState(): AttachmentUploadState {
  return {
    phase: 'idle',
    activeFile: null,
    activeSession: null,
    uploadedBytes: 0,
    nextPartNumber: 1,
    statusNote: null,
    errorText: null,
    savedSessions: [],
  };
}

function multipartBase(targetDocumentId: string): string {
  return `/api/content/documents/${encodeURIComponent(targetDocumentId)}/files/multipart`;
}

function sleepWithAbort(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) {
      reject(new DOMException('Aborted', 'AbortError'));
      return;
    }
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new DOMException('Aborted', 'AbortError'));
    };
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

function isAbortError(err: unknown): boolean {
  return err instanceof DOMException && err.name === 'AbortError';
}

export function createAttachmentUploadController(
  opts: AttachmentUploadControllerOptions,
): AttachmentUploadController {
  let state: AttachmentUploadState = createInitialUploadState();
  let lastDocumentId = '';
  const runTracker = createUploadRunTracker();

  const getFetch = (): typeof fetch => opts.fetchFn ?? fetch;

  const listSessions = (documentId: string): StoredMultipartSession[] =>
    opts.storage !== undefined
      ? listStoredMultipartSessionsForDocument(documentId, opts.storage)
      : listStoredMultipartSessionsForDocument(documentId);

  const saveSession = (session: StoredMultipartSession): void => {
    if (opts.storage !== undefined) {
      saveStoredMultipartSession(session, opts.storage);
    } else {
      saveStoredMultipartSession(session);
    }
  };

  const removeSession = (uploadId: string): void => {
    if (opts.storage !== undefined) {
      removeStoredMultipartSession(uploadId, opts.storage);
    } else {
      removeStoredMultipartSession(uploadId);
    }
  };

  function setState(patch: Partial<AttachmentUploadState>): void {
    state = { ...state, ...patch };
    opts.onStateChange?.(state);
  }

  function isBusy(): boolean {
    return (
      state.phase === 'initializing' ||
      state.phase === 'uploading' ||
      state.phase === 'completing'
    );
  }

  function refreshSavedSessions(): void {
    const ctx = opts.getContext();
    const mode = resolveAttachmentUploadMode(ctx.uploads);
    setState({
      savedSessions: mode === 'multipart' ? listSessions(ctx.documentId) : [],
    });
  }

  function resetIdle(extra?: Partial<AttachmentUploadState>): void {
    setState({
      phase: 'idle',
      activeFile: null,
      activeSession: null,
      uploadedBytes: 0,
      nextPartNumber: 1,
      statusNote: null,
      errorText: null,
      ...extra,
    });
  }

  function enterPaused(note: string, errorText?: string | null): void {
    const patch: Partial<AttachmentUploadState> = {
      phase: 'paused',
      statusNote: note,
    };
    if (errorText !== undefined) {
      patch.errorText = errorText;
    }
    setState(patch);
  }

  function syncContext(): void {
    const ctx = opts.getContext();
    const mode = resolveAttachmentUploadMode(ctx.uploads);
    if (ctx.documentId !== lastDocumentId) {
      lastDocumentId = ctx.documentId;
      // Abort any in-flight request for the previous document while keeping its sessionStorage entry.
      const { wasSingleShotInFlight } = runTracker.abort('cancel');
      resetIdle({
        savedSessions: mode === 'multipart' ? listSessions(ctx.documentId) : [],
      });
      if (wasSingleShotInFlight) {
        opts.onFlash('err', SINGLE_SHOT_CANCEL_WARNING);
      }
    } else if (mode !== 'multipart' && state.savedSessions.length > 0) {
      setState({ savedSessions: [] });
    }
  }

  function fetchStatus(
    targetDocumentId: string,
    uploadId: string,
    signal: AbortSignal,
  ) {
    return fetchJson<MultipartStatusResponse>(
      `${multipartBase(targetDocumentId)}/${encodeURIComponent(uploadId)}/status`,
      {
        method: 'GET',
        credentials: 'same-origin',
        signal,
      },
      getFetch(),
    );
  }

  async function pollStatusUntilIdle(
    targetDocumentId: string,
    uploadId: string,
    run: UploadRunHandle,
  ): Promise<MultipartStatusResponse | null> {
    for (let poll = 0; poll < 6; poll++) {
      if (!run.isCurrent() || run.abortReason() !== null) return null;
      try {
        const res = await fetchStatus(targetDocumentId, uploadId, run.signal);
        if (!run.isCurrent() || run.abortReason() !== null) return null;
        if (!res.ok) return null;
        if (res.data.in_flight_part === null) {
          return res.data;
        }
        setState({
          statusNote: 'Waiting for previous part attempt to finish...',
        });
        await sleepWithAbort(computeRetryDelayMs(poll, null), run.signal);
      } catch {
        return null;
      }
    }
    return null;
  }

  async function waitRetryDelay(
    ms: number,
    run: UploadRunHandle,
    pauseNote: string,
  ): Promise<boolean> {
    try {
      await sleepWithAbort(ms, run.signal);
      if (!run.isCurrent()) return false;
      if (run.abortReason() === 'pause') {
        enterPaused(pauseNote);
        return false;
      }
      return true;
    } catch (err) {
      if (isAbortError(err)) {
        if (run.abortReason() === 'pause' && run.isCurrent()) {
          enterPaused(pauseNote);
        }
        return false;
      }
      throw err;
    }
  }

  async function initSession(
    targetDocumentId: string,
    file: File,
    csrfToken: string,
    replaceFileId: string | null | undefined,
    isSecret: boolean,
    run: UploadRunHandle,
  ): Promise<StoredMultipartSession | null> {
    const res = await fetchJson<MultipartInitResponse>(
      `${multipartBase(targetDocumentId)}/init`,
      {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/json',
          'X-CSRF-Token': csrfToken,
        },
        body: JSON.stringify({
          filename: file.name,
          total_size_bytes: file.size,
          mime_type: file.type || undefined,
          replace_file_id: replaceFileId || undefined,
          is_secret: isSecret || undefined,
        }),
        signal: run.signal,
      },
      getFetch(),
    );
    if (!run.isCurrent()) return null;
    if (!res.ok) {
      if (run.abortReason() === 'pause') return null;
      throw new Error(res.error.message);
    }
    if (!isValidMultipartInitResponse(res.data)) {
      if (run.abortReason() === 'pause') return null;
      throw new Error(
        'Unexpected malformed response from upload initialization endpoint.',
      );
    }
    const stored: StoredMultipartSession = {
      isSecret,
      replaceFileId: replaceFileId ?? undefined,
      upload_id: res.data.upload_id,
      document_id: targetDocumentId,
      filename: file.name,
      size: file.size,
      lastModified: file.lastModified,
      part_size_bytes: res.data.part_size_bytes,
      total_parts: res.data.total_parts,
    };
    if (!run.isCurrent()) return null;
    saveSession(stored);
    refreshSavedSessions();
    return stored;
  }

  async function startSingleShotUpload(file: File): Promise<void> {
    const ctx = opts.getContext();
    const targetDocumentId = ctx.documentId;
    const run = runTracker.start('single_shot');

    setState({
      activeSession: null,
      errorText: null,
      phase: 'uploading',
      statusNote:
        'Uploading file... Cancelling an in-flight upload may not roll back an already-committed server write.',
    });

    try {
      const completed = await uploadFileSingleShot({
        documentId: targetDocumentId,
        file,
        filename: file.name,
        csrfToken: ctx.csrfToken,
        replaceFileId: ctx.replaceFileId,
        isSecret: ctx.isSecret,
        signal: run.signal,
        fetchFn: getFetch(),
      });
      if (!run.isCurrent()) return;
      run.finish();
      resetIdle();
      opts.onFlash('ok', `Attached ${completed.filename}.`);
      await opts.onUploaded(completed);
    } catch (err) {
      if (isAbortError(err) || !run.isCurrent()) return;
      setState({
        errorText: err instanceof Error ? err.message : 'Upload failed.',
        phase: 'error',
        statusNote:
          err instanceof SingleShotUploadError && err.ambiguous
            ? 'Upload completion could not be confirmed. Reload attachments before retrying to avoid duplicates.'
            : null,
      });
    } finally {
      run.finish();
    }
  }

  async function startOrResumeUpload(
    file: File,
    isManualResume: boolean,
  ): Promise<void> {
    const ctx = opts.getContext();
    const targetDocumentId = ctx.documentId;
    const run = runTracker.start('multipart');

    setState({ errorText: null, phase: 'initializing' });

    try {
      const isChunked = shouldUseChunkedMultipart(ctx.uploads, file.size);
      let session =
        (isManualResume ? state.activeSession : null) ??
        findStoredMultipartSession(targetDocumentId, file, opts.storage, ctx.replaceFileId, !!ctx.isSecret);
      // A matching filename and size cannot identify the attachment being replaced.
      if (session && (!!session.isSecret !== !!ctx.isSecret ||
          session.replaceFileId !== (ctx.replaceFileId ?? undefined))) session = null;

      if (session) {
        setState({ statusNote: 'Checking previous upload progress...' });
        let statusRes;
        try {
          statusRes = await fetchStatus(
            targetDocumentId,
            session.upload_id,
            run.signal,
          );
        } catch (err) {
          if (isAbortError(err) || !run.isCurrent()) return;
          // Retain stored session on transient network failure so we never leak open sessions.
          setState({ activeSession: session });
          enterPaused(
            'Unable to verify upload status. Click Resume to retry.',
            err instanceof Error
              ? err.message
              : 'Network error checking upload status.',
          );
          return;
        }
        if (!run.isCurrent()) return;

        if (statusRes.ok) {
          const st = statusRes.data;
          if (st.status === 'published') {
            run.finish();
            removeSession(session.upload_id);
            refreshSavedSessions();
            resetIdle();
            opts.onFlash('ok', `Uploaded ${file.name}.`);
            await opts.onUploaded({
              file_id: st.file_id,
              replaced_file_id: session.replaceFileId,
              document_id: targetDocumentId,
              filename: st.filename,
              mime_type: st.resolved_mime_type ?? 'application/octet-stream',
              size_bytes: st.total_size_bytes,
              checksum: st.computed_sha256 ?? '',
              storage: 'blob',
            });
            return;
          }
          if (
            st.status === 'open' ||
            st.status === 'completing' ||
            st.status === 'object_committed'
          ) {
            session = {
              ...session,
              part_size_bytes: st.part_size_bytes,
              total_parts: st.total_parts,
            };
            saveSession(session);
            setState({
              activeSession: session,
              nextPartNumber: st.next_part_number,
              uploadedBytes: st.uploaded_bytes,
              statusNote:
                st.next_part_number > 1
                  ? `Resuming from part ${Math.min(st.next_part_number, st.total_parts)} / ${st.total_parts}`
                  : null,
            });
          } else {
            removeSession(session.upload_id);
            refreshSavedSessions();
            session = null;
          }
        } else if (classifyStatusFailure(statusRes.status) === 'discard') {
          // Confirmed 404/410 session gone on server -> discard stale session and initialize fresh.
          removeSession(session.upload_id);
          refreshSavedSessions();
          session = null;
        } else {
          // Transient 503/429/5xx/408 -> retain stored session and pause (never orphan open sessions).
          setState({ activeSession: session });
          enterPaused(
            'Server temporarily busy checking upload status. Click Resume to retry.',
            statusRes.error.message,
          );
          return;
        }
      }

      if (!session) {
        setState({
          statusNote: isChunked
            ? 'Initializing resumable multipart upload...'
            : 'Starting encrypted upload...',
        });
        session = await initSession(
          targetDocumentId,
          file,
          ctx.csrfToken,
          ctx.replaceFileId,
          !!ctx.isSecret,
          run,
        );
        if (!run.isCurrent()) return;
        if (!session) {
          if (run.abortReason() === 'pause') {
            enterPaused('Upload paused. Click Resume to continue.');
          }
          return;
        }
        setState({
          activeSession: session,
          nextPartNumber: 1,
          uploadedBytes: 0,
        });
      }

      if (run.abortReason() === 'pause') {
        enterPaused('Upload paused. Click Resume to continue.');
        return;
      }

      setState({ phase: 'uploading', statusNote: null });

      while (state.nextPartNumber <= session.total_parts) {
        if (!run.isCurrent()) return;
        if (run.abortReason() === 'pause') {
          enterPaused('Upload paused. Click Resume to continue.');
          return;
        }

        const partNum = state.nextPartNumber;
        const { start, end } = slicePartRange(
          file.size,
          partNum,
          session.part_size_bytes,
        );
        const chunk = file.slice(start, end);

        let partUploaded = false;
        let attempt = 0;

        while (!partUploaded) {
          if (!run.isCurrent()) return;
          if (run.abortReason() === 'pause') {
            enterPaused('Upload paused. Click Resume to continue.');
            return;
          }

          let res: JsonFetchResult<MultipartPartResponse>;
          try {
            res = await fetchJson<MultipartPartResponse>(
              `${multipartBase(targetDocumentId)}/${encodeURIComponent(session.upload_id)}/parts/${partNum}`,
              {
                method: 'PUT',
                credentials: 'same-origin',
                headers: {
                  'Content-Type': 'application/octet-stream',
                  'X-CSRF-Token': ctx.csrfToken,
                },
                body: chunk,
                signal: run.signal,
              },
              getFetch(),
            );
          } catch (err) {
            if (isAbortError(err)) {
              if (run.abortReason() === 'pause' && run.isCurrent()) {
                enterPaused('Upload paused. Click Resume to continue.');
              }
              return;
            }
            if (!run.isCurrent()) return;
            if (attempt < MAX_PART_RETRIES) {
              const delayMs = computeRetryDelayMs(attempt, null);
              attempt++;
              setState({
                statusNote: `Network error on part ${partNum} / ${session.total_parts}; retrying in ${Math.ceil(delayMs / 1000)}s (attempt ${attempt}/${MAX_PART_RETRIES})...`,
              });
              if (
                !(await waitRetryDelay(
                  delayMs,
                  run,
                  'Upload paused. Click Resume to continue.',
                ))
              ) {
                return;
              }
              continue;
            }
            enterPaused(
              'Paused after network failure. Click Resume to continue.',
              err instanceof Error
                ? err.message
                : 'Network error during upload.',
            );
            return;
          }

          if (!run.isCurrent()) return;
          if (run.abortReason() === 'pause') {
            enterPaused('Upload paused. Click Resume to continue.');
            return;
          }

          if (res.ok) {
            if (
              !res.data ||
              typeof res.data !== 'object' ||
              typeof res.data.next_part_number !== 'number' ||
              typeof res.data.uploaded_bytes !== 'number'
            ) {
              throw new Error(
                'Unexpected malformed response from part upload endpoint.',
              );
            }
            setState({
              nextPartNumber: res.data.next_part_number,
              uploadedBytes: res.data.uploaded_bytes,
              statusNote: null,
            });
            partUploaded = true;
            break;
          }

          const parsed = res.error;
          if (
            res.status === 409 &&
            parsed.code === 'PART_ALREADY_UPLOADED' &&
            parsed.nextPartNumber !== null
          ) {
            setState({
              nextPartNumber: parsed.nextPartNumber,
              uploadedBytes: Math.min(
                (parsed.nextPartNumber - 1) * session.part_size_bytes,
                file.size,
              ),
            });
            partUploaded = true;
            break;
          }

          const leaseRetry = isLeaseRetryCode(res.status, parsed.code);
          const retryable = isRetryableHttpStatus(res.status) || leaseRetry;

          if (retryable && attempt < MAX_PART_RETRIES) {
            const delayMs = computeRetryDelayMs(
              attempt,
              res.headers.get('Retry-After'),
            );
            attempt++;
            setState({
              statusNote: `Transient error on part ${partNum} / ${session.total_parts}; retrying in ${Math.ceil(delayMs / 1000)}s (attempt ${attempt}/${MAX_PART_RETRIES})...`,
            });
            if (
              !(await waitRetryDelay(
                delayMs,
                run,
                'Upload paused. Click Resume to continue.',
              ))
            ) {
              return;
            }
            if (leaseRetry) {
              const synced = await pollStatusUntilIdle(
                targetDocumentId,
                session.upload_id,
                run,
              );
              if (!run.isCurrent()) return;
              if (run.abortReason() === 'pause') {
                enterPaused('Upload paused. Click Resume to continue.');
                return;
              }
              if (synced && synced.next_part_number > partNum) {
                setState({
                  nextPartNumber: synced.next_part_number,
                  uploadedBytes: synced.uploaded_bytes,
                });
                partUploaded = true;
                break;
              }
            }
            continue;
          }

          if (
            isTerminalUploadHttpStatus(res.status, parsed.code) ||
            parsed.code === 'GENERATION_REVOKED' ||
            parsed.code === 'UPLOAD_ABORTED'
          ) {
            if (res.status !== 401) {
              removeSession(session.upload_id);
              refreshSavedSessions();
              setState({ activeSession: null });
            }
            throw new Error(parsed.message);
          }

          // Keep session resumable on transient/exhausted failures.
          enterPaused(
            'Paused after error. Click Resume to retry.',
            parsed.message,
          );
          return;
        }
      }

      // Finalize multipart upload with automatic retry on 503/network error.
      setState({
        phase: 'completing',
        statusNote: 'Finalizing encrypted attachment...',
      });

      let completeAttempt = 0;
      while (true) {
        if (!run.isCurrent()) return;
        if (run.abortReason() === 'pause') {
          enterPaused('Upload paused. Click Resume to finish.');
          return;
        }

        let res: JsonFetchResult<MultipartCompleteResponse>;
        try {
          res = await fetchJson<MultipartCompleteResponse>(
            `${multipartBase(targetDocumentId)}/${encodeURIComponent(session.upload_id)}/complete`,
            {
              method: 'POST',
              credentials: 'same-origin',
              headers: {
                'Content-Type': 'application/json',
                'X-CSRF-Token': ctx.csrfToken,
              },
              body: '{}',
              signal: run.signal,
            },
            getFetch(),
          );
        } catch (err) {
          if (isAbortError(err)) {
            if (run.abortReason() === 'pause' && run.isCurrent()) {
              enterPaused('Upload paused. Click Resume to finish.');
            }
            return;
          }
          if (!run.isCurrent()) return;
          if (completeAttempt < MAX_PART_RETRIES) {
            const delayMs = computeRetryDelayMs(completeAttempt, null);
            completeAttempt++;
            setState({
              statusNote: `Network error while finalizing; retrying in ${Math.ceil(delayMs / 1000)}s...`,
            });
            if (
              !(await waitRetryDelay(
                delayMs,
                run,
                'Upload paused. Click Resume to finish.',
              ))
            ) {
              return;
            }
            continue;
          }
          enterPaused(
            'Finalization paused. Click Resume to retry.',
            err instanceof Error
              ? err.message
              : 'Network error while finalizing upload.',
          );
          return;
        }

        if (!run.isCurrent()) return;
        if (run.abortReason() === 'pause') {
          enterPaused('Upload paused. Click Resume to finish.');
          return;
        }
        if (res.ok) {
          const completed = res.data;
          run.finish();
          removeSession(session.upload_id);
          refreshSavedSessions();
          resetIdle();
          opts.onFlash('ok', `Attached ${completed.filename}.`);
          await opts.onUploaded(completed);
          return;
        }

        const completeRetryable =
          isRetryableHttpStatus(res.status) ||
          isLeaseRetryCode(res.status, res.error.code);
        if (completeRetryable && completeAttempt < MAX_PART_RETRIES) {
          const delayMs = computeRetryDelayMs(
            completeAttempt,
            res.headers.get('Retry-After'),
          );
          completeAttempt++;
          setState({
            statusNote: `Finalizing temporarily busy; retrying in ${Math.ceil(delayMs / 1000)}s...`,
          });
          if (
            !(await waitRetryDelay(
              delayMs,
              run,
              'Upload paused. Click Resume to finish.',
            ))
          ) {
            return;
          }
          continue;
        }

        if (
          isTerminalUploadHttpStatus(res.status, res.error.code) ||
          res.error.code === 'GENERATION_REVOKED' ||
          res.error.code === 'UPLOAD_ABORTED'
        ) {
          if (res.status !== 401) {
            removeSession(session.upload_id);
            refreshSavedSessions();
            setState({ activeSession: null });
          }
          throw new Error(res.error.message);
        }

        enterPaused(
          'Finalization interrupted. Click Resume to retry completion.',
          res.error.message,
        );
        return;
      }
    } catch (err) {
      if (isAbortError(err) || !run.isCurrent()) return;
      setState({
        errorText: err instanceof Error ? err.message : 'Upload failed.',
        phase: 'error',
        statusNote: null,
      });
    } finally {
      run.finish();
    }
  }

  function selectFile(file: File | null): void {
    if (!file) return;
    const ctx = opts.getContext();
    const mode = resolveAttachmentUploadMode(ctx.uploads);

    setState({ errorText: null, statusNote: null });

    if (file.size <= 0) {
      setState({ errorText: 'Cannot upload an empty file.', phase: 'error' });
      return;
    }
    if (file.size > ctx.uploads.max_blob_bytes) {
      setState({
        errorText: `File exceeds maximum allowed size of ${formatBytes(ctx.uploads.max_blob_bytes)}.`,
        phase: 'error',
      });
      return;
    }

    setState({ activeFile: file });
    if (mode === 'single_shot') {
      void startSingleShotUpload(file);
    } else if (mode === 'multipart') {
      void startOrResumeUpload(file, false);
    } else {
      setState({
        errorText: 'Attachment uploads are currently disabled.',
        phase: 'error',
      });
    }
  }

  function pause(): void {
    if (!isBusy()) return;
    runTracker.abort('pause');
    enterPaused('Upload paused. Click Resume to continue.');
  }

  function resume(): void {
    if (!state.activeFile) return;
    void startOrResumeUpload(state.activeFile, true);
  }

  async function cancel(): Promise<void> {
    const { wasSingleShotInFlight } = runTracker.abort('cancel');
    const sessionToAbort = state.activeSession;
    const ctx = opts.getContext();
    resetIdle();

    if (wasSingleShotInFlight) {
      opts.onFlash('err', SINGLE_SHOT_CANCEL_WARNING);
      return;
    }

    if (sessionToAbort) {
      removeSession(sessionToAbort.upload_id);
      refreshSavedSessions();
      try {
        await getFetch()(
          `${multipartBase(ctx.documentId)}/${encodeURIComponent(sessionToAbort.upload_id)}`,
          {
            method: 'DELETE',
            credentials: 'same-origin',
            headers: {
              'X-CSRF-Token': ctx.csrfToken,
            },
          },
        );
      } catch {
        // Best-effort abort; server sweeper cleans up stale sessions.
      }
    }
  }

  function dismissSavedSession(uploadId: string): void {
    removeSession(uploadId);
    refreshSavedSessions();
  }

  function destroy(): void {
    const { wasSingleShotInFlight } = runTracker.abort('cancel');
    if (wasSingleShotInFlight) {
      opts.onFlash('err', SINGLE_SHOT_CANCEL_WARNING);
    }
  }

  return {
    getState: () => state,
    syncContext,
    selectFile,
    pause,
    resume,
    cancel,
    dismissSavedSession,
    destroy,
  };
}
