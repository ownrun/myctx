<script lang="ts">
  import Icon from '../Icon.svelte';
  import {
    calculateUploadProgress,
    classifyStatusFailure,
    computeRetryDelayMs,
    findStoredMultipartSession,
    isLeaseRetryCode,
    isRetryableHttpStatus,
    listStoredMultipartSessionsForItem,
    parseMultipartErrorPayload,
    removeStoredMultipartSession,
    saveStoredMultipartSession,
    shouldUseChunkedMultipart,
    slicePartRange,
    type StoredMultipartSession,
  } from '../lib/multipartUpload';
  import {
    formatBytes,
    formatMiB,
    type MultipartCompleteResponse,
    type MultipartInitResponse,
    type MultipartPartResponse,
    type MultipartStatusResponse,
    type UploadCapabilities,
  } from '../types';

  interface Props {
    itemId: string;
    csrfToken: string;
    uploads: UploadCapabilities;
    onUploaded: (result: MultipartCompleteResponse) => Promise<void> | void;
    onFlash: (kind: 'ok' | 'err', text: string) => void;
  }

  let { itemId, csrfToken, uploads, onUploaded, onFlash }: Props = $props();

  type UploadPhase =
    | 'idle'
    | 'initializing'
    | 'uploading'
    | 'completing'
    | 'paused'
    | 'error';

  const MAX_PART_RETRIES = 5;

  let fileInputEl = $state<HTMLInputElement | null>(null);
  let phase = $state<UploadPhase>('idle');
  let activeFile = $state<File | null>(null);
  let activeSession = $state<StoredMultipartSession | null>(null);
  let uploadedBytes = $state(0);
  let nextPartNumber = $state(1);
  let statusNote = $state<string | null>(null);
  let errorText = $state<string | null>(null);
  let savedSessions = $state<StoredMultipartSession[]>([]);
  let lastItemId = '';

  let abortCtrl: AbortController | null = null;
  let pauseRequested = false;
  let cancelRequested = false;
  let runSeq = 0;

  $effect(() => {
    if (itemId !== lastItemId) {
      lastItemId = itemId;
      // Abort any in-flight request for the previous item while keeping its sessionStorage entry.
      if (abortCtrl) {
        abortCtrl.abort();
        abortCtrl = null;
      }
      runSeq++;
      pauseRequested = false;
      cancelRequested = false;
      phase = 'idle';
      activeFile = null;
      activeSession = null;
      uploadedBytes = 0;
      nextPartNumber = 1;
      statusNote = null;
      errorText = null;
      savedSessions = listStoredMultipartSessionsForItem(itemId);
    }
  });

  const progress = $derived(
    activeSession && activeFile
      ? calculateUploadProgress(
          uploadedBytes,
          activeFile.size,
          nextPartNumber,
          activeSession.total_parts,
        )
      : null,
  );

  const isBusy = $derived(
    phase === 'initializing' || phase === 'uploading' || phase === 'completing',
  );

  function refreshSavedSessions() {
    savedSessions = listStoredMultipartSessionsForItem(itemId);
  }

  function multipartBase(targetItemId: string): string {
    return `/api/content/items/${encodeURIComponent(targetItemId)}/files/multipart`;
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

  function openPicker() {
    fileInputEl?.click();
  }

  function handleFileSelected(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    const file = input.files?.[0] ?? null;
    input.value = '';
    if (!file) return;

    errorText = null;
    statusNote = null;

    if (file.size <= 0) {
      errorText = 'Cannot upload an empty file.';
      phase = 'error';
      return;
    }
    if (file.size > uploads.max_blob_bytes) {
      errorText = `File exceeds maximum allowed size of ${formatBytes(uploads.max_blob_bytes)}.`;
      phase = 'error';
      return;
    }

    activeFile = file;
    void startOrResumeUpload(file, false);
  }

  async function fetchStatus(
    targetItemId: string,
    uploadId: string,
    signal: AbortSignal,
  ): Promise<{ ok: true; status: MultipartStatusResponse } | { ok: false; status: number; message: string }> {
    const res = await fetch(
      `${multipartBase(targetItemId)}/${encodeURIComponent(uploadId)}/status`,
      {
        method: 'GET',
        credentials: 'same-origin',
        signal,
      },
    );
    const data = await res.json().catch(() => null);
    if (!res.ok) {
      const parsed = parseMultipartErrorPayload(data, res.status);
      return { ok: false, status: res.status, message: parsed.message };
    }
    return { ok: true, status: data as MultipartStatusResponse };
  }

  async function pollStatusUntilIdle(
    targetItemId: string,
    uploadId: string,
    signal: AbortSignal,
    seq: number,
  ): Promise<MultipartStatusResponse | null> {
    for (let poll = 0; poll < 6; poll++) {
      if (pauseRequested || cancelRequested || seq !== runSeq) return null;
      try {
        const res = await fetchStatus(targetItemId, uploadId, signal);
        if (seq !== runSeq) return null;
        if (!res.ok) return null;
        if (res.status.in_flight_part === null) {
          return res.status;
        }
        statusNote = 'Waiting for previous part attempt to finish...';
        await sleepWithAbort(computeRetryDelayMs(poll, null), signal);
      } catch (err) {
        if (isAbortError(err)) return null;
        return null;
      }
    }
    return null;
  }

  async function initSession(
    targetItemId: string,
    file: File,
    signal: AbortSignal,
  ): Promise<StoredMultipartSession> {
    const res = await fetch(`${multipartBase(targetItemId)}/init`, {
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
      }),
      signal,
    });
    const data = await res.json().catch(() => null);
    if (!res.ok) {
      const parsed = parseMultipartErrorPayload(data, res.status);
      throw new Error(parsed.message);
    }
    const init = data as MultipartInitResponse;
    const stored: StoredMultipartSession = {
      upload_id: init.upload_id,
      item_id: targetItemId,
      filename: file.name,
      size: file.size,
      lastModified: file.lastModified,
      part_size_bytes: init.part_size_bytes,
      total_parts: init.total_parts,
    };
    saveStoredMultipartSession(stored);
    refreshSavedSessions();
    return stored;
  }

  async function startOrResumeUpload(file: File, isManualResume: boolean) {
    const targetItemId = itemId;
    const seq = ++runSeq;
    pauseRequested = false;
    cancelRequested = false;
    errorText = null;

    if (abortCtrl) {
      abortCtrl.abort();
    }
    const ctrl = new AbortController();
    abortCtrl = ctrl;

    try {
      phase = 'initializing';
      const isChunked = shouldUseChunkedMultipart(uploads, file.size);
      let session =
        (isManualResume ? activeSession : null) ??
        findStoredMultipartSession(targetItemId, file);

      if (session) {
        statusNote = 'Checking previous upload progress...';
        let statusRes;
        try {
          statusRes = await fetchStatus(targetItemId, session.upload_id, ctrl.signal);
        } catch (err) {
          if (isAbortError(err) || seq !== runSeq) return;
          // Retain stored session on transient network failure so we never leak open sessions.
          activeSession = session;
          errorText =
            err instanceof Error
              ? err.message
              : 'Network error checking upload status.';
          phase = 'paused';
          statusNote = 'Unable to verify upload status. Click Resume to retry.';
          return;
        }
        if (seq !== runSeq) return;

        if (statusRes.ok) {
          const st = statusRes.status;
          if (st.status === 'published') {
            removeStoredMultipartSession(session.upload_id);
            refreshSavedSessions();
            resetIdle();
            onFlash('ok', `Uploaded ${file.name}.`);
            await onUploaded({
              file_id: st.file_id,
              item_id: targetItemId,
              filename: st.filename,
              mime_type: st.resolved_mime_type ?? 'application/octet-stream',
              size_bytes: st.total_size_bytes,
              checksum: st.computed_sha256 ?? '',
              storage: 'external',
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
            saveStoredMultipartSession(session);
            activeSession = session;
            nextPartNumber = st.next_part_number;
            uploadedBytes = st.uploaded_bytes;
            statusNote =
              st.next_part_number > 1
                ? `Resuming from part ${Math.min(st.next_part_number, st.total_parts)} / ${st.total_parts}`
                : null;
          } else {
            removeStoredMultipartSession(session.upload_id);
            refreshSavedSessions();
            session = null;
          }
        } else if (classifyStatusFailure(statusRes.status) === 'discard') {
          // Confirmed 404/410 session gone on server -> discard stale session and initialize fresh.
          removeStoredMultipartSession(session.upload_id);
          refreshSavedSessions();
          session = null;
        } else {
          // Transient 503/429/5xx/408 -> retain stored session and pause (never orphan open sessions).
          activeSession = session;
          errorText = statusRes.message;
          phase = 'paused';
          statusNote = 'Server temporarily busy checking upload status. Click Resume to retry.';
          return;
        }
      }

      if (!session) {
        statusNote = isChunked
          ? 'Initializing resumable multipart upload...'
          : 'Starting encrypted upload...';
        session = await initSession(targetItemId, file, ctrl.signal);
        if (seq !== runSeq) return;
        activeSession = session;
        nextPartNumber = 1;
        uploadedBytes = 0;
      }

      phase = 'uploading';
      statusNote = null;

      while (nextPartNumber <= session.total_parts) {
        if (pauseRequested || cancelRequested || seq !== runSeq) {
          if (pauseRequested && !cancelRequested && seq === runSeq) {
            phase = 'paused';
            statusNote = 'Upload paused. Click Resume to continue.';
          }
          return;
        }

        const partNum = nextPartNumber;
        const { start, end } = slicePartRange(
          file.size,
          partNum,
          session.part_size_bytes,
        );
        const chunk = file.slice(start, end);

        let partUploaded = false;
        let attempt = 0;

        while (!partUploaded) {
          if (pauseRequested || cancelRequested || seq !== runSeq) {
            if (pauseRequested && !cancelRequested && seq === runSeq) {
              phase = 'paused';
              statusNote = 'Upload paused. Click Resume to continue.';
            }
            return;
          }

          try {
            const res = await fetch(
              `${multipartBase(targetItemId)}/${encodeURIComponent(session.upload_id)}/parts/${partNum}`,
              {
                method: 'PUT',
                credentials: 'same-origin',
                headers: {
                  'Content-Type': 'application/octet-stream',
                  'X-CSRF-Token': csrfToken,
                },
                body: chunk,
                signal: ctrl.signal,
              },
            );
            const data = await res.json().catch(() => null);

            if (res.ok) {
              const partResp = data as MultipartPartResponse;
              nextPartNumber = partResp.next_part_number;
              uploadedBytes = partResp.uploaded_bytes;
              statusNote = null;
              partUploaded = true;
              break;
            }

            const parsed = parseMultipartErrorPayload(data, res.status);

            if (
              res.status === 409 &&
              parsed.code === 'PART_ALREADY_UPLOADED' &&
              parsed.nextPartNumber !== null
            ) {
              nextPartNumber = parsed.nextPartNumber;
              uploadedBytes = Math.min(
                (parsed.nextPartNumber - 1) * session.part_size_bytes,
                file.size,
              );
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
              statusNote = `Transient error on part ${partNum} / ${session.total_parts}; retrying in ${Math.ceil(delayMs / 1000)}s (attempt ${attempt}/${MAX_PART_RETRIES})...`;
              await sleepWithAbort(delayMs, ctrl.signal);
              if (leaseRetry) {
                const synced = await pollStatusUntilIdle(
                  targetItemId,
                  session.upload_id,
                  ctrl.signal,
                  seq,
                );
                if (seq !== runSeq) return;
                if (synced && synced.next_part_number > partNum) {
                  nextPartNumber = synced.next_part_number;
                  uploadedBytes = synced.uploaded_bytes;
                  partUploaded = true;
                  break;
                }
              }
              continue;
            }

            if (
              res.status === 404 ||
              res.status === 410 ||
              res.status === 415 ||
              res.status === 422 ||
              parsed.code === 'GENERATION_REVOKED' ||
              parsed.code === 'UPLOAD_ABORTED'
            ) {
              removeStoredMultipartSession(session.upload_id);
              refreshSavedSessions();
              activeSession = null;
              throw new Error(parsed.message);
            }

            // Keep session resumable on transient/exhausted failures.
            errorText = parsed.message;
            phase = 'paused';
            statusNote = 'Paused after error. Click Resume to retry.';
            return;
          } catch (err) {
            if (isAbortError(err)) {
              if (pauseRequested && !cancelRequested && seq === runSeq) {
                phase = 'paused';
                statusNote = 'Upload paused. Click Resume to continue.';
              }
              return;
            }
            if (attempt < MAX_PART_RETRIES) {
              const delayMs = computeRetryDelayMs(attempt, null);
              attempt++;
              statusNote = `Network error on part ${partNum} / ${session.total_parts}; retrying in ${Math.ceil(delayMs / 1000)}s (attempt ${attempt}/${MAX_PART_RETRIES})...`;
              await sleepWithAbort(delayMs, ctrl.signal);
              continue;
            }
            errorText =
              err instanceof Error ? err.message : 'Network error during upload.';
            phase = 'paused';
            statusNote = 'Paused after network failure. Click Resume to continue.';
            return;
          }
        }
      }

      // Finalize multipart upload with automatic retry on 503/network error.
      phase = 'completing';
      statusNote = 'Finalizing encrypted attachment...';

      let completeAttempt = 0;
      while (true) {
        if (cancelRequested || seq !== runSeq) return;
        try {
          const res = await fetch(
            `${multipartBase(targetItemId)}/${encodeURIComponent(session.upload_id)}/complete`,
            {
              method: 'POST',
              credentials: 'same-origin',
              headers: {
                'Content-Type': 'application/json',
                'X-CSRF-Token': csrfToken,
              },
              body: '{}',
              signal: ctrl.signal,
            },
          );
          const data = await res.json().catch(() => null);
          if (res.ok) {
            const completed = data as MultipartCompleteResponse;
            removeStoredMultipartSession(session.upload_id);
            refreshSavedSessions();
            resetIdle();
            onFlash('ok', `Attached ${completed.filename}.`);
            await onUploaded(completed);
            return;
          }

          const parsed = parseMultipartErrorPayload(data, res.status);
          if (
            isRetryableHttpStatus(res.status) &&
            completeAttempt < MAX_PART_RETRIES
          ) {
            const delayMs = computeRetryDelayMs(
              completeAttempt,
              res.headers.get('Retry-After'),
            );
            completeAttempt++;
            statusNote = `Finalizing temporarily busy; retrying in ${Math.ceil(delayMs / 1000)}s...`;
            await sleepWithAbort(delayMs, ctrl.signal);
            continue;
          }

          if (res.status === 422 || res.status === 404 || res.status === 410) {
            removeStoredMultipartSession(session.upload_id);
            refreshSavedSessions();
            activeSession = null;
            throw new Error(parsed.message);
          }

          errorText = parsed.message;
          phase = 'paused';
          statusNote = 'Finalization interrupted. Click Resume to retry completion.';
          return;
        } catch (err) {
          if (isAbortError(err)) {
            if (pauseRequested && !cancelRequested && seq === runSeq) {
              phase = 'paused';
              statusNote = 'Upload paused. Click Resume to finish.';
            }
            return;
          }
          if (completeAttempt < MAX_PART_RETRIES) {
            const delayMs = computeRetryDelayMs(completeAttempt, null);
            completeAttempt++;
            statusNote = `Network error while finalizing; retrying in ${Math.ceil(delayMs / 1000)}s...`;
            await sleepWithAbort(delayMs, ctrl.signal);
            continue;
          }
          errorText =
            err instanceof Error ? err.message : 'Network error while finalizing upload.';
          phase = 'paused';
          statusNote = 'Finalization paused. Click Resume to retry.';
          return;
        }
      }
    } catch (err) {
      if (isAbortError(err) || seq !== runSeq) return;
      errorText = err instanceof Error ? err.message : 'Upload failed.';
      phase = 'error';
      statusNote = null;
    } finally {
      if (abortCtrl === ctrl) {
        abortCtrl = null;
      }
    }
  }

  function handlePause() {
    if (!isBusy) return;
    pauseRequested = true;
    if (abortCtrl) {
      abortCtrl.abort();
      abortCtrl = null;
    }
    phase = 'paused';
    statusNote = 'Upload paused. Click Resume to continue.';
  }

  function handleResume() {
    if (!activeFile) return;
    void startOrResumeUpload(activeFile, true);
  }

  async function handleCancel() {
    cancelRequested = true;
    pauseRequested = false;
    runSeq++;
    if (abortCtrl) {
      abortCtrl.abort();
      abortCtrl = null;
    }

    const sessionToAbort = activeSession;
    const targetItemId = itemId;
    resetIdle();

    if (sessionToAbort) {
      removeStoredMultipartSession(sessionToAbort.upload_id);
      refreshSavedSessions();
      try {
        await fetch(
          `${multipartBase(targetItemId)}/${encodeURIComponent(sessionToAbort.upload_id)}`,
          {
            method: 'DELETE',
            credentials: 'same-origin',
            headers: {
              'X-CSRF-Token': csrfToken,
            },
          },
        );
      } catch {
        // Best-effort abort; server sweeper cleans up stale sessions.
      }
    }
  }

  function dismissSavedSession(uploadId: string) {
    removeStoredMultipartSession(uploadId);
    refreshSavedSessions();
  }

  function resetIdle() {
    phase = 'idle';
    activeFile = null;
    activeSession = null;
    uploadedBytes = 0;
    nextPartNumber = 1;
    statusNote = null;
    errorText = null;
  }
</script>

<div class="upload-toolbar">
  <input
    bind:this={fileInputEl}
    class="sr-only"
    type="file"
    onchange={handleFileSelected}
    disabled={isBusy}
    aria-label="Choose file to attach"
  />
  <button
    type="button"
    class="btn btn-sm"
    disabled={isBusy}
    onclick={openPicker}
  >
    <Icon name="paperclip" size="sm" />
    <span>Attach file</span>
  </button>
</div>

{#if phase === 'idle' && savedSessions.length > 0}
  <div class="upload-resume-list">
    {#each savedSessions as saved (saved.upload_id)}
      <div class="upload-resume-hint">
        <span class="upload-resume-text">
          Unfinished upload: <strong class="mono-wrap">{saved.filename}</strong>
          ({formatBytes(saved.size)}). Re-select the same file to resume.
        </span>
        <button
          type="button"
          class="btn btn-sm"
          onclick={() => dismissSavedSession(saved.upload_id)}
        >
          Dismiss
        </button>
      </div>
    {/each}
  </div>
{/if}

{#if phase !== 'idle'}
  <div class="upload-panel" role="status" aria-live="polite">
    <div class="upload-panel-head">
      <div class="upload-panel-file">
        <span class="row-title mono-wrap">{activeFile?.name ?? activeSession?.filename ?? 'Upload'}</span>
        {#if progress}
          <span class="upload-meta tabular">
            {progress.percent}% &middot; {formatMiB(progress.uploadedBytes)} / {formatMiB(progress.totalBytes)} &middot; Part {progress.currentPart} / {progress.totalParts}
          </span>
        {:else if activeFile}
          <span class="upload-meta tabular">{formatMiB(activeFile.size)}</span>
        {/if}
      </div>

      <div class="upload-actions">
        {#if isBusy && phase !== 'completing'}
          <button type="button" class="btn btn-sm" onclick={handlePause}>
            <Icon name="pause" size="sm" />
            <span>Pause</span>
          </button>
        {:else if phase === 'paused' && activeFile}
          <button type="button" class="btn btn-sm btn-primary" onclick={handleResume}>
            <Icon name="play" size="sm" />
            <span>Resume</span>
          </button>
        {/if}
        <button
          type="button"
          class="btn btn-sm"
          onclick={() => void handleCancel()}
        >
          <Icon name="close" size="sm" />
          <span>{phase === 'error' ? 'Dismiss' : 'Cancel'}</span>
        </button>
      </div>
    </div>

    {#if progress}
      <progress
        class="upload-progress-bar"
        value={progress.percent}
        max="100"
        aria-label="File upload progress"
      ></progress>
    {/if}

    {#if statusNote}
      <div class="upload-status-note">{statusNote}</div>
    {/if}

    {#if errorText}
      <div class="upload-error-note">{errorText}</div>
    {/if}
  </div>
{/if}
