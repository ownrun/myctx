<script lang="ts">
  import { onDestroy } from 'svelte';
  import Icon from '../Icon.svelte';
  import {
    createAttachmentUploadController,
    createInitialUploadState,
    type AttachmentUploadState,
  } from '../lib/attachmentUploadController';
  import {
    calculateUploadProgress,
    resolveAttachmentUploadMode,
  } from '../lib/multipartUpload';
  import {
    formatBytes,
    formatMiB,
    type MultipartCompleteResponse,
    type UploadCapabilities,
  } from '../types';

  interface Props {
    itemId: string;
    csrfToken: string;
    uploads: UploadCapabilities;
    replaceFileId?: string | null;
    hideButton?: boolean;
    onUploaded: (result: MultipartCompleteResponse) => Promise<void> | void;
    onFlash: (kind: 'ok' | 'err', text: string) => void;
    onBusyChange?: (busy: boolean, label: string | null) => void;
  }

  let {
    itemId,
    csrfToken,
    uploads,
    replaceFileId = null,
    hideButton = false,
    onUploaded,
    onFlash,
    onBusyChange,
  }: Props = $props();

  let fileInputEl = $state<HTMLInputElement | null>(null);
  let upload = $state<AttachmentUploadState>(createInitialUploadState());

  const controller = createAttachmentUploadController({
    getContext: () => ({ itemId, csrfToken, uploads, replaceFileId }),
    onStateChange: (next) => {
      upload = next;
    },
    onUploaded: (result) => onUploaded(result),
    onFlash: (kind, text) => onFlash(kind, text),
  });

  onDestroy(() => controller.destroy());

  const uploadMode = $derived(resolveAttachmentUploadMode(uploads));
  const isSingleShot = $derived(uploadMode === 'single_shot');

  $effect(() => {
    void itemId;
    void uploadMode;
    controller.syncContext();
  });

  const progress = $derived(
    upload.activeSession && upload.activeFile
      ? calculateUploadProgress(
          upload.uploadedBytes,
          upload.activeFile.size,
          upload.nextPartNumber,
          upload.activeSession.total_parts,
        )
      : null,
  );

  const isBusy = $derived(
    upload.phase === 'initializing' ||
      upload.phase === 'uploading' ||
      upload.phase === 'completing',
  );

  $effect(() => {
    if (!onBusyChange) return;
    if (!isBusy) {
      onBusyChange(false, null);
    } else if (progress) {
      onBusyChange(true, `${progress.percent}%`);
    } else {
      onBusyChange(true, 'Uploading...');
    }
  });

  export function openPicker() {
    if (isBusy) return;
    fileInputEl?.click();
  }

  export function selectDroppedFile(file: File | null) {
    if (isBusy || !file) return;
    controller.selectFile(file);
  }

  function handleFileSelected(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    const file = input.files?.[0] ?? null;
    input.value = '';
    controller.selectFile(file);
  }
</script>

<div class="upload-toolbar {hideButton ? 'upload-toolbar-hidden' : ''}">
  <input
    bind:this={fileInputEl}
    class="sr-only"
    type="file"
    onchange={handleFileSelected}
    disabled={isBusy}
    aria-label="Choose file to attach"
  />
  {#if !hideButton}
    <button
      type="button"
      class="btn btn-sm"
      disabled={isBusy}
      onclick={openPicker}
    >
      <Icon name="paperclip" size="sm" />
      <span>Attach file</span>
    </button>
  {/if}
</div>

{#if !isSingleShot && upload.phase === 'idle' && upload.savedSessions.length > 0}
  <div class="upload-resume-list">
    {#each upload.savedSessions as saved (saved.upload_id)}
      <div class="upload-resume-hint">
        <span class="upload-resume-text">
          Unfinished upload: <strong class="mono-wrap">{saved.filename}</strong>
          ({formatBytes(saved.size)}). Re-select the same file to resume.
        </span>
        <button
          type="button"
          class="btn btn-sm"
          onclick={() => controller.dismissSavedSession(saved.upload_id)}
        >
          Dismiss
        </button>
      </div>
    {/each}
  </div>
{/if}

{#if upload.phase !== 'idle'}
  <div class="upload-panel" role="status" aria-live="polite">
    <div class="upload-panel-head">
      <div class="upload-panel-file">
        <span class="row-title mono-wrap">
          {upload.activeFile?.name ?? upload.activeSession?.filename ?? 'Upload'}
        </span>
        {#if progress}
          <span class="upload-meta tabular">
            {progress.percent}% &middot; {formatMiB(progress.uploadedBytes)} / {formatMiB(progress.totalBytes)} &middot; Part {progress.currentPart} / {progress.totalParts}
          </span>
        {:else if upload.activeFile}
          <span class="upload-meta tabular">{formatMiB(upload.activeFile.size)}</span>
        {/if}
      </div>

      <div class="upload-actions">
        {#if !isSingleShot && isBusy && upload.phase !== 'completing'}
          <button
            type="button"
            class="btn btn-sm"
            onclick={() => controller.pause()}
          >
            <Icon name="pause" size="sm" />
            <span>Pause</span>
          </button>
        {:else if !isSingleShot && upload.phase === 'paused' && upload.activeFile}
          <button
            type="button"
            class="btn btn-sm btn-primary"
            onclick={() => controller.resume()}
          >
            <Icon name="play" size="sm" />
            <span>Resume</span>
          </button>
        {/if}
        <button
          type="button"
          class="btn btn-sm"
          onclick={() => void controller.cancel()}
        >
          <Icon name="close" size="sm" />
          <span>{upload.phase === 'error' ? 'Dismiss' : 'Cancel'}</span>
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
    {:else if isSingleShot && upload.phase === 'uploading'}
      <progress
        class="upload-progress-bar"
        aria-label="File upload in progress"
      ></progress>
    {/if}

    {#if upload.statusNote}
      <div class="upload-status-note">{upload.statusNote}</div>
    {/if}

    {#if upload.errorText}
      <div class="upload-error-note">{upload.errorText}</div>
    {/if}
  </div>
{/if}
