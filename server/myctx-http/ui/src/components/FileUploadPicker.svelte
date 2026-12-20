<script lang="ts">
  import { onDestroy, tick } from 'svelte';
  import Icon from '../Icon.svelte';
  import {
    resolveAttachmentUploadMode,
    uploadFileSingleShot,
  } from '../lib/multipartUpload';
  import AttachmentUploader from './AttachmentUploader.svelte';
  import SecretFileOption from './SecretFileOption.svelte';
  import {
    errorMessage,
    formatBytes,
    type ContentDocumentSummary,
    type ContentDocumentsResponse,
    type MultipartCompleteResponse,
    type UploadCapabilities,
  } from '../types';

  interface Props {
    request: <T>(path: string) => Promise<T>;
    uploads: UploadCapabilities;
    csrfToken: string;
    initialFile?: File | null;
    onFlash: (kind: 'ok' | 'err', text: string) => void;
    onUploaded: (result: MultipartCompleteResponse) => Promise<void>;
    onBusyChange: (busy: boolean) => void;
    onCancel?: () => void;
  }

  let {
    request,
    uploads,
    csrfToken,
    initialFile = null,
    onFlash,
    onUploaded,
    onBusyChange,
    onCancel,
  }: Props = $props();

  let isSecret = $state(false);
  let query = $state('');
  let offset = $state(0);
  let picker = $state<HTMLInputElement>();
  let pending = $state<File | null>(null);
  let filename = $state('');
  let chosenDestinationMode = $state<'private' | 'existing' | null>(null);
  const destinationMode = $derived<'private' | 'existing'>(
    uploads.single_shot_enabled
      ? (chosenDestinationMode ?? 'private')
      : 'existing',
  );
  let dragDepth = $state(0);
  let page = $state<ContentDocumentsResponse | null>(null);
  let selected = $state<ContentDocumentSummary | null>(null);
  let busy = $state(false);
  let error = $state('');
  let uploaderRef = $state<{
    openPicker: () => void;
    selectDroppedFile: (file: File | null) => void;
  } | null>(null);

  const validName = $derived(
    Boolean(filename.trim().replace(/^[. ]+/, '')) && !/[\\/]/.test(filename),
  );
  const uploadMode = $derived(resolveAttachmentUploadMode(uploads));
  const useSingleShotForExisting = $derived(
    pending !== null &&
      uploads.single_shot_enabled === true &&
      (uploadMode === 'single_shot' ||
        pending.size <= uploads.upload_cutoff_bytes),
  );
  const maxLimitLabel = $derived(
    uploads.max_blob_bytes > 0 ? formatBytes(uploads.max_blob_bytes) : '',
  );

  const abort = new AbortController();
  onDestroy(() => abort.abort());

  let lastInitialFile: File | null = null;
  $effect(() => {
    if (initialFile && initialFile !== lastInitialFile) {
      lastInitialFile = initialFile;
      acceptFile(initialFile);
    }
  });

  function acceptFile(file: File | undefined | null) {
    if (!file || busy) return;
    if (!file.size || (uploads.max_blob_bytes > 0 && file.size > uploads.max_blob_bytes)) {
      onFlash(
        'err',
        maxLimitLabel
          ? `Choose a non-empty file up to ${maxLimitLabel}.`
          : 'Choose a non-empty file within the upload limit.',
      );
      return;
    }
    pending = file;
    filename = file.name;
    if (!uploads.single_shot_enabled) {
      chosenDestinationMode = 'existing';
    }
  }

  function hasDraggedFiles(event: DragEvent): boolean {
    const dt = event.dataTransfer;
    if (!dt) return false;
    return Array.from(dt.types ?? []).includes('Files');
  }

  function handleDragEnter(event: DragEvent) {
    if (busy || !hasDraggedFiles(event)) return;
    event.preventDefault();
    dragDepth += 1;
  }

  function handleDragOver(event: DragEvent) {
    if (busy || !hasDraggedFiles(event)) return;
    event.preventDefault();
    if (event.dataTransfer) event.dataTransfer.dropEffect = 'copy';
  }

  function handleDragLeave(event: DragEvent) {
    if (!hasDraggedFiles(event)) return;
    event.preventDefault();
    dragDepth = Math.max(0, dragDepth - 1);
  }

  function handleDrop(event: DragEvent) {
    if (!hasDraggedFiles(event)) return;
    event.preventDefault();
    dragDepth = 0;
    const dropped = event.dataTransfer?.files?.[0] ?? null;
    acceptFile(dropped);
  }

  async function saveUpload(targetItemId: string | null) {
    if (!pending || busy) return;
    if (targetItemId === null && !validName) return;
    busy = true;
    onBusyChange(true);
    try {
      const result = await uploadFileSingleShot({
        documentId: targetItemId,
        isSecret,
        file: pending,
        filename: (targetItemId === null ? filename.trim() : pending.name),
        csrfToken,
        signal: abort.signal,
      });
      if (abort.signal.aborted) return;
      onFlash(
        'ok',
        targetItemId === null
          ? `Saved ${result.filename} as a private document.`
          : `Attached ${result.filename} to "${selected?.title ?? 'document'}".`,
      );
      await onUploaded(result);
    } catch (err) {
      if (!abort.signal.aborted) {
        onFlash('err', errorMessage(err, 'Check Files before retrying this upload.'));
      }
    } finally {
      if (!abort.signal.aborted) {
        busy = false;
        onBusyChange(false);
      }
    }
  }

  function chooseDocument(doc: ContentDocumentSummary) {
    selected = doc;
    if (pending && !useSingleShotForExisting) {
      const fileToPass = pending;
      void tick().then(() => {
        uploaderRef?.selectDroppedFile(fileToPass);
      });
    }
  }

  $effect(() => {
    if (destinationMode !== 'existing' || selected) return;
    const params = new URLSearchParams({
      limit: '8',
      offset: String(offset),
      sort: 'updated',
    });
    if (query.trim()) params.set('q', query.trim());
    page = null;
    error = '';
    let stale = false;
    const timer = setTimeout(
      async () => {
        try {
          const res = await request<ContentDocumentsResponse>(`/api/content/documents?${params}`);
          if (!stale) page = res;
        } catch (err) {
          if (!stale) error = errorMessage(err, 'Unable to load documents.');
        }
      },
      query ? 250 : 0,
    );
    return () => {
      stale = true;
      clearTimeout(timer);
    };
  });
</script>

<section
  class="upload-picker {dragDepth > 0 ? 'upload-picker-dragging' : ''}"
  aria-label="Upload file"
  ondragenter={handleDragEnter}
  ondragover={handleDragOver}
  ondragleave={handleDragLeave}
  ondrop={handleDrop}
>
  <input
    type="file"
    hidden
    bind:this={picker}
    aria-label="Choose a file to upload"
    disabled={busy}
    onchange={(event) => {
      const input = event.currentTarget;
      acceptFile(input.files?.[0]);
      input.value = '';
    }}
  />

  {#if !pending}
    <button
      type="button"
      class="dropzone"
      disabled={busy}
      onclick={() => picker?.click()}
    >
      <span class="dropzone-icon" aria-hidden="true">
        <Icon name="upload" size="sm" />
      </span>
      <span class="dropzone-copy">
        <strong>Drop a file here or click to select</strong>
        <span class="dropzone-sub">
          Encrypt and store as a private file or attach to a document{maxLimitLabel ? ` (up to ${maxLimitLabel})` : ''}.
        </span>
      </span>
    </button>
  {:else}
    <div class="picked-file-bar">
      <div class="picked-file-info">
        <Icon name="paperclip" size="sm" />
        <strong class="picked-file-name">{pending.name}</strong>
        <span class="picked-file-size tabular">{formatBytes(pending.size)}</span>
      </div>
      <div class="picked-file-actions">
        <button
          type="button"
          class="btn btn-sm"
          disabled={busy}
          onclick={() => picker?.click()}
        >
          Replace
        </button>
        <button
          type="button"
          class="btn btn-ghost btn-sm"
          disabled={busy}
          onclick={() => {
            pending = null;
            selected = null;
            onCancel?.();
          }}
        >
          Clear
        </button>
      </div>
    </div>

    {#if uploads.single_shot_enabled}
      <div class="dest-switch" role="tablist" aria-label="Upload destination">
        <button
          type="button"
          role="tab"
          class="dest-tab {destinationMode === 'private' ? 'dest-tab-active' : ''}"
          aria-selected={destinationMode === 'private'}
          disabled={busy}
          onclick={() => {
            chosenDestinationMode = 'private';
            selected = null;
          }}
        >
          New private document
        </button>
        <button
          type="button"
          role="tab"
          class="dest-tab {destinationMode === 'existing' ? 'dest-tab-active' : ''}"
          aria-selected={destinationMode === 'existing'}
          disabled={busy}
          onclick={() => (chosenDestinationMode = 'existing')}
        >
          Attach to document
        </button>
      </div>
    {/if}

    {#if destinationMode === 'private' && uploads.single_shot_enabled}
      <form
        class="dest-form"
        onsubmit={(event) => {
          event.preventDefault();
          void saveUpload(null);
        }}
      >
        <label class="field-label">
          <span>Filename</span>
          <input
            type="text"
            bind:value={filename}
            required
            disabled={busy}
            aria-describedby="private-note"
          />
        </label>
        <p id="private-note" class="dest-note">
          Only you have access. The filename becomes the document title.
        </p>
        {#if !validName}
          <p class="dest-err" role="alert">Enter a filename without slashes.</p>
        {/if}
        <SecretFileOption bind:checked={isSecret} disabled={busy} />
        <div class="dest-actions">
          <button
            class="btn btn-primary btn-sm"
            type="submit"
            disabled={busy || !validName}
          >
            {busy ? 'Uploading...' : isSecret ? 'Upload secret file' : 'Upload privately'}
          </button>
        </div>
      </form>
    {:else if selected}
      <div class="destination">
        <div class="destination-copy">
          <strong>{selected.title}</strong>
          <small>{selected.space} &middot; People with access to this document can open this file.</small>
        </div>
        <button
          type="button"
          class="btn btn-sm"
          disabled={busy}
          onclick={() => (selected = null)}
        >
          Change
        </button>
      </div>

      {#if useSingleShotForExisting}
        <SecretFileOption bind:checked={isSecret} disabled={busy} />
        <div class="dest-actions">
          <button
            type="button"
            class="btn btn-primary btn-sm"
            disabled={busy}
            onclick={() => void saveUpload(selected?.id ?? null)}
          >
            {busy ? 'Uploading...' : isSecret ? 'Attach secret file' : 'Attach file'}
          </button>
        </div>
      {:else}
        <AttachmentUploader
          bind:this={uploaderRef}
          documentId={selected.id}
          {csrfToken}
          {uploads}
          {onFlash}
          {onUploaded}
          onBusyChange={(value) => {
            busy = value;
            onBusyChange(value);
          }}
        />
      {/if}
    {:else}
      <div class="doc-picker">
        <input
          type="search"
          placeholder="Search documents to attach to..."
          aria-label="Find a document"
          maxlength="200"
          bind:value={query}
          oninput={() => (offset = 0)}
        />
        {#if error}
          <p class="dest-err" role="alert">{error}</p>
        {:else if page}
          <div class="doc-choices">
            {#each page.documents as doc (doc.id)}
              {@const writable =
                !doc.archived_at &&
                (doc.my_access === 'write' || doc.my_access === 'owner')}
              <button
                type="button"
                class="choice"
                disabled={!writable || busy}
                onclick={() => chooseDocument(doc)}
              >
                <span class="choice-title">{doc.title}</span>
                <small>{doc.space}{writable ? '' : ' (read only)'}</small>
              </button>
            {:else}
              <p class="dest-note">No matching documents.</p>
            {/each}
          </div>
          {#if offset || page.next_offset !== null}
            <div class="pages">
              <button
                class="btn btn-sm"
                type="button"
                disabled={!offset}
                onclick={() => (offset = Math.max(0, offset - 8))}
              >
                Previous
              </button>
              <button
                class="btn btn-sm"
                type="button"
                disabled={page.next_offset === null}
                onclick={() => (offset = page?.next_offset ?? offset)}
              >
                Next
              </button>
            </div>
          {/if}
        {:else}
          <p class="dest-note" role="status">Loading documents...</p>
        {/if}
      </div>
    {/if}
  {/if}
</section>

<style>
  .upload-picker {
    padding: 16px;
    background: var(--surface-elevated);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    font-size: 13.5px;
    transition: border-color 0.12s ease, background-color 0.12s ease;
  }

  .upload-picker-dragging {
    border-color: var(--focus);
    background: color-mix(in srgb, var(--focus) 6%, var(--surface-elevated));
  }

  .dropzone {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 12px;
    width: 100%;
    padding: 24px 16px;
    border: 1px dashed var(--border-strong);
    border-radius: var(--radius-sm);
    background: var(--surface);
    color: var(--fg);
    font: inherit;
    text-align: left;
    cursor: pointer;
    transition: border-color 0.12s ease, background-color 0.12s ease;
  }

  .dropzone:hover:not(:disabled),
  .upload-picker-dragging .dropzone {
    border-color: var(--focus);
    background: var(--surface-elevated);
  }

  .dropzone-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 32px;
    height: 32px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border);
    background: var(--surface-subtle);
    color: var(--muted);
    flex-shrink: 0;
  }

  .dropzone-copy {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .dropzone-copy strong {
    font-size: 13.5px;
    font-weight: 600;
  }

  .dropzone-sub {
    font-size: 12.5px;
    color: var(--muted);
  }

  .picked-file-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    padding-bottom: 12px;
    margin-bottom: 12px;
    border-bottom: 1px solid var(--border);
  }

  .picked-file-info {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }

  .picked-file-name {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .picked-file-size {
    font-size: 12px;
    color: var(--muted);
    flex-shrink: 0;
  }

  .picked-file-actions {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  .dest-switch {
    display: inline-flex;
    align-items: center;
    gap: 2px;
    padding: 2px;
    margin-bottom: 12px;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--rail-bg);
  }

  .dest-tab {
    height: 24px;
    padding: 0 10px;
    border: none;
    border-radius: 4px;
    background: transparent;
    color: var(--muted);
    font: inherit;
    font-size: 12px;
    font-weight: 500;
    cursor: pointer;
  }

  .dest-tab:hover:not(:disabled) {
    color: var(--fg);
  }

  .dest-tab-active {
    background: var(--surface);
    color: var(--fg);
    box-shadow: var(--btn-shadow);
  }

  .field-label {
    display: flex;
    flex-direction: column;
    gap: 6px;
    font-size: 12.5px;
    font-weight: 500;
    color: var(--muted);
  }

  .dest-form input[type="text"],
  .doc-picker input[type="search"] {
    display: block;
    width: 100%;
    height: 34px;
    padding: 0 10px;
    border: 1px solid var(--border-input);
    border-radius: var(--radius-sm);
    background: var(--input-bg);
    color: var(--fg);
    font: inherit;
    font-size: 13px;
  }

  .doc-picker input[type="search"] {
    margin-bottom: 8px;
  }

  .dest-note {
    margin: 6px 0 10px;
    font-size: 12px;
    color: var(--muted);
  }

  .dest-err {
    margin: 6px 0;
    font-size: 12.5px;
    color: var(--danger);
  }

  .dest-actions {
    margin-top: 12px;
    display: flex;
    justify-content: flex-end;
  }

  .destination {
    display: flex;
    gap: 12px;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 10px;
  }

  .destination-copy {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .destination-copy small {
    font-size: 12px;
    color: var(--muted);
  }

  .doc-choices {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .choice {
    display: flex;
    gap: 12px;
    justify-content: space-between;
    align-items: center;
    width: 100%;
    text-align: left;
    padding: 7px 10px;
    color: var(--fg);
    background: none;
    border: 0;
    border-radius: var(--radius-sm);
    font: inherit;
    font-size: 13px;
    cursor: pointer;
  }

  .choice:hover:enabled {
    background: var(--hover-wash);
  }

  .choice:disabled {
    opacity: 0.55;
    cursor: default;
  }

  .choice-title {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    min-width: 0;
  }

  .choice small {
    color: var(--muted);
    font-size: 12px;
    flex-shrink: 0;
  }

  .pages {
    display: flex;
    gap: 8px;
    margin-top: 10px;
  }
</style>
