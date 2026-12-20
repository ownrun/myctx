<script lang="ts">
  import type { Snippet } from 'svelte';
  import Icon from '../Icon.svelte';
  import AttachmentUploader from './AttachmentUploader.svelte';
  import {
    classifyFileFilter,
    computeFilesStats,
    formatFileTypeLabel,
    isPreviewableFile,
    middleTruncateFilename,
    type FileFilterKind,
  } from '../lib/fileDisplay';
  import { canShowAttachmentUploader } from '../lib/multipartUpload';
  import {
    copyValue,
    formatBytes,
    formatRelativePast,
    type ContentFile,
    type MultipartCompleteResponse,
    type UploadCapabilities,
  } from '../types';

  interface Props {
    documentId: string;
    files: ContentFile[];
    sharedAccess: Snippet<[target: { fileId: string }]>;
    request: <T>(path: string) => Promise<T>;
    onRestore: (file: ContentFile, older: ContentFile) => void;
    onProtect?: (file: ContentFile) => void;
    onPreviewFile: (file: ContentFile) => void;
    onCopyError: () => void;
    canUpload?: boolean;
    canAccessVault?: boolean;
    csrfToken?: string;
    uploadCapabilities?: UploadCapabilities | null;
    onFileUploaded?: (result: MultipartCompleteResponse) => Promise<void> | void;
    onFlash?: (kind: 'ok' | 'err', text: string) => void;
    onUploadBusyChange?: (busy: boolean, label: string | null) => void;
    triggerUploadNonce?: number;
  }

  let {
    documentId,
    files, sharedAccess, onProtect, request, onRestore,
    onPreviewFile,
    onCopyError,
    canUpload = false,
    canAccessVault = false,
    csrfToken = '',
    uploadCapabilities = null,
    onFileUploaded,
    onFlash,
    onUploadBusyChange,
    triggerUploadNonce = 0,
  }: Props = $props();

  let copiedId = $state<string | null>(null);
  let copyTimer: ReturnType<typeof setTimeout> | null = null;
  let filterKind = $state<FileFilterKind>('all');
  let searchQuery = $state('');
  let dragDepth = $state(0);
  let uploadBusy = $state(false);
  let uploaderRef = $state<{
    openPicker: (replace?: ContentFile) => void;
    selectDroppedFile: (file: File | null) => void;
  } | null>(null);
  let historyId = $state('');
  let versions = $state<ContentFile[]>([]);
  let loading = $state(false);
  let failed = $state(false);
  let more = $state(false);
  let sequence = 0;

  async function loadVersions(file: ContentFile, append = false) {
    const seq = ++sequence;
    if (!append && file.id === historyId) {
      historyId = '';
      return;
    }
    historyId = file.id;
    if (!append) versions = [];
    loading = true;
    failed = false;
    const before = versions.at(-1)?.revision;
    try {
      const page = await request<{ versions: ContentFile[]; more: boolean }>(
        '/api/content/files/' + file.id + '/versions' + (before ? '?before=' + before : ''),
      );
      if (seq !== sequence) return;
      versions = [...versions, ...page.versions];
      more = page.more;
    } catch {
      if (seq === sequence) failed = true;
    } finally {
      if (seq === sequence) loading = false;
    }
  }

  let lastDocumentId = '';
  let lastUploadNonce = 0;

  $effect(() => {
    if (documentId !== lastDocumentId) {
      lastDocumentId = documentId;
      historyId = '';
      versions = [];
      sequence++;
      filterKind = 'all';
      searchQuery = '';
      dragDepth = 0;
    }
  });

  $effect(() => {
    if (triggerUploadNonce > 0 && triggerUploadNonce !== lastUploadNonce) {
      lastUploadNonce = triggerUploadNonce;
      uploaderRef?.openPicker();
    }
  });

  $effect(() => {
    return () => {
      if (copyTimer !== null) clearTimeout(copyTimer);
    };
  });

  const showUploader = $derived(
    canShowAttachmentUploader(canUpload, canAccessVault, uploadCapabilities),
  );

  const stats = $derived(computeFilesStats(files));
  const showFilterBar = $derived(files.length >= 6);

  const maxUploadLabel = $derived(
    uploadCapabilities && uploadCapabilities.max_blob_bytes > 0
      ? formatBytes(uploadCapabilities.max_blob_bytes)
      : '',
  );

  const filteredFiles = $derived.by(() => {
    const q = searchQuery.trim().toLowerCase();
    return files.filter((file) => {
      if (filterKind !== 'all' && classifyFileFilter(file) !== filterKind) {
        return false;
      }
      if (!q) return true;
      return (
        file.filename.toLowerCase().includes(q) ||
        (file.description?.toLowerCase().includes(q) ?? false) ||
        file.mime_type.toLowerCase().includes(q)
      );
    });
  });

  async function handleCopyExternal(file: ContentFile) {
    if (!file.external_uri) return;
    const ok = await copyValue(file.external_uri);
    if (!ok) {
      onCopyError();
      return;
    }
    if (copyTimer !== null) clearTimeout(copyTimer);
    copiedId = file.id;
    copyTimer = setTimeout(() => {
      copiedId = null;
      copyTimer = null;
    }, 1500);
  }

  function handleRowPrimaryAction(file: ContentFile) {
    if (isPreviewableFile(file)) {
      onPreviewFile(file);
      return;
    }
    if (file.downloadable) {
      const a = document.createElement('a');
      a.href = `/api/content/files/${encodeURIComponent(file.id)}`;
      a.download = file.filename;
      a.click();
      return;
    }
    if (file.external_uri) {
      void handleCopyExternal(file);
    }
  }

  function handleDragEnter(event: DragEvent) {
    if (!showUploader) return;
    if (event.dataTransfer?.types.includes('Files')) {
      event.preventDefault();
      dragDepth += 1;
    }
  }

  function handleDragOver(event: DragEvent) {
    if (!showUploader) return;
    if (event.dataTransfer?.types.includes('Files')) {
      event.preventDefault();
      event.dataTransfer.dropEffect = 'copy';
    }
  }

  function handleDragLeave(event: DragEvent) {
    if (!showUploader) return;
    if (event.dataTransfer?.types.includes('Files')) {
      event.preventDefault();
      dragDepth = Math.max(0, dragDepth - 1);
    }
  }

  function handleDrop(event: DragEvent) {
    if (!showUploader) return;
    event.preventDefault();
    dragDepth = 0;
    const dropped = event.dataTransfer?.files?.[0] ?? null;
    if (dropped) {
      uploaderRef?.selectDroppedFile(dropped);
    }
  }

  function fileIconName(file: ContentFile): 'image' | 'file-text' | 'link' | 'file' {
    const kind = classifyFileFilter(file);
    if (kind === 'image') return 'image';
    if (kind === 'pdf' || file.preview_kind === 'text') return 'file-text';
    if (file.external_uri && !file.downloadable) return 'link';
    return 'file';
  }
</script>

<section
  class="files-view {dragDepth > 0 ? 'files-view-dragging' : ''}"
  aria-label="Attached files"
  ondragenter={handleDragEnter}
  ondragover={handleDragOver}
  ondragleave={handleDragLeave}
  ondrop={handleDrop}
>
  <div class="files-view-head">
    <div class="files-view-title-group">
      <h2>Attached files</h2>
      {#if stats.total > 0}
        <span class="files-view-count tabular">
          {stats.total}{stats.totalSizeLabel ? ` \u00B7 ${stats.totalSizeLabel}` : ''}
        </span>
      {/if}
    </div>

    {#if showUploader && uploadCapabilities}
      <button
        type="button"
        class="btn btn-primary btn-sm"
        disabled={uploadBusy}
        onclick={() => uploaderRef?.openPicker()}
      >
        <Icon name="upload" size="sm" />
        <span>Upload file</span>
      </button>
    {/if}
  </div>

  {#if showUploader && uploadCapabilities}
    <AttachmentUploader
      bind:this={uploaderRef}
      {documentId}
      {csrfToken}
      uploads={uploadCapabilities}
      hideButton={true}
      onUploaded={async (res) => {
        if (onFileUploaded) await onFileUploaded(res);
      }}
      onFlash={(kind, text) => {
        onFlash?.(kind, text);
      }}
      onBusyChange={(busy, label) => {
        uploadBusy = busy;
        onUploadBusyChange?.(busy, label);
      }}
    />
  {/if}

  {#if dragDepth > 0 && showUploader}
    <div class="files-drop-overlay" aria-live="polite">
      <Icon name="upload" size="md" />
      <span>Drop file to review and attach</span>
      {#if maxUploadLabel}
        <span class="hint tabular">Up to {maxUploadLabel} per file</span>
      {/if}
    </div>
  {/if}

  {#if showFilterBar}
    <div class="files-toolbar">
      <div class="files-filter-pills" role="group" aria-label="Filter by file type">
        <button
          type="button"
          class="files-fpill {filterKind === 'all' ? 'files-fpill-active' : ''}"
          onclick={() => (filterKind = 'all')}
        >
          <span>All</span>
          <span class="files-fpill-n tabular">{stats.total}</span>
        </button>
        {#if stats.pdf > 0}
          <button
            type="button"
            class="files-fpill {filterKind === 'pdf' ? 'files-fpill-active' : ''}"
            onclick={() => (filterKind = 'pdf')}
          >
            <span>PDFs</span>
            <span class="files-fpill-n tabular">{stats.pdf}</span>
          </button>
        {/if}
        {#if stats.image > 0}
          <button
            type="button"
            class="files-fpill {filterKind === 'image' ? 'files-fpill-active' : ''}"
            onclick={() => (filterKind = 'image')}
          >
            <span>Images</span>
            <span class="files-fpill-n tabular">{stats.image}</span>
          </button>
        {/if}
        {#if stats.other > 0}
          <button
            type="button"
            class="files-fpill {filterKind === 'other' ? 'files-fpill-active' : ''}"
            onclick={() => (filterKind = 'other')}
          >
            <span>Other</span>
            <span class="files-fpill-n tabular">{stats.other}</span>
          </button>
        {/if}
      </div>

      <div class="files-search-wrap">
        <span class="files-search-icon" aria-hidden="true">
          <Icon name="search" size="sm" />
        </span>
        <input
          type="search"
          class="files-search-input"
          data-inline-filter="true"
          bind:value={searchQuery}
          placeholder="Filter filenames..."
          aria-label="Filter attached files by filename"
        />
      </div>
    </div>
  {/if}

  {#if files.length === 0}
    <div class="files-empty-drop">
      <Icon name="paperclip" size="md" />
      <p class="files-empty-title">No attached files yet</p>
      {#if showUploader}
        <p class="files-empty-sub">
          Drop a file here or choose one to encrypt and attach{maxUploadLabel
            ? ` (up to ${maxUploadLabel})`
            : ''}.
        </p>
        <button
          type="button"
          class="btn btn-sm"
          disabled={uploadBusy}
          onclick={() => uploaderRef?.openPicker()}
        >
          <Icon name="upload" size="sm" />
          <span>Choose file</span>
        </button>
      {:else}
        <p class="files-empty-sub">This document has no attached files.</p>
      {/if}
    </div>
  {:else if filteredFiles.length === 0}
    <div class="flush-empty">
      No files match the current filter.
      <button
        type="button"
        class="inline-link"
        onclick={() => {
          filterKind = 'all';
          searchQuery = '';
        }}
      >
        Reset filter
      </button>
    </div>
  {:else}
    <div class="files-table">
      <div class="files-thead" aria-hidden="true">
        <span>Filename</span>
        <span>Added</span>
        <span class="files-col-right">Size</span>
        <span class="files-col-right">Actions</span>
      </div>

      {#each filteredFiles as file (file.id)}
        {@const previewable = isPreviewableFile(file)}
        {@const sizeLabel = formatBytes(file.size_bytes)}
        {@const typeLabel = formatFileTypeLabel(file)}
        <div class="files-row" id={"attachment-" + file.id}>
          <div style="min-width: 0">
            <button
              type="button"
              class="files-row-trigger"
              title={file.filename}
              onclick={() => handleRowPrimaryAction(file)}
            >
              <span
                class="files-row-icon {classifyFileFilter(file) === 'image'
                  ? 'files-row-icon-img'
                  : ''}"
                aria-hidden="true"
              >
                <Icon name={fileIconName(file)} size="sm" />
              </span>
              <span class="files-row-copy">
                <span class="files-row-name">{middleTruncateFilename(file.filename, 46)}</span>
                {#if file.is_secret}<strong>Secret file</strong>{/if}
                {#if file.description}
                  <span class="files-row-desc">{file.description}</span>
                {:else if file.external_uri && !file.downloadable}
                  <span class="files-row-desc mono-wrap">{file.external_uri}</span>
                {/if}
              </span>
            </button>
            {#if (file.revision ?? 1) > 1}
              <button type="button" class="btn btn-sm" aria-expanded={historyId === file.id}
                onclick={() => void loadVersions(file)}>History (v{file.revision})</button>
            {/if}
            {#if showUploader && file.downloadable}
              <button type="button" class="btn btn-sm" disabled={uploadBusy}
                aria-label={'Replace ' + file.filename}
                onclick={() => uploaderRef?.openPicker(file)}>Replace</button>
            {/if}
            {#if onProtect && file.downloadable}
              <button type="button" class="btn btn-sm btn-ghost files-action-btn"
                aria-label={(file.is_secret ? 'Remove protection from ' : 'Make secret ') + file.filename}
                onclick={() => onProtect?.(file)}>
                <Icon name="lock" size="sm" /> {file.is_secret ? 'Remove protection' : 'Make secret'}
              </button>
            {/if}
            {#if file.is_secret}{@render sharedAccess({ fileId: file.id })}{/if}
          </div>

          <span class="files-row-added tabular" title={file.created_at}>
            {formatRelativePast(file.created_at)}
          </span>

          <span class="files-row-size tabular">
            {sizeLabel || typeLabel}
          </span>

          <div class="files-row-actions">
            {#if previewable}
              <button
                type="button"
                class="btn btn-sm files-action-btn"
                onclick={() => onPreviewFile(file)}
              >
                Preview
              </button>
            {/if}

            {#if file.downloadable}
              <a
                class="icon-btn"
                href="/api/content/files/{encodeURIComponent(file.id)}"
                download={file.filename}
                aria-label="Download {file.filename}"
                title="Download"
              >
                <Icon name="download" size="sm" />
              </a>
            {:else if file.external_uri}
              <button
                type="button"
                class="btn btn-sm {copiedId === file.id ? 'btn-active-subtle' : ''}"
                onclick={() => void handleCopyExternal(file)}
              >
                <Icon name={copiedId === file.id ? 'check' : 'copy'} size="sm" />
                <span>{copiedId === file.id ? 'Copied' : 'Copy'}</span>
              </button>
            {/if}
          </div>
        </div>
        {#if file.id === historyId}
          <section class="file-versions" aria-label={'Earlier versions of ' + file.filename}>
            {#each versions as older (older.id)}
              <div class="file-version">
                <strong>v{older.revision}</strong>
                <span class="mono-wrap">{older.filename}</span>
                <time datetime={older.created_at} title={older.created_at}>{new Date(older.created_at).toLocaleString()}</time>
                {#if older.downloadable}
                  <a href={'/api/content/files/' + older.id + '?history_of=' + file.id} download={older.filename}>Download</a>
                {/if}
                {#if canUpload && canAccessVault}
                  <button class="btn btn-sm" type="button" disabled={uploadBusy}
                    onclick={() => onRestore(file, older)}>Restore v{older.revision}</button>
                {/if}
              </div>
            {/each}
            {#if loading}
              <span role="status">Loading versions...</span>
            {:else if failed}
              Could not load versions.
              <button type="button" class="btn btn-sm" onclick={() => void loadVersions(file, true)}>Retry</button>
            {:else if more}
              <button type="button" class="btn btn-sm" onclick={() => void loadVersions(file, true)}>Older versions</button>
            {:else if !versions.length}
              No earlier versions are available to you.
            {/if}
          </section>
        {/if}
      {/each}
    </div>
  {/if}
</section>

<style>
  .file-versions {
    background: var(--surface-subtle);
    padding: 8px 14px;
    border-bottom: 1px solid var(--border);
    font-size: 0.85rem;
  }
  .file-version { display: flex; gap: 8px 12px; align-items: center; flex-wrap: wrap; padding: 4px 0; }
  .file-version span { min-width: 0; overflow-wrap: anywhere; }
  .file-version time { color: var(--subtle); margin-right: auto; }
</style>
