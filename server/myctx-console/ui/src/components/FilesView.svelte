<script lang="ts">
  import Icon from '../Icon.svelte';
  import DropdownMenu, { type DropdownOption } from './DropdownMenu.svelte';
  import FilePreviewModal from './FilePreviewModal.svelte';
  import FileUploadPicker from './FileUploadPicker.svelte';
  import FolderMascot from './FolderMascot.svelte';
  import { isPreviewableFile, formatFileTypeLabel } from '../lib/fileDisplay';
  import { canShowAttachmentUploader } from '../lib/multipartUpload';
  import {
    errorMessage,
    formatBytes,
    formatRelativePast,
    type ContentFile,
    type ContentOverviewResponse,
    type FileListEntry,
    type FilesResponse,
    type MultipartCompleteResponse,
    type UploadCapabilities,
  } from '../types';

  type Filters = { q: string; space: string; kind: string };
  interface Props {
    request: <T>(path: string) => Promise<T>;
    csrfToken: string;
    uploadCapabilities: UploadCapabilities | null;
    overview: ContentOverviewResponse | null;
    filters: Filters;
    searchInput?: HTMLInputElement;
    onFilters: (next: Filters) => void;
    onFlash: (kind: 'ok' | 'err', text: string) => void;
    onOpenDocument: (id: string) => void;
    onUploaded: (result: MultipartCompleteResponse) => Promise<void>;
    onLightboxChange: (open: boolean) => void;
    isDesktopRail: boolean;
    showRailExpand: boolean;
    onExpandRail: () => void;
    onOpenCommandPalette: () => void;
  }

  let {
    request,
    csrfToken,
    uploadCapabilities,
    overview,
    filters,
    searchInput = $bindable(),
    onFilters,
    onFlash,
    onOpenDocument,
    onUploaded,
    onLightboxChange,
    isDesktopRail,
    showRailExpand,
    onExpandRail,
    onOpenCommandPalette,
  }: Props = $props();

  let files = $state<FileListEntry[]>([]);
  let cursor = $state<string | null>(null);
  let loading = $state(true);
  let error = $state('');
  let preview = $state<ContentFile | null>(null);
  let picking = $state(false);
  let droppedFile = $state<File | null>(null);
  let dragDepth = $state(0);
  let uploading = $state(false);
  let refresh = $state(0);
  let sequence = 0;

  const canAccess = $derived(overview?.can_access_vault !== false);
  const filtered = $derived(Boolean(filters.q.trim() || filters.kind || filters.space));
  const hasRemovableChips = $derived(Boolean(filters.kind || filters.space));
  const showUpload = $derived(canShowAttachmentUploader(true, canAccess, uploadCapabilities));
  const circleSet = $derived(new Set((overview?.circles ?? []).map((c) => c.circle)));

  const KIND_LABELS: Record<string, string> = {
    '': 'All types',
    pdf: 'PDFs',
    image: 'Images',
    text: 'Text',
    other: 'Other',
  };

  const spaceMenuOptions = $derived.by<DropdownOption[]>(() => {
    const opts: DropdownOption[] = [
      {
        value: '',
        label: 'All spaces',
        icon: 'layers',
        checked: filters.space === '',
      },
    ];
    for (const sp of overview?.spaces ?? []) {
      const isCircle = circleSet.has(sp.space);
      opts.push({
        value: sp.space,
        label: sp.space,
        detail: isCircle ? 'Circle' : 'Personal',
        icon: isCircle ? 'users' : 'user',
        checked: filters.space === sp.space,
      });
    }
    return opts;
  });

  const typeMenuOptions = $derived<DropdownOption[]>([
    { value: '', label: 'All types', checked: filters.kind === '' },
    { value: 'pdf', label: 'PDFs', checked: filters.kind === 'pdf' },
    { value: 'image', label: 'Images', checked: filters.kind === 'image' },
    { value: 'text', label: 'Text', checked: filters.kind === 'text' },
    { value: 'other', label: 'Other', checked: filters.kind === 'other' },
  ]);

  const query = $derived.by(() => {
    const params = new URLSearchParams();
    if (filters.q.trim()) params.set('q', filters.q.trim());
    if (filters.space) params.set('space', filters.space);
    if (filters.kind) params.set('kind', filters.kind);
    return params.toString();
  });

  async function load(params: string, before: string | null) {
    const id = ++sequence;
    loading = true;
    error = '';
    const url = new URLSearchParams(params);
    if (before) url.set('before', before);
    try {
      const result = await request<FilesResponse>(`/api/content/files?${url}`);
      if (id !== sequence) return;
      files = before ? [...files, ...result.files] : result.files;
      cursor = result.next_cursor;
    } catch (err) {
      if (id === sequence) error = errorMessage(err, 'Unable to load files.');
    } finally {
      if (id === sequence) loading = false;
    }
  }

  $effect(() => {
    void refresh;
    const params = query;
    const hasSearch = Boolean(filters.q.trim());
    preview = null;
    error = '';
    if (!canAccess) {
      files = [];
      cursor = null;
      loading = false;
      return;
    }
    loading = true;
    if (!hasSearch) {
      void load(params, null);
      return () => {
        sequence++;
      };
    }
    const timer = setTimeout(() => void load(params, null), 240);
    return () => {
      sequence++;
      clearTimeout(timer);
    };
  });

  $effect(() => {
    onLightboxChange(preview !== null);
    return () => onLightboxChange(false);
  });

  function clearFilters() {
    onFilters({ q: '', space: '', kind: '' });
  }

  function handleSearchKeydown(event: KeyboardEvent) {
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      if (filters.q) {
        onFilters({ ...filters, q: '' });
      } else {
        searchInput?.blur();
      }
    }
  }

  function hasDraggedFiles(event: DragEvent): boolean {
    const dt = event.dataTransfer;
    if (!dt) return false;
    return Array.from(dt.types ?? []).includes('Files');
  }

  function handleViewDragEnter(event: DragEvent) {
    if (!showUpload || !hasDraggedFiles(event)) return;
    event.preventDefault();
    dragDepth += 1;
  }

  function handleViewDragOver(event: DragEvent) {
    if (!showUpload || !hasDraggedFiles(event)) return;
    event.preventDefault();
    if (event.dataTransfer) event.dataTransfer.dropEffect = 'copy';
  }

  function handleViewDragLeave(event: DragEvent) {
    if (!hasDraggedFiles(event)) return;
    event.preventDefault();
    dragDepth = Math.max(0, dragDepth - 1);
  }

  function handleViewDrop(event: DragEvent) {
    if (!showUpload || !hasDraggedFiles(event)) return;
    event.preventDefault();
    dragDepth = 0;
    const file = event.dataTransfer?.files?.[0] ?? null;
    if (!file) return;
    droppedFile = file;
    picking = true;
  }

  async function uploaded(result: MultipartCompleteResponse) {
    await onUploaded(result);
    picking = false;
    droppedFile = null;
    uploading = false;
    clearFilters();
    refresh++;
  }
</script>

<div
  class="collection-view files-drop-host"
  role="region"
  aria-label="Files library"
  ondragenter={handleViewDragEnter}
  ondragover={handleViewDragOver}
  ondragleave={handleViewDragLeave}
  ondrop={handleViewDrop}
>
  {#if isDesktopRail}
    <div class="canvas-topbar">
      <div class="canvas-topbar-inner">
        <div class="canvas-topbar-left">
          {#if showRailExpand}
            <button
              type="button"
              class="rail-icon-btn"
              aria-label="Show navigation sidebar"
              title="Show sidebar ([)"
              onclick={onExpandRail}
            >
              <Icon name="sidebar" size="sm" />
            </button>
          {/if}

          <nav class="topbar-breadcrumbs topbar-breadcrumbs-primary" aria-label="Files scope">
            <span class="topbar-title-crumb">Files</span>
            <span class="topbar-crumb-sep" aria-hidden="true">/</span>
            <div class="topbar-scope-menu">
              <DropdownMenu
                label={filters.space || 'All spaces'}
                ariaLabel="Switch space scope"
                options={spaceMenuOptions}
                variant="ghost"
                align="left"
                onSelect={(val) => onFilters({ ...filters, space: val })}
              />
            </div>
          </nav>
        </div>

        <div class="canvas-topbar-center">
          <button
            type="button"
            class="topbar-center-search-btn"
            aria-label="Search everything and jump"
            title="Search everything & jump (&#x2318;K)"
            onclick={onOpenCommandPalette}
          >
            <span class="topbar-center-search-left">
              <Icon name="search" size="sm" />
              <span>Search or jump...</span>
            </span>
            <kbd class="global-search-kbd" aria-hidden="true">&#x2318;K</kbd>
          </button>
        </div>

        <div class="canvas-topbar-right">
          {#if canAccess}
            <DropdownMenu
              label={filters.kind ? KIND_LABELS[filters.kind] ?? 'Type' : 'Type'}
              icon="filter"
              ariaLabel="Filter files by type"
              sheetTitle="File type"
              options={typeMenuOptions}
              variant="secondary"
              align="right"
              active={Boolean(filters.kind)}
              onSelect={(val) => onFilters({ ...filters, kind: val })}
            />

            {#if showUpload}
              <button
                class="btn btn-sm"
                class:btn-primary={!picking}
                type="button"
                aria-expanded={picking}
                disabled={uploading}
                onclick={() => {
                  picking = !picking;
                  if (!picking) droppedFile = null;
                }}
              >
                <Icon name={picking ? 'close' : 'upload'} size="sm" />
                <span>{picking ? 'Cancel' : 'Upload'}</span>
              </button>
            {/if}
          {/if}
        </div>
      </div>
    </div>
  {/if}

  <div class="collection-canvas">
    {#if !canAccess}
      <section class="surface-box empty-state">
        <FolderMascot scene="empty" />
        <h2>Vault access required</h2>
        <p>Vault access is required to view attachments.</p>
      </section>
    {:else}
      {#if !isDesktopRail}
        <div class="collection-filterbar">
          <div class="collection-menus collection-menus-mobile">
            <DropdownMenu
              label={filters.space || 'All spaces'}
              ariaLabel="Switch space scope"
              sheetTitle="Space"
              options={spaceMenuOptions}
              variant="secondary"
              align="left"
              active={Boolean(filters.space)}
              onSelect={(val) => onFilters({ ...filters, space: val })}
            />
            <DropdownMenu
              label={filters.kind ? KIND_LABELS[filters.kind] ?? 'Type' : 'Type'}
              icon="filter"
              ariaLabel="Filter files by type"
              sheetTitle="File type"
              options={typeMenuOptions}
              variant="secondary"
              align="left"
              active={Boolean(filters.kind)}
              onSelect={(val) => onFilters({ ...filters, kind: val })}
            />
            {#if showUpload}
              <button
                class="btn btn-sm"
                class:btn-primary={!picking}
                type="button"
                aria-expanded={picking}
                disabled={uploading}
                onclick={() => {
                  picking = !picking;
                  if (!picking) droppedFile = null;
                }}
              >
                <Icon name={picking ? 'close' : 'upload'} size="sm" />
                <span>{picking ? 'Cancel' : 'Upload'}</span>
              </button>
            {/if}
          </div>

          <div class="collection-search-wrap collection-keyword-row">
            <span class="collection-search-icon" aria-hidden="true">
              <Icon name="filter" size="sm" />
            </span>
            <input
              bind:this={searchInput}
              type="text"
              data-inline-filter="true"
              class="collection-search-input"
              maxlength="200"
              value={filters.q}
              oninput={(e) => onFilters({ ...filters, q: e.currentTarget.value })}
              onkeydown={handleSearchKeydown}
              placeholder="Filter files or indexed text..."
              aria-label="Search files"
            />
            {#if filters.q}
              <button
                type="button"
                class="search-clear"
                aria-label="Clear file search"
                onmousedown={(e) => e.preventDefault()}
                onclick={() => onFilters({ ...filters, q: '' })}
              >
                <Icon name="close" size="sm" />
              </button>
            {/if}
          </div>
        </div>
      {/if}

      <div class="files-intro-row">
        <p class="files-subnote">
          Attachments across your documents. Files marked secret need your approval before an agent can download them.
        </p>
        {#if isDesktopRail}
          <div class="collection-search-wrap files-inline-filter">
            <span class="collection-search-icon" aria-hidden="true">
              <Icon name="filter" size="sm" />
            </span>
            <input
              bind:this={searchInput}
              type="text"
              data-inline-filter="true"
              class="collection-search-input"
              maxlength="200"
              value={filters.q}
              oninput={(e) => onFilters({ ...filters, q: e.currentTarget.value })}
              onkeydown={handleSearchKeydown}
              placeholder="Filter files or text..."
              aria-label="Search files"
            />
            {#if filters.q}
              <button
                type="button"
                class="search-clear"
                aria-label="Clear file search"
                onmousedown={(e) => e.preventDefault()}
                onclick={() => onFilters({ ...filters, q: '' })}
              >
                <Icon name="close" size="sm" />
              </button>
            {/if}
          </div>
        {/if}
      </div>

      {#if dragDepth > 0 && showUpload}
        <div class="files-view-drop-banner" role="status">
          <Icon name="upload" size="sm" />
          <span>Drop file to upload</span>
        </div>
      {/if}

      {#if picking && uploadCapabilities}
        <div class="files-upload-panel">
          <FileUploadPicker
            {request}
            {csrfToken}
            uploads={uploadCapabilities}
            initialFile={droppedFile}
            {onFlash}
            onUploaded={uploaded}
            onBusyChange={(value) => (uploading = value)}
            onCancel={() => {
              droppedFile = null;
            }}
          />
        </div>
      {/if}

      {#if hasRemovableChips}
        <div class="collection-active-chips" aria-label="Active filters">
          {#if filters.space}
            <button
              type="button"
              class="active-filter-pill"
              onclick={() => onFilters({ ...filters, space: '' })}
            >
              <span>Space: {filters.space}</span>
              <Icon name="close" size="sm" />
            </button>
          {/if}
          {#if filters.kind}
            <button
              type="button"
              class="active-filter-pill"
              onclick={() => onFilters({ ...filters, kind: '' })}
            >
              <span>{KIND_LABELS[filters.kind] ?? filters.kind}</span>
              <Icon name="close" size="sm" />
            </button>
          {/if}
          <button
            type="button"
            class="inline-link collection-reset-link"
            onclick={clearFilters}
          >
            Clear all
          </button>
        </div>
      {/if}

      {#if error}
        <div class="flash flash-err" role="alert">
          <span class="flash-content">
            <span class="flash-icon"><Icon name="alert" size="sm" /></span>
            <span>{error}</span>
          </span>
          <button type="button" class="btn btn-sm" onclick={() => load(query, cursor)}>
            Retry
          </button>
        </div>
      {/if}

      {#if loading && files.length === 0}
        <div class="loading-box" role="status">Loading files...</div>
      {:else if files.length === 0}
        {#if filtered}
          <section class="surface-box empty-state">
            <FolderMascot scene="search" />
            <h2>No matching files</h2>
            <p>Try a different search or clear your filters.</p>
            <button type="button" class="btn" onclick={clearFilters}>
              Clear all
            </button>
          </section>
        {:else}
          <section class="surface-box empty-state">
            <FolderMascot scene="empty" />
            <h2>No files attached yet</h2>
            <p>Files attached to documents you can access will appear here.</p>
          </section>
        {/if}
      {:else}
        <section class="doc-table files-collection-table" aria-label="Files">
          <div class="doc-table-head files-lib-grid" role="row">
            <div class="doc-col-title" role="columnheader">
              <span class="col-static-label">File</span>
            </div>
            <div class="doc-col-space" role="columnheader">
              <span class="col-static-label">Space</span>
            </div>
            <div class="files-col-type" role="columnheader">
              <span class="col-static-label">Type</span>
            </div>
            <div class="files-col-size" role="columnheader">
              <span class="col-static-label">Size</span>
            </div>
            <div class="doc-col-updated" role="columnheader">
              <span class="col-static-label">Added</span>
            </div>
            <div class="files-col-actions" role="columnheader">
              <span class="col-static-label">Actions</span>
            </div>
          </div>

          {#each files as file (file.id)}
            <div class="doc-table-row files-lib-grid" role="row">
              <div class="doc-col-title" role="cell">
                <div class="files-title-cell">
                  <div class="doc-row-title-line">
                    {#if isPreviewableFile(file)}
                      <button
                        type="button"
                        class="doc-row-title files-name-btn"
                        title="Preview {file.filename}"
                        onclick={() => (preview = file)}
                      >
                        {file.filename}
                      </button>
                    {:else}
                      <span class="doc-row-title">{file.filename}</span>
                    {/if}
                    {#if file.is_secret}
                      <span class="files-secret-pill" title="Protected secret file">
                        <Icon name="lock" size="sm" />
                        <span>Secret</span>
                      </span>
                    {/if}
                  </div>

                  <button
                    type="button"
                    class="doc-row-snippet files-parent-btn"
                    title="Open {file.title}"
                    onclick={() => onOpenDocument(file.document_id)}
                  >
                    {file.title}
                  </button>

                  {#if file.page}
                    <span class="files-page-excerpt">
                      Page {file.page}{#if file.excerpt} &middot; {file.excerpt}{/if}
                    </span>
                  {/if}
                </div>
              </div>

              <div class="doc-col-space" role="cell">
                <code class="doc-space-code">{file.space}</code>
              </div>

              <div class="files-col-type" role="cell">
                <span class="doc-tag-token files-type-token">{formatFileTypeLabel(file)}</span>
              </div>

              <div class="files-col-size tabular" role="cell">
                {file.size_bytes === null ? '-' : formatBytes(file.size_bytes)}
              </div>

              <div class="doc-col-updated tabular" role="cell">
                <time datetime={file.created_at}>{formatRelativePast(file.created_at)}</time>
              </div>

              <div class="files-col-actions" role="cell">
                {#if isPreviewableFile(file)}
                  <button
                    type="button"
                    class="icon-btn"
                    title="Preview"
                    aria-label="Preview {file.filename}"
                    onclick={() => (preview = file)}
                  >
                    <Icon name="eye" size="sm" />
                  </button>
                {/if}
                {#if file.downloadable}
                  <a
                    class="icon-btn"
                    href="/api/content/files/{encodeURIComponent(file.id)}"
                    download={file.filename}
                    title="Download"
                    aria-label="Download {file.filename}"
                  >
                    <Icon name="download" size="sm" />
                  </a>
                {:else}
                  <span class="files-ref-note">Ref</span>
                {/if}
              </div>
            </div>
          {/each}
        </section>

        <div class="files-table-footer">
          <span class="hint tabular" role="status">
            {loading ? 'Updating...' : `${files.length} ${files.length === 1 ? 'file' : 'files'} shown`}
          </span>
          {#if cursor}
            <button
              type="button"
              class="btn btn-sm"
              disabled={loading}
              onclick={() => load(query, cursor)}
            >
              {loading ? 'Loading...' : 'Load more'}
            </button>
          {/if}
        </div>
      {/if}
    {/if}
  </div>
</div>

{#if preview}
  <FilePreviewModal
    file={preview}
    {files}
    {request}
    onSelectFile={(file) => (preview = file)}
    onClose={() => (preview = null)}
    onCopyError={() => onFlash('err', 'Unable to copy text.')}
  />
{/if}

<style>
  .files-subnote {
    margin: 0 0 12px;
    font-size: 12.5px;
    color: var(--muted);
    line-height: 1.45;
  }

  .files-upload-panel {
    margin-bottom: 14px;
  }

  .files-view-drop-banner {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    margin-bottom: 14px;
    padding: 14px 16px;
    border: 1px dashed var(--focus);
    border-radius: var(--radius);
    background: color-mix(in srgb, var(--focus) 8%, var(--surface));
    color: var(--focus);
    font-size: 13px;
    font-weight: 500;
  }

  .files-lib-grid {
    grid-template-columns: minmax(220px, 1fr) 84px 72px 76px 84px 68px;
  }

  .files-title-cell {
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
  }

  .files-name-btn,
  .files-parent-btn {
    border: none;
    background: transparent;
    padding: 0;
    margin: 0;
    font-family: inherit;
    text-align: left;
    cursor: pointer;
    max-width: 100%;
  }

  .files-name-btn:hover,
  .files-parent-btn:hover {
    text-decoration: underline;
    color: var(--fg);
  }

  .files-secret-pill {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    height: 19px;
    padding: 0 6px;
    border-radius: 999px;
    border: 1px solid var(--border-input);
    background: var(--surface-subtle);
    color: var(--muted);
    font-size: 11px;
    font-weight: 500;
    flex-shrink: 0;
  }

  .files-secret-pill :global(.icon-sm) {
    width: 11px;
    height: 11px;
  }

  .files-page-excerpt {
    font-size: 12px;
    color: var(--subtle);
    overflow-wrap: anywhere;
  }

  .files-col-type {
    display: flex;
    align-items: center;
    min-width: 0;
  }

  .files-type-token {
    cursor: default;
    pointer-events: none;
  }

  .files-col-size {
    font-size: 12px;
    color: var(--muted);
    text-align: right;
    white-space: nowrap;
  }

  .files-col-actions {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: 2px;
  }

  .files-col-actions .col-static-label {
    text-align: right;
  }

  .files-ref-note {
    font-size: 11.5px;
    color: var(--subtle);
  }

  .files-table-footer {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 14px 10px 0;
  }

  @media (max-width: 959px) {
    .files-lib-grid {
      grid-template-columns: minmax(180px, 1fr) 76px 76px 64px;
    }
    .files-col-type,
    .files-collection-table :global(.doc-col-updated) {
      display: none;
    }
  }

  @media (max-width: 639px) {
    .files-lib-grid {
      grid-template-columns: minmax(0, 1fr) auto;
    }
    .files-collection-table :global(.doc-table-head) {
      display: none;
    }
    .files-collection-table :global(.doc-col-space),
    .files-col-size {
      display: none;
    }
  }
</style>
