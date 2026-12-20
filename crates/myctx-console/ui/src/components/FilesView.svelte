<script lang="ts">
  import Icon from '../Icon.svelte';
  import FilePreviewModal from './FilePreviewModal.svelte';
  import FileUploadPicker from './FileUploadPicker.svelte';
  import { isPreviewableFile, formatFileTypeLabel } from '../lib/fileDisplay';
  import { canShowAttachmentUploader } from '../lib/multipartUpload';
  import {
    errorMessage, formatBytes, formatRelativePast, type ContentFile, type ContentOverviewResponse,
    type FileListEntry, type FilesResponse, type MultipartCompleteResponse, type UploadCapabilities,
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
    showRailExpand: boolean;
    onExpandRail: () => void;
  }

  let {
    request, csrfToken, uploadCapabilities, overview, filters, searchInput = $bindable(),
    onFilters, onFlash, onOpenDocument, onUploaded, onLightboxChange, showRailExpand, onExpandRail,
  }: Props = $props();
  let files = $state<FileListEntry[]>([]);
  let cursor = $state<string | null>(null);
  let loading = $state(true);
  let error = $state('');
  let preview = $state<ContentFile | null>(null);
  let picking = $state(false);
  let uploading = $state(false);
  let refresh = $state(0);
  let sequence = 0;
  const canAccess = $derived(overview?.can_access_vault !== false);
  const filtered = $derived(Boolean(filters.q || filters.kind || filters.space));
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
    files = [];
    cursor = null;
    preview = null;
    error = '';
    loading = true;
    if (!canAccess) return;
    const timer = setTimeout(() => void load(params, null), filters.q ? 240 : 0);
    return () => { sequence++; clearTimeout(timer); };
  });

  $effect(() => {
    onLightboxChange(preview !== null);
    return () => onLightboxChange(false);
  });

  function clearFilters() {
    onFilters({ q: '', space: '', kind: '' });
  }

  async function uploaded(result: MultipartCompleteResponse) {
    await onUploaded(result);
    picking = false;
    uploading = false;
    clearFilters();
    refresh++;
  }
</script>

<div class="library">
  <header>
    {#if showRailExpand}
      <button type="button" class="icon-btn" aria-label="Show navigation sidebar" onclick={onExpandRail}>
        <Icon name="sidebar" size="sm" />
      </button>
    {/if}
    <h1>Files</h1>
    {#if canShowAttachmentUploader(true, canAccess, uploadCapabilities)}
      <button class="btn" class:btn-primary={!picking} type="button" aria-expanded={picking}
        disabled={uploading} onclick={() => (picking = !picking)}>
        <Icon name={picking ? 'close' : 'upload'} size="sm" />
        {picking ? 'Cancel' : 'Upload file'}
      </button>
    {/if}
  </header>
  {#if !canAccess}
    <p>Vault access is required to view attachments.</p>
  {:else}
    {#if picking && uploadCapabilities}
      <FileUploadPicker {request} {csrfToken} uploads={uploadCapabilities}
        {onFlash} onUploaded={uploaded} onBusyChange={(value) => (uploading = value)} />
    {/if}
    <div class="filters">
      <input type="search" aria-label="Search files" placeholder="Search files, documents or indexed text"
        maxlength="200" bind:this={searchInput} value={filters.q}
        oninput={(e) => onFilters({ ...filters, q: e.currentTarget.value })} />
      <select aria-label="File type" value={filters.kind} onchange={(e) => onFilters({ ...filters, kind: e.currentTarget.value })}>
        <option value="">All types</option><option value="pdf">PDFs</option>
        <option value="image">Images</option><option value="text">Text</option><option value="other">Other</option>
      </select>
      <select aria-label="Document space" value={filters.space} onchange={(e) => onFilters({ ...filters, space: e.currentTarget.value })}>
        <option value="">All spaces</option>
        {#each overview?.spaces ?? [] as sp (sp.space)}
          <option value={sp.space}>{sp.space}</option>
        {/each}
      </select>
    </div>
    <div class="summary">
      <span role="status">{loading ? 'Loading files...' : `${files.length} file${files.length === 1 ? '' : 's'} shown`} &middot; Newest first</span>
      {#if filtered}<button type="button" class="btn btn-ghost btn-sm" onclick={clearFilters}>Clear filters</button>{/if}
    </div>
    <ul>
      {#each files as file (file.id)}
        <li>
          <span class="badge">{formatFileTypeLabel(file)}</span>
          <div class="details">
            {#if isPreviewableFile(file)}
              <button type="button" class="name" title="Preview" onclick={() => (preview = file)}>{file.filename}</button>
            {:else}
              <strong class="name">{file.filename}</strong>
            {/if}
            {#if file.is_secret}<strong>Secret file</strong>{/if}
            {#if file.page}
              <span class="excerpt">Page {file.page} &middot; {file.excerpt}</span>
            {/if}
            <button type="button" class="parent" onclick={() => onOpenDocument(file.document_id)}>{file.space} / {file.title}</button>
          </div>
          <div class="meta">
            <span>{file.size_bytes === null ? '' : formatBytes(file.size_bytes)}</span>
            <time datetime={file.created_at}>{formatRelativePast(file.created_at)}</time>
          </div>
          <div class="actions">
            {#if isPreviewableFile(file)}
              <button type="button" class="icon-btn" title="Preview" aria-label="Preview {file.filename}" onclick={() => (preview = file)}>
                <Icon name="eye" />
              </button>
            {/if}
            {#if file.downloadable}
              <a class="icon-btn" href="/api/content/files/{encodeURIComponent(file.id)}" download={file.filename}
                title="Download" aria-label="Download {file.filename}"><Icon name="download" /></a>
            {:else}
              <span>Reference only</span>
            {/if}
          </div>
        </li>
      {/each}
    </ul>
    {#if error}
      <p role="alert">{error}</p>
      <button type="button" class="btn" onclick={() => load(query, cursor)}>Retry</button>
    {:else if !loading && !files.length}
      <p class="empty">{filtered ? 'No files match these filters.' : 'Files attached to documents you can access will appear here.'}</p>
    {:else if cursor}
      <button type="button" class="btn more" disabled={loading} onclick={() => load(query, cursor)}>Load more</button>
    {/if}
  {/if}
</div>

{#if preview}
  <FilePreviewModal file={preview} {files} {request}
    onSelectFile={(file) => (preview = file)}
    onClose={() => (preview = null)}
    onCopyError={() => onFlash('err', 'Unable to copy text.')} />
{/if}

<style>
  .library { width: 100%; max-width: 1040px; margin: 0 auto; padding: 40px 48px; }
  header, .filters, .summary, .actions { display: flex; align-items: center; gap: 10px; }
  h1 { margin: 0 auto 0 0; font-size: 26px; letter-spacing: -0.035em; }
  .filters { margin: 22px 0 12px; flex-wrap: wrap; }
  input { flex: 1 1 260px; min-width: 0; }
  select { max-width: 200px; }
  .library :global(input[type="search"]), select { border: 1px solid var(--border-input); border-radius: var(--radius); padding: 0 12px; font: inherit; font-size: 14px; color: var(--fg); background: var(--input-bg); height: 38px; }
  .summary, .meta, .actions, .empty { font-size: 13px; color: var(--muted); }
  .summary { justify-content: space-between; min-height: 30px; }
  ul { margin: 6px 0 0; list-style: none; padding: 0; border-top: 1px solid var(--border); }
  li { display: grid; grid-template-columns: 46px minmax(0, 1fr) auto 88px; align-items: center; gap: 16px; padding: 16px 0; border-bottom: 1px solid var(--border); }
  .badge { text-align: center; padding: 10px 0; font-size: 11px; letter-spacing: 0.02em; font-weight: 600; background: var(--surface-subtle); border-radius: var(--radius); overflow: hidden; }
  .details, .meta { display: grid; gap: 4px; }
  .meta { text-align: right; }
  .actions { justify-content: flex-end; gap: 4px; text-align: right; }
  .name, .parent { background: none; text-align: left; padding: 0; color: var(--fg); font: inherit; border: 0; white-space: nowrap; text-overflow: ellipsis; overflow: hidden; }
  .excerpt { font-size: 13px; color: var(--muted); overflow-wrap: anywhere; }
  .name { font-size: 15px; font-weight: 550; }
  .parent { color: var(--muted); font-size: 13px; }
  button.name, .parent { cursor: pointer; }
  button.name:hover, .parent:hover { text-decoration: underline; }
  .empty, .more { display: block; text-align: center; margin: 32px auto; }
  @media (max-width: 740px) {
    .library { padding: 20px 16px; }
    input { flex-basis: 100%; }
    select { flex: 1; min-width: 0; max-width: none; }
    li { grid-template-columns: 40px minmax(0, 1fr) 72px; gap: 6px 10px; }
    .meta { display: flex; grid-column: 2; grid-row: 2; gap: 8px; flex-wrap: wrap; font-size: 12px; }
    .badge, .actions { grid-row: 1 / span 2; }
    .actions { grid-column: 3; }
  }
</style>
