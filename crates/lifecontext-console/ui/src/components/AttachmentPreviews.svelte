<script lang="ts">
  import Icon from '../Icon.svelte';
  import AttachmentUploader from './AttachmentUploader.svelte';
  import { canShowAttachmentUploader } from '../lib/multipartUpload';
  import {
    errorMessage,
    copyValue,
    formatBytes,
    type ContentFile,
    type ContentFileTextResponse,
    type MultipartCompleteResponse,
    type UploadCapabilities,
  } from '../types';

  interface Props {
    itemId: string;
    files: ContentFile[];
    request: <T>(path: string) => Promise<T>;
    onCopyError: () => void;
    onLightboxChange?: (open: boolean) => void;
    canUpload?: boolean;
    canAccessVault?: boolean;
    csrfToken?: string;
    uploadCapabilities?: UploadCapabilities | null;
    onFileUploaded?: (result: MultipartCompleteResponse) => Promise<void> | void;
    onFlash?: (kind: 'ok' | 'err', text: string) => void;
  }

  let {
    itemId,
    files,
    request,
    onCopyError,
    onLightboxChange,
    canUpload = false,
    canAccessVault = false,
    csrfToken = '',
    uploadCapabilities = null,
    onFileUploaded,
    onFlash,
  }: Props = $props();

  let copiedId = $state<string | null>(null);
  let copyTimer: ReturnType<typeof setTimeout> | null = null;
  let openPreviewIds = $state<Set<string>>(new Set());
  let textPreviews = $state<Record<string, ContentFileTextResponse>>({});
  let textLoadingIds = $state<Set<string>>(new Set());
  let textErrors = $state<Record<string, string>>({});
  let lightboxFile = $state<ContentFile | null>(null);
  let lastItemId = '';
  let fetchGeneration = 0;

  $effect(() => {
    if (itemId !== lastItemId) {
      lastItemId = itemId;
      fetchGeneration++;
      openPreviewIds = new Set();
      textPreviews = {};
      textLoadingIds = new Set();
      textErrors = {};
      if (lightboxFile !== null) {
        lightboxFile = null;
        onLightboxChange?.(false);
      }
    }
  });

  const showUploader = $derived(
    canShowAttachmentUploader(canUpload, canAccessVault, uploadCapabilities),
  );

  const imageFiles = $derived(
    files.filter((f) => f.downloadable && f.preview_kind === 'image'),
  );
  const nonImageFiles = $derived(
    files.filter((f) => !(f.downloadable && f.preview_kind === 'image')),
  );

  function openLightbox(file: ContentFile) {
    lightboxFile = file;
    onLightboxChange?.(true);
  }

  function closeLightbox() {
    if (lightboxFile !== null) {
      lightboxFile = null;
      onLightboxChange?.(false);
    }
  }

  function handleWindowKeydown(event: KeyboardEvent) {
    if (event.key === 'Escape' && lightboxFile !== null) {
      event.preventDefault();
      event.stopPropagation();
      closeLightbox();
    }
  }

  async function handleCopy(key: string, value: string) {
    const ok = await copyValue(value);
    if (!ok) {
      onCopyError();
      return;
    }
    if (copyTimer !== null) clearTimeout(copyTimer);
    copiedId = key;
    copyTimer = setTimeout(() => {
      copiedId = null;
      copyTimer = null;
    }, 1500);
  }

  async function togglePreview(file: ContentFile) {
    const next = new Set(openPreviewIds);
    if (next.has(file.id)) {
      next.delete(file.id);
      openPreviewIds = next;
      return;
    }
    next.add(file.id);
    openPreviewIds = next;

    if (file.preview_kind === 'text' && !textPreviews[file.id] && !textLoadingIds.has(file.id)) {
      const gen = fetchGeneration;
      const loadingNext = new Set(textLoadingIds);
      loadingNext.add(file.id);
      textLoadingIds = loadingNext;

      const errNext = { ...textErrors };
      delete errNext[file.id];
      textErrors = errNext;

      try {
        const res = await request<ContentFileTextResponse>(
          `/api/content/files/${encodeURIComponent(file.id)}/text`,
        );
        if (gen !== fetchGeneration) return;
        textPreviews = { ...textPreviews, [file.id]: res };
      } catch (err) {
        if (gen !== fetchGeneration) return;
        textErrors = {
          ...textErrors,
          [file.id]:
            errorMessage(err, 'Unable to load text preview.'),
        };
      } finally {
        if (gen === fetchGeneration) {
          const doneNext = new Set(textLoadingIds);
          doneNext.delete(file.id);
          textLoadingIds = doneNext;
        }
      }
    }
  }
</script>

<svelte:window onkeydown={handleWindowKeydown} />

{#if files.length > 0 || showUploader}
  <section class="section-block attachments-section">
    <div class="section-head">
      <h2>Attachments</h2>
    </div>

    {#if showUploader && uploadCapabilities}
      <AttachmentUploader
        {itemId}
        {csrfToken}
        uploads={uploadCapabilities}
        onUploaded={async (res) => {
          if (onFileUploaded) await onFileUploaded(res);
        }}
        onFlash={(kind, text) => {
          onFlash?.(kind, text);
        }}
      />
    {/if}

    {#if imageFiles.length > 0}
      <div class="image-gallery">
        {#each imageFiles as file (file.id)}
          {@const sizeLabel = formatBytes(file.size_bytes)}
          <div class="image-thumb-card">
            <button
              type="button"
              class="image-thumb-trigger"
              onclick={() => openLightbox(file)}
              aria-label="Preview {file.filename}"
            >
              <img
                class="image-thumb-img"
                src="/api/content/files/{encodeURIComponent(file.id)}?inline=1"
                alt={file.description || file.filename}
                loading="lazy"
              />
            </button>
            <div class="image-thumb-foot">
              <div class="image-thumb-meta">
                <span class="image-thumb-name mono-wrap" title={file.filename}>
                  {file.filename}
                </span>
                {#if sizeLabel}
                  <span class="image-thumb-size tabular">{sizeLabel}</span>
                {/if}
              </div>
              <a
                class="icon-btn"
                href="/api/content/files/{encodeURIComponent(file.id)}"
                download={file.filename}
                aria-label="Download {file.filename}"
                title="Download"
              >
                <Icon name="download" size="sm" />
              </a>
            </div>
          </div>
        {/each}
      </div>
    {/if}

    {#if nonImageFiles.length > 0}
      <div class="flush-list">
        {#each nonImageFiles as file (file.id)}
          {@const sizeLabel = formatBytes(file.size_bytes)}
          {@const canInlinePreview =
            file.downloadable &&
            (file.preview_kind === 'pdf' || file.preview_kind === 'text')}
          {@const isOpen = openPreviewIds.has(file.id)}
          {@const textData = textPreviews[file.id] ?? null}
          {@const textBusy = textLoadingIds.has(file.id)}
          {@const textErr = textErrors[file.id] ?? null}
          <div class="attachment-block flush-attachment-block">
            <div class="flush-row attachment-row">
              <div class="row-main">
                <span class="row-title mono-wrap">{file.filename}</span>
                <span class="row-sub tabular">
                  {file.mime_type}{sizeLabel ? ` \u00B7 ${sizeLabel}` : ''}
                  {#if file.description}
                    &middot; {file.description}
                  {/if}
                </span>
              </div>

              <div class="attachment-end">
                {#if canInlinePreview}
                  <button
                    type="button"
                    class="btn attachment-download {isOpen ? 'btn-active-subtle' : ''}"
                    aria-expanded={isOpen}
                    onclick={() => togglePreview(file)}
                  >
                    <Icon name="file-text" size="sm" />
                    <span>{isOpen ? 'Hide preview' : 'Preview'}</span>
                  </button>
                {/if}

                {#if file.downloadable}
                  <a
                    class="btn attachment-download"
                    href="/api/content/files/{encodeURIComponent(file.id)}"
                    download={file.filename}
                  >
                    <Icon name="download" size="sm" />
                    <span>Download</span>
                  </a>
                {:else if file.external_uri}
                  <code class="key-chip" title={file.external_uri}>
                    {file.external_uri}
                  </code>
                  <button
                    type="button"
                    class="btn btn-sm {copiedId === file.id ? 'btn-active-subtle' : ''}"
                    onclick={() =>
                      handleCopy(file.id, file.external_uri ?? '')}
                  >
                    <Icon
                      name={copiedId === file.id ? 'check' : 'copy'}
                      size="sm"
                    />
                    <span>{copiedId === file.id ? 'Copied' : 'Copy'}</span>
                  </button>
                {/if}
              </div>
            </div>

            {#if isOpen && file.preview_kind === 'pdf'}
              <div class="attachment-preview-panel">
                <div class="attachment-preview-bar">
                  <span class="micro-label">PDF Preview</span>
                  <a
                    class="inline-action-link"
                    href="/api/content/files/{encodeURIComponent(file.id)}?inline=1"
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    <Icon name="external" size="sm" />
                    <span>Open in new tab</span>
                  </a>
                </div>
                <iframe
                  class="pdf-preview-frame"
                  title={file.filename}
                  src="/api/content/files/{encodeURIComponent(file.id)}?inline=1"
                ></iframe>
              </div>
            {:else if isOpen && file.preview_kind === 'text'}
              <div class="attachment-preview-panel">
                {#if textBusy}
                  <div class="preview-status">Loading text preview...</div>
                {:else if textErr}
                  <div class="preview-status preview-status-err">{textErr}</div>
                {:else if textData}
                  <div class="attachment-preview-bar">
                    <span class="micro-label tabular">
                      {textData.mime_type} &middot; {formatBytes(textData.total_bytes)}
                    </span>
                    <button
                      type="button"
                      class="md-code-copy {copiedId === `txt:${file.id}` ? 'md-code-copy-done' : ''}"
                      onclick={() => handleCopy(`txt:${file.id}`, textData.text)}
                    >
                      <Icon
                        name={copiedId === `txt:${file.id}` ? 'check' : 'copy'}
                        size="sm"
                      />
                      <span>{copiedId === `txt:${file.id}` ? 'Copied' : 'Copy'}</span>
                    </button>
                  </div>
                  <pre class="text-preview-pre"><code>{textData.text}</code></pre>
                  {#if textData.truncated}
                    <div class="preview-truncated-note tabular">
                      Showing first 64 KB of {formatBytes(textData.total_bytes)}. Download the file for complete contents.
                    </div>
                  {/if}
                {/if}
              </div>
            {/if}
          </div>
        {/each}
      </div>
    {/if}
  </section>
{/if}

{#if lightboxFile}
  <div class="modal-layer lightbox-layer">
    <button
      type="button"
      class="scrim"
      tabindex="-1"
      aria-label="Close image preview"
      onclick={closeLightbox}
    ></button>
    <div
      class="lightbox-dialog"
      role="dialog"
      aria-modal="true"
      aria-label={lightboxFile.filename}
    >
      <div class="lightbox-head">
        <div class="lightbox-title-group">
          <span class="lightbox-title mono-wrap">{lightboxFile.filename}</span>
          <span class="lightbox-sub tabular">
            {lightboxFile.mime_type}{lightboxFile.size_bytes ? ` \u00B7 ${formatBytes(lightboxFile.size_bytes)}` : ''}
          </span>
        </div>
        <div class="lightbox-actions">
          <a
            class="btn attachment-download"
            href="/api/content/files/{encodeURIComponent(lightboxFile.id)}"
            download={lightboxFile.filename}
          >
            <Icon name="download" size="sm" />
            <span>Download</span>
          </a>
          <button
            type="button"
            class="icon-btn"
            aria-label="Close preview"
            onclick={closeLightbox}
          >
            <Icon name="close" size="sm" />
          </button>
        </div>
      </div>
      <div class="lightbox-body">
        <img
          class="lightbox-img"
          src="/api/content/files/{encodeURIComponent(lightboxFile.id)}?inline=1"
          alt={lightboxFile.description || lightboxFile.filename}
        />
      </div>
    </div>
  </div>
{/if}
