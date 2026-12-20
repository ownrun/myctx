<script lang="ts">
  import Icon from '../Icon.svelte';
  import { isPreviewableFile } from '../lib/fileDisplay';
  import {
    copyValue,
    errorMessage,
    formatBytes,
    type ContentFile,
    type ContentFileTextResponse,
  } from '../types';

  interface Props {
    file: ContentFile | null;
    files: ContentFile[];
    request: <T>(path: string) => Promise<T>;
    onSelectFile: (file: ContentFile) => void;
    onClose: () => void;
    onCopyError: () => void;
  }

  let { file, files, request, onSelectFile, onClose, onCopyError }: Props = $props();

  let textCache = $state<Record<string, ContentFileTextResponse>>({});
  let textLoadingId = $state<string | null>(null);
  let textError = $state<string | null>(null);
  let copiedText = $state(false);
  let copyTimer: ReturnType<typeof setTimeout> | null = null;
  let fetchSeq = 0;

  const previewableFiles = $derived(files.filter((f) => isPreviewableFile(f)));
  const activeIdx = $derived(
    file ? previewableFiles.findIndex((f) => f.id === file.id) : -1,
  );
  const canNavigate = $derived(previewableFiles.length > 1 && activeIdx >= 0);

  $effect(() => {
    const active = file;
    textError = null;
    copiedText = false;
    if (!active || active.preview_kind !== 'text') {
      textLoadingId = null;
      return;
    }
    if (textCache[active.id]) {
      textLoadingId = null;
      return;
    }

    const seq = ++fetchSeq;
    const targetId = active.id;
    textLoadingId = targetId;

    void request<ContentFileTextResponse>(
      `/api/content/files/${encodeURIComponent(targetId)}/text`,
    )
      .then((res) => {
        if (seq !== fetchSeq) return;
        textCache = { ...textCache, [targetId]: res };
      })
      .catch((err) => {
        if (seq !== fetchSeq) return;
        textError = errorMessage(err, 'Unable to load text preview.');
      })
      .finally(() => {
        if (seq === fetchSeq) textLoadingId = null;
      });
  });

  $effect(() => {
    return () => {
      if (copyTimer !== null) clearTimeout(copyTimer);
    };
  });

  function stepFile(delta: -1 | 1) {
    if (!canNavigate) return;
    const len = previewableFiles.length;
    const next = previewableFiles[(activeIdx + delta + len) % len];
    if (next) onSelectFile(next);
  }

  function handleWindowKeydown(event: KeyboardEvent) {
    if (!file) return;
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      onClose();
    } else if (event.key === 'ArrowLeft' && canNavigate) {
      event.preventDefault();
      stepFile(-1);
    } else if (event.key === 'ArrowRight' && canNavigate) {
      event.preventDefault();
      stepFile(1);
    }
  }

  async function handleCopyText(text: string) {
    const ok = await copyValue(text);
    if (!ok) {
      onCopyError();
      return;
    }
    copiedText = true;
    if (copyTimer !== null) clearTimeout(copyTimer);
    copyTimer = setTimeout(() => {
      copiedText = false;
      copyTimer = null;
    }, 1500);
  }
</script>

<svelte:window onkeydown={handleWindowKeydown} />

{#if file}
  {@const sizeLabel = formatBytes(file.size_bytes)}
  {@const activeText = file.preview_kind === 'text' ? (textCache[file.id] ?? null) : null}
  <div class="modal-layer lightbox-layer">
    <button
      type="button"
      class="scrim"
      tabindex="-1"
      aria-label="Close file preview"
      onclick={onClose}
    ></button>
    <div
      class="lightbox-dialog file-preview-dialog {file.preview_kind === 'pdf'
        ? 'file-preview-dialog-pdf'
        : ''}"
      role="dialog"
      aria-modal="true"
      aria-label={file.filename}
    >
      <div class="lightbox-head">
        <div class="lightbox-title-group">
          <span class="lightbox-title mono-wrap">{file.filename}</span>
          <span class="lightbox-sub tabular">
            {file.mime_type}{sizeLabel ? ` \u00B7 ${sizeLabel}` : ''}
            {#if canNavigate}
              &middot; {activeIdx + 1} / {previewableFiles.length}
            {/if}
          </span>
        </div>

        <div class="lightbox-actions">
          {#if canNavigate}
            <button
              type="button"
              class="icon-btn"
              aria-label="Previous file"
              title="Previous (Left arrow)"
              onclick={() => stepFile(-1)}
            >
              <Icon name="arrow-left" size="sm" />
            </button>
            <button
              type="button"
              class="icon-btn"
              aria-label="Next file"
              title="Next (Right arrow)"
              onclick={() => stepFile(1)}
            >
              <Icon name="arrow-right" size="sm" />
            </button>
          {/if}

          {#if file.preview_kind === 'pdf'}
            <a
              class="btn btn-sm"
              href="/api/content/files/{encodeURIComponent(file.id)}?inline=1{file.page ? `#page=${file.page}` : ''}"
              target="_blank"
              rel="noopener noreferrer"
            >
              <Icon name="external" size="sm" />
              <span>New tab</span>
            </a>
          {/if}

          {#if activeText}
            <button
              type="button"
              class="btn btn-sm {copiedText ? 'btn-active-subtle' : ''}"
              onclick={() => void handleCopyText(activeText.text)}
            >
              <Icon name={copiedText ? 'check' : 'copy'} size="sm" />
              <span>{copiedText ? 'Copied' : 'Copy'}</span>
            </button>
          {/if}

          {#if file.downloadable}
            <a
              class="btn btn-sm"
              href="/api/content/files/{encodeURIComponent(file.id)}"
              download={file.filename}
            >
              <Icon name="download" size="sm" />
              <span>Download</span>
            </a>
          {/if}

          <button
            type="button"
            class="icon-btn"
            aria-label="Close preview"
            onclick={onClose}
          >
            <Icon name="close" size="sm" />
          </button>
        </div>
      </div>

      <div class="file-preview-stage">
        {#if file.preview_kind === 'image'}
          <img
            class="lightbox-img"
            src="/api/content/files/{encodeURIComponent(file.id)}?inline=1"
            alt={file.description || file.filename}
          />
        {:else if file.preview_kind === 'pdf'}
          <iframe
            class="file-preview-pdf"
            title={file.filename}
            src="/api/content/files/{encodeURIComponent(file.id)}?inline=1{file.page ? `#page=${file.page}` : ''}"
          ></iframe>
        {:else if file.preview_kind === 'text'}
          {#if textLoadingId === file.id}
            <div class="preview-status">Loading text preview...</div>
          {:else if textError}
            <div class="preview-status preview-status-err">{textError}</div>
          {:else if activeText}
            <div class="file-preview-text-wrap">
              <pre class="text-preview-pre file-preview-text"><code>{activeText.text}</code></pre>
              {#if activeText.truncated}
                <div class="preview-truncated-note tabular">
                  Showing first 64 KB of {formatBytes(activeText.total_bytes)}. Download the file for complete contents.
                </div>
              {/if}
            </div>
          {/if}
        {/if}
      </div>

      {#if file.description}
        <p class="lightbox-caption">{file.description}</p>
      {/if}
    </div>
  </div>
{/if}
