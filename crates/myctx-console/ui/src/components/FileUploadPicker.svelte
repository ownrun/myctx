<script lang="ts">
  import { onDestroy } from 'svelte';
  import { uploadFileSingleShot } from '../lib/multipartUpload';
  import AttachmentUploader from './AttachmentUploader.svelte';
  import SecretFileOption from './SecretFileOption.svelte';
  import {
    errorMessage, type ContentDocumentSummary, type ContentDocumentsResponse,
    type MultipartCompleteResponse, type UploadCapabilities,
  } from '../types';

  interface Props {
    request: <T>(path: string) => Promise<T>;
    uploads: UploadCapabilities;
    csrfToken: string;
    onFlash: (kind: 'ok' | 'err', text: string) => void;
    onUploaded: (result: MultipartCompleteResponse) => Promise<void>;
    onBusyChange: (busy: boolean) => void;
  }
  let { request, uploads, csrfToken, onFlash, onUploaded, onBusyChange }: Props = $props();

  let isSecret = $state(false);
  let query = $state('');
  let offset = $state(0);
  let picker = $state<HTMLInputElement>();
  let pending = $state<File | null>(null);
  let filename = $state('');
  const validName = $derived(Boolean(filename.trim().replace(/^[. ]+/, '')) && !/[\\/]/.test(filename));
  const abort = new AbortController();
  onDestroy(() => abort.abort());

  function choosePrivate(file: File | undefined) {
    if (!file || busy) return;
    if (!file.size || file.size > uploads.max_blob_bytes) {
      onFlash('err', 'Choose a nonempty file within the upload limit.');
      return;
    }
    pending = file;
    filename = file.name;
  }

  async function savePrivate() {
    if (!pending || !validName || busy) return;
    busy = true;
    onBusyChange(true);
    try {
      const result = await uploadFileSingleShot({
        documentId: null, isSecret, file: pending, filename: filename.trim(), csrfToken, signal: abort.signal,
      });
      if (abort.signal.aborted) return;
      onFlash('ok', `Saved ${result.filename} as a private document.`);
      await onUploaded(result);
    } catch (err) {
      if (!abort.signal.aborted) onFlash('err', errorMessage(err, 'Check Files before retrying this upload.'));
    } finally {
      if (!abort.signal.aborted) {
        busy = false;
        onBusyChange(false);
      }
    }
  }
  let page = $state<ContentDocumentsResponse | null>(null);
  let selected = $state<ContentDocumentSummary | null>(null);
  let busy = $state(false);
  let error = $state('');

  $effect(() => {
    if (pending || selected) return;
    const params = new URLSearchParams({ limit: '8', offset: String(offset), sort: 'updated' });
    if (query.trim()) params.set('q', query.trim());
    page = null;
    error = '';
    let stale = false;
    const timer = setTimeout(async () => {
      try {
        const res = await request<ContentDocumentsResponse>(`/api/content/documents?${params}`);
        if (!stale) page = res;
      } catch (err) {
        if (!stale) error = errorMessage(err, 'Unable to load documents.');
      }
    }, query ? 250 : 0);
    return () => { stale = true; clearTimeout(timer); };
  });
</script>

<section aria-label="Upload destination">
  {#if pending}
    <SecretFileOption bind:checked={isSecret} disabled={busy} />
  {/if}
  {#if selected}
    <div class="destination">
      <strong>{selected.space} / {selected.title}</strong>
      <button type="button" class="btn btn-sm" disabled={busy} onclick={() => (selected = null)}>Change</button>
    </div>
    <p>People with access to this document and its attachments can open the file.</p>
    <AttachmentUploader
      documentId={selected.id} {csrfToken} {uploads} {onFlash} {onUploaded}
      onBusyChange={(value) => { busy = value; onBusyChange(value); }}
    />
  {:else if pending}
    <form onsubmit={(event) => { event.preventDefault(); void savePrivate(); }}>
      <div class="destination">
        <strong>{pending.name}</strong>
        <button type="button" class="btn btn-sm" disabled={busy} onclick={() => (pending = null)}>Change</button>
      </div>
      <label>Filename
        <input type="text" bind:value={filename} required disabled={busy} aria-describedby="private-note" />
      </label>
      <p id="private-note">Only you have access. The filename becomes the document title.</p>
      {#if !validName}
        <p role="alert">Enter a filename without slashes.</p>
      {/if}
      <button class="btn btn-primary" type="submit" disabled={busy || !validName}>
        {busy ? 'Uploading...' : 'Save privately'}
      </button>
    </form>
  {:else}
    {#if uploads.single_shot_enabled}
      <div class="new-private">
        <strong>New private document</strong>
        <p>Only you have access. You can rename the file before saving.</p>
        <input type="file" hidden bind:this={picker} aria-label="Choose a private file" disabled={busy}
          onchange={(event) => {
            const input = event.currentTarget;
            choosePrivate(input.files?.[0]);
            input.value = '';
          }} />
        <button class="btn btn-primary" type="button" disabled={busy} onclick={() => picker?.click()}>
          Choose file
        </button>
      </div>
    {/if}
    <strong>Attach to an existing document</strong>
    <input type="search" placeholder="Find a document" aria-label="Find a document" maxlength="200"
      bind:value={query} oninput={() => (offset = 0)} />
    {#if error}
      <p role="alert">{error}</p>
    {:else if page}
      {#each page.documents as doc (doc.id)}
        {@const writable = !doc.archived_at && (doc.my_access === 'write' || doc.my_access === 'owner')}
        <button type="button" class="choice" disabled={!writable || busy} onclick={() => (selected = doc)}>
          <span>{doc.title}</span>
          <small>{doc.space}{writable ? '' : ' (read only)'}</small>
        </button>
      {:else}
        <p>No matching documents.</p>
      {/each}
      {#if offset || page.next_offset !== null}
        <div class="pages">
          <button class="btn btn-sm" type="button" disabled={!offset} onclick={() => (offset = Math.max(0, offset - 8))}>Previous</button>
          <button class="btn btn-sm" type="button" disabled={page.next_offset === null}
            onclick={() => (offset = page?.next_offset ?? offset)}>Next</button>
        </div>
      {/if}
    {:else}
      <p role="status">Loading documents...</p>
    {/if}
  {/if}
</section>

<style>
  section { margin: 16px 0; padding: 18px; background: var(--surface-elevated); border: 1px solid var(--border); border-radius: var(--radius); font-size: 14px; }
  .new-private { padding-bottom: 16px; margin-bottom: 16px; border-bottom: 1px solid var(--border); }
  .new-private p { margin: 6px 0 12px; }
  form label { display: block; margin-top: 12px; }
  input[type="text"], input[type="search"] { display: block; margin: 12px 0; width: 100%; }
  .choice, .destination { display: flex; gap: 12px; justify-content: space-between; align-items: center; overflow-wrap: anywhere; }
  .choice { width: 100%; text-align: left; padding: 8px; color: var(--fg); background: none; border: 0; border-radius: var(--radius-sm); font: inherit; cursor: pointer; }
  .choice:hover:enabled { background: var(--hover-wash); }
  .choice:disabled { opacity: 0.6; cursor: default; }
  small, p { color: var(--muted); }
  .pages { display: flex; gap: 8px; margin-top: 10px; }
</style>
