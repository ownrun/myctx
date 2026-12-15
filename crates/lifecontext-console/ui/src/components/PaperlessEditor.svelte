<script lang="ts">
  import Icon from '../Icon.svelte';
  import {
    parseCsvList,
    type BusyKind,
    type PaperlessSourcePayload,
    type Source,
    type SourceDraft,
  } from '../types';

  interface Props {
    mode: 'add' | 'edit';
    source: Source | null;
    focusToken: boolean;
    draft?: SourceDraft | null;
    draftNotice?: string | null;
    saving: boolean;
    serverError: string | null;
    sourceBusy: BusyKind | null;
    discoveredTags: string[] | null;
    onBack: () => void;
    onSubmit: (payload: PaperlessSourcePayload) => void;
    onTest: (src: Source) => void;
    onToggle: (src: Source) => void;
    onRequestDelete: (src: Source) => void;
    onDismissDraftNotice?: () => void;
  }

  let {
    mode,
    source,
    focusToken,
    draft = null,
    draftNotice = null,
    saving,
    serverError,
    sourceBusy,
    discoveredTags,
    onBack,
    onSubmit,
    onTest,
    onToggle,
    onRequestDelete,
    onDismissDraftNotice,
  }: Props = $props();

  let tokenInput = $state<HTMLInputElement | null>(null);
  let validationError = $state<string | null>(null);
  let formName = $state('');
  let formBaseUrl = $state('');
  let formApiToken = $state('');
  let formDefaultTags = $state('paperless');
  let formIncludeTags = $state('');
  let formSavePdf = $state(false);
  let formEnabled = $state(true);
  let initializedKey = $state<string | null>(null);

  function initForm() {
    validationError = null;
    formApiToken = '';
    if (mode === 'edit' && source) {
      formName = source.name;
      formBaseUrl = source.base_url ?? '';
      formDefaultTags = (source.default_tags ?? ['paperless']).join(', ');
      formIncludeTags = (source.include_tags ?? []).join(', ');
      formSavePdf = Boolean(source.save_pdf);
      formEnabled = source.enabled;
    } else {
      formName = 'Home Paperless';
      formBaseUrl = '';
      formDefaultTags = 'paperless';
      formIncludeTags = '';
      formSavePdf = false;
      formEnabled = true;
    }

    if (draft) {
      if (typeof draft.name === 'string' && draft.name.trim()) {
        formName = draft.name;
      }
      if (typeof draft.base_url === 'string') {
        formBaseUrl = draft.base_url;
      }
      if (Array.isArray(draft.default_tags)) {
        formDefaultTags = draft.default_tags.join(', ');
      }
      if (Array.isArray(draft.include_tags)) {
        formIncludeTags = draft.include_tags.join(', ');
      }
      if (typeof draft.save_pdf === 'boolean') {
        formSavePdf = draft.save_pdf;
      }
      if (typeof draft.enabled === 'boolean') {
        formEnabled = draft.enabled;
      }
    }
  }

  $effect(() => {
    const key = `${mode}:${source?.id ?? 'paperless'}:${draft ? 'draft' : 'plain'}`;
    if (key !== initializedKey) {
      initializedKey = key;
      initForm();
    }
  });

  $effect(() => {
    if (focusToken && tokenInput) {
      tokenInput.focus();
    }
  });

  const activeIncludeTags = $derived(parseCsvList(formIncludeTags, true));

  function toggleDiscoveredTag(tag: string) {
    const lower = tag.trim().toLowerCase();
    if (!lower) return;
    const current = parseCsvList(formIncludeTags, true);
    if (current.includes(lower)) {
      formIncludeTags = current.filter((t) => t !== lower).join(', ');
    } else {
      formIncludeTags = [...current, lower].join(', ');
    }
  }

  function handleSubmit(event: SubmitEvent) {
    event.preventDefault();
    validationError = null;

    const name = formName.trim();
    const baseUrl = formBaseUrl.trim().replace(/\/+$/, '');
    const apiToken = formApiToken.trim();

    if (!name) {
      validationError = 'Connector name is required.';
      return;
    }
    if (!baseUrl) {
      validationError = 'Server URL is required.';
      return;
    }
    try {
      const parsed = new URL(baseUrl);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        validationError = 'Server URL must start with https:// or http://.';
        return;
      }
      if (!parsed.host || parsed.username || parsed.password) {
        validationError = 'Enter a valid Paperless-ngx host URL without embedded credentials.';
        return;
      }
    } catch {
      validationError = 'Enter a valid Paperless-ngx URL (e.g. https://paperless.example.com).';
      return;
    }

    const urlChanged =
      mode === 'edit' &&
      source !== null &&
      (source.base_url ?? '').trim().replace(/\/+$/, '') !== baseUrl;

    if ((mode === 'add' || urlChanged) && !apiToken) {
      validationError = urlChanged
        ? 'Re-enter your API token when changing the server URL.'
        : 'API token is required.';
      return;
    }

    onSubmit({
      kind: 'paperless',
      name,
      base_url: baseUrl,
      api_token: apiToken,
      default_tags: parseCsvList(formDefaultTags, true),
      include_tags: parseCsvList(formIncludeTags, true),
      save_pdf: formSavePdf,
      sync_mode: 'manual',
      enabled: formEnabled,
    });
  }
</script>

<div class="paperless-editor">
  <div class="settings-d2-pane-head">
    <div class="settings-d2-pane-copy">
      <h1>{mode === 'add' ? 'Add Paperless-ngx' : source?.name || 'Edit Paperless-ngx'}</h1>
      <p class="settings-d2-pane-sub">
        Browse OCR documents from your Paperless-ngx instance and import selected items
        with zero-copy <code>paperless:doc/&lt;id&gt;</code> references.
      </p>
    </div>
  </div>

  {#if validationError || serverError}
    <div class="flash flash-err paperless-editor-flash" role="alert">
      <span class="flash-content">
        <span class="flash-icon"><Icon name="alert" size="sm" /></span>
        <span>{validationError || serverError}</span>
      </span>
    </div>
  {/if}

  {#if draftNotice}
    <div class="flash paperless-editor-flash" role="status">
      <span class="flash-content">
        <span class="flash-icon"><Icon name="key" size="sm" /></span>
        <span>{draftNotice}</span>
      </span>
      {#if onDismissDraftNotice}
        <button
          type="button"
          class="flash-dismiss"
          aria-label="Dismiss notice"
          onclick={onDismissDraftNotice}
        >
          <Icon name="close" size="sm" />
        </button>
      {/if}
    </div>
  {/if}

  {#if mode === 'edit' && source?.last_error}
    <div class="flash flash-err paperless-editor-flash" role="alert">
      <span class="flash-content">
        <span class="flash-icon"><Icon name="alert" size="sm" /></span>
        <span>Last connection error: {source.last_error}</span>
      </span>
    </div>
  {/if}

  <form class="paperless-form" onsubmit={handleSubmit}>
    <div class="paperless-field-grid">
      <div class="field">
        <label for="pl-name">Name</label>
        <input
          id="pl-name"
          type="text"
          maxlength="80"
          bind:value={formName}
          placeholder="Home Paperless"
          disabled={saving}
        />
      </div>

      <div class="field">
        <label for="pl-url">Server URL</label>
        <input
          id="pl-url"
          type="text"
          maxlength="300"
          bind:value={formBaseUrl}
          placeholder="https://paperless.example.com"
          autocomplete="off"
          spellcheck="false"
          disabled={saving}
        />
      </div>
    </div>

    <div class="field">
      <label for="pl-token">API Token</label>
      <input
        bind:this={tokenInput}
        id="pl-token"
        type="password"
        maxlength="256"
        bind:value={formApiToken}
        placeholder={mode === 'edit'
          ? 'Leave blank to keep existing token'
          : 'Paste token from Paperless-ngx My Profile'}
        autocomplete="off"
        spellcheck="false"
        disabled={saving}
      />
      <p class="hint">
        Encrypted with AES-256-GCM and never readable by AI agents.
      </p>
    </div>

    <div class="paperless-field-grid">
      <div class="field">
        <label for="pl-default-tags">Default tags</label>
        <input
          id="pl-default-tags"
          type="text"
          maxlength="200"
          bind:value={formDefaultTags}
          placeholder="paperless"
          disabled={saving}
        />
        <p class="hint">Added to every document imported from this connector.</p>
      </div>

      <div class="field">
        <label for="pl-include-tags">Include Paperless tags (optional)</label>
        <input
          id="pl-include-tags"
          type="text"
          maxlength="200"
          bind:value={formIncludeTags}
          placeholder="Leave blank to show all documents"
          disabled={saving}
        />
        <p class="hint">Only show documents matching at least one tag.</p>
      </div>
    </div>

    {#if discoveredTags && discoveredTags.length > 0}
      <div class="paperless-discovered-tags">
        <span class="hint">Tap discovered tags to filter:</span>
        <div class="tag-pill-row">
          {#each discoveredTags.slice(0, 24) as tag (tag)}
            {@const active = activeIncludeTags.includes(tag.toLowerCase())}
            <button
              type="button"
              class="filter-chip {active ? 'filter-chip-active' : ''}"
              onclick={() => toggleDiscoveredTag(tag)}
            >
              #{tag}
            </button>
          {/each}
        </div>
      </div>
    {/if}

    <section class="section-block" aria-label="Attachment storage mode">
      <div class="section-head">
        <h2>Attachment storage</h2>
      </div>
      <div class="flush-list" role="radiogroup" aria-label="Default attachment storage">
        <button
          type="button"
          role="radio"
          aria-checked={!formSavePdf}
          class="flush-row flush-radio-row"
          disabled={saving}
          onclick={() => (formSavePdf = false)}
        >
          <span class="flush-radio-left">
            <span class="quiet-radio {!formSavePdf ? 'quiet-radio-checked' : ''}" aria-hidden="true"></span>
            <span class="row-main">
              <span class="row-title">Reference only (<code>paperless:doc/&lt;id&gt;</code>)</span>
              <span class="row-sub">
                Zero-copy link to Paperless-ngx. Saves OCR text in lifecontext without duplicating PDF bytes.
              </span>
            </span>
          </span>
        </button>

        <button
          type="button"
          role="radio"
          aria-checked={formSavePdf}
          class="flush-row flush-radio-row"
          disabled={saving}
          onclick={() => (formSavePdf = true)}
        >
          <span class="flush-radio-left">
            <span class="quiet-radio {formSavePdf ? 'quiet-radio-checked' : ''}" aria-hidden="true"></span>
            <span class="row-main">
              <span class="row-title">Also save PDF copy to vault</span>
              <span class="row-sub">
                Downloads and stores an encrypted copy of the PDF (up to 25 MB) inside lifecontext vault.
              </span>
            </span>
          </span>
        </button>
      </div>
    </section>

    <div class="paperless-form-footer">
      <button type="button" class="btn" disabled={saving} onclick={onBack}>
        Cancel
      </button>
      <button type="submit" class="btn btn-primary" disabled={saving}>
        {saving
          ? 'Saving...'
          : mode === 'add'
            ? 'Connect Paperless-ngx'
            : 'Save changes'}
      </button>
    </div>
  </form>

  {#if mode === 'edit' && source}
    <section class="section-block" aria-label="Connector actions">
      <div class="section-head">
        <h2>Manage connector</h2>
      </div>
      <div class="flush-list">
        <div class="flush-row">
          <div class="row-main">
            <span class="row-title">Test connection</span>
            <span class="row-sub">Verify API token and discover Paperless-ngx tags.</span>
          </div>
          <button
            type="button"
            class="btn btn-sm"
            disabled={sourceBusy !== null}
            onclick={() => source && onTest(source)}
          >
            {sourceBusy === 'test' ? 'Testing...' : 'Test connection'}
          </button>
        </div>

        <div class="flush-row">
          <div class="row-main">
            <span class="row-title">{source.enabled ? 'Pause connector' : 'Resume connector'}</span>
            <span class="row-sub">
              {source.enabled
                ? 'Hide this connector from Feed without deleting its credentials.'
                : 'Re-enable this connector in Feed.'}
            </span>
          </div>
          <button
            type="button"
            class="btn btn-sm"
            disabled={sourceBusy !== null}
            onclick={() => source && onToggle(source)}
          >
            {sourceBusy === 'toggle'
              ? 'Updating...'
              : source.enabled
                ? 'Pause'
                : 'Resume'}
          </button>
        </div>

        <div class="flush-row">
          <div class="row-main">
            <span class="row-title">Delete connector</span>
            <span class="row-sub">
              Removes saved credentials. Already-imported documents stay in your spaces.
            </span>
          </div>
          <button
            type="button"
            class="btn btn-sm btn-danger"
            disabled={sourceBusy !== null}
            onclick={() => source && onRequestDelete(source)}
          >
            Delete
          </button>
        </div>
      </div>
    </section>
  {/if}
</div>
