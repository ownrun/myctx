<script lang="ts">
  import Icon from './Icon.svelte';
  import DropdownMenu, { type DropdownOption } from './components/DropdownMenu.svelte';
  import {
    PRESETS,
    detectPreset,
    detectPresetFromEmail,
    isSyncMode,
    isTlsMode,
    parseCsvList,
    parseRulesTextToRows,
    serializeRuleRows,
    suggestNameFromEmail,
    type BusyKind,
    type PresetId,
    type RuleRow,
    type Source,
    type SourceDefaults,
    type SourceDraft,
    type SourcePayload,
    type SyncMode,
    type TlsMode,
  } from './types';

  interface Props {
    mode: 'add' | 'edit';
    source: Source | null;
    initialPreset: PresetId;
    focusPassword: boolean;
    draft: SourceDraft | null;
    draftNotice: string | null;
    defaults: SourceDefaults;
    targetSpace: string;
    saving: boolean;
    serverError: string | null;
    sourceBusy: BusyKind | null;
    discoveredFolders: string[] | null;
    onBack: () => void;
    onSubmit: (payload: SourcePayload) => void;
    onSync: (src: Source) => void;
    onTest: (src: Source) => void;
    onToggle: (src: Source) => void;
    onRequestDelete: (src: Source) => void;
    onDismissDraftNotice: () => void;
  }

  let {
    mode,
    source,
    initialPreset,
    focusPassword,
    draft,
    draftNotice,
    defaults,
    targetSpace,
    saving,
    serverError,
    sourceBusy,
    discoveredFolders,
    onBack,
    onSubmit,
    onSync,
    onTest,
    onToggle,
    onRequestDelete,
    onDismissDraftNotice,
  }: Props = $props();

  let passwordInput = $state<HTMLInputElement | null>(null);
  let validationError = $state<string | null>(null);
  let selectedPreset = $state<PresetId>('gmail');
  let manualPreset = $state(false);
  let nameTouched = $state(false);
  let serverSettingsOpen = $state(false);
  let advancedOpen = $state(false);

  let formName = $state('');
  let formHost = $state('');
  let formPort = $state(993);
  let formTlsMode = $state<TlsMode>('implicit');
  let formUsername = $state('');
  let formPassword = $state('');
  let formFolders = $state('INBOX');
  let formTags = $state('email');
  let ruleRows = $state<RuleRow[]>([]);
  let nextRuleId = 1;
  let formOnlyMatching = $state(false);
  let formSaveAttachments = $state(true);
  let formMaxInitial = $state(50);
  let formPollInterval = $state(300);
  let formSyncMode = $state<SyncMode>('manual');
  let formEnabled = $state(true);

  let initializedKey = $state<string | null>(null);

  function loadRules(text: string) {
    const parsed = parseRulesTextToRows(text);
    ruleRows = parsed;
    nextRuleId = parsed.length + 1;
  }

  function applyPreset(presetId: PresetId, fromUser = true) {
    const preset = PRESETS.find((p) => p.id === presetId);
    if (!preset) return;
    selectedPreset = preset.id;
    if (fromUser) manualPreset = true;

    if (preset.id !== 'custom') {
      formHost = preset.host;
      formPort = preset.port;
      formTlsMode = preset.tls_mode;
      serverSettingsOpen = false;
      if (mode === 'add' && !nameTouched) {
        formName = suggestNameFromEmail(formUsername, preset.id);
      }
    } else {
      serverSettingsOpen = true;
      if (
        mode === 'add' &&
        PRESETS.some((p) => p.id !== 'custom' && p.host === formHost.trim())
      ) {
        formHost = '';
      }
      if (mode === 'add' && !nameTouched) {
        formName = suggestNameFromEmail(formUsername, 'custom');
      }
    }
  }

  function initForm() {
    validationError = null;
    formPassword = '';
    manualPreset = false;

    if (mode === 'edit' && source) {
      nameTouched = true;
      formName = source.name;
      formHost = source.host;
      formPort = source.port;
      formTlsMode = source.tls_mode;
      formUsername = source.username;
      formFolders = source.folders.join(', ');
      formTags = source.default_tags.join(', ');
      loadRules(source.sender_rules_text);
      formOnlyMatching = source.only_matching_rules;
      formSaveAttachments = source.save_attachments;
      formMaxInitial = source.max_initial_messages;
      formPollInterval = source.poll_interval_secs;
      formSyncMode = source.sync_mode === 'auto' ? 'auto' : 'manual';
      formEnabled = source.enabled;
      selectedPreset = detectPreset(source.host);
      serverSettingsOpen = selectedPreset === 'custom';
    } else {
      nameTouched = false;
      formName = '';
      formHost = '';
      formPort = 993;
      formTlsMode = 'implicit';
      formUsername = '';
      formFolders = 'INBOX';
      formTags = 'email';
      loadRules('');
      formOnlyMatching = false;
      formSaveAttachments = true;
      formMaxInitial = defaults.max_initial_messages;
      formPollInterval = defaults.poll_interval_secs;
      formSyncMode = 'manual';
      formEnabled = true;
      if (!draft) {
        applyPreset(initialPreset, false);
      } else {
        selectedPreset = 'custom';
        serverSettingsOpen = true;
      }
    }

    if (draft) {
      if (typeof draft.name === 'string' && draft.name.trim()) {
        formName = draft.name;
        nameTouched = true;
      }
      if (typeof draft.host === 'string') formHost = draft.host;
      if (typeof draft.port === 'number' && Number.isInteger(draft.port)) {
        formPort = draft.port;
      }
      if (draft.tls_mode === 'implicit' || draft.tls_mode === 'starttls') {
        formTlsMode = draft.tls_mode;
      }
      if (typeof draft.username === 'string') formUsername = draft.username;
      if (Array.isArray(draft.folders)) formFolders = draft.folders.join(', ');
      if (Array.isArray(draft.default_tags)) {
        formTags = draft.default_tags.join(', ');
      }
      if (typeof draft.sender_rules_text === 'string') {
        loadRules(draft.sender_rules_text);
      }
      if (typeof draft.only_matching_rules === 'boolean') {
        formOnlyMatching = draft.only_matching_rules;
      }
      if (typeof draft.save_attachments === 'boolean') {
        formSaveAttachments = draft.save_attachments;
      }
      if (
        typeof draft.max_initial_messages === 'number' &&
        Number.isInteger(draft.max_initial_messages)
      ) {
        formMaxInitial = draft.max_initial_messages;
      }
      if (
        typeof draft.poll_interval_secs === 'number' &&
        Number.isInteger(draft.poll_interval_secs)
      ) {
        formPollInterval = draft.poll_interval_secs;
      }
      if (draft.sync_mode === 'manual' || draft.sync_mode === 'auto') {
        formSyncMode = draft.sync_mode;
      }
      if (typeof draft.enabled === 'boolean') formEnabled = draft.enabled;
      selectedPreset = detectPreset(formHost);
      serverSettingsOpen = selectedPreset === 'custom';
    }

    advancedOpen =
      ruleRows.length > 0 ||
      formOnlyMatching ||
      !formSaveAttachments ||
      formSyncMode === 'auto' ||
      formMaxInitial !== defaults.max_initial_messages ||
      formPollInterval !== defaults.poll_interval_secs;
  }

  $effect(() => {
    const key = `${mode}:${source?.id ?? 'new'}:${initialPreset}:${draft ? 'draft' : 'plain'}`;
    if (initializedKey !== key) {
      initializedKey = key;
      initForm();
      window.scrollTo({ top: 0 });
      if (focusPassword) {
        queueMicrotask(() => {
          passwordInput?.focus();
        });
      }
    }
  });

  $effect(() => {
    if (mode === 'edit' && source) {
      formEnabled = source.enabled;
    }
  });

  $effect(() => {
    if (formSyncMode === 'auto') {
      advancedOpen = true;
    }
  });

  const connectionChanged = $derived(
    mode === 'edit' &&
      source !== null &&
      (formHost.trim() !== source.host ||
        Number(formPort) !== source.port ||
        formTlsMode !== source.tls_mode),
  );

  const passwordRequired = $derived(mode === 'add' || connectionChanged);

  const activePresetHint = $derived(
    PRESETS.find((p) => p.id === selectedPreset)?.hint ??
      PRESETS[PRESETS.length - 1]?.hint ??
      '',
  );

  const serverSummary = $derived(
    formHost.trim()
      ? `${formHost.trim()} \u00B7 ${formPort}${formTlsMode === 'starttls' ? ' \u00B7 STARTTLS' : ''}`
      : 'Custom server',
  );

  const formFolderSet = $derived(new Set(parseCsvList(formFolders, false)));
  const NOISY_FOLDER_PATTERNS = ['junk', 'spam', 'trash', 'drafts'];
  const noisySelectedFolders = $derived.by(() =>
    parseCsvList(formFolders, false).filter((folder) => {
      const lower = folder.toLowerCase();
      return NOISY_FOLDER_PATTERNS.some((pat) => lower.includes(pat));
    }),
  );
  const displayError = $derived(validationError ?? serverError);

  function handleEmailInput() {
    if (mode !== 'add') return;
    const detected = detectPresetFromEmail(formUsername);
    if (detected && !manualPreset) {
      applyPreset(detected, false);
    } else if (!nameTouched) {
      const suggestion = suggestNameFromEmail(formUsername, selectedPreset);
      if (suggestion) formName = suggestion;
    }
  }

  function handleTlsChange(nextMode: TlsMode) {
    formTlsMode = nextMode;
    if (formTlsMode === 'starttls' && Number(formPort) === 993) {
      formPort = 143;
    } else if (formTlsMode === 'implicit' && Number(formPort) === 143) {
      formPort = 993;
    }
  }

  const tlsModeOptions = $derived<DropdownOption[]>([
    {
      value: 'implicit',
      label: 'Implicit TLS (993)',
      hint: 'Encrypted from connection start (recommended)',
      checked: formTlsMode === 'implicit',
    },
    {
      value: 'starttls',
      label: 'STARTTLS (143)',
      hint: 'Upgrades connection to TLS after greeting',
      checked: formTlsMode === 'starttls',
    },
  ]);

  const syncModeOptions = $derived<DropdownOption[]>([
    {
      value: 'manual',
      label: 'Triage in Feed (recommended)',
      hint: 'Browse live emails in Feed and import only what you choose. Nothing is saved automatically.',
      checked: formSyncMode === 'manual',
    },
    {
      value: 'auto',
      label: 'Auto-import to Documents',
      hint: 'Saves every new email in the folders above directly into Documents (skips Feed review).',
      checked: formSyncMode === 'auto',
    },
  ]);

  function toggleFolder(folder: string) {
    const current = parseCsvList(formFolders, false);
    const idx = current.indexOf(folder);
    if (idx >= 0) current.splice(idx, 1);
    else current.push(folder);
    formFolders = current.join(', ');
  }

  function addRuleRow() {
    ruleRows = [
      ...ruleRows,
      { id: nextRuleId++, from: '', subject: '', tags: '', showSubject: false },
    ];
  }

  function removeRuleRow(id: number) {
    ruleRows = ruleRows.filter((r) => r.id !== id);
  }

  function enableRuleSubject(id: number) {
    ruleRows = ruleRows.map((r) =>
      r.id === id ? { ...r, showSubject: true } : r,
    );
  }

  function handleSubmit(event: SubmitEvent) {
    event.preventDefault();
    validationError = null;

    const username = formUsername.trim();
    const host = formHost.trim();
    const name =
      formName.trim() ||
      suggestNameFromEmail(username, selectedPreset) ||
      username;
    const port = Number(formPort);
    const maxInitial = Number(formMaxInitial);
    const pollInterval = Number(formPollInterval);

    if (!username) {
      validationError = 'Email address is required.';
      return;
    }
    if (!host) {
      serverSettingsOpen = true;
      validationError = 'IMAP host is required.';
      return;
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      serverSettingsOpen = true;
      validationError = 'Port must be a whole number between 1 and 65535.';
      return;
    }
    if (!name) {
      validationError = 'Source name is required.';
      return;
    }
    if (passwordRequired && !formPassword) {
      validationError =
        mode === 'add'
          ? 'Password or App Password is required.'
          : 'Password is required when changing host, port, or TLS mode.';
      return;
    }
    if (!Number.isInteger(maxInitial) || maxInitial < 1) {
      validationError = 'Initial sync limit must be at least 1.';
      return;
    }
    if (!Number.isInteger(pollInterval) || pollInterval < 60 || pollInterval > 86400) {
      validationError = 'Poll interval must be between 60 and 86400 seconds.';
      return;
    }

    for (const row of ruleRows) {
      const hasMatcher = row.from.trim().length > 0 || row.subject.trim().length > 0;
      const hasTags = parseCsvList(row.tags, true).length > 0;
      if (hasMatcher && !hasTags) {
        validationError = 'Each rule needs at least one tag.';
        return;
      }
      if (!hasMatcher && hasTags) {
        validationError = 'Each rule needs a sender or subject filter.';
        return;
      }
    }

    const parsedFolders = parseCsvList(formFolders, false);
    const folders = parsedFolders.length > 0 ? parsedFolders : ['INBOX'];
    const default_tags = parseCsvList(formTags, true);
    const sender_rules_text = serializeRuleRows(ruleRows);

    onSubmit({
      name,
      host,
      port,
      tls_mode: formTlsMode,
      username,
      password: formPassword,
      folders,
      default_tags,
      sender_rules_text,
      only_matching_rules: formOnlyMatching,
      save_attachments: formSaveAttachments,
      max_initial_messages: maxInitial,
      poll_interval_secs: pollInterval,
      sync_mode: formSyncMode,
      enabled: formEnabled,
    });
  }
</script>

<div class="editor-view">
  <div class="page-header editor-header">
    <div>
      <div class="editor-title-row">
        <h1>{mode === 'edit' && source ? source.name : 'Connect email'}</h1>
        <span class="micro-label">IMAP</span>
      </div>
      {#if mode === 'edit' && source}
        <p class="page-subtitle">
          <code>{source.username}</code> &middot; {source.enabled ? 'Active' : 'Paused'}
        </p>
      {:else}
        <p class="page-subtitle">
          Connect a read-only mailbox for on-demand search and selective import into <code>{targetSpace}</code>.
        </p>
      {/if}
    </div>

    {#if mode === 'edit' && source}
      <div class="editor-actions">
        {#if source.sync_mode === 'auto'}
          <button
            type="button"
            class="btn btn-sm"
            disabled={sourceBusy !== null || saving}
            onclick={() => onSync(source)}
          >
            <Icon name="sync" size="sm" />
            <span>{sourceBusy === 'sync' ? 'Syncing...' : 'Sync now'}</span>
          </button>
        {/if}

        <button
          type="button"
          class="btn btn-sm"
          disabled={sourceBusy !== null || saving}
          onclick={() => onTest(source)}
        >
          <Icon name="test" size="sm" />
          <span>{sourceBusy === 'test' ? 'Testing...' : 'Test connection'}</span>
        </button>

        <button
          type="button"
          class="btn btn-sm"
          disabled={sourceBusy !== null || saving}
          onclick={() => onToggle(source)}
        >
          <Icon name={source.enabled ? 'pause' : 'play'} size="sm" />
          <span>
            {sourceBusy === 'toggle'
              ? 'Updating...'
              : source.enabled
                ? 'Pause'
                : 'Resume'}
          </span>
        </button>
      </div>
    {/if}
  </div>

  {#if draftNotice}
    <div class="flash" role="status">
      <span class="flash-content">
        <span class="flash-icon"><Icon name="key" size="sm" /></span>
        <span>{draftNotice}</span>
      </span>
      <button
        type="button"
        class="flash-dismiss"
        aria-label="Dismiss notice"
        onclick={onDismissDraftNotice}
      >
        <Icon name="close" size="sm" />
      </button>
    </div>
  {/if}

  {#if displayError}
    <div class="flash flash-err" role="alert">
      <span class="flash-content">
        <span class="flash-icon"><Icon name="alert" size="sm" /></span>
        <span>{displayError}</span>
      </span>
    </div>
  {/if}

  {#if mode === 'edit' && source?.last_error}
    <div class="flash flash-err" role="alert">
      <span class="flash-content">
        <span class="flash-icon"><Icon name="alert" size="sm" /></span>
        <span>Last sync error: {source.last_error}</span>
      </span>
    </div>
  {/if}

  <form class="surface-box" onsubmit={handleSubmit} novalidate>
    <section class="editor-section">
      <div class="provider-row" role="group" aria-label="Email provider">
        {#each PRESETS as preset (preset.id)}
          <button
            type="button"
            class="provider-chip {selectedPreset === preset.id ? 'provider-chip-active' : ''}"
            onclick={() => applyPreset(preset.id, true)}
          >
            {preset.label}
          </button>
        {/each}
      </div>

      <div class="form-grid">
        <div class="field field-full">
          <label for="src-username">
            Email address <span class="req">*</span>
          </label>
          <input
            id="src-username"
            type="text"
            bind:value={formUsername}
            oninput={handleEmailInput}
            placeholder="you@gmail.com"
            autocomplete="username"
            required
          />
        </div>

        <div class="field field-full">
          <label for="src-password">
            Password / App Password
            {#if passwordRequired}<span class="req">*</span>{/if}
          </label>
          <input
            id="src-password"
            type="password"
            bind:this={passwordInput}
            bind:value={formPassword}
            placeholder={mode === 'edit'
              ? connectionChanged
                ? 'Required because server settings changed'
                : 'Leave blank to keep saved password'
              : '16-character App Password'}
            autocomplete="current-password"
            required={passwordRequired}
          />
          {#if mode === 'edit' && connectionChanged}
            <span class="hint hint-warn">
              Re-enter password because host, port, or TLS mode changed.
            </span>
          {:else}
            <span class="hint">{activePresetHint}</span>
          {/if}
        </div>

        <div class="field field-full">
          <label for="src-name">Name</label>
          <input
            id="src-name"
            type="text"
            bind:value={formName}
            oninput={() => {
              nameTouched = true;
            }}
            placeholder="Personal Gmail"
            maxlength="120"
          />
        </div>
      </div>

      <details class="disclosure" bind:open={serverSettingsOpen}>
        <summary>
          <span class="disclosure-chevron">
            <Icon name="chevron" size="sm" />
          </span>
          <span>Server settings ({serverSummary})</span>
        </summary>
        <div class="disclosure-body">
          <div class="form-grid">
            <div class="field field-full">
              <label for="src-host">
                IMAP Host <span class="req">*</span>
              </label>
              <input
                id="src-host"
                type="text"
                bind:value={formHost}
                oninput={() => {
                  selectedPreset = detectPreset(formHost);
                }}
                placeholder="imap.example.com"
                required
              />
            </div>

            <div class="field">
              <label for="src-port">
                Port <span class="req">*</span>
              </label>
              <input
                id="src-port"
                type="number"
                bind:value={formPort}
                min="1"
                max="65535"
                required
              />
            </div>

            <div class="field">
              <label for="src-tls">TLS Mode</label>
              <DropdownMenu
                id="src-tls"
                label={formTlsMode === 'starttls' ? 'STARTTLS (143)' : 'Implicit TLS (993)'}
                ariaLabel="TLS Mode"
                sheetTitle="TLS Mode"
                variant="select"
                size="md"
                fullWidth={true}
                align="left"
                options={tlsModeOptions}
                disabled={saving}
                onSelect={(val) => {
                  if (isTlsMode(val)) handleTlsChange(val);
                }}
              />
            </div>
          </div>
        </div>
      </details>

      <p class="security-note">
        <span class="security-note-icon"><Icon name="lock" size="sm" /></span>
        <span>
          Encrypted with AES-256-GCM and never readable by AI agents. Syncs
          read-only (IMAP <code>EXAMINE</code>) into <code>{targetSpace}</code>.
        </span>
      </p>
    </section>

    <section class="editor-section">
      <div class="form-grid">
        <div class="field">
          <label for="src-folders">Folders</label>
          <input
            id="src-folders"
            type="text"
            bind:value={formFolders}
            placeholder="INBOX, lifecontext"
          />
          {#if formSyncMode === 'auto' && noisySelectedFolders.length > 0}
            <span class="hint hint-warn">
              Auto-import is enabled with noisy folders ({noisySelectedFolders.join(', ')}) - every message in them will be saved directly to Documents.
            </span>
          {/if}
        </div>

        <div class="field">
          <label for="src-tags">Default tags</label>
          <input
            id="src-tags"
            type="text"
            bind:value={formTags}
            placeholder="email, personal"
          />
        </div>
      </div>

      {#if mode === 'edit' && discoveredFolders !== null}
        <div class="discovered-box">
          <span class="hint">
            Discovered folders ({discoveredFolders.length}) - click to toggle:
          </span>
          {#if discoveredFolders.length > 0}
            <div class="pill-list">
              {#each discoveredFolders as folder (folder)}
                <button
                  type="button"
                  class="pill {formFolderSet.has(folder) ? 'pill-selected' : ''}"
                  onclick={() => toggleFolder(folder)}
                >
                  <Icon
                    name={formFolderSet.has(folder) ? 'check' : 'plus'}
                    size="sm"
                  />
                  <span>{folder}</span>
                </button>
              {/each}
            </div>
          {:else}
            <span class="hint">No selectable IMAP folders returned.</span>
          {/if}
        </div>
      {/if}

      <div class="rules-section">
        <div class="rules-head">
          <div class="rules-head-copy">
            <span class="rules-title">Auto-tagging &amp; filter rules</span>
            <span class="hint">
              Optional - automatically tag or filter emails by sender or subject.
            </span>
          </div>
          <button
            type="button"
            class="btn"
            onclick={addRuleRow}
          >
            <Icon name="plus" size="sm" />
            <span>Add rule</span>
          </button>
        </div>

        {#if ruleRows.length > 0}
          <div class="rule-list">
            {#each ruleRows as row (row.id)}
              <div class="rule-card">
                <div class="rule-primary">
                  <div class="field">
                    <label for="rule-from-{row.id}">When from</label>
                    <input
                      id="rule-from-{row.id}"
                      type="text"
                      bind:value={row.from}
                      placeholder="school-portal.example"
                    />
                  </div>

                  <div class="field">
                    <label for="rule-tags-{row.id}">Tag with</label>
                    <input
                      id="rule-tags-{row.id}"
                      type="text"
                      bind:value={row.tags}
                      placeholder="school, kids"
                    />
                  </div>

                  <button
                    type="button"
                    class="icon-btn rule-remove"
                    aria-label="Remove rule"
                    onclick={() => removeRuleRow(row.id)}
                  >
                    <Icon name="close" size="sm" />
                  </button>
                </div>

                {#if row.showSubject}
                  <div class="field rule-subject">
                    <label for="rule-subject-{row.id}">And subject contains (optional)</label>
                    <input
                      id="rule-subject-{row.id}"
                      type="text"
                      bind:value={row.subject}
                      placeholder="field trip"
                    />
                  </div>
                {:else}
                  <button
                    type="button"
                    class="inline-link"
                    onclick={() => enableRuleSubject(row.id)}
                  >
                    + Add subject filter
                  </button>
                {/if}
              </div>
            {/each}
          </div>

          <label class="check-label">
            <input type="checkbox" bind:checked={formOnlyMatching} />
            <span>Only import emails matching rules above</span>
          </label>
        {/if}
      </div>

      <details class="disclosure" bind:open={advancedOpen}>
        <summary>
          <span class="disclosure-chevron">
            <Icon name="chevron" size="sm" />
          </span>
          <span>Import mode &amp; sync options</span>
        </summary>
        <div class="disclosure-body">
          <div class="field">
            <label for="src-sync-mode">Import mode</label>
            <DropdownMenu
              id="src-sync-mode"
              label={formSyncMode === 'auto'
                ? 'Auto-import to Documents'
                : 'Triage in Feed (recommended)'}
              ariaLabel="Import mode"
              sheetTitle="Import mode"
              variant="select"
              size="md"
              fullWidth={true}
              align="left"
              options={syncModeOptions}
              disabled={saving}
              onSelect={(val) => {
                if (isSyncMode(val)) formSyncMode = val;
              }}
            />
            {#if formSyncMode === 'manual'}
              <span class="hint">
                Browse live emails in Feed and import only what you choose. Nothing is saved automatically.
              </span>
            {:else if noisySelectedFolders.length > 0}
              <span class="hint hint-warn">
                Auto-import is enabled with noisy folders ({noisySelectedFolders.join(', ')}) - every message in them will be saved directly to Documents.
              </span>
            {:else if formOnlyMatching}
              <span class="hint">
                Saves rule-matching emails directly into Documents (skips Feed -&gt; New). Polls every {formPollInterval}s.
              </span>
            {:else}
              <span class="hint">
                Saves every new email in the folders above directly into Documents (skips Feed -&gt; New). Polls every {formPollInterval}s.
              </span>
            {/if}
          </div>

          <div class="checks">
            <label class="check-label">
              <input type="checkbox" bind:checked={formSaveAttachments} />
              <span>Save PDF &amp; image attachments to vault.files</span>
            </label>
            <label class="check-label">
              <input type="checkbox" bind:checked={formEnabled} />
              <span>Enabled (allow on-demand AI search &amp; syncing)</span>
            </label>
          </div>

          <div class="form-grid">
            <div class="field">
              <label for="src-max-init">Initial sync limit</label>
              <input
                id="src-max-init"
                type="number"
                bind:value={formMaxInitial}
                min="1"
                max={Math.max(defaults.max_initial_messages, source?.max_initial_messages ?? 0, 1)}
              />
              <span class="hint">Max {defaults.max_initial_messages} messages per folder.</span>
            </div>

            <div class="field">
              <label for="src-poll">Poll interval (seconds)</label>
              <input
                id="src-poll"
                type="number"
                bind:value={formPollInterval}
                min="60"
                max="86400"
              />
              <span class="hint">Default {defaults.poll_interval_secs}s.</span>
            </div>
          </div>
        </div>
      </details>
    </section>

    <div class="editor-footer">
      <button
        type="button"
        class="btn"
        disabled={saving}
        onclick={onBack}
      >
        Cancel
      </button>
      <button type="submit" class="btn btn-primary" disabled={saving}>
        {saving
          ? 'Saving...'
          : mode === 'edit'
            ? 'Save changes'
            : 'Connect'}
      </button>
    </div>
  </form>

  {#if mode === 'edit' && source}
    <section class="surface-box danger-card">
      <div class="danger-zone-copy">
        <span class="danger-zone-title">Danger zone</span>
        <span class="hint">
          Stop syncing and permanently remove encrypted credentials for this source.
        </span>
      </div>
      <button
        type="button"
        class="btn btn-danger"
        disabled={sourceBusy !== null || saving}
        onclick={() => onRequestDelete(source)}
      >
        <Icon name="trash" size="sm" />
        <span>Delete source</span>
      </button>
    </section>
  {/if}
</div>
