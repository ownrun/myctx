<script lang="ts">
  import type { Snippet } from 'svelte';
  import Icon from '../Icon.svelte';
  import {
    ApiError,
    errorMessage,
    extractSecretEntries,
    formatRelativePast,
    formatSecretFieldValue,
    type ConfirmModalState,
    type ContentDocumentDetail,
    type PutSecretResponse,
    type SecretRevealResponse,
    type SecretVersionMeta,
    type SecretVersionsResponse,
  } from '../types';

  interface Props {
    document: ContentDocumentDetail;
    sharedAccess: Snippet<[target?: { key: string }]>;
    revealedSecret: SecretRevealResponse | null;
    revealingSecret: boolean;
    revealSecretError: string | null;
    secretSecondsLeft: number;
    copiedSecretKey: string | null;
    request: <T>(
      path: string,
      options?: { method?: 'GET' | 'POST' | 'PUT' | 'DELETE'; body?: unknown },
    ) => Promise<T>;
    onReveal: (version?: number) => Promise<SecretRevealResponse | null>;
    onHide: () => void;
    onCopyField: (key: string, value: string) => Promise<void>;
    onSecretSaved: (res: PutSecretResponse) => void;
    onFlash: (kind: 'ok' | 'err', text: string) => void;
    onRequestConfirm: (modal: ConfirmModalState) => void;
  }

  let {
    document,
    sharedAccess,
    revealedSecret,
    revealingSecret,
    revealSecretError,
    secretSecondsLeft,
    copiedSecretKey,
    request,
    onReveal,
    onHide,
    onCopyField,
    onSecretSaved,
    onFlash,
    onRequestConfirm,
  }: Props = $props();

  interface EditRow {
    id: number;
    key: string;
    value: string;
  }

  let versions = $state<SecretVersionMeta[]>([]);
  let latestVersion = $state<number | null>(null);
  let versionsLoading = $state(false);
  let versionsError = $state<string | null>(null);
  let versionsSeq = 0;
  let lastLoadedKey = '';

  let editing = $state(false);
  let editRows = $state<EditRow[]>([]);
  let nextRowId = 1;
  let editReason = $state('');
  let saving = $state(false);
  let saveError = $state<string | null>(null);
  let revealingVersion = $state<number | null>(null);

  const hasFields = $derived(!!document.secret_version);
  const canReveal = $derived(document.can_reveal_secret ?? hasFields);
  const canManage = $derived(
    document.can_manage_secret ??
      (document.archived_at === null &&
        (document.my_access === 'owner' || document.my_access === 'write')),
  );

  const activeRevealed = $derived(
    revealedSecret && revealedSecret.document_id === document.id ? revealedSecret : null,
  );

  const revealedEntries = $derived(extractSecretEntries(activeRevealed));

  async function loadVersions(targetId: string) {
    const seq = ++versionsSeq;
    versionsLoading = true;
    versionsError = null;
    try {
      const res = await request<SecretVersionsResponse>(
        `/api/content/documents/${encodeURIComponent(targetId)}/secret/versions`,
      );
      if (seq !== versionsSeq) return;
      versions = res.versions ?? [];
      latestVersion = res.latest_version ?? document.secret_version ?? null;
    } catch (err) {
      if (seq !== versionsSeq) return;
      versionsError = errorMessage(err, 'Failed to load secret version history.');
    } finally {
      if (seq === versionsSeq) versionsLoading = false;
    }
  }

  $effect(() => {
    const key = `${document.id}:${hasFields ? '1' : '0'}:${document.secret_version ?? 0}:${canReveal ? '1' : '0'}`;
    if (key !== lastLoadedKey) {
      lastLoadedKey = key;
      editing = false;
      editRows = [];
      editReason = '';
      saveError = null;
      if (hasFields && canReveal) {
        void loadVersions(document.id);
      } else {
        versionsSeq++;
        versions = [];
        latestVersion = document.secret_version ?? null;
        versionsError = null;
        versionsLoading = false;
      }
    }
  });

  function beginAddSecret() {
    saveError = null;
    editReason = '';
    editRows = [{ id: nextRowId++, key: '', value: '' }];
    editing = true;
  }

  function beginEditFromRevealed(source: SecretRevealResponse) {
    saveError = null;
    editReason = '';
    const keys = Object.keys(source.data ?? {}).sort();
    editRows =
      keys.length > 0
        ? keys.map((k) => ({
            id: nextRowId++,
            key: k,
            value: formatSecretFieldValue(source.data[k]),
          }))
        : [{ id: nextRowId++, key: '', value: '' }];
    editing = true;
  }

  async function handleStartEdit() {
    if (!canManage) return;
    if (activeRevealed && !activeRevealed.is_historical) {
      beginEditFromRevealed(activeRevealed);
      return;
    }
    const res = await onReveal();
    if (res) {
      beginEditFromRevealed(res);
    }
  }

  function addEditRow() {
    if (editRows.length >= 64) return;
    editRows = [...editRows, { id: nextRowId++, key: '', value: '' }];
  }

  function removeEditRow(rowId: number) {
    editRows = editRows.filter((r) => r.id !== rowId);
    if (editRows.length === 0) {
      editRows = [{ id: nextRowId++, key: '', value: '' }];
    }
  }

  function cancelEdit() {
    editing = false;
    editRows = [];
    editReason = '';
    saveError = null;
  }

  async function submitSecretSave(event: SubmitEvent) {
    event.preventDefault();
    if (saving || !canManage) return;
    saveError = null;

    const payload: Record<string, string> = {};
    for (const row of editRows) {
      const k = row.key.trim();
      if (!k) continue;
      if (k.length > 128) {
        saveError = `Field key "${k.slice(0, 24)}..." exceeds 128 characters.`;
        return;
      }
      if (k in payload) {
        saveError = `Duplicate field key "${k}".`;
        return;
      }
      payload[k] = row.value;
    }

    const keyCount = Object.keys(payload).length;
    if (keyCount === 0) {
      saveError = 'Add at least one named field before saving.';
      return;
    }
    if (keyCount > 64) {
      saveError = 'A vault secret can contain at most 64 fields.';
      return;
    }

    saving = true;
    try {
      const expected = latestVersion ?? document.secret_version ?? 0;
      const body: Record<string, unknown> = {
        data: payload,
        expected_version: expected,
      };
      const trimmedReason = editReason.trim();
      if (trimmedReason) body.reason = trimmedReason;

      const res = await request<PutSecretResponse>(
        `/api/content/documents/${encodeURIComponent(document.id)}/secret`,
        { method: 'PUT', body },
      );
      editing = false;
      editRows = [];
      editReason = '';
      onHide();
      onSecretSaved(res);
      void loadVersions(document.id);
      onFlash('ok', `Saved vault secret (v${res.version}).`);
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        void loadVersions(document.id);
      }
      saveError = errorMessage(err, 'Failed to save vault secret.');
    } finally {
      saving = false;
    }
  }

  async function handleRevealVersion(version: number) {
    revealingVersion = version;
    try {
      await onReveal(version);
    } finally {
      revealingVersion = null;
    }
  }

  function requestRestoreVersion(version: number) {
    if (!canManage) return;
    onRequestConfirm({
      kind: 'custom',
      title: `Restore secret from v${version}?`,
      body: `This copies v${version} into a new version and keeps the history. Agents need fresh approval for fields that change.`,
      confirmLabel: `Restore v${version}`,
      danger: false,
      onConfirm: async () => {
        const revealed =
          activeRevealed && activeRevealed.version === version
            ? activeRevealed
            : await onReveal(version);
        if (!revealed) {
          onFlash('err', `Could not load secret v${version} for restore.`);
          return;
        }
        const expected = latestVersion ?? document.secret_version ?? 0;
        const res = await request<PutSecretResponse>(
          `/api/content/documents/${encodeURIComponent(document.id)}/secret`,
          {
            method: 'PUT',
            body: {
              data: revealed.data,
              expected_version: expected,
              reason: `Restored secret from v${version}`,
            },
          },
        );
        onHide();
        onSecretSaved(res);
        void loadVersions(document.id);
        onFlash('ok', `Restored vault secret from v${version} as v${res.version}.`);
      },
    });
  }

  const nextVersionNumber = $derived(
    (latestVersion ?? document.secret_version ?? 0) + 1,
  );
</script>

<div class="secret-panel">
  {#if revealSecretError}
    <div class="flash flash-err" role="alert">
      <span class="flash-content">
        <span class="flash-icon"><Icon name="alert" size="sm" /></span>
        <span>{revealSecretError}</span>
      </span>
    </div>
  {/if}

  {#if editing}
    <section class="flush-vault-section" aria-label="Edit vault secret">
      <div class="vault-revealed-head">
        <span class="vault-bar-title">
          {hasFields
            ? `Edit vault secret (saving creates v${nextVersionNumber})`
            : 'Add vault secret'}
        </span>
      </div>

      <form class="vault-edit-body" onsubmit={submitSecretSave}>
        {#if saveError}
          <div class="flash flash-err" role="alert">
            <span class="flash-content">
              <span class="flash-icon"><Icon name="alert" size="sm" /></span>
              <span>{saveError}</span>
            </span>
          </div>
        {/if}

        {#each editRows as row (row.id)}
          <div class="vault-edit-row">
            <input
              type="text"
              class="vault-edit-key"
              bind:value={row.key}
              placeholder="field_name"
              maxlength="128"
              autocomplete="off"
              spellcheck="false"
              aria-label="Field name"
              disabled={saving}
            />
            <input
              type="text"
              class="vault-edit-val"
              bind:value={row.value}
              placeholder="Secret value"
              autocomplete="off"
              spellcheck="false"
              aria-label="Field value"
              disabled={saving}
            />
            <button
              type="button"
              class="btn btn-ghost btn-sm"
              disabled={saving}
              onclick={() => removeEditRow(row.id)}
            >
              Remove
            </button>
          </div>
        {/each}

        <div class="vault-edit-add-row">
          <button
            type="button"
            class="btn btn-sm"
            disabled={saving || editRows.length >= 64}
            onclick={addEditRow}
          >
            <Icon name="plus" size="sm" />
            <span>Add field</span>
          </button>
        </div>

        <input
          type="text"
          class="vault-edit-reason"
          bind:value={editReason}
          maxlength="500"
          placeholder="Reason for audit log (optional)..."
          aria-label="Audit reason (optional)"
          disabled={saving}
        />

        <div class="vault-edit-footer">
          <span class="hint">{hasFields ? 'Changing or deleting a field clears its agent approvals.' : 'Audit history records field names only.'}</span>
          <div class="vault-bar-actions">
            <button
              type="button"
              class="btn btn-sm"
              disabled={saving}
              onclick={cancelEdit}
            >
              Cancel
            </button>
            <button
              type="submit"
              class="btn btn-primary btn-sm"
              disabled={saving}
            >
              {saving ? 'Saving...' : hasFields ? `Save v${nextVersionNumber}` : 'Save secret'}
            </button>
          </div>
        </div>
      </form>
    </section>
  {:else if !hasFields}
    <section class="flush-empty-action" aria-label="No vault secret attached">
      <div class="flush-empty-copy">
        <span class="row-title">No vault secret attached</span>
        <p class="hint">
          Keep raw passport numbers, SSNs, policy IDs, or lockbox PINs out of Markdown prose and inside the audited vault.
        </p>
      </div>
      {#if canManage}
        <button
          type="button"
          class="btn btn-primary btn-sm"
          onclick={beginAddSecret}
        >
          <Icon name="plus" size="sm" />
          <span>Add secret</span>
        </button>
      {/if}
    </section>
  {:else if activeRevealed}
    <section class="flush-vault-section" aria-label="Revealed vault secret">
      <div class="vault-revealed-head">
        <div class="vault-head-row-primary">
          <span class="vault-title-cluster">
            <Icon name="lock" size="sm" />
            <span class="vault-bar-title">
              Vault secret
              {#if activeRevealed.is_historical}
                <span class="micro-label tabular">v{activeRevealed.version} (historical)</span>
              {:else}
                <span class="micro-label tabular">v{activeRevealed.version}</span>
              {/if}
            </span>
          </span>
          <button
            type="button"
            class="btn btn-sm vault-hide-mobile"
            onclick={onHide}
          >
            Hide
          </button>
        </div>

        <div class="vault-head-row-secondary">
          <span class="vault-countdown tabular">
            Auto-hides in {secretSecondsLeft}s
          </span>
          <div class="vault-bar-actions">
            {#if canManage}
              <button
                type="button"
                class="btn btn-sm"
                onclick={() => void handleStartEdit()}
              >
                Edit
              </button>
            {/if}
            <button
              type="button"
              class="btn btn-sm vault-hide-desktop"
              onclick={onHide}
            >
              Hide
            </button>
          </div>
        </div>
      </div>

      {#if revealedEntries.length === 0}
        <div class="flush-empty">Secret payload is empty.</div>
      {:else}
        <div class="vault-kv-list">
          {#each revealedEntries as entry (entry.key)}
            <div class="vault-kv-row">
              <div class="vault-kv-key">
                <code>{entry.key}</code>
                {#if activeRevealed.version === latestVersion}
                  {@render sharedAccess({ key: entry.key })}
                {/if}
              </div>
              <code class="vault-kv-val">{entry.value}</code>
              <button
                type="button"
                class="btn btn-sm secret-copy-btn {copiedSecretKey === entry.key ? 'btn-active-subtle' : ''}"
                onclick={() => void onCopyField(entry.key, entry.value)}
              >
                <Icon name={copiedSecretKey === entry.key ? 'check' : 'copy'} size="sm" />
                <span>{copiedSecretKey === entry.key ? 'Copied' : 'Copy'}</span>
              </button>
            </div>
          {/each}
        </div>
      {/if}
    </section>
  {:else}
    <section class="flush-vault-section" aria-label="Locked vault secret">
      <div class="vault-bar">
        <div class="vault-bar-left">
          <span class="vault-icon-wrap" aria-hidden="true">
            <Icon name="lock" size="sm" />
          </span>
          <div class="vault-bar-copy">
            <span class="vault-bar-title">Vault secret locked</span>
            <span class="vault-bar-sub tabular">
              {#if latestVersion ?? document.secret_version}
                v{latestVersion ?? document.secret_version} &middot;
              {/if}
              {#if canReveal}
                Revealing logs an audited read
              {:else}
                Vault reveal is unavailable for this account or server
              {/if}
            </span>
          </div>
        </div>
        <div class="vault-bar-actions">
          {#if canReveal}
            <button
              type="button"
              class="btn btn-primary btn-sm"
              disabled={revealingSecret}
              onclick={() => void onReveal()}
            >
              {revealingSecret ? 'Revealing...' : 'Reveal secret'}
            </button>
          {/if}
          {#if canManage && canReveal}
            <button
              type="button"
              class="btn btn-sm"
              disabled={revealingSecret}
              onclick={() => void handleStartEdit()}
            >
              Edit
            </button>
          {/if}
        </div>
      </div>
    </section>
  {/if}

  {#if !activeRevealed || activeRevealed.version !== latestVersion || editing}
    {@render sharedAccess()}
  {/if}
  {#if hasFields}
    <section class="section-block" aria-label="Secret versions">
      <div class="section-head">
        <h2>Secret versions</h2>
      </div>

      {#if versionsLoading && versions.length === 0}
        <div class="flush-empty">Loading secret history...</div>
      {:else if versionsError}
        <div class="flash flash-err" role="alert">
          <span class="flash-content">
            <span class="flash-icon"><Icon name="alert" size="sm" /></span>
            <span>{versionsError}</span>
          </span>
        </div>
      {:else if versions.length === 0}
        <div class="flush-empty">No historical secret versions visible.</div>
      {:else}
        <div class="flush-list">
          {#each versions as v (v.version)}
            {@const isCurrent = (latestVersion ?? document.secret_version) === v.version}
            <div class="flush-row">
              <div class="row-main">
                <div class="row-title-line">
                  <span class="row-title tabular">v{v.version}</span>
                  {#if isCurrent}
                    <span class="micro-label">Current</span>
                  {/if}
                </div>
                <div class="row-sub tabular" title={v.changed_at}>
                  {formatRelativePast(v.changed_at)} &middot; {v.changed_by}
                </div>
              </div>
              <div class="vault-bar-actions">
                {#if activeRevealed && activeRevealed.version === v.version}
                  <span class="role-static">Viewing</span>
                {:else if canReveal}
                  <button
                    type="button"
                    class="btn btn-sm"
                    disabled={revealingSecret || revealingVersion === v.version}
                    onclick={() => void handleRevealVersion(v.version)}
                  >
                    {revealingVersion === v.version ? 'Revealing...' : 'Reveal'}
                  </button>
                {/if}
                {#if canManage && !isCurrent && canReveal}
                  <button
                    type="button"
                    class="btn btn-sm"
                    disabled={revealingSecret || saving}
                    onclick={() => requestRestoreVersion(v.version)}
                  >
                    Restore
                  </button>
                {/if}
              </div>
            </div>
          {/each}
        </div>
      {/if}
    </section>
  {/if}
</div>

<style>
  .vault-kv-key { display: flex; flex-wrap: wrap; align-items: center; gap: 0.4rem; white-space: normal; overflow-wrap: anywhere; }
</style>
