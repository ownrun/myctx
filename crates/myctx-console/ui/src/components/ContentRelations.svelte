<script lang="ts">
  import Icon from '../Icon.svelte';
  import DropdownMenu, { type DropdownOption } from './DropdownMenu.svelte';
  import {
    errorMessage,
    formatRelationLabel,
    formatRelativePast,
    isLinkRelation,
    LinkRelation,
    type ConfirmModalState,
    type ContentDocumentLink,
    type ContentDocumentSummary,
    type ContentDocumentsResponse,
    type ContentRelationsResponse,
    type RelatedDocumentSummary,
  } from '../types';

  interface Props {
    documentId: string;
    data: ContentRelationsResponse | null;
    loading: boolean;
    error: string | null;
    canImport: boolean;
    canEditLinks: boolean;
    request: <T>(
      path: string,
      options?: { method?: 'GET' | 'POST' | 'PUT' | 'DELETE'; body?: unknown },
    ) => Promise<T>;
    onRetry: () => void;
    onOpenRelated: (id: string) => void;
    onImportAndLink: () => void;
    onLinksMutated: () => Promise<void>;
    onFlash: (kind: 'ok' | 'err', text: string) => void;
    onRequestConfirm: (modal: ConfirmModalState) => void;
  }

  let {
    documentId,
    data,
    loading,
    error,
    canImport,
    canEditLinks,
    request,
    onRetry,
    onOpenRelated,
    onImportAndLink,
    onLinksMutated,
    onFlash,
    onRequestConfirm,
  }: Props = $props();

  const RELATION_OPTIONS: Array<{ value: LinkRelation; label: string; hint: string }> = [
    {
      value: LinkRelation.RelatedTo,
      label: 'related to',
      hint: 'General association between documents',
    },
    {
      value: LinkRelation.PartOf,
      label: 'part of',
      hint: 'This document belongs to a parent dossier or trip',
    },
    {
      value: LinkRelation.EvidenceFor,
      label: 'evidence for',
      hint: 'Supports a claim, application, or filing',
    },
    {
      value: LinkRelation.Supersedes,
      label: 'supersedes',
      hint: 'Replaces an older physical or legal document',
    },
  ];

  // Inline "+ Link document" form state
  let linkFormOpen = $state(false);
  let searchQuery = $state('');
  let searchResults = $state<ContentDocumentSummary[]>([]);
  let searching = $state(false);
  let searchError = $state<string | null>(null);
  let selectedTarget = $state<ContentDocumentSummary | null>(null);
  let relation = $state<LinkRelation>(LinkRelation.RelatedTo);
  let note = $state('');
  let submitting = $state(false);
  let submitError = $state<string | null>(null);
  let unlinkingKey = $state<string | null>(null);
  let searchTimer: ReturnType<typeof setTimeout> | null = null;
  let searchSeq = 0;
  let lastDocumentId = '';

  $effect(() => {
    if (documentId !== lastDocumentId) {
      lastDocumentId = documentId;
      resetLinkForm();
    }
  });

  $effect(() => {
    return () => {
      if (searchTimer !== null) {
        clearTimeout(searchTimer);
        searchTimer = null;
      }
    };
  });

  const explicitLinks = $derived(data?.links ?? []);
  const predecessors = $derived(
    data ? data.related.filter((r) => r.relation_kind === 'predecessor') : [],
  );
  const references = $derived(
    data ? data.related.filter((r) => r.relation_kind === 'reference') : [],
  );
  const sharedTags = $derived(
    data ? data.related.filter((r) => r.relation_kind === 'shared_tags') : [],
  );

  const relationMenuOptions = $derived<DropdownOption[]>(
    RELATION_OPTIONS.map((opt) => ({
      value: opt.value,
      label: opt.label,
      hint: opt.hint,
      checked: relation === opt.value,
    })),
  );

  const selectedRelationLabel = $derived(
    RELATION_OPTIONS.find((opt) => opt.value === relation)?.label ??
      formatRelationLabel(relation),
  );

  function isEmailExternalKey(key: string | null | undefined): boolean {
    return Boolean(key && key.startsWith('email:'));
  }

  function resetLinkForm() {
    if (searchTimer !== null) {
      clearTimeout(searchTimer);
      searchTimer = null;
    }
    searchSeq++;
    linkFormOpen = false;
    searchQuery = '';
    searchResults = [];
    searching = false;
    searchError = null;
    selectedTarget = null;
    relation = LinkRelation.RelatedTo;
    note = '';
    submitting = false;
    submitError = null;
  }

  function openLinkForm() {
    linkFormOpen = true;
    submitError = null;
    searchError = null;
    if (searchResults.length === 0 && !selectedTarget) {
      void runDocSearch('');
    }
  }

  async function runDocSearch(q: string) {
    const seq = ++searchSeq;
    searching = true;
    searchError = null;
    try {
      const params = new URLSearchParams();
      if (q.trim()) params.set('q', q.trim());
      else params.set('sort', 'updated');
      params.set('limit', '8');
      const res = await request<ContentDocumentsResponse>(
        `/api/content/documents?${params.toString()}`,
      );
      if (seq !== searchSeq) return;
      searchResults = res.documents.filter((it) => it.id !== documentId);
    } catch (err) {
      if (seq !== searchSeq) return;
      searchError = errorMessage(err, 'Failed to search documents.');
    } finally {
      if (seq === searchSeq) searching = false;
    }
  }

  function handleSearchInput(event: Event) {
    const next = (event.currentTarget as HTMLInputElement).value;
    searchQuery = next;
    selectedTarget = null;
    submitError = null;
    if (searchTimer !== null) clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      searchTimer = null;
      void runDocSearch(next);
    }, 180);
  }

  async function handleLinkSubmit(event: SubmitEvent) {
    event.preventDefault();
    if (!canEditLinks || submitting || !selectedTarget) return;
    submitting = true;
    submitError = null;
    try {
      const body: Record<string, unknown> = {
        to_id: selectedTarget.id,
        relation,
      };
      const trimmedNote = note.trim();
      if (trimmedNote) body.note = trimmedNote;
      await request<unknown>(
        `/api/content/documents/${encodeURIComponent(documentId)}/links`,
        { method: 'POST', body },
      );
      const linkedTitle = selectedTarget.title;
      resetLinkForm();
      await onLinksMutated();
      onFlash('ok', `Linked "${linkedTitle}".`);
    } catch (err) {
      submitError = errorMessage(err, 'Failed to link document.');
    } finally {
      submitting = false;
    }
  }

  function requestUnlink(link: ContentDocumentLink) {
    if (!canEditLinks || link.direction !== 'outgoing') return;
    const key = `${link.direction}:${link.relation}:${link.document.id}`;
    onRequestConfirm({
      kind: 'custom',
      title: `Remove link to "${link.document.title}"?`,
      body: `This removes the "${formatRelationLabel(link.relation)}" link without modifying either document.`,
      confirmLabel: 'Remove Link',
      danger: true,
      onConfirm: async () => {
        unlinkingKey = key;
        try {
          await request<{ deleted: boolean }>(
            `/api/content/documents/${encodeURIComponent(documentId)}/links`,
            {
              method: 'DELETE',
              body: {
                to_id: link.document.id,
                relation: link.relation,
                direction: link.direction,
              },
            },
          );
          await onLinksMutated();
          onFlash('ok', `Removed link to "${link.document.title}".`);
        } catch (err) {
          onFlash(
            'err',
            errorMessage(err, 'Failed to remove document link.'),
          );
        } finally {
          unlinkingKey = null;
        }
      },
    });
  }
</script>

{#snippet renderRelatedGroup(title: string, documents: RelatedDocumentSummary[])}
  {#if documents.length > 0}
    <section class="section-block">
      <div class="section-head">
        <h2>{title}</h2>
      </div>

      <div class="flush-list">
        {#each documents as rel (rel.id + rel.relation_kind + (rel.direction ?? ''))}
          {@const fromEmail = isEmailExternalKey(rel.external_key)}
          <div class="flush-row related-row">
            <button
              type="button"
              class="related-row-trigger"
              onclick={() => onOpenRelated(rel.id)}
            >
              <span class="item-row-head">
                <span class="doc-link-title-line">
                  {#if fromEmail}
                    <span class="row-cue" aria-label="Imported email">
                      <Icon name="mail" size="sm" />
                    </span>
                  {/if}
                  <span class="item-row-title">{rel.title}</span>
                </span>
                <span class="item-row-right tabular">
                  {#if rel.archived_at}
                    <span class="archived-badge">Archived</span>
                  {/if}
                  {#if rel.relation_kind === 'reference' && rel.direction}
                    <span class="relation-dir">
                      {rel.direction === 'outgoing' ? 'References' : 'Referenced by'}
                    </span>
                  {/if}
                  <span class="item-updated" title={rel.updated_at}>
                    v{rel.version} &middot; {formatRelativePast(rel.updated_at)}
                  </span>
                </span>
              </span>

              <span class="item-meta">
                <code class="item-space">{rel.space}</code>
                {#if rel.shared_tags.length > 0}
                  <span class="meta-sep" aria-hidden="true">&middot;</span>
                  <span class="shared-tags-inline">
                    {#each rel.shared_tags as tag (tag)}
                      <span class="shared-tag-muted">#{tag}</span>
                    {/each}
                  </span>
                {/if}
              </span>
            </button>

            <button
              type="button"
              class="icon-btn chevron-btn"
              aria-label="Open {rel.title}"
              onclick={() => onOpenRelated(rel.id)}
            >
              <Icon name="chevron" size="sm" />
            </button>
          </div>
        {/each}
      </div>
    </section>
  {/if}
{/snippet}

<div class="relations-panel">
  {#if loading && !data}
    <div class="loading-box" role="status">Loading links...</div>
  {:else if error}
    <div class="flush-error-block">
      <div class="flash flash-err" role="alert">
        <span class="flash-content">
          <span class="flash-icon"><Icon name="alert" size="sm" /></span>
          <span>{error}</span>
        </span>
      </div>
      <button type="button" class="btn btn-sm" onclick={onRetry}>
        <Icon name="refresh" size="sm" />
        <span>Retry</span>
      </button>
    </div>
  {:else if data}
    <section class="section-block">
      <div class="section-head">
        <h2>Linked documents</h2>
        <div class="section-head-actions">
          {#if canEditLinks && !linkFormOpen}
            <button
              type="button"
              class="btn btn-sm"
              onclick={openLinkForm}
            >
              <Icon name="plus" size="sm" />
              <span>Link document</span>
            </button>
          {/if}
          {#if canImport}
            <button
              type="button"
              class="btn btn-sm"
              onclick={onImportAndLink}
            >
              <Icon name="mail" size="sm" />
              <span>Import email</span>
            </button>
          {/if}
        </div>
      </div>

      {#if linkFormOpen && canEditLinks}
        <form class="flush-form link-create-form" onsubmit={handleLinkSubmit}>
          {#if submitError}
            <div class="flash flash-err" role="alert">
              <span class="flash-content">
                <span class="flash-icon"><Icon name="alert" size="sm" /></span>
                <span>{submitError}</span>
              </span>
            </div>
          {/if}

          <div class="link-form-target">
            {#if selectedTarget}
              <div class="link-selected-chip">
                <span class="link-selected-main">
                  <span class="row-title">{selectedTarget.title}</span>
                  <code class="item-space">{selectedTarget.space}</code>
                </span>
                <button
                  type="button"
                  class="icon-btn"
                  aria-label="Choose a different document"
                  disabled={submitting}
                  onclick={() => {
                    selectedTarget = null;
                    void runDocSearch(searchQuery);
                  }}
                >
                  <Icon name="close" size="sm" />
                </button>
              </div>
            {:else}
              <input
                type="text"
                class="link-search-input"
                value={searchQuery}
                oninput={handleSearchInput}
                placeholder="Search documents to link..."
                aria-label="Search documents to link"
                autocomplete="off"
                disabled={submitting}
              />

              {#if searchError}
                <p class="hint text-danger">{searchError}</p>
              {:else if searching && searchResults.length === 0}
                <p class="hint">Searching...</p>
              {:else if searchResults.length === 0}
                <p class="hint">No matching documents found.</p>
              {:else}
                <div class="link-search-results" role="listbox" aria-label="Matching documents">
                  {#each searchResults as hit (hit.id)}
                    <button
                      type="button"
                      class="link-search-hit"
                      onclick={() => {
                        selectedTarget = hit;
                        submitError = null;
                      }}
                    >
                      <span class="link-hit-title">{hit.title}</span>
                      <span class="link-hit-meta tabular">
                        <code>{hit.space}</code>
                        <span>v{hit.version}</span>
                      </span>
                    </button>
                  {/each}
                </div>
              {/if}
            {/if}
          </div>

          <div class="link-form-controls">
            <DropdownMenu
              label={selectedRelationLabel}
              ariaLabel="Link relation"
              sheetTitle="Relation"
              variant="select"
              size="md"
              align="left"
              options={relationMenuOptions}
              disabled={submitting}
              onSelect={(val) => {
                if (isLinkRelation(val)) relation = val;
              }}
            />

            <input
              type="text"
              class="link-note-input"
              bind:value={note}
              maxlength="300"
              placeholder="Optional note..."
              aria-label="Link note (optional)"
              disabled={submitting}
            />

            <div class="link-form-actions">
              <button
                type="button"
                class="btn btn-sm"
                disabled={submitting}
                onclick={resetLinkForm}
              >
                Cancel
              </button>
              <button
                type="submit"
                class="btn btn-primary btn-sm"
                disabled={submitting || !selectedTarget}
              >
                {submitting ? 'Linking...' : 'Link'}
              </button>
            </div>
          </div>
        </form>
      {/if}

      {#if explicitLinks.length > 0}
        <div class="flush-list">
          {#each explicitLinks as link (link.direction + ':' + link.relation + ':' + link.document.id)}
            {@const linkKey = `${link.direction}:${link.relation}:${link.document.id}`}
            {@const fromEmail = isEmailExternalKey(link.document.external_key)}
            {@const canUnlink = canEditLinks && link.direction === 'outgoing'}
            <div class="flush-row related-row doc-link-row">
              <button
                type="button"
                class="related-row-trigger"
                onclick={() => onOpenRelated(link.document.id)}
              >
                <span class="item-row-head doc-link-row-head">
                  <span class="relation-pill">
                    {link.direction === 'outgoing' ? '\u2192' : '\u2190'} {formatRelationLabel(link.relation)}
                  </span>
                  <span class="doc-link-title-line">
                    {#if fromEmail}
                      <span class="row-cue" aria-label="Imported email">
                        <Icon name="mail" size="sm" />
                      </span>
                    {/if}
                    <span class="item-row-title">{link.document.title}</span>
                  </span>
                  <span class="item-row-right tabular">
                    {#if link.document.archived_at}
                      <span class="archived-badge">Archived</span>
                    {/if}
                    <span class="item-updated" title={link.document.updated_at}>
                      v{link.document.version} &middot; {formatRelativePast(link.document.updated_at)}
                    </span>
                  </span>
                </span>

                {#if link.note}
                  <span class="doc-link-note">{link.note}</span>
                {/if}

                <span class="item-meta">
                  <code class="item-space">{link.document.space}</code>
                  {#if link.created_by}
                    <span class="meta-sep" aria-hidden="true">&middot;</span>
                    <span title={link.created_at}>
                      linked by {link.created_by}
                    </span>
                  {/if}
                </span>
              </button>

              {#if canUnlink}
                <button
                  type="button"
                  class="icon-btn"
                  aria-label="Unlink {link.document.title}"
                  title="Remove link"
                  disabled={unlinkingKey === linkKey}
                  onclick={() => requestUnlink(link)}
                >
                  <Icon name="close" size="sm" />
                </button>
              {/if}

              <button
                type="button"
                class="icon-btn chevron-btn"
                aria-label="Open {link.document.title}"
                onclick={() => onOpenRelated(link.document.id)}
              >
                <Icon name="chevron" size="sm" />
              </button>
            </div>
          {/each}
        </div>
      {:else if !linkFormOpen}
        <div class="flush-empty">
          No linked documents yet.
        </div>
      {/if}
    </section>

    {#if data.related.length > 0}
      {@render renderRelatedGroup('Replaced documents', predecessors)}
      {@render renderRelatedGroup('Mentioned in', references)}
      {@render renderRelatedGroup('Similar documents', sharedTags)}
    {/if}
  {/if}
</div>
