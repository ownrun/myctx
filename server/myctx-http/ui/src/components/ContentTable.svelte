<script lang="ts">
  import { onDestroy, tick } from 'svelte';
  import Icon from '../Icon.svelte';
  import FolderMascot from './FolderMascot.svelte';
  import DropdownMenu, { type DropdownOption } from './DropdownMenu.svelte';
  import {
    errorMessage,
    cleanBrowseSnippet,
    formatRelativePast,
    isContentOriginFilter,
    isContentSort,
    isEmailDocument,
    type ContentBulkArchiveResponse,
    matchLabel,
    type SearchMatch,
    type ContentDocumentSummary,
    type ContentMode,
    type ContentOriginFilter,
    type ContentOverviewResponse,
    type ContentSort,
    type ContentTagStat,
  } from '../types';

  interface Props {
    overview: ContentOverviewResponse | null;
    documents: ContentDocumentSummary[];
    relatedTags: ContentTagStat[];
    mode: ContentMode;
    sourcesEnabled: boolean;
    loading: boolean;
    loadingMore: boolean;
    error: string | null;
    hasMore: boolean;
    searchQuery: string;
    selectedSpace: string;
    selectedTags: string[];
    selectedOrigin: ContentOriginFilter;
    sourcePrefix: string;
    sourceLabel: string;
    expiringOnly: boolean;
    includeArchived: boolean;
    expiredCount: number;
    expiringSoon30Count: number;
    sort: ContentSort;
    isDesktopRail: boolean;
    showRailExpand: boolean;
    onExpandRail: () => void;
    onOpenCommandPalette: () => void;
    onSearchChange: (value: string) => void;
    onAddTag: (tag: string) => void;
    onRemoveTag: (tag: string) => void;
    onPopToTagIndex: (idx: number) => void;
    onPopToSpace: () => void;
    onSelectSpace: (space: string) => void;
    onSelectAllDocuments: () => void;
    onSelectStatus: (status: 'active' | 'expiring' | 'archived') => void;
    onToggleExpiring: () => void;
    onOriginChange: (origin: ContentOriginFilter) => void;
    onToggleArchived: () => void;
    onSortChange: (sort: ContentSort) => void;
    onClearSourcePrefix: () => void;
    onClearFilters: () => void;
    onLoadMore: () => void;
    onOpenDocument: (id: string, hit?: SearchMatch) => void;
    onRetry: () => void;
    onNavigateTab: (tab: 'sources' | 'auth') => void;
    bulkArchiving: boolean;
    focusKeywordNonce?: number;
    onBulkArchive: (ids: string[], reason?: string) => Promise<ContentBulkArchiveResponse | null>;
  }

  let {
    overview,
    documents,
    relatedTags,
    mode,
    sourcesEnabled,
    loading,
    loadingMore,
    error,
    hasMore,
    searchQuery,
    selectedSpace,
    selectedTags,
    selectedOrigin,
    sourcePrefix,
    sourceLabel,
    expiringOnly,
    includeArchived,
    expiredCount,
    expiringSoon30Count,
    sort,
    isDesktopRail,
    showRailExpand,
    onExpandRail,
    onOpenCommandPalette,
    onSearchChange,
    onAddTag,
    onRemoveTag,
    onPopToTagIndex,
    onPopToSpace,
    onSelectSpace,
    onSelectAllDocuments,
    onSelectStatus,
    onToggleExpiring,
    onOriginChange,
    onToggleArchived,
    onSortChange,
    onClearSourcePrefix,
    onClearFilters,
    onLoadMore,
    onOpenDocument,
    onRetry,
    onNavigateTab,
    bulkArchiving,
    focusKeywordNonce = 0,
    onBulkArchive,
  }: Props = $props();

  let inputValue = $state('');
  let keywordFilterOpen = $state(false);
  let searchInputEl = $state<HTMLInputElement | null>(null);
  let debounceTimer: ReturnType<typeof setTimeout> | null = null;
  let lastSearchQueryProp = '';
  let lastFocusKeywordNonce = 0;

  const matchPreview = 3;
  let expandedMatches = $state<string | null>(null);
  let selectMode = $state(false);
  let selectedIds = $state<Set<string>>(new Set());
  let confirmBulk = $state(false);
  let bulkReason = $state('');
  let bulkError = $state<string | null>(null);

  const MAX_BULK_SELECT = 100;

  const selectableDocuments = $derived(
    documents.filter((i) => !i.archived_at && i.my_access === 'owner'),
  );
  const selectableIdSet = $derived(new Set(selectableDocuments.map((i) => i.id)));
  const hasSelectableDocuments = $derived(selectableDocuments.length > 0);
  const allVisibleSelected = $derived(
    selectableDocuments.length > 0 &&
      selectableDocuments
        .slice(0, MAX_BULK_SELECT)
        .every((i) => selectedIds.has(i.id)),
  );

  $effect(() => {
    const valid = selectableIdSet;
    let changed = false;
    const next = new Set<string>();
    for (const id of selectedIds) {
      if (valid.has(id)) next.add(id);
      else changed = true;
    }
    if (changed) selectedIds = next;
    if (next.size === 0 && confirmBulk) confirmBulk = false;
  });

  function enterOrExitSelectMode() {
    selectMode = !selectMode;
    selectedIds = new Set();
    confirmBulk = false;
    bulkReason = '';
    bulkError = null;
  }

  function toggleDocumentSelected(id: string) {
    if (!selectableIdSet.has(id)) return;
    bulkError = null;
    const next = new Set(selectedIds);
    if (next.has(id)) {
      next.delete(id);
    } else if (next.size < MAX_BULK_SELECT) {
      next.add(id);
    }
    selectedIds = next;
  }

  function toggleSelectAllVisible() {
    bulkError = null;
    if (allVisibleSelected) {
      selectedIds = new Set();
      confirmBulk = false;
    } else {
      selectedIds = new Set(
        selectableDocuments.slice(0, MAX_BULK_SELECT).map((i) => i.id),
      );
    }
  }

  async function submitBulkArchive(event: SubmitEvent) {
    event.preventDefault();
    if (selectedIds.size === 0 || bulkArchiving) return;
    bulkError = null;
    const ids = Array.from(selectedIds);
    const trimmed = bulkReason.trim() || undefined;
    try {
      const res = await onBulkArchive(ids, trimmed);
      if (res) {
        selectMode = false;
        selectedIds = new Set();
        confirmBulk = false;
        bulkReason = '';
      }
    } catch (err) {
      bulkError = errorMessage(err, 'Failed to archive selected documents.');
    }
  }

  $effect(() => {
    inputValue = searchQuery;
    if (
      lastSearchQueryProp &&
      !searchQuery &&
      (typeof document === 'undefined' || document.activeElement !== searchInputEl)
    ) {
      keywordFilterOpen = false;
    }
    lastSearchQueryProp = searchQuery;
  });

  $effect(() => {
    if (focusKeywordNonce > lastFocusKeywordNonce) {
      lastFocusKeywordNonce = focusKeywordNonce;
      openKeywordFilter();
    }
  });

  const showKeywordInput = $derived(
    keywordFilterOpen || searchQuery.trim().length > 0 || inputValue.length > 0,
  );

  const filterPlaceholder = $derived(
    selectedSpace ? `Filter in ${selectedSpace}...` : 'Search documents, files and secrets...',
  );

  const hasScopeFilters = $derived(
    selectedSpace.length > 0 ||
      selectedTags.length > 0 ||
      selectedOrigin.length > 0 ||
      sourcePrefix.length > 0 ||
      expiringOnly ||
      includeArchived,
  );

  const hasActiveFilters = $derived(
    searchQuery.trim().length > 0 || hasScopeFilters,
  );

  const hasRemovableChips = $derived(
    selectedTags.length > 0 ||
      selectedOrigin.length > 0 ||
      sourcePrefix.length > 0 ||
      expiringOnly ||
      includeArchived,
  );

  const showUrgentExpiryStrip = $derived(
    (expiredCount > 0 || expiringSoon30Count > 0) &&
      !expiringOnly &&
      !includeArchived &&
      !sourcePrefix &&
      searchQuery.trim().length === 0,
  );

  const urgentExpiryCopy = $derived.by(() => {
    if (expiredCount > 0 && expiringSoon30Count > 0) {
      return `${expiredCount} expired \u00B7 ${expiringSoon30Count} expiring within 30 days`;
    }
    if (expiredCount > 0) {
      return `${expiredCount} ${expiredCount === 1 ? 'document' : 'documents'} expired`;
    }
    return `${expiringSoon30Count} ${expiringSoon30Count === 1 ? 'document' : 'documents'} expiring within 30 days`;
  });

  const circleSet = $derived(
    new Set((overview?.circles ?? []).map((c) => c.circle)),
  );

  const scopeMenuOptions = $derived.by<DropdownOption[]>(() => {
    const opts: DropdownOption[] = [
      {
        value: '',
        label: 'All spaces',
        icon: 'layers',
        checked: selectedSpace === '',
      },
    ];
    for (const sp of overview?.spaces ?? []) {
      const isCircle = circleSet.has(sp.space);
      opts.push({
        value: sp.space,
        label: sp.space,
        detail: isCircle ? 'Circle' : 'Personal',
        icon: isCircle ? 'users' : 'user',
        checked: selectedSpace === sp.space,
      });
    }
    return opts;
  });

  function handleScopeMenuSelect(val: string) {
    if (val === '') {
      onSelectAllDocuments();
    } else if (val === selectedSpace) {
      onPopToSpace();
    } else {
      onSelectSpace(val);
    }
  }

  const facetTags = $derived.by(() => {
    const selectedSet = new Set(selectedTags);
    const spaceLower = selectedSpace.toLowerCase();
    const source =
      relatedTags.length > 0
        ? relatedTags
        : (overview?.tags ?? []);
    return source.filter(
      (t) =>
        !selectedSet.has(t.tag) &&
        (!spaceLower || t.tag.toLowerCase() !== spaceLower),
    );
  });

  const activeFilterCount = $derived(
    (selectedOrigin ? 1 : 0) +
      (expiringOnly ? 1 : 0) +
      (includeArchived ? 1 : 0) +
      selectedTags.length +
      (sourcePrefix ? 1 : 0),
  );

  const filterMenuOptions = $derived.by<DropdownOption[]>(() => {
    const opts: DropdownOption[] = [
      {
        value: 'action:keyword',
        label: 'Filter by keyword...',
        icon: 'filter',
        detail: '/',
      },
      {
        value: 'status:active',
        label: 'Active',
        group: 'Status',
        checked: !expiringOnly && !includeArchived,
      },
      {
        value: 'status:expiring',
        label: 'Expiring soon',
        group: 'Status',
        checked: expiringOnly,
      },
      {
        value: 'status:archived',
        label: 'Archived',
        group: 'Status',
        checked: includeArchived,
      },
      { value: 'origin:', label: 'All origins', group: 'Origin', checked: selectedOrigin === '' },
      { value: 'origin:note', label: 'Notes & docs', group: 'Origin', checked: selectedOrigin === 'note' },
      { value: 'origin:email', label: 'From connectors', group: 'Origin', checked: selectedOrigin === 'email' },
    ];
    if (selectedTags.length < 10) {
      for (const t of facetTags) {
        opts.push({
          value: `tag:${t.tag}`,
          label: `#${t.tag}`,
          group: 'Tags',
        });
      }
    }
    return opts;
  });

  function openKeywordFilter() {
    keywordFilterOpen = true;
    void tick().then(() => {
      searchInputEl?.focus();
      searchInputEl?.select();
    });
  }

  function handleFilterMenuSelect(val: string) {
    if (val === 'action:keyword') {
      openKeywordFilter();
    } else if (val === 'status:active') {
      onSelectStatus('active');
    } else if (val === 'status:expiring') {
      onSelectStatus('expiring');
    } else if (val === 'status:archived') {
      onSelectStatus('archived');
    } else if (val.startsWith('origin:')) {
      const origin = val.slice('origin:'.length);
      if (isContentOriginFilter(origin)) onOriginChange(origin);
    } else if (val.startsWith('tag:')) {
      onAddTag(val.slice('tag:'.length));
    }
  }

  const effectiveSortKey = $derived.by(() => {
    if (sort) return sort;
    if (searchQuery.trim()) return '';
    if (expiringOnly) return 'expiring';
    return 'updated';
  });

  const sortLabelMap: Record<string, string> = {
    '': 'Relevance',
    updated: 'Updated',
    created: 'Created',
    title: 'Title A-Z',
    expiring: 'Expiring',
    version: 'Most revised',
  };

  const sortMenuOptions = $derived.by<DropdownOption[]>(() => {
    const opts: DropdownOption[] = [];
    if (searchQuery.trim()) {
      opts.push({
        value: '',
        label: 'Relevance',
        checked: effectiveSortKey === '',
      });
    }
    opts.push(
      { value: 'updated', label: 'Updated', checked: effectiveSortKey === 'updated' },
      { value: 'created', label: 'Created', checked: effectiveSortKey === 'created' },
      { value: 'title', label: 'Title A-Z', checked: effectiveSortKey === 'title' },
      { value: 'expiring', label: 'Expiring soon', checked: effectiveSortKey === 'expiring' },
      { value: 'version', label: 'Most revised', checked: effectiveSortKey === 'version' },
    );
    return opts;
  });

  const scopeButtonLabel = $derived(selectedSpace || 'All spaces');

  const totalShownHint = $derived.by(() => {
    if (
      !overview ||
      searchQuery.trim() ||
      selectedTags.length > 0 ||
      selectedOrigin ||
      sourcePrefix ||
      expiringOnly ||
      includeArchived
    ) {
      return null;
    }
    if (selectedSpace) {
      const stat = overview.spaces.find((s) => s.space === selectedSpace);
      return stat ? `Showing ${documents.length} of ${stat.document_count}` : null;
    }
    return `Showing ${documents.length} of ${overview.total_documents}`;
  });

  interface DocumentGroup {
    label: string | null;
    documents: ContentDocumentSummary[];
  }

  function classifyTimeBucket(iso: string, now: Date): string {
    const ts = new Date(iso);
    if (Number.isNaN(ts.getTime())) return 'Earlier';
    const startOfToday = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
    const diffMs = startOfToday - ts.getTime();
    if (ts.getTime() >= startOfToday) return 'Today';
    if (diffMs <= 6 * 86_400_000) return 'This Week';
    if (diffMs <= 29 * 86_400_000) return 'This Month';
    return 'Earlier';
  }

  function classifyExpiringBucket(daysLeft: number | null): string {
    if (daysLeft === null) return 'No expiry';
    if (daysLeft < 0) return 'Expired';
    if (daysLeft <= 30) return 'Next 30 days';
    return 'Later';
  }

  const groupedDocuments = $derived.by<DocumentGroup[]>(() => {
    if (documents.length === 0) return [];
    const key = effectiveSortKey;

    if (key === 'title' || key === 'version' || key === '') {
      return [{ label: null, documents }];
    }

    const groups = new Map<string, ContentDocumentSummary[]>();
    const now = new Date();

    for (const document of documents) {
      const bucket =
        key === 'expiring'
          ? classifyExpiringBucket(document.days_left)
          : classifyTimeBucket(document.updated_at, now);
      const list = groups.get(bucket);
      if (list) list.push(document);
      else groups.set(bucket, [document]);
    }

    const order =
      key === 'expiring'
        ? ['Expired', 'Next 30 days', 'Later', 'No expiry']
        : ['Today', 'This Week', 'This Month', 'Earlier'];

    const out: DocumentGroup[] = [];
    for (const label of order) {
      const list = groups.get(label);
      if (list && list.length > 0) {
        out.push({ label, documents: list });
      }
    }
    return out;
  });

  function formatTableExpiry(daysLeft: number | null): {
    label: string;
    tone: 'danger' | 'warn' | 'muted';
  } | null {
    if (daysLeft === null) return null;
    if (daysLeft < 0) return { label: 'Expired', tone: 'danger' };
    if (daysLeft === 0) return { label: 'Today', tone: 'warn' };
    if (daysLeft <= 30) return { label: `${daysLeft}d`, tone: 'warn' };
    if (daysLeft <= 365) return { label: `${daysLeft}d`, tone: 'muted' };
    return null;
  }

  onDestroy(() => {
    if (debounceTimer !== null) clearTimeout(debounceTimer);
  });

  function handleSearchInput(event: Event) {
    const next = (event.currentTarget as HTMLInputElement).value;
    inputValue = next;
    if (debounceTimer !== null) clearTimeout(debounceTimer);
    debounceTimer = setTimeout(() => {
      debounceTimer = null;
      onSearchChange(next);
    }, 220);
  }

  function clearSearch() {
    if (debounceTimer !== null) {
      clearTimeout(debounceTimer);
      debounceTimer = null;
    }
    const hadQuery = searchQuery.trim().length > 0;
    inputValue = '';
    keywordFilterOpen = false;
    if (hadQuery) {
      onSearchChange('');
    }
  }

  function handleClearAll() {
    if (debounceTimer !== null) {
      clearTimeout(debounceTimer);
      debounceTimer = null;
    }
    inputValue = '';
    keywordFilterOpen = false;
    onClearFilters();
  }

  function handleSearchBlur() {
    if (inputValue.trim().length === 0 && searchQuery.trim().length === 0) {
      keywordFilterOpen = false;
    }
  }

  function handleSearchKeydown(event: KeyboardEvent) {
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      if (inputValue.length > 0) {
        if (debounceTimer !== null) {
          clearTimeout(debounceTimer);
          debounceTimer = null;
        }
        inputValue = '';
        if (searchQuery.trim().length > 0) {
          onSearchChange('');
        }
      } else {
        keywordFilterOpen = false;
        searchInputEl?.blur();
      }
    }
  }
</script>

{#snippet renderKeywordSearch(wrapClass: string, iconClass: string, inputClass: string)}
  <div class={wrapClass}>
    <span class={iconClass} aria-hidden="true">
      <Icon name="filter" size="sm" />
    </span>
    <input
      bind:this={searchInputEl}
      type="text"
      data-inline-filter="true"
      class={inputClass}
      value={inputValue}
      onfocus={() => (keywordFilterOpen = true)}
      oninput={handleSearchInput}
      onkeydown={handleSearchKeydown}
      onblur={handleSearchBlur}
      placeholder={filterPlaceholder}
      aria-label={filterPlaceholder}
    />
    <button
      type="button"
      class="search-clear"
      aria-label={inputValue.length > 0 ? 'Clear keyword filter' : 'Close keyword filter'}
      onmousedown={(e) => e.preventDefault()}
      onclick={clearSearch}
    >
      <Icon name="close" size="sm" />
    </button>
  </div>
{/snippet}

{#snippet renderSelectToggle(extraClass: string)}
  {#if hasSelectableDocuments || selectMode}
    <button
      type="button"
      class="btn btn-sm {extraClass} {selectMode ? 'btn-active-subtle' : ''}"
      aria-pressed={selectMode}
      disabled={bulkArchiving}
      onclick={enterOrExitSelectMode}
    >
      {selectMode ? 'Cancel' : 'Select'}
    </button>
  {/if}
{/snippet}

<div class="collection-view">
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

          <nav class="topbar-breadcrumbs topbar-breadcrumbs-primary" aria-label="Collection scope">
            <div class="topbar-scope-menu {selectedTags.length > 0 ? 'topbar-scope-menu-muted' : ''}">
              <DropdownMenu
                label={scopeButtonLabel}
                ariaLabel="Switch space scope"
                options={scopeMenuOptions}
                variant="ghost"
                align="left"
                onSelect={handleScopeMenuSelect}
              />
            </div>

            {#each selectedTags as tag, idx (tag)}
              <span class="topbar-crumb-sep" aria-hidden="true">/</span>
              <button
                type="button"
                class="topbar-crumb-btn {idx === selectedTags.length - 1 ? 'topbar-title-crumb' : ''}"
                onclick={() => onPopToTagIndex(idx)}
              >
                #{tag}
              </button>
            {/each}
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
          {#if showKeywordInput}
            {@render renderKeywordSearch('topbar-search-wrap topbar-filter-wrap', 'topbar-search-icon', 'topbar-search-input')}
          {/if}

          <DropdownMenu
            label="Filter"
            icon="filter"
            ariaLabel="Filter documents by keyword, status, origin, or tag"
            sheetTitle="Filter"
            options={filterMenuOptions}
            variant="secondary"
            align="right"
            active={activeFilterCount > 0}
            onSelect={handleFilterMenuSelect}
          />
        </div>
      </div>
    </div>
  {/if}

  <div class="collection-canvas">
    {#if !isDesktopRail}
      <div class="collection-filterbar">
        <div class="collection-menus collection-menus-mobile">
          <DropdownMenu
            label="Filter"
            icon="filter"
            ariaLabel="Filter documents by keyword, status, origin, or tag"
            sheetTitle="Filter"
            options={filterMenuOptions}
            variant="secondary"
            align="left"
            active={activeFilterCount > 0}
            onSelect={handleFilterMenuSelect}
          />

          <DropdownMenu
            label={sortLabelMap[effectiveSortKey] ?? 'Updated'}
            ariaLabel="Sort documents"
            sheetTitle="Sort"
            options={sortMenuOptions}
            variant="secondary"
            align="left"
            onSelect={(val) => {
              if (isContentSort(val)) onSortChange(val);
            }}
          />

          {@render renderSelectToggle('collection-select-btn')}
        </div>

        {#if showKeywordInput}
          {@render renderKeywordSearch('collection-search-wrap collection-keyword-row', 'collection-search-icon', 'collection-search-input')}
        {/if}
      </div>
    {/if}

    {#if selectMode}
      <div class="bulk-action-bar" role="region" aria-label="Bulk archive actions">
        {#if confirmBulk}
          <form class="bulk-confirm-form" onsubmit={submitBulkArchive}>
            <span class="bulk-count-label tabular">
              Archive {selectedIds.size} selected {selectedIds.size === 1 ? 'document' : 'documents'}?
            </span>
            <input
              type="text"
              class="bulk-reason-input"
              maxlength="500"
              bind:value={bulkReason}
              placeholder="Optional reason..."
              aria-label="Bulk archive reason (optional)"
              disabled={bulkArchiving}
            />
            <div class="bulk-actions-row">
              <button
                type="button"
                class="btn btn-sm"
                disabled={bulkArchiving}
                onclick={() => (confirmBulk = false)}
              >
                Back
              </button>
              <button
                type="submit"
                class="btn btn-sm btn-danger"
                disabled={bulkArchiving || selectedIds.size === 0}
              >
                {bulkArchiving ? 'Archiving...' : `Confirm archive (${selectedIds.size})`}
              </button>
            </div>
          </form>
        {:else}
          <div class="bulk-bar-row">
            <button
              type="button"
              class="inline-link bulk-select-all-btn"
              disabled={bulkArchiving || selectableDocuments.length === 0}
              onclick={toggleSelectAllVisible}
            >
              {allVisibleSelected
                ? 'Clear all'
                : `Select all (${Math.min(selectableDocuments.length, MAX_BULK_SELECT)})`}
            </button>
            <div class="bulk-actions-row">
              <button
                type="button"
                class="btn btn-sm btn-danger"
                disabled={selectedIds.size === 0 || bulkArchiving}
                onclick={() => {
                  bulkError = null;
                  confirmBulk = true;
                }}
              >
                <Icon name="archive" size="sm" />
                <span>Archive selected ({selectedIds.size})</span>
              </button>
              <button
                type="button"
                class="btn btn-sm"
                disabled={bulkArchiving}
                onclick={enterOrExitSelectMode}
              >
                Cancel
              </button>
            </div>
          </div>
        {/if}

        {#if bulkError}
          <div class="flash flash-err bulk-error-flash" role="alert">
            <span class="flash-content">
              <span class="flash-icon"><Icon name="alert" size="sm" /></span>
              <span>{bulkError}</span>
            </span>
          </div>
        {/if}
      </div>
    {/if}

    {#if hasRemovableChips}
      <div class="collection-active-chips" aria-label="Active filters">
        {#if selectedOrigin === 'email'}
          <button
            type="button"
            class="active-filter-pill"
            onclick={() => onOriginChange('')}
          >
            <span>From connectors</span>
            <Icon name="close" size="sm" />
          </button>
        {:else if selectedOrigin === 'note'}
          <button
            type="button"
            class="active-filter-pill"
            onclick={() => onOriginChange('')}
          >
            <span>Notes &amp; docs</span>
            <Icon name="close" size="sm" />
          </button>
        {/if}

        {#if expiringOnly}
          <button type="button" class="active-filter-pill" onclick={onToggleExpiring}>
            <span>Expiring soon</span>
            <Icon name="close" size="sm" />
          </button>
        {/if}

        {#if includeArchived}
          <button type="button" class="active-filter-pill" onclick={onToggleArchived}>
            <span>Archived</span>
            <Icon name="close" size="sm" />
          </button>
        {/if}

        {#if sourcePrefix}
          <button type="button" class="active-filter-pill" onclick={onClearSourcePrefix}>
            <span>Source: {sourceLabel || 'Email'}</span>
            <Icon name="close" size="sm" />
          </button>
        {/if}

        {#each selectedTags as tag (tag)}
          <button
            type="button"
            class="active-filter-pill"
            onclick={() => onRemoveTag(tag)}
            aria-label="Remove tag filter #{tag}"
          >
            <span>#{tag}</span>
            <Icon name="close" size="sm" />
          </button>
        {/each}

        <button
          type="button"
          class="inline-link collection-reset-link"
          onclick={handleClearAll}
        >
          Clear all
        </button>
      </div>
    {/if}

    {#if showUrgentExpiryStrip}
      <button
        type="button"
        class="expiry-notice-strip"
        onclick={() => onSelectStatus('expiring')}
      >
        <span class="expiry-notice-main">
          <span
            class="expiry-notice-icon {expiredCount > 0 ? 'expiry-notice-icon-danger' : ''}"
            aria-hidden="true"
          >
            <Icon name="clock" size="sm" />
          </span>
          <span class="expiry-notice-copy tabular">{urgentExpiryCopy}</span>
        </span>
        <span class="expiry-notice-cta">
          <span>Review</span>
          <Icon name="arrow-right" size="sm" />
        </span>
      </button>
    {/if}

    {#if error}
      <div class="flash flash-err" role="alert">
        <span class="flash-content">
          <span class="flash-icon"><Icon name="alert" size="sm" /></span>
          <span>{error}</span>
        </span>
        <button type="button" class="btn btn-sm" onclick={onRetry}>Retry</button>
      </div>
    {/if}

    {#if loading && documents.length === 0}
      <div class="loading-box" role="status">Loading documents...</div>
    {:else if documents.length === 0}
      {#if hasActiveFilters}
        <section class="surface-box empty-state">
          <FolderMascot scene="search" />
          <h2>No matching documents</h2>
          <p>Try a different search or clear your filters.</p>
          <button type="button" class="btn" onclick={handleClearAll}>
            Clear all
          </button>
        </section>
      {:else}
        <section class="surface-box empty-state">
          <FolderMascot scene="empty" />
          <h2>No documents saved yet</h2>
          <p>
            {#if sourcesEnabled}
              Connect a source or ask your AI assistant to save a note.
            {:else}
              Connect your AI assistant and ask it to save a note.
            {/if}
          </p>
          <div class="quick-starts">
            {#if sourcesEnabled}
              <button
                type="button"
                class="btn btn-primary"
                onclick={() => onNavigateTab('sources')}
              >
                Connect a source
              </button>
            {/if}
            <button
              type="button"
              class="btn {sourcesEnabled ? '' : 'btn-primary'}"
              onclick={() => onNavigateTab('auth')}
            >
              MCP setup
            </button>
          </div>
        </section>
      {/if}
    {:else}
      {#if !selectMode && hasSelectableDocuments && isDesktopRail}
        <div class="doc-table-bar">
          <span class="doc-table-bar-count tabular">
            {documents.length} {documents.length === 1 ? 'document' : 'documents'}
          </span>
          <button
            type="button"
            class="btn btn-ghost btn-sm"
            disabled={bulkArchiving}
            onclick={enterOrExitSelectMode}
          >
            Select
          </button>
        </div>
      {/if}

      <section class="doc-table {selectMode ? 'doc-table-selecting' : ''}" aria-label="Documents">
        <div class="doc-table-head" role="row">
          {#if selectMode}
            <div class="doc-col-select" role="columnheader">
              <input
                type="checkbox"
                class="item-select-checkbox"
                checked={allVisibleSelected}
                disabled={bulkArchiving || selectableDocuments.length === 0}
                aria-label={allVisibleSelected ? 'Deselect all visible documents' : 'Select all visible documents'}
                onchange={toggleSelectAllVisible}
              />
            </div>
          {/if}
          <div class="doc-col-title" role="columnheader">
            <button
              type="button"
              class="col-sort-btn {effectiveSortKey === 'title' ? 'col-sort-active' : ''}"
              onclick={() => onSortChange('title')}
            >
              <span>Title</span>
              {#if effectiveSortKey === 'title'}
                <span class="col-sort-mark" aria-hidden="true">A-Z</span>
              {/if}
            </button>
          </div>
          <div class="doc-col-space" role="columnheader">
            <span class="col-static-label">Space</span>
          </div>
          <div class="doc-col-tags" role="columnheader">
            <span class="col-static-label">Tags</span>
          </div>
          <div class="doc-col-ver" role="columnheader">
            <button
              type="button"
              class="col-sort-btn {effectiveSortKey === 'version' ? 'col-sort-active' : ''}"
              onclick={() => onSortChange('version')}
            >
              <span>Ver</span>
              {#if effectiveSortKey === 'version'}
                <span class="col-sort-mark" aria-hidden="true">&darr;</span>
              {/if}
            </button>
          </div>
          <div class="doc-col-expiry" role="columnheader">
            <button
              type="button"
              class="col-sort-btn {effectiveSortKey === 'expiring' ? 'col-sort-active' : ''}"
              onclick={() => onSortChange('expiring')}
            >
              <span>Expiry</span>
              {#if effectiveSortKey === 'expiring'}
                <span class="col-sort-mark" aria-hidden="true">&uarr;</span>
              {/if}
            </button>
          </div>
          <div class="doc-col-updated" role="columnheader">
            <button
              type="button"
              class="col-sort-btn col-sort-right {effectiveSortKey === 'updated' ? 'col-sort-active' : ''}"
              onclick={() => onSortChange('updated')}
            >
              <span>Updated</span>
              {#if effectiveSortKey === 'updated'}
                <span class="col-sort-mark" aria-hidden="true">&darr;</span>
              {/if}
            </button>
          </div>
        </div>

        {#each groupedDocuments as group (group.label ?? 'flat')}
          {#if group.label}
            <div class="doc-table-group-row">{group.label}</div>
          {/if}

          {#each group.documents as document (document.id)}
            {@const exp = formatTableExpiry(document.days_left)}
            {@const fromEmail = isEmailDocument(document)}
            {@const isSelectable = !document.archived_at && document.my_access === 'owner'}
            {@const isChecked = selectMode && selectedIds.has(document.id)}
            {@const cleanTags = document.tags.filter(
              (t) =>
                t.toLowerCase() !== document.space.toLowerCase() &&
                !(fromEmail && t.toLowerCase() === 'email'),
            )}
            {@const visibleTags = cleanTags.slice(0, 3)}
            {@const extraTags = cleanTags.length - visibleTags.length}
            <div class="doc-table-row {isChecked ? 'doc-table-row-checked' : ''}" role="row">
              {#if selectMode}
                <div class="doc-col-select" role="cell">
                  {#if isSelectable}
                    <input
                      type="checkbox"
                      class="item-select-checkbox"
                      checked={isChecked}
                      disabled={bulkArchiving}
                      aria-label="Select {document.title}"
                      onchange={() => toggleDocumentSelected(document.id)}
                    />
                  {:else}
                    <span class="item-select-spacer" aria-hidden="true"></span>
                  {/if}
                </div>
              {/if}

              <div class="doc-col-title" role="cell">
                <button
                  type="button"
                  class="doc-row-open-btn"
                  onclick={() =>
                    selectMode
                      ? isSelectable && toggleDocumentSelected(document.id)
                      : onOpenDocument(document.id, document.snippet ? undefined : document.matches?.[0])}
                >
                  <span class="doc-row-title-line">
                    <span class="doc-row-title">{document.title}</span>
                    {#if document.archived_at}
                      <span class="archived-badge">Archived</span>
                    {/if}
                    {#if fromEmail}
                      <span class="row-cue" title="Imported email" aria-label="Imported email">
                        <Icon name="mail" size="sm" />
                      </span>
                    {/if}
                    {#if document.has_secret}
                      <span class="row-cue" title="Contains hidden vault secrets" aria-label="Hidden vault secrets">
                        <Icon name="lock" size="sm" />
                      </span>
                    {/if}
                    {#if document.file_count > 0}
                      <span
                        class="row-cue"
                        title="{document.file_count} attached {document.file_count === 1 ? 'file' : 'files'}"
                        aria-label="Has attachments"
                      >
                        <Icon name="paperclip" size="sm" />
                      </span>
                    {/if}
                  </span>

                  {#if mode === 'search' && document.snippet_segments && document.snippet_segments.length > 0}
                    <span class="doc-row-snippet">
                      {#each document.snippet_segments as seg, sIdx (sIdx)}
                        {#if seg.highlight}
                          <mark class="search-hit">{seg.text}</mark>
                        {:else}
                          {seg.text}
                        {/if}
                      {/each}
                    </span>
                  {:else if document.snippet}
                    <span class="doc-row-snippet">{cleanBrowseSnippet(document.snippet)}</span>
                  {/if}
                </button>
                {#if !selectMode}
                  {@const matches = document.matches ?? []}
                  {@const expanded = expandedMatches === document.id}
                  {#each expanded ? matches : matches.slice(0, matchPreview) as hit}
                    <button type="button" class="doc-match" onclick={() => onOpenDocument(document.id, hit)}>
                      <Icon name={hit.kind === 'file' ? 'paperclip' : 'lock'} size="sm" />
                      <span>{matchLabel(hit)}{#if hit.kind === 'file' && hit.excerpt} &middot; {hit.excerpt}{/if}</span>
                    </button>
                  {/each}
                  {#if matches.length > matchPreview}
                    <button type="button" class="doc-match" aria-expanded={expanded}
                      onclick={() => expandedMatches = expanded ? null : document.id}>
                      {expanded ? 'Show fewer matches' : 'Show all ' + matches.length + ' matches'}
                    </button>
                  {/if}
                {/if}
              </div>

              <div class="doc-col-space" role="cell">
                <code class="doc-space-code">{document.space}</code>
              </div>

              <div class="doc-col-tags" role="cell">
                {#if visibleTags.length > 0}
                  <div class="doc-row-tags">
                    {#each visibleTags as tag (tag)}
                      <button
                        type="button"
                        class="doc-tag-token {selectedTags.includes(tag) ? 'doc-tag-token-active' : ''}"
                        onclick={() =>
                          selectedTags.includes(tag) ? onRemoveTag(tag) : onAddTag(tag)}
                      >
                        #{tag}
                      </button>
                    {/each}
                    {#if extraTags > 0}
                      <span class="tag-overflow tabular">+{extraTags}</span>
                    {/if}
                  </div>
                {:else}
                  <span class="doc-cell-empty" aria-hidden="true">&mdash;</span>
                {/if}
              </div>

              <div class="doc-col-ver tabular" role="cell">
                <span class="doc-ver-text">v{document.version}</span>
              </div>

              <div class="doc-col-expiry tabular" role="cell">
                {#if exp}
                  <span
                    class="exp-cue {exp.tone === 'danger'
                      ? 'exp-cue-danger'
                      : exp.tone === 'warn'
                        ? 'exp-cue-warn'
                        : ''}"
                  >
                    {exp.label}
                  </span>
                {:else}
                  <span class="doc-cell-empty" aria-hidden="true">&mdash;</span>
                {/if}
              </div>

              <div class="doc-col-updated tabular" role="cell">
                <span class="doc-updated-text" title={document.updated_at}>
                  {formatRelativePast(document.updated_at)}
                </span>
              </div>

              <div class="doc-mobile-meta tabular" aria-hidden="true">
                <code class="doc-space-code">{document.space}</code>
                <span class="meta-sep">&middot;</span>
                <span>v{document.version}</span>
                {#if exp}
                  <span class="meta-sep">&middot;</span>
                  <span
                    class="exp-cue {exp.tone === 'danger'
                      ? 'exp-cue-danger'
                      : exp.tone === 'warn'
                        ? 'exp-cue-warn'
                        : ''}"
                  >
                    {exp.label}
                  </span>
                {/if}
                <span class="meta-sep">&middot;</span>
                <span>{formatRelativePast(document.updated_at)}</span>
                {#if visibleTags.length > 0}
                  <span class="meta-sep">&middot;</span>
                  <span class="doc-mobile-tags">
                    {#each visibleTags.slice(0, 2) as tag (tag)}
                      <span class="doc-mobile-tag">#{tag}</span>
                    {/each}
                  </span>
                {/if}
              </div>
            </div>
          {/each}
        {/each}
      </section>

      {#if hasMore || totalShownHint}
        <div class="collection-footer">
          {#if totalShownHint}
            <span class="hint tabular">{totalShownHint}</span>
          {/if}
          {#if hasMore}
            <button
              type="button"
              class="btn"
              disabled={loadingMore}
              onclick={onLoadMore}
            >
              {loadingMore ? 'Loading...' : 'Load more'}
            </button>
          {/if}
        </div>
      {/if}
    {/if}
  </div>
</div>
