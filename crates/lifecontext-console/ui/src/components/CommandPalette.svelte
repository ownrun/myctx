<script lang="ts">
  import { tick } from 'svelte';
  import Icon, { type IconName } from '../Icon.svelte';
  import {
    cleanBrowseSnippet,
    formatRelativePast,
    isEmailItem,
    type ContentItemSummary,
    type ContentItemsResponse,
    type ContentOverviewResponse,
    type SettingsTab,
  } from '../types';

  interface Props {
    open: boolean;
    overview: ContentOverviewResponse | null;
    recentItems: ContentItemSummary[];
    sourcesEnabled: boolean;
    showPeople?: boolean;
    canImport: boolean;
    request: <T>(path: string) => Promise<T>;
    onClose: () => void;
    onOpenItem: (id: string) => void;
    onSearchAll: (query: string) => void;
    onSearchEmail: (query: string) => void;
    onOpenImporter: () => void;
    onSelectAllItems: () => void;
    onSelectExpiring: () => void;
    onSelectArchived: () => void;
    onSelectSpace: (space: string) => void;
    onSelectTab: (tab: SettingsTab) => void;
  }

  let {
    open,
    overview,
    recentItems,
    sourcesEnabled,
    showPeople = false,
    canImport,
    request,
    onClose,
    onOpenItem,
    onSearchAll,
    onSearchEmail,
    onOpenImporter,
    onSelectAllItems,
    onSelectExpiring,
    onSelectArchived,
    onSelectSpace,
    onSelectTab,
  }: Props = $props();

  type PaletteEntry =
    | {
        key: string;
        section: 'recent' | 'results';
        kind: 'item';
        item: ContentItemSummary;
      }
    | {
        key: string;
        section: 'jump';
        kind: 'nav';
        label: string;
        detail?: string;
        icon: IconName;
        run: () => void;
      }
    | {
        key: string;
        section: 'action';
        kind: 'search-all';
        query: string;
      }
    | {
        key: string;
        section: 'action';
        kind: 'search-email';
        query: string;
      };

  let query = $state('');
  let results = $state<ContentItemSummary[]>([]);
  let searching = $state(false);
  let searchError = $state<string | null>(null);
  let activeIndex = $state(0);
  let inputEl = $state<HTMLInputElement | null>(null);
  let debounceTimer: ReturnType<typeof setTimeout> | null = null;
  let fetchSeq = 0;

  function clearSearchState() {
    if (debounceTimer !== null) {
      clearTimeout(debounceTimer);
      debounceTimer = null;
    }
    fetchSeq++;
    query = '';
    results = [];
    searching = false;
    searchError = null;
    activeIndex = 0;
  }

  $effect(() => {
    if (open) {
      clearSearchState();
      void tick().then(() => {
        inputEl?.focus();
      });
    } else {
      clearSearchState();
    }
  });

  async function runLiveSearch(raw: string) {
    const trimmed = raw.trim();
    const seq = ++fetchSeq;
    if (!trimmed) {
      results = [];
      searching = false;
      searchError = null;
      return;
    }
    searching = true;
    searchError = null;
    try {
      const params = new URLSearchParams();
      params.set('q', trimmed);
      params.set('limit', '8');
      const res = await request<ContentItemsResponse>(
        `/api/content/items?${params.toString()}`,
      );
      if (seq !== fetchSeq) return;
      results = res.items;
      activeIndex = 0;
    } catch (err) {
      if (seq !== fetchSeq) return;
      searchError =
        err instanceof Error ? err.message : 'Search failed.';
      results = [];
    } finally {
      if (seq === fetchSeq) searching = false;
    }
  }

  function handleInput(event: Event) {
    const next = (event.currentTarget as HTMLInputElement).value;
    query = next;
    activeIndex = 0;
    if (debounceTimer !== null) {
      clearTimeout(debounceTimer);
      debounceTimer = null;
    }
    const trimmed = next.trim();
    if (!trimmed) {
      fetchSeq++;
      results = [];
      searching = false;
      searchError = null;
      return;
    }
    searching = true;
    debounceTimer = setTimeout(() => {
      debounceTimer = null;
      void runLiveSearch(trimmed);
    }, 180);
  }

  const circleSet = $derived(
    new Set((overview?.circles ?? []).map((c) => c.circle)),
  );

  const navTargets = $derived.by(() => {
    const items: Array<{
      key: string;
      label: string;
      keywords: string;
      detail?: string;
      icon: IconName;
      run: () => void;
    }> = [
      {
        key: 'nav:all',
        label: 'All spaces',
        keywords: 'all spaces documents items library home overview',
        icon: 'layers',
        run: onSelectAllItems,
      },
    ];

    if ((overview?.expiring_soon_count ?? 0) > 0) {
      items.push({
        key: 'nav:expiring',
        label: 'Expiring soon',
        keywords: 'expiring soon attention deadline',
        icon: 'clock',
        run: onSelectExpiring,
      });
    }

    if ((overview?.archived_count ?? 0) > 0) {
      items.push({
        key: 'nav:archived',
        label: 'Archived documents',
        keywords: 'archived archive hidden deleted',
        icon: 'archive',
        run: onSelectArchived,
      });
    }

    if (canImport) {
      items.push({
        key: 'nav:email-feed',
        label: 'Email Feed',
        keywords: 'email feed triage import connector mailbox live imap',
        icon: 'mail',
        run: onOpenImporter,
      });
    }

    for (const sp of overview?.spaces ?? []) {
      items.push({
        key: `nav:space:${sp.space}`,
        label: `Spaces / ${sp.space}`,
        keywords: `space circle ${sp.space}`,
        icon: circleSet.has(sp.space) ? 'users' : 'user',
        run: () => onSelectSpace(sp.space),
      });
    }

    items.push({
      key: 'nav:auth',
      label: 'Settings: Account',
      keywords: 'settings account profile sso identity logout sign out',
      icon: 'user',
      run: () => onSelectTab('auth'),
    });

    items.push({
      key: 'nav:ai',
      label: 'Settings: AI Clients',
      keywords: 'settings ai clients mcp oauth claude chatgpt grok endpoint sessions',
      icon: 'link',
      run: () => onSelectTab('ai'),
    });

    if (sourcesEnabled) {
      items.push({
        key: 'nav:sources',
        label: 'Settings: Connectors',
        keywords: 'settings connectors sources imap email sync mailboxes accounts',
        icon: 'mail',
        run: () => onSelectTab('sources'),
      });
    }

    items.push({
      key: 'nav:circles',
      label: 'Settings: Circles',
      keywords: 'settings circles sharing groups members access permissions joint',
      icon: 'users',
      run: () => onSelectTab('circles'),
    });

    if (showPeople) {
      items.push({
        key: 'nav:people',
        label: 'Settings: People',
        keywords: 'settings people users admin invites vault identities revoke sessions',
        icon: 'users',
        run: () => onSelectTab('people'),
      });
    }

    items.push({
      key: 'nav:activity',
      label: 'Settings: Activity & Keys',
      keywords: 'settings activity audit log security encryption signing keys idp',
      icon: 'shield',
      run: () => onSelectTab('activity'),
    });

    return items;
  });

  const entries = $derived.by<PaletteEntry[]>(() => {
    const trimmed = query.trim();
    const out: PaletteEntry[] = [];

    if (!trimmed) {
      for (const item of recentItems.slice(0, 5)) {
        out.push({
          key: `recent:${item.id}`,
          section: 'recent',
          kind: 'item',
          item,
        });
      }
      for (const nav of navTargets) {
        out.push({
          key: nav.key,
          section: 'jump',
          kind: 'nav',
          label: nav.label,
          detail: nav.detail,
          icon: nav.icon,
          run: nav.run,
        });
      }
      return out;
    }

    const lower = trimmed.toLowerCase();
    for (const item of results) {
      out.push({
        key: `res:${item.id}`,
        section: 'results',
        kind: 'item',
        item,
      });
    }

    for (const nav of navTargets) {
      if (
        nav.label.toLowerCase().includes(lower) ||
        nav.keywords.toLowerCase().includes(lower)
      ) {
        out.push({
          key: nav.key,
          section: 'jump',
          kind: 'nav',
          label: nav.label,
          detail: nav.detail,
          icon: nav.icon,
          run: nav.run,
        });
      }
    }

    out.push({
      key: `search-all:${trimmed}`,
      section: 'action',
      kind: 'search-all',
      query: trimmed,
    });

    if (canImport) {
      out.push({
        key: `search-email:${trimmed}`,
        section: 'action',
        kind: 'search-email',
        query: trimmed,
      });
    }

    return out;
  });

  $effect(() => {
    if (entries.length === 0) {
      activeIndex = 0;
    } else if (activeIndex >= entries.length) {
      activeIndex = 0;
    }
  });

  function executeEntry(entry: PaletteEntry) {
    onClose();
    if (entry.kind === 'item') {
      onOpenItem(entry.item.id);
    } else if (entry.kind === 'nav') {
      entry.run();
    } else if (entry.kind === 'search-email') {
      onSearchEmail(entry.query);
    } else {
      onSearchAll(entry.query);
    }
  }

  function handleKeydown(event: KeyboardEvent) {
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      onClose();
      return;
    }
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      if (entries.length > 0) {
        activeIndex = (activeIndex + 1) % entries.length;
      }
      return;
    }
    if (event.key === 'ArrowUp') {
      event.preventDefault();
      if (entries.length > 0) {
        activeIndex = (activeIndex - 1 + entries.length) % entries.length;
      }
      return;
    }
    if (event.key === 'Enter') {
      event.preventDefault();
      const target = entries[activeIndex];
      if (target) {
        executeEntry(target);
      } else if (query.trim()) {
        const q = query.trim();
        onClose();
        onSearchAll(q);
      }
    }
  }

  function sectionHeading(section: PaletteEntry['section']): string {
    if (section === 'recent') return 'Recent documents';
    if (section === 'results') return 'Documents';
    if (section === 'jump') return 'Jump to';
    return 'Search';
  }
</script>

{#if open}
  <div class="modal-layer palette-layer">
    <button
      type="button"
      class="scrim"
      tabindex="-1"
      aria-label="Close quick jump"
      onclick={onClose}
    ></button>
    <div
      class="palette-dialog"
      role="dialog"
      aria-modal="true"
      aria-label="Quick jump and search"
    >
      <div class="palette-input-bar">
        <span class="palette-search-icon" aria-hidden="true">
          <Icon name="search" size="sm" />
        </span>
        <input
          bind:this={inputEl}
          type="text"
          class="palette-input"
          value={query}
          oninput={handleInput}
          onkeydown={handleKeydown}
          placeholder={canImport
            ? 'Search all spaces, emails, or jump...'
            : 'Search all spaces, documents, or jump...'}
          aria-label="Search all spaces or jump to view"
          autocomplete="off"
          spellcheck="false"
        />
        {#if query.length > 0}
          <button
            type="button"
            class="icon-btn"
            aria-label="Clear query"
            onclick={() => {
              clearSearchState();
              inputEl?.focus();
            }}
          >
            <Icon name="close" size="sm" />
          </button>
        {/if}
        <span class="palette-esc-hint" aria-hidden="true">Esc</span>
      </div>

      <div class="palette-results" role="listbox" aria-label="Suggestions">
        {#if searchError}
          <div class="palette-status palette-status-err" role="alert">
            {searchError}
          </div>
        {:else if query.trim().length > 0 && searching && results.length === 0}
          <div class="palette-status" role="status">Searching...</div>
        {/if}

        {#if query.trim().length > 0 && !searching && !searchError && results.length === 0}
          <div class="palette-status">
            No documents matched "{query.trim()}".
          </div>
        {/if}

        {#each entries as entry, idx (entry.key)}
          {@const showHeader = idx === 0 || entries[idx - 1]?.section !== entry.section}
          {#if showHeader}
            <div class="palette-section-label">{sectionHeading(entry.section)}</div>
          {/if}

          {#if entry.kind === 'item'}
            {@const fromEmail = isEmailItem(entry.item)}
            <button
              type="button"
              role="option"
              aria-selected={idx === activeIndex}
              class="palette-row palette-row-item {idx === activeIndex ? 'palette-row-active' : ''}"
              onmouseenter={() => (activeIndex = idx)}
              onclick={() => executeEntry(entry)}
            >
              <span class="palette-item-main">
                <span class="palette-item-title-line">
                  <span class="palette-row-icon" aria-hidden="true">
                    <Icon name={fromEmail ? 'mail' : 'file-text'} size="sm" />
                  </span>
                  <span class="palette-item-title">{entry.item.title}</span>
                </span>
                {#if entry.section === 'results'}
                  {#if entry.item.snippet_segments && entry.item.snippet_segments.length > 0}
                    <span class="palette-item-snippet">
                      {#each entry.item.snippet_segments as seg, sIdx (sIdx)}
                        {#if seg.highlight}
                          <mark class="search-hit">{seg.text}</mark>
                        {:else}
                          {seg.text}
                        {/if}
                      {/each}
                    </span>
                  {:else if entry.item.snippet}
                    <span class="palette-item-snippet">
                      {cleanBrowseSnippet(entry.item.snippet)}
                    </span>
                  {/if}
                {/if}
              </span>
              <span class="palette-item-meta tabular">
                <code class="palette-space">{entry.item.space}</code>
                <span class="palette-when">{formatRelativePast(entry.item.updated_at)}</span>
              </span>
            </button>
          {:else if entry.kind === 'nav'}
            <button
              type="button"
              role="option"
              aria-selected={idx === activeIndex}
              class="palette-row {idx === activeIndex ? 'palette-row-active' : ''}"
              onmouseenter={() => (activeIndex = idx)}
              onclick={() => executeEntry(entry)}
            >
              <span class="palette-nav-left">
                <span class="palette-row-icon" aria-hidden="true">
                  <Icon name={entry.icon} size="sm" />
                </span>
                <span class="palette-nav-label">{entry.label}</span>
              </span>
              {#if entry.detail}
                <span class="palette-when tabular">{entry.detail}</span>
              {/if}
            </button>
          {:else if entry.kind === 'search-email'}
            <button
              type="button"
              role="option"
              aria-selected={idx === activeIndex}
              class="palette-row palette-row-search-all {idx === activeIndex ? 'palette-row-active' : ''}"
              onmouseenter={() => (activeIndex = idx)}
              onclick={() => executeEntry(entry)}
            >
              <span class="palette-nav-left">
                <span class="palette-row-icon" aria-hidden="true">
                  <Icon name="mail" size="sm" />
                </span>
                <span class="palette-nav-label">
                  Search live email for "{entry.query}"
                </span>
              </span>
              <span class="palette-row-icon" aria-hidden="true">
                <Icon name="arrow-right" size="sm" />
              </span>
            </button>
          {:else}
            <button
              type="button"
              role="option"
              aria-selected={idx === activeIndex}
              class="palette-row palette-row-search-all {idx === activeIndex ? 'palette-row-active' : ''}"
              onmouseenter={() => (activeIndex = idx)}
              onclick={() => executeEntry(entry)}
            >
              <span class="palette-nav-left">
                <span class="palette-row-icon" aria-hidden="true">
                  <Icon name="search" size="sm" />
                </span>
                <span class="palette-nav-label">
                  Search all documents for "{entry.query}"
                </span>
              </span>
              <span class="palette-row-icon" aria-hidden="true">
                <Icon name="arrow-right" size="sm" />
              </span>
            </button>
          {/if}
        {/each}
      </div>

      <div class="palette-footer">
        <span class="palette-hint">&uarr;&darr; navigate</span>
        <span class="palette-hint">&#x21B5; open</span>
        <span class="palette-hint">Esc close</span>
      </div>
    </div>
  </div>
{/if}
