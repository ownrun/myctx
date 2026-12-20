<script lang="ts">
  import { onDestroy, tick } from 'svelte';
  import { loadDocumentPage, previewUrl, type DocumentPage } from '../lib/documentSearch';
  import Icon, { type IconName } from '../Icon.svelte';
  import {
    errorMessage,
    cleanBrowseSnippet,
    formatRelativePast,
    isEmailDocument,
    matchLabel,
    type SearchMatch,
    type ContentDocumentSummary,
    type ContentDocumentsResponse,
    type ContentOverviewResponse,
    type SettingsTab,
  } from '../types';

  interface Props {
    open: boolean;
    overview: ContentOverviewResponse | null;
    recentDocuments: ContentDocumentSummary[];
    sourcesEnabled: boolean;
    secretsEnabled?: boolean;
    canImport: boolean;
    request: (path: string, options: { signal: AbortSignal }) => Promise<ContentDocumentsResponse>;
    onClose: () => void;
    onOpenDocument: (id: string, hit?: SearchMatch) => void;
    onSearchAll: (query: string, preview?: DocumentPage) => void;
    onSearchEmail: (query: string) => void;
    onOpenImporter: () => void;
    onSelectAllDocuments: () => void;
    onSelectFiles?: () => void;
    onSelectAgents?: () => void;
    onSelectSecrets?: () => void;
    onSelectExpiring: () => void;
    onSelectArchived: () => void;
    onSelectSpace: (space: string) => void;
    onSelectTab: (tab: SettingsTab) => void;
  }

  let {
    open,
    overview,
    recentDocuments,
    sourcesEnabled,
    secretsEnabled = false,
    canImport,
    request,
    onClose,
    onOpenDocument,
    onSearchAll,
    onSearchEmail,
    onOpenImporter,
    onSelectAllDocuments,
    onSelectFiles,
    onSelectAgents,
    onSelectSecrets,
    onSelectExpiring,
    onSelectArchived,
    onSelectSpace,
    onSelectTab,
  }: Props = $props();

  type PaletteEntry =
    | {
        key: string;
        section: 'recent' | 'results';
        kind: 'document';
        document: ContentDocumentSummary;
        hit?: SearchMatch;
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
  let results = $state<ContentDocumentSummary[]>([]);
  let searching = $state(false);
  let searchError = $state<string | null>(null);
  let activeIndex = $state(0);
  let inputEl = $state<HTMLInputElement | null>(null);
  let debounceTimer: ReturnType<typeof setTimeout> | null = null;
  let preview: DocumentPage | undefined;

  function clearSearchState() {
    if (debounceTimer !== null) {
      clearTimeout(debounceTimer);
      debounceTimer = null;
    }
    preview?.controller.abort();
    preview = undefined;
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

  onDestroy(clearSearchState);

  async function runLiveSearch(trimmed: string) {
    const page = loadDocumentPage(request, previewUrl(trimmed));
    preview = page;
    try {
      const res = await page.response;
      if (page !== preview) return;
      results = res.documents.slice(0, 8);
      activeIndex = 0;
      searching = false;
    } catch (err) {
      if (page !== preview) return;
      preview = undefined;
      searching = false;
      searchError = errorMessage(err, 'Search failed.');
    }
  }

  function handleInput(event: Event) {
    const next = (event.currentTarget as HTMLInputElement).value;
    const trimmed = next.trim();
    if (trimmed === query.trim()) {
      query = next;
      return;
    }
    // Invalidate the old selection immediately, before the debounce ends.
    clearSearchState();
    query = next;
    if (!trimmed) return;
    searching = true;
    debounceTimer = setTimeout(() => {
      debounceTimer = null;
      void runLiveSearch(trimmed);
    }, 180);
  }

  function searchAll(q: string) {
    const page = preview;
    preview = undefined;
    onClose();
    onSearchAll(q, page);
  }

  const circleSet = $derived(
    new Set((overview?.circles ?? []).map((c) => c.circle)),
  );

  const navTargets = $derived.by(() => {
    const commands: Array<{
      key: string;
      label: string;
      keywords: string;
      detail?: string;
      icon: IconName;
      run: () => void;
    }> = [
      {
        key: 'nav:all',
        label: 'All documents',
        keywords: 'all spaces documents items library home overview',
        icon: 'file-text',
        run: onSelectAllDocuments,
      },
    ];

    if (onSelectFiles && overview?.can_access_vault !== false) {
      commands.push({
        key: 'nav:files',
        label: 'Files',
        keywords: 'files attachments pdf uploads documents library',
        icon: 'paperclip',
        run: onSelectFiles,
      });
    }

    if (onSelectAgents) {
      commands.push({
        key: 'nav:agents',
        label: 'Agents',
        keywords: 'agents ai access mcp clients permissions tokens',
        icon: 'shield',
        run: onSelectAgents,
      });
    }

    if (onSelectSecrets && secretsEnabled) {
      commands.push({
        key: 'nav:secrets',
        label: 'Secret access',
        keywords: 'secret access approvals vault pending grants ai',
        icon: 'key',
        run: onSelectSecrets,
      });
    }

    if ((overview?.expiring_soon_count ?? 0) > 0) {
      commands.push({
        key: 'nav:expiring',
        label: 'Expiring soon',
        keywords: 'expiring soon attention deadline',
        icon: 'clock',
        run: onSelectExpiring,
      });
    }

    if ((overview?.archived_count ?? 0) > 0) {
      commands.push({
        key: 'nav:archived',
        label: 'Archived documents',
        keywords: 'archived archive hidden deleted',
        icon: 'archive',
        run: onSelectArchived,
      });
    }

    if (canImport) {
      commands.push({
        key: 'nav:email-feed',
        label: 'Email Feed',
        keywords: 'email feed triage import connector mailbox live imap',
        icon: 'mail',
        run: onOpenImporter,
      });
    }

    for (const sp of overview?.spaces ?? []) {
      commands.push({
        key: `nav:space:${sp.space}`,
        label: `Spaces / ${sp.space}`,
        keywords: `space circle ${sp.space}`,
        icon: circleSet.has(sp.space) ? 'users' : 'user',
        run: () => onSelectSpace(sp.space),
      });
    }

    commands.push({
      key: 'nav:auth',
      label: 'Settings: Account',
      keywords:
        'settings account profile sso identity identities sessions mcp oauth endpoint activity audit logout sign out',
      icon: 'user',
      run: () => onSelectTab('auth'),
    });

    if (sourcesEnabled) {
      commands.push({
        key: 'nav:sources',
        label: 'Settings: Connectors',
        keywords: 'settings connectors sources imap email sync mailboxes accounts',
        icon: 'mail',
        run: () => onSelectTab('sources'),
      });
    }

    commands.push({
      key: 'nav:circles',
      label: 'Settings: Circles',
      keywords: 'settings circles sharing groups members access permissions joint',
      icon: 'users',
      run: () => onSelectTab('circles'),
    });

    return commands;
  });

  const entries = $derived.by<PaletteEntry[]>(() => {
    const trimmed = query.trim();
    const out: PaletteEntry[] = [];

    if (!trimmed) {
      for (const document of recentDocuments.slice(0, 5)) {
        out.push({
          key: `recent:${document.id}`,
          section: 'recent',
          kind: 'document',
          document,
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
    for (const document of results) {
      if (!document.matches?.length || document.snippet) {
        out.push({ key: `res:${document.id}`, section: 'results', kind: 'document', document });
      }
      for (const hit of document.matches?.slice(0, 3) ?? []) {
        const target = hit.kind === 'secret_field' ? 'key:' + hit.key : hit.file_id;
        out.push({ key: `res:${document.id}:${target}`, section: 'results', kind: 'document', document, hit });
      }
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
    if (entry.kind === 'search-all') {
      searchAll(entry.query);
      return;
    }
    onClose();
    if (entry.kind === 'document') {
      onOpenDocument(entry.document.id, entry.hit);
    } else if (entry.kind === 'nav') {
      entry.run();
    } else if (entry.kind === 'search-email') {
      onSearchEmail(entry.query);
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
        searchAll(query.trim());
      }
    }
  }

  function sectionHeading(section: PaletteEntry['section']): string {
    if (section === 'recent') return 'Recent documents';
    if (section === 'results') return 'Results';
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
          placeholder="Search documents, files and secrets..."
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
            No matches for "{query.trim()}".
          </div>
        {/if}

        {#each entries as entry, idx (entry.key)}
          {@const showHeader = idx === 0 || entries[idx - 1]?.section !== entry.section}
          {#if showHeader}
            <div class="palette-section-label">{sectionHeading(entry.section)}</div>
          {/if}

          {#if entry.kind === 'document'}
            {@const fromEmail = isEmailDocument(entry.document)}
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
                    <Icon name={entry.hit ? (entry.hit.kind === 'file' ? 'paperclip' : 'lock') : fromEmail ? 'mail' : 'file-text'} size="sm" />
                  </span>
                  <span class="palette-item-title">{entry.hit ? matchLabel(entry.hit) : entry.document.title}</span>
                </span>
                {#if entry.section === 'results'}
                  {#if entry.hit}
                    <span class="palette-item-snippet">
                      {entry.document.title}{#if entry.hit.kind === 'file' && entry.hit.excerpt} &middot; {entry.hit.excerpt}{/if}
                    </span>
                  {:else if entry.document.snippet_segments && entry.document.snippet_segments.length > 0}
                    <span class="palette-item-snippet">
                      {#each entry.document.snippet_segments as seg, sIdx (sIdx)}
                        {#if seg.highlight}
                          <mark class="search-hit">{seg.text}</mark>
                        {:else}
                          {seg.text}
                        {/if}
                      {/each}
                    </span>
                  {:else if entry.document.snippet}
                    <span class="palette-item-snippet">
                      {cleanBrowseSnippet(entry.document.snippet)}
                    </span>
                  {/if}
                {/if}
              </span>
              <span class="palette-item-meta tabular">
                <code class="palette-space">{entry.document.space}</code>
                <span class="palette-when">{formatRelativePast(entry.document.updated_at)}</span>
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
                  <Icon name={entry.kind === 'search-email' ? 'mail' : 'search'} size="sm" />
                </span>
                <span class="palette-nav-label">
                  {entry.kind === 'search-email'
                    ? `Search live email for "${entry.query}"`
                    : `Show all results for "${entry.query}"`}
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
