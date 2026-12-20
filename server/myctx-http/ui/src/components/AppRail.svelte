<script lang="ts">
  import Icon from '../Icon.svelte';
  import {
    getSourceKind,
    type ConsoleTab,
    type ContentCircleSummary,
    type ContentOverviewResponse,
    type ContentTagStat,
    type Source,
  } from '../types';

  interface Props {
    activeTab: ConsoleTab;
    overview: ContentOverviewResponse | null;
    sources: Source[];
    selectedSpace: string;
    selectedTags: string[];
    expandedSpaces: Set<string>;
    spaceTagsBySpace: Record<string, ContentTagStat[]>;
    loadingSpaceTags: Set<string>;
    sourcesEnabled: boolean;
    canImport: boolean;
    feedSourceId: string | null;
    feedExpanded: boolean;
    hasSourceErrors: boolean;
    user: string;
    targetSpace: string;
    drawerMode: boolean;
    onSelectFiles: () => void;
    onSelectAgents: () => void;
    onSelectSecrets: () => void;
    secretsEnabled: boolean;
    secretPendingCount?: number;
    onSelectAllDocuments: () => void;
    onSelectFeed: () => void;
    onSelectFeedSource: (sourceId: string) => void;
    onToggleFeedExpand: () => void;
    onSelectSpace: (space: string) => void;
    onSelectSpaceTag: (space: string, tag: string) => void;
    onToggleSpaceExpand: (space: string) => void;
    onOpenSettings: () => void;
    onCollapseOrClose: () => void;
  }

  let {
    activeTab,
    overview,
    sources,
    selectedSpace,
    selectedTags,
    expandedSpaces,
    spaceTagsBySpace,
    loadingSpaceTags,
    sourcesEnabled,
    canImport,
    feedSourceId,
    feedExpanded,
    hasSourceErrors,
    user,
    targetSpace,
    drawerMode,
    onSelectFiles,
    onSelectAgents,
    onSelectSecrets,
    secretsEnabled,
    secretPendingCount = 0,
    onSelectAllDocuments,
    onSelectFeed,
    onSelectFeedSource,
    onToggleFeedExpand,
    onSelectSpace,
    onSelectSpaceTag,
    onToggleSpaceExpand,
    onOpenSettings,
    onCollapseOrClose,
  }: Props = $props();

  const userInitial = $derived(
    (user.trim().charAt(0) || '?').toUpperCase(),
  );

  const isSettingsActive = $derived(
    activeTab === 'sources' ||
      activeTab === 'auth' ||
      activeTab === 'circles',
  );

  const hasNonImapSource = $derived(
    sources.some((s) => getSourceKind(s) !== 'imap'),
  );

  const circleByName = $derived.by(() => {
    const map = new Map<string, ContentCircleSummary>();
    for (const c of overview?.circles ?? []) {
      map.set(c.circle, c);
    }
    return map;
  });

  function formatCircleTitle(c: ContentCircleSummary): string {
    const members = `${c.member_count} ${c.member_count === 1 ? 'member' : 'members'}`;
    return c.description
      ? `Circle \u00B7 ${c.role} \u00B7 ${members} - ${c.description}`
      : `Circle \u00B7 ${c.role} \u00B7 ${members}`;
  }

  function topTagsForSpace(space: string): ContentTagStat[] {
    const list = spaceTagsBySpace[space] ?? [];
    const lower = space.toLowerCase();
    return list
      .filter((t) => t.tag.toLowerCase() !== lower)
      .slice(0, 6);
  }
</script>

<aside
  class="app-rail {drawerMode ? 'app-rail-drawer' : ''}"
  aria-label="Primary navigation"
>
  <div class="rail-brand-bar">
    <button
      type="button"
      class="rail-brand-trigger"
      title="All spaces"
      onclick={onSelectAllDocuments}
    >
      <Icon name="brand" size="brand" />
      <span class="brand-name">myctx</span>
    </button>

    <div class="rail-brand-actions">
      <button
        type="button"
        class="rail-icon-btn"
        aria-label={drawerMode ? 'Close navigation menu' : 'Collapse sidebar'}
        title={drawerMode ? 'Close menu (Esc)' : 'Toggle sidebar ([)'}
        onclick={onCollapseOrClose}
      >
        <Icon name={drawerMode ? 'close' : 'sidebar'} size="sm" />
      </button>
    </div>
  </div>

  <nav class="rail-nav-scroll" aria-label="Library, spaces, connectors and AI access">
    <div class="rail-group">
      <div class="rail-group-label">Library</div>
      <button type="button" class="rail-nav-item" class:rail-nav-item-active={activeTab === 'documents' && !selectedSpace} onclick={onSelectAllDocuments}>
        <span class="rail-nav-left"><Icon name="file-text" size="sm" /><span class="rail-nav-label">All documents</span></span>
      </button>
      {#if overview?.can_access_vault !== false}
        <button type="button" class="rail-nav-item" class:rail-nav-item-active={activeTab === 'files'} aria-current={activeTab === 'files' ? 'page' : undefined} onclick={onSelectFiles}>
          <span class="rail-nav-left"><Icon name="paperclip" size="sm" /><span class="rail-nav-label">Files</span></span>
        </button>
      {/if}
    </div>
    {#if overview && overview.spaces.length > 0}
      <div class="rail-group">
        <div class="rail-group-label">Spaces</div>
        {#each overview.spaces as sp (sp.space)}
          {@const circle = circleByName.get(sp.space)}
          {@const isExpanded = expandedSpaces.has(sp.space)}
          {@const isLoadingTags = loadingSpaceTags.has(sp.space)}
          {@const childTags = topTagsForSpace(sp.space)}
          {@const spaceActive =
            activeTab === 'documents' &&
            selectedSpace === sp.space &&
            selectedTags.length === 0}
          <div class="rail-space-node">
            <div class="rail-space-row {spaceActive ? 'rail-nav-item-active' : ''}">
              <button
                type="button"
                class="rail-space-chevron {isExpanded ? 'rail-space-chevron-open' : ''}"
                aria-expanded={isExpanded}
                aria-label="{isExpanded ? 'Collapse' : 'Expand'} {sp.space} topics"
                onclick={() => onToggleSpaceExpand(sp.space)}
              >
                <Icon name="chevron" size="sm" />
              </button>
              <button
                type="button"
                class="rail-space-trigger"
                aria-current={spaceActive ? 'page' : undefined}
                title={circle ? formatCircleTitle(circle) : `Personal space \u00B7 ${sp.space}`}
                onclick={() => onSelectSpace(sp.space)}
              >
                <span class="rail-nav-left">
                  <Icon name={circle ? 'users' : 'user'} size="sm" />
                  <span class="rail-nav-label">{sp.space}</span>
                </span>
                <span class="rail-space-kind">{circle ? 'Circle' : 'Personal'}</span>
              </button>
            </div>

            {#if isExpanded}
              <div class="rail-space-children" role="group" aria-label="{sp.space} topics">
                {#if isLoadingTags && childTags.length === 0}
                  <div class="rail-child-empty">Loading...</div>
                {:else if childTags.length === 0}
                  <div class="rail-child-empty">No topics</div>
                {:else}
                  {#each childTags as t (t.tag)}
                    {@const tagActive =
                      activeTab === 'documents' &&
                      selectedSpace === sp.space &&
                      selectedTags.length === 1 &&
                      selectedTags[0] === t.tag}
                    <button
                      type="button"
                      class="rail-child-item {tagActive ? 'rail-nav-item-active' : ''}"
                      aria-current={tagActive ? 'page' : undefined}
                      onclick={() => onSelectSpaceTag(sp.space, t.tag)}
                    >
                      <span class="rail-child-label">#{t.tag}</span>
                    </button>
                  {/each}
                {/if}
              </div>
            {/if}
          </div>
        {/each}
      </div>
    {/if}

    {#if canImport}
      {@const feedRootActive = activeTab === 'feed' && feedSourceId === null}
      <div class="rail-group">
        <div class="rail-group-label">Connectors</div>
        <div class="rail-space-node">
          <div class="rail-space-row {feedRootActive ? 'rail-nav-item-active' : ''}">
            <button
              type="button"
              class="rail-space-chevron {feedExpanded ? 'rail-space-chevron-open' : ''}"
              aria-expanded={feedExpanded}
              aria-label="{feedExpanded ? 'Collapse' : 'Expand'} connected sources"
              onclick={onToggleFeedExpand}
            >
              <Icon name="chevron" size="sm" />
            </button>
            <button
              type="button"
              class="rail-space-trigger"
              aria-current={feedRootActive ? 'page' : undefined}
              onclick={onSelectFeed}
            >
              <span class="rail-nav-left">
                <Icon name={hasNonImapSource ? 'layers' : 'mail'} size="sm" />
                <span class="rail-nav-label">{hasNonImapSource ? 'Feed' : 'Email Feed'}</span>
              </span>
            </button>
          </div>

          {#if feedExpanded}
            <div class="rail-space-children" role="group" aria-label="Connected sources">
              {#each sources as src (src.id)}
                {@const srcActive = activeTab === 'feed' && feedSourceId === src.id}
                {@const isPaperless = getSourceKind(src) === 'paperless'}
                <button
                  type="button"
                  class="rail-child-item {srcActive ? 'rail-nav-item-active' : ''}"
                  aria-current={srcActive ? 'page' : undefined}
                  title="{src.name} ({isPaperless ? (src.base_url || 'Paperless-ngx') : src.username}){src.enabled ? '' : ' \u00B7 Paused'}"
                  onclick={() => onSelectFeedSource(src.id)}
                >
                  <span class="rail-child-left">
                    <Icon name={isPaperless ? 'file-text' : 'mail'} size="sm" />
                    <span class="rail-child-label">{src.name}</span>
                  </span>
                  {#if src.last_error}
                    <span
                      class="status-dot status-dot-err"
                      aria-label="Sync error"
                    ></span>
                  {/if}
                </button>
              {/each}
            </div>
          {/if}
        </div>
      </div>
    {/if}

    <div class="rail-group rail-group-separated">
      <div class="rail-group-label">AI access</div>
      <a
        href="/?tab=agents"
        class="rail-nav-item"
        class:rail-nav-item-active={activeTab === 'agents'}
        aria-current={activeTab === 'agents' ? 'page' : undefined}
        title="Connected AI assistants and their document and file limits"
        onclick={(event) => {
          if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
          event.preventDefault();
          onSelectAgents();
        }}
      >
        <span class="rail-nav-left">
          <Icon name="shield" size="sm" />
          <span class="rail-nav-label">Agents</span>
        </span>
      </a>
      {#if secretsEnabled}
        <a
          href="/?tab=secrets"
          class="rail-nav-item"
          class:rail-nav-item-active={activeTab === 'secrets'}
          aria-current={activeTab === 'secrets' ? 'page' : undefined}
          title="Pending requests and approved agent access to secret fields and secret files"
          onclick={(event) => {
            if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
            event.preventDefault();
            onSelectSecrets();
          }}
        >
          <span class="rail-nav-left">
            <Icon name="key" size="sm" />
            <span class="rail-nav-label">Secret access</span>
          </span>
          {#if secretPendingCount > 0}
            <span class="rail-badge tabular" aria-label="{secretPendingCount} pending">{secretPendingCount}</span>
          {/if}
        </a>
      {/if}
    </div>

  </nav>

  <div class="rail-footer">
    <button
      type="button"
      class="rail-account-trigger {isSettingsActive ? 'rail-nav-item-active' : ''}"
      aria-current={isSettingsActive ? 'page' : undefined}
      aria-label="Settings and account for {user}"
      title="Settings &middot; Signed in as {user} (space: {targetSpace})"
      onclick={onOpenSettings}
    >
      <span class="rail-account-id">
        <span class="rail-avatar" aria-hidden="true">{userInitial}</span>
        <span class="rail-account-name">{user}</span>
      </span>
      <span class="rail-account-end">
        {#if sourcesEnabled && hasSourceErrors}
          <span
            class="status-dot status-dot-err"
            aria-label="Source has sync error"
          ></span>
        {/if}
        <span class="rail-account-gear" aria-hidden="true">
          <Icon name="settings" size="sm" />
        </span>
      </span>
    </button>
  </div>
</aside>
