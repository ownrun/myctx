<script lang="ts">
  import { tick } from 'svelte';
  import Icon from '../Icon.svelte';
  import AccessPanel from './AccessPanel.svelte';
  import AttachmentPreviews from './AttachmentPreviews.svelte';
  import ContentHistory from './ContentHistory.svelte';
  import ContentRelations from './ContentRelations.svelte';
  import DropdownMenu, { type DropdownOption } from './DropdownMenu.svelte';
  import MarkdownBody from './MarkdownBody.svelte';
  import SecretPanel from './SecretPanel.svelte';
  import { extractEmailEnvelope, formatEmailDate } from '../lib/email';
  import {
    annotateFindMatches,
    buildHeadingAncestors,
    collectCollapsibleSectionIds,
    groupBlocksIntoSections,
    MAX_FIND_QUERY_LEN,
    parseMarkdown,
  } from '../lib/markdown';
  import {
    copyValue,
    extractSourcePrefix,
    formatExpirationCue,
    formatRelativePast,
    formatShortDate,
    isEmailItem,
    resolveItemSource,
    type CircleView,
    type ConfirmModalState,
    type ContentItemDetail,
    type ContentRelationsResponse,
    type HistoryViewMode,
    type ItemAclMutationResponse,
    type MoveSpaceResponse,
    type PutSecretResponse,
    type ReaderSubTab,
    type SecretRevealResponse,
    type Source,
    type TraversalCrumb,
  } from '../types';

  interface Props {
    item: ContentItemDetail | null;
    loading: boolean;
    switching: boolean;
    loadingMoreBody: boolean;
    error: string | null;
    sources: Source[];
    canImport: boolean;
    relationsReloadNonce: number;
    isDesktopRail: boolean;
    showTocRailViewport: boolean;
    showRailExpand: boolean;
    traversalStack: TraversalCrumb[];
    subTab: ReaderSubTab;
    findQuery: string;
    historyMode: HistoryViewMode;
    historyVersion: number | null;
    historyCompareFrom: number | null;
    request: <T>(
      path: string,
      options?: { method?: 'GET' | 'POST' | 'PUT' | 'DELETE'; body?: unknown },
    ) => Promise<T>;
    currentUser: string;
    knownUsers: string[];
    circles: CircleView[];
    onRequestConfirm: (modal: ConfirmModalState) => void;
    onFlash: (kind: 'ok' | 'err', text: string) => void;
    onAclUpdated: (resp: ItemAclMutationResponse) => Promise<void>;
    onSpaceMoved: (resp: MoveSpaceResponse) => Promise<void>;
    onSecretSaved: (resp: PutSecretResponse) => void;
    onExpandRail: () => void;
    onOpenMobileMenu: () => void;
    onBack: () => void;
    onSubTabChange: (tab: ReaderSubTab) => void;
    onFindQueryChange: (query: string) => void;
    onHistoryStateChange: (
      next: {
        mode: HistoryViewMode;
        version: number | null;
        compareFrom: number | null;
      },
      syncMode?: 'push' | 'replace',
    ) => void;
    onPopTraversal: () => void;
    onOpenRelated: (id: string) => void;
    onNavigatePermalink: (href: string) => void;
    onSelectSpace: (space: string) => void;
    onSelectTag: (tag: string) => void;
    onFilterSourcePrefix: (prefix: string, label: string) => void;
    onCopyLink: () => Promise<boolean>;
    onCopyMarkdownLink: () => Promise<boolean>;
    onLoadMoreBody: () => void;
    onRetry: () => void;
    onImportAndLink: (target: { id: string; title: string; space: string }) => void;
    onCopyError: () => void;
    mutatingItem: boolean;
    mutationError: string | null;
    onArchiveItem: (item: ContentItemDetail, reason?: string) => Promise<boolean>;
    onRestoreItem: (item: ContentItemDetail, reason?: string) => Promise<boolean>;
    onClearMutationError: () => void;
    onLightboxChange?: (open: boolean) => void;
    onCopyMenuChange?: (open: boolean) => void;
  }

  let {
    item,
    loading,
    switching,
    loadingMoreBody,
    error,
    sources,
    canImport,
    relationsReloadNonce,
    isDesktopRail,
    showTocRailViewport,
    showRailExpand,
    traversalStack,
    subTab,
    findQuery,
    historyMode,
    historyVersion,
    historyCompareFrom,
    request,
    currentUser,
    knownUsers,
    circles,
    onRequestConfirm,
    onFlash,
    onAclUpdated,
    onSpaceMoved,
    onSecretSaved,
    onExpandRail,
    onOpenMobileMenu,
    onBack,
    onSubTabChange,
    onFindQueryChange,
    onHistoryStateChange,
    onPopTraversal,
    onOpenRelated,
    onNavigatePermalink,
    onSelectSpace,
    onSelectTag,
    onFilterSourcePrefix,
    onCopyLink,
    onCopyMarkdownLink,
    onLoadMoreBody,
    onRetry,
    onImportAndLink,
    onCopyError,
    mutatingItem,
    mutationError,
    onArchiveItem,
    onRestoreItem,
    onClearMutationError,
    onLightboxChange,
    onCopyMenuChange,
  }: Props = $props();

  let relationsData = $state<ContentRelationsResponse | null>(null);
  let relationsLoading = $state(false);
  let relationsError = $state<string | null>(null);
  let relationsFetchSeq = 0;

  let collapsedSections = $state<Set<string>>(new Set());
  let findOpen = $state(false);
  let activeFindIndex = $state(0);
  let findInputEl = $state<HTMLInputElement | null>(null);
  let activeHeadingId = $state<string | null>(null);
  let copiedFeedback = $state(false);
  let copyTimer: ReturnType<typeof setTimeout> | null = null;
  let lastItemId = '';
  let lastRelationsReloadNonce = 0;
  let lastItemArchivedState = '';
  let confirmAction = $state<'archive' | 'restore' | null>(null);
  let reasonInput = $state('');

  // Ephemeral in-memory vault secret state: NEVER persisted to cache, storage, or URL.
  let revealedSecret = $state<SecretRevealResponse | null>(null);
  let revealingSecret = $state(false);
  let revealSecretError = $state<string | null>(null);
  let copiedSecretKey = $state<string | null>(null);
  let secretSecondsLeft = $state(0);
  let secretHideTimer: ReturnType<typeof setTimeout> | null = null;
  let secretCountdownInterval: ReturnType<typeof setInterval> | null = null;
  let secretCopyTimer: ReturnType<typeof setTimeout> | null = null;
  let secretRevealSeq = 0;

  function clearRevealedSecret() {
    secretRevealSeq++;
    if (secretHideTimer !== null) {
      clearTimeout(secretHideTimer);
      secretHideTimer = null;
    }
    if (secretCountdownInterval !== null) {
      clearInterval(secretCountdownInterval);
      secretCountdownInterval = null;
    }
    if (secretCopyTimer !== null) {
      clearTimeout(secretCopyTimer);
      secretCopyTimer = null;
    }
    revealedSecret = null;
    revealingSecret = false;
    revealSecretError = null;
    copiedSecretKey = null;
    secretSecondsLeft = 0;
  }

  $effect(() => {
    return () => {
      clearRevealedSecret();
    };
  });

  async function handleRevealSecret(version?: number): Promise<SecretRevealResponse | null> {
    if (!item || revealingSecret) return null;
    const targetId = item.id;
    const seq = ++secretRevealSeq;
    revealingSecret = true;
    revealSecretError = null;
    try {
      const body = version !== undefined ? { version } : {};
      const res = await request<SecretRevealResponse>(
        `/api/content/items/${encodeURIComponent(targetId)}/secret/reveal`,
        { method: 'POST', body },
      );
      if (seq !== secretRevealSeq || item?.id !== targetId) return null;
      revealedSecret = res;
      secretSecondsLeft = 60;
      if (secretHideTimer !== null) clearTimeout(secretHideTimer);
      if (secretCountdownInterval !== null) clearInterval(secretCountdownInterval);
      secretCountdownInterval = setInterval(() => {
        if (seq !== secretRevealSeq) return;
        secretSecondsLeft = Math.max(0, secretSecondsLeft - 1);
      }, 1000);
      secretHideTimer = setTimeout(() => {
        if (seq === secretRevealSeq) {
          clearRevealedSecret();
        }
      }, 60_000);
      return res;
    } catch (err) {
      if (seq !== secretRevealSeq) return null;
      revealSecretError =
        err instanceof Error ? err.message : 'Failed to reveal vault secret.';
      return null;
    } finally {
      if (seq === secretRevealSeq) revealingSecret = false;
    }
  }

  function formatSecretFieldValue(val: unknown): string {
    if (val === null || val === undefined) return '';
    if (typeof val === 'string') return val;
    if (typeof val === 'number' || typeof val === 'boolean') return String(val);
    try {
      return JSON.stringify(val);
    } catch {
      return String(val);
    }
  }

  const revealedSecretEntries = $derived.by(() => {
    if (!revealedSecret || !revealedSecret.data || typeof revealedSecret.data !== 'object') {
      return [] as Array<{ key: string; value: string }>;
    }
    return Object.keys(revealedSecret.data)
      .sort()
      .map((key) => ({
        key,
        value: formatSecretFieldValue(revealedSecret?.data[key]),
      }));
  });

  async function handleCopySecretValue(key: string, value: string) {
    const ok = await copyValue(value);
    if (!ok) {
      onCopyError();
      return;
    }
    copiedSecretKey = key;
    if (secretCopyTimer !== null) clearTimeout(secretCopyTimer);
    secretCopyTimer = setTimeout(() => {
      copiedSecretKey = null;
      secretCopyTimer = null;
    }, 1500);
  }

  async function loadRelations(targetId: string) {
    const seq = ++relationsFetchSeq;
    relationsLoading = true;
    relationsError = null;
    try {
      const res = await request<ContentRelationsResponse>(
        `/api/content/items/${encodeURIComponent(targetId)}/relations`,
      );
      if (seq !== relationsFetchSeq) return;
      relationsData = res;
    } catch (err) {
      if (seq !== relationsFetchSeq) return;
      relationsError =
        err instanceof Error ? err.message : 'Failed to load item relations.';
    } finally {
      if (seq === relationsFetchSeq) relationsLoading = false;
    }
  }

  $effect(() => {
    const id = item?.id ?? '';
    const archKey = `${id}:${item?.archived_at ?? ''}`;
    if (archKey !== lastItemArchivedState) {
      lastItemArchivedState = archKey;
      confirmAction = null;
      reasonInput = '';
    }
    if (id && id !== lastItemId) {
      lastItemId = id;
      clearRevealedSecret();
      collapsedSections = new Set();
      findOpen = findQuery.trim().length > 0;
      activeFindIndex = 0;
      activeHeadingId = null;
      void loadRelations(id);
      window.scrollTo({ top: 0 });
    } else if (!id && lastItemId) {
      lastItemId = '';
      clearRevealedSecret();
      relationsFetchSeq++;
      relationsData = null;
      relationsError = null;
      relationsLoading = false;
    }
  });

  $effect(() => {
    if (
      relationsReloadNonce > 0 &&
      relationsReloadNonce !== lastRelationsReloadNonce &&
      item?.id
    ) {
      lastRelationsReloadNonce = relationsReloadNonce;
      void loadRelations(item.id);
    }
  });

  $effect(() => {
    if (findQuery.trim().length > 0 && subTab === 'read' && !findOpen) {
      findOpen = true;
    }
  });

  const canRevealSecret = $derived(
    item ? (item.can_reveal_secret ?? item.has_secret) : false,
  );
  const canManageSecret = $derived(
    item
      ? (item.can_manage_secret ??
          (item.archived_at === null &&
            (item.my_access === 'owner' || item.my_access === 'write')))
      : false,
  );
  const showSecretTab = $derived(
    item ? item.has_secret || canManageSecret : false,
  );

  $effect(() => {
    if (item && subTab === 'secret' && !showSecretTab) {
      onSubTabChange('read');
    }
  });

  const currentRelations = $derived(
    relationsData && item && relationsData.item_id === item.id
      ? relationsData
      : null,
  );
  const accessChipLabel = $derived.by(() => {
    if (!item) return null;
    const ms = item.members ?? [];
    const cs = item.circles ?? [];
    const owners = ms.filter((m) => m.role === 'owner').length;
    if (cs.length === 0 && ms.length <= 1) return 'Private';
    const parts: string[] = [];
    if (owners > 1) parts.push(`Joint (${owners} owners)`);
    else if (ms.length > 1) parts.push(`${ms.length} people`);
    if (cs.length > 0) parts.push(`${cs.length} ${cs.length === 1 ? 'circle' : 'circles'}`);
    return parts.join(' \u00B7 ') || 'Shared';
  });

  const emailParsed = $derived(
    item
      ? extractEmailEnvelope(item.body, item.external_key)
      : { envelope: null, body: '' },
  );
  const emailEnvelope = $derived(emailParsed.envelope);
  const renderBodyText = $derived(emailParsed.body);
  const formattedEmailDate = $derived(
    emailEnvelope ? formatEmailDate(emailEnvelope.date) : null,
  );
  const hasEmailDetails = $derived(
    Boolean(
      emailEnvelope &&
        (emailEnvelope.source ||
          emailEnvelope.folder ||
          emailEnvelope.account ||
          emailEnvelope.replyTo ||
          emailEnvelope.messageId),
    ),
  );

  const parsed = $derived(
    item ? parseMarkdown(renderBodyText) : { blocks: [], headings: [] },
  );
  const baseSections = $derived(groupBlocksIntoSections(parsed.blocks));
  const collapsibleIds = $derived(collectCollapsibleSectionIds(baseSections));
  const headingAncestors = $derived(buildHeadingAncestors(baseSections));

  const annotated = $derived(
    findOpen && findQuery.trim().length > 0
      ? annotateFindMatches(baseSections, findQuery)
      : {
          sections: baseSections,
          totalMatches: 0,
          matchesCapped: false,
          matchSectionIds: [] as string[][],
        },
  );

  const allCollapsed = $derived(
    collapsibleIds.length > 0 &&
      collapsibleIds.every((id) => collapsedSections.has(id)),
  );

  const showTocRail = $derived(
    subTab === 'read' &&
      parsed.headings.length >= 2 &&
      showTocRailViewport,
  );

  const showInlineToc = $derived(
    !showTocRail &&
      subTab === 'read' &&
      parsed.headings.length >= 2,
  );

  const prevCrumb = $derived(
    traversalStack.length > 0 ? traversalStack[traversalStack.length - 1] : null,
  );

  const exp = $derived(item ? formatExpirationCue(item.days_left) : null);
  const startLabel = $derived(item ? formatShortDate(item.starts_on) : null);
  const endLabel = $derived(item ? formatShortDate(item.ends_on) : null);
  const matchedSource = $derived(item ? resolveItemSource(item, sources) : null);
  const fromEmail = $derived(item ? isEmailItem(item) : false);
  const sourcePrefix = $derived(item ? extractSourcePrefix(item.external_key) : null);

  const copyOptions: DropdownOption[] = [
    { value: 'link', label: 'Copy link', icon: 'link' },
    { value: 'md', label: 'Copy Markdown link', icon: 'file-text' },
    { value: 'body', label: 'Copy body', icon: 'copy' },
  ];

  $effect(() => {
    if (!showTocRail || parsed.headings.length === 0) return;
    const ids = parsed.headings.map((h) => h.id);
    activeHeadingId = ids[0] ?? null;

    if (typeof IntersectionObserver === 'undefined') return;
    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting && entry.target.id) {
            activeHeadingId = entry.target.id;
            break;
          }
        }
      },
      { rootMargin: '-64px 0px -70% 0px', threshold: 0 },
    );

    for (const id of ids) {
      const el = document.getElementById(id);
      if (el) observer.observe(el);
    }

    return () => observer.disconnect();
  });

  $effect(() => {
    if (annotated.totalMatches === 0) {
      activeFindIndex = 0;
    } else if (activeFindIndex >= annotated.totalMatches) {
      activeFindIndex = 0;
    }
  });

  function expandSections(ids: string[]) {
    if (ids.length === 0) return;
    let changed = false;
    const next = new Set(collapsedSections);
    for (const id of ids) {
      if (next.delete(id)) changed = true;
    }
    if (changed) collapsedSections = next;
  }

  function toggleSection(id: string) {
    const next = new Set(collapsedSections);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    collapsedSections = next;
  }

  function toggleCollapseAll() {
    if (allCollapsed) {
      collapsedSections = new Set();
    } else {
      collapsedSections = new Set(collapsibleIds);
    }
  }

  async function jumpToHeading(id: string) {
    const ancestors = headingAncestors.get(id) ?? [];
    expandSections(ancestors);
    activeHeadingId = id;
    await tick();
    const el = document.getElementById(id);
    el?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  async function jumpToFindMatch(index: number) {
    if (annotated.totalMatches === 0) return;
    const wrapped =
      ((index % annotated.totalMatches) + annotated.totalMatches) %
      annotated.totalMatches;
    activeFindIndex = wrapped;
    const secIds = annotated.matchSectionIds[wrapped] ?? [];
    expandSections(secIds);
    await tick();
    const el = document.getElementById(`find-m-${wrapped}`);
    el?.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }

  async function openFind() {
    if (subTab !== 'read') {
      onSubTabChange('read');
    }
    findOpen = true;
    await tick();
    findInputEl?.focus();
    findInputEl?.select();
  }

  function closeFind() {
    findOpen = false;
    activeFindIndex = 0;
    if (findQuery.length > 0) {
      onFindQueryChange('');
    }
  }

  function handleFindInput(event: Event) {
    const val = (event.currentTarget as HTMLInputElement).value.slice(
      0,
      MAX_FIND_QUERY_LEN,
    );
    activeFindIndex = 0;
    onFindQueryChange(val);
    if (val.trim().length > 0) {
      void tick().then(() => {
        if (annotated.totalMatches > 0) {
          const secIds = annotated.matchSectionIds[0] ?? [];
          expandSections(secIds);
        }
      });
    }
  }

  function handleFindKeydown(event: KeyboardEvent) {
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      closeFind();
    } else if (event.key === 'Enter') {
      event.preventDefault();
      if (event.shiftKey) {
        void jumpToFindMatch(activeFindIndex - 1);
      } else {
        void jumpToFindMatch(activeFindIndex + 1);
      }
    }
  }

  function flashCopied() {
    if (copyTimer !== null) clearTimeout(copyTimer);
    copiedFeedback = true;
    copyTimer = setTimeout(() => {
      copiedFeedback = false;
      copyTimer = null;
    }, 1500);
  }

  async function runCopyAction(kind: string) {
    let ok = false;
    if (kind === 'link') {
      ok = await onCopyLink();
    } else if (kind === 'md') {
      ok = await onCopyMarkdownLink();
    } else if (kind === 'body' && item) {
      ok = await copyValue(item.body);
      if (!ok) onCopyError();
    }
    if (ok) flashCopied();
  }

  function toggleConfirmAction(action: 'archive' | 'restore') {
    onClearMutationError();
    if (confirmAction === action) {
      confirmAction = null;
      reasonInput = '';
    } else {
      confirmAction = action;
      reasonInput = '';
    }
  }

  function cancelConfirmAction() {
    confirmAction = null;
    reasonInput = '';
    onClearMutationError();
  }

  async function submitConfirmAction(event: SubmitEvent) {
    event.preventDefault();
    if (!item || !confirmAction || mutatingItem) return;
    const trimmedReason = reasonInput.trim() || undefined;
    const ok =
      confirmAction === 'archive'
        ? await onArchiveItem(item, trimmedReason)
        : await onRestoreItem(item, trimmedReason);
    if (ok) {
      confirmAction = null;
      reasonInput = '';
    }
  }
</script>

<div class="reader-view">
  <div class="canvas-topbar reader-toolbar">
    <div class="canvas-topbar-inner">
      <div class="canvas-topbar-left">
        {#if !isDesktopRail}
          <button
            type="button"
            class="rail-icon-btn"
            aria-label="Open navigation menu"
            onclick={onOpenMobileMenu}
          >
            <Icon name="menu" size="sm" />
          </button>
        {:else if showRailExpand}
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

        {#if prevCrumb}
          <button
            type="button"
            class="toolbar-btn traversal-back-btn"
            onclick={onPopTraversal}
            title="Back to {prevCrumb.title}"
          >
            <Icon name="arrow-left" size="sm" />
            <span class="traversal-back-label">Back to {prevCrumb.title}</span>
          </button>
        {:else if item}
          <nav class="topbar-breadcrumbs" aria-label="Document location">
            <button
              type="button"
              class="topbar-crumb-btn"
              onclick={() => onSelectSpace(item.space)}
              title="View all documents in {item.space}"
            >
              {item.space}
            </button>
            <span class="topbar-crumb-sep" aria-hidden="true">/</span>
            <span class="topbar-crumb-title" title={item.title}>{item.title}</span>
          </nav>
        {:else}
          <button type="button" class="toolbar-btn" onclick={onBack}>
            <Icon name="arrow-left" size="sm" />
            <span>Documents</span>
          </button>
        {/if}

        {#if switching}
          <span class="reader-switching-cue" role="status">Updating...</span>
        {/if}
      </div>

      {#if item}
        <div class="canvas-topbar-right">
          <button
            type="button"
            class="btn btn-sm {findOpen && subTab === 'read' ? 'btn-active-subtle' : ''}"
            aria-pressed={findOpen && subTab === 'read'}
            onclick={() => (findOpen && subTab === 'read' ? closeFind() : openFind())}
            title="Find in document"
          >
            <Icon name="search" size="sm" />
            <span>Find</span>
          </button>

          <DropdownMenu
            label={copiedFeedback ? 'Copied' : 'Copy'}
            ariaLabel="Copy options"
            icon={copiedFeedback ? 'check' : 'copy'}
            options={copyOptions}
            variant="secondary"
            align="right"
            active={copiedFeedback}
            onSelect={runCopyAction}
            onOpenChange={onCopyMenuChange}
          />

          {#if item.my_access === 'owner'}
            {#if item.archived_at}
              <button
                type="button"
                class="btn btn-sm {confirmAction === 'restore' ? 'btn-active-subtle' : ''}"
                aria-expanded={confirmAction === 'restore'}
                disabled={mutatingItem}
                onclick={() => toggleConfirmAction('restore')}
                title="Restore this archived document"
              >
                <Icon name="refresh" size="sm" />
                <span>Restore</span>
              </button>
            {:else}
              <button
                type="button"
                class="btn btn-sm btn-danger {confirmAction === 'archive' ? 'btn-active-subtle' : ''}"
                aria-expanded={confirmAction === 'archive'}
                disabled={mutatingItem}
                onclick={() => toggleConfirmAction('archive')}
                title="Archive this document"
              >
                <Icon name="archive" size="sm" />
                <span>Archive</span>
              </button>
            {/if}
          {/if}
        </div>
      {/if}
    </div>
  </div>

  {#if item && item.my_access === 'owner' && (confirmAction !== null || mutationError)}
    <div
      class="reader-confirm-bar"
      role="region"
      aria-label={confirmAction === 'restore' ? 'Confirm restore' : 'Confirm archive'}
    >
      <div class="reader-confirm-inner">
        {#if confirmAction !== null}
          <form class="reader-confirm-form" onsubmit={submitConfirmAction}>
            <span class="reader-confirm-label">
              {confirmAction === 'archive'
                ? 'Archive this document?'
                : 'Restore this document to active items?'}
            </span>
            <input
              type="text"
              class="reader-confirm-reason"
              maxlength="500"
              bind:value={reasonInput}
              placeholder="Optional reason..."
              aria-label="Audit reason (optional)"
              disabled={mutatingItem}
            />
            <div class="reader-confirm-actions">
              <button
                type="button"
                class="btn btn-sm"
                disabled={mutatingItem}
                onclick={cancelConfirmAction}
              >
                Cancel
              </button>
              <button
                type="submit"
                class="btn btn-sm {confirmAction === 'archive' ? 'btn-danger' : 'btn-primary'}"
                disabled={mutatingItem}
              >
                {#if mutatingItem}
                  {confirmAction === 'archive' ? 'Archiving...' : 'Restoring...'}
                {:else}
                  {confirmAction === 'archive' ? 'Confirm archive' : 'Confirm restore'}
                {/if}
              </button>
            </div>
          </form>
        {/if}

        {#if mutationError}
          <div class="flash flash-err reader-confirm-error" role="alert">
            <span class="flash-content">
              <span class="flash-icon"><Icon name="alert" size="sm" /></span>
              <span>{mutationError}</span>
            </span>
            <div class="reader-confirm-error-actions">
              <button
                type="button"
                class="btn btn-sm"
                onclick={() => {
                  onClearMutationError();
                  onRetry();
                }}
              >
                Reload
              </button>
              <button
                type="button"
                class="icon-btn"
                aria-label="Dismiss error"
                onclick={onClearMutationError}
              >
                <Icon name="close" size="sm" />
              </button>
            </div>
          </div>
        {/if}
      </div>
    </div>
  {/if}

  {#if findOpen && item && subTab === 'read'}
    <div class="doc-find-bar" role="search" aria-label="Find in document">
      <div class="doc-find-input-wrap">
        <span class="search-icon"><Icon name="search" size="sm" /></span>
        <input
          bind:this={findInputEl}
          type="text"
          class="doc-find-input"
          maxlength={MAX_FIND_QUERY_LEN}
          value={findQuery}
          oninput={handleFindInput}
          onkeydown={handleFindKeydown}
          placeholder="Find in document..."
          aria-label="Find text in document"
        />
      </div>

      <span class="doc-find-count tabular">
        {#if !findQuery.trim()}
          Type to find
        {:else if annotated.totalMatches === 0}
          0 matches
        {:else}
          {activeFindIndex + 1} / {annotated.totalMatches}{annotated.matchesCapped ? '+' : ''}
        {/if}
      </span>

      <div class="doc-find-nav">
        <button
          type="button"
          class="icon-btn"
          disabled={annotated.totalMatches === 0}
          aria-label="Previous match"
          onclick={() => jumpToFindMatch(activeFindIndex - 1)}
        >
          <Icon name="arrow-up" size="sm" />
        </button>
        <button
          type="button"
          class="icon-btn"
          disabled={annotated.totalMatches === 0}
          aria-label="Next match"
          onclick={() => jumpToFindMatch(activeFindIndex + 1)}
        >
          <Icon name="arrow-down" size="sm" />
        </button>
        <button
          type="button"
          class="icon-btn"
          aria-label="Close find bar"
          onclick={closeFind}
        >
          <Icon name="close" size="sm" />
        </button>
      </div>
    </div>
  {/if}

  <div class="reader-paper {switching ? 'reader-paper-switching' : ''}">
    {#if loading && !item}
      <div class="loading-box" role="status">Loading item...</div>
    {:else if error && !item}
      <div class="reader-paper-single">
        <div class="flash flash-err" role="alert">
          <span class="flash-content">
            <span class="flash-icon"><Icon name="alert" size="sm" /></span>
            <span>{error}</span>
          </span>
        </div>
        <button type="button" class="btn btn-primary" onclick={onRetry}>
          <Icon name="refresh" size="sm" />
          <span>Retry</span>
        </button>
      </div>
    {:else if item}
      <div class="{showTocRail ? 'reader-paper-grid' : 'reader-paper-single'}">
        <div class="reader-doc-col">
          {#if error}
            <div class="flash flash-err" role="alert">
              <span class="flash-content">
                <span class="flash-icon"><Icon name="alert" size="sm" /></span>
                <span>{error}</span>
              </span>
            </div>
          {/if}

          <header class="reader-header">
            <div class="reader-title-row">
              <h1>{item.title}</h1>
              {#if item.archived_at}
                <span class="archived-badge">Archived</span>
              {/if}
            </div>

            <div class="reader-meta tabular">
              <button
                type="button"
                class="space-chip space-chip-btn"
                onclick={() => onSelectSpace(item.space)}
                title="Filter items to {item.space}"
              >
                <code>{item.space}</code>
              </button>

              {#if startLabel && endLabel}
                <span class="meta-sep" aria-hidden="true">&middot;</span>
                <span>{startLabel === endLabel ? startLabel : `${startLabel} - ${endLabel}`}</span>
              {:else if endLabel}
                <span class="meta-sep" aria-hidden="true">&middot;</span>
                <span>Ends {endLabel}</span>
              {:else if startLabel}
                <span class="meta-sep" aria-hidden="true">&middot;</span>
                <span>Starts {startLabel}</span>
              {/if}

              {#if exp}
                <span class="meta-sep" aria-hidden="true">&middot;</span>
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

              <span class="meta-sep" aria-hidden="true">&middot;</span>
              <span title={item.updated_at}>
                v{item.version} &middot; Updated {formatRelativePast(item.updated_at)}
              </span>

              {#if matchedSource}
                <span class="meta-sep" aria-hidden="true">&middot;</span>
                {#if sourcePrefix}
                  <button
                    type="button"
                    class="provenance-link"
                    title="Filter emails synced from {matchedSource.name}"
                    onclick={() => onFilterSourcePrefix(sourcePrefix, matchedSource.name)}
                  >
                    <Icon name="mail" size="sm" />
                    <span>{matchedSource.name}</span>
                  </button>
                {:else}
                  <span class="meta-inline">
                    <Icon name="mail" size="sm" />
                    <span>{matchedSource.name}</span>
                  </span>
                {/if}
              {:else if sourcePrefix}
                <span class="meta-sep" aria-hidden="true">&middot;</span>
                <button
                  type="button"
                  class="provenance-link"
                  onclick={() => onFilterSourcePrefix(sourcePrefix, 'Email source')}
                >
                  <Icon name="mail" size="sm" />
                  <span>Synced email</span>
                </button>
              {:else if fromEmail}
                <span class="meta-sep" aria-hidden="true">&middot;</span>
                <span class="meta-inline">
                  <Icon name="mail" size="sm" />
                  <span>Synced email</span>
                </span>
              {:else if item.external_key}
                <span class="meta-sep" aria-hidden="true">&middot;</span>
                <code class="micro-mono">{item.external_key}</code>
              {/if}

              {#if accessChipLabel}
                <span class="meta-sep" aria-hidden="true">&middot;</span>
                <span class="meta-inline">
                  <Icon name="users" size="sm" />
                  <span>{accessChipLabel}</span>
                </span>
              {/if}
            </div>

            {#if item.tags.length > 0}
              <div class="reader-tags">
                {#each item.tags as tag (tag)}
                  <button
                    type="button"
                    class="reader-tag-token"
                    onclick={() => onSelectTag(tag)}
                  >
                    #{tag}
                  </button>
                {/each}
              </div>
            {/if}

            <div class="reader-subtabs" role="tablist" aria-label="Document views">
              <button
                type="button"
                role="tab"
                aria-selected={subTab === 'read'}
                class="subtab-btn {subTab === 'read' ? 'subtab-btn-active' : ''}"
                onclick={() => onSubTabChange('read')}
              >
                <span>Read</span>
              </button>
              {#if showSecretTab}
                <button
                  type="button"
                  role="tab"
                  aria-selected={subTab === 'secret'}
                  class="subtab-btn {subTab === 'secret' ? 'subtab-btn-active' : ''}"
                  onclick={() => onSubTabChange('secret')}
                >
                  {#if item.has_secret}
                    <span class="subtab-lock-icon" aria-hidden="true">
                      <Icon name="lock" size="sm" />
                    </span>
                  {/if}
                  <span>Secret</span>
                </button>
              {/if}
              <button
                type="button"
                role="tab"
                aria-selected={subTab === 'history'}
                class="subtab-btn {subTab === 'history' ? 'subtab-btn-active' : ''}"
                onclick={() => onSubTabChange('history')}
              >
                <span>History</span>
                <span class="subtab-badge tabular">v{item.version}</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={subTab === 'relations'}
                class="subtab-btn {subTab === 'relations' ? 'subtab-btn-active' : ''}"
                onclick={() => onSubTabChange('relations')}
              >
                <span>Links</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={subTab === 'access'}
                class="subtab-btn {subTab === 'access' ? 'subtab-btn-active' : ''}"
                onclick={() => onSubTabChange('access')}
              >
                <span>Access</span>
              </button>
            </div>
          </header>

          {#if subTab === 'read'}
            {#if revealSecretError}
              <div class="flash flash-err secret-reveal-error" role="alert">
                <span class="flash-content">
                  <span class="flash-icon"><Icon name="alert" size="sm" /></span>
                  <span>{revealSecretError}</span>
                </span>
                <button
                  type="button"
                  class="icon-btn"
                  aria-label="Dismiss secret error"
                  onclick={() => (revealSecretError = null)}
                >
                  <Icon name="close" size="sm" />
                </button>
              </div>
            {/if}

            {#if item.has_secret}
              {#if revealedSecret && revealedSecret.item_id === item.id}
                <section class="flush-vault-section flush-vault-read" aria-label="Vault secret">
                  <div class="vault-revealed-head">
                    <div class="vault-head-row-primary">
                      <span class="vault-title-cluster">
                        <Icon name="lock" size="sm" />
                        <span class="vault-bar-title">
                          Vault secret
                          <span class="micro-label tabular">v{revealedSecret.version}</span>
                        </span>
                      </span>
                      <button
                        type="button"
                        class="btn btn-sm vault-hide-mobile"
                        onclick={clearRevealedSecret}
                      >
                        Hide
                      </button>
                    </div>

                    <div class="vault-head-row-secondary">
                      <span class="vault-countdown tabular">
                        Auto-hides in {secretSecondsLeft}s
                      </span>
                      <div class="vault-bar-actions">
                        {#if showSecretTab}
                          <button
                            type="button"
                            class="btn btn-ghost btn-sm"
                            onclick={() => onSubTabChange('secret')}
                          >
                            {canManageSecret ? 'Edit' : 'Versions'}
                          </button>
                        {/if}
                        <button
                          type="button"
                          class="btn btn-sm vault-hide-desktop"
                          onclick={clearRevealedSecret}
                        >
                          Hide
                        </button>
                      </div>
                    </div>
                  </div>

                  {#if revealedSecretEntries.length === 0}
                    <div class="flush-empty">Secret payload is empty.</div>
                  {:else}
                    <div class="vault-kv-list">
                      {#each revealedSecretEntries as entry (entry.key)}
                        <div class="vault-kv-row">
                          <code class="vault-kv-key">{entry.key}</code>
                          <code class="vault-kv-val">{entry.value}</code>
                          <button
                            type="button"
                            class="btn btn-sm secret-copy-btn {copiedSecretKey === entry.key ? 'btn-active-subtle' : ''}"
                            onclick={() => void handleCopySecretValue(entry.key, entry.value)}
                          >
                            <Icon
                              name={copiedSecretKey === entry.key ? 'check' : 'copy'}
                              size="sm"
                            />
                            <span>{copiedSecretKey === entry.key ? 'Copied' : 'Copy'}</span>
                          </button>
                        </div>
                      {/each}
                    </div>
                  {/if}
                </section>
              {:else}
                <section class="flush-vault-strip" aria-label="Vault secret">
                  <div class="vault-bar vault-bar-compact">
                    <div class="vault-bar-left">
                      <span class="vault-icon-compact" aria-hidden="true">
                        <Icon name="lock" size="sm" />
                      </span>
                      <span class="vault-inline-line">
                        <strong>Vault secret</strong>
                        <span class="vault-inline-sub">
                          &middot; {canRevealSecret ? 'Read audited' : 'Reveal unavailable'}
                        </span>
                      </span>
                    </div>
                    {#if canRevealSecret}
                      <div class="vault-bar-actions">
                        <button
                          type="button"
                          class="btn btn-sm"
                          disabled={revealingSecret}
                          onclick={() => void handleRevealSecret()}
                        >
                          {revealingSecret ? 'Revealing...' : 'Reveal'}
                        </button>
                      </div>
                    {/if}
                  </div>
                </section>
              {/if}
            {/if}

            {#if emailEnvelope}
              <section class="email-envelope" aria-label="Email headers">
                {#if emailEnvelope.from}
                  <div class="envelope-row">
                    <span class="envelope-key">From</span>
                    <span class="envelope-val envelope-from">{emailEnvelope.from}</span>
                  </div>
                {/if}
                {#if emailEnvelope.to}
                  <div class="envelope-row">
                    <span class="envelope-key">To</span>
                    <span class="envelope-val">{emailEnvelope.to}</span>
                  </div>
                {/if}
                {#if emailEnvelope.cc}
                  <div class="envelope-row">
                    <span class="envelope-key">Cc</span>
                    <span class="envelope-val">{emailEnvelope.cc}</span>
                  </div>
                {/if}
                {#if formattedEmailDate}
                  <div class="envelope-row">
                    <span class="envelope-key">Date</span>
                    <span class="envelope-val tabular" title={emailEnvelope.date ?? undefined}>
                      {formattedEmailDate}
                    </span>
                  </div>
                {/if}

                {#if hasEmailDetails}
                  <details class="envelope-details">
                    <summary>Details</summary>
                    <div class="envelope-details-grid">
                      {#if emailEnvelope.source}
                        <div class="envelope-row">
                          <span class="envelope-key">Source</span>
                          <span class="envelope-val">{emailEnvelope.source}</span>
                        </div>
                      {/if}
                      {#if emailEnvelope.folder}
                        <div class="envelope-row">
                          <span class="envelope-key">Folder</span>
                          <span class="envelope-val"><code>{emailEnvelope.folder}</code></span>
                        </div>
                      {/if}
                      {#if emailEnvelope.account}
                        <div class="envelope-row">
                          <span class="envelope-key">Account</span>
                          <span class="envelope-val"><code>{emailEnvelope.account}</code></span>
                        </div>
                      {/if}
                      {#if emailEnvelope.replyTo}
                        <div class="envelope-row">
                          <span class="envelope-key">Reply-To</span>
                          <span class="envelope-val">{emailEnvelope.replyTo}</span>
                        </div>
                      {/if}
                      {#if emailEnvelope.messageId}
                        <div class="envelope-row">
                          <span class="envelope-key">Message-ID</span>
                          <span class="envelope-val mono-wrap"><code>{emailEnvelope.messageId}</code></span>
                        </div>
                      {/if}
                    </div>
                  </details>
                {/if}
              </section>
            {/if}

            {#if showInlineToc}
              <details class="disclosure toc-inline">
                <summary class="toc-inline-summary">
                  <span class="toc-inline-left">
                    <span class="disclosure-chevron"><Icon name="chevron" size="sm" /></span>
                    <span>On this page</span>
                  </span>
                </summary>
                <div class="toc-inline-body">
                  {#if collapsibleIds.length >= 3}
                    <button
                      type="button"
                      class="inline-link toc-collapse-link"
                      onclick={toggleCollapseAll}
                    >
                      {allCollapsed ? 'Expand all sections' : 'Collapse all sections'}
                    </button>
                  {/if}
                  <nav class="toc-list toc-list-inline" aria-label="On this page">
                    {#each parsed.headings as h (h.id)}
                      <button
                        type="button"
                        class="toc-link toc-level-{h.level} {activeHeadingId === h.id ? 'toc-link-active' : ''}"
                        onclick={() => jumpToHeading(h.id)}
                      >
                        {h.text}
                      </button>
                    {/each}
                  </nav>
                </div>
              </details>
            {/if}

            <article class="reader-prose">
              {#if renderBodyText.trim().length > 0}
                <MarkdownBody
                  sections={annotated.sections}
                  collapsible={true}
                  {collapsedSections}
                  activeFindIndex={findOpen && annotated.totalMatches > 0 ? activeFindIndex : -1}
                  onToggleSection={toggleSection}
                  {onNavigatePermalink}
                  {onCopyError}
                />
              {:else}
                <p class="hint">This item has no body text.</p>
              {/if}

              {#if item.body_truncated}
                <div class="reader-more">
                  <span class="hint tabular">
                    Showing {item.body.length.toLocaleString()} of
                    {item.body_total_chars.toLocaleString()} characters
                  </span>
                  <button
                    type="button"
                    class="btn"
                    disabled={loadingMoreBody}
                    onclick={onLoadMoreBody}
                  >
                    {loadingMoreBody ? 'Loading...' : 'Load more content'}
                  </button>
                </div>
              {/if}
            </article>

            {#if item.files.length > 0}
              <div class="paper-section-divider">
                <AttachmentPreviews
                  itemId={item.id}
                  files={item.files}
                  {request}
                  {onCopyError}
                  {onLightboxChange}
                />
              </div>
            {/if}
          {:else if subTab === 'secret' && showSecretTab}
            <SecretPanel
              {item}
              {revealedSecret}
              {revealingSecret}
              {revealSecretError}
              {secretSecondsLeft}
              {copiedSecretKey}
              {request}
              onReveal={handleRevealSecret}
              onHide={clearRevealedSecret}
              onCopyField={handleCopySecretValue}
              {onSecretSaved}
              {onFlash}
              {onRequestConfirm}
            />
          {:else if subTab === 'history'}
            <ContentHistory
              itemId={item.id}
              currentVersion={item.version}
              mode={historyMode}
              selectedVersion={historyVersion}
              compareFrom={historyCompareFrom}
              {request}
              onStateChange={onHistoryStateChange}
              {onNavigatePermalink}
              {onCopyError}
            />
          {:else if subTab === 'access'}
            <AccessPanel
              {item}
              {currentUser}
              {knownUsers}
              {circles}
              {request}
              {onRequestConfirm}
              {onFlash}
              {onAclUpdated}
              {onSpaceMoved}
            />
          {:else}
            <ContentRelations
              itemId={item.id}
              data={currentRelations}
              loading={relationsLoading && !currentRelations}
              error={relationsError}
              {canImport}
              canEditLinks={item.my_access !== 'read' && item.archived_at === null}
              {request}
              onRetry={() => {
                if (item) void loadRelations(item.id);
              }}
              {onOpenRelated}
              onImportAndLink={() =>
                onImportAndLink({
                  id: item.id,
                  title: item.title,
                  space: item.space,
                })}
              onLinksMutated={() => loadRelations(item.id)}
              {onFlash}
              {onRequestConfirm}
            />
          {/if}
        </div>

        {#if showTocRail}
          <aside class="toc-rail" aria-label="On this page">
            <div class="toc-rail-head">
              <span class="toc-rail-title">On this page</span>
              {#if collapsibleIds.length >= 3}
                <button
                  type="button"
                  class="toc-collapse-btn"
                  onclick={toggleCollapseAll}
                >
                  {allCollapsed ? 'Expand' : 'Collapse'}
                </button>
              {/if}
            </div>
            <nav class="toc-list">
              {#each parsed.headings as h (h.id)}
                <button
                  type="button"
                  class="toc-link toc-level-{h.level} {activeHeadingId === h.id ? 'toc-link-active' : ''}"
                  onclick={() => jumpToHeading(h.id)}
                >
                  {h.text}
                </button>
              {/each}
            </nav>
          </aside>
        {/if}
      </div>
    {/if}
  </div>
</div>
