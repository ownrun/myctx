<script lang="ts">
  import Icon from '../Icon.svelte';
  import DropdownMenu, { type DropdownOption } from './DropdownMenu.svelte';
  import MarkdownBody from './MarkdownBody.svelte';
  import { formatEmailDate } from '../lib/email';
  import { groupBlocksIntoSections, parseMarkdown } from '../lib/markdown';
  import {
    formatBytes,
    formatRelationLabel,
    formatRelativePast,
    parseCsvList,
    type ContentItemSummary,
    type ContentItemsResponse,
    type ContentOverviewResponse,
    type EmailDismissResponse,
    type EmailFeedCounts,
    type EmailFeedHit,
    type EmailFeedResponse,
    type EmailFeedSourceStatus,
    type EmailImportStatus,
    type FeedStats,
    type FeedStatusFilter,
    type GetEmailOutcome,
    type ImportEmailOutcome,
    type ImporterLinkTarget,
    type Source,
  } from '../types';

  interface Props {
    sources: Source[];
    selectedSourceId: string | null;
    statusFilter: FeedStatusFilter;
    searchQuery: string;
    linkTarget: ImporterLinkTarget | null;
    feedNewBySource: Record<string, number>;
    overview: ContentOverviewResponse | null;
    targetSpace: string;
    isDesktopRail: boolean;
    isSplitFeed: boolean;
    showRailExpand: boolean;
    keyboardBlocked: boolean;
    request: <T>(
      path: string,
      options?: { method?: 'GET' | 'POST' | 'PUT' | 'DELETE'; body?: unknown },
    ) => Promise<T>;
    onExpandRail: () => void;
    onOpenMobileMenu: () => void;
    onBackFromLink: () => void;
    onSourceChange: (sourceId: string | null) => void;
    onStatusChange: (status: FeedStatusFilter) => void;
    onQueryChange: (q: string) => void;
    onFeedStatsChange: (stats: FeedStats) => void;
    onOpenItem: (id: string) => void;
    onNavigatePermalink: (href: string) => void;
    onImported: (outcome: ImportEmailOutcome, linkTarget: ImporterLinkTarget | null) => void;
    onCopyError: () => void;
    onNavigateSources: () => void;
  }

  let {
    sources,
    selectedSourceId,
    statusFilter,
    searchQuery,
    linkTarget,
    feedNewBySource,
    overview,
    targetSpace,
    isDesktopRail,
    isSplitFeed,
    showRailExpand,
    keyboardBlocked,
    request,
    onExpandRail,
    onOpenMobileMenu,
    onBackFromLink,
    onSourceChange,
    onStatusChange,
    onQueryChange,
    onFeedStatsChange,
    onOpenItem,
    onNavigatePermalink,
    onImported,
    onCopyError,
    onNavigateSources,
  }: Props = $props();

  const RELATION_OPTIONS: DropdownOption[] = [
    { value: 'evidence_for', label: 'Evidence for' },
    { value: 'part_of', label: 'Part of' },
    { value: 'related_to', label: 'Related to' },
    { value: 'supersedes', label: 'Supersedes' },
  ];

  const MAX_PREVIEW_CACHE = 16;
  const previewCache = new Map<string, GetEmailOutcome>();

  // Feed state
  let selectedFolder = $state<string>('');
  let searchInputValue = $state('');
  let allMessages = $state<EmailFeedHit[]>([]);
  let sourceStatuses = $state<EmailFeedSourceStatus[]>([]);
  let feedLoading = $state(false);
  let feedRefreshing = $state(false);
  let feedLoadingMore = $state(false);
  let feedError = $state<string | null>(null);
  let nextBefore = $state<string | null>(null);
  let hasMore = $state(false);
  let feedLoadedOnce = $state(false);
  let feedFetchSeq = 0;
  let lastFetchParamsKey = '';

  // Active selection & ephemeral preview state
  let selectedKey = $state<string | null>(null);
  let preview = $state<GetEmailOutcome | null>(null);
  let previewLoading = $state(false);
  let previewSwitching = $state(false);
  let previewError = $state<string | null>(null);
  let previewSeq = 0;
  let previewSlowTimer: ReturnType<typeof setTimeout> | null = null;

  // Triage & customize panel state
  let mutating = $state<'import' | 'skip' | 'restore' | null>(null);
  let actionError = $state<string | null>(null);
  let lastImportOutcome = $state<ImportEmailOutcome | null>(null);
  let customizeOpen = $state(false);
  let importSpace = $state('');
  let importTitle = $state('');
  let importTags = $state('');
  let importSaveAttachments = $state(true);
  let chosenLinkTarget = $state<ImporterLinkTarget | null>(null);
  let importLinkRelation = $state('evidence_for');
  let importLinkNote = $state('');

  // Live document link picker inside Customize panel
  let docSearchQuery = $state('');
  let docSearchResults = $state<ContentItemSummary[]>([]);
  let docSearching = $state(false);
  let docSearchTimer: ReturnType<typeof setTimeout> | null = null;
  let docSearchSeq = 0;

  function hitKey(hit: { source_id: string; uidvalidity: number; uid: number }): string {
    return `${hit.source_id}:${hit.uidvalidity}:${hit.uid}`;
  }

  function extractSenderDisplay(from: string): string {
    const trimmed = from.trim();
    if (!trimmed) return '(Unknown sender)';
    const lt = trimmed.indexOf('<');
    if (lt > 0) {
      const name = trimmed.slice(0, lt).trim().replace(/^["']+|["']+$/g, '');
      if (name) return name;
    }
    return trimmed.replace(/^<|>$/g, '');
  }

  function classifyDateGroup(iso: string | null, now: Date): string {
    if (!iso) return 'Earlier';
    const ts = new Date(iso);
    if (Number.isNaN(ts.getTime())) return 'Earlier';
    const startOfToday = new Date(
      now.getFullYear(),
      now.getMonth(),
      now.getDate(),
    ).getTime();
    const diffMs = startOfToday - ts.getTime();
    if (ts.getTime() >= startOfToday) return 'Today';
    if (diffMs <= 6 * 86_400_000) return 'This Week';
    return 'Earlier';
  }

  const selectedSource = $derived(
    selectedSourceId
      ? sources.find((s) => s.id === selectedSourceId) ?? null
      : null,
  );

  const mailSearchPlaceholder = $derived(
    selectedSource ? `Search ${selectedSource.name}...` : 'Search live mailboxes...',
  );

  const selectedSourceFolders = $derived.by(() => {
    if (!selectedSource) return [];
    const seen = new Set<string>();
    const out: string[] = [];
    for (const f of selectedSource.folders) {
      const clean = f.trim();
      if (clean && !seen.has(clean)) {
        seen.add(clean);
        out.push(clean);
      }
    }
    if (!seen.has('INBOX')) out.unshift('INBOX');
    return out;
  });

  const showFolderPicker = $derived(
    selectedSource !== null && selectedSourceFolders.length > 1,
  );

  const mailboxMenuOptions = $derived.by<DropdownOption[]>(() => {
    const opts: DropdownOption[] = [
      {
        value: '',
        label: 'All mailboxes',
        checked: selectedSourceId === null,
      },
    ];
    for (const src of sources) {
      opts.push({
        value: src.id,
        label: src.name,
        detail: !src.enabled ? 'Paused' : undefined,
        checked: selectedSourceId === src.id,
      });
    }
    return opts;
  });

  const folderMenuOptions = $derived<DropdownOption[]>(
    selectedSourceFolders.map((f) => ({
      value: f,
      label: f,
      checked: (selectedFolder || selectedSourceFolders[0]) === f,
    })),
  );

  const failedSources = $derived(sourceStatuses.filter((s) => !s.ok));

  const liveCounts = $derived.by<EmailFeedCounts>(() => {
    let cNew = 0;
    let cImported = 0;
    let cDismissed = 0;
    let cArchived = 0;
    for (const m of allMessages) {
      if (m.import_status === 'new') cNew++;
      else if (m.import_status === 'imported') cImported++;
      else if (m.import_status === 'dismissed') cDismissed++;
      else if (m.import_status === 'archived') cArchived++;
    }
    return {
      new: cNew,
      imported: cImported,
      dismissed: cDismissed,
      archived: cArchived,
      total: allMessages.length,
    };
  });

  $effect(() => {
    return () => {
      if (previewSlowTimer !== null) {
        clearTimeout(previewSlowTimer);
        previewSlowTimer = null;
      }
      if (docSearchTimer !== null) {
        clearTimeout(docSearchTimer);
        docSearchTimer = null;
      }
      previewCache.clear();
    };
  });

  function emitStatsFromResponse(
    resSources: EmailFeedSourceStatus[],
    resMessages: EmailFeedHit[],
    scopedSourceId: string | null,
  ) {
    const validIds = new Set(sources.map((s) => s.id));
    const nextBySource: Record<string, number> = {};
    for (const [id, cnt] of Object.entries(feedNewBySource)) {
      if (validIds.has(id)) nextBySource[id] = cnt;
    }

    for (const s of resSources) {
      if (!s.ok || !validIds.has(s.source_id)) continue;
      if (typeof s.new_count === 'number') {
        nextBySource[s.source_id] = s.new_count;
      } else {
        let count = 0;
        for (const m of resMessages) {
          if (m.source_id === s.source_id && m.import_status === 'new') count++;
        }
        nextBySource[s.source_id] = count;
      }
    }

    let totalNew = 0;
    if (scopedSourceId === null) {
      for (const s of resSources) {
        if (s.ok && nextBySource[s.source_id] !== undefined) {
          totalNew += nextBySource[s.source_id];
        }
      }
    } else {
      for (const cnt of Object.values(nextBySource)) {
        totalNew += cnt;
      }
    }

    onFeedStatsChange({ totalNew, bySource: nextBySource });
  }

  function emitStatsDelta(sourceId: string, delta: number) {
    if (delta === 0) return;
    const validIds = new Set(sources.map((s) => s.id));
    const nextBySource: Record<string, number> = {};
    for (const [id, cnt] of Object.entries(feedNewBySource)) {
      if (validIds.has(id)) nextBySource[id] = cnt;
    }

    if (validIds.has(sourceId)) {
      const current = nextBySource[sourceId];
      if (current !== undefined) {
        nextBySource[sourceId] = Math.max(0, current + delta);
      } else {
        let fallback = 0;
        for (const m of allMessages) {
          if (m.source_id === sourceId && m.import_status === 'new') fallback++;
        }
        nextBySource[sourceId] = Math.max(0, fallback);
      }
    }

    let totalNew = 0;
    for (const cnt of Object.values(nextBySource)) {
      totalNew += cnt;
    }
    onFeedStatsChange({ totalNew, bySource: nextBySource });
  }

  $effect(() => {
    searchInputValue = searchQuery;
  });

  $effect(() => {
    // Sync folder default whenever selectedSource changes
    if (selectedSource) {
      const folders = selectedSourceFolders;
      if (!selectedFolder || !folders.includes(selectedFolder)) {
        selectedFolder = folders[0] ?? 'INBOX';
      }
    } else {
      selectedFolder = '';
    }
  });

  const visibleMessages = $derived.by(() => {
    if (statusFilter === 'all') return allMessages;
    return allMessages.filter((m) => m.import_status === statusFilter);
  });

  interface FeedGroup {
    label: string;
    items: EmailFeedHit[];
  }

  const groupedMessages = $derived.by<FeedGroup[]>(() => {
    if (visibleMessages.length === 0) return [];
    const buckets = new Map<string, EmailFeedHit[]>();
    const now = new Date();
    for (const m of visibleMessages) {
      const label = classifyDateGroup(m.date, now);
      const list = buckets.get(label);
      if (list) list.push(m);
      else buckets.set(label, [m]);
    }
    const out: FeedGroup[] = [];
    for (const label of ['Today', 'This Week', 'Earlier']) {
      const list = buckets.get(label);
      if (list && list.length > 0) out.push({ label, items: list });
    }
    return out;
  });

  const selectedHit = $derived(
    selectedKey
      ? allMessages.find((m) => hitKey(m) === selectedKey) ?? null
      : null,
  );

  const activeStatus = $derived<EmailImportStatus>(
    selectedHit?.import_status ?? preview?.import_status ?? 'new',
  );

  const activeExternalKey = $derived(
    selectedHit?.external_key ?? preview?.external_key ?? null,
  );

  const activeExistingItemId = $derived(
    lastImportOutcome?.item_id ??
      selectedHit?.existing_item_id ??
      preview?.existing_item_id ??
      null,
  );

  const activeExistingSpace = $derived(
    lastImportOutcome?.space ??
      selectedHit?.existing_space ??
      preview?.existing_space ??
      null,
  );

  const availableSpaces = $derived.by(() => {
    const seen = new Set<string>();
    const out: string[] = [];
    const push = (sp: string) => {
      const clean = sp.trim();
      if (clean && !seen.has(clean)) {
        seen.add(clean);
        out.push(clean);
      }
    };
    if (targetSpace) push(targetSpace);
    for (const sp of overview?.allowed_spaces ?? []) push(sp);
    for (const sp of overview?.spaces ?? []) push(sp.space);
    for (const c of overview?.circles ?? []) push(c.circle);
    return out;
  });

  const circleSet = $derived(
    new Set((overview?.circles ?? []).map((c) => c.circle)),
  );

  const spaceMenuOptions = $derived<DropdownOption[]>(
    availableSpaces.map((sp) => ({
      value: sp,
      label: sp,
      detail: circleSet.has(sp) ? 'Circle' : 'Personal',
      icon: circleSet.has(sp) ? 'users' : 'user',
      checked: sp === importSpace,
    })),
  );

  const relationMenuOptions = $derived<DropdownOption[]>(
    RELATION_OPTIONS.map((opt) => ({
      ...opt,
      checked: opt.value === importLinkRelation,
    })),
  );

  const previewParsed = $derived(
    preview ? parseMarkdown(preview.body) : { blocks: [], headings: [] },
  );
  const previewSections = $derived(groupBlocksIntoSections(previewParsed.blocks));
  const previewFormattedDate = $derived(
    preview ? formatEmailDate(preview.date) : null,
  );
  const importableAttachmentCount = $derived(
    preview ? preview.attachments.filter((a) => a.importable).length : 0,
  );
  const hasEnvelopeDetails = $derived(
    Boolean(
      preview &&
        (preview.reply_to || preview.message_id || preview.folder || preview.source_name),
    ),
  );

  const statusTabs: Array<{ id: FeedStatusFilter; label: string }> = [
    { id: 'new', label: 'New' },
    { id: 'imported', label: 'Imported' },
    { id: 'dismissed', label: 'Skipped' },
    { id: 'all', label: 'All' },
  ];

  const statusMenuOptions = $derived<DropdownOption[]>(
    statusTabs.map((t) => ({
      value: t.id,
      label: t.label,
      checked: statusFilter === t.id,
    })),
  );

  function cachePreview(key: string, data: GetEmailOutcome) {
    if (previewCache.has(key)) previewCache.delete(key);
    previewCache.set(key, data);
    if (previewCache.size > MAX_PREVIEW_CACHE) {
      const oldest = previewCache.keys().next().value;
      if (oldest !== undefined) previewCache.delete(oldest);
    }
  }

  function resetCustomizeDefaults(data: GetEmailOutcome | null, hit: EmailFeedHit | null) {
    importSpace = linkTarget?.space || targetSpace || availableSpaces[0] || '';
    importTitle = data?.subject ?? hit?.subject ?? '';
    importTags = '';
    importSaveAttachments = data ? data.attachments.some((a) => a.importable) : true;
    chosenLinkTarget = linkTarget;
    importLinkRelation = 'evidence_for';
    importLinkNote = '';
    docSearchQuery = '';
    docSearchResults = [];
    customizeOpen = linkTarget !== null;
  }

  async function fetchFeed(options: { refresh?: boolean; append?: boolean } = {}) {
    if (sources.length === 0) return;
    const seq = ++feedFetchSeq;
    if (options.append) {
      feedLoadingMore = true;
    } else if (options.refresh) {
      feedRefreshing = true;
      previewCache.clear();
    } else {
      feedLoading = true;
    }
    feedError = null;

    try {
      const body: Record<string, unknown> = { limit: 30 };
      if (selectedSourceId) {
        body.source_id = selectedSourceId;
        if (selectedFolder) body.folder = selectedFolder;
      }
      const trimmedQ = searchQuery.trim();
      if (trimmedQ) body.query = trimmedQ;
      if (options.append && nextBefore) body.before = nextBefore;
      if (options.refresh) body.refresh = true;

      const res = await request<EmailFeedResponse>('/api/sources/feed', {
        method: 'POST',
        body,
      });
      if (seq !== feedFetchSeq) return;

      sourceStatuses = res.sources;
      nextBefore = res.next_before;
      hasMore = res.has_more;
      feedLoadedOnce = true;

      if (options.append) {
        const seen = new Set(allMessages.map((m) => hitKey(m)));
        const appended = res.messages.filter((m) => !seen.has(hitKey(m)));
        allMessages = [...allMessages, ...appended];
      } else {
        allMessages = res.messages;
        if (!trimmedQ) {
          emitStatsFromResponse(res.sources, res.messages, selectedSourceId);
        }
      }

      // Sync cached previews with fresh status from backend
      for (const m of res.messages) {
        const k = hitKey(m);
        const cached = previewCache.get(k);
        if (cached) {
          previewCache.set(k, {
            ...cached,
            import_status: m.import_status,
            existing_item_id: m.existing_item_id,
            existing_space: m.existing_space,
          });
        }
      }

      // Auto-select first visible row on desktop split when nothing is selected or selection vanished
      if (!options.append) {
        const nextVisible =
          statusFilter === 'all'
            ? allMessages
            : allMessages.filter((m) => m.import_status === statusFilter);
        const stillExists =
          selectedKey !== null &&
          allMessages.some((m) => hitKey(m) === selectedKey);
        if (isSplitFeed) {
          if (!stillExists && nextVisible.length > 0) {
            void selectFeedHit(nextVisible[0]);
          } else if (nextVisible.length === 0 && !stillExists) {
            clearPreviewSelection();
          }
        } else if (!stillExists) {
          clearPreviewSelection();
        }
      }
    } catch (err) {
      if (seq !== feedFetchSeq) return;
      feedError =
        err instanceof Error ? err.message : 'Failed to load live email feed.';
    } finally {
      if (seq === feedFetchSeq) {
        feedLoading = false;
        feedRefreshing = false;
        feedLoadingMore = false;
      }
    }
  }

  function clearPreviewSelection() {
    previewSeq++;
    if (previewSlowTimer !== null) {
      clearTimeout(previewSlowTimer);
      previewSlowTimer = null;
    }
    selectedKey = null;
    preview = null;
    previewLoading = false;
    previewSwitching = false;
    previewError = null;
    actionError = null;
    lastImportOutcome = null;
  }

  async function selectFeedHit(hit: EmailFeedHit) {
    const key = hitKey(hit);
    const seq = ++previewSeq;
    selectedKey = key;
    previewError = null;
    actionError = null;
    lastImportOutcome = null;
    if (previewSlowTimer !== null) {
      clearTimeout(previewSlowTimer);
      previewSlowTimer = null;
    }
    previewSwitching = false;

    const cached = previewCache.get(key);
    if (cached) {
      const merged: GetEmailOutcome = {
        ...cached,
        import_status: hit.import_status,
        existing_item_id: hit.existing_item_id,
        existing_space: hit.existing_space,
      };
      preview = merged;
      previewLoading = false;
      resetCustomizeDefaults(merged, hit);
      return;
    }

    previewLoading = true;
    previewSlowTimer = setTimeout(() => {
      if (seq === previewSeq) previewSwitching = true;
    }, 120);

    try {
      const res = await request<GetEmailOutcome>(
        `/api/sources/${encodeURIComponent(hit.source_id)}/emails/preview`,
        {
          method: 'POST',
          body: {
            folder: hit.folder,
            uid: hit.uid,
            uidvalidity: hit.uidvalidity,
            max_body_chars: 20000,
          },
        },
      );
      if (seq !== previewSeq) return;
      cachePreview(key, res);
      preview = res;
      resetCustomizeDefaults(res, hit);
    } catch (err) {
      if (seq !== previewSeq) return;
      previewError =
        err instanceof Error ? err.message : 'Failed to load email preview.';
    } finally {
      if (seq === previewSeq) {
        if (previewSlowTimer !== null) {
          clearTimeout(previewSlowTimer);
          previewSlowTimer = null;
        }
        previewLoading = false;
        previewSwitching = false;
      }
    }
  }

  // Trigger initial & filter-driven feed fetches
  $effect(() => {
    const key = `${selectedSourceId ?? 'all'}:${selectedFolder}:${searchQuery.trim()}:${sources.length}`;
    if (sources.length > 0 && key !== lastFetchParamsKey) {
      lastFetchParamsKey = key;
      void fetchFeed({ refresh: false, append: false });
    }
  });

  // When switching status filter on desktop, ensure selection tracks a visible row
  $effect(() => {
    if (!isSplitFeed || !feedLoadedOnce) return;
    if (visibleMessages.length === 0) {
      // Keep an immediately-imported item visible if user just imported it; otherwise clear
      if (!lastImportOutcome && selectedKey !== null) {
        clearPreviewSelection();
      }
      return;
    }
    const inVisible =
      selectedKey !== null &&
      visibleMessages.some((m) => hitKey(m) === selectedKey);
    if (!inVisible && !lastImportOutcome) {
      void selectFeedHit(visibleMessages[0]);
    }
  });

  // Auto-open customize panel when linkTarget is provided
  $effect(() => {
    if (linkTarget) {
      chosenLinkTarget = linkTarget;
      customizeOpen = true;
      if (!importSpace) {
        importSpace = linkTarget.space || targetSpace || availableSpaces[0] || '';
      }
    }
  });

  function updateHitStatus(
    key: string,
    status: EmailImportStatus,
    existingId: string | null = null,
    existingSpace: string | null = null,
  ) {
    const prevHit = allMessages.find((m) => hitKey(m) === key) ?? null;
    allMessages = allMessages.map((m) =>
      hitKey(m) === key
        ? {
            ...m,
            import_status: status,
            existing_item_id: existingId ?? m.existing_item_id,
            existing_space: existingSpace ?? m.existing_space,
          }
        : m,
    );
    const cached = previewCache.get(key);
    if (cached) {
      previewCache.set(key, {
        ...cached,
        import_status: status,
        existing_item_id: existingId ?? cached.existing_item_id,
        existing_space: existingSpace ?? cached.existing_space,
      });
    }
    if (preview && hitKey(preview) === key) {
      preview = {
        ...preview,
        import_status: status,
        existing_item_id: existingId ?? preview.existing_item_id,
        existing_space: existingSpace ?? preview.existing_space,
      };
    }
    if (prevHit && prevHit.import_status !== status) {
      const delta =
        prevHit.import_status === 'new' && status !== 'new'
          ? -1
          : prevHit.import_status !== 'new' && status === 'new'
            ? 1
            : 0;
      if (delta !== 0) {
        emitStatsDelta(prevHit.source_id, delta);
      }
    }
  }

  async function executeImport(useCustomFields: boolean) {
    const hit = selectedHit;
    if (!hit || mutating !== null) return;
    const key = hitKey(hit);
    mutating = 'import';
    actionError = null;
    try {
      const effectiveLink = useCustomFields ? chosenLinkTarget : linkTarget;
      const rawReason = effectiveLink
        ? `Selective email import linked to ${effectiveLink.title}`
        : 'Selective email import via web console';
      const body: Record<string, unknown> = {
        folder: hit.folder,
        uid: hit.uid,
        uidvalidity: hit.uidvalidity,
        save_attachments: useCustomFields ? importSaveAttachments : true,
        reason: rawReason.slice(0, 200),
      };

      const targetSp = useCustomFields
        ? importSpace.trim()
        : (effectiveLink?.space || targetSpace || '').trim();
      if (targetSp) body.space = targetSp;

      if (useCustomFields) {
        const customTitle = importTitle.trim();
        const baseSubject = (preview?.subject ?? hit.subject).trim();
        if (customTitle && customTitle !== baseSubject) {
          body.title = customTitle;
        }
        const parsedTags = parseCsvList(importTags, true);
        if (parsedTags.length > 0) body.tags = parsedTags;
      }

      if (effectiveLink) {
        body.link_to_id = effectiveLink.id;
        body.link_relation = useCustomFields ? importLinkRelation : 'evidence_for';
        if (useCustomFields) {
          const note = importLinkNote.trim();
          if (note) body.link_note = note;
        }
      }

      const res = await request<ImportEmailOutcome>(
        `/api/sources/${encodeURIComponent(hit.source_id)}/emails/import`,
        { method: 'POST', body },
      );

      lastImportOutcome = res;
      customizeOpen = false;
      const nextStatus: EmailImportStatus =
        res.outcome === 'archived_skip' ? 'archived' : 'imported';
      updateHitStatus(key, nextStatus, res.item_id, res.space);
      onImported(res, effectiveLink);
    } catch (err) {
      actionError =
        err instanceof Error ? err.message : 'Failed to import message.';
    } finally {
      mutating = null;
    }
  }

  async function executeSkip() {
    const hit = selectedHit;
    const extKey = activeExternalKey;
    if (!hit || !extKey || mutating !== null) return;
    const key = hitKey(hit);
    const curVisibleIdx = visibleMessages.findIndex((m) => hitKey(m) === key);
    const nextCandidate =
      curVisibleIdx >= 0
        ? (visibleMessages[curVisibleIdx + 1] ??
            visibleMessages[curVisibleIdx - 1] ??
            null)
        : null;

    mutating = 'skip';
    actionError = null;
    try {
      const res = await request<EmailDismissResponse>(
        `/api/sources/${encodeURIComponent(hit.source_id)}/emails/dismiss`,
        { method: 'POST', body: { external_key: extKey } },
      );
      lastImportOutcome = null;
      customizeOpen = false;
      updateHitStatus(key, res.import_status ?? 'dismissed');

      // Auto-advance smoothly to the next visible email when triaging New
      if (statusFilter === 'new') {
        if (isSplitFeed && nextCandidate && hitKey(nextCandidate) !== key) {
          void selectFeedHit(nextCandidate);
        } else if (!isSplitFeed || !nextCandidate) {
          clearPreviewSelection();
        }
      }
    } catch (err) {
      actionError =
        err instanceof Error ? err.message : 'Failed to skip message.';
    } finally {
      mutating = null;
    }
  }

  async function executeRestoreToNew() {
    const hit = selectedHit;
    const extKey = activeExternalKey;
    if (!hit || !extKey || mutating !== null) return;
    const key = hitKey(hit);
    const curVisibleIdx = visibleMessages.findIndex((m) => hitKey(m) === key);
    const nextCandidate =
      curVisibleIdx >= 0
        ? (visibleMessages[curVisibleIdx + 1] ??
            visibleMessages[curVisibleIdx - 1] ??
            null)
        : null;

    mutating = 'restore';
    actionError = null;
    try {
      const res = await request<EmailDismissResponse>(
        `/api/sources/${encodeURIComponent(hit.source_id)}/emails/undismiss`,
        { method: 'POST', body: { external_key: extKey } },
      );
      lastImportOutcome = null;
      updateHitStatus(key, res.import_status ?? 'new');
      if (statusFilter === 'dismissed') {
        if (isSplitFeed && nextCandidate && hitKey(nextCandidate) !== key) {
          void selectFeedHit(nextCandidate);
        } else if (!isSplitFeed || !nextCandidate) {
          clearPreviewSelection();
        }
      }
    } catch (err) {
      actionError =
        err instanceof Error ? err.message : 'Failed to restore message.';
    } finally {
      mutating = null;
    }
  }

  function handleDocSearchInput(event: Event) {
    const val = (event.currentTarget as HTMLInputElement).value;
    docSearchQuery = val;
    if (docSearchTimer !== null) {
      clearTimeout(docSearchTimer);
      docSearchTimer = null;
    }
    const trimmed = val.trim();
    if (!trimmed) {
      docSearchSeq++;
      docSearchResults = [];
      docSearching = false;
      return;
    }
    docSearching = true;
    docSearchTimer = setTimeout(() => {
      docSearchTimer = null;
      const seq = ++docSearchSeq;
      const params = new URLSearchParams();
      params.set('q', trimmed);
      params.set('limit', '6');
      void request<ContentItemsResponse>(`/api/content/items?${params.toString()}`)
        .then((res) => {
          if (seq !== docSearchSeq) return;
          docSearchResults = res.items;
        })
        .catch(() => {
          if (seq === docSearchSeq) docSearchResults = [];
        })
        .finally(() => {
          if (seq === docSearchSeq) docSearching = false;
        });
    }, 180);
  }

  function pickLinkDoc(doc: ContentItemSummary) {
    chosenLinkTarget = { id: doc.id, title: doc.title, space: doc.space };
    docSearchQuery = '';
    docSearchResults = [];
  }

  function handleSearchSubmit(event: SubmitEvent) {
    event.preventDefault();
    onQueryChange(searchInputValue.trim());
  }

  function clearSearch() {
    searchInputValue = '';
    if (searchQuery.trim().length > 0) {
      onQueryChange('');
    }
  }

  function isTypingTarget(target: EventTarget | null): boolean {
    if (!(target instanceof HTMLElement)) return false;
    const tag = target.tagName;
    return (
      tag === 'INPUT' ||
      tag === 'TEXTAREA' ||
      tag === 'SELECT' ||
      target.isContentEditable
    );
  }

  function handleFeedKeydown(event: KeyboardEvent) {
    if (
      keyboardBlocked ||
      event.metaKey ||
      event.ctrlKey ||
      event.altKey ||
      isTypingTarget(event.target)
    ) {
      return;
    }

    if (event.key === 'Escape') {
      if (customizeOpen) {
        event.preventDefault();
        customizeOpen = false;
        return;
      }
      if (!isSplitFeed && selectedKey !== null) {
        event.preventDefault();
        clearPreviewSelection();
        return;
      }
      return;
    }

    if (event.key === 'j' || event.key === 'ArrowDown') {
      if (visibleMessages.length === 0) return;
      event.preventDefault();
      const idx = visibleMessages.findIndex((m) => hitKey(m) === selectedKey);
      const next = visibleMessages[idx < 0 ? 0 : Math.min(visibleMessages.length - 1, idx + 1)];
      if (next) void selectFeedHit(next);
      return;
    }

    if (event.key === 'k' || event.key === 'ArrowUp') {
      if (visibleMessages.length === 0) return;
      event.preventDefault();
      const idx = visibleMessages.findIndex((m) => hitKey(m) === selectedKey);
      const prev = visibleMessages[idx <= 0 ? 0 : idx - 1];
      if (prev) void selectFeedHit(prev);
      return;
    }

    if (event.key === 'r') {
      event.preventDefault();
      void fetchFeed({ refresh: true, append: false });
      return;
    }

    if (!selectedHit || mutating !== null) return;

    if (event.key === 'i' && activeStatus === 'new') {
      event.preventDefault();
      void executeImport(customizeOpen);
      return;
    }

    if (event.key === 's' && activeStatus === 'new' && activeExternalKey) {
      event.preventDefault();
      void executeSkip();
      return;
    }

    if (event.key === 'u' && activeStatus === 'dismissed' && activeExternalKey) {
      event.preventDefault();
      void executeRestoreToNew();
      return;
    }

    if (event.key === 'c' && (activeStatus === 'new' || activeStatus === 'dismissed')) {
      event.preventDefault();
      customizeOpen = !customizeOpen;
    }
  }
</script>

<svelte:window onkeydown={handleFeedKeydown} />

<div class="feed-shell">
  <header class="canvas-topbar feed-topbar">
    <div class="feed-topbar-inner">
      <div class="canvas-topbar-left">
        {#if !isDesktopRail}
          {#if !isSplitFeed && selectedKey !== null}
            <button
              type="button"
              class="btn btn-ghost btn-sm importer-back-btn"
              onclick={clearPreviewSelection}
            >
              <Icon name="arrow-left" size="sm" />
              <span>Feed</span>
            </button>
          {:else}
            <button
              type="button"
              class="rail-icon-btn"
              aria-label="Open navigation menu"
              onclick={onOpenMobileMenu}
            >
              <Icon name="menu" size="sm" />
            </button>
          {/if}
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

        {#if linkTarget}
          <button
            type="button"
            class="btn btn-ghost btn-sm importer-back-btn"
            onclick={onBackFromLink}
            title="Back to {linkTarget.title}"
          >
            <Icon name="arrow-left" size="sm" />
            <span>Back</span>
          </button>
          <span class="topbar-crumb-sep" aria-hidden="true">/</span>
          <nav class="topbar-breadcrumbs" aria-label="Email feed location">
            <span class="topbar-crumb-title" title="Link to {linkTarget.title}">
              Link to {linkTarget.title}
            </span>
          </nav>
        {:else if !isSplitFeed && selectedKey !== null}
          <span class="topbar-crumb-title">
            {selectedHit?.subject || 'Preview'}
          </span>
        {:else}
          <h1 class="topbar-title">Email Feed</h1>
          {#if isSplitFeed && sources.length > 0}
            <span class="topbar-crumb-sep" aria-hidden="true">/</span>
            <DropdownMenu
              label={selectedSource?.name ?? 'All mailboxes'}
              ariaLabel="Filter by mailbox"
              options={mailboxMenuOptions}
              variant="ghost"
              align="left"
              onSelect={(val) => onSourceChange(val || null)}
            />
            {#if showFolderPicker}
              <span class="topbar-crumb-sep" aria-hidden="true">/</span>
              <DropdownMenu
                label={selectedFolder || selectedSourceFolders[0]}
                ariaLabel="Select folder"
                options={folderMenuOptions}
                variant="ghost"
                align="left"
                compact={true}
                onSelect={(val) => (selectedFolder = val)}
              />
            {/if}
          {/if}
        {/if}
      </div>

      <div class="canvas-topbar-right feed-topbar-controls">
        {#if isSplitFeed}
          <div class="feed-status-seg" role="tablist" aria-label="Filter by triage status">
            {#each statusTabs as tab (tab.id)}
              <button
                type="button"
                role="tab"
                aria-selected={statusFilter === tab.id}
                class="feed-seg-btn {statusFilter === tab.id ? 'feed-seg-btn-active' : ''}"
                onclick={() => onStatusChange(tab.id)}
              >
                <span>{tab.label}</span>
              </button>
            {/each}
          </div>
        {/if}

        <button
          type="button"
          class="rail-icon-btn {feedRefreshing ? 'icon-spin' : ''}"
          aria-label="Refresh live email feed"
          title="Refresh live mail (r)"
          disabled={feedLoading || feedRefreshing}
          onclick={() => fetchFeed({ refresh: true, append: false })}
        >
          <Icon name="refresh" size="sm" />
        </button>
      </div>
    </div>
  </header>

  {#if sources.length === 0}
    <div class="feed-empty-canvas">
      <section class="surface-box empty-state">
        <h2>No email connectors configured</h2>
        <p>
          Connect a read-only IMAP mailbox in Settings &rarr; Sources to triage live
          mail and selectively import what belongs in your vault.
        </p>
        <button type="button" class="btn btn-primary" onclick={onNavigateSources}>
          Open Settings &rarr; Sources
        </button>
      </section>
    </div>
  {:else}
    <div class="feed-split {!isSplitFeed ? 'feed-single' : ''}">
      {#if isSplitFeed || selectedKey === null}
        <section class="feed-list-pane" aria-label="Live email headers">
          <div class="feed-list-head">
            {#if !isSplitFeed}
              <div class="feed-mobile-filters">
                <DropdownMenu
                  label={selectedSource?.name ?? 'All mailboxes'}
                  ariaLabel="Filter by mailbox"
                  icon="mail"
                  options={mailboxMenuOptions}
                  variant="secondary"
                  align="left"
                  onSelect={(val) => onSourceChange(val || null)}
                />

                {#if showFolderPicker}
                  <DropdownMenu
                    label={selectedFolder || selectedSourceFolders[0]}
                    ariaLabel="Select folder"
                    options={folderMenuOptions}
                    variant="secondary"
                    align="left"
                    onSelect={(val) => (selectedFolder = val)}
                  />
                {/if}

                <DropdownMenu
                  label={statusTabs.find((t) => t.id === statusFilter)?.label ?? 'New'}
                  ariaLabel="Filter by status"
                  options={statusMenuOptions}
                  variant="secondary"
                  align="right"
                  onSelect={(val) => onStatusChange(val as FeedStatusFilter)}
                />
              </div>
            {/if}

            <form class="feed-flush-search" onsubmit={handleSearchSubmit}>
              <span class="feed-flush-search-icon" aria-hidden="true">
                <Icon name="search" size="sm" />
              </span>
              <input
                type="text"
                data-inline-filter="true"
                class="feed-flush-search-input"
                maxlength="200"
                bind:value={searchInputValue}
                placeholder={mailSearchPlaceholder}
                aria-label={mailSearchPlaceholder}
              />
              {#if searchInputValue.length > 0}
                <button
                  type="button"
                  class="search-clear feed-flush-clear"
                  aria-label="Clear mail filter"
                  onclick={clearSearch}
                >
                  <Icon name="close" size="sm" />
                </button>
              {/if}
            </form>

            {#if failedSources.length > 0}
              <div class="feed-partial-error" role="status">
                <span class="feed-partial-copy">
                  <Icon name="alert" size="sm" />
                  <span>
                    {failedSources.map((s) => s.source_name).join(', ')} couldn't connect
                  </span>
                </span>
                <button
                  type="button"
                  class="inline-link"
                  onclick={() => fetchFeed({ refresh: true, append: false })}
                >
                  Retry
                </button>
              </div>
            {/if}
          </div>

          <div class="feed-list-scroll">
            {#if feedError}
              <div class="feed-error-pad">
                <div class="flash flash-err" role="alert">
                  <span class="flash-content">
                    <span class="flash-icon"><Icon name="alert" size="sm" /></span>
                    <span>{feedError}</span>
                  </span>
                  <button
                    type="button"
                    class="btn btn-sm"
                    onclick={() => fetchFeed({ refresh: true, append: false })}
                  >
                    Retry
                  </button>
                </div>
              </div>
            {/if}

            {#if feedLoading && allMessages.length === 0}
              <div class="loading-box" role="status">Loading live mail...</div>
            {:else if visibleMessages.length === 0}
              <div class="empty-state feed-empty-list">
                {#if searchQuery.trim().length > 0}
                  <h2>No matching messages</h2>
                  <p>No live headers matched "{searchQuery.trim()}".</p>
                  <button type="button" class="btn btn-sm" onclick={clearSearch}>
                    Clear filter
                  </button>
                {:else if statusFilter === 'new'}
                  <h2>All caught up</h2>
                  <p>
                    Every loaded message has been triaged. Check Imported or
                    Skipped, or load older emails below.
                  </p>
                {:else if statusFilter === 'imported'}
                  <h2>No imported emails in this batch</h2>
                  <p>Messages you import into your vault will appear here.</p>
                {:else if statusFilter === 'dismissed'}
                  <h2>No skipped emails</h2>
                  <p>Skipped messages stay out of your vault without saving content.</p>
                {:else}
                  <h2>No messages found</h2>
                  <p>No live headers were returned for the selected connector.</p>
                {/if}
              </div>
            {:else}
              {#each groupedMessages as group (group.label)}
                <div class="feed-group-header">{group.label}</div>
                {#each group.items as hit (hitKey(hit))}
                  {@const key = hitKey(hit)}
                  {@const isSelected = selectedKey === key}
                  <button
                    type="button"
                    class="feed-row {isSelected ? 'feed-row-active' : ''} {hit.import_status === 'dismissed' || hit.import_status === 'archived' ? 'feed-row-muted' : ''}"
                    aria-current={isSelected ? 'true' : undefined}
                    onclick={() => selectFeedHit(hit)}
                  >
                    <span class="feed-row-line1">
                      <span class="feed-row-sender">
                        {extractSenderDisplay(hit.from)}
                      </span>
                      <span class="feed-row-right tabular">
                        {#if hit.has_attachments}
                          <span class="row-cue" aria-label="Has attachments">
                            <Icon name="paperclip" size="sm" />
                          </span>
                        {/if}
                        {#if hit.date}
                          <span class="feed-row-date" title={hit.date}>
                            {formatRelativePast(hit.date)}
                          </span>
                        {/if}
                      </span>
                    </span>

                    <span class="feed-row-subject">
                      {hit.subject || '(No subject)'}
                    </span>

                    {#if selectedSourceId === null || hit.import_status !== 'new'}
                      <span class="feed-row-meta">
                        {#if selectedSourceId === null}
                          <span class="feed-source-chip">{hit.source_name}</span>
                        {/if}
                        {#if hit.import_status === 'imported'}
                          <span class="feed-status-imported">
                            <span class="status-dot status-dot-ok" aria-hidden="true"></span>
                            <span>
                              {hit.existing_space
                                ? `Imported \u00B7 ${hit.existing_space}`
                                : 'Imported'}
                            </span>
                          </span>
                        {:else if hit.import_status === 'dismissed'}
                          <span class="feed-status-muted">Skipped</span>
                        {:else if hit.import_status === 'archived'}
                          <span class="archived-badge">Archived</span>
                        {/if}
                      </span>
                    {/if}
                  </button>
                {/each}
              {/each}
            {/if}

            {#if hasMore && nextBefore}
              <div class="feed-list-footer">
                <button
                  type="button"
                  class="btn btn-sm"
                  disabled={feedLoadingMore}
                  onclick={() => fetchFeed({ append: true })}
                >
                  {feedLoadingMore ? 'Loading older...' : 'Load older emails'}
                </button>
              </div>
            {/if}
          </div>
        </section>
      {/if}

      {#if isSplitFeed || selectedKey !== null}
        <section class="feed-preview-pane" aria-label="Ephemeral email preview">
          {#if !selectedHit && !preview}
            <div class="empty-state feed-preview-empty">
              <h2>Select an email to preview</h2>
              <p>
                Previews are fetched live and read-only - nothing is saved to
                your vault until you click <strong>Import</strong>.
              </p>
            </div>
          {:else}
            <div class="feed-triage-bar" role="region" aria-label="Triage actions">
              <div class="feed-triage-left">
                {#if activeStatus === 'imported'}
                  <span class="feed-triage-status">
                    <span class="status-dot status-dot-ok" aria-hidden="true"></span>
                    <span>
                      Imported into <code>{activeExistingSpace || targetSpace}</code>
                      {#if lastImportOutcome && lastImportOutcome.attachments_saved > 0}
                        &middot; {lastImportOutcome.attachments_saved} {lastImportOutcome.attachments_saved === 1 ? 'file' : 'files'}
                      {/if}
                      {#if lastImportOutcome?.link_added && (chosenLinkTarget || linkTarget)}
                        &middot; Linked
                      {/if}
                    </span>
                  </span>
                  {#if activeExistingItemId}
                    <button
                      type="button"
                      class="btn btn-primary btn-sm"
                      onclick={() => onOpenItem(activeExistingItemId!)}
                    >
                      <span>Open in vault</span>
                      <Icon name="arrow-right" size="sm" />
                    </button>
                  {/if}
                {:else if activeStatus === 'dismissed'}
                  <span class="feed-triage-muted">Skipped</span>
                  {#if activeExternalKey}
                    <button
                      type="button"
                      class="btn btn-sm"
                      disabled={mutating !== null}
                      title="Restore to New (u)"
                      onclick={executeRestoreToNew}
                    >
                      <Icon name="refresh" size="sm" />
                      <span>{mutating === 'restore' ? 'Restoring...' : 'Restore to New'}</span>
                    </button>
                  {/if}
                  <button
                    type="button"
                    class="btn btn-primary btn-sm"
                    disabled={mutating !== null}
                    onclick={() => executeImport(customizeOpen)}
                  >
                    <Icon name="plus" size="sm" />
                    <span>{mutating === 'import' ? 'Importing...' : 'Import anyway'}</span>
                  </button>
                {:else if activeStatus === 'archived'}
                  <span class="archived-badge">Archived</span>
                  {#if activeExistingItemId}
                    <button
                      type="button"
                      class="btn btn-sm"
                      onclick={() => onOpenItem(activeExistingItemId!)}
                    >
                      <span>Open archived doc</span>
                      <Icon name="arrow-right" size="sm" />
                    </button>
                  {/if}
                {:else}
                  <button
                    type="button"
                    class="btn btn-primary btn-sm"
                    disabled={mutating !== null}
                    title={linkTarget ? 'Import & link (i)' : 'Import to vault (i)'}
                    onclick={() => executeImport(customizeOpen)}
                  >
                    <Icon name={linkTarget ? 'link' : 'plus'} size="sm" />
                    <span>
                      {#if mutating === 'import'}
                        Importing...
                      {:else if linkTarget || chosenLinkTarget}
                        Import &amp; link
                      {:else}
                        Import
                      {/if}
                    </span>
                  </button>

                  <button
                    type="button"
                    class="btn btn-sm {customizeOpen ? 'btn-active-subtle' : ''}"
                    aria-expanded={customizeOpen}
                    disabled={mutating !== null}
                    title="Customize space, tags & document link (c)"
                    onclick={() => (customizeOpen = !customizeOpen)}
                  >
                    <span>Customize &amp; link</span>
                    <Icon name="chevron-down" size="sm" />
                  </button>

                  {#if activeExternalKey}
                    <button
                      type="button"
                      class="btn btn-sm"
                      disabled={mutating !== null}
                      title="Skip without saving (s)"
                      onclick={executeSkip}
                    >
                      <span>{mutating === 'skip' ? 'Skipping...' : 'Skip'}</span>
                    </button>
                  {/if}
                {/if}
              </div>
            </div>

            <div class="feed-preview-scroll {previewSwitching ? 'reader-paper-switching' : ''}">
              <div class="feed-preview-inner">
                {#if actionError}
                  <div class="flash flash-err feed-action-flash" role="alert">
                    <span class="flash-content">
                      <span class="flash-icon"><Icon name="alert" size="sm" /></span>
                      <span>{actionError}</span>
                    </span>
                    <button
                      type="button"
                      class="icon-btn"
                      aria-label="Dismiss error"
                      onclick={() => (actionError = null)}
                    >
                      <Icon name="close" size="sm" />
                    </button>
                  </div>
                {/if}

                {#if customizeOpen && (activeStatus === 'new' || activeStatus === 'dismissed')}
                  <form
                    class="surface-box feed-customize-panel"
                    onsubmit={(e) => {
                      e.preventDefault();
                      void executeImport(true);
                    }}
                  >
                    <div class="importer-meta-grid">
                      <div class="field">
                        <span class="field-static-label">Target space</span>
                        <div class="importer-space-picker">
                          <DropdownMenu
                            label={importSpace || targetSpace || 'Select space'}
                            ariaLabel="Target space or circle"
                            icon={circleSet.has(importSpace) ? 'users' : 'user'}
                            options={spaceMenuOptions}
                            align="left"
                            onSelect={(val) => (importSpace = val)}
                          />
                        </div>
                      </div>

                      <div class="field">
                        <label for="feed-imp-tags">Tags (comma-separated)</label>
                        <input
                          id="feed-imp-tags"
                          type="text"
                          bind:value={importTags}
                          placeholder="travel, receipts"
                          disabled={mutating !== null}
                        />
                      </div>

                      <div class="field field-full">
                        <label for="feed-imp-title">Document title</label>
                        <input
                          id="feed-imp-title"
                          type="text"
                          maxlength="300"
                          bind:value={importTitle}
                          placeholder={preview?.subject ?? selectedHit?.subject ?? ''}
                          disabled={mutating !== null}
                        />
                      </div>
                    </div>

                    <div class="feed-link-picker-block">
                      {#if chosenLinkTarget}
                        <div class="importer-link-banner">
                          <span class="importer-link-prefix">Links as</span>
                          <DropdownMenu
                            label={formatRelationLabel(importLinkRelation)}
                            ariaLabel="Link relation"
                            options={relationMenuOptions}
                            align="left"
                            compact={true}
                            onSelect={(val) => (importLinkRelation = val)}
                          />
                          <span class="importer-link-arrow" aria-hidden="true">&rarr;</span>
                          <span class="importer-link-target" title={chosenLinkTarget.title}>
                            {chosenLinkTarget.title}
                          </span>
                          <button
                            type="button"
                            class="icon-btn feed-link-clear"
                            aria-label="Remove document link"
                            onclick={() => (chosenLinkTarget = null)}
                          >
                            <Icon name="close" size="sm" />
                          </button>
                        </div>

                        <div class="field">
                          <label for="feed-link-note">Link note (optional)</label>
                          <input
                            id="feed-link-note"
                            type="text"
                            maxlength="500"
                            bind:value={importLinkNote}
                            placeholder="Short context for this link..."
                            disabled={mutating !== null}
                          />
                        </div>
                      {:else}
                        <div class="field">
                          <label for="feed-doc-search">Link to existing document (optional)</label>
                          <div class="feed-doc-search-wrap">
                            <input
                              id="feed-doc-search"
                              type="text"
                              value={docSearchQuery}
                              oninput={handleDocSearchInput}
                              placeholder="Search vault documents to link..."
                              autocomplete="off"
                              disabled={mutating !== null}
                            />
                            {#if docSearching}
                              <span class="feed-doc-search-hint">Searching...</span>
                            {/if}
                          </div>

                          {#if docSearchResults.length > 0}
                            <div class="surface-box feed-doc-results" role="listbox" aria-label="Matching documents">
                              {#each docSearchResults as doc (doc.id)}
                                <button
                                  type="button"
                                  class="feed-doc-result-row"
                                  onclick={() => pickLinkDoc(doc)}
                                >
                                  <span class="feed-doc-result-title">{doc.title}</span>
                                  <code class="doc-space-code">{doc.space}</code>
                                </button>
                              {/each}
                            </div>
                          {/if}
                        </div>
                      {/if}
                    </div>

                    {#if preview && preview.attachments.length > 0}
                      <label class="check-label">
                        <input
                          type="checkbox"
                          bind:checked={importSaveAttachments}
                          disabled={mutating !== null || importableAttachmentCount === 0}
                        />
                        <span>
                          Save safe PDF/image attachments
                          ({importableAttachmentCount} of {preview.attachments.length} importable)
                        </span>
                      </label>
                    {/if}

                    <div class="importer-form-actions">
                      <button
                        type="button"
                        class="btn"
                        disabled={mutating !== null}
                        onclick={() => (customizeOpen = false)}
                      >
                        Cancel
                      </button>
                      <button
                        type="submit"
                        class="btn btn-primary"
                        disabled={mutating !== null}
                      >
                        <Icon name={chosenLinkTarget ? 'link' : 'plus'} size="sm" />
                        <span>
                          {mutating === 'import'
                            ? 'Importing...'
                            : chosenLinkTarget
                              ? 'Import & link'
                              : 'Import to vault'}
                        </span>
                      </button>
                    </div>
                  </form>
                {/if}

                {#if previewError && !preview}
                  <div class="flash flash-err" role="alert">
                    <span class="flash-content">
                      <span class="flash-icon"><Icon name="alert" size="sm" /></span>
                      <span>{previewError}</span>
                    </span>
                    {#if selectedHit}
                      <button
                        type="button"
                        class="btn btn-sm"
                        onclick={() => selectFeedHit(selectedHit!)}
                      >
                        Retry
                      </button>
                    {/if}
                  </div>
                {:else if previewLoading && !preview}
                  <div class="loading-box" role="status">Loading message preview...</div>
                {:else if preview}
                  <header class="feed-preview-header">
                    <div class="feed-preview-provenance">
                      <span>{preview.source_name}</span>
                      <span class="meta-sep" aria-hidden="true">&middot;</span>
                      <code>{preview.folder}</code>
                      {#if activeStatus !== 'imported'}
                        <span class="meta-sep" aria-hidden="true">&middot;</span>
                        <span
                          class="feed-provenance-readonly"
                          title="Zero bytes written to Postgres until you click Import"
                        >
                          <Icon name="lock" size="sm" />
                          <span>Read-only preview</span>
                        </span>
                      {/if}
                    </div>
                    <h1>{preview.subject || '(No subject)'}</h1>
                  </header>

                  <section class="email-envelope" aria-label="Email headers">
                    {#if preview.from}
                      <div class="envelope-row">
                        <span class="envelope-key">From</span>
                        <span class="envelope-val envelope-from">{preview.from}</span>
                      </div>
                    {/if}
                    {#if preview.to}
                      <div class="envelope-row">
                        <span class="envelope-key">To</span>
                        <span class="envelope-val">{preview.to}</span>
                      </div>
                    {/if}
                    {#if preview.cc}
                      <div class="envelope-row">
                        <span class="envelope-key">Cc</span>
                        <span class="envelope-val">{preview.cc}</span>
                      </div>
                    {/if}
                    {#if previewFormattedDate}
                      <div class="envelope-row">
                        <span class="envelope-key">Date</span>
                        <span class="envelope-val tabular" title={preview.date ?? undefined}>
                          {previewFormattedDate}
                        </span>
                      </div>
                    {/if}

                    {#if hasEnvelopeDetails}
                      <details class="envelope-details">
                        <summary>Details</summary>
                        <div class="envelope-details-grid">
                          <div class="envelope-row">
                            <span class="envelope-key">Connector</span>
                            <span class="envelope-val">{preview.source_name}</span>
                          </div>
                          <div class="envelope-row">
                            <span class="envelope-key">Folder</span>
                            <span class="envelope-val"><code>{preview.folder}</code></span>
                          </div>
                          {#if preview.reply_to}
                            <div class="envelope-row">
                              <span class="envelope-key">Reply-To</span>
                              <span class="envelope-val">{preview.reply_to}</span>
                            </div>
                          {/if}
                          {#if preview.message_id}
                            <div class="envelope-row">
                              <span class="envelope-key">Message-ID</span>
                              <span class="envelope-val mono-wrap"><code>{preview.message_id}</code></span>
                            </div>
                          {/if}
                        </div>
                      </details>
                    {/if}
                  </section>

                  {#if preview.attachments.length > 0}
                    <section class="importer-attachments" aria-label="Message attachments">
                      <div class="section-head">
                        <h2>Attachments ({preview.attachments.length})</h2>
                      </div>
                      <div class="surface-box">
                        {#each preview.attachments as att, idx (`${att.filename}:${idx}`)}
                          <div class="list-row importer-att-row">
                            <div class="importer-att-main">
                              <Icon name="paperclip" size="sm" />
                              <span class="importer-att-name">{att.filename}</span>
                              <code class="micro-mono">{att.mime_type}</code>
                            </div>
                            <div class="importer-att-end tabular">
                              <span class="importer-hit-size hint">{formatBytes(att.size_bytes)}</span>
                              <span class="importer-att-badge {att.importable ? 'importer-att-ok' : ''}">
                                {att.importable ? 'Will import' : 'Skipped'}
                              </span>
                            </div>
                          </div>
                        {/each}
                      </div>
                    </section>
                  {/if}

                  <section class="importer-body-section" aria-label="Message body preview">
                    <article class="reader-prose">
                      {#if preview.body.trim().length > 0}
                        <MarkdownBody
                          sections={previewSections}
                          collapsible={false}
                          collapsedSections={new Set()}
                          onToggleSection={() => {}}
                          {onNavigatePermalink}
                          {onCopyError}
                        />
                      {:else}
                        <p class="hint">This message has no text body.</p>
                      {/if}
                    </article>
                    {#if preview.body_truncated}
                      <p class="hint importer-truncated-note tabular">
                        Preview truncated at {preview.body.length.toLocaleString()} of
                        {preview.body_total_chars.toLocaleString()} characters. Full message
                        content is saved when imported.
                      </p>
                    {/if}
                  </section>
                {/if}
              </div>
            </div>
          {/if}
        </section>
      {/if}
    </div>
  {/if}
</div>
