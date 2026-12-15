<script lang="ts">
  import { tick } from 'svelte';
  import Icon from '../Icon.svelte';
  import DropdownMenu, { type DropdownOption } from './DropdownMenu.svelte';
  import MarkdownBody from './MarkdownBody.svelte';
  import { formatEmailDate } from '../lib/email';
  import { groupBlocksIntoSections, parseMarkdown } from '../lib/markdown';
  import {
    formatBytes,
    formatRelationLabel,
    formatRelativePast,
    getSourceKind,
    isFeedStatusFilter,
    parseCsvList,
    type ContentItemSummary,
    type ContentItemsResponse,
    type ContentOverviewResponse,
    type EmailDismissResponse,
    type EmailFeedHit,
    type EmailFeedResponse,
    type EmailFeedSourceStatus,
    type EmailImportStatus,
    type EmailThreadMember,
    type FeedStats,
    type FeedStatusFilter,
    type GetEmailOutcome,
    type ImportEmailOutcome,
    type ImportEmailThreadOutcome,
    type ImporterLinkTarget,
    type PaperlessPreviewOutcome,
    type Source,
    type SourceKind,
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
    showRailExpand: boolean;
    keyboardBlocked: boolean;
    focusKeywordNonce?: number;
    request: <T>(
      path: string,
      options?: { method?: 'GET' | 'POST' | 'PUT' | 'DELETE'; body?: unknown },
    ) => Promise<T>;
    onExpandRail: () => void;
    onOpenMobileMenu: () => void;
    onOpenCommandPalette: () => void;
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
    showRailExpand,
    keyboardBlocked,
    focusKeywordNonce = 0,
    request,
    onExpandRail,
    onOpenMobileMenu,
    onOpenCommandPalette,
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

  const MAX_PREVIEW_CACHE = 48;
  const MAX_BATCH_SELECT = 50;
  const previewCache = new Map<string, GetEmailOutcome>();
  const paperlessPreviewCache = new Map<string, PaperlessPreviewOutcome>();

  // Feed list state
  let selectedKind = $state<SourceKind | null>(null);
  let selectedFolder = $state<string>('');
  let hasAttachmentsOnly = $state(false);
  let searchInputValue = $state('');
  let keywordFilterOpen = $state(false);
  let searchInputEl = $state<HTMLInputElement | null>(null);
  let lastSearchQueryProp = '';
  let lastFocusKeywordNonce = 0;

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

  // Adaptive wide-desktop split preview (>= 1200px, disabled during batch Select)
  let isWideSplitViewport = $state(
    typeof window !== 'undefined' &&
      window.matchMedia('(min-width: 1200px)').matches,
  );
  let splitPreviewEnabled = $state(true);
  let splitPreviewScrollEl = $state<HTMLDivElement | null>(null);

  // Batch selection state
  let selectMode = $state(false);
  let selectedBatchKeys = $state<Set<string>>(new Set());
  let batchBusy = $state<'import' | 'skip' | null>(null);
  let batchProgress = $state('');

  // Focused reader state (null => M2 Table List view; string => Focused Reader)
  let selectedKey = $state<string | null>(null);
  let preview = $state<GetEmailOutcome | null>(null);
  let paperlessPreview = $state<PaperlessPreviewOutcome | null>(null);
  let paperlessSavePdf = $state(false);
  let previewLoading = $state(false);
  let previewSwitching = $state(false);
  let previewError = $state<string | null>(null);
  let previewSeq = 0;
  let previewSlowTimer: ReturnType<typeof setTimeout> | null = null;

  // Per-attachment selection (0-based indices matching preview.attachments)
  let selectedAttachmentIndices = $state<Set<number>>(new Set());

  // Thread stack state (for multi-message email chains)
  let expandedThreadKeys = $state<Set<string>>(new Set());
  let threadPreviews = $state<Record<string, GetEmailOutcome>>({});
  let threadLoadingKeys = $state<Set<string>>(new Set());
  let threadErrors = $state<Record<string, string>>({});
  let importingMemberKey = $state<string | null>(null);

  // Triage & customize panel state
  let mutating = $state<'import' | 'skip' | 'restore' | null>(null);
  let rowBusyKey = $state<string | null>(null);
  let actionError = $state<string | null>(null);
  let lastImportOutcome = $state<ImportEmailOutcome | null>(null);
  let customizeOpen = $state(false);
  let importSpace = $state('');
  let userPickedSpace = $state(false);
  let importTitle = $state('');
  let importTags = $state('');
  let chosenLinkTarget = $state<ImporterLinkTarget | null>(null);
  let importLinkRelation = $state('evidence_for');
  let importLinkNote = $state('');

  // Custom split destination popover state ('batch' | 'reader' | 'dock' | null)
  let openDestMenu = $state<'batch' | 'reader' | 'dock' | null>(null);

  // Interactive feedback toast (Undo skip / Open imported document)
  interface FeedUndoEntry {
    kind: SourceKind;
    key: string;
    source_id: string;
    external_key?: string;
    doc_id?: number;
    member_key?: string;
  }
  interface FeedToast {
    text: string;
    undoItems?: FeedUndoEntry[];
    openItemId?: string;
  }
  let toast = $state<FeedToast | null>(null);
  let toastUndoing = $state(false);
  let toastTimer: ReturnType<typeof setTimeout> | null = null;

  // Live document link picker inside Customize panel
  let docSearchQuery = $state('');
  let docSearchResults = $state<ContentItemSummary[]>([]);
  let docSearching = $state(false);
  let docSearchTimer: ReturnType<typeof setTimeout> | null = null;
  let docSearchSeq = 0;

  function isPaperlessHit(hit: { kind?: string | null } | null | undefined): boolean {
    return hit?.kind === 'paperless';
  }

  function isEmailChain(hit: EmailFeedHit | null | undefined): boolean {
    return Boolean(
      hit &&
        !isPaperlessHit(hit) &&
        ((hit.thread_count ?? 1) >= 2 || (hit.thread_messages?.length ?? 0) >= 2),
    );
  }

  function getChainCount(hit: EmailFeedHit | null | undefined): number {
    if (!hit || !isEmailChain(hit)) return 1;
    return Math.max(hit.thread_count ?? 1, hit.thread_messages?.length ?? 1);
  }

  function getChainMembers(hit: EmailFeedHit | null | undefined): EmailThreadMember[] {
    if (!hit || !isEmailChain(hit)) return [];
    return hit.thread_messages ?? [];
  }

  function memberPreviewKey(
    sourceId: string,
    member: Pick<EmailThreadMember, 'uid' | 'uidvalidity'>,
  ): string {
    return `${sourceId}:${member.uidvalidity}:${member.uid}`;
  }

  function computeThreadStatus(members: EmailThreadMember[]): EmailImportStatus {
    if (members.some((m) => m.import_status === 'new')) return 'new';
    if (members.some((m) => m.import_status === 'imported')) return 'imported';
    if (members.length > 0 && members.every((m) => m.import_status === 'dismissed')) {
      return 'dismissed';
    }
    return 'archived';
  }

  function hitDocId(hit: { doc_id?: number | null; uid?: number }): number {
    return hit.doc_id ?? hit.uid ?? 0;
  }

  function hitKey(hit: {
    kind?: string | null;
    source_id: string;
    uidvalidity?: number;
    uid?: number;
    doc_id?: number | null;
  }): string {
    if (hit.kind === 'paperless') {
      return `paperless:${hit.source_id}:${hit.doc_id ?? hit.uid ?? 0}`;
    }
    return `${hit.source_id}:${hit.uidvalidity ?? 0}:${hit.uid ?? 0}`;
  }

  function formatThreadParticipants(hit: EmailFeedHit): string {
    const raw =
      hit.thread_participants && hit.thread_participants.length > 0
        ? hit.thread_participants
        : (hit.thread_messages ?? []).map((m) => extractSenderDisplay(m.from));
    const seen = new Set<string>();
    const names: string[] = [];
    for (const p of raw) {
      const clean = p.trim();
      if (!clean) continue;
      const lower = clean.toLowerCase();
      if (!seen.has(lower)) {
        seen.add(lower);
        names.push(clean);
      }
    }
    if (names.length === 0) return extractSenderDisplay(hit.from);
    if (names.length <= 3) return names.join(', ');
    return `${names.slice(0, 2).join(', ')}, +${names.length - 2}`;
  }

  function hitSenderLabel(hit: EmailFeedHit): string {
    if (isPaperlessHit(hit)) {
      return hit.correspondent?.trim() || 'Paperless';
    }
    if (isEmailChain(hit)) {
      return formatThreadParticipants(hit);
    }
    return extractSenderDisplay(hit.from);
  }

  function chainMatchCue(hit: EmailFeedHit): string | null {
    if (searchQuery.trim().length === 0 || !isEmailChain(hit)) return null;
    const members = hit.thread_messages ?? [];
    if (members.length < 2) return null;
    const matchedCount = members.filter((m) => m.matched).length;
    if (matchedCount === 0) return null;
    if (matchedCount === members.length) {
      return `Matched in all ${matchedCount} messages`;
    }
    return `Matched in ${matchedCount} of ${members.length} messages`;
  }

  function formatThreadMemberDate(iso: string | null): string {
    if (!iso) return 'Unknown';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    try {
      const datePart = new Intl.DateTimeFormat(undefined, {
        month: 'short',
        day: 'numeric',
      }).format(d);
      const timePart = new Intl.DateTimeFormat(undefined, {
        hour: 'numeric',
        minute: '2-digit',
      }).format(d);
      return `${datePart} \u00B7 ${timePart}`;
    } catch {
      return formatEmailDate(iso) ?? iso;
    }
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

  function showToast(next: FeedToast) {
    if (toastTimer !== null) {
      clearTimeout(toastTimer);
      toastTimer = null;
    }
    toast = next;
    toastTimer = setTimeout(() => {
      toast = null;
      toastTimer = null;
    }, 6500);
  }

  function dismissToast() {
    if (toastTimer !== null) {
      clearTimeout(toastTimer);
      toastTimer = null;
    }
    toast = null;
  }

  const hasPaperlessSource = $derived(
    sources.some((s) => getSourceKind(s) === 'paperless'),
  );
  const hasImapSource = $derived(
    sources.some((s) => getSourceKind(s) === 'imap'),
  );
  const hasMultipleKinds = $derived(hasPaperlessSource && hasImapSource);
  const feedHeadingLabel = $derived(hasPaperlessSource ? 'Feed' : 'Email Feed');

  const selectedSource = $derived(
    selectedSourceId
      ? sources.find((s) => s.id === selectedSourceId) ?? null
      : null,
  );

  const scopeButtonLabel = $derived.by(() => {
    if (selectedSource) return selectedSource.name;
    if (selectedKind === 'imap') return 'Email';
    if (selectedKind === 'paperless') return 'Paperless-ngx';
    return hasPaperlessSource ? 'All sources' : 'All mailboxes';
  });

  const filterPlaceholder = $derived.by(() => {
    if (selectedSource) return `Filter in ${selectedSource.name}...`;
    if (selectedKind === 'imap') return 'Filter in Email...';
    if (selectedKind === 'paperless') return 'Filter in Paperless-ngx...';
    return hasPaperlessSource ? 'Filter in all sources...' : 'Filter in all mailboxes...';
  });

  const selectedSourceFolders = $derived.by(() => {
    if (!selectedSource || getSourceKind(selectedSource) !== 'imap') return [];
    const seen = new Set<string>();
    const out: string[] = [];
    for (const f of selectedSource.folders ?? []) {
      const clean = f.trim();
      if (clean && !seen.has(clean)) {
        seen.add(clean);
        out.push(clean);
      }
    }
    if (!seen.has('INBOX')) out.unshift('INBOX');
    return out;
  });

  const showFolderOptions = $derived(
    selectedSource !== null &&
      getSourceKind(selectedSource) === 'imap' &&
      selectedSourceFolders.length > 1,
  );

  const defaultFolder = $derived(selectedSourceFolders[0] ?? 'INBOX');

  const scopeMenuOptions = $derived.by<DropdownOption[]>(() => {
    const opts: DropdownOption[] = [
      {
        value: 'all',
        label: hasPaperlessSource ? 'All sources' : 'All mailboxes',
        icon: hasPaperlessSource ? 'layers' : 'mail',
        checked: selectedSourceId === null && selectedKind === null,
      },
    ];
    if (hasMultipleKinds) {
      opts.push(
        {
          value: 'kind:imap',
          label: 'Email',
          icon: 'mail',
          group: 'By type',
          checked: selectedSourceId === null && selectedKind === 'imap',
        },
        {
          value: 'kind:paperless',
          label: 'Paperless-ngx',
          icon: 'file-text',
          group: 'By type',
          checked: selectedSourceId === null && selectedKind === 'paperless',
        },
      );
    }
    for (const src of sources) {
      const isPl = getSourceKind(src) === 'paperless';
      opts.push({
        value: `src:${src.id}`,
        label: src.name,
        icon: isPl ? 'file-text' : 'mail',
        group: hasMultipleKinds ? 'Connectors' : undefined,
        detail: !src.enabled
          ? 'Paused'
          : !isPl && src.sync_mode === 'auto'
            ? 'Auto-import'
            : undefined,
        checked: selectedSourceId === src.id,
      });
    }
    return opts;
  });

  function handleScopeSelect(val: string) {
    if (val === 'all') {
      selectedKind = null;
      if (selectedSourceId !== null) onSourceChange(null);
    } else if (val === 'kind:imap') {
      selectedKind = 'imap';
      if (selectedSourceId !== null) onSourceChange(null);
    } else if (val === 'kind:paperless') {
      selectedKind = 'paperless';
      if (selectedSourceId !== null) onSourceChange(null);
    } else if (val.startsWith('src:')) {
      selectedKind = null;
      onSourceChange(val.slice('src:'.length));
    }
  }

  const filterMenuOptions = $derived.by<DropdownOption[]>(() => {
    const opts: DropdownOption[] = [
      {
        value: 'action:keyword',
        label: 'Filter by keyword...',
        icon: 'filter',
        detail: '/',
      },
      {
        value: 'status:new',
        label: 'New',
        group: 'Status',
        checked: statusFilter === 'new',
      },
      {
        value: 'status:imported',
        label: 'Imported',
        group: 'Status',
        checked: statusFilter === 'imported',
      },
      {
        value: 'status:dismissed',
        label: 'Skipped',
        group: 'Status',
        checked: statusFilter === 'dismissed',
      },
      {
        value: 'status:all',
        label: 'All',
        group: 'Status',
        checked: statusFilter === 'all',
      },
    ];

    if (showFolderOptions) {
      for (const f of selectedSourceFolders) {
        opts.push({
          value: `folder:${f}`,
          label: f,
          group: 'Folder',
          checked: (selectedFolder || defaultFolder) === f,
        });
      }
    }

    opts.push({
      value: 'attach:toggle',
      label: 'Has attachments',
      group: 'Attachments',
      checked: hasAttachmentsOnly,
    });

    return opts;
  });

  const activeFilterCount = $derived(
    (statusFilter !== 'new' ? 1 : 0) +
      (hasAttachmentsOnly ? 1 : 0) +
      (showFolderOptions && selectedFolder && selectedFolder !== defaultFolder ? 1 : 0),
  );

  const showKeywordInput = $derived(
    keywordFilterOpen || searchQuery.trim().length > 0 || searchInputValue.length > 0,
  );

  const hasRemovableChips = $derived(
    statusFilter !== 'new' ||
      hasAttachmentsOnly ||
      (showFolderOptions && selectedFolder.length > 0 && selectedFolder !== defaultFolder),
  );

  const failedSources = $derived(sourceStatuses.filter((s) => !s.ok));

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

  const effectiveImportSpace = $derived(
    importSpace || linkTarget?.space || targetSpace || availableSpaces[0] || '',
  );

  const relationMenuOptions = $derived<DropdownOption[]>(
    RELATION_OPTIONS.map((opt) => ({
      ...opt,
      checked: opt.value === importLinkRelation,
    })),
  );

  const visibleMessages = $derived.by(() => {
    let list =
      statusFilter === 'all'
        ? allMessages
        : allMessages.filter((m) => m.import_status === statusFilter);
    if (hasAttachmentsOnly) {
      list = list.filter((m) => m.has_attachments);
    }
    return list;
  });

  const feedCounts = $derived.by(() => {
    let imported = 0;
    for (const m of allMessages) {
      if (m.import_status === 'imported') imported += 1;
    }
    return { imported };
  });

  const activeAutoSources = $derived.by(() => {
    if (selectedKind === 'paperless') return [];
    const pool = selectedSource ? [selectedSource] : sources;
    return pool.filter(
      (s) => s.enabled && getSourceKind(s) === 'imap' && s.sync_mode === 'auto',
    );
  });

  const activeAutoSourceNames = $derived(
    activeAutoSources.map((s) => s.name).join(', '),
  );

  const batchSelectableHits = $derived(
    visibleMessages.filter(
      (m) => m.import_status === 'new' || m.import_status === 'dismissed',
    ),
  );

  const batchSelectableKeySet = $derived(
    new Set(batchSelectableHits.map((m) => hitKey(m))),
  );

  const selectedBatchHits = $derived(
    batchSelectableHits.filter((m) => selectedBatchKeys.has(hitKey(m))),
  );

  const allBatchSelected = $derived(
    batchSelectableHits.length > 0 &&
      batchSelectableHits
        .slice(0, MAX_BATCH_SELECT)
        .every((m) => selectedBatchKeys.has(hitKey(m))),
  );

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

  const isSplitActive = $derived(
    isWideSplitViewport && splitPreviewEnabled && !selectMode && sources.length > 0,
  );

  const selectedHit = $derived(
    selectedKey
      ? allMessages.find((m) => hitKey(m) === selectedKey) ?? null
      : null,
  );

  const selectedVisibleIndex = $derived(
    selectedKey
      ? visibleMessages.findIndex((m) => hitKey(m) === selectedKey)
      : -1,
  );

  const activeStatus = $derived<EmailImportStatus>(
    selectedHit?.import_status ??
      paperlessPreview?.import_status ??
      preview?.import_status ??
      'new',
  );

  const activeExternalKey = $derived(
    selectedHit?.external_key ??
      paperlessPreview?.external_key ??
      preview?.external_key ??
      null,
  );

  const activeCanSkip = $derived.by(() => {
    if (!selectedHit) return false;
    if (isPaperlessHit(selectedHit)) return true;
    if (isEmailChain(selectedHit)) {
      const members = getChainMembers(selectedHit);
      if (members.some((m) => Boolean(m.external_key))) return true;
    }
    return Boolean(activeExternalKey);
  });

  const activeIsChain = $derived(isEmailChain(selectedHit));
  const activeChainMembers = $derived(getChainMembers(selectedHit));
  const activeChainCount = $derived(getChainCount(selectedHit));

  const activeExistingItemId = $derived(
    lastImportOutcome?.item_id ??
      selectedHit?.existing_item_id ??
      paperlessPreview?.existing_item_id ??
      preview?.existing_item_id ??
      null,
  );

  const activeExistingSpace = $derived(
    lastImportOutcome?.space ??
      selectedHit?.existing_space ??
      paperlessPreview?.existing_space ??
      preview?.existing_space ??
      null,
  );

  const paperlessFormattedDate = $derived(
    paperlessPreview ? formatEmailDate(paperlessPreview.created) : null,
  );

  const previewParsed = $derived(
    preview ? parseMarkdown(preview.body) : { blocks: [], headings: [] },
  );
  const previewSections = $derived(groupBlocksIntoSections(previewParsed.blocks));
  const previewFormattedDate = $derived(
    preview ? formatEmailDate(preview.date) : null,
  );
  const hasEnvelopeDetails = $derived(
    Boolean(
      preview &&
        (preview.reply_to || preview.message_id || preview.folder || preview.source_name),
    ),
  );
  const selectedAttachmentCount = $derived(selectedAttachmentIndices.size);

  // Cleanup timers on unmount
  $effect(() => {
    return () => {
      if (previewSlowTimer !== null) clearTimeout(previewSlowTimer);
      if (docSearchTimer !== null) clearTimeout(docSearchTimer);
      if (toastTimer !== null) clearTimeout(toastTimer);
      previewCache.clear();
      paperlessPreviewCache.clear();
    };
  });

  // Initialize default import space once available
  $effect(() => {
    if (!userPickedSpace && !importSpace) {
      const fallback = linkTarget?.space || targetSpace || availableSpaces[0] || '';
      if (fallback) importSpace = fallback;
    }
  });

  // Sync keyword input with external URL query
  $effect(() => {
    searchInputValue = searchQuery;
    if (
      lastSearchQueryProp &&
      !searchQuery &&
      (typeof document === 'undefined' || document.activeElement !== searchInputEl)
    ) {
      keywordFilterOpen = false;
    }
    lastSearchQueryProp = searchQuery;
  });

  // Track >= 1200px wide-desktop split viewport
  $effect(() => {
    if (typeof window === 'undefined') return;
    const mq = window.matchMedia('(min-width: 1200px)');
    isWideSplitViewport = mq.matches;
    const onChange = (e: MediaQueryListEvent) => {
      isWideSplitViewport = e.matches;
    };
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  });

  // Auto-select first visible email when adaptive wide-desktop split preview is active
  $effect(() => {
    if (!isSplitActive || !feedLoadedOnce) return;
    if (visibleMessages.length === 0) {
      if (selectedKey !== null) {
        clearPreviewSelection();
      }
      return;
    }
    const inVisible =
      selectedKey !== null &&
      visibleMessages.some((m) => hitKey(m) === selectedKey);
    const firstVisible = visibleMessages[0];
    if (!inVisible && firstVisible) {
      void selectFeedHit(firstVisible);
    }
  });

  // Handle `/` shortcut focus trigger from App.svelte
  $effect(() => {
    if (focusKeywordNonce > lastFocusKeywordNonce) {
      lastFocusKeywordNonce = focusKeywordNonce;
      if (!isSplitActive && selectedKey !== null) {
        clearPreviewSelection();
      }
      openKeywordFilter();
    }
  });

  // Reset kind filter when user picks a specific source from sidebar
  $effect(() => {
    if (selectedSourceId !== null && selectedKind !== null) {
      selectedKind = null;
    }
  });

  // Sync folder default whenever selectedSource changes
  $effect(() => {
    if (selectedSource) {
      const folders = selectedSourceFolders;
      if (!selectedFolder || !folders.includes(selectedFolder)) {
        selectedFolder = folders[0] ?? 'INBOX';
      }
    } else {
      selectedFolder = '';
    }
  });

  // Keep batch selection pruned to valid visible rows
  $effect(() => {
    const valid = batchSelectableKeySet;
    let changed = false;
    const next = new Set<string>();
    for (const k of selectedBatchKeys) {
      if (valid.has(k)) next.add(k);
      else changed = true;
    }
    if (changed) selectedBatchKeys = next;
  });

  // Auto-open customize panel when linkTarget is provided
  $effect(() => {
    if (linkTarget) {
      chosenLinkTarget = linkTarget;
      customizeOpen = true;
      if (!userPickedSpace && linkTarget.space) {
        importSpace = linkTarget.space;
      }
    }
  });

  // Close custom destination popover on outside click / Escape
  $effect(() => {
    if (!openDestMenu) return;
    const onPointerDown = (event: MouseEvent) => {
      if (
        event.target instanceof Element &&
        event.target.closest('[data-dest-menu-wrap]')
      ) {
        return;
      }
      openDestMenu = null;
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        event.stopPropagation();
        openDestMenu = null;
      }
    };
    window.addEventListener('mousedown', onPointerDown);
    window.addEventListener('keydown', onKeyDown, true);
    return () => {
      window.removeEventListener('mousedown', onPointerDown);
      window.removeEventListener('keydown', onKeyDown, true);
    };
  });

  function initAttachmentSelection(data: GetEmailOutcome | null) {
    const next = new Set<number>();
    if (data) {
      data.attachments.forEach((att, idx) => {
        if (att.importable && !att.is_inline) {
          next.add(idx);
        }
      });
    }
    selectedAttachmentIndices = next;
  }

  function toggleAttachmentIndex(idx: number) {
    if (!preview) return;
    const att = preview.attachments[idx];
    if (!att || !att.importable) return;
    const next = new Set(selectedAttachmentIndices);
    if (next.has(idx)) next.delete(idx);
    else next.add(idx);
    selectedAttachmentIndices = next;
  }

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
        const count = nextBySource[s.source_id];
        if (s.ok && count !== undefined) {
          totalNew += count;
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

  function cachePreview(key: string, data: GetEmailOutcome) {
    if (previewCache.has(key)) previewCache.delete(key);
    previewCache.set(key, data);
    if (previewCache.size > MAX_PREVIEW_CACHE) {
      const oldest = previewCache.keys().next().value;
      if (oldest !== undefined) previewCache.delete(oldest);
    }
  }

  function cachePaperlessPreview(key: string, data: PaperlessPreviewOutcome) {
    if (paperlessPreviewCache.has(key)) paperlessPreviewCache.delete(key);
    paperlessPreviewCache.set(key, data);
    if (paperlessPreviewCache.size > MAX_PREVIEW_CACHE) {
      const oldest = paperlessPreviewCache.keys().next().value;
      if (oldest !== undefined) paperlessPreviewCache.delete(oldest);
    }
  }

  function resetCustomizeDefaults(
    data: GetEmailOutcome | null,
    hit: EmailFeedHit | null,
    plData: PaperlessPreviewOutcome | null = null,
  ) {
    if (!userPickedSpace) {
      importSpace = linkTarget?.space || targetSpace || availableSpaces[0] || '';
    }
    importTitle = plData?.title ?? data?.subject ?? hit?.subject ?? '';
    importTags = '';
    chosenLinkTarget = linkTarget;
    importLinkRelation = 'evidence_for';
    importLinkNote = '';
    docSearchQuery = '';
    docSearchResults = [];
    customizeOpen = linkTarget !== null;
    initAttachmentSelection(data);
    if (plData) {
      const src = sources.find((s) => s.id === plData.source_id);
      paperlessSavePdf = Boolean(plData.default_save_pdf ?? src?.save_pdf ?? false);
    }
  }

  async function fetchFeed(options: { refresh?: boolean; append?: boolean } = {}) {
    if (sources.length === 0) return;
    const seq = ++feedFetchSeq;
    if (options.append) {
      feedLoadingMore = true;
    } else if (options.refresh) {
      feedRefreshing = true;
      previewCache.clear();
      paperlessPreviewCache.clear();
    } else {
      feedLoading = true;
    }
    feedError = null;

    try {
      const body: Record<string, unknown> = { limit: 30 };
      if (selectedSourceId) {
        body.source_id = selectedSourceId;
        if (selectedFolder) body.folder = selectedFolder;
      } else if (selectedKind) {
        body.kind = selectedKind;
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
        const plCached = paperlessPreviewCache.get(k);
        if (plCached) {
          paperlessPreviewCache.set(k, {
            ...plCached,
            import_status: m.import_status,
            existing_item_id: m.existing_item_id,
            existing_space: m.existing_space,
          });
        }
      }

      if (!options.append && selectedKey !== null) {
        const stillExists = allMessages.some((m) => hitKey(m) === selectedKey);
        if (!stillExists) {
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
    paperlessPreview = null;
    previewLoading = false;
    previewSwitching = false;
    previewError = null;
    expandedThreadKeys = new Set();
    threadPreviews = {};
    threadLoadingKeys = new Set();
    threadErrors = {};
    importingMemberKey = null;
    actionError = null;
    lastImportOutcome = null;
    customizeOpen = false;
    openDestMenu = null;
  }

  async function loadThreadMemberPreview(
    sourceId: string,
    member: EmailThreadMember,
    expectedSeq: number,
  ) {
    const mKey = memberPreviewKey(sourceId, member);
    const cached = previewCache.get(mKey);
    if (cached) {
      const merged: GetEmailOutcome = {
        ...cached,
        import_status: member.import_status,
        existing_item_id: member.existing_item_id,
        existing_space: member.existing_space,
      };
      threadPreviews = { ...threadPreviews, [mKey]: merged };
      return;
    }

    if (threadLoadingKeys.has(mKey)) return;
    const nextLoading = new Set(threadLoadingKeys);
    nextLoading.add(mKey);
    threadLoadingKeys = nextLoading;

    if (threadErrors[mKey]) {
      const nextErrs = { ...threadErrors };
      delete nextErrs[mKey];
      threadErrors = nextErrs;
    }

    try {
      const res = await request<GetEmailOutcome>(
        `/api/sources/${encodeURIComponent(sourceId)}/emails/preview`,
        {
          method: 'POST',
          body: {
            folder: member.folder,
            uid: member.uid,
            uidvalidity: member.uidvalidity,
            max_body_chars: 20000,
          },
        },
      );
      if (expectedSeq !== previewSeq) return;
      cachePreview(mKey, res);
      threadPreviews = { ...threadPreviews, [mKey]: res };
    } catch (err) {
      if (expectedSeq !== previewSeq) return;
      threadErrors = {
        ...threadErrors,
        [mKey]: err instanceof Error ? err.message : 'Failed to load message preview.',
      };
    } finally {
      if (expectedSeq === previewSeq) {
        const cleaned = new Set(threadLoadingKeys);
        cleaned.delete(mKey);
        threadLoadingKeys = cleaned;
      }
    }
  }

  function toggleThreadMember(hit: EmailFeedHit, member: EmailThreadMember) {
    const mKey = memberPreviewKey(hit.source_id, member);
    const next = new Set(expandedThreadKeys);
    if (next.has(mKey)) {
      next.delete(mKey);
      expandedThreadKeys = next;
    } else {
      next.add(mKey);
      expandedThreadKeys = next;
      if (!threadPreviews[mKey]) {
        void loadThreadMemberPreview(hit.source_id, member, previewSeq);
      }
    }
  }

  async function selectFeedHit(hit: EmailFeedHit) {
    const key = hitKey(hit);
    const seq = ++previewSeq;
    selectedKey = key;
    previewError = null;
    actionError = null;
    lastImportOutcome = null;
    openDestMenu = null;
    importingMemberKey = null;
    if (previewSlowTimer !== null) {
      clearTimeout(previewSlowTimer);
      previewSlowTimer = null;
    }
    previewSwitching = false;

    if (isPaperlessHit(hit)) {
      preview = null;
      expandedThreadKeys = new Set();
      threadPreviews = {};
      threadLoadingKeys = new Set();
      threadErrors = {};
      const plCached = paperlessPreviewCache.get(key);
      if (plCached) {
        const merged: PaperlessPreviewOutcome = {
          ...plCached,
          import_status: hit.import_status,
          existing_item_id: hit.existing_item_id,
          existing_space: hit.existing_space,
        };
        paperlessPreview = merged;
        previewLoading = false;
        resetCustomizeDefaults(null, hit, merged);
        if (isSplitActive) {
          splitPreviewScrollEl?.scrollTo({ top: 0 });
        } else {
          window.scrollTo({ top: 0 });
        }
        return;
      }

      previewLoading = true;
      previewSlowTimer = setTimeout(() => {
        if (seq === previewSeq) previewSwitching = true;
      }, 120);

      try {
        const res = await request<PaperlessPreviewOutcome>(
          `/api/sources/${encodeURIComponent(hit.source_id)}/paperless/preview`,
          {
            method: 'POST',
            body: {
              doc_id: hitDocId(hit),
              max_body_chars: 20000,
            },
          },
        );
        if (seq !== previewSeq) return;
        cachePaperlessPreview(key, res);
        paperlessPreview = res;
        resetCustomizeDefaults(null, hit, res);
        if (isSplitActive) {
          splitPreviewScrollEl?.scrollTo({ top: 0 });
        } else {
          window.scrollTo({ top: 0 });
        }
      } catch (err) {
        if (seq !== previewSeq) return;
        previewError =
          err instanceof Error ? err.message : 'Failed to load Paperless document preview.';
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
      return;
    }

    paperlessPreview = null;

    if (isEmailChain(hit) && (hit.thread_messages?.length ?? 0) >= 2) {
      const members = hit.thread_messages ?? [];
      preview = null;
      previewLoading = false;
      threadLoadingKeys = new Set();
      threadErrors = {};

      const initialExpanded = new Set<string>();
      const latest = members[members.length - 1];
      if (latest) {
        initialExpanded.add(memberPreviewKey(hit.source_id, latest));
      }
      if (searchQuery.trim().length > 0) {
        for (const m of members) {
          if (m.matched) {
            initialExpanded.add(memberPreviewKey(hit.source_id, m));
          }
        }
      }
      expandedThreadKeys = initialExpanded;

      const seeded: Record<string, GetEmailOutcome> = {};
      for (const m of members) {
        const mKey = memberPreviewKey(hit.source_id, m);
        const cached = previewCache.get(mKey);
        if (cached) {
          seeded[mKey] = {
            ...cached,
            import_status: m.import_status,
            existing_item_id: m.existing_item_id,
            existing_space: m.existing_space,
          };
        }
      }
      threadPreviews = seeded;
      resetCustomizeDefaults(null, hit, null);

      if (isSplitActive) {
        splitPreviewScrollEl?.scrollTo({ top: 0 });
      } else {
        window.scrollTo({ top: 0 });
      }

      for (const m of members) {
        const mKey = memberPreviewKey(hit.source_id, m);
        if (initialExpanded.has(mKey) && !seeded[mKey]) {
          void loadThreadMemberPreview(hit.source_id, m, seq);
        }
      }
      return;
    }

    expandedThreadKeys = new Set();
    threadPreviews = {};
    threadLoadingKeys = new Set();
    threadErrors = {};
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
      if (isSplitActive) {
        splitPreviewScrollEl?.scrollTo({ top: 0 });
      } else {
        window.scrollTo({ top: 0 });
      }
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
      if (isSplitActive) {
        splitPreviewScrollEl?.scrollTo({ top: 0 });
      } else {
        window.scrollTo({ top: 0 });
      }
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
    const key = `${selectedSourceId ?? 'all'}:${selectedKind ?? 'all'}:${selectedFolder}:${searchQuery.trim()}:${sources.length}`;
    if (sources.length > 0 && key !== lastFetchParamsKey) {
      lastFetchParamsKey = key;
      void fetchFeed({ refresh: false, append: false });
    }
  });

  function updateHitStatus(
    key: string,
    status: EmailImportStatus,
    existingId: string | null = null,
    existingSpace: string | null = null,
    updateAllThreadMembers = false,
  ) {
    const prevHit = allMessages.find((m) => hitKey(m) === key) ?? null;
    allMessages = allMessages.map((m) => {
      if (hitKey(m) !== key) return m;
      const nextMembers =
        updateAllThreadMembers && m.thread_messages && m.thread_messages.length > 0
          ? m.thread_messages.map((tm) => ({
              ...tm,
              import_status: status,
              existing_item_id: existingId ?? tm.existing_item_id,
              existing_space: existingSpace ?? tm.existing_space,
            }))
          : m.thread_messages;
      return {
        ...m,
        import_status: status,
        existing_item_id: existingId ?? m.existing_item_id,
        existing_space: existingSpace ?? m.existing_space,
        thread_messages: nextMembers,
      };
    });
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
    if (updateAllThreadMembers && prevHit?.thread_messages) {
      const nextThreadPreviews = { ...threadPreviews };
      let changedPreviews = false;
      for (const tm of prevHit.thread_messages) {
        const mKey = memberPreviewKey(prevHit.source_id, tm);
        const mCached = previewCache.get(mKey);
        if (mCached) {
          previewCache.set(mKey, {
            ...mCached,
            import_status: status,
            existing_item_id: existingId ?? mCached.existing_item_id,
            existing_space: existingSpace ?? mCached.existing_space,
          });
        }
        if (nextThreadPreviews[mKey]) {
          nextThreadPreviews[mKey] = {
            ...nextThreadPreviews[mKey],
            import_status: status,
            existing_item_id: existingId ?? nextThreadPreviews[mKey].existing_item_id,
            existing_space: existingSpace ?? nextThreadPreviews[mKey].existing_space,
          };
          changedPreviews = true;
        }
      }
      if (changedPreviews) threadPreviews = nextThreadPreviews;
    }
    const plCached = paperlessPreviewCache.get(key);
    if (plCached) {
      paperlessPreviewCache.set(key, {
        ...plCached,
        import_status: status,
        existing_item_id: existingId ?? plCached.existing_item_id,
        existing_space: existingSpace ?? plCached.existing_space,
      });
    }
    if (paperlessPreview && hitKey({ kind: 'paperless', source_id: paperlessPreview.source_id, doc_id: paperlessPreview.doc_id }) === key) {
      paperlessPreview = {
        ...paperlessPreview,
        import_status: status,
        existing_item_id: existingId ?? paperlessPreview.existing_item_id,
        existing_space: existingSpace ?? paperlessPreview.existing_space,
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

  function updateThreadMembersStatus(
    leadKey: string,
    updates: Map<
      string,
      {
        status: EmailImportStatus;
        existingId?: string | null;
        existingSpace?: string | null;
      }
    >,
  ) {
    const prevHit = allMessages.find((m) => hitKey(m) === leadKey) ?? null;
    if (!prevHit || !prevHit.thread_messages || prevHit.thread_messages.length === 0) {
      return;
    }

    const nextMembers = prevHit.thread_messages.map((tm) => {
      const mKey = memberPreviewKey(prevHit.source_id, tm);
      const upd = updates.get(mKey);
      if (!upd) return tm;
      return {
        ...tm,
        import_status: upd.status,
        existing_item_id: upd.existingId ?? tm.existing_item_id,
        existing_space: upd.existingSpace ?? tm.existing_space,
      };
    });
    const nextLeadStatus = computeThreadStatus(nextMembers);
    const importedMember = nextMembers.find((tm) => tm.existing_item_id);

    allMessages = allMessages.map((m) =>
      hitKey(m) === leadKey
        ? {
            ...m,
            import_status: nextLeadStatus,
            existing_item_id: importedMember?.existing_item_id ?? m.existing_item_id,
            existing_space: importedMember?.existing_space ?? m.existing_space,
            thread_messages: nextMembers,
          }
        : m,
    );

    const nextThreadPreviews = { ...threadPreviews };
    let changedPreviews = false;
    for (const [mKey, upd] of updates.entries()) {
      const mCached = previewCache.get(mKey);
      if (mCached) {
        previewCache.set(mKey, {
          ...mCached,
          import_status: upd.status,
          existing_item_id: upd.existingId ?? mCached.existing_item_id,
          existing_space: upd.existingSpace ?? mCached.existing_space,
        });
      }
      if (nextThreadPreviews[mKey]) {
        nextThreadPreviews[mKey] = {
          ...nextThreadPreviews[mKey],
          import_status: upd.status,
          existing_item_id: upd.existingId ?? nextThreadPreviews[mKey].existing_item_id,
          existing_space: upd.existingSpace ?? nextThreadPreviews[mKey].existing_space,
        };
        changedPreviews = true;
      }
    }
    if (changedPreviews) threadPreviews = nextThreadPreviews;

    if (prevHit.import_status !== nextLeadStatus) {
      const delta =
        prevHit.import_status === 'new' && nextLeadStatus !== 'new'
          ? -1
          : prevHit.import_status !== 'new' && nextLeadStatus === 'new'
            ? 1
            : 0;
      if (delta !== 0) {
        emitStatsDelta(prevHit.source_id, delta);
      }
    }
  }

  function findNextAfterTriage(currentKey: string): EmailFeedHit | null {
    const idx = visibleMessages.findIndex((m) => hitKey(m) === currentKey);
    if (idx < 0) return null;
    return visibleMessages[idx + 1] ?? visibleMessages[idx - 1] ?? null;
  }

  function selectDestinationSpace(space: string) {
    importSpace = space;
    userPickedSpace = true;
    openDestMenu = null;
  }

  async function importHit(
    hit: EmailFeedHit,
    options: { useCustomFields: boolean; usePreviewAttachments: boolean; advanceInReader: boolean },
  ): Promise<ImportEmailThreadOutcome> {
    const key = hitKey(hit);
    const effectiveLink = options.useCustomFields ? chosenLinkTarget : linkTarget;
    const nextCandidate = options.advanceInReader ? findNextAfterTriage(key) : null;
    const targetSp = effectiveImportSpace.trim();
    const isChain = isEmailChain(hit) && (hit.thread_messages?.length ?? 0) >= 2;
    let res: ImportEmailThreadOutcome;

    if (isPaperlessHit(hit)) {
      const rawReason = effectiveLink
        ? `Paperless import linked to ${effectiveLink.title}`
        : 'Selective Paperless import via web console';
      const body: Record<string, unknown> = {
        doc_id: hitDocId(hit),
        reason: rawReason.slice(0, 200),
      };
      if (options.usePreviewAttachments && paperlessPreview && paperlessPreview.doc_id === hitDocId(hit)) {
        body.save_pdf = paperlessSavePdf;
      }
      if (targetSp) body.space = targetSp;
      if (options.useCustomFields) {
        const customTitle = importTitle.trim();
        const baseTitle = (paperlessPreview?.title ?? hit.subject).trim();
        if (customTitle && customTitle !== baseTitle) {
          body.title = customTitle;
        }
        const parsedTags = parseCsvList(importTags, true);
        if (parsedTags.length > 0) body.tags = parsedTags;
      }
      if (effectiveLink) {
        body.link_to_id = effectiveLink.id;
        body.link_relation = options.useCustomFields ? importLinkRelation : 'evidence_for';
        if (options.useCustomFields) {
          const note = importLinkNote.trim();
          if (note) body.link_note = note;
        }
      }
      res = await request<ImportEmailOutcome>(
        `/api/sources/${encodeURIComponent(hit.source_id)}/paperless/import`,
        { method: 'POST', body },
      );
    } else if (isChain) {
      const members = (hit.thread_messages ?? []).slice(0, 25);
      const rawReason = effectiveLink
        ? `Email chain import linked to ${effectiveLink.title}`
        : 'Email chain import via web console';
      const body: Record<string, unknown> = {
        messages: members.map((m) => ({
          folder: m.folder,
          uid: m.uid,
          uidvalidity: m.uidvalidity,
        })),
        save_attachments: true,
        reason: rawReason.slice(0, 200),
      };
      if (targetSp) body.space = targetSp;
      if (options.useCustomFields) {
        const customTitle = importTitle.trim();
        const baseSubject = (hit.subject ?? '').trim();
        if (customTitle && customTitle !== baseSubject) {
          body.title = customTitle;
        }
        const parsedTags = parseCsvList(importTags, true);
        if (parsedTags.length > 0) body.tags = parsedTags;
      }
      if (effectiveLink) {
        body.link_to_id = effectiveLink.id;
        body.link_relation = options.useCustomFields ? importLinkRelation : 'evidence_for';
        if (options.useCustomFields) {
          const note = importLinkNote.trim();
          if (note) body.link_note = note;
        }
      }
      res = await request<ImportEmailThreadOutcome>(
        `/api/sources/${encodeURIComponent(hit.source_id)}/emails/import-thread`,
        { method: 'POST', body },
      );
    } else {
      const rawReason = effectiveLink
        ? `Selective email import linked to ${effectiveLink.title}`
        : 'Selective email import via web console';
      const body: Record<string, unknown> = {
        folder: hit.folder,
        uid: hit.uid,
        uidvalidity: hit.uidvalidity,
        reason: rawReason.slice(0, 200),
      };

      if (options.usePreviewAttachments && preview && hitKey(preview) === key) {
        const indices = Array.from(selectedAttachmentIndices).sort((a, b) => a - b);
        body.attachment_indices = indices;
        body.save_attachments = indices.length > 0;
      } else {
        body.save_attachments = true;
      }

      if (targetSp) body.space = targetSp;

      if (options.useCustomFields) {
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
        body.link_relation = options.useCustomFields ? importLinkRelation : 'evidence_for';
        if (options.useCustomFields) {
          const note = importLinkNote.trim();
          if (note) body.link_note = note;
        }
      }

      res = await request<ImportEmailOutcome>(
        `/api/sources/${encodeURIComponent(hit.source_id)}/emails/import`,
        { method: 'POST', body },
      );
    }

    const nextStatus: EmailImportStatus =
      res.outcome === 'archived_skip' ? 'archived' : 'imported';
    updateHitStatus(key, nextStatus, res.item_id, res.space, isChain);
    onImported(res, effectiveLink);

    if (options.advanceInReader) {
      lastImportOutcome = res;
      customizeOpen = false;
      if (statusFilter === 'new') {
        if (nextCandidate && hitKey(nextCandidate) !== key) {
          void selectFeedHit(nextCandidate);
        } else {
          clearPreviewSelection();
        }
      }
    }

    return res;
  }

  async function executeImportSingleMember(hit: EmailFeedHit, member: EmailThreadMember) {
    const mKey = memberPreviewKey(hit.source_id, member);
    if (mutating !== null || importingMemberKey !== null) return;
    importingMemberKey = mKey;
    actionError = null;
    try {
      const targetSp = effectiveImportSpace.trim();
      const body: Record<string, unknown> = {
        folder: member.folder,
        uid: member.uid,
        uidvalidity: member.uidvalidity,
        save_attachments: true,
        reason: 'Single message import from email chain via web console',
      };
      if (targetSp) body.space = targetSp;
      const res = await request<ImportEmailOutcome>(
        `/api/sources/${encodeURIComponent(hit.source_id)}/emails/import`,
        { method: 'POST', body },
      );
      const nextStatus: EmailImportStatus =
        res.outcome === 'archived_skip' ? 'archived' : 'imported';
      const upd = new Map<
        string,
        { status: EmailImportStatus; existingId?: string | null; existingSpace?: string | null }
      >();
      upd.set(mKey, { status: nextStatus, existingId: res.item_id, existingSpace: res.space });
      updateThreadMembersStatus(hitKey(hit), upd);
      onImported(res, null);
      showToast({
        text:
          res.outcome === 'created'
            ? `Imported message into ${res.space}`
            : res.outcome === 'existing'
              ? `Message already in ${res.space}`
              : `Message previously archived in ${res.space}`,
        openItemId: res.item_id,
      });
    } catch (err) {
      actionError =
        err instanceof Error ? err.message : 'Failed to import message.';
    } finally {
      importingMemberKey = null;
    }
  }

  async function executeReaderImport(useCustomFields: boolean) {
    const hit = selectedHit;
    if (!hit || mutating !== null) return;
    const isChain = isEmailChain(hit);
    const chainCount = getChainCount(hit);
    mutating = 'import';
    actionError = null;
    openDestMenu = null;
    try {
      const res = await importHit(hit, {
        useCustomFields,
        usePreviewAttachments: true,
        advanceInReader: true,
      });
      const count = res.messages_imported ?? chainCount;
      const label =
        res.outcome === 'created'
          ? isChain
            ? `Imported chain (${count} messages) into ${res.space}`
            : `Imported into ${res.space}`
          : res.outcome === 'existing'
            ? `Already in ${res.space}`
            : `Previously archived in ${res.space}`;
      showToast({ text: label, openItemId: res.item_id });
    } catch (err) {
      actionError =
        err instanceof Error ? err.message : 'Failed to import message.';
    } finally {
      mutating = null;
    }
  }

  async function executeQuickRowImport(hit: EmailFeedHit) {
    const key = hitKey(hit);
    if (rowBusyKey !== null || batchBusy !== null) return;
    const isChain = isEmailChain(hit);
    const chainCount = getChainCount(hit);
    rowBusyKey = key;
    feedError = null;
    try {
      const res = await importHit(hit, {
        useCustomFields: false,
        usePreviewAttachments: false,
        advanceInReader: false,
      });
      const count = res.messages_imported ?? chainCount;
      showToast({
        text: isChain
          ? `Imported chain (${count} messages) into ${res.space}`
          : `Imported into ${res.space}`,
        openItemId: res.item_id,
      });
    } catch (err) {
      feedError =
        err instanceof Error ? err.message : 'Failed to import message.';
    } finally {
      rowBusyKey = null;
    }
  }

  async function dismissHitEntries(hit: EmailFeedHit): Promise<FeedUndoEntry[]> {
    const key = hitKey(hit);
    if (isPaperlessHit(hit)) {
      const docId = hitDocId(hit);
      const res = await request<EmailDismissResponse>(
        `/api/sources/${encodeURIComponent(hit.source_id)}/paperless/dismiss`,
        { method: 'POST', body: { doc_id: docId } },
      );
      updateHitStatus(key, res.import_status ?? 'dismissed');
      return [{ kind: 'paperless', key, source_id: hit.source_id, doc_id: docId }];
    }

    if (isEmailChain(hit) && (hit.thread_messages?.length ?? 0) >= 2) {
      const members = hit.thread_messages ?? [];
      const toDismiss = members.filter(
        (m) => m.import_status === 'new' && Boolean(m.external_key),
      );
      if (toDismiss.length > 0) {
        const entries: FeedUndoEntry[] = [];
        const updates = new Map<
          string,
          { status: EmailImportStatus; existingId?: string | null; existingSpace?: string | null }
        >();
        for (const m of toDismiss) {
          if (!m.external_key) continue;
          const res = await request<EmailDismissResponse>(
            `/api/sources/${encodeURIComponent(hit.source_id)}/emails/dismiss`,
            { method: 'POST', body: { external_key: m.external_key } },
          );
          const mKey = memberPreviewKey(hit.source_id, m);
          updates.set(mKey, { status: res.import_status ?? 'dismissed' });
          entries.push({
            kind: 'imap',
            key,
            member_key: mKey,
            source_id: hit.source_id,
            external_key: m.external_key,
          });
        }
        if (updates.size > 0) {
          updateThreadMembersStatus(key, updates);
        }
        return entries;
      }
    }

    const extKey =
      hit.external_key ?? (preview && hitKey(preview) === key ? preview.external_key : null);
    if (!extKey) return [];
    const res = await request<EmailDismissResponse>(
      `/api/sources/${encodeURIComponent(hit.source_id)}/emails/dismiss`,
      { method: 'POST', body: { external_key: extKey } },
    );
    updateHitStatus(key, res.import_status ?? 'dismissed');
    return [{ kind: 'imap', key, source_id: hit.source_id, external_key: extKey }];
  }

  async function executeSkipHit(hit: EmailFeedHit, advanceInReader: boolean) {
    const key = hitKey(hit);
    const nextCandidate = advanceInReader ? findNextAfterTriage(key) : null;
    const isChain = isEmailChain(hit);
    const undoEntries = await dismissHitEntries(hit);
    if (undoEntries.length === 0) return;

    if (advanceInReader) {
      lastImportOutcome = null;
      customizeOpen = false;
      if (statusFilter === 'new') {
        if (nextCandidate && hitKey(nextCandidate) !== key) {
          void selectFeedHit(nextCandidate);
        } else {
          clearPreviewSelection();
        }
      }
    }

    const toastText = isPaperlessHit(hit)
      ? 'Skipped document'
      : isChain
        ? `Skipped chain (${undoEntries.length} ${undoEntries.length === 1 ? 'message' : 'messages'})`
        : 'Skipped message';
    showToast({
      text: toastText,
      undoItems: undoEntries,
    });
  }

  async function executeReaderSkip() {
    const hit = selectedHit;
    if (!hit || mutating !== null) return;
    mutating = 'skip';
    actionError = null;
    openDestMenu = null;
    try {
      await executeSkipHit(hit, true);
    } catch (err) {
      actionError =
        err instanceof Error ? err.message : 'Failed to skip message.';
    } finally {
      mutating = null;
    }
  }

  async function executeQuickRowSkip(hit: EmailFeedHit) {
    const key = hitKey(hit);
    if (rowBusyKey !== null || batchBusy !== null) return;
    rowBusyKey = key;
    feedError = null;
    try {
      await executeSkipHit(hit, false);
    } catch (err) {
      feedError =
        err instanceof Error ? err.message : 'Failed to skip message.';
    } finally {
      rowBusyKey = null;
    }
  }

  async function executeReaderRestore() {
    const hit = selectedHit;
    if (!hit || mutating !== null) return;
    const isChain = isEmailChain(hit) && (hit.thread_messages?.length ?? 0) >= 2;
    if (!isPaperlessHit(hit) && !isChain && !activeExternalKey) return;
    const key = hitKey(hit);
    const nextCandidate = findNextAfterTriage(key);
    mutating = 'restore';
    actionError = null;
    try {
      if (isPaperlessHit(hit)) {
        const res = await request<EmailDismissResponse>(
          `/api/sources/${encodeURIComponent(hit.source_id)}/paperless/undismiss`,
          { method: 'POST', body: { doc_id: hitDocId(hit) } },
        );
        updateHitStatus(key, res.import_status ?? 'new');
      } else if (isChain) {
        const members = (hit.thread_messages ?? []).filter(
          (m) => m.import_status === 'dismissed' && Boolean(m.external_key),
        );
        const updates = new Map<
          string,
          { status: EmailImportStatus; existingId?: string | null; existingSpace?: string | null }
        >();
        for (const m of members) {
          if (!m.external_key) continue;
          const res = await request<EmailDismissResponse>(
            `/api/sources/${encodeURIComponent(hit.source_id)}/emails/undismiss`,
            { method: 'POST', body: { external_key: m.external_key } },
          );
          updates.set(memberPreviewKey(hit.source_id, m), {
            status: res.import_status ?? 'new',
          });
        }
        if (updates.size > 0) {
          updateThreadMembersStatus(key, updates);
        } else if (activeExternalKey) {
          const res = await request<EmailDismissResponse>(
            `/api/sources/${encodeURIComponent(hit.source_id)}/emails/undismiss`,
            { method: 'POST', body: { external_key: activeExternalKey } },
          );
          updateHitStatus(key, res.import_status ?? 'new');
        }
      } else {
        const res = await request<EmailDismissResponse>(
          `/api/sources/${encodeURIComponent(hit.source_id)}/emails/undismiss`,
          { method: 'POST', body: { external_key: activeExternalKey } },
        );
        updateHitStatus(key, res.import_status ?? 'new');
      }
      lastImportOutcome = null;
      if (statusFilter === 'dismissed') {
        if (nextCandidate && hitKey(nextCandidate) !== key) {
          void selectFeedHit(nextCandidate);
        } else {
          clearPreviewSelection();
        }
      }
      showToast({ text: isChain ? 'Restored chain to New' : 'Restored to New' });
    } catch (err) {
      actionError =
        err instanceof Error ? err.message : 'Failed to restore item.';
    } finally {
      mutating = null;
    }
  }

  async function handleToastUndo() {
    if (!toast?.undoItems || toastUndoing) return;
    const itemsToRestore = [...toast.undoItems];
    toastUndoing = true;
    try {
      const chainUpdatesByLead = new Map<
        string,
        Map<
          string,
          { status: EmailImportStatus; existingId?: string | null; existingSpace?: string | null }
        >
      >();
      for (const entry of itemsToRestore) {
        const res =
          entry.kind === 'paperless'
            ? await request<EmailDismissResponse>(
                `/api/sources/${encodeURIComponent(entry.source_id)}/paperless/undismiss`,
                { method: 'POST', body: { doc_id: entry.doc_id } },
              )
            : await request<EmailDismissResponse>(
                `/api/sources/${encodeURIComponent(entry.source_id)}/emails/undismiss`,
                { method: 'POST', body: { external_key: entry.external_key } },
              );
        const restoredStatus = res.import_status ?? 'new';
        if (entry.member_key) {
          let map = chainUpdatesByLead.get(entry.key);
          if (!map) {
            map = new Map();
            chainUpdatesByLead.set(entry.key, map);
          }
          map.set(entry.member_key, { status: restoredStatus });
        } else {
          updateHitStatus(entry.key, restoredStatus);
        }
      }
      for (const [leadKey, updMap] of chainUpdatesByLead.entries()) {
        updateThreadMembersStatus(leadKey, updMap);
      }
      dismissToast();
    } catch (err) {
      actionError =
        err instanceof Error ? err.message : 'Failed to undo skip.';
    } finally {
      toastUndoing = false;
    }
  }

  // Batch Select & split preview toggle helpers
  function toggleSelectMode() {
    const entering = !selectMode;
    selectMode = entering;
    selectedBatchKeys = new Set();
    batchProgress = '';
    openDestMenu = null;
    if (entering) {
      clearPreviewSelection();
    }
  }

  function toggleSplitPreview() {
    const next = !splitPreviewEnabled;
    splitPreviewEnabled = next;
    openDestMenu = null;
    if (!next) {
      clearPreviewSelection();
    }
  }

  function toggleBatchKey(key: string) {
    if (!batchSelectableKeySet.has(key)) return;
    const next = new Set(selectedBatchKeys);
    if (next.has(key)) next.delete(key);
    else if (next.size < MAX_BATCH_SELECT) next.add(key);
    selectedBatchKeys = next;
  }

  function toggleSelectAllBatch() {
    if (allBatchSelected) {
      selectedBatchKeys = new Set();
    } else {
      selectedBatchKeys = new Set(
        batchSelectableHits.slice(0, MAX_BATCH_SELECT).map((m) => hitKey(m)),
      );
    }
  }

  async function executeBatchImport() {
    const hits = selectedBatchHits;
    if (hits.length === 0 || batchBusy !== null) return;
    batchBusy = 'import';
    openDestMenu = null;
    feedError = null;
    let importedCount = 0;
    let failedCount = 0;
    let lastSpace = effectiveImportSpace || targetSpace || '';
    try {
      for (let i = 0; i < hits.length; i++) {
        const hit = hits[i];
        if (!hit) continue;
        batchProgress = `Importing ${i + 1} of ${hits.length}...`;
        try {
          const res = await importHit(hit, {
            useCustomFields: false,
            usePreviewAttachments: false,
            advanceInReader: false,
          });
          importedCount++;
          lastSpace = res.space || lastSpace;
        } catch {
          failedCount++;
        }
      }
      selectMode = false;
      selectedBatchKeys = new Set();
      if (importedCount > 0) {
        const suffix = failedCount > 0 ? ` (${failedCount} failed)` : '';
        showToast({
          text: `Imported ${importedCount} ${importedCount === 1 ? 'item' : 'items'} into ${lastSpace}${suffix}`,
        });
      } else if (failedCount > 0) {
        feedError = `Failed to import ${failedCount} selected ${failedCount === 1 ? 'item' : 'items'}.`;
      }
    } finally {
      batchBusy = null;
      batchProgress = '';
    }
  }

  async function executeBatchSkip() {
    const hits = selectedBatchHits.filter(
      (h) =>
        isPaperlessHit(h) ||
        Boolean(h.external_key) ||
        (h.thread_messages ?? []).some((m) => Boolean(m.external_key)),
    );
    if (hits.length === 0 || batchBusy !== null) return;
    batchBusy = 'skip';
    openDestMenu = null;
    feedError = null;
    const skipped: FeedUndoEntry[] = [];
    let skippedRows = 0;
    let failedCount = 0;
    try {
      for (let i = 0; i < hits.length; i++) {
        batchProgress = `Skipping ${i + 1} of ${hits.length}...`;
        const hit = hits[i];
        if (!hit) continue;
        try {
          const entries = await dismissHitEntries(hit);
          if (entries.length > 0) {
            skipped.push(...entries);
            skippedRows++;
          }
        } catch {
          failedCount++;
        }
      }
      selectMode = false;
      selectedBatchKeys = new Set();
      if (skippedRows > 0) {
        const suffix = failedCount > 0 ? ` (${failedCount} failed)` : '';
        showToast({
          text: `Skipped ${skippedRows} ${skippedRows === 1 ? 'item' : 'items'}${suffix}`,
          undoItems: skipped,
        });
      } else if (failedCount > 0) {
        feedError = `Failed to skip ${failedCount} selected ${failedCount === 1 ? 'item' : 'items'}.`;
      }
    } finally {
      batchBusy = null;
      batchProgress = '';
    }
  }

  // Keyword & Filter menu helpers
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
    } else if (val.startsWith('status:')) {
      const status = val.slice('status:'.length);
      if (isFeedStatusFilter(status)) onStatusChange(status);
    } else if (val.startsWith('folder:')) {
      selectedFolder = val.slice('folder:'.length);
    } else if (val === 'attach:toggle') {
      hasAttachmentsOnly = !hasAttachmentsOnly;
    }
  }

  function handleSearchSubmit(event: SubmitEvent) {
    event.preventDefault();
    onQueryChange(searchInputValue.trim());
  }

  function clearSearch() {
    const hadQuery = searchQuery.trim().length > 0;
    searchInputValue = '';
    keywordFilterOpen = false;
    if (hadQuery) {
      onQueryChange('');
    }
  }

  function handleSearchBlur() {
    if (searchInputValue.trim().length === 0 && searchQuery.trim().length === 0) {
      keywordFilterOpen = false;
    }
  }

  function handleSearchKeydown(event: KeyboardEvent) {
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      if (searchInputValue.length > 0) {
        searchInputValue = '';
        if (searchQuery.trim().length > 0) {
          onQueryChange('');
        }
      } else {
        keywordFilterOpen = false;
        searchInputEl?.blur();
      }
    }
  }

  function clearAllFilters() {
    hasAttachmentsOnly = false;
    if (showFolderOptions) selectedFolder = defaultFolder;
    if (statusFilter !== 'new') onStatusChange('new');
    clearSearch();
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

  function stepReader(delta: number) {
    if (visibleMessages.length === 0) return;
    const cur = selectedVisibleIndex;
    const nextIdx =
      cur < 0
        ? 0
        : Math.max(0, Math.min(visibleMessages.length - 1, cur + delta));
    const target = visibleMessages[nextIdx];
    if (target && hitKey(target) !== selectedKey) {
      void selectFeedHit(target);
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
      if (openDestMenu !== null) {
        event.preventDefault();
        openDestMenu = null;
        return;
      }
      if (customizeOpen) {
        event.preventDefault();
        customizeOpen = false;
        return;
      }
      if (!isSplitActive && selectedKey !== null) {
        event.preventDefault();
        clearPreviewSelection();
        return;
      }
      if (selectMode) {
        event.preventDefault();
        toggleSelectMode();
        return;
      }
      return;
    }

    if (event.key === 'r' && (selectedKey === null || isSplitActive)) {
      event.preventDefault();
      void fetchFeed({ refresh: true, append: false });
      return;
    }

    if (selectedKey === null) return;

    if (event.key === 'j' || event.key === 'ArrowDown') {
      event.preventDefault();
      stepReader(1);
      return;
    }

    if (event.key === 'k' || event.key === 'ArrowUp') {
      event.preventDefault();
      stepReader(-1);
      return;
    }

    if (!selectedHit || mutating !== null) return;

    if (event.key === 'i' && (activeStatus === 'new' || activeStatus === 'dismissed')) {
      event.preventDefault();
      void executeReaderImport(customizeOpen);
      return;
    }

    if (event.key === 's' && activeStatus === 'new' && activeCanSkip) {
      event.preventDefault();
      void executeReaderSkip();
      return;
    }

    if (event.key === 'u' && activeStatus === 'dismissed' && activeCanSkip) {
      event.preventDefault();
      void executeReaderRestore();
      return;
    }

    if (event.key === 'c' && (activeStatus === 'new' || activeStatus === 'dismissed')) {
      event.preventDefault();
      customizeOpen = !customizeOpen;
    }
  }

  const statusChipLabel = $derived(
    statusFilter === 'imported'
      ? 'Imported'
      : statusFilter === 'dismissed'
        ? 'Skipped'
        : statusFilter === 'all'
          ? 'All statuses'
          : '',
  );

  function parseThreadBodySections(body: string) {
    return groupBlocksIntoSections(parseMarkdown(body).blocks);
  }
</script>

<svelte:window onkeydown={handleFeedKeydown} />

{#snippet renderDestSplitButton(
  menuId: 'batch' | 'reader' | 'dock',
  labelText: string,
  disabled: boolean,
  openUp: boolean,
  onPrimaryClick: () => void,
)}
  <div class="split-dest-wrap" data-dest-menu-wrap>
    <div class="split-btn-group">
      <button
        type="button"
        class="btn btn-primary btn-sm split-btn-main"
        {disabled}
        onclick={onPrimaryClick}
      >
        <Icon name="plus" size="sm" />
        <span>
          {labelText}
          {#if effectiveImportSpace}
            <span class="split-btn-space">&middot; {effectiveImportSpace}</span>
          {/if}
        </span>
      </button>
      <button
        type="button"
        class="btn btn-primary btn-sm split-btn-caret"
        aria-label="Choose destination space"
        aria-haspopup="menu"
        aria-expanded={openDestMenu === menuId}
        disabled={disabled || availableSpaces.length === 0}
        onclick={() => (openDestMenu = openDestMenu === menuId ? null : menuId)}
      >
        <Icon name="chevron-down" size="sm" />
      </button>
    </div>

    {#if openDestMenu === menuId}
      <div
        class="menu-popover menu-popover-right {openUp ? 'menu-popover-up' : ''}"
        role="menu"
        aria-label="Destination space"
      >
        <div class="menu-group-label">Import destination</div>
        {#each availableSpaces as sp (sp)}
          {@const isCircle = circleSet.has(sp)}
          <button
            type="button"
            role="menuitem"
            class="menu-item {sp === effectiveImportSpace ? 'menu-item-checked' : ''}"
            onclick={() => selectDestinationSpace(sp)}
          >
            <span class="menu-item-main">
              <Icon name={isCircle ? 'users' : 'user'} size="sm" />
              <span class="menu-item-label">{sp}</span>
            </span>
            <span class="menu-item-end">
              <span class="menu-item-detail">{isCircle ? 'Circle' : 'Personal'}</span>
              {#if sp === effectiveImportSpace}
                <span class="menu-item-check" aria-hidden="true">
                  <Icon name="check" size="sm" />
                </span>
              {/if}
            </span>
          </button>
        {/each}
      </div>
    {/if}
  </div>
{/snippet}

{#snippet renderReaderNav()}
  {#if visibleMessages.length > 0 && selectedVisibleIndex >= 0}
    <div class="feed-reader-nav">
      <button
        type="button"
        class="rail-icon-btn"
        aria-label="Previous email (k)"
        title="Previous email (k)"
        disabled={selectedVisibleIndex <= 0}
        onclick={() => stepReader(-1)}
      >
        <Icon name="arrow-up" size="sm" />
      </button>
      <button
        type="button"
        class="rail-icon-btn"
        aria-label="Next email (j)"
        title="Next email (j)"
        disabled={selectedVisibleIndex >= visibleMessages.length - 1}
        onclick={() => stepReader(1)}
      >
        <Icon name="arrow-down" size="sm" />
      </button>
      <span class="feed-reader-pos tabular">
        {selectedVisibleIndex + 1} / {visibleMessages.length}
      </span>
    </div>
  {/if}
{/snippet}

{#snippet renderDesktopTriageActions()}
  {#if selectedHit}
    {#if activeStatus === 'new'}
      {#if activeCanSkip}
        <button
          type="button"
          class="btn btn-ghost btn-sm"
          disabled={mutating !== null}
          title="Skip item (s)"
          onclick={executeReaderSkip}
        >
          {mutating === 'skip' ? 'Skipping...' : 'Skip'}
        </button>
      {/if}
      <button
        type="button"
        class="btn btn-sm {customizeOpen ? 'btn-active-subtle' : ''}"
        aria-expanded={customizeOpen}
        disabled={mutating !== null}
        title="Customize title, tags, or link to a document (c)"
        onclick={() => (customizeOpen = !customizeOpen)}
      >
        Link...
      </button>
      {@render renderDestSplitButton(
        'reader',
        mutating === 'import'
          ? 'Importing...'
          : activeIsChain
            ? 'Import chain'
            : 'Import',
        mutating !== null,
        false,
        () => void executeReaderImport(customizeOpen),
      )}
    {:else if activeStatus === 'dismissed'}
      {#if activeCanSkip}
        <button
          type="button"
          class="btn btn-sm"
          disabled={mutating !== null}
          title="Restore to New (u)"
          onclick={executeReaderRestore}
        >
          {mutating === 'restore' ? 'Restoring...' : 'Restore'}
        </button>
      {/if}
      <button
        type="button"
        class="btn btn-sm {customizeOpen ? 'btn-active-subtle' : ''}"
        aria-expanded={customizeOpen}
        disabled={mutating !== null}
        onclick={() => (customizeOpen = !customizeOpen)}
      >
        Link...
      </button>
      {@render renderDestSplitButton(
        'reader',
        mutating === 'import'
          ? 'Importing...'
          : activeIsChain
            ? 'Import chain'
            : 'Import',
        mutating !== null,
        false,
        () => void executeReaderImport(customizeOpen),
      )}
    {:else}
      <span class="feed-reader-status-copy">
        {activeStatus === 'archived' ? 'Archived' : 'Imported'}
        {#if activeExistingSpace}
          in <code>{activeExistingSpace}</code>
        {/if}
      </span>
      {#if activeExistingItemId}
        <button
          type="button"
          class="btn btn-primary btn-sm"
          onclick={() => onOpenItem(activeExistingItemId)}
        >
          Open document
        </button>
      {/if}
    {/if}
  {/if}
{/snippet}

{#snippet renderDesktopFeedTopbar()}
  <header class="canvas-topbar">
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

        {#if linkTarget}
          <button
            type="button"
            class="btn btn-ghost btn-sm topbar-back-btn"
            onclick={onBackFromLink}
            title="Return to {linkTarget.title}"
          >
            <Icon name="arrow-left" size="sm" />
            <span>{linkTarget.title}</span>
          </button>
          <span class="topbar-crumb-sep" aria-hidden="true">/</span>
        {/if}

        <div class="topbar-scope-menu">
          <DropdownMenu
            label={scopeButtonLabel}
            ariaLabel={hasPaperlessSource ? 'Select source' : 'Select mailbox'}
            sheetTitle={hasPaperlessSource ? 'Sources' : 'Mailbox'}
            options={scopeMenuOptions}
            variant="ghost"
            align="left"
            onSelect={handleScopeSelect}
          />
        </div>
      </div>

      <div class="canvas-topbar-right">
        {#if showKeywordInput}
          <form class="topbar-search-wrap" onsubmit={handleSearchSubmit}>
            <span class="topbar-search-icon" aria-hidden="true">
              <Icon name="filter" size="sm" />
            </span>
            <input
              bind:this={searchInputEl}
              type="text"
              data-inline-filter="true"
              class="topbar-search-input"
              maxlength="200"
              bind:value={searchInputValue}
              onfocus={() => (keywordFilterOpen = true)}
              onkeydown={handleSearchKeydown}
              onblur={handleSearchBlur}
              placeholder={filterPlaceholder}
              aria-label={filterPlaceholder}
            />
            <button
              type="button"
              class="search-clear"
              aria-label={searchInputValue.length > 0 ? 'Clear keyword filter' : 'Close keyword filter'}
              onmousedown={(e) => e.preventDefault()}
              onclick={clearSearch}
            >
              <Icon name="close" size="sm" />
            </button>
          </form>
        {/if}

        <DropdownMenu
          label="Filter"
          icon="filter"
          ariaLabel="Filter emails by keyword, status, folder, or attachments"
          sheetTitle="Filter"
          options={filterMenuOptions}
          variant="secondary"
          align="right"
          active={activeFilterCount > 0}
          onSelect={handleFilterMenuSelect}
        />

        {#if batchSelectableHits.length > 0 || selectMode}
          <button
            type="button"
            class="btn btn-sm {selectMode ? 'btn-active-subtle' : ''}"
            aria-pressed={selectMode}
            disabled={batchBusy !== null}
            onclick={toggleSelectMode}
          >
            {selectMode ? 'Cancel' : 'Select'}
          </button>
        {/if}

        {#if isWideSplitViewport && !selectMode}
          <button
            type="button"
            class="rail-icon-btn {splitPreviewEnabled ? 'rail-icon-btn-active' : ''}"
            aria-pressed={splitPreviewEnabled}
            aria-label={splitPreviewEnabled ? 'Switch to full-width table' : 'Show split preview pane'}
            title={splitPreviewEnabled ? 'Hide split preview' : 'Show split preview'}
            onclick={toggleSplitPreview}
          >
            <Icon name="columns" size="sm" />
          </button>
        {/if}

        <button
          type="button"
          class="rail-icon-btn"
          disabled={feedLoading || feedRefreshing}
          aria-label="Refresh live mailboxes"
          title="Refresh mailboxes (r)"
          onclick={() => fetchFeed({ refresh: true, append: false })}
        >
          <Icon name="refresh" size="sm" />
        </button>
      </div>
    </div>
  </header>
{/snippet}

{#snippet renderPreviewBody()}
  {#if actionError}
    <div class="flash flash-err feed-reader-alert" role="alert">
      <span class="flash-content">
        <span class="flash-icon"><Icon name="alert" size="sm" /></span>
        <span>{actionError}</span>
      </span>
    </div>
  {/if}

  {#if previewLoading && !preview && !paperlessPreview}
    <div class="loading-box" role="status">
      {selectedHit && isPaperlessHit(selectedHit) ? 'Loading document preview...' : 'Loading email preview...'}
    </div>
  {:else if previewError && !preview && !paperlessPreview}
    <div class="flush-error-block">
      <div class="flash flash-err" role="alert">
        <span class="flash-content">
          <span class="flash-icon"><Icon name="alert" size="sm" /></span>
          <span>{previewError}</span>
        </span>
      </div>
      {#if selectedHit}
        <button
          type="button"
          class="btn btn-sm"
          onclick={() => selectedHit && void selectFeedHit(selectedHit)}
        >
          <Icon name="refresh" size="sm" />
          <span>Retry</span>
        </button>
      {/if}
    </div>
  {:else if selectedHit}
    <h1 class="feed-reader-title">
      {isPaperlessHit(selectedHit)
        ? (paperlessPreview?.title ?? selectedHit.subject ?? '(Untitled document)')
        : (preview?.subject ?? selectedHit.subject ?? '(No subject)')}
    </h1>

    {#if activeIsChain && activeChainMembers.length >= 2}
      {@const matchCue = chainMatchCue(selectedHit)}
      <div class="feed-thread-summary">
        <span class="tabular">{activeChainCount} messages</span>
        <span aria-hidden="true">&middot;</span>
        <span>{formatThreadParticipants(selectedHit)}</span>
        <span aria-hidden="true">&middot;</span>
        <span>{selectedHit.source_name}</span>
        {#if matchCue}
          <span aria-hidden="true">&middot;</span>
          <span class="feed-thread-match-cue">{matchCue}</span>
        {/if}
      </div>
    {/if}

    {#if customizeOpen && (activeStatus === 'new' || activeStatus === 'dismissed')}
      <form
        class="flush-form feed-customize-form"
        onsubmit={(e) => {
          e.preventDefault();
          void executeReaderImport(true);
        }}
      >
        <div class="feed-customize-head">
          <strong>Customize &amp; link</strong>
          <button
            type="button"
            class="btn btn-ghost btn-compact"
            onclick={() => (customizeOpen = false)}
          >
            Close
          </button>
        </div>

        <div class="feed-customize-grid">
          <div class="field">
            <label for="feed-cust-title">Document title</label>
            <input
              id="feed-cust-title"
              type="text"
              maxlength="240"
              bind:value={importTitle}
              placeholder={preview?.subject ?? selectedHit.subject ?? ''}
              disabled={mutating !== null}
            />
          </div>

          <div class="field">
            <label for="feed-cust-tags">Extra tags</label>
            <input
              id="feed-cust-tags"
              type="text"
              maxlength="200"
              bind:value={importTags}
              placeholder="travel, receipts"
              disabled={mutating !== null}
            />
          </div>
        </div>

        <div class="field">
          <label for="feed-doc-search">Link to existing document (optional)</label>
          {#if chosenLinkTarget}
            <div class="link-selected-chip">
              <span class="link-selected-main">
                <span class="row-title">{chosenLinkTarget.title}</span>
                <code class="item-space">{chosenLinkTarget.space}</code>
              </span>
              <button
                type="button"
                class="icon-btn"
                aria-label="Remove linked document"
                onclick={() => (chosenLinkTarget = null)}
              >
                <Icon name="close" size="sm" />
              </button>
            </div>

            <div class="link-form-controls">
              <DropdownMenu
                label={formatRelationLabel(importLinkRelation)}
                ariaLabel="Link relation"
                sheetTitle="Relation"
                variant="select"
                size="sm"
                align="left"
                options={relationMenuOptions}
                disabled={mutating !== null}
                onSelect={(val) => (importLinkRelation = val)}
              />
              <input
                type="text"
                class="link-note-input"
                maxlength="300"
                bind:value={importLinkNote}
                placeholder="Optional link note..."
                aria-label="Link note"
                disabled={mutating !== null}
              />
            </div>
          {:else}
            <input
              id="feed-doc-search"
              type="text"
              class="link-search-input"
              value={docSearchQuery}
              oninput={handleDocSearchInput}
              placeholder="Search documents to link..."
              autocomplete="off"
              disabled={mutating !== null}
            />
            {#if docSearching}
              <p class="hint">Searching...</p>
            {:else if docSearchResults.length > 0}
              <div class="link-search-results" role="listbox" aria-label="Matching documents">
                {#each docSearchResults as doc (doc.id)}
                  <button
                    type="button"
                    class="link-search-hit"
                    onclick={() => pickLinkDoc(doc)}
                  >
                    <span class="link-hit-title">{doc.title}</span>
                    <span class="link-hit-meta tabular">
                      <code>{doc.space}</code>
                      <span>v{doc.version}</span>
                    </span>
                  </button>
                {/each}
              </div>
            {/if}
          {/if}
        </div>

        <div class="feed-customize-actions">
          <button
            type="button"
            class="btn btn-sm"
            disabled={mutating !== null}
            onclick={() => (customizeOpen = false)}
          >
            Cancel
          </button>
          <button
            type="submit"
            class="btn btn-primary btn-sm"
            disabled={mutating !== null}
          >
            {mutating === 'import'
              ? 'Importing...'
              : chosenLinkTarget
                ? activeIsChain
                  ? `Import chain & link (${effectiveImportSpace})`
                  : `Import & link (${effectiveImportSpace})`
                : activeIsChain
                  ? `Import chain to ${effectiveImportSpace}`
                  : `Import to ${effectiveImportSpace}`}
          </button>
        </div>
      </form>
    {/if}

    {#if isPaperlessHit(selectedHit)}
      {@const plUri = paperlessPreview?.external_uri ?? selectedHit.external_uri ?? `paperless:doc/${hitDocId(selectedHit)}`}
      {@const plTags = paperlessPreview?.tags ?? selectedHit.paperless_tags ?? []}
      <!-- Flush Hairline Paperless Metadata (ZERO .surface-box cage!) -->
      <div class="feed-flush-envelope" aria-label="Document metadata">
        <div class="feed-kv-row">
          <span class="feed-kv-label">Correspondent</span>
          <span class="feed-kv-val">
            {paperlessPreview?.correspondent ?? selectedHit.correspondent ?? 'Unassigned'}
          </span>
        </div>
        {#if paperlessPreview?.document_type ?? selectedHit.document_type}
          <div class="feed-kv-row">
            <span class="feed-kv-label">Type</span>
            <span class="feed-kv-val feed-kv-muted">
              {paperlessPreview?.document_type ?? selectedHit.document_type}
            </span>
          </div>
        {/if}
        {#if paperlessPreview?.original_file_name ?? selectedHit.original_file_name}
          <div class="feed-kv-row">
            <span class="feed-kv-label">File</span>
            <span class="feed-kv-val feed-kv-muted">
              {paperlessPreview?.original_file_name ?? selectedHit.original_file_name}
            </span>
          </div>
        {/if}
        {#if plTags.length > 0}
          <div class="feed-kv-row">
            <span class="feed-kv-label">Tags</span>
            <span class="feed-kv-val feed-kv-muted">
              {#each plTags as tag (tag)}
                <span class="feed-pl-tag">#{tag}</span>{' '}
              {/each}
            </span>
          </div>
        {/if}
        <div class="feed-kv-row">
          <span class="feed-kv-label">Created</span>
          <span class="feed-kv-val feed-kv-muted tabular">
            {paperlessFormattedDate ??
              (selectedHit.date ? formatRelativePast(selectedHit.date) : 'Unknown')}
            &middot; {paperlessPreview?.source_name ?? selectedHit.source_name}
          </span>
        </div>
        <div class="feed-kv-row">
          <span class="feed-kv-label">Reference</span>
          <span class="feed-kv-val"><code>{plUri}</code></span>
        </div>
      </div>

      <!-- Paperless OCR Content Excerpt -->
      <article class="reader-prose feed-reader-prose">
        {#if paperlessPreview}
          {#if paperlessPreview.content.trim().length > 0}
            <div class="feed-paperless-ocr">{paperlessPreview.content}</div>
          {:else}
            <p class="hint">No OCR text extracted for this document.</p>
          {/if}
          {#if paperlessPreview.content_truncated}
            <p class="hint tabular">
              Showing {paperlessPreview.content.length.toLocaleString()} of
              {paperlessPreview.content_total_chars.toLocaleString()} characters in preview.
            </p>
          {/if}
        {:else}
          <p class="hint">Loading OCR content...</p>
        {/if}
      </article>

      <!-- Flush Attachment Mode (Zero-Copy Reference vs Save PDF Copy) -->
      {#if activeStatus === 'new' || activeStatus === 'dismissed'}
        <section class="section-block" aria-label="Attachment mode">
          <div class="section-head">
            <h2>Attachment mode</h2>
          </div>
          <div class="flush-list" role="radiogroup" aria-label="Paperless PDF storage">
            <button
              type="button"
              role="radio"
              aria-checked={!paperlessSavePdf}
              class="flush-row flush-radio-row"
              disabled={mutating !== null}
              onclick={() => (paperlessSavePdf = false)}
            >
              <span class="flush-radio-left">
                <span class="quiet-radio {!paperlessSavePdf ? 'quiet-radio-checked' : ''}" aria-hidden="true"></span>
                <span class="row-main">
                  <span class="row-title">Reference only (<code>{plUri}</code>)</span>
                  <span class="row-sub">
                    Zero-copy link to Paperless-ngx without duplicating PDF bytes.
                  </span>
                </span>
              </span>
            </button>

            <button
              type="button"
              role="radio"
              aria-checked={paperlessSavePdf}
              class="flush-row flush-radio-row"
              disabled={mutating !== null}
              onclick={() => (paperlessSavePdf = true)}
            >
              <span class="flush-radio-left">
                <span class="quiet-radio {paperlessSavePdf ? 'quiet-radio-checked' : ''}" aria-hidden="true"></span>
                <span class="row-main">
                  <span class="row-title">Also save PDF copy to vault</span>
                  <span class="row-sub">
                    Downloads and stores an inline copy of the PDF inside lifecontext vault.
                  </span>
                </span>
              </span>
            </button>
          </div>
        </section>
      {/if}
    {:else if activeIsChain && activeChainMembers.length >= 2}
      <!-- Flush Chronological Email Chain Stack (ZERO .surface-box cages!) -->
      <div class="feed-thread-stack" aria-label="Email thread messages">
        {#each activeChainMembers as member, idx (memberPreviewKey(selectedHit.source_id, member))}
          {@const mKey = memberPreviewKey(selectedHit.source_id, member)}
          {@const isExpanded = expandedThreadKeys.has(mKey)}
          {@const mPreview = threadPreviews[mKey] ?? null}
          {@const mLoading = threadLoadingKeys.has(mKey)}
          {@const mError = threadErrors[mKey] ?? null}
          {@const isMatched = searchQuery.trim().length > 0 && Boolean(member.matched)}
          {@const isImportingThis = importingMemberKey === mKey}
          <section
            class="feed-thread-item {isExpanded ? 'feed-thread-item-open' : ''} {isMatched ? 'feed-thread-item-matched' : ''}"
            aria-label="Message {idx + 1} of {activeChainMembers.length}"
          >
            <button
              type="button"
              class="feed-thread-header"
              aria-expanded={isExpanded}
              onclick={() => selectedHit && toggleThreadMember(selectedHit, member)}
            >
              <span class="feed-thread-header-left">
                <span class="feed-thread-chevron" aria-hidden="true">
                  <Icon name={isExpanded ? 'chevron-down' : 'chevron'} size="sm" />
                </span>
                <span class="feed-thread-sender">{extractSenderDisplay(member.from)}</span>
                {#if member.import_status === 'imported'}
                  <span class="feed-thread-cue">Imported</span>
                {:else if member.import_status === 'dismissed'}
                  <span class="feed-thread-cue">Skipped</span>
                {:else if member.import_status === 'archived'}
                  <span class="feed-thread-cue">Archived</span>
                {/if}
                {#if isMatched}
                  <span class="feed-thread-cue feed-thread-cue-match">Matched</span>
                {/if}
              </span>
              <span class="feed-thread-header-right">
                {#if member.has_attachments}
                  <span class="feed-attach-inline" aria-label="Has attachments">
                    <Icon name="paperclip" size="sm" />
                  </span>
                {/if}
                <span class="feed-thread-date tabular" title={member.date ?? ''}>
                  {formatThreadMemberDate(member.date)}
                </span>
              </span>
            </button>

            {#if isExpanded}
              <div class="feed-thread-body">
                {#if mLoading && !mPreview}
                  <p class="hint feed-thread-loading" role="status">Loading message...</p>
                {:else if mError && !mPreview}
                  <div class="flush-error-block feed-thread-error">
                    <div class="flash flash-err" role="alert">
                      <span class="flash-content">
                        <span class="flash-icon"><Icon name="alert" size="sm" /></span>
                        <span>{mError}</span>
                      </span>
                    </div>
                    <button
                      type="button"
                      class="btn btn-sm"
                      onclick={() =>
                        selectedHit && void loadThreadMemberPreview(selectedHit.source_id, member, previewSeq)}
                    >
                      <Icon name="refresh" size="sm" />
                      <span>Retry</span>
                    </button>
                  </div>
                {:else}
                  <div class="feed-thread-envelope" aria-label="Message headers">
                    <div class="feed-kv-row">
                      <span class="feed-kv-label">From</span>
                      <span class="feed-kv-val">{mPreview?.from ?? member.from}</span>
                    </div>
                    {#if mPreview?.to}
                      <div class="feed-kv-row">
                        <span class="feed-kv-label">To</span>
                        <span class="feed-kv-val feed-kv-muted">{mPreview.to}</span>
                      </div>
                    {/if}
                    {#if mPreview?.cc}
                      <div class="feed-kv-row">
                        <span class="feed-kv-label">Cc</span>
                        <span class="feed-kv-val feed-kv-muted">{mPreview.cc}</span>
                      </div>
                    {/if}
                    <div class="feed-kv-row">
                      <span class="feed-kv-label">Date</span>
                      <span class="feed-kv-val feed-kv-muted tabular">
                        {formatEmailDate(mPreview?.date ?? member.date) ?? 'Unknown'}
                      </span>
                    </div>
                  </div>

                  <article class="reader-prose feed-thread-prose">
                    {#if mPreview}
                      {#if mPreview.body.trim().length > 0}
                        <MarkdownBody
                          sections={parseThreadBodySections(mPreview.body)}
                          collapsible={false}
                          collapsedSections={new Set()}
                          onToggleSection={() => {}}
                          {onNavigatePermalink}
                          {onCopyError}
                        />
                      {:else}
                        <p class="hint">This message has no text body.</p>
                      {/if}
                      {#if mPreview.body_truncated}
                        <p class="hint tabular">
                          Showing {mPreview.body.length.toLocaleString()} of
                          {mPreview.body_total_chars.toLocaleString()} characters in preview.
                        </p>
                      {/if}
                    {:else}
                      <p class="hint">Loading message body...</p>
                    {/if}
                  </article>

                  {#if mPreview && mPreview.attachments.length > 0}
                    <div class="feed-thread-attachments" aria-label="Message attachments">
                      {#each mPreview.attachments as att, aIdx (aIdx)}
                        <div class="feed-thread-attach-row">
                          <span class="feed-thread-attach-left">
                            <span class="row-cue" aria-hidden="true">
                              <Icon name="paperclip" size="sm" />
                            </span>
                            <span class="feed-attach-name">{att.filename}</span>
                            <span class="feed-kv-muted">{att.mime_type}</span>
                          </span>
                          <span class="feed-attach-size tabular">{formatBytes(att.size_bytes)}</span>
                        </div>
                      {/each}
                    </div>
                  {/if}

                  <div class="feed-thread-msg-footer">
                    {#if member.import_status === 'new' || member.import_status === 'dismissed'}
                      <button
                        type="button"
                        class="btn btn-ghost btn-compact"
                        disabled={mutating !== null || importingMemberKey !== null}
                        onclick={() => selectedHit && void executeImportSingleMember(selectedHit, member)}
                      >
                        {isImportingThis ? 'Importing...' : 'Import this message'}
                      </button>
                    {:else if member.existing_item_id}
                      <span class="feed-thread-msg-status">
                        {member.import_status === 'archived' ? 'Archived' : 'Imported'}
                        {#if member.existing_space}
                          in <code>{member.existing_space}</code>
                        {/if}
                      </span>
                      <button
                        type="button"
                        class="inline-link"
                        onclick={() => member.existing_item_id && onOpenItem(member.existing_item_id)}
                      >
                        Open document
                      </button>
                    {/if}
                  </div>
                {/if}
              </div>
            {/if}
          </section>
        {/each}
      </div>
    {:else}
      <!-- Flush Hairline Email Envelope (ZERO .surface-box cage!) -->
      <div class="feed-flush-envelope" aria-label="Email headers">
        <div class="feed-kv-row">
          <span class="feed-kv-label">From</span>
          <span class="feed-kv-val">{preview?.from ?? selectedHit.from}</span>
        </div>
        {#if preview?.to ?? selectedHit.to}
          <div class="feed-kv-row">
            <span class="feed-kv-label">To</span>
            <span class="feed-kv-val feed-kv-muted">{preview?.to ?? selectedHit.to}</span>
          </div>
        {/if}
        {#if preview?.cc}
          <div class="feed-kv-row">
            <span class="feed-kv-label">Cc</span>
            <span class="feed-kv-val feed-kv-muted">{preview.cc}</span>
          </div>
        {/if}
        <div class="feed-kv-row">
          <span class="feed-kv-label">Date</span>
          <span class="feed-kv-val feed-kv-muted tabular">
            {previewFormattedDate ??
              (selectedHit.date ? formatRelativePast(selectedHit.date) : 'Unknown')}
            &middot; {preview?.source_name ?? selectedHit.source_name}
          </span>
        </div>

        {#if hasEnvelopeDetails && preview}
          <details class="feed-envelope-details">
            <summary>Details</summary>
            <div class="feed-envelope-extra">
              {#if preview.folder}
                <div class="feed-kv-row">
                  <span class="feed-kv-label">Folder</span>
                  <span class="feed-kv-val feed-kv-muted">{preview.folder}</span>
                </div>
              {/if}
              {#if preview.reply_to}
                <div class="feed-kv-row">
                  <span class="feed-kv-label">Reply-To</span>
                  <span class="feed-kv-val feed-kv-muted">{preview.reply_to}</span>
                </div>
              {/if}
              {#if preview.message_id}
                <div class="feed-kv-row">
                  <span class="feed-kv-label">Message-ID</span>
                  <span class="feed-kv-val feed-kv-muted"><code>{preview.message_id}</code></span>
                </div>
              {/if}
            </div>
          </details>
        {/if}
      </div>

      <!-- Email Body Prose -->
      <article class="reader-prose feed-reader-prose">
        {#if preview}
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
          {#if preview.body_truncated}
            <p class="hint tabular">
              Showing {preview.body.length.toLocaleString()} of
              {preview.body_total_chars.toLocaleString()} characters in preview.
              Full body is saved on import.
            </p>
          {/if}
        {:else}
          <p class="hint">Loading message body...</p>
        {/if}
      </article>

      <!-- Flush Hairline Attachments with Per-Attachment Selective Checkboxes -->
      {#if preview && preview.attachments.length > 0}
        <section class="section-block" aria-label="Email attachments">
          <div class="section-head">
            <h2>Attachments</h2>
            {#if activeStatus === 'new' || activeStatus === 'dismissed'}
              <span class="section-head-state tabular">
                {selectedAttachmentCount} of {preview.attachments.length} selected
              </span>
            {/if}
          </div>

          <div class="flush-list">
            {#each preview.attachments as att, idx (idx)}
              {@const isChecked = selectedAttachmentIndices.has(idx)}
              {@const canToggle =
                att.importable &&
                (activeStatus === 'new' || activeStatus === 'dismissed')}
              <div
                class="flush-row feed-attach-row {!isChecked && canToggle ? 'feed-attach-row-unchecked' : ''}"
              >
                <div class="feed-attach-left">
                  {#if activeStatus === 'new' || activeStatus === 'dismissed'}
                    <button
                      type="button"
                      role="checkbox"
                      class="quiet-checkbox {isChecked ? 'quiet-checkbox-checked' : ''}"
                      aria-checked={isChecked}
                      aria-label="Include {att.filename}"
                      disabled={!att.importable || mutating !== null}
                      onclick={() => toggleAttachmentIndex(idx)}
                    >
                      {#if isChecked}
                        <Icon name="check" size="sm" />
                      {/if}
                    </button>
                  {:else}
                    <span class="row-cue" aria-hidden="true">
                      <Icon name="paperclip" size="sm" />
                    </span>
                  {/if}

                  <div class="row-main">
                    <span class="row-title feed-attach-name">{att.filename}</span>
                    <span class="row-sub">
                      {#if !att.importable}
                        Skipped (unsupported type or exceeds size limit)
                      {:else if att.is_inline}
                        {isChecked
                          ? `${att.mime_type} (inline image)`
                          : 'Inline image - skipped by default'}
                      {:else}
                        {att.mime_type}
                      {/if}
                    </span>
                  </div>
                </div>

                <span class="feed-attach-size tabular">
                  {formatBytes(att.size_bytes)}
                </span>
              </div>
            {/each}
          </div>
        </section>
      {/if}
    {/if}
  {/if}
{/snippet}

<div class="feed-m2-shell {isSplitActive ? 'feed-m2-split' : ''}">
  {#if sources.length === 0}
    <div class="collection-canvas">
      <div class="flush-empty-action">
        <div class="flush-empty-copy">
          <strong>No email mailboxes connected</strong>
          <p>
            Connect Gmail, Fastmail, iCloud, or custom IMAP in Connectors to browse
            and selectively import messages into your spaces.
          </p>
        </div>
        <button type="button" class="btn btn-primary btn-sm" onclick={onNavigateSources}>
          <Icon name="plus" size="sm" />
          <span>Open Connectors</span>
        </button>
      </div>
    </div>
  {:else if isSplitActive}
    <!-- ===================== ADAPTIVE WIDE-DESKTOP SPLIT (>= 1200px) ===================== -->
    {@render renderDesktopFeedTopbar()}

    {#if linkTarget || hasRemovableChips || failedSources.length > 0 || feedError}
      <div class="feed-split-strip">
        {#if linkTarget}
          <div class="flush-inline-note feed-link-context-note">
            <span class="flush-note-icon" aria-hidden="true">
              <Icon name="link" size="sm" />
            </span>
            <span>
              Importing an email will link it to <strong>{linkTarget.title}</strong>
              (<code>{linkTarget.space}</code>).
            </span>
          </div>
        {/if}

        {#if hasRemovableChips}
          <div class="collection-active-chips feed-split-chips" aria-label="Active email filters">
            {#if statusFilter !== 'new'}
              <button
                type="button"
                class="active-filter-pill"
                onclick={() => onStatusChange('new')}
              >
                <span>{statusChipLabel}</span>
                <Icon name="close" size="sm" />
              </button>
            {/if}

            {#if showFolderOptions && selectedFolder && selectedFolder !== defaultFolder}
              <button
                type="button"
                class="active-filter-pill"
                onclick={() => (selectedFolder = defaultFolder)}
              >
                <span>Folder: {selectedFolder}</span>
                <Icon name="close" size="sm" />
              </button>
            {/if}

            {#if hasAttachmentsOnly}
              <button
                type="button"
                class="active-filter-pill"
                onclick={() => (hasAttachmentsOnly = false)}
              >
                <span>Has attachments</span>
                <Icon name="close" size="sm" />
              </button>
            {/if}

            <button
              type="button"
              class="inline-link collection-reset-link"
              onclick={clearAllFilters}
            >
              Clear all
            </button>
          </div>
        {/if}

        {#if failedSources.length > 0}
          <div class="flush-inline-note feed-warn-note" role="status">
            <span class="access-exposure-icon" aria-hidden="true">
              <Icon name="alert" size="sm" />
            </span>
            <span>
              {failedSources.map((s) => s.source_name).join(', ')} could not connect.
            </span>
            <button type="button" class="inline-link" onclick={onNavigateSources}>
              Fix in Connectors
            </button>
          </div>
        {/if}

        {#if feedError}
          <div class="flush-error-block">
            <div class="flash flash-err" role="alert">
              <span class="flash-content">
                <span class="flash-icon"><Icon name="alert" size="sm" /></span>
                <span>{feedError}</span>
              </span>
            </div>
            <button
              type="button"
              class="btn btn-sm"
              onclick={() => fetchFeed({ refresh: true, append: false })}
            >
              <Icon name="refresh" size="sm" />
              <span>Retry</span>
            </button>
          </div>
        {/if}
      </div>
    {/if}

    <div class="feed-split-body">
      <section class="feed-split-list" aria-label="Live emails">
        {#if feedLoading && allMessages.length === 0}
          <div class="loading-box" role="status">Loading live mailboxes...</div>
        {:else if visibleMessages.length === 0}
          <div class="feed-split-empty">
            <div class="flush-empty-copy">
              {#if searchQuery.trim().length > 0}
                <strong>No matching emails</strong>
                <p>No live headers matched "{searchQuery.trim()}".</p>
              {:else if hasAttachmentsOnly}
                <strong>No emails with attachments</strong>
                <p>Clear the attachments filter to see all messages.</p>
              {:else if statusFilter === 'new'}
                {#if activeAutoSources.length > 0 && feedCounts.imported > 0}
                  <strong>Auto-imported to Documents</strong>
                  <p>
                    {feedCounts.imported} recent {feedCounts.imported === 1 ? 'email was' : 'emails were'} auto-imported ({activeAutoSourceNames} {activeAutoSources.length === 1 ? 'uses' : 'use'} Auto-import). Switch to Triage in Feed to review new emails first.
                  </p>
                {:else if feedCounts.imported > 0}
                  <strong>All caught up</strong>
                  <p>No unreviewed emails left ({feedCounts.imported} already imported).</p>
                {:else}
                  <strong>All caught up</strong>
                  <p>No new messages waiting for review.</p>
                {/if}
              {:else if statusFilter === 'imported'}
                <strong>No imported emails in this window</strong>
                <p>Messages you import appear in both your spaces and this view.</p>
              {:else if statusFilter === 'dismissed'}
                <strong>No skipped emails</strong>
                <p>Messages you skip stay out of New and can be restored anytime.</p>
              {:else}
                <strong>No recent messages</strong>
                <p>Try refreshing or selecting another mailbox.</p>
              {/if}
            </div>
            {#if searchQuery.trim().length > 0 || hasRemovableChips}
              <button type="button" class="btn btn-sm" onclick={clearAllFilters}>
                Clear all
              </button>
            {:else if statusFilter === 'new' && feedCounts.imported > 0}
              <div class="flush-empty-actions">
                <button
                  type="button"
                  class="btn btn-sm"
                  onclick={() => onStatusChange('imported')}
                >
                  View Imported ({feedCounts.imported})
                </button>
                {#if activeAutoSources.length > 0}
                  <button
                    type="button"
                    class="btn btn-sm"
                    onclick={onNavigateSources}
                  >
                    Connectors
                  </button>
                {/if}
              </div>
            {/if}
          </div>
        {:else}
          <div class="feed-split-list-scroll">
            {#each groupedMessages as group (group.label)}
              <div class="feed-split-group-label" role="presentation">{group.label}</div>

              {#each group.items as hit (hitKey(hit))}
                {@const key = hitKey(hit)}
                {@const isActive = selectedKey === key}
                {@const isTriaged = hit.import_status !== 'new'}
                {@const chainCount = getChainCount(hit)}
                {@const matchCue = chainMatchCue(hit)}
                <button
                  type="button"
                  class="feed-split-row {isActive ? 'feed-split-row-active' : ''} {isTriaged ? 'feed-split-row-muted' : ''}"
                  aria-current={isActive ? 'true' : undefined}
                  onclick={() => void selectFeedHit(hit)}
                >
                  <span class="feed-split-row-top">
                    <span class="feed-split-sender-wrap">
                      <span class="feed-split-sender">{hitSenderLabel(hit)}</span>
                      {#if chainCount >= 2}
                        <span class="feed-thread-count tabular">({chainCount})</span>
                      {/if}
                    </span>
                    <span class="feed-split-time tabular" title={hit.date ?? ''}>
                      {#if hit.import_status === 'imported'}
                        Imported
                      {:else if hit.import_status === 'dismissed'}
                        Skipped
                      {:else if hit.import_status === 'archived'}
                        Archived
                      {:else if hit.date}
                        {formatRelativePast(hit.date)}
                      {:else}
                        -
                      {/if}
                    </span>
                  </span>

                  <span class="feed-split-subject">{hit.subject || '(No subject)'}</span>

                  <span class="feed-split-meta">
                    {#if isPaperlessHit(hit)}
                      <span class="feed-attach-inline" aria-hidden="true">
                        <Icon name="file-text" size="sm" />
                      </span>
                      <span>{hit.source_name}</span>
                      <span aria-hidden="true">&middot;</span>
                      <span>PDF</span>
                    {:else}
                      <span>{hit.source_name}</span>
                      {#if hit.has_attachments}
                        <span aria-hidden="true">&middot;</span>
                        <span class="feed-attach-inline" aria-label="Has attachments">
                          <Icon name="paperclip" size="sm" />
                        </span>
                      {/if}
                      {#if matchCue}
                        <span aria-hidden="true">&middot;</span>
                        <span class="feed-thread-match-cue">{matchCue}</span>
                      {/if}
                    {/if}
                  </span>
                </button>
              {/each}
            {/each}

            {#if hasMore}
              <div class="feed-load-more">
                <button
                  type="button"
                  class="btn btn-sm"
                  disabled={feedLoadingMore}
                  onclick={() => fetchFeed({ refresh: false, append: true })}
                >
                  {feedLoadingMore ? 'Loading older messages...' : 'Load older messages'}
                </button>
              </div>
            {/if}
          </div>
        {/if}
      </section>

      <section class="feed-split-preview" aria-label="Email preview">
        {#if selectedHit}
          <div class="feed-split-preview-bar">
            <div class="feed-split-preview-bar-left">
              {@render renderReaderNav()}
            </div>
            <div class="feed-split-preview-bar-right">
              {@render renderDesktopTriageActions()}
            </div>
          </div>

          <div class="feed-split-preview-scroll" bind:this={splitPreviewScrollEl}>
            <div class="feed-reader-frame feed-reader-frame-split {previewSwitching ? 'reader-paper-switching' : ''}">
              {@render renderPreviewBody()}
            </div>
          </div>
        {:else}
          <div class="feed-split-preview-empty">
            <p class="hint">
              {feedLoading ? 'Loading live mailboxes...' : 'Select an email from the list to read and import.'}
            </p>
          </div>
        {/if}
      </section>
    </div>
  {:else if selectedKey === null}
    <!-- ===================== M2 TABLE-FIRST LIST VIEW ===================== -->
    {#if !isDesktopRail}
      <header class="mobile-topbar">
        <div class="mobile-topbar-left">
          {#if linkTarget}
            <button
              type="button"
              class="btn btn-ghost btn-sm topbar-back-btn"
              onclick={onBackFromLink}
            >
              <Icon name="arrow-left" size="sm" />
              <span>{linkTarget.title}</span>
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
            <span class="mobile-topbar-title">{feedHeadingLabel}</span>
          {/if}
        </div>
        <button
          type="button"
          class="rail-icon-btn"
          aria-label="Search everything and jump"
          title="Search everything & jump (&#x2318;K)"
          onclick={onOpenCommandPalette}
        >
          <Icon name="search" size="sm" />
        </button>
      </header>
    {:else}
      {@render renderDesktopFeedTopbar()}
    {/if}

    <div class="collection-canvas">
      {#if !isDesktopRail}
        <div class="collection-filterbar">
          <div class="collection-menus collection-menus-mobile">
            <DropdownMenu
              label={scopeButtonLabel}
              ariaLabel={hasPaperlessSource ? 'Select source' : 'Select mailbox'}
              sheetTitle={hasPaperlessSource ? 'Sources' : 'Mailbox'}
              options={scopeMenuOptions}
              variant="secondary"
              align="left"
              onSelect={handleScopeSelect}
            />

            <DropdownMenu
              label="Filter"
              icon="filter"
              ariaLabel="Filter emails"
              sheetTitle="Filter"
              options={filterMenuOptions}
              variant="secondary"
              align="left"
              active={activeFilterCount > 0}
              onSelect={handleFilterMenuSelect}
            />

            <div class="feed-mobile-right-tools">
              {#if batchSelectableHits.length > 0 || selectMode}
                <button
                  type="button"
                  class="btn btn-sm {selectMode ? 'btn-active-subtle' : ''}"
                  aria-pressed={selectMode}
                  disabled={batchBusy !== null}
                  onclick={toggleSelectMode}
                >
                  {selectMode ? 'Cancel' : 'Select'}
                </button>
              {/if}
              <button
                type="button"
                class="rail-icon-btn"
                disabled={feedLoading || feedRefreshing}
                aria-label="Refresh mailboxes"
                onclick={() => fetchFeed({ refresh: true, append: false })}
              >
                <Icon name="refresh" size="sm" />
              </button>
            </div>
          </div>

          {#if showKeywordInput}
            <form class="collection-search-wrap collection-keyword-row" onsubmit={handleSearchSubmit}>
              <span class="collection-search-icon" aria-hidden="true">
                <Icon name="filter" size="sm" />
              </span>
              <input
                bind:this={searchInputEl}
                type="text"
                data-inline-filter="true"
                class="collection-search-input"
                maxlength="200"
                bind:value={searchInputValue}
                onfocus={() => (keywordFilterOpen = true)}
                onkeydown={handleSearchKeydown}
                onblur={handleSearchBlur}
                placeholder={filterPlaceholder}
                aria-label={filterPlaceholder}
              />
              <button
                type="button"
                class="search-clear"
                aria-label={searchInputValue.length > 0 ? 'Clear keyword filter' : 'Close keyword filter'}
                onmousedown={(e) => e.preventDefault()}
                onclick={clearSearch}
              >
                <Icon name="close" size="sm" />
              </button>
            </form>
          {/if}
        </div>
      {/if}

      {#if linkTarget}
        <div class="flush-inline-note feed-link-context-note">
          <span class="flush-note-icon" aria-hidden="true">
            <Icon name="link" size="sm" />
          </span>
          <span>
            Importing an email will link it to <strong>{linkTarget.title}</strong>
            (<code>{linkTarget.space}</code>).
          </span>
        </div>
      {/if}

      {#if selectMode}
        <div class="feed-batch-bar" role="region" aria-label="Batch email actions">
          <div class="feed-batch-left">
            <button
              type="button"
              class="inline-link"
              disabled={batchBusy !== null || batchSelectableHits.length === 0}
              onclick={toggleSelectAllBatch}
            >
              {allBatchSelected
                ? 'Clear selection'
                : `Select all (${Math.min(batchSelectableHits.length, MAX_BATCH_SELECT)})`}
            </button>
            <span class="feed-batch-count tabular">
              {batchProgress || `${selectedBatchHits.length} selected`}
            </span>
          </div>

          <div class="feed-batch-actions">
            {@render renderDestSplitButton(
              'batch',
              batchBusy === 'import' ? 'Importing...' : 'Import',
              batchBusy !== null || selectedBatchHits.length === 0,
              false,
              () => void executeBatchImport(),
            )}
            <button
              type="button"
              class="btn btn-sm"
              disabled={batchBusy !== null || selectedBatchHits.length === 0}
              onclick={() => void executeBatchSkip()}
            >
              {batchBusy === 'skip' ? 'Skipping...' : 'Skip'}
            </button>
            <button
              type="button"
              class="btn btn-ghost btn-sm"
              disabled={batchBusy !== null}
              onclick={toggleSelectMode}
            >
              Clear
            </button>
          </div>
        </div>
      {/if}

      {#if hasRemovableChips}
        <div class="collection-active-chips" aria-label="Active email filters">
          {#if statusFilter !== 'new'}
            <button
              type="button"
              class="active-filter-pill"
              onclick={() => onStatusChange('new')}
            >
              <span>{statusChipLabel}</span>
              <Icon name="close" size="sm" />
            </button>
          {/if}

          {#if showFolderOptions && selectedFolder && selectedFolder !== defaultFolder}
            <button
              type="button"
              class="active-filter-pill"
              onclick={() => (selectedFolder = defaultFolder)}
            >
              <span>Folder: {selectedFolder}</span>
              <Icon name="close" size="sm" />
            </button>
          {/if}

          {#if hasAttachmentsOnly}
            <button
              type="button"
              class="active-filter-pill"
              onclick={() => (hasAttachmentsOnly = false)}
            >
              <span>Has attachments</span>
              <Icon name="close" size="sm" />
            </button>
          {/if}

          <button
            type="button"
            class="inline-link collection-reset-link"
            onclick={clearAllFilters}
          >
            Clear all
          </button>
        </div>
      {/if}

      {#if failedSources.length > 0}
        <div class="flush-inline-note feed-warn-note" role="status">
          <span class="access-exposure-icon" aria-hidden="true">
            <Icon name="alert" size="sm" />
          </span>
          <span>
            {failedSources.map((s) => s.source_name).join(', ')} could not connect.
          </span>
          <button
            type="button"
            class="inline-link"
            onclick={onNavigateSources}
          >
            Fix in Connectors
          </button>
        </div>
      {/if}

      {#if feedError}
        <div class="flush-error-block">
          <div class="flash flash-err" role="alert">
            <span class="flash-content">
              <span class="flash-icon"><Icon name="alert" size="sm" /></span>
              <span>{feedError}</span>
            </span>
          </div>
          <button
            type="button"
            class="btn btn-sm"
            onclick={() => fetchFeed({ refresh: true, append: false })}
          >
            <Icon name="refresh" size="sm" />
            <span>Retry</span>
          </button>
        </div>
      {/if}

      {#if feedLoading && allMessages.length === 0}
        <div class="loading-box" role="status">Loading live mailboxes...</div>
      {:else if visibleMessages.length === 0}
        <div class="flush-empty-action">
          <div class="flush-empty-copy">
            {#if searchQuery.trim().length > 0}
              <strong>No matching emails</strong>
              <p>No live headers matched "{searchQuery.trim()}".</p>
            {:else if hasAttachmentsOnly}
              <strong>No emails with attachments</strong>
              <p>Clear the attachments filter to see all messages.</p>
            {:else if statusFilter === 'new'}
              {#if activeAutoSources.length > 0 && feedCounts.imported > 0}
                <strong>Auto-imported to Documents</strong>
                <p>
                  {feedCounts.imported} recent {feedCounts.imported === 1 ? 'email was' : 'emails were'} auto-imported ({activeAutoSourceNames} {activeAutoSources.length === 1 ? 'uses' : 'use'} Auto-import). Switch to Triage in Feed to review new emails first.
                </p>
              {:else if feedCounts.imported > 0}
                <strong>All caught up</strong>
                <p>No unreviewed emails left ({feedCounts.imported} already imported).</p>
              {:else}
                <strong>All caught up</strong>
                <p>No new messages waiting for review.</p>
              {/if}
            {:else if statusFilter === 'imported'}
              <strong>No imported emails in this window</strong>
              <p>Messages you import appear in both your spaces and this view.</p>
            {:else if statusFilter === 'dismissed'}
              <strong>No skipped emails</strong>
              <p>Messages you skip stay out of New and can be restored anytime.</p>
            {:else}
              <strong>No recent messages</strong>
              <p>Try refreshing or selecting another mailbox.</p>
            {/if}
          </div>
          {#if searchQuery.trim().length > 0 || hasRemovableChips}
            <button type="button" class="btn btn-sm" onclick={clearAllFilters}>
              Clear all
            </button>
          {:else if statusFilter === 'new' && feedCounts.imported > 0}
            <div class="flush-empty-actions">
              <button
                type="button"
                class="btn btn-sm"
                onclick={() => onStatusChange('imported')}
              >
                View Imported ({feedCounts.imported})
              </button>
              {#if activeAutoSources.length > 0}
                <button
                  type="button"
                  class="btn btn-sm"
                  onclick={onNavigateSources}
                >
                  Connectors
                </button>
              {/if}
            </div>
          {/if}
        </div>
      {:else}
        <div
          class="feed-table {selectMode ? 'feed-table-selecting' : ''}"
          role="table"
          aria-label="Live emails"
        >
          <div class="feed-table-head" role="row">
            {#if selectMode}
              <span role="columnheader" aria-label="Select"></span>
            {/if}
            <span role="columnheader">{hasPaperlessSource ? 'Source / Title' : 'Sender / Subject'}</span>
            <span role="columnheader">{hasPaperlessSource ? 'Connector' : 'Mailbox'}</span>
            <span role="columnheader">Attach</span>
            <span class="feed-col-right" role="columnheader">Date</span>
          </div>

          {#each groupedMessages as group (group.label)}
            <div class="doc-group-label" role="presentation">{group.label}</div>

            {#each group.items as hit (hitKey(hit))}
              {@const key = hitKey(hit)}
              {@const canBatch = batchSelectableKeySet.has(key)}
              {@const checked = selectedBatchKeys.has(key)}
              {@const isRowBusy = rowBusyKey === key}
              {@const isTriaged = hit.import_status !== 'new'}
              {@const chainCount = getChainCount(hit)}
              {@const matchCue = chainMatchCue(hit)}
              {@const canQuickSkip =
                isPaperlessHit(hit) ||
                Boolean(hit.external_key) ||
                (hit.thread_messages ?? []).some((m) => Boolean(m.external_key))}
              <div
                class="feed-table-row {isTriaged ? 'feed-table-row-muted' : ''} {checked ? 'feed-table-row-checked' : ''}"
                role="row"
              >
                {#if selectMode}
                  <div class="feed-cell-check" role="cell">
                    {#if canBatch}
                      <button
                        type="button"
                        role="checkbox"
                        class="quiet-checkbox {checked ? 'quiet-checkbox-checked' : ''}"
                        aria-checked={checked}
                        aria-label="Select {hit.subject || '(No subject)'}"
                        disabled={batchBusy !== null}
                        onclick={() => toggleBatchKey(key)}
                      >
                        {#if checked}
                          <Icon name="check" size="sm" />
                        {/if}
                      </button>
                    {/if}
                  </div>
                {/if}

                <button
                  type="button"
                  class="feed-row-trigger"
                  onclick={() =>
                    selectMode && canBatch
                      ? toggleBatchKey(key)
                      : void selectFeedHit(hit)}
                >
                  <span class="feed-cell-main">
                    <span class="feed-main-top">
                      <span class="feed-sender-wrap">
                        <span class="feed-sender-text">{hitSenderLabel(hit)}</span>
                        {#if chainCount >= 2}
                          <span class="feed-thread-count tabular">({chainCount})</span>
                        {/if}
                      </span>
                      <span class="feed-subject-text">{hit.subject || '(No subject)'}</span>
                    </span>
                    {#if matchCue}
                      <span class="feed-table-match-cue">{matchCue}</span>
                    {/if}
                    <span class="feed-mobile-meta">
                      {#if isPaperlessHit(hit)}
                        <span class="feed-attach-inline" aria-hidden="true">
                          <Icon name="file-text" size="sm" />
                        </span>
                      {/if}
                      <span>{hit.source_name}</span>
                      {#if isPaperlessHit(hit)}
                        <span aria-hidden="true">&middot;</span>
                        <span>PDF</span>
                      {:else if hit.has_attachments}
                        <span aria-hidden="true">&middot;</span>
                        <span class="feed-attach-inline">
                          <Icon name="paperclip" size="sm" />
                        </span>
                      {/if}
                      {#if hit.import_status === 'imported'}
                        <span aria-hidden="true">&middot;</span>
                        <span>Imported</span>
                      {:else if hit.import_status === 'dismissed'}
                        <span aria-hidden="true">&middot;</span>
                        <span>Skipped</span>
                      {:else if hit.import_status === 'archived'}
                        <span aria-hidden="true">&middot;</span>
                        <span>Archived</span>
                      {/if}
                    </span>
                  </span>

                  <span class="feed-cell-mailbox">{hit.source_name}</span>

                  <span class="feed-cell-attach">
                    {#if isPaperlessHit(hit)}
                      <span class="feed-attach-inline" title="Paperless-ngx PDF">
                        <Icon name="file-text" size="sm" />
                        <span>PDF</span>
                      </span>
                    {:else if hit.has_attachments}
                      <span class="feed-attach-inline" title="Has attachments">
                        <Icon name="paperclip" size="sm" />
                        <span>Files</span>
                      </span>
                    {:else}
                      <span class="feed-attach-none">-</span>
                    {/if}
                  </span>
                </button>

                <div class="feed-cell-end tabular" role="cell">
                  <span class="feed-date-label" title={hit.date ?? ''}>
                    {#if hit.import_status === 'imported'}
                      <span class="feed-status-quiet">Imported</span>
                    {:else if hit.import_status === 'dismissed'}
                      <span class="feed-status-quiet">Skipped</span>
                    {:else if hit.date}
                      {formatRelativePast(hit.date)}
                    {:else}
                      -
                    {/if}
                  </span>

                  {#if !selectMode && hit.import_status === 'new'}
                    <div class="feed-hover-actions">
                      <button
                        type="button"
                        class="btn btn-compact"
                        disabled={isRowBusy || batchBusy !== null}
                        onclick={() => void executeQuickRowImport(hit)}
                      >
                        {isRowBusy ? '...' : 'Import'}
                      </button>
                      {#if canQuickSkip}
                        <button
                          type="button"
                          class="btn btn-ghost btn-compact"
                          disabled={isRowBusy || batchBusy !== null}
                          onclick={() => void executeQuickRowSkip(hit)}
                        >
                          Skip
                        </button>
                      {/if}
                    </div>
                  {/if}
                </div>
              </div>
            {/each}
          {/each}
        </div>

        {#if hasMore}
          <div class="feed-load-more">
            <button
              type="button"
              class="btn btn-sm"
              disabled={feedLoadingMore}
              onclick={() => fetchFeed({ refresh: false, append: true })}
            >
              {feedLoadingMore ? 'Loading older messages...' : 'Load older messages'}
            </button>
          </div>
        {/if}
      {/if}
    </div>
  {:else}
    <!-- ===================== M2 FOCUSED EMAIL READER ===================== -->
    <header class="canvas-topbar">
      <div class="canvas-topbar-inner">
        <div class="canvas-topbar-left">
          {#if isDesktopRail && showRailExpand}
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

          <button
            type="button"
            class="btn btn-ghost btn-sm topbar-back-btn"
            onclick={clearPreviewSelection}
          >
            <Icon name="arrow-left" size="sm" />
            <span>{feedHeadingLabel}</span>
          </button>

          {#if visibleMessages.length > 0 && selectedVisibleIndex >= 0}
            <span class="feed-topbar-sep" aria-hidden="true"></span>
            {@render renderReaderNav()}
          {/if}
        </div>

        {#if isDesktopRail && selectedHit}
          <div class="canvas-topbar-right">
            {@render renderDesktopTriageActions()}
          </div>
        {/if}
      </div>
    </header>

    <div class="feed-reader-frame {previewSwitching ? 'reader-paper-switching' : ''}">
      {@render renderPreviewBody()}
    </div>

    <!-- Mobile Thumb-Friendly Sticky Bottom Triage Dock -->
    {#if !isDesktopRail && selectedHit}
      <div class="mobile-triage-dock" role="region" aria-label="Email actions">
        {#if activeStatus === 'new'}
          <div class="mobile-triage-dock-left">
            {#if activeCanSkip}
              <button
                type="button"
                class="btn btn-sm"
                disabled={mutating !== null}
                onclick={executeReaderSkip}
              >
                {mutating === 'skip' ? 'Skipping...' : 'Skip'}
              </button>
            {/if}
            <button
              type="button"
              class="btn btn-sm {customizeOpen ? 'btn-active-subtle' : ''}"
              disabled={mutating !== null}
              onclick={() => (customizeOpen = !customizeOpen)}
            >
              Link...
            </button>
          </div>
          <div class="mobile-triage-dock-right">
            {@render renderDestSplitButton(
              'dock',
              mutating === 'import'
                ? 'Importing...'
                : activeIsChain
                  ? 'Import chain'
                  : 'Import',
              mutating !== null,
              true,
              () => void executeReaderImport(customizeOpen),
            )}
          </div>
        {:else if activeStatus === 'dismissed'}
          <div class="mobile-triage-dock-left">
            {#if activeCanSkip}
              <button
                type="button"
                class="btn btn-sm"
                disabled={mutating !== null}
                onclick={executeReaderRestore}
              >
                Restore
              </button>
            {/if}
            <button
              type="button"
              class="btn btn-sm {customizeOpen ? 'btn-active-subtle' : ''}"
              disabled={mutating !== null}
              onclick={() => (customizeOpen = !customizeOpen)}
            >
              Link...
            </button>
          </div>
          <div class="mobile-triage-dock-right">
            {@render renderDestSplitButton(
              'dock',
              mutating === 'import'
                ? 'Importing...'
                : activeIsChain
                  ? 'Import chain'
                  : 'Import',
              mutating !== null,
              true,
              () => void executeReaderImport(customizeOpen),
            )}
          </div>
        {:else if activeExistingItemId}
          <span class="feed-reader-status-copy">
            {activeStatus === 'archived' ? 'Archived' : 'Imported'}
          </span>
          <button
            type="button"
            class="btn btn-primary btn-sm"
            onclick={() => onOpenItem(activeExistingItemId)}
          >
            Open document
          </button>
        {/if}
      </div>
    {/if}
  {/if}

  {#if toast}
    <div
      class="feed-toast {selectedKey !== null && !isDesktopRail ? 'feed-toast-above-dock' : ''}"
      role="status"
      aria-live="polite"
    >
      <span>{toast.text}</span>
      <div class="feed-toast-actions">
        {#if toast.undoItems && toast.undoItems.length > 0}
          <button
            type="button"
            class="feed-toast-btn"
            disabled={toastUndoing}
            onclick={handleToastUndo}
          >
            {toastUndoing ? 'Undoing...' : 'Undo'}
          </button>
        {/if}
        {#if toast.openItemId}
          <button
            type="button"
            class="feed-toast-btn"
            onclick={() => {
              const id = toast?.openItemId;
              dismissToast();
              if (id) onOpenItem(id);
            }}
          >
            Open
          </button>
        {/if}
        <button
          type="button"
          class="feed-toast-close"
          aria-label="Dismiss"
          onclick={dismissToast}
        >
          <Icon name="close" size="sm" />
        </button>
      </div>
    </div>
  {/if}
</div>
