<script lang="ts">
  import { onMount } from 'svelte';
  import AuthView from './AuthView.svelte';
  import ConfirmModal from './ConfirmModal.svelte';
  import AppRail from './components/AppRail.svelte';
  import CirclesView from './components/CirclesView.svelte';
  import CommandPalette from './components/CommandPalette.svelte';
  import ContentReader from './components/ContentReader.svelte';
  import ContentTable from './components/ContentTable.svelte';
  import EmailFeed from './components/EmailFeed.svelte';
  import PaperlessEditor from './components/PaperlessEditor.svelte';
  import PeopleView from './components/PeopleView.svelte';
  import ShortcutsModal from './components/ShortcutsModal.svelte';
  import Icon from './Icon.svelte';
  import SourceEditor from './SourceEditor.svelte';
  import {
    buildLoginReturnTo,
    buildPermalink,
    defaultPermalinkState,
    parsePermalink,
    type PermalinkState,
  } from './lib/permalink';
  import {
    ApiError,
    apiRequest,
    copyValue,
    formatSourceSubtitle,
    getSourceKind,
    type AdminUserView,
    type AdminUsersListResponse,
    type AuditFilter,
    type AuthInfoResponse,
    type BusyKind,
    type CircleView,
    type CirclesListResponse,
    type ConfirmModalState,
    type ConsoleTab,
    type ContentBulkArchiveResponse,
    type ContentItemDetail,
    type ContentItemMutationResponse,
    type ContentItemSummary,
    type ContentItemsResponse,
    type ContentMode,
    type ContentOriginFilter,
    type ContentOverviewResponse,
    type AuthProviderInfo,
    type AuthProvidersResponse,
    type ContentSort,
    type ContentTagStat,
    type DraftResponse,
    type FeedStats,
    type FeedStatusFilter,
    type Flash,
    type HistoryViewMode,
    type ImportEmailOutcome,
    type ImporterLinkTarget,
    type ItemAclMutationResponse,
    type McpSessionView,
    type MeResponse,
    type MoveSpaceResponse,
    type PresetId,
    type PutSecretResponse,
    type ReaderSubTab,
    type SettingsTab,
    type Source,
    type SourceDefaults,
    type SourceDraft,
    type SourcePayload,
    type SourceTestResponse,
    type SyncOutcome,
    type TraversalCrumb,
  } from './types';

  const MAX_TAGS = 10;
  const MAX_TRAVERSAL_DEPTH = 20;

  // Auth & session state
  let loading = $state(true);
  let loadError = $state<string | null>(null);
  let circlesList = $state<CircleView[]>([]);
  let knownUsers = $state<string[]>([]);
  let circlesLoading = $state(false);
  let circlesError = $state<string | null>(null);
  let circlesIncludeArchived = $state(false);
  let circlesLoaded = $state(false);
  let circlesFetchSeq = 0;
  let peopleList = $state<AdminUserView[]>([]);
  let adminOwnedCircles = $state<string[]>([]);
  let peopleLoading = $state(false);
  let peopleError = $state<string | null>(null);
  let peopleLoaded = $state(false);
  let peopleFetchSeq = 0;
  let authenticated = $state(false);
  let user = $state('');
  let displayName = $state('');
  let targetSpace = $state('');
  let csrfToken = $state('');
  let isAdmin = $state(false);
  let canAccessVault = $state(false);
  let adminUiEnabled = $state(false);
  let oidcDisplayName = $state('SSO');
  let authProviders = $state<AuthProviderInfo[]>([]);
  let sourcesEnabled = $state(true);
  let defaults = $state<SourceDefaults>({
    max_initial_messages: 50,
    poll_interval_secs: 300,
  });
  let sources = $state<Source[]>([]);

  // Notices, URL & shell state
  let flash = $state<Flash | null>(null);
  let flashTimer: ReturnType<typeof setTimeout> | null = null;
  let signingOut = $state(false);
  let pendingDraftToken = $state<string | null>(null);
  let initialSearchForLogin = $state(
    typeof window !== 'undefined' ? window.location.search : '',
  );
  let initialPermalink: PermalinkState =
    typeof window !== 'undefined'
      ? parsePermalink(window.location.search)
      : defaultPermalinkState();
  let applyingPopstate = false;

  let activeTab = $state<ConsoleTab>('items');
  let settingsReturnPermalink = $state<PermalinkState | null>(null);
  let mobileSettingsRoot = $state(false);
  let selectedCircleSlug = $state<string | null>(null);
  let selectedPersonSlug = $state<string | null>(null);
  let isDesktopRail = $state(
    typeof window !== 'undefined' &&
      window.matchMedia('(min-width: 960px)').matches,
  );
  let isWideTocBase = $state(
    typeof window !== 'undefined' &&
      window.matchMedia('(min-width: 1180px)').matches,
  );
  let isCollapsedTocWide = $state(
    typeof window !== 'undefined' &&
      window.matchMedia('(min-width: 980px)').matches,
  );

  let railCollapsed = $state(false);
  let mobileDrawerOpen = $state(false);
  let commandPaletteOpen = $state(false);
  let shortcutsOpen = $state(false);
  let lightboxOpen = $state(false);
  let copyMenuOpen = $state(false);
  let peopleInviteModalOpen = $state(false);

  // Live Email Feed state
  let feedSourceId = $state<string | null>(null);
  let feedStatus = $state<FeedStatusFilter>('new');
  let feedQuery = $state('');
  let feedLinkTarget = $state<ImporterLinkTarget | null>(null);
  let feedExpanded = $state(false);
  let feedNewCount = $state<number | null>(null);
  let feedNewBySource = $state<Record<string, number>>({});
  let relationsReloadNonce = $state(0);
  let tableFilterFocusNonce = $state(0);
  let feedFilterFocusNonce = $state(0);

  // Sidebar expandable Spaces tree state
  let expandedSpaces = $state<Set<string>>(new Set());
  let spaceTagsBySpace = $state<Record<string, ContentTagStat[]>>({});
  let loadingSpaceTags = $state<Set<string>>(new Set());
  let sessionEpoch = 0;

  // Workspace overview stats & urgent <=30d expiry strip data
  let contentOverview = $state<ContentOverviewResponse | null>(null);
  let urgentExpiringItems = $state<ContentItemSummary[]>([]);
  let paletteFallbackRecent = $state<ContentItemSummary[]>([]);
  let overviewFetchSeq = 0;
  let urgentExpiringSeq = 0;

  // Content Collection Table state
  let contentItems = $state<ContentItemSummary[]>([]);
  let contentRelatedTags = $state<ContentTagStat[]>([]);
  let contentMode = $state<ContentMode>('browse');
  let contentLoading = $state(false);
  let contentLoadingMore = $state(false);
  let contentError = $state<string | null>(null);
  let contentHasMore = $state(false);
  let contentNextOffset = $state<number | null>(null);
  let contentLoaded = $state(false);
  let contentQuery = $state('');
  let contentSpace = $state('');
  let contentTags = $state<string[]>([]);
  let contentOrigin = $state<ContentOriginFilter>('');
  let contentSourcePrefix = $state('');
  let contentSourceLabel = $state('');
  let contentExpiring = $state(false);
  let contentIncludeArchived = $state(false);
  let contentSort = $state<ContentSort>('');
  let contentFetchSeq = 0;

  // Content Reader controlled state
  let activeItemId = $state<string | null>(null);
  let activeItem = $state<ContentItemDetail | null>(null);
  let activeItemLoading = $state(false);
  let activeItemSlow = $state(false);
  let activeItemLoadingMore = $state(false);
  let activeItemError = $state<string | null>(null);
  let activeItemMutating = $state(false);
  let activeItemMutationError = $state<string | null>(null);
  let bulkArchiving = $state(false);
  let readerSubTab = $state<ReaderSubTab>('read');
  let historyMode = $state<HistoryViewMode>('compare');
  let historyVersion = $state<number | null>(null);
  let historyCompareFrom = $state<number | null>(null);
  let traversalStack = $state<TraversalCrumb[]>([]);
  let itemFetchSeq = 0;
  let itemSlowTimer: ReturnType<typeof setTimeout> | null = null;
  const MAX_ITEM_CACHE = 24;
  const itemDetailCache = new Map<string, ContentItemDetail>();

  // Auth tab state
  let authData = $state<AuthInfoResponse | null>(null);
  let authLoading = $state(false);
  let authError = $state<string | null>(null);
  let authAuditFilter = $state<AuditFilter>('all');
  let revokingSessionId = $state<string | null>(null);
  let revokingAll = $state(false);

  // Per-source operational state
  let busyBySource = $state<Record<string, BusyKind>>({});
  let discoveredBySource = $state<Record<string, string[]>>({});
  let discoveredTagsBySource = $state<Record<string, string[]>>({});

  // Inline source editor state ('pick' => Level-3 Add connector catalog)
  let drawerMode = $state<'pick' | 'add' | 'add-paperless' | 'edit' | null>(null);
  let drawerSourceId = $state<string | null>(null);
  let editorInitialPreset = $state<PresetId>('gmail');
  let editorFocusPassword = $state(false);
  let drawerDraft = $state<SourceDraft | null>(null);
  let drawerDraftNotice = $state<string | null>(null);
  let drawerSaving = $state(false);
  let drawerError = $state<string | null>(null);

  // Confirmation modal state
  let confirmModal = $state<ConfirmModalState | null>(null);
  let confirmBusy = $state(false);

  const showTocRailViewport = $derived(
    isWideTocBase || (railCollapsed && isCollapsedTocWide),
  );

  const showPeopleTab = $derived(isAdmin && adminUiEnabled);

  const isSettingsTab = $derived(
    activeTab === 'auth' ||
      activeTab === 'ai' ||
      activeTab === 'sources' ||
      activeTab === 'circles' ||
      activeTab === 'people' ||
      activeTab === 'activity',
  );

  const userInitial = $derived(
    ((displayName.trim() || user.trim()).charAt(0) || '?').toUpperCase(),
  );

  const settingsSectionTitle = $derived.by(() => {
    if (activeTab === 'ai') return 'AI Clients';
    if (activeTab === 'sources') return 'Connectors';
    if (activeTab === 'circles') return 'Circles';
    if (activeTab === 'people') return 'People';
    if (activeTab === 'activity') return 'Activity & Keys';
    return 'Account';
  });

  const signInButtonLabel = $derived.by(() => {
    const label = oidcDisplayName.trim();
    return label ? `Sign in with ${label}` : 'Sign in';
  });

  const mobileAiSubtitle = $derived.by(() => {
    const names = (authData?.mcp_sessions ?? [])
      .map((s) => s.client_name?.trim() || s.client_id)
      .filter(Boolean);
    if (names.length === 0) return 'MCP endpoint & OAuth clients';
    const shown = names.slice(0, 2).join(', ');
    return names.length > 2 ? `${shown}, ...` : shown;
  });

  const mobileConnectorsSubtitle = $derived.by(() => {
    if (sources.length === 0) return 'Connect a read-only mailbox';
    const shown = sources
      .slice(0, 2)
      .map((s) => s.name)
      .join(', ');
    return sources.length > 2 ? `${shown}, ...` : shown;
  });

  const mobileCirclesSubtitle = $derived.by(() => {
    const activeNames = circlesLoaded
      ? circlesList.filter((c) => c.archived_at === null).map((c) => c.name)
      : (contentOverview?.circles ?? []).map((c) => c.circle);
    if (activeNames.length === 0) return 'Shared spaces & access';
    const shown = activeNames.slice(0, 3).join(', ');
    return activeNames.length > 3 ? `${shown}, ...` : shown;
  });

  const scopedUrgentItems = $derived.by(() =>
    contentSpace
      ? urgentExpiringItems.filter((item) => item.space === contentSpace)
      : urgentExpiringItems,
  );

  const expiredCount = $derived(
    scopedUrgentItems.filter((item) => item.days_left !== null && item.days_left < 0).length,
  );

  const expiringSoon30Count = $derived(
    scopedUrgentItems.filter((item) => item.days_left !== null && item.days_left >= 0).length,
  );

  const paletteRecentItems = $derived(
    contentItems.length > 0
      ? contentItems.slice(0, 5)
      : paletteFallbackRecent,
  );

  function currentPermalinkState(): PermalinkState {
    return {
      tab: activeTab,
      space: contentSpace,
      tags: contentTags,
      q: activeTab === 'feed' ? feedQuery : contentQuery,
      origin: contentOrigin,
      src: contentSourcePrefix,
      expiring: contentExpiring,
      archived: contentIncludeArchived,
      sort: contentSort,
      item: activeTab === 'items' ? activeItemId : null,
      mode: 'split',
      view: readerSubTab,
      v: historyVersion,
      cmp: historyCompareFrom,
      hmode: historyMode,
      source:
        activeTab === 'feed'
          ? feedSourceId
          : drawerMode === 'pick' || drawerMode === 'add' || drawerMode === 'add-paperless'
            ? 'new'
            : drawerMode === 'edit'
              ? drawerSourceId
              : null,
      circle: activeTab === 'circles' ? selectedCircleSlug : null,
      person: activeTab === 'people' ? selectedPersonSlug : null,
      feedStatus,
      link: activeTab === 'feed' ? (feedLinkTarget?.id ?? null) : null,
      audit: authAuditFilter,
      draft: pendingDraftToken,
    };
  }

  function syncUrl(mode: 'push' | 'replace') {
    if (applyingPopstate || !authenticated || typeof window === 'undefined') return;
    const target = buildPermalink(currentPermalinkState());
    const current = window.location.pathname + window.location.search;
    if (target === current) return;
    if (mode === 'push') {
      window.history.pushState(null, '', target);
    } else {
      window.history.replaceState(null, '', target);
    }
    initialSearchForLogin = window.location.search;
  }

  function resolveSourceLabel(prefix: string): string {
    if (!prefix) return '';
    const lower = prefix.toLowerCase();
    const matched = sources.find((s) =>
      s.id.replace(/-/g, '').toLowerCase().startsWith(lower),
    );
    return matched ? matched.name : 'Email source';
  }

  function clearActiveItemState() {
    itemFetchSeq++;
    activeItemId = null;
    activeItem = null;
    activeItemError = null;
    activeItemMutationError = null;
    activeItemLoading = false;
    activeItemSlow = false;
    activeItemLoadingMore = false;
    if (itemSlowTimer !== null) {
      clearTimeout(itemSlowTimer);
      itemSlowTimer = null;
    }
    resetReaderLocalForNewItem();
    traversalStack = [];
    lightboxOpen = false;
    copyMenuOpen = false;
  }

  function applyPermalinkState(
    st: PermalinkState,
    options: { preserveTraversal?: boolean } = {},
  ) {
    applyingPopstate = true;
    try {
      const targetTab: ConsoleTab =
        (st.tab === 'sources' || st.tab === 'feed') && !sourcesEnabled
          ? 'items'
          : st.tab === 'people' && !showPeopleTab
            ? 'auth'
            : st.tab;
      const prevFiltersKey = JSON.stringify([
        contentSpace,
        contentTags,
        contentQuery,
        contentOrigin,
        contentSourcePrefix,
        contentExpiring,
        contentIncludeArchived,
        contentSort,
      ]);

      activeTab = targetTab;
      if (targetTab !== 'feed') {
        contentQuery = st.q;
      }
      contentSpace = st.space;
      contentTags = st.tags;
      contentOrigin = st.origin;
      contentSourcePrefix = st.src;
      contentSourceLabel = resolveSourceLabel(st.src);
      contentExpiring = st.expiring && !st.q;
      contentIncludeArchived = st.archived;
      contentSort = st.sort;
      readerSubTab = st.view;
      historyMode = st.hmode;
      historyVersion = st.v;
      historyCompareFrom = st.cmp;
      authAuditFilter = st.audit;

      if (!options.preserveTraversal) {
        traversalStack = [];
      }

      if (targetTab === 'feed') {
        drawerMode = null;
        drawerSourceId = null;
        clearActiveItemState();
        feedSourceId =
          st.source && st.source !== 'new' && sources.some((s) => s.id.toLowerCase() === st.source)
            ? sources.find((s) => s.id.toLowerCase() === st.source)?.id ?? null
            : null;
        if (feedSourceId !== null) {
          feedExpanded = true;
        }
        feedStatus = st.feedStatus;
        feedQuery = st.q;
        if (st.link) {
          if (!feedLinkTarget || feedLinkTarget.id !== st.link) {
            void hydrateFeedLinkTarget(st.link);
          }
        } else {
          feedLinkTarget = null;
        }
        if (!contentOverview) void loadContentOverview('', []);
      } else if (targetTab === 'items') {
        drawerMode = null;
        drawerSourceId = null;
        const nextFiltersKey = JSON.stringify([
          contentSpace,
          contentTags,
          contentQuery,
          contentOrigin,
          contentSourcePrefix,
          contentExpiring,
          contentIncludeArchived,
          contentSort,
        ]);

        if (st.item) {
          if (st.item !== activeItemId || !activeItem) {
            void openContentItem(st.item);
          }
          if (!contentOverview) {
            void loadContentOverview('', []);
          }
        } else {
          if (activeItemId !== null) {
            clearActiveItemState();
          }
          if (!contentLoaded || prevFiltersKey !== nextFiltersKey) {
            void Promise.all([
              loadContentOverview(contentSpace, contentTags),
              loadContentItems(true),
            ]);
          } else if (!contentOverview) {
            void loadContentOverview(contentSpace, contentTags);
          }
        }
      } else if (targetTab === 'circles') {
        mobileSettingsRoot = false;
        drawerMode = null;
        drawerSourceId = null;
        feedLinkTarget = null;
        selectedCircleSlug = st.circle;
        selectedPersonSlug = null;
        clearActiveItemState();
        if (!contentOverview) void loadContentOverview('', []);
        void loadCircles(circlesIncludeArchived);
      } else if (targetTab === 'people') {
        mobileSettingsRoot = false;
        drawerMode = null;
        drawerSourceId = null;
        feedLinkTarget = null;
        selectedCircleSlug = null;
        selectedPersonSlug = st.person;
        clearActiveItemState();
        if (!contentOverview) void loadContentOverview('', []);
        void loadPeople();
      } else if (targetTab === 'sources') {
        mobileSettingsRoot = false;
        selectedCircleSlug = null;
        selectedPersonSlug = null;
        clearActiveItemState();
        if (!contentOverview) void loadContentOverview('', []);
        if (st.source === 'new') {
          drawerMode = 'pick';
          drawerSourceId = null;
          editorInitialPreset = 'gmail';
          editorFocusPassword = false;
          drawerDraft = null;
          drawerDraftNotice = null;
          drawerError = null;
        } else if (st.source) {
          const found = sources.find((s) => s.id.toLowerCase() === st.source);
          if (found) {
            drawerMode = 'edit';
            drawerSourceId = found.id;
            editorFocusPassword = false;
            drawerDraft = null;
            drawerDraftNotice = null;
            drawerError = null;
          } else {
            drawerMode = null;
            drawerSourceId = null;
          }
        } else {
          drawerMode = null;
          drawerSourceId = null;
        }
      } else if (targetTab === 'auth' || targetTab === 'ai' || targetTab === 'activity') {
        mobileSettingsRoot = false;
        selectedCircleSlug = null;
        selectedPersonSlug = null;
        clearActiveItemState();
        if (!contentOverview) void loadContentOverview('', []);
        drawerMode = null;
        drawerSourceId = null;
        if (!authData && !authLoading) {
          void loadAuth();
        }
      }
    } finally {
      applyingPopstate = false;
    }
  }

  $effect(() => {
    if (typeof window === 'undefined') return;
    const mqRail = window.matchMedia('(min-width: 960px)');
    const mqTocWide = window.matchMedia('(min-width: 1180px)');
    const mqTocCollapsed = window.matchMedia('(min-width: 980px)');

    isDesktopRail = mqRail.matches;
    isWideTocBase = mqTocWide.matches;
    isCollapsedTocWide = mqTocCollapsed.matches;

    const onRail = (e: MediaQueryListEvent) => {
      isDesktopRail = e.matches;
      if (e.matches) {
        mobileDrawerOpen = false;
        mobileSettingsRoot = false;
      }
    };
    const onTocWide = (e: MediaQueryListEvent) => {
      isWideTocBase = e.matches;
    };
    const onTocCollapsed = (e: MediaQueryListEvent) => {
      isCollapsedTocWide = e.matches;
    };

    mqRail.addEventListener('change', onRail);
    mqTocWide.addEventListener('change', onTocWide);
    mqTocCollapsed.addEventListener('change', onTocCollapsed);
    return () => {
      mqRail.removeEventListener('change', onRail);
      mqTocWide.removeEventListener('change', onTocWide);
      mqTocCollapsed.removeEventListener('change', onTocCollapsed);
    };
  });

  $effect(() => {
    if (typeof window === 'undefined') return;
    const onPopState = () => {
      initialSearchForLogin = window.location.search;
      if (!authenticated) return;
      const parsed = parsePermalink(window.location.search);
      applyPermalinkState(parsed);
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  });

  function loginHrefForProvider(providerId?: string): string {
    const returnTo = buildLoginReturnTo(initialSearchForLogin);
    const params = new URLSearchParams();
    if (providerId) params.set('provider', providerId);
    if (returnTo !== '/') params.set('return_to', returnTo);
    const qs = params.toString();
    return qs ? `/login?${qs}` : '/login';
  }

  const loginHref = $derived.by(() => loginHrefForProvider());

  async function loadAuthProviders() {
    try {
      const data = await request<AuthProvidersResponse>('/api/auth/providers');
      authProviders = Array.isArray(data.providers) ? data.providers : [];
    } catch {
      // Keep fallback single-provider button driven by /api/me oidc_display_name.
    }
  }

  const drawerSource = $derived(
    drawerSourceId ? sources.find((s) => s.id === drawerSourceId) ?? null : null,
  );

  const sourceNames = $derived(new Map(sources.map((s) => [s.id, s.name])));
  const hasSourceErrors = $derived(sources.some((s) => Boolean(s.last_error)));
  const canImportFromEmail = $derived(sourcesEnabled && sources.length > 0);

  const showMobileTopBar = $derived(
    !isDesktopRail &&
      !isSettingsTab &&
      activeTab !== 'feed' &&
      !(activeTab === 'items' && activeItemId !== null),
  );

  const mobileBarTitle = $derived.by(() => {
    if (isSettingsTab) return 'Settings';
    if (contentSpace) return contentSpace;
    if (contentExpiring) return 'Expiring soon';
    if (contentIncludeArchived) return 'Archived';
    if (contentSourcePrefix) return contentSourceLabel || 'Email source';
    return 'All spaces';
  });

  function showFlash(kind: 'ok' | 'err', text: string) {
    if (flashTimer !== null) {
      clearTimeout(flashTimer);
      flashTimer = null;
    }
    flash = { kind, text };
    if (kind === 'ok') {
      flashTimer = setTimeout(() => {
        flash = null;
        flashTimer = null;
      }, 8000);
    }
  }

  function dismissFlash() {
    if (flashTimer !== null) {
      clearTimeout(flashTimer);
      flashTimer = null;
    }
    flash = null;
  }

  function resetToSignedOut(clearUrl = false, fetchProviders = true) {
    authenticated = false;
    user = '';
    targetSpace = '';
    csrfToken = '';
    sources = [];
    discoveredBySource = {};
    contentOverview = null;
    urgentExpiringItems = [];
    paletteFallbackRecent = [];
    settingsReturnPermalink = null;
    mobileSettingsRoot = false;
    selectedCircleSlug = null;
    selectedPersonSlug = null;
    peopleInviteModalOpen = false;
    displayName = '';
    isAdmin = false;
    canAccessVault = false;
    adminUiEnabled = false;
    overviewFetchSeq++;
    urgentExpiringSeq++;
    expandedSpaces = new Set();
    spaceTagsBySpace = {};
    loadingSpaceTags = new Set();
    sessionEpoch++;
    contentItems = [];
    contentRelatedTags = [];
    contentMode = 'browse';
    contentLoading = false;
    contentLoadingMore = false;
    contentError = null;
    contentHasMore = false;
    contentNextOffset = null;
    contentLoaded = false;
    contentQuery = '';
    contentSpace = '';
    contentTags = [];
    contentOrigin = '';
    contentSourcePrefix = '';
    contentSourceLabel = '';
    contentExpiring = false;
    contentIncludeArchived = false;
    contentSort = '';
    contentFetchSeq++;
    clearActiveItemState();
    activeItemMutating = false;
    bulkArchiving = false;
    itemDetailCache.clear();
    railCollapsed = false;
    mobileDrawerOpen = false;
    commandPaletteOpen = false;
    shortcutsOpen = false;
    feedSourceId = null;
    feedStatus = 'new';
    feedQuery = '';
    feedLinkTarget = null;
    feedExpanded = false;
    feedNewCount = null;
    feedNewBySource = {};
    relationsReloadNonce = 0;
    authData = null;
    authError = null;
    authAuditFilter = 'all';
    circlesList = [];
    knownUsers = [];
    circlesLoading = false;
    circlesError = null;
    circlesIncludeArchived = false;
    circlesLoaded = false;
    circlesFetchSeq++;
    peopleList = [];
    adminOwnedCircles = [];
    peopleLoading = false;
    peopleError = null;
    peopleLoaded = false;
    peopleFetchSeq++;
    confirmModal = null;
    drawerMode = null;
    drawerSourceId = null;
    drawerDraft = null;
    drawerDraftNotice = null;
    drawerError = null;
    activeTab = 'items';
    document.title = 'lifecontext';
    if (clearUrl && typeof window !== 'undefined') {
      window.history.replaceState(null, '', '/');
      initialSearchForLogin = '';
    } else if (typeof window !== 'undefined') {
      initialSearchForLogin = window.location.search;
    }
    if (fetchProviders && typeof window !== 'undefined' && authProviders.length === 0) {
      void loadAuthProviders();
    }
  }

  async function request<T>(
    path: string,
    options: { method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'; body?: unknown } = {},
  ): Promise<T> {
    try {
      return await apiRequest<T>(path, { ...options, csrfToken });
    } catch (err) {
      if (err instanceof ApiError && err.status === 401 && authenticated) {
        resetToSignedOut(false);
      }
      throw err;
    }
  }

  async function loadContentOverview(
    space = contentSpace,
    tags = contentTags,
  ) {
    const seq = ++overviewFetchSeq;
    try {
      const params = new URLSearchParams();
      if (space) params.set('space', space);
      if (tags.length > 0) params.set('tags', tags.join(','));
      const qs = params.toString();
      const overview = await request<ContentOverviewResponse>(
        `/api/content/overview${qs ? `?${qs}` : ''}`,
      );
      if (seq !== overviewFetchSeq) return;
      contentOverview = overview;
      if (space && tags.length === 0) {
        spaceTagsBySpace = { ...spaceTagsBySpace, [space]: overview.tags };
      }
    } catch {
      // Non-fatal; main view renders any error
    }
  }

  async function loadUrgentExpiring() {
    const seq = ++urgentExpiringSeq;
    try {
      const res = await request<ContentItemsResponse>(
        '/api/content/items?expiring_days=30&sort=expiring&limit=20',
      );
      if (seq !== urgentExpiringSeq) return;
      urgentExpiringItems = res.items;
    } catch {
      // Non-fatal; passive strip simply stays hidden on failure
    }
  }

  async function handleToggleSpaceExpand(space: string) {
    const next = new Set(expandedSpaces);
    if (next.has(space)) {
      next.delete(space);
      expandedSpaces = next;
      return;
    }
    next.add(space);
    expandedSpaces = next;

    if (space in spaceTagsBySpace || loadingSpaceTags.has(space)) {
      return;
    }

    const epoch = sessionEpoch;
    const nextLoading = new Set(loadingSpaceTags);
    nextLoading.add(space);
    loadingSpaceTags = nextLoading;

    try {
      const res = await request<ContentOverviewResponse>(
        `/api/content/overview?space=${encodeURIComponent(space)}`,
      );
      if (epoch !== sessionEpoch || !authenticated) return;
      spaceTagsBySpace = { ...spaceTagsBySpace, [space]: res.tags };
    } catch {
      // Leave uncached so user can retry on next expand
    } finally {
      if (epoch === sessionEpoch) {
        const after = new Set(loadingSpaceTags);
        after.delete(space);
        loadingSpaceTags = after;
      }
    }
  }

  function buildContentItemsUrl(offset = 0): string {
    const params = new URLSearchParams();
    const q = contentQuery.trim();
    if (q) params.set('q', q);
    if (contentSpace) params.set('space', contentSpace);
    if (contentTags.length > 0) params.set('tags', contentTags.join(','));
    if (contentOrigin) params.set('origin', contentOrigin);
    if (contentSourcePrefix) params.set('source_prefix', contentSourcePrefix);
    if (!q && contentExpiring) params.set('expiring_days', '90');
    if (contentIncludeArchived) params.set('include_archived', 'true');
    if (contentSort) params.set('sort', contentSort);
    params.set('limit', '30');
    params.set('offset', String(offset));
    return `/api/content/items?${params.toString()}`;
  }

  async function loadContentItems(reset = true) {
    const seq = ++contentFetchSeq;
    if (reset) {
      contentLoading = true;
      contentError = null;
    } else {
      contentLoadingMore = true;
    }
    try {
      const offset = reset ? 0 : (contentNextOffset ?? contentItems.length);
      const res = await request<ContentItemsResponse>(buildContentItemsUrl(offset));
      if (seq !== contentFetchSeq) return;
      contentMode = res.mode;
      contentItems = reset ? res.items : [...contentItems, ...res.items];
      contentRelatedTags = res.related_tags ?? [];
      contentHasMore = res.has_more;
      contentNextOffset = res.next_offset;
      contentLoaded = true;
    } catch (err) {
      if (seq !== contentFetchSeq) return;
      contentError =
        err instanceof Error ? err.message : 'Failed to load documents.';
    } finally {
      if (seq === contentFetchSeq) {
        contentLoading = false;
        contentLoadingMore = false;
      }
    }
  }

  async function loadContentInitial() {
    await Promise.all([
      loadContentOverview(contentSpace, contentTags),
      loadContentItems(true),
    ]);
  }

  function cacheItemDetail(detail: ContentItemDetail) {
    if (itemDetailCache.has(detail.id)) {
      itemDetailCache.delete(detail.id);
    }
    itemDetailCache.set(detail.id, detail);
    if (itemDetailCache.size > MAX_ITEM_CACHE) {
      const oldestKey = itemDetailCache.keys().next().value;
      if (oldestKey !== undefined) itemDetailCache.delete(oldestKey);
    }
  }

  async function openContentItem(id: string) {
    const seq = ++itemFetchSeq;
    activeItemId = id;
    activeItemError = null;
    activeItemMutationError = null;
    if (itemSlowTimer !== null) {
      clearTimeout(itemSlowTimer);
      itemSlowTimer = null;
    }
    activeItemSlow = false;

    const cached = itemDetailCache.get(id);
    if (cached) {
      activeItem = cached;
      activeItemLoading = false;
      if (typeof window !== 'undefined') window.scrollTo({ top: 0 });
    } else {
      activeItemLoading = true;
      itemSlowTimer = setTimeout(() => {
        if (seq === itemFetchSeq) activeItemSlow = true;
      }, 150);
    }

    try {
      if (!circlesLoaded && !circlesLoading) {
        void loadCircles(circlesIncludeArchived);
      }
      const detail = await request<ContentItemDetail>(
        `/api/content/items/${encodeURIComponent(id)}?body_offset=0&max_body_chars=50000&include_archived=true`,
      );
      if (seq !== itemFetchSeq) return;
      cacheItemDetail(detail);
      activeItem = detail;
      if (!cached && typeof window !== 'undefined') {
        window.scrollTo({ top: 0 });
      }
    } catch (err) {
      if (seq !== itemFetchSeq) return;
      if (!cached || (err instanceof ApiError && err.status === 404)) {
        itemDetailCache.delete(id);
        activeItem = null;
      }
      activeItemError =
        err instanceof Error ? err.message : 'Failed to load document.';
    } finally {
      if (seq === itemFetchSeq) {
        if (itemSlowTimer !== null) {
          clearTimeout(itemSlowTimer);
          itemSlowTimer = null;
        }
        activeItemLoading = false;
        activeItemSlow = false;
      }
    }
  }

  function resetReaderLocalForNewItem() {
    readerSubTab = 'read';
    historyMode = 'compare';
    historyVersion = null;
    historyCompareFrom = null;
  }

  async function hydrateFeedLinkTarget(docId: string) {
    const epoch = sessionEpoch;
    try {
      const detail = await request<ContentItemDetail>(
        `/api/content/items/${encodeURIComponent(docId)}?body_offset=0&max_body_chars=1000&include_archived=true`,
      );
      if (epoch !== sessionEpoch || !authenticated) return;
      feedLinkTarget = { id: detail.id, title: detail.title, space: detail.space };
    } catch {
      if (epoch === sessionEpoch) feedLinkTarget = null;
    }
  }

  function openEmailFeed(
    options: {
      sourceId?: string | null;
      linkTarget?: ImporterLinkTarget | null;
      status?: FeedStatusFilter;
      query?: string;
    } = {},
  ) {
    mobileDrawerOpen = false;
    commandPaletteOpen = false;
    if (drawerMode !== null) closeDrawer(false);
    clearActiveItemState();
    activeTab = 'feed';
    feedSourceId = options.sourceId ?? null;
    if (feedSourceId !== null) {
      feedExpanded = true;
    }
    feedLinkTarget = options.linkTarget ?? null;
    if (options.status) feedStatus = options.status;
    else feedStatus = 'new';
    feedQuery = (options.query ?? '').trim();
    syncUrl('push');
    if (!contentOverview) void loadContentOverview('', []);
    if (typeof window !== 'undefined') window.scrollTo({ top: 0 });
  }

  function handleBackFromFeedLink() {
    const target = feedLinkTarget;
    feedLinkTarget = null;
    if (target) {
      handleOpenDocument(target.id);
    } else {
      handleRailAllItems();
    }
  }

  function handleFeedSourceChange(nextSourceId: string | null) {
    feedSourceId = nextSourceId;
    if (nextSourceId !== null) {
      feedExpanded = true;
    }
    syncUrl('replace');
  }

  function handleFeedStatsChange(stats: FeedStats) {
    feedNewCount = stats.totalNew;
    feedNewBySource = stats.bySource;
  }

  function handleFeedStatusChange(nextStatus: FeedStatusFilter) {
    feedStatus = nextStatus;
    syncUrl('replace');
  }

  function handleFeedQueryChange(nextQ: string) {
    feedQuery = nextQ;
    syncUrl('replace');
  }

  function handleEmailImported(
    _outcome: ImportEmailOutcome,
    linked: ImporterLinkTarget | null,
  ) {
    contentLoaded = false;
    spaceTagsBySpace = {};
    void loadContentOverview(contentSpace, contentTags);
    void loadUrgentExpiring();
    if (linked && activeItemId === linked.id) {
      relationsReloadNonce++;
    }
  }

  function handleOpenDocument(id: string) {
    mobileDrawerOpen = false;
    feedLinkTarget = null;
    if (drawerMode !== null) closeDrawer(false);
    activeTab = 'items';
    traversalStack = [];
    resetReaderLocalForNewItem();
    void openContentItem(id);
    syncUrl('push');
  }

  function handleOpenRelatedItem(id: string) {
    if (activeItem && activeItem.id !== id) {
      const next = [
        ...traversalStack,
        { id: activeItem.id, title: activeItem.title },
      ];
      traversalStack =
        next.length > MAX_TRAVERSAL_DEPTH
          ? next.slice(next.length - MAX_TRAVERSAL_DEPTH)
          : next;
    }
    activeTab = 'items';
    resetReaderLocalForNewItem();
    void openContentItem(id);
    syncUrl('push');
  }

  function handleNavigatePermalink(href: string) {
    const qIdx = href.indexOf('?');
    if (qIdx === -1) return;
    const next = parsePermalink(href.slice(qIdx));
    next.draft = null;
    const preserveTraversal =
      next.tab === 'items' &&
      next.item !== null &&
      activeItem !== null &&
      next.item !== activeItem.id;
    if (preserveTraversal && activeItem) {
      const stack = [
        ...traversalStack,
        { id: activeItem.id, title: activeItem.title },
      ];
      traversalStack =
        stack.length > MAX_TRAVERSAL_DEPTH
          ? stack.slice(stack.length - MAX_TRAVERSAL_DEPTH)
          : stack;
    }
    applyPermalinkState(next, { preserveTraversal });
    syncUrl('push');
  }

  function handlePopTraversal() {
    if (traversalStack.length === 0) return;
    const prev = traversalStack[traversalStack.length - 1];
    traversalStack = traversalStack.slice(0, -1);
    resetReaderLocalForNewItem();
    void openContentItem(prev.id);
    syncUrl('push');
  }

  async function loadMoreItemBody() {
    if (!activeItem || !activeItem.body_truncated || activeItemLoadingMore) return;
    const targetId = activeItem.id;
    const nextOffset = activeItem.next_body_offset ?? activeItem.body.length;
    activeItemLoadingMore = true;
    activeItemError = null;
    try {
      const chunk = await request<ContentItemDetail>(
        `/api/content/items/${encodeURIComponent(targetId)}?body_offset=${nextOffset}&max_body_chars=50000&include_archived=true`,
      );
      if (activeItem && activeItem.id === targetId) {
        activeItem = {
          ...chunk,
          body: `${activeItem.body}${chunk.body}`,
          body_offset: 0,
        };
      }
    } catch (err) {
      activeItemError =
        err instanceof Error ? err.message : 'Failed to load remaining content.';
    } finally {
      activeItemLoadingMore = false;
    }
  }

  function closeContentReader(pushHistory = true) {
    clearActiveItemState();
    if (pushHistory) syncUrl('push');
    if (activeTab === 'items' && !contentLoaded && !contentLoading) {
      void loadContentInitial();
    }
  }

  async function handleArchiveItem(
    target: ContentItemDetail,
    reason?: string,
  ): Promise<boolean> {
    if (activeItemMutating) return false;
    activeItemMutating = true;
    activeItemMutationError = null;
    try {
      const body: Record<string, unknown> = {
        expected_version: target.version,
      };
      if (reason) body.reason = reason;
      const res = await request<ContentItemMutationResponse>(
        `/api/content/items/${encodeURIComponent(target.id)}/archive`,
        { method: 'POST', body },
      );
      itemDetailCache.delete(target.id);
      if (activeItem && activeItem.id === target.id) {
        activeItem = {
          ...activeItem,
          version: res.version,
          archived_at: res.archived_at,
        };
        cacheItemDetail(activeItem);
      }
      spaceTagsBySpace = {};
      await Promise.all([
        loadContentOverview(contentSpace, contentTags),
        loadContentItems(true),
        loadUrgentExpiring(),
      ]);
      showFlash(
        'ok',
        res.changed
          ? `Archived "${target.title}".`
          : `"${target.title}" is already archived.`,
      );
      return true;
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to archive item.';
      if (err instanceof ApiError && err.status === 409) {
        itemDetailCache.delete(target.id);
        await openContentItem(target.id);
      }
      activeItemMutationError = msg;
      return false;
    } finally {
      activeItemMutating = false;
    }
  }

  async function handleRestoreItem(
    target: ContentItemDetail,
    reason?: string,
  ): Promise<boolean> {
    if (activeItemMutating) return false;
    activeItemMutating = true;
    activeItemMutationError = null;
    try {
      const body: Record<string, unknown> = {
        expected_version: target.version,
      };
      if (reason) body.reason = reason;
      const res = await request<ContentItemMutationResponse>(
        `/api/content/items/${encodeURIComponent(target.id)}/restore`,
        { method: 'POST', body },
      );
      itemDetailCache.delete(target.id);
      if (activeItem && activeItem.id === target.id) {
        activeItem = {
          ...activeItem,
          version: res.version,
          archived_at: res.archived_at,
        };
        cacheItemDetail(activeItem);
      }
      spaceTagsBySpace = {};
      await Promise.all([
        loadContentOverview(contentSpace, contentTags),
        loadContentItems(true),
        loadUrgentExpiring(),
      ]);
      showFlash(
        'ok',
        res.changed
          ? `Restored "${target.title}".`
          : `"${target.title}" is already active.`,
      );
      return true;
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to restore item.';
      if (err instanceof ApiError && err.status === 409) {
        itemDetailCache.delete(target.id);
        await openContentItem(target.id);
      }
      activeItemMutationError = msg;
      return false;
    } finally {
      activeItemMutating = false;
    }
  }

  async function handleBulkArchive(
    ids: string[],
    reason?: string,
  ): Promise<ContentBulkArchiveResponse | null> {
    if (bulkArchiving || ids.length === 0) return null;
    bulkArchiving = true;
    try {
      const body: Record<string, unknown> = { ids };
      if (reason) body.reason = reason;
      const res = await request<ContentBulkArchiveResponse>(
        '/api/content/items/bulk-archive',
        { method: 'POST', body },
      );
      for (const id of res.archived_ids) {
        itemDetailCache.delete(id);
      }
      spaceTagsBySpace = {};
      const refreshes: Promise<unknown>[] = [
        loadContentOverview(contentSpace, contentTags),
        loadContentItems(true),
        loadUrgentExpiring(),
      ];
      if (activeItemId && res.archived_ids.includes(activeItemId)) {
        refreshes.push(openContentItem(activeItemId));
      }
      await Promise.all(refreshes);

      const parts: string[] = [];
      if (res.archived_ids.length > 0) {
        parts.push(
          `Archived ${res.archived_ids.length} ${res.archived_ids.length === 1 ? 'item' : 'items'}`,
        );
      }
      if (res.already_archived_ids.length > 0) {
        parts.push(`${res.already_archived_ids.length} already archived`);
      }
      if (res.skipped_ids.length > 0) {
        parts.push(`${res.skipped_ids.length} skipped`);
      }
      showFlash(
        'ok',
        parts.length > 0 ? `${parts.join(' \u00B7 ')}.` : 'No items changed.',
      );
      return res;
    } finally {
      bulkArchiving = false;
    }
  }

  // AppRail & Palette navigation handlers
  function enterCollectionScope() {
    mobileDrawerOpen = false;
    feedLinkTarget = null;
    if (drawerMode !== null) closeDrawer(false);
    clearActiveItemState();
    activeTab = 'items';
  }

  function handleRailAllItems() {
    enterCollectionScope();
    contentQuery = '';
    contentSpace = '';
    contentTags = [];
    contentOrigin = '';
    contentSourcePrefix = '';
    contentSourceLabel = '';
    contentExpiring = false;
    contentIncludeArchived = false;
    contentSort = '';
    syncUrl('push');
    void Promise.all([loadContentOverview('', []), loadContentItems(true)]);
  }

  function handleRailExpiring() {
    enterCollectionScope();
    contentQuery = '';
    contentSpace = '';
    contentTags = [];
    contentOrigin = '';
    contentSourcePrefix = '';
    contentSourceLabel = '';
    contentExpiring = true;
    contentIncludeArchived = false;
    contentSort = '';
    syncUrl('push');
    void Promise.all([loadContentOverview('', []), loadContentItems(true)]);
  }

  function handleRailArchived() {
    enterCollectionScope();
    contentQuery = '';
    contentSpace = '';
    contentTags = [];
    contentOrigin = '';
    contentSourcePrefix = '';
    contentSourceLabel = '';
    contentExpiring = false;
    contentIncludeArchived = true;
    contentSort = '';
    syncUrl('push');
    void Promise.all([loadContentOverview('', []), loadContentItems(true)]);
  }

  function handleRailSpace(space: string) {
    enterCollectionScope();
    contentQuery = '';
    contentSpace = space;
    contentTags = [];
    contentOrigin = '';
    contentSourcePrefix = '';
    contentSourceLabel = '';
    contentExpiring = false;
    contentIncludeArchived = false;
    contentSort = '';
    syncUrl('push');
    void Promise.all([loadContentOverview(space, []), loadContentItems(true)]);
  }

  function handleRailSpaceTag(space: string, tag: string) {
    enterCollectionScope();
    contentQuery = '';
    contentSpace = space;
    contentTags = [tag.trim().toLowerCase()];
    contentOrigin = '';
    contentSourcePrefix = '';
    contentSourceLabel = '';
    contentExpiring = false;
    contentIncludeArchived = false;
    contentSort = '';
    syncUrl('push');
    void Promise.all([
      loadContentOverview(space, contentTags),
      loadContentItems(true),
    ]);
  }

  function handlePaletteSearchAll(q: string) {
    enterCollectionScope();
    contentQuery = q.trim();
    contentSpace = '';
    contentTags = [];
    contentOrigin = '';
    contentSourcePrefix = '';
    contentSourceLabel = '';
    contentExpiring = false;
    contentIncludeArchived = false;
    contentSort = '';
    syncUrl('push');
    void Promise.all([loadContentOverview('', []), loadContentItems(true)]);
  }

  function openCommandPalette() {
    mobileDrawerOpen = false;
    shortcutsOpen = false;
    commandPaletteOpen = true;
    if (paletteFallbackRecent.length === 0 && contentItems.length === 0) {
      void request<ContentItemsResponse>('/api/content/items?sort=updated&limit=6')
        .then((res) => {
          if (authenticated && paletteFallbackRecent.length === 0) {
            paletteFallbackRecent = res.items;
          }
        })
        .catch(() => {});
    }
  }

  function handleContentSearchChange(value: string) {
    contentQuery = value;
    if (value.trim()) contentExpiring = false;
    syncUrl('replace');
    void loadContentItems(true);
  }

  function handleAddTag(tag: string) {
    const clean = tag.trim().toLowerCase();
    if (!clean || contentTags.includes(clean) || contentTags.length >= MAX_TAGS) {
      return;
    }
    contentTags = [...contentTags, clean];
    syncUrl('replace');
    void Promise.all([
      loadContentOverview(contentSpace, contentTags),
      loadContentItems(true),
    ]);
  }

  function handleRemoveTag(tag: string) {
    contentTags = contentTags.filter((t) => t !== tag);
    syncUrl('replace');
    void Promise.all([
      loadContentOverview(contentSpace, contentTags),
      loadContentItems(true),
    ]);
  }

  function handlePopToTagIndex(idx: number) {
    contentTags = contentTags.slice(0, idx + 1);
    syncUrl('replace');
    void Promise.all([
      loadContentOverview(contentSpace, contentTags),
      loadContentItems(true),
    ]);
  }

  function handlePopToSpace() {
    contentTags = [];
    contentOrigin = '';
    contentSourcePrefix = '';
    contentSourceLabel = '';
    contentExpiring = false;
    contentIncludeArchived = false;
    syncUrl('replace');
    void Promise.all([
      loadContentOverview(contentSpace, []),
      loadContentItems(true),
    ]);
  }

  function handleSelectStatus(status: 'active' | 'expiring' | 'archived') {
    if (status === 'active') {
      contentExpiring = false;
      contentIncludeArchived = false;
    } else if (status === 'expiring') {
      if (contentExpiring) {
        contentExpiring = false;
      } else {
        contentExpiring = true;
        contentIncludeArchived = false;
        contentQuery = '';
      }
    } else {
      if (contentIncludeArchived) {
        contentIncludeArchived = false;
      } else {
        contentIncludeArchived = true;
        contentExpiring = false;
      }
    }
    syncUrl('replace');
    void loadContentItems(true);
  }

  function handleToggleExpiring() {
    contentExpiring = !contentExpiring;
    if (contentExpiring) {
      contentIncludeArchived = false;
      contentQuery = '';
    }
    syncUrl('replace');
    void loadContentItems(true);
  }

  function handleOriginChange(nextOrigin: ContentOriginFilter) {
    contentOrigin = nextOrigin;
    syncUrl('replace');
    void loadContentItems(true);
  }

  function handleToggleArchived() {
    contentIncludeArchived = !contentIncludeArchived;
    if (contentIncludeArchived) {
      contentExpiring = false;
    }
    syncUrl('replace');
    void loadContentItems(true);
  }

  function handleSortChange(nextSort: ContentSort) {
    const isDefaultBrowse =
      !contentQuery.trim() && !contentExpiring && nextSort === 'updated';
    const isDefaultExpiring =
      !contentQuery.trim() && contentExpiring && nextSort === 'expiring';
    contentSort = isDefaultBrowse || isDefaultExpiring ? '' : nextSort;
    syncUrl('replace');
    void loadContentItems(true);
  }

  function handleClearSourcePrefix() {
    contentSourcePrefix = '';
    contentSourceLabel = '';
    syncUrl('replace');
    void loadContentItems(true);
  }

  function handleClearContentFilters() {
    contentQuery = '';
    contentSpace = '';
    contentTags = [];
    contentOrigin = '';
    contentSourcePrefix = '';
    contentSourceLabel = '';
    contentExpiring = false;
    contentIncludeArchived = false;
    contentSort = '';
    syncUrl('replace');
    void Promise.all([loadContentOverview('', []), loadContentItems(true)]);
  }

  function handleReaderSelectSpace(space: string) {
    enterCollectionScope();
    contentQuery = '';
    contentSpace = space;
    contentTags = [];
    contentOrigin = '';
    contentSourcePrefix = '';
    contentSourceLabel = '';
    contentExpiring = false;
    contentIncludeArchived = false;
    syncUrl('push');
    void Promise.all([loadContentOverview(space, []), loadContentItems(true)]);
  }

  function handleReaderSelectTag(tag: string) {
    const clean = tag.trim().toLowerCase();
    if (!clean) return;
    enterCollectionScope();
    if (!contentTags.includes(clean)) {
      contentTags = contentTags.length < MAX_TAGS ? [...contentTags, clean] : [clean];
    }
    syncUrl('push');
    void Promise.all([
      loadContentOverview(contentSpace, contentTags),
      loadContentItems(true),
    ]);
  }

  function handleReaderFilterSourcePrefix(prefix: string, label: string) {
    enterCollectionScope();
    contentSourcePrefix = prefix;
    contentSourceLabel = label;
    contentOrigin = '';
    contentExpiring = false;
    syncUrl('push');
    void loadContentItems(true);
  }

  function handleReaderSubTabChange(tab: ReaderSubTab) {
    if (tab === readerSubTab) return;
    readerSubTab = tab;
    syncUrl('push');
  }

  function handleHistoryStateChange(
    next: {
      mode: HistoryViewMode;
      version: number | null;
      compareFrom: number | null;
    },
    syncMode: 'push' | 'replace' = 'replace',
  ) {
    historyMode = next.mode;
    historyVersion = next.version;
    historyCompareFrom = next.compareFrom;
    syncUrl(syncMode);
  }

  function handleAuditFilterChange(filter: AuditFilter) {
    authAuditFilter = filter;
    syncUrl('replace');
  }

  async function handleCopyCurrentViewLink(): Promise<boolean> {
    const url = buildPermalink({ ...currentPermalinkState(), draft: null });
    const ok = await copyValue(`${window.location.origin}${url}`);
    if (!ok) {
      showFlash('err', 'Unable to copy link to clipboard.');
      return false;
    }
    return true;
  }

  async function handleCopyMarkdownLink(): Promise<boolean> {
    if (!activeItem) return false;
    const rel = buildPermalink({
      ...defaultPermalinkState(),
      tab: 'items',
      item: activeItem.id,
      view: readerSubTab,
      hmode: historyMode,
      v: readerSubTab === 'history' ? historyVersion : null,
      cmp:
        readerSubTab === 'history' && historyMode === 'compare'
          ? historyCompareFrom
          : null,
    });
    const safeTitle = activeItem.title.replace(/\[/g, '\\[').replace(/\]/g, '\\]');
    const ok = await copyValue(`[${safeTitle}](${rel})`);
    if (!ok) showFlash('err', 'Unable to copy Markdown link to clipboard.');
    return ok;
  }

  async function consumeDraft(tok: string) {
    pendingDraftToken = null;
    syncUrl('replace');
    try {
      const res = await request<DraftResponse>(
        `/api/draft/${encodeURIComponent(tok)}`,
      );
      const draft =
        res && typeof res === 'object' && 'draft' in res && res.draft
          ? res.draft
          : (res as SourceDraft);
      const existing = draft.source_id
        ? sources.find((s) => s.id === draft.source_id) ?? null
        : null;
      const isPaperlessDraft = existing
        ? getSourceKind(existing) === 'paperless'
        : draft.kind === 'paperless';
      clearActiveItemState();
      activeTab = 'sources';
      drawerMode = existing
        ? 'edit'
        : draft.kind === 'paperless'
          ? 'add-paperless'
          : 'add';
      drawerSourceId = existing?.id ?? null;
      drawerDraft = draft;
      drawerDraftNotice = isPaperlessDraft
        ? 'Pre-filled by your AI agent - review settings and enter your API token to save.'
        : 'Pre-filled by your AI agent - review settings and enter your password to save.';
      drawerError = null;
      syncUrl('replace');
      void loadContentOverview('', []);
    } catch (err) {
      syncUrl('replace');
      showFlash(
        'err',
        err instanceof Error
          ? err.message
          : 'Setup draft expired or could not be loaded.',
      );
    }
  }

  async function loadSession() {
    loading = true;
    loadError = null;
    try {
      const data = await request<MeResponse>('/api/me');
      if (data.authenticated) {
        authenticated = true;
        user = data.user;
        displayName = data.display_name ?? '';
        targetSpace = data.target_space;
        csrfToken = data.csrf_token;
        isAdmin = data.is_admin === true;
        canAccessVault = data.can_access_vault === true;
        adminUiEnabled = data.admin_ui_enabled === true;
        oidcDisplayName = data.oidc_display_name ?? 'SSO';
        sourcesEnabled = data.sources_enabled !== false;
        defaults = data.defaults ?? {
          max_initial_messages: 50,
          poll_interval_secs: 300,
        };
        sources = data.sources ?? [];
        document.title = `lifecontext - ${data.user}`;
        void loadUrgentExpiring();

        if (pendingDraftToken) {
          const tok = pendingDraftToken;
          if (sourcesEnabled) {
            await consumeDraft(tok);
          } else {
            pendingDraftToken = null;
            showFlash('err', 'Sources are not enabled on this server.');
            applyPermalinkState(defaultPermalinkState());
            syncUrl('replace');
          }
        } else {
          applyPermalinkState(initialPermalink);
          syncUrl('replace');
        }
      } else {
        oidcDisplayName = data.oidc_display_name ?? 'SSO';
        resetToSignedOut(false, false);
        await loadAuthProviders();
      }
    } catch (err) {
      loadError =
        err instanceof Error ? err.message : 'Unable to reach lifecontext.';
    } finally {
      loading = false;
    }
  }

  async function refreshMe() {
    try {
      const data = await request<MeResponse>('/api/me');
      if (!data.authenticated) {
        oidcDisplayName = data.oidc_display_name ?? 'SSO';
        resetToSignedOut(false);
        return;
      }
      const prevCanAccessVault = canAccessVault;
      displayName = data.display_name ?? '';
      isAdmin = data.is_admin === true;
      canAccessVault = data.can_access_vault === true;
      adminUiEnabled = data.admin_ui_enabled === true;
      if (data.csrf_token) {
        csrfToken = data.csrf_token;
      }
      if (canAccessVault !== prevCanAccessVault) {
        void loadContentOverview(contentSpace, contentTags);
      }
    } catch {
      // Keep current session state on transient refresh failure.
    }
  }

  onMount(() => {
    const params = new URLSearchParams(window.location.search);
    const errParam = params.get('err');
    const msgParam = params.get('msg');
    initialPermalink = parsePermalink(window.location.search);
    if (initialPermalink.draft) {
      pendingDraftToken = initialPermalink.draft;
    }
    if (errParam) showFlash('err', errParam);
    else if (msgParam) showFlash('ok', msgParam);
    if (errParam !== null || msgParam !== null) {
      params.delete('err');
      params.delete('msg');
      const qs = params.toString();
      window.history.replaceState(null, '', qs ? `/?${qs}` : '/');
    }
    initialSearchForLogin = window.location.search;
    void loadSession();
  });

  function captureSettingsReturnIfNeeded() {
    if (!isSettingsTab) {
      settingsReturnPermalink = { ...currentPermalinkState(), draft: null };
    }
  }

  function exitSettings() {
    mobileSettingsRoot = false;
    selectedCircleSlug = null;
    selectedPersonSlug = null;
    const target = settingsReturnPermalink;
    settingsReturnPermalink = null;
    if (
      target &&
      target.tab !== 'auth' &&
      target.tab !== 'ai' &&
      target.tab !== 'sources' &&
      target.tab !== 'circles' &&
      target.tab !== 'people' &&
      target.tab !== 'activity'
    ) {
      applyPermalinkState(target);
      syncUrl('push');
    } else {
      handleRailAllItems();
    }
  }

  function openSettingsEntry() {
    captureSettingsReturnIfNeeded();
    mobileDrawerOpen = false;
    feedLinkTarget = null;
    if (drawerMode !== null) closeDrawer(false);
    clearActiveItemState();
    activeTab = 'auth';
    mobileSettingsRoot = !isDesktopRail;
    selectedCircleSlug = null;
    selectedPersonSlug = null;
    syncUrl('push');
    if (!authData && !authLoading) void loadAuth(true);
    if (!circlesLoaded && !circlesLoading) void loadCircles(circlesIncludeArchived);
  }

  function openConnectorPicker() {
    captureSettingsReturnIfNeeded();
    mobileSettingsRoot = false;
    clearActiveItemState();
    activeTab = 'sources';
    drawerMode = 'pick';
    drawerSourceId = null;
    editorFocusPassword = false;
    drawerDraft = null;
    drawerDraftNotice = null;
    drawerError = null;
    syncUrl('push');
  }

  function openAddPaperlessDrawer() {
    captureSettingsReturnIfNeeded();
    mobileSettingsRoot = false;
    clearActiveItemState();
    activeTab = 'sources';
    drawerMode = 'add-paperless';
    drawerSourceId = null;
    editorFocusPassword = false;
    drawerDraft = null;
    drawerDraftNotice = null;
    drawerError = null;
    syncUrl('push');
  }

  function openAddDrawer(preset: PresetId = 'gmail') {
    captureSettingsReturnIfNeeded();
    mobileSettingsRoot = false;
    clearActiveItemState();
    activeTab = 'sources';
    drawerMode = 'add';
    drawerSourceId = null;
    editorInitialPreset = preset;
    editorFocusPassword = false;
    drawerDraft = null;
    drawerDraftNotice = null;
    drawerError = null;
    syncUrl('push');
  }

  function openEditDrawer(src: Source, focusPw = false) {
    captureSettingsReturnIfNeeded();
    mobileSettingsRoot = false;
    clearActiveItemState();
    activeTab = 'sources';
    drawerMode = 'edit';
    drawerSourceId = src.id;
    editorFocusPassword = focusPw;
    drawerDraft = null;
    drawerDraftNotice = null;
    drawerError = null;
    syncUrl('push');
  }

  function closeDrawer(pushHistory = true) {
    if (drawerSaving) return;
    drawerMode = null;
    drawerSourceId = null;
    editorFocusPassword = false;
    drawerDraft = null;
    drawerDraftNotice = null;
    drawerError = null;
    if (pushHistory) syncUrl('push');
  }

  async function handleDrawerSubmit(payload: SourcePayload) {
    drawerError = null;
    drawerSaving = true;
    try {
      if (drawerMode === 'edit' && drawerSourceId) {
        const res = await request<{ source: Source }>(
          `/api/sources/${encodeURIComponent(drawerSourceId)}`,
          { method: 'PUT', body: payload },
        );
        sources = sources.map((s) => (s.id === res.source.id ? res.source : s));
        drawerSaving = false;
        closeDrawer(true);
        if (getSourceKind(res.source) === 'paperless') {
          showFlash('ok', `Saved changes to "${res.source.name}".`);
        } else if (res.source.sync_mode === 'auto') {
          showFlash('ok', `Saved ${res.source.name} (Auto-import to Documents).`);
        } else {
          showFlash('ok', `Saved ${res.source.name} (Triage in Feed).`);
        }
      } else {
        const res = await request<{ source: Source }>('/api/sources', {
          method: 'POST',
          body: payload,
        });
        const created = res.source;
        sources = [...sources, created];
        drawerSaving = false;
        drawerMode = 'edit';
        drawerSourceId = created.id;
        editorFocusPassword = false;
        drawerDraft = null;
        drawerDraftNotice = null;
        drawerError = null;
        syncUrl('replace');
        setBusy(created.id, 'test');
        const createdIsPaperless = getSourceKind(created) === 'paperless';
        try {
          const testRes = await request<SourceTestResponse>(
            `/api/sources/${encodeURIComponent(created.id)}/test`,
            { method: 'POST' },
          );
          if (createdIsPaperless) {
            const tags = testRes.tags ?? [];
            const docCount = testRes.document_count ?? 0;
            discoveredTagsBySource = { ...discoveredTagsBySource, [created.id]: tags };
            showFlash(
              'ok',
              `Connected "${created.name}" - ${docCount} ${docCount === 1 ? 'document' : 'documents'} accessible (${tags.length} ${tags.length === 1 ? 'tag' : 'tags'}).`,
            );
          } else {
            const folders = testRes.folders ?? [];
            discoveredBySource = {
              ...discoveredBySource,
              [created.id]: folders,
            };
            if (created.sync_mode === 'auto') {
              showFlash(
                'ok',
                `Connected ${created.name} in Auto-import mode. New emails save directly to Documents (${targetSpace}).`,
              );
            } else {
              showFlash(
                'ok',
                `Connected ${created.name}. Open Feed to review and import emails.`,
              );
            }
          }
        } catch (testErr) {
          const reason =
            testErr instanceof Error ? testErr.message : 'Connection test failed.';
          showFlash(
            'err',
            `Saved "${created.name}", but connection test failed: ${reason}`,
          );
        } finally {
          setBusy(created.id, null);
        }
      }
    } catch (err) {
      drawerError = err instanceof Error ? err.message : 'Failed to save source.';
      drawerSaving = false;
    }
  }

  function setBusy(id: string, kind: BusyKind | null) {
    if (kind === null) {
      const next = { ...busyBySource };
      delete next[id];
      busyBySource = next;
    } else {
      busyBySource = { ...busyBySource, [id]: kind };
    }
  }

  async function handleSync(src: Source) {
    setBusy(src.id, 'sync');
    try {
      const res = await request<{ outcome: SyncOutcome; source: Source }>(
        `/api/sources/${encodeURIComponent(src.id)}/sync`,
        { method: 'POST' },
      );
      if (res.source) {
        sources = sources.map((s) => (s.id === res.source.id ? res.source : s));
      }
      if (res.outcome.imported_items > 0) {
        contentLoaded = false;
        void loadUrgentExpiring();
      }
      const o = res.outcome;
      const parts = [
        `${o.fetched_messages} fetched`,
        `${o.imported_items} imported`,
      ];
      if (o.attached_files > 0) {
        parts.push(
          `${o.attached_files} ${o.attached_files === 1 ? 'attachment' : 'attachments'}`,
        );
      }
      if (o.skipped_filtered > 0) parts.push(`${o.skipped_filtered} filtered`);
      if (o.skipped_oversized > 0) parts.push(`${o.skipped_oversized} oversized`);
      showFlash('ok', `Synced "${o.source_name}": ${parts.join(', ')}.`);
    } catch (err) {
      showFlash(
        'err',
        err instanceof Error ? err.message : `Sync failed for "${src.name}".`,
      );
    } finally {
      setBusy(src.id, null);
    }
  }

  async function handleTest(src: Source) {
    setBusy(src.id, 'test');
    const isPaperless = getSourceKind(src) === 'paperless';
    try {
      const res = await request<SourceTestResponse>(
        `/api/sources/${encodeURIComponent(src.id)}/test`,
        { method: 'POST' },
      );
      if (isPaperless) {
        const tags = res.tags ?? [];
        const docCount = res.document_count ?? 0;
        discoveredTagsBySource = { ...discoveredTagsBySource, [src.id]: tags };
        showFlash(
          'ok',
          `Connected to "${src.name}" - ${docCount} ${docCount === 1 ? 'document' : 'documents'} accessible (${tags.length} ${tags.length === 1 ? 'tag' : 'tags'}).`,
        );
      } else {
        const folders = res.folders ?? [];
        discoveredBySource = { ...discoveredBySource, [src.id]: folders };
        showFlash(
          'ok',
          `Connected to "${src.name}" - found ${folders.length} ${folders.length === 1 ? 'folder' : 'folders'}.`,
        );
      }
    } catch (err) {
      showFlash(
        'err',
        err instanceof Error
          ? err.message
          : `Connection test failed for "${src.name}".`,
      );
    } finally {
      setBusy(src.id, null);
    }
  }

  async function handleToggle(src: Source) {
    setBusy(src.id, 'toggle');
    try {
      const res = await request<{ enabled: boolean }>(
        `/api/sources/${encodeURIComponent(src.id)}/toggle`,
        { method: 'POST' },
      );
      sources = sources.map((s) =>
        s.id === src.id ? { ...s, enabled: res.enabled } : s,
      );
      showFlash('ok', `"${src.name}" ${res.enabled ? 'resumed' : 'paused'}.`);
    } catch (err) {
      showFlash(
        'err',
        err instanceof Error ? err.message : `Could not update "${src.name}".`,
      );
    } finally {
      setBusy(src.id, null);
    }
  }

  async function handleDelete(src: Source) {
    setBusy(src.id, 'delete');
    try {
      await request<{ deleted: boolean }>(
        `/api/sources/${encodeURIComponent(src.id)}`,
        { method: 'DELETE' },
      );
      sources = sources.filter((s) => s.id !== src.id);
      const nextDisc = { ...discoveredBySource };
      delete nextDisc[src.id];
      discoveredBySource = nextDisc;
      if (src.id in feedNewBySource) {
        const nextCounts = { ...feedNewBySource };
        delete nextCounts[src.id];
        feedNewBySource = nextCounts;
        const sum = Object.values(nextCounts).reduce((a, b) => a + b, 0);
        feedNewCount = Object.keys(nextCounts).length > 0 ? sum : null;
      }
      if (feedSourceId === src.id) {
        feedSourceId = null;
      }
      if (drawerSourceId === src.id) {
        drawerSaving = false;
        closeDrawer(true);
      }
      showFlash('ok', `Deleted "${src.name}".`);
    } catch (err) {
      showFlash(
        'err',
        err instanceof Error ? err.message : `Failed to delete "${src.name}".`,
      );
    } finally {
      setBusy(src.id, null);
    }
  }

  async function loadAuth(silent = false) {
    if (!silent) authLoading = true;
    authError = null;
    try {
      authData = await request<AuthInfoResponse>('/api/auth');
    } catch (err) {
      authError =
        err instanceof Error ? err.message : 'Failed to load auth info.';
    } finally {
      if (!silent) authLoading = false;
    }
  }

  async function loadCircles(includeArchived = circlesIncludeArchived, force = false) {
    if (!force && circlesLoading) return;
    const seq = ++circlesFetchSeq;
    circlesLoading = true;
    circlesError = null;
    try {
      const res = await request<CirclesListResponse>(
        `/api/circles?include_archived=${includeArchived ? 'true' : 'false'}`,
      );
      if (seq !== circlesFetchSeq) return;
      circlesList = res.circles;
      knownUsers = res.known_users;
      circlesLoaded = true;
    } catch (err) {
      if (seq !== circlesFetchSeq) return;
      circlesError = err instanceof Error ? err.message : 'Failed to load circles.';
    } finally {
      if (seq === circlesFetchSeq) circlesLoading = false;
    }
  }

  async function handleToggleCirclesIncludeArchived(include: boolean) {
    circlesIncludeArchived = include;
    await loadCircles(include, true);
  }

  async function handleCirclesMutated() {
    const tasks: Promise<unknown>[] = [
      loadCircles(circlesIncludeArchived, true),
      loadContentOverview(contentSpace, contentTags),
      loadUrgentExpiring(),
    ];
    if (contentLoaded) {
      tasks.push(loadContentItems(true));
    }
    await Promise.all(tasks);
  }

  async function handleItemAclUpdated(resp: ItemAclMutationResponse) {
    itemDetailCache.delete(resp.item_id);
    if (resp.my_access === null) {
      if (activeItemId === resp.item_id) {
        closeContentReader(true);
      }
    } else if (activeItem && activeItem.id === resp.item_id) {
      activeItem = {
        ...activeItem,
        my_access: resp.my_access,
        members: resp.members,
        circles: resp.circles,
        has_secret: resp.has_secret,
      };
      cacheItemDetail(activeItem);
      relationsReloadNonce++;
    }
    const tasks: Promise<unknown>[] = [
      loadContentOverview(contentSpace, contentTags),
      loadCircles(circlesIncludeArchived, true),
      loadUrgentExpiring(),
    ];
    if (contentLoaded) {
      tasks.push(loadContentItems(true));
    }
    await Promise.all(tasks);
  }

  async function handleSpaceMoved(resp: MoveSpaceResponse) {
    itemDetailCache.delete(resp.item_id);
    if (resp.my_access === null) {
      if (activeItemId === resp.item_id) {
        closeContentReader(true);
      }
    } else if (activeItem && activeItem.id === resp.item_id) {
      activeItem = {
        ...activeItem,
        space: resp.space,
        version: resp.version,
        updated_at: resp.updated_at,
        my_access: resp.my_access,
        members: resp.members,
        circles: resp.circles,
        has_secret: resp.has_secret,
      };
      cacheItemDetail(activeItem);
      relationsReloadNonce++;
    }
    spaceTagsBySpace = {};
    const tasks: Promise<unknown>[] = [
      loadContentOverview(contentSpace, contentTags),
      loadCircles(circlesIncludeArchived, true),
      loadUrgentExpiring(),
    ];
    if (contentLoaded) {
      tasks.push(loadContentItems(true));
    }
    await Promise.all(tasks);
  }

  function handleSecretSaved(resp: PutSecretResponse) {
    itemDetailCache.delete(resp.item_id);
    if (activeItem && activeItem.id === resp.item_id) {
      activeItem = {
        ...activeItem,
        has_secret: true,
        secret_version: resp.version,
        can_reveal_secret: true,
      };
      cacheItemDetail(activeItem);
    }
    if (contentLoaded) {
      contentItems = contentItems.map((it) =>
        it.id === resp.item_id ? { ...it, has_secret: true } : it,
      );
    }
  }

  async function loadPeople(force = false) {
    if (!showPeopleTab) return;
    if (!force && peopleLoading) return;
    const seq = ++peopleFetchSeq;
    peopleLoading = true;
    peopleError = null;
    try {
      const res = await request<AdminUsersListResponse>('/api/admin/users');
      if (seq !== peopleFetchSeq) return;
      peopleList = res.users;
      adminOwnedCircles = res.owned_circles;
      peopleLoaded = true;
    } catch (err) {
      if (seq !== peopleFetchSeq) return;
      peopleError = err instanceof Error ? err.message : 'Failed to load people.';
    } finally {
      if (seq === peopleFetchSeq) peopleLoading = false;
    }
  }

  async function handlePeopleMutated(affectsSelf = false) {
    const tasks: Promise<unknown>[] = [loadPeople(true)];
    if (circlesLoaded) {
      tasks.push(loadCircles(circlesIncludeArchived, true));
    }
    if (affectsSelf) {
      tasks.push(refreshMe());
    }
    await Promise.all(tasks);
  }

  async function handleSelfStatusChanged(signedOut: boolean) {
    if (signedOut) {
      resetToSignedOut(true);
      return;
    }
    selectedPersonSlug = null;
    activeTab = 'auth';
    syncUrl('replace');
    await refreshMe();
    if (!authData && !authLoading) {
      void loadAuth();
    }
  }

  function handleSelectPerson(slug: string | null) {
    selectedPersonSlug = slug;
    syncUrl('push');
    if (typeof window !== 'undefined') window.scrollTo({ top: 0 });
  }

  function handleSelectCircle(slug: string | null) {
    selectedCircleSlug = slug;
    syncUrl('push');
    if (typeof window !== 'undefined') window.scrollTo({ top: 0 });
  }

  function selectUtilityTab(tab: SettingsTab) {
    captureSettingsReturnIfNeeded();
    mobileDrawerOpen = false;
    mobileSettingsRoot = false;
    feedLinkTarget = null;
    if (tab === 'sources' && activeTab === 'sources' && drawerMode !== null) {
      closeDrawer(true);
      return;
    }
    if (tab === 'circles' && activeTab === 'circles' && selectedCircleSlug !== null) {
      handleSelectCircle(null);
      return;
    }
    if (tab === 'people' && !showPeopleTab) {
      return;
    }
    if (tab === 'people' && activeTab === 'people' && selectedPersonSlug !== null) {
      handleSelectPerson(null);
      return;
    }
    if (tab !== 'sources' && drawerMode !== null) {
      closeDrawer(false);
    }
    if (tab !== 'circles') {
      selectedCircleSlug = null;
    }
    if (tab !== 'people') {
      selectedPersonSlug = null;
    }
    clearActiveItemState();
    activeTab = tab;
    syncUrl('push');
    if (
      (tab === 'auth' || tab === 'ai' || tab === 'activity') &&
      !authData &&
      !authLoading
    ) {
      void loadAuth();
    } else if (tab === 'circles') {
      void loadCircles(circlesIncludeArchived, true);
    } else if (tab === 'people') {
      void loadPeople(true);
    }
  }

  async function handleRevokeSession(session: McpSessionView) {
    revokingSessionId = session.family_id;
    try {
      await request<{ revoked: number }>(
        `/api/auth/sessions/${encodeURIComponent(session.family_id)}/revoke`,
        { method: 'POST' },
      );
      if (authData) {
        authData = {
          ...authData,
          mcp_sessions: authData.mcp_sessions.filter(
            (s) => s.family_id !== session.family_id,
          ),
        };
      }
      const label = session.client_name?.trim() || session.client_id;
      showFlash('ok', `Revoked MCP session for "${label}".`);
      void loadAuth(true);
    } catch (err) {
      showFlash(
        'err',
        err instanceof Error ? err.message : 'Failed to revoke MCP session.',
      );
    } finally {
      revokingSessionId = null;
    }
  }

  async function handleRevokeAllSessions() {
    revokingAll = true;
    try {
      const res = await request<{ revoked: number; signed_out?: boolean }>(
        '/api/auth/sessions/revoke-all',
        { method: 'POST' },
      );
      if (res.signed_out) {
        resetToSignedOut(true);
        showFlash(
          'ok',
          'Signed out everywhere. All MCP clients and browser sessions have been revoked.',
        );
        return;
      }
      if (authData) {
        authData = { ...authData, mcp_sessions: [] };
      }
      const count = res.revoked ?? 0;
      showFlash(
        'ok',
        `Revoked ${count} MCP ${count === 1 ? 'session' : 'sessions'}.`,
      );
      void loadAuth(true);
    } catch (err) {
      showFlash(
        'err',
        err instanceof Error
          ? err.message
          : 'Failed to revoke all MCP sessions.',
      );
    } finally {
      revokingAll = false;
    }
  }

  async function handleLogout() {
    signingOut = true;
    try {
      await request<{ ok: boolean }>('/api/logout', { method: 'POST' });
      resetToSignedOut(true);
      showFlash('ok', 'Signed out.');
    } catch (err) {
      showFlash(
        'err',
        err instanceof Error ? err.message : 'Sign out failed.',
      );
    } finally {
      signingOut = false;
    }
  }

  function closeConfirmModal() {
    if (!confirmBusy) confirmModal = null;
  }

  async function executeConfirmModal() {
    if (!confirmModal || confirmBusy) return;
    const modal = confirmModal;
    confirmBusy = true;
    try {
      if (modal.kind === 'delete-source') await handleDelete(modal.source);
      else if (modal.kind === 'revoke-session') {
        await handleRevokeSession(modal.session);
      } else if (modal.kind === 'revoke-all-sessions') {
        await handleRevokeAllSessions();
      } else if (modal.kind === 'custom') {
        await modal.onConfirm();
      }
      if (confirmModal === modal) {
        confirmModal = null;
      }
    } finally {
      confirmBusy = false;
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

  function handleWindowKeydown(event: KeyboardEvent) {
    if (
      authenticated &&
      (event.metaKey || event.ctrlKey) &&
      !event.altKey &&
      event.key.toLowerCase() === 'k'
    ) {
      event.preventDefault();
      if (confirmModal !== null || lightboxOpen || peopleInviteModalOpen) return;
      if (commandPaletteOpen) {
        commandPaletteOpen = false;
      } else {
        openCommandPalette();
      }
      return;
    }

    if (event.key === 'Escape') {
      if (confirmModal !== null) {
        event.preventDefault();
        closeConfirmModal();
      } else if (commandPaletteOpen) {
        event.preventDefault();
        commandPaletteOpen = false;
      } else if (shortcutsOpen) {
        event.preventDefault();
        shortcutsOpen = false;
      } else if (lightboxOpen || copyMenuOpen || peopleInviteModalOpen) {
        return;
      } else if (mobileDrawerOpen) {
        event.preventDefault();
        mobileDrawerOpen = false;
      } else if (drawerMode !== null) {
        event.preventDefault();
        closeDrawer(true);
      } else if (activeTab === 'circles' && selectedCircleSlug !== null) {
        if (!isTypingTarget(event.target)) {
          event.preventDefault();
          handleSelectCircle(null);
        }
      } else if (activeTab === 'people' && selectedPersonSlug !== null) {
        if (!isTypingTarget(event.target)) {
          event.preventDefault();
          handleSelectPerson(null);
        }
      } else if (isSettingsTab) {
        if (!isTypingTarget(event.target)) {
          event.preventDefault();
          if (!isDesktopRail && !mobileSettingsRoot) {
            mobileSettingsRoot = true;
          } else {
            exitSettings();
          }
        }
      } else if (activeTab === 'items' && activeItemId !== null) {
        event.preventDefault();
        if (traversalStack.length > 0) {
          handlePopTraversal();
        } else {
          closeContentReader(true);
        }
      }
      return;
    }

    if (
      !authenticated ||
      confirmModal !== null ||
      commandPaletteOpen ||
      lightboxOpen ||
      peopleInviteModalOpen ||
      event.metaKey ||
      event.ctrlKey ||
      event.altKey ||
      isTypingTarget(event.target)
    ) {
      return;
    }

    if (event.key === '?') {
      event.preventDefault();
      shortcutsOpen = !shortcutsOpen;
      return;
    }

    if (shortcutsOpen) return;

    if (event.key === '[') {
      if (isSettingsTab) return;
      event.preventDefault();
      if (isDesktopRail) {
        railCollapsed = !railCollapsed;
      } else {
        mobileDrawerOpen = !mobileDrawerOpen;
      }
      return;
    }

    if (event.key === '/') {
      event.preventDefault();
      if (activeTab === 'items' && activeItemId === null) {
        tableFilterFocusNonce += 1;
        return;
      }
      if (activeTab === 'feed') {
        feedFilterFocusNonce += 1;
        return;
      }
      const inlineFilter = document.querySelector<HTMLInputElement>(
        'input[data-inline-filter="true"]',
      );
      if (inlineFilter) {
        inlineFilter.focus();
        inlineFilter.select();
      } else {
        openCommandPalette();
      }
      return;
    }

    if (activeTab === 'items' && activeItemId !== null) {
      if (event.key === '1') {
        event.preventDefault();
        handleReaderSubTabChange('read');
        return;
      }
      if (event.key === '2') {
        event.preventDefault();
        handleReaderSubTabChange('history');
        return;
      }
      if (event.key === '3') {
        event.preventDefault();
        handleReaderSubTabChange('relations');
        return;
      }
    }
  }
</script>

<svelte:window onkeydown={handleWindowKeydown} />

<div class="app-shell">
  {#if loading}
    <div class="loading-box" role="status">Loading lifecontext...</div>
  {:else if loadError}
    <div class="auth-shell">
      <div class="auth-panel">
        <div class="auth-brand">
          <Icon name="brand" size="brand" />
          <span class="brand-name">lifecontext</span>
        </div>
        <section class="auth-card">
          <h1>Unable to connect</h1>
          <div class="flash flash-err" role="alert">
            <span class="flash-content">
              <span class="flash-icon"><Icon name="alert" size="sm" /></span>
              <span>{loadError}</span>
            </span>
          </div>
          <button
            type="button"
            class="btn btn-primary btn-block"
            onclick={loadSession}
          >
            <Icon name="refresh" size="sm" />
            <span>Retry</span>
          </button>
        </section>
      </div>
    </div>
  {:else if !authenticated}
    <div class="auth-shell">
      <div class="auth-panel">
        <div class="auth-brand">
          <Icon name="brand" size="brand" />
          <span class="brand-name">lifecontext</span>
        </div>
        <section class="auth-card">
          <h1>Sign in to lifecontext</h1>
          <p>
            Browse saved notes and documents, manage connected email sources,
            and review AI client sessions in your private console.
          </p>

          {#if flash}
            <div
              class="flash {flash.kind === 'err' ? 'flash-err' : ''}"
              role={flash.kind === 'err' ? 'alert' : 'status'}
            >
              <span class="flash-content">
                <span
                  class="status-dot {flash.kind === 'ok' ? 'status-dot-ok' : 'status-dot-err'}"
                  aria-hidden="true"
                ></span>
                <span>{flash.text}</span>
              </span>
              <button
                type="button"
                class="flash-dismiss"
                aria-label="Dismiss message"
                onclick={dismissFlash}
              >
                <Icon name="close" size="sm" />
              </button>
            </div>
          {/if}

          {#if authProviders.length > 1}
            <div class="auth-provider-list">
              {#each authProviders as provider, idx (provider.id)}
                <a
                  class="btn {idx === 0 ? 'btn-primary' : ''} btn-block"
                  href={loginHrefForProvider(provider.id)}
                >
                  <Icon name="key" size="sm" />
                  <span>Sign in with {provider.display_name.trim() || provider.id}</span>
                </a>
              {/each}
            </div>
          {:else if authProviders.length === 1}
            <a class="btn btn-primary btn-block" href={loginHref}>
              <Icon name="key" size="sm" />
              <span>
                Sign in with {authProviders[0].display_name.trim() || oidcDisplayName.trim() || 'SSO'}
              </span>
            </a>
          {:else}
            <a class="btn btn-primary btn-block" href={loginHref}>
              <Icon name="key" size="sm" />
              <span>{signInButtonLabel}</span>
            </a>
          {/if}
        </section>
        <p class="auth-footer">
          Row-level security &middot; Encrypted credentials &middot; Private vault
        </p>
      </div>
    </div>
  {:else}
    <div class="workspace-shell">
      {#if isDesktopRail && isSettingsTab}
        <aside class="app-rail settings-rail" aria-label="Settings navigation">
          <div class="rail-brand-bar">
            <button
              type="button"
              class="rail-brand-trigger settings-rail-back"
              onclick={exitSettings}
            >
              <Icon name="arrow-left" size="sm" />
              <span>Back</span>
            </button>
          </div>

          <nav class="rail-nav-scroll" aria-label="Settings sections">
            <div class="rail-group">
              <div class="rail-group-label">Settings</div>
              <button
                type="button"
                class="rail-nav-item {activeTab === 'auth' ? 'rail-nav-item-active' : ''}"
                aria-current={activeTab === 'auth' ? 'page' : undefined}
                onclick={() => selectUtilityTab('auth')}
              >
                <span class="rail-nav-left">
                  <Icon name="user" size="sm" />
                  <span class="rail-nav-label">Account</span>
                </span>
              </button>
              <button
                type="button"
                class="rail-nav-item {activeTab === 'ai' ? 'rail-nav-item-active' : ''}"
                aria-current={activeTab === 'ai' ? 'page' : undefined}
                onclick={() => selectUtilityTab('ai')}
              >
                <span class="rail-nav-left">
                  <Icon name="link" size="sm" />
                  <span class="rail-nav-label">AI Clients</span>
                </span>
              </button>
              {#if sourcesEnabled}
                <button
                  type="button"
                  class="rail-nav-item {activeTab === 'sources' ? 'rail-nav-item-active' : ''}"
                  aria-current={activeTab === 'sources' ? 'page' : undefined}
                  onclick={() => selectUtilityTab('sources')}
                >
                  <span class="rail-nav-left">
                    <Icon name="mail" size="sm" />
                    <span class="rail-nav-label">Connectors</span>
                  </span>
                  {#if hasSourceErrors}
                    <span
                      class="status-dot status-dot-err"
                      aria-label="Connector has sync error"
                    ></span>
                  {/if}
                </button>
              {/if}
              <button
                type="button"
                class="rail-nav-item {activeTab === 'circles' ? 'rail-nav-item-active' : ''}"
                aria-current={activeTab === 'circles' ? 'page' : undefined}
                onclick={() => selectUtilityTab('circles')}
              >
                <span class="rail-nav-left">
                  <Icon name="users" size="sm" />
                  <span class="rail-nav-label">Circles</span>
                </span>
              </button>
              {#if showPeopleTab}
                <button
                  type="button"
                  class="rail-nav-item {activeTab === 'people' ? 'rail-nav-item-active' : ''}"
                  aria-current={activeTab === 'people' ? 'page' : undefined}
                  onclick={() => selectUtilityTab('people')}
                >
                  <span class="rail-nav-left">
                    <Icon name="user" size="sm" />
                    <span class="rail-nav-label">People</span>
                  </span>
                </button>
              {/if}
              <button
                type="button"
                class="rail-nav-item {activeTab === 'activity' ? 'rail-nav-item-active' : ''}"
                aria-current={activeTab === 'activity' ? 'page' : undefined}
                onclick={() => selectUtilityTab('activity')}
              >
                <span class="rail-nav-left">
                  <Icon name="shield" size="sm" />
                  <span class="rail-nav-label">Activity &amp; Keys</span>
                </span>
              </button>
            </div>
          </nav>

          <div class="rail-footer settings-rail-footer">
            <button
              type="button"
              class="rail-nav-item"
              title="Keyboard shortcuts (?)"
              onclick={() => (shortcutsOpen = true)}
            >
              <span class="rail-nav-left">
                <Icon name="help" size="sm" />
                <span class="rail-nav-label">Shortcuts</span>
              </span>
            </button>
            <button
              type="button"
              class="rail-nav-item"
              disabled={signingOut}
              onclick={handleLogout}
            >
              <span class="rail-nav-left">
                <Icon name="logout" size="sm" />
                <span class="rail-nav-label">{signingOut ? 'Signing out...' : 'Sign out'}</span>
              </span>
            </button>
          </div>
        </aside>
      {:else if isDesktopRail && !railCollapsed && !isSettingsTab}
        <AppRail
          {activeTab}
          overview={contentOverview}
          {sources}
          selectedSpace={contentSpace}
          selectedTags={contentTags}
          {expandedSpaces}
          {spaceTagsBySpace}
          {loadingSpaceTags}
          {sourcesEnabled}
          canImport={canImportFromEmail}
          {feedSourceId}
          {feedExpanded}
          {hasSourceErrors}
          {user}
          {targetSpace}
          drawerMode={false}
          onOpenCommandPalette={openCommandPalette}
          onSelectAllItems={handleRailAllItems}
          onSelectFeed={() => openEmailFeed()}
          onSelectFeedSource={(sourceId) => openEmailFeed({ sourceId })}
          onToggleFeedExpand={() => (feedExpanded = !feedExpanded)}
          onSelectSpace={handleRailSpace}
          onSelectSpaceTag={handleRailSpaceTag}
          onToggleSpaceExpand={handleToggleSpaceExpand}
          onOpenSettings={openSettingsEntry}
          onCollapseOrClose={() => (railCollapsed = true)}
        />
      {/if}

      <div class="workspace-body">
        {#if showMobileTopBar}
          <header class="mobile-topbar">
            <div class="mobile-topbar-left">
              <button
                type="button"
                class="rail-icon-btn"
                aria-label="Open navigation menu"
                onclick={() => (mobileDrawerOpen = true)}
              >
                <Icon name="menu" size="sm" />
              </button>
              <span class="mobile-topbar-title">{mobileBarTitle}</span>
            </div>

            <button
              type="button"
              class="rail-icon-btn"
              aria-label="Search everything and jump"
              title="Search everything & jump (&#x2318;K)"
              onclick={openCommandPalette}
            >
              <Icon name="search" size="sm" />
            </button>
          </header>
        {/if}

        {#if flash && !isSettingsTab}
          <div class="flash-inset">
            <div
              class="flash {flash.kind === 'err' ? 'flash-err' : ''}"
              role={flash.kind === 'err' ? 'alert' : 'status'}
            >
              <span class="flash-content">
                <span
                  class="status-dot {flash.kind === 'ok' ? 'status-dot-ok' : 'status-dot-err'}"
                  aria-hidden="true"
                ></span>
                <span>{flash.text}</span>
              </span>
              <button
                type="button"
                class="flash-dismiss"
                aria-label="Dismiss message"
                onclick={dismissFlash}
              >
                <Icon name="close" size="sm" />
              </button>
            </div>
          </div>
        {/if}

        {#if activeTab === 'feed'}
          <main class="canvas-pane feed-canvas-pane" aria-label="Live email feed">
            <EmailFeed
              {sources}
              selectedSourceId={feedSourceId}
              statusFilter={feedStatus}
              searchQuery={feedQuery}
              linkTarget={feedLinkTarget}
              {feedNewBySource}
              overview={contentOverview}
              {targetSpace}
              {isDesktopRail}
              showRailExpand={isDesktopRail && railCollapsed}
              keyboardBlocked={commandPaletteOpen || shortcutsOpen || confirmModal !== null || mobileDrawerOpen}
              focusKeywordNonce={feedFilterFocusNonce}
              {request}
              onExpandRail={() => (railCollapsed = false)}
              onOpenMobileMenu={() => (mobileDrawerOpen = true)}
              onOpenCommandPalette={openCommandPalette}
              onBackFromLink={handleBackFromFeedLink}
              onSourceChange={handleFeedSourceChange}
              onStatusChange={handleFeedStatusChange}
              onQueryChange={handleFeedQueryChange}
              onFeedStatsChange={handleFeedStatsChange}
              onOpenItem={handleOpenDocument}
              onNavigatePermalink={handleNavigatePermalink}
              onImported={handleEmailImported}
              onCopyError={() => showFlash('err', 'Unable to copy to clipboard.')}
              onNavigateSources={() => selectUtilityTab('sources')}
            />
          </main>
        {:else if activeTab === 'items'}
          {#if activeItemId !== null}
            <main class="canvas-pane" aria-label="Document reader">
              <ContentReader
                item={activeItem}
                loading={activeItemLoading}
                switching={activeItemSlow}
                loadingMoreBody={activeItemLoadingMore}
                error={activeItemError}
                {sources}
                canImport={canImportFromEmail}
                {relationsReloadNonce}
                {isDesktopRail}
                {showTocRailViewport}
                showRailExpand={isDesktopRail && railCollapsed}
                {traversalStack}
                subTab={readerSubTab}
                {historyMode}
                {historyVersion}
                {historyCompareFrom}
                {request}
                currentUser={user}
                {knownUsers}
                circles={circlesList}
                onRequestConfirm={(modal) => (confirmModal = modal)}
                onFlash={showFlash}
                onAclUpdated={handleItemAclUpdated}
                onSpaceMoved={handleSpaceMoved}
                onSecretSaved={handleSecretSaved}
                onExpandRail={() => (railCollapsed = false)}
                onOpenMobileMenu={() => (mobileDrawerOpen = true)}
                onBack={() => closeContentReader(true)}
                onSubTabChange={handleReaderSubTabChange}
                onHistoryStateChange={handleHistoryStateChange}
                onPopTraversal={handlePopTraversal}
                onOpenRelated={handleOpenRelatedItem}
                onNavigatePermalink={handleNavigatePermalink}
                onSelectSpace={handleReaderSelectSpace}
                onSelectTag={handleReaderSelectTag}
                onFilterSourcePrefix={handleReaderFilterSourcePrefix}
                onCopyLink={handleCopyCurrentViewLink}
                onCopyMarkdownLink={handleCopyMarkdownLink}
                onLoadMoreBody={loadMoreItemBody}
                onRetry={() => {
                  if (activeItemId) void openContentItem(activeItemId);
                }}
                onImportAndLink={(target) => openEmailFeed({ linkTarget: target })}
                onCopyError={() => showFlash('err', 'Unable to copy to clipboard.')}
                mutatingItem={activeItemMutating}
                mutationError={activeItemMutationError}
                onArchiveItem={handleArchiveItem}
                onRestoreItem={handleRestoreItem}
                onClearMutationError={() => (activeItemMutationError = null)}
                onLightboxChange={(open) => (lightboxOpen = open)}
                onCopyMenuChange={(open) => (copyMenuOpen = open)}
              />
            </main>
          {:else}
            <main class="canvas-pane" aria-label="Documents collection">
              <ContentTable
                overview={contentOverview}
                items={contentItems}
                relatedTags={contentRelatedTags}
                mode={contentMode}
                {sourcesEnabled}
                loading={contentLoading}
                loadingMore={contentLoadingMore}
                error={contentError}
                hasMore={contentHasMore}
                searchQuery={contentQuery}
                selectedSpace={contentSpace}
                selectedTags={contentTags}
                selectedOrigin={contentOrigin}
                sourcePrefix={contentSourcePrefix}
                sourceLabel={contentSourceLabel}
                expiringOnly={contentExpiring}
                includeArchived={contentIncludeArchived}
                {expiredCount}
                {expiringSoon30Count}
                sort={contentSort}
                {isDesktopRail}
                showRailExpand={isDesktopRail && railCollapsed}
                onExpandRail={() => (railCollapsed = false)}
                onSearchChange={handleContentSearchChange}
                onAddTag={handleAddTag}
                onRemoveTag={handleRemoveTag}
                onPopToTagIndex={handlePopToTagIndex}
                onPopToSpace={handlePopToSpace}
                onSelectSpace={handleRailSpace}
                onSelectAllDocuments={handleRailAllItems}
                onSelectStatus={handleSelectStatus}
                onToggleExpiring={handleToggleExpiring}
                onOriginChange={handleOriginChange}
                onToggleArchived={handleToggleArchived}
                onSortChange={handleSortChange}
                onClearSourcePrefix={handleClearSourcePrefix}
                onClearFilters={handleClearContentFilters}
                onLoadMore={() => loadContentItems(false)}
                onOpenItem={handleOpenDocument}
                onRetry={loadContentInitial}
                onNavigateTab={selectUtilityTab}
                {bulkArchiving}
                focusKeywordNonce={tableFilterFocusNonce}
                onBulkArchive={handleBulkArchive}
              />
            </main>
          {/if}
        {:else}
          <main class="canvas-pane settings-d2-shell" aria-label="Settings">
            {#if !isDesktopRail}
              <header class="canvas-topbar settings-d2-mobile-topbar">
                <div class="canvas-topbar-inner settings-d2-mobile-topbar-inner">
                  <div class="canvas-topbar-left">
                    {#if activeTab === 'sources' && drawerMode !== null}
                      <button
                        type="button"
                        class="btn btn-ghost btn-sm settings-back-btn"
                        onclick={() => closeDrawer(true)}
                      >
                        <Icon name="arrow-left" size="sm" />
                        <span>Connectors</span>
                      </button>
                      <span class="topbar-crumb-sep" aria-hidden="true">/</span>
                      <span class="topbar-crumb-title">
                        {drawerMode === 'pick'
                          ? 'Add connector'
                          : drawerMode === 'add'
                            ? 'Add email connector'
                            : drawerMode === 'add-paperless'
                              ? 'Add Paperless-ngx'
                              : drawerSource
                                ? drawerSource.name
                                : 'Edit connector'}
                      </span>
                    {:else if activeTab === 'circles' && selectedCircleSlug !== null}
                      <button
                        type="button"
                        class="btn btn-ghost btn-sm settings-back-btn"
                        onclick={() => handleSelectCircle(null)}
                      >
                        <Icon name="arrow-left" size="sm" />
                        <span>Circles</span>
                      </button>
                      <span class="topbar-crumb-sep" aria-hidden="true">/</span>
                      <span class="topbar-crumb-title">
                        {selectedCircleSlug === 'new' ? 'New circle' : selectedCircleSlug}
                      </span>
                    {:else if activeTab === 'people' && selectedPersonSlug !== null}
                      <button
                        type="button"
                        class="btn btn-ghost btn-sm settings-back-btn"
                        onclick={() => handleSelectPerson(null)}
                      >
                        <Icon name="arrow-left" size="sm" />
                        <span>People</span>
                      </button>
                      <span class="topbar-crumb-sep" aria-hidden="true">/</span>
                      <span class="topbar-crumb-title">
                        {selectedPersonSlug === 'new' ? 'Add person' : selectedPersonSlug}
                      </span>
                    {:else if mobileSettingsRoot}
                      <button
                        type="button"
                        class="btn btn-ghost btn-sm settings-back-btn"
                        onclick={exitSettings}
                      >
                        <Icon name="arrow-left" size="sm" />
                        <span>Back</span>
                      </button>
                      <span class="topbar-divider" aria-hidden="true"></span>
                      <h1 class="topbar-title">Settings</h1>
                    {:else}
                      <button
                        type="button"
                        class="btn btn-ghost btn-sm settings-back-btn"
                        onclick={() => {
                          mobileSettingsRoot = true;
                          if (typeof window !== 'undefined') window.scrollTo({ top: 0 });
                        }}
                      >
                        <Icon name="arrow-left" size="sm" />
                        <span>Settings</span>
                      </button>
                      <span class="topbar-crumb-sep" aria-hidden="true">/</span>
                      <span class="topbar-crumb-title">{settingsSectionTitle}</span>
                    {/if}
                  </div>
                </div>
              </header>
            {/if}

            <div class="settings-d2-frame">
              <div class="settings-d2-content">
                {#if flash}
                  <div class="settings-flash-wrap">
                    <div
                      class="flash {flash.kind === 'err' ? 'flash-err' : ''}"
                      role={flash.kind === 'err' ? 'alert' : 'status'}
                    >
                      <span class="flash-content">
                        <span
                          class="status-dot {flash.kind === 'ok' ? 'status-dot-ok' : 'status-dot-err'}"
                          aria-hidden="true"
                        ></span>
                        <span>{flash.text}</span>
                      </span>
                      <button
                        type="button"
                        class="flash-dismiss"
                        aria-label="Dismiss message"
                        onclick={dismissFlash}
                      >
                        <Icon name="close" size="sm" />
                      </button>
                    </div>
                  </div>
                {/if}

                {#if !isDesktopRail && mobileSettingsRoot}
                  <div class="settings-mobile-dir">
                    <section class="section-block" aria-label="Account">
                      <div class="surface-box">
                        <button
                          type="button"
                          class="settings-dir-row"
                          onclick={() => selectUtilityTab('auth')}
                        >
                          <span class="settings-dir-left">
                            <span class="account-avatar" aria-hidden="true">{userInitial}</span>
                            <span class="settings-dir-text">
                              <span class="settings-dir-title">{user}</span>
                              <span class="settings-dir-sub">
                                Personal space: <code>{targetSpace}</code>
                              </span>
                            </span>
                          </span>
                          <span class="settings-dir-right">
                            <Icon name="chevron" size="sm" />
                          </span>
                        </button>
                      </div>
                    </section>

                    <section class="section-block" aria-label="Settings sections">
                      <div class="surface-box">
                        <button
                          type="button"
                          class="settings-dir-row"
                          onclick={() => selectUtilityTab('ai')}
                        >
                          <span class="settings-dir-left">
                            <span class="settings-dir-icon" aria-hidden="true">
                              <Icon name="link" size="sm" />
                            </span>
                            <span class="settings-dir-text">
                              <span class="settings-dir-title">AI Clients</span>
                              <span class="settings-dir-sub">{mobileAiSubtitle}</span>
                            </span>
                          </span>
                          <span class="settings-dir-right">
                            <Icon name="chevron" size="sm" />
                          </span>
                        </button>

                        {#if sourcesEnabled}
                          <button
                            type="button"
                            class="settings-dir-row"
                            onclick={() => selectUtilityTab('sources')}
                          >
                            <span class="settings-dir-left">
                              <span class="settings-dir-icon" aria-hidden="true">
                                <Icon name="mail" size="sm" />
                              </span>
                              <span class="settings-dir-text">
                                <span class="settings-dir-title">Connectors</span>
                                <span class="settings-dir-sub">{mobileConnectorsSubtitle}</span>
                              </span>
                            </span>
                            <span class="settings-dir-right">
                              {#if hasSourceErrors}
                                <span
                                  class="status-dot status-dot-err"
                                  aria-label="Connector has sync error"
                                ></span>
                              {/if}
                              <Icon name="chevron" size="sm" />
                            </span>
                          </button>
                        {/if}

                        <button
                          type="button"
                          class="settings-dir-row"
                          onclick={() => selectUtilityTab('circles')}
                        >
                          <span class="settings-dir-left">
                            <span class="settings-dir-icon" aria-hidden="true">
                              <Icon name="users" size="sm" />
                            </span>
                            <span class="settings-dir-text">
                              <span class="settings-dir-title">Circles</span>
                              <span class="settings-dir-sub">{mobileCirclesSubtitle}</span>
                            </span>
                          </span>
                          <span class="settings-dir-right">
                            <Icon name="chevron" size="sm" />
                          </span>
                        </button>

                        {#if showPeopleTab}
                          <button
                            type="button"
                            class="settings-dir-row"
                            onclick={() => selectUtilityTab('people')}
                          >
                            <span class="settings-dir-left">
                              <span class="settings-dir-icon" aria-hidden="true">
                                <Icon name="user" size="sm" />
                              </span>
                              <span class="settings-dir-text">
                                <span class="settings-dir-title">People</span>
                                <span class="settings-dir-sub">
                                  Accounts, vault access &amp; invites
                                </span>
                              </span>
                            </span>
                            <span class="settings-dir-right">
                              <Icon name="chevron" size="sm" />
                            </span>
                          </button>
                        {/if}

                        <button
                          type="button"
                          class="settings-dir-row"
                          onclick={() => selectUtilityTab('activity')}
                        >
                          <span class="settings-dir-left">
                            <span class="settings-dir-icon" aria-hidden="true">
                              <Icon name="shield" size="sm" />
                            </span>
                            <span class="settings-dir-text">
                              <span class="settings-dir-title">Activity &amp; Keys</span>
                              <span class="settings-dir-sub">Recent events &amp; signing keys</span>
                            </span>
                          </span>
                          <span class="settings-dir-right">
                            <Icon name="chevron" size="sm" />
                          </span>
                        </button>
                      </div>
                    </section>

                    <section class="section-block" aria-label="Preferences">
                      <div class="surface-box">
                        <button
                          type="button"
                          class="settings-dir-row"
                          onclick={() => (shortcutsOpen = true)}
                        >
                          <span class="settings-dir-left">
                            <span class="settings-dir-icon" aria-hidden="true">
                              <Icon name="help" size="sm" />
                            </span>
                            <span class="settings-dir-text">
                              <span class="settings-dir-title">Keyboard shortcuts</span>
                            </span>
                          </span>
                          <span class="settings-dir-right">
                            <Icon name="chevron" size="sm" />
                          </span>
                        </button>
                      </div>
                    </section>

                    <section class="section-block" aria-label="Session">
                      <div class="surface-box">
                        <button
                          type="button"
                          class="settings-dir-row settings-dir-row-danger"
                          disabled={signingOut}
                          onclick={handleLogout}
                        >
                          <span class="settings-dir-left">
                            <span class="settings-dir-icon" aria-hidden="true">
                              <Icon name="logout" size="sm" />
                            </span>
                            <span class="settings-dir-text">
                              <span class="settings-dir-title">
                                {signingOut ? 'Signing out...' : 'Sign out'}
                              </span>
                            </span>
                          </span>
                        </button>
                      </div>
                    </section>
                  </div>
                {:else if activeTab === 'sources' && drawerMode !== null}
                  {#if isDesktopRail}
                    <div class="settings-d2-editor-crumb">
                      <button
                        type="button"
                        class="settings-d2-back-btn"
                        onclick={() => closeDrawer(true)}
                      >
                        <Icon name="arrow-left" size="sm" />
                        <span>Connectors</span>
                      </button>
                      <span class="topbar-crumb-sep" aria-hidden="true">/</span>
                      <span class="topbar-crumb-title">
                        {drawerMode === 'pick'
                          ? 'Add connector'
                          : drawerMode === 'add'
                            ? 'Add email connector'
                            : drawerMode === 'add-paperless'
                              ? 'Add Paperless-ngx'
                              : drawerSource
                                ? drawerSource.name
                                : 'Edit connector'}
                      </span>
                    </div>
                  {/if}

                  {#if drawerMode === 'pick'}
                    <section class="section-block" aria-label="Choose connector type">
                      <div class="settings-d2-pane-head">
                        <div class="settings-d2-pane-copy">
                          <h1>Add connector</h1>
                          <p class="settings-d2-pane-sub">
                            Choose a recurring external source for selective import into your spaces.
                          </p>
                        </div>
                      </div>

                      <div class="flush-list">
                        <button
                          type="button"
                          class="flush-row connector-catalog-row"
                          onclick={() => openAddDrawer('gmail')}
                        >
                          <span class="connector-catalog-left">
                            <span class="connector-row-icon" aria-hidden="true">
                              <Icon name="mail" size="sm" />
                            </span>
                            <span class="row-main">
                              <span class="row-title">Email (IMAP)</span>
                              <span class="row-sub">
                                Triage mailboxes and import selected messages + attachments
                              </span>
                            </span>
                          </span>
                          <span class="row-cue" aria-hidden="true">
                            <Icon name="chevron" size="sm" />
                          </span>
                        </button>

                        <button
                          type="button"
                          class="flush-row connector-catalog-row"
                          onclick={openAddPaperlessDrawer}
                        >
                          <span class="connector-catalog-left">
                            <span class="connector-row-icon" aria-hidden="true">
                              <Icon name="file-text" size="sm" />
                            </span>
                            <span class="row-main">
                              <span class="row-title">Paperless-ngx</span>
                              <span class="row-sub">
                                Browse OCR documents and import with zero-copy <code>paperless:doc/&lt;id&gt;</code> references
                              </span>
                            </span>
                          </span>
                          <span class="row-cue" aria-hidden="true">
                            <Icon name="chevron" size="sm" />
                          </span>
                        </button>
                      </div>
                    </section>
                  {:else if drawerMode === 'add-paperless' || (drawerMode === 'edit' && drawerSource && getSourceKind(drawerSource) === 'paperless')}
                    <PaperlessEditor
                      mode={drawerMode === 'add-paperless' ? 'add' : 'edit'}
                      source={drawerMode === 'edit' ? drawerSource : null}
                      focusToken={editorFocusPassword}
                      draft={drawerDraft}
                      draftNotice={drawerDraftNotice}
                      saving={drawerSaving}
                      serverError={drawerError}
                      sourceBusy={drawerSourceId ? (busyBySource[drawerSourceId] ?? null) : null}
                      discoveredTags={drawerSourceId
                        ? (discoveredTagsBySource[drawerSourceId] ?? null)
                        : null}
                      onBack={() => closeDrawer(true)}
                      onSubmit={handleDrawerSubmit}
                      onTest={handleTest}
                      onToggle={handleToggle}
                      onRequestDelete={(source) => {
                        confirmModal = { kind: 'delete-source', source };
                      }}
                      onDismissDraftNotice={() => {
                        drawerDraftNotice = null;
                      }}
                    />
                  {:else}
                    <SourceEditor
                      mode={drawerMode === 'edit' ? 'edit' : 'add'}
                      source={drawerSource}
                      initialPreset={editorInitialPreset}
                      focusPassword={editorFocusPassword}
                      draft={drawerDraft}
                      draftNotice={drawerDraftNotice}
                      {defaults}
                      {targetSpace}
                      saving={drawerSaving}
                      serverError={drawerError}
                      sourceBusy={drawerSourceId ? (busyBySource[drawerSourceId] ?? null) : null}
                      discoveredFolders={drawerSourceId
                        ? (discoveredBySource[drawerSourceId] ?? null)
                        : null}
                      onBack={() => closeDrawer(true)}
                      onSubmit={handleDrawerSubmit}
                      onSync={handleSync}
                      onTest={handleTest}
                      onToggle={handleToggle}
                      onRequestDelete={(source) => {
                        confirmModal = { kind: 'delete-source', source };
                      }}
                      onDismissDraftNotice={() => {
                        drawerDraftNotice = null;
                      }}
                    />
                  {/if}
                {:else if activeTab === 'circles'}
                  <CirclesView
                    circles={circlesList}
                    {knownUsers}
                    currentUser={user}
                    loading={circlesLoading}
                    error={circlesError}
                    includeArchived={circlesIncludeArchived}
                    {selectedCircleSlug}
                    {isDesktopRail}
                    {request}
                    onSelectCircle={handleSelectCircle}
                    onToggleIncludeArchived={handleToggleCirclesIncludeArchived}
                    onRefresh={() => loadCircles(circlesIncludeArchived, true)}
                    onFlash={showFlash}
                    onRequestConfirm={(modal) => (confirmModal = modal)}
                    onMutated={handleCirclesMutated}
                  />
                {:else if activeTab === 'people' && showPeopleTab}
                  <PeopleView
                    users={peopleList}
                    ownedCircles={adminOwnedCircles}
                    currentUser={user}
                    loading={peopleLoading}
                    error={peopleError}
                    {selectedPersonSlug}
                    {isDesktopRail}
                    {request}
                    onSelectPerson={handleSelectPerson}
                    onRefresh={() => loadPeople(true)}
                    onFlash={showFlash}
                    onRequestConfirm={(modal) => (confirmModal = modal)}
                    onMutated={handlePeopleMutated}
                    onSelfStatusChanged={handleSelfStatusChanged}
                    onInviteModalChange={(open) => (peopleInviteModalOpen = open)}
                  />
                {:else if activeTab === 'sources'}
                  <section class="section-block" aria-label="Recurring connectors">
                    <div class="settings-d2-pane-head connectors-pane-head">
                      <div class="settings-d2-pane-copy">
                        <h1>Connectors</h1>
                        <p class="settings-d2-pane-sub">
                          Recurring external sources for selective import into your spaces.
                        </p>
                      </div>
                      <div class="section-head-actions">
                        <button
                          type="button"
                          class="btn btn-primary btn-sm"
                          onclick={openConnectorPicker}
                        >
                          <Icon name="plus" size="sm" />
                          <span>Add connector</span>
                        </button>
                      </div>
                    </div>

                    {#if sources.length === 0}
                      <div class="flush-empty-action">
                        <div class="flush-empty-copy">
                          <strong>No connectors configured yet</strong>
                          <p>
                            Connect an email mailbox or Paperless-ngx server to browse and
                            selectively import items into your spaces.
                          </p>
                        </div>
                        <button
                          type="button"
                          class="btn btn-primary btn-sm"
                          onclick={openConnectorPicker}
                        >
                          <Icon name="plus" size="sm" />
                          <span>Add connector</span>
                        </button>
                      </div>
                    {:else}
                      <div class="flush-list connectors-flush-list" aria-label="Connected sources">
                        {#each sources as src (src.id)}
                          {@const busy = busyBySource[src.id] ?? null}
                          {@const isPaperless = getSourceKind(src) === 'paperless'}
                          <div class="flush-row source-row connectors-flush-row">
                            <button
                              type="button"
                              class="source-row-trigger"
                              onclick={() => openEditDrawer(src)}
                            >
                              <span class="connector-row-icon" aria-hidden="true">
                                <Icon name={isPaperless ? 'file-text' : 'mail'} size="sm" />
                              </span>
                              {#if !src.enabled}
                                <span
                                  class="status-dot status-dot-paused"
                                  aria-label="Paused"
                                ></span>
                              {:else if src.last_error}
                                <span
                                  class="status-dot status-dot-err"
                                  aria-label="Sync error"
                                ></span>
                              {/if}
                              <span class="row-main">
                                <span class="row-title-line">
                                  <span class="row-title">{src.name}</span>
                                  <span class="micro-label">
                                    {isPaperless
                                      ? 'Paperless-ngx'
                                      : src.sync_mode === 'auto'
                                        ? 'Auto-import'
                                        : 'Triage in Feed'}
                                  </span>
                                </span>
                                {#if src.last_error}
                                  <span class="row-sub row-sub-err">{src.last_error}</span>
                                {:else}
                                  <span class="row-sub tabular">{formatSourceSubtitle(src)}</span>
                                {/if}
                              </span>
                            </button>

                            <div class="source-row-end">
                              {#if src.last_error}
                                <button
                                  type="button"
                                  class="btn btn-sm btn-danger"
                                  disabled={busy !== null}
                                  onclick={() => openEditDrawer(src, true)}
                                >
                                  Fix
                                </button>
                              {:else if !src.enabled}
                                <button
                                  type="button"
                                  class="btn btn-sm"
                                  disabled={busy !== null}
                                  onclick={() => handleToggle(src)}
                                >
                                  {busy === 'toggle' ? 'Resuming...' : 'Resume'}
                                </button>
                              {:else if src.sync_mode === 'auto'}
                                <button
                                  type="button"
                                  class="btn btn-sm"
                                  disabled={busy !== null}
                                  onclick={() => handleSync(src)}
                                >
                                  <Icon name="sync" size="sm" />
                                  <span>{busy === 'sync' ? 'Syncing...' : 'Sync'}</span>
                                </button>
                              {:else}
                                <button
                                  type="button"
                                  class="btn btn-sm"
                                  disabled={busy !== null}
                                  onclick={() => handleTest(src)}
                                >
                                  <span>{busy === 'test' ? 'Testing...' : 'Test'}</span>
                                </button>
                              {/if}

                              <button
                                type="button"
                                class="icon-btn chevron-btn"
                                aria-label="Configure {src.name}"
                                onclick={() => openEditDrawer(src)}
                              >
                                <Icon name="chevron" size="sm" />
                              </button>
                            </div>
                          </div>
                        {/each}
                      </div>
                    {/if}
                  </section>
                {:else}
                  <AuthView
                    section={activeTab === 'ai'
                      ? 'ai'
                      : activeTab === 'activity'
                        ? 'activity'
                        : 'account'}
                    data={authData}
                    {user}
                    {displayName}
                    {targetSpace}
                    {sourcesEnabled}
                    loading={authLoading}
                    error={authError}
                    {sourceNames}
                    {revokingSessionId}
                    {revokingAll}
                    auditFilter={authAuditFilter}
                    onAuditFilterChange={handleAuditFilterChange}
                    onRefresh={() => loadAuth()}
                    onRequestRevokeSession={(session) => {
                      confirmModal = { kind: 'revoke-session', session };
                    }}
                    onRequestRevokeAll={(count) => {
                      confirmModal = { kind: 'revoke-all-sessions', count };
                    }}
                    onCopyError={() => showFlash('err', 'Unable to copy to clipboard.')}
                  />
                {/if}
              </div>
            </div>
          </main>
        {/if}
      </div>
    </div>

    {#if !isDesktopRail && mobileDrawerOpen && !isSettingsTab}
      <div class="drawer-layer">
        <button
          type="button"
          class="scrim"
          tabindex="-1"
          aria-label="Close navigation menu"
          onclick={() => (mobileDrawerOpen = false)}
        ></button>
        <div class="drawer-panel">
          <AppRail
            {activeTab}
            overview={contentOverview}
            {sources}
            selectedSpace={contentSpace}
            selectedTags={contentTags}
            {expandedSpaces}
            {spaceTagsBySpace}
            {loadingSpaceTags}
            {sourcesEnabled}
            canImport={canImportFromEmail}
            {feedSourceId}
            {feedExpanded}
            {hasSourceErrors}
            {user}
            {targetSpace}
            drawerMode={true}
            onOpenCommandPalette={openCommandPalette}
            onSelectAllItems={handleRailAllItems}
            onSelectFeed={() => openEmailFeed()}
            onSelectFeedSource={(sourceId) => openEmailFeed({ sourceId })}
            onToggleFeedExpand={() => (feedExpanded = !feedExpanded)}
            onSelectSpace={handleRailSpace}
            onSelectSpaceTag={handleRailSpaceTag}
            onToggleSpaceExpand={handleToggleSpaceExpand}
            onOpenSettings={openSettingsEntry}
            onCollapseOrClose={() => (mobileDrawerOpen = false)}
          />
        </div>
      </div>
    {/if}

    <CommandPalette
      open={commandPaletteOpen}
      overview={contentOverview}
      recentItems={paletteRecentItems}
      {sourcesEnabled}
      showPeople={showPeopleTab}
      canImport={canImportFromEmail}
      {request}
      onClose={() => (commandPaletteOpen = false)}
      onOpenItem={handleOpenDocument}
      onSearchAll={handlePaletteSearchAll}
      onSearchEmail={(q) => openEmailFeed({ query: q, status: 'all' })}
      onOpenImporter={() => openEmailFeed()}
      onSelectAllItems={handleRailAllItems}
      onSelectExpiring={handleRailExpiring}
      onSelectArchived={handleRailArchived}
      onSelectSpace={handleRailSpace}
      onSelectTab={selectUtilityTab}
    />
  {/if}

  <ShortcutsModal
    open={shortcutsOpen}
    onClose={() => (shortcutsOpen = false)}
  />

  <ConfirmModal
    modal={confirmModal}
    busy={confirmBusy}
    onCancel={closeConfirmModal}
    onConfirm={executeConfirmModal}
  />
</div>
