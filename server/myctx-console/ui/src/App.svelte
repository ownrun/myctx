<script lang="ts">
  import { onMount, tick } from 'svelte';
  import AuthView from './AuthView.svelte';
  import ConfirmModal from './ConfirmModal.svelte';
  import AgentAccess from './components/AgentAccess.svelte';
  import SecretApprovals from './components/SecretApprovals.svelte';
  import AppRail from './components/AppRail.svelte';
  import CirclesView from './components/CirclesView.svelte';
  import CommandPalette from './components/CommandPalette.svelte';
  import ContentReader from './components/ContentReader.svelte';
  import FilesView from './components/FilesView.svelte';
  import ContentTable from './components/ContentTable.svelte';
  import EmailFeed from './components/EmailFeed.svelte';
  import PaperlessEditor from './components/PaperlessEditor.svelte';
  import ShortcutsModal from './components/ShortcutsModal.svelte';
  import Icon from './Icon.svelte';
  import SourceEditor from './SourceEditor.svelte';
  import { loadDocumentPage, type DocumentPage } from './lib/documentSearch';
  import { applyDetailToSummary } from './lib/documentEditor';
  import {
    buildLoginReturnTo,
    buildPermalink,
    defaultPermalinkState,
    parsePermalink,
    type PermalinkState,
  } from './lib/permalink';
  import type { Approval } from './lib/secretAccess';
  import {
    ApiError,
    apiRequest,
    buildSafeReauthHref,
    copyValue,
    errorMessage,
    formatSourceSubtitle,
    getSourceKind,
    isSafeExternalNavUrl,
    isTypingTarget,
    MAX_FILTER_TAGS,
    type AuditFilter,
    type AuthActivityResponse,
    type AuthIdentitiesResponse,
    type AuthInfoResponse,
    type AuthProviderInfo,
    type AuthProvidersResponse,
    type AuthSessionsResponse,
    type BusyKind,
    type CircleView,
    type CirclesListResponse,
    type ConfirmModalState,
    type ConsoleTab,
    type ContentBulkArchiveResponse,
    type ContentDocumentDetail,
    type ContentDocumentMutationResponse,
    type ContentDocumentSummary,
    type ContentDocumentsResponse,
    type ContentMode,
    type ContentOriginFilter,
    type ContentOverviewResponse,
    type ContentSort,
    type ContentTagStat,
    type DraftResponse,
    type FeedStats,
    type FeedStatusFilter,
    type Flash,
    type HistoryViewMode,
    type ImportEmailOutcome,
    type ImporterLinkTarget,
    type DocumentAclMutationResponse,
    type LinkIdentityResponse,
    type LogoutAllResponse,
    type LogoutResponse,
    type MeResponse,
    type MoveSpaceResponse,
    type MultipartCompleteResponse,
    type PresetId,
    type PutSecretResponse,
    type ReaderSubTab,
    type SearchMatch,
    type SettingsTab,
    type Source,
    type SourceDefaults,
    type SourceDraft,
    type SourcePayload,
    type SourceTestResponse,
    type SyncOutcome,
    type TraversalCrumb,
    type UploadCapabilities,
    type UserIdentityView,
    type WebSessionView,
  } from './types';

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
  let authenticated = $state(false);
  let user = $state('');
  let displayName = $state('');
  let targetSpace = $state('');
  let csrfToken = $state('');
  let secretsEnabled = $state(false);
  let secretPendingCount = $state(0);
  let accessRoute = $state(defaultPermalinkState().access);
  let approvalFocus = $state('');

  function readApprovalFocus() {
    approvalFocus = /^#approval-([0-9a-f-]{36})$/.exec(window.location.hash)?.[1] ?? '';
  }
  let oidcDisplayName = $state('SSO');
  let authProviders = $state<AuthProviderInfo[]>([]);
  let sourcesEnabled = $state(true);
  let uploadCapabilities = $state<UploadCapabilities | null>(null);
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
  let initialHashForLogin = $state(
    typeof window !== 'undefined' ? window.location.hash : '',
  );
  let initialPermalink: PermalinkState =
    typeof window !== 'undefined'
      ? parsePermalink(window.location.search)
      : defaultPermalinkState();
  let applyingPopstate = false;

  let fileFilters = $state({ q: '', kind: '', space: '' });
  let fileSearch = $state<HTMLInputElement>();
  let activeTab = $state<ConsoleTab>('documents');
  let settingsReturnPermalink = $state<PermalinkState | null>(null);
  let mobileSettingsRoot = $state(false);
  let selectedCircleSlug = $state<string | null>(null);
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
  let readerEditing = $state(false);
  let editTriggerNonce = $state(0);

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
  let inspectorToggleNonce = $state(0);

  // Sidebar expandable Spaces tree state
  let expandedSpaces = $state<Set<string>>(new Set());
  let spaceTagsBySpace = $state<Record<string, ContentTagStat[]>>({});
  let loadingSpaceTags = $state<Set<string>>(new Set());
  let sessionEpoch = 0;

  // Workspace overview stats & urgent <=30d expiry strip data
  let contentOverview = $state<ContentOverviewResponse | null>(null);
  let urgentExpiringDocuments = $state<ContentDocumentSummary[]>([]);
  let paletteFallbackRecent = $state<ContentDocumentSummary[]>([]);
  let overviewFetchSeq = 0;
  let urgentExpiringSeq = 0;

  // Content Collection Table state
  let contentDocuments = $state<ContentDocumentSummary[]>([]);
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
  let loadedContentSpace = $state('');
  let contentTags = $state<string[]>([]);
  let contentOrigin = $state<ContentOriginFilter>('');
  let contentSourcePrefix = $state('');
  let contentSourceLabel = $state('');
  let contentExpiring = $state(false);
  let contentIncludeArchived = $state(false);
  let contentSort = $state<ContentSort>('');
  let contentPage: DocumentPage | undefined;

  // Content Reader controlled state
  let activeDocumentId = $state<string | null>(null);
  let activeDocument = $state<ContentDocumentDetail | null>(null);
  let activeDocumentLoading = $state(false);
  let activeDocumentSlow = $state(false);
  let activeDocumentLoadingMore = $state(false);
  let activeDocumentError = $state<string | null>(null);
  let activeDocumentMutating = $state(false);
  let activeDocumentMutationError = $state<string | null>(null);
  let bulkArchiving = $state(false);
  let readerSubTab = $state<ReaderSubTab>('read');
  let historyMode = $state<HistoryViewMode>('compare');
  let historyVersion = $state<number | null>(null);
  let historyCompareFrom = $state<number | null>(null);
  let traversalStack = $state<TraversalCrumb[]>([]);
  let documentFetchSeq = 0;
  let documentSlowTimer: ReturnType<typeof setTimeout> | null = null;
  const MAX_DOCUMENT_CACHE = 24;
  const documentDetailCache = new Map<string, ContentDocumentDetail>();

  // Auth tab state
  let authData = $state<AuthInfoResponse | null>(null);
  let authLoading = $state(false);
  let authError = $state<string | null>(null);
  let authAuditFilter = $state<AuditFilter>('all');
  let revokingSessionId = $state<string | null>(null);
  let loggingOutAll = $state(false);
  let linkingProviderId = $state<string | null>(null);
  let unlinkingIdentityId = $state<string | null>(null);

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

  const isSettingsTab = $derived(
    activeTab === 'auth' ||
      activeTab === 'sources' ||
      activeTab === 'circles',
  );

  const userInitial = $derived(
    ((displayName.trim() || user.trim()).charAt(0) || '?').toUpperCase(),
  );

  const settingsSectionTitle = $derived.by(() => {
    if (activeTab === 'sources') return 'Connectors';
    if (activeTab === 'circles') return 'Circles';
    return 'Account';
  });

  const signInButtonLabel = $derived.by(() => {
    const label = authProviders[0]?.display_name.trim() || oidcDisplayName.trim();
    return label ? `Continue to ${label}` : 'Continue';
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

  const scopedUrgentDocuments = $derived.by(() =>
    loadedContentSpace
      ? urgentExpiringDocuments.filter((document) => document.space === loadedContentSpace)
      : urgentExpiringDocuments,
  );

  const expiredCount = $derived(
    scopedUrgentDocuments.filter((document) => document.days_left !== null && document.days_left < 0).length,
  );

  const expiringSoon30Count = $derived(
    scopedUrgentDocuments.filter((document) => document.days_left !== null && document.days_left >= 0).length,
  );

  const paletteRecentDocuments = $derived(
    contentDocuments.length > 0
      ? contentDocuments.slice(0, 5)
      : paletteFallbackRecent,
  );

  function currentPermalinkState(): PermalinkState {
    return {
      tab: activeTab,
      access: accessRoute,
      space: activeTab === 'files' ? fileFilters.space : contentSpace,
      fileKind: fileFilters.kind,
      tags: contentTags,
      q: activeTab === 'files' ? fileFilters.q : activeTab === 'feed' ? feedQuery : contentQuery,
      origin: contentOrigin,
      src: contentSourcePrefix,
      expiring: contentExpiring,
      archived: contentIncludeArchived,
      sort: contentSort,
      document: activeTab === 'documents' ? activeDocumentId : null,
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
    initialHashForLogin = window.location.hash;
  }

  function resolveSourceLabel(prefix: string): string {
    if (!prefix) return '';
    const lower = prefix.toLowerCase();
    const matched = sources.find((s) =>
      s.id.replace(/-/g, '').toLowerCase().startsWith(lower),
    );
    return matched ? matched.name : 'Email source';
  }

  function clearActiveDocumentState() {
    documentFetchSeq++;
    activeDocumentId = null;
    activeDocument = null;
    activeDocumentError = null;
    activeDocumentMutationError = null;
    activeDocumentLoading = false;
    activeDocumentSlow = false;
    activeDocumentLoadingMore = false;
    if (documentSlowTimer !== null) {
      clearTimeout(documentSlowTimer);
      documentSlowTimer = null;
    }
    resetReaderLocalForNewDocument();
    traversalStack = [];
    lightboxOpen = false;
    copyMenuOpen = false;
    readerEditing = false;
  }

  function applyPermalinkState(
    st: PermalinkState,
    options: { preserveTraversal?: boolean } = {},
  ): Promise<void> {
    const pending: Promise<unknown>[] = [];
    applyingPopstate = true;
    try {
      const targetTab: ConsoleTab =
        (st.tab === 'sources' || st.tab === 'feed') && !sourcesEnabled
          ? 'documents'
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
      accessRoute = st.access;
      if (targetTab === 'files') {
        drawerMode = null;
        drawerSourceId = null;
        feedLinkTarget = null;
        traversalStack = [];
        clearActiveDocumentState();
        fileFilters = { q: st.q, kind: st.fileKind, space: st.space };
        if (!contentOverview) pending.push(loadContentOverview('', []));
        return Promise.allSettled(pending).then(() => {});
      }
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
        clearActiveDocumentState();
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
            pending.push(hydrateFeedLinkTarget(st.link));
          }
        } else {
          feedLinkTarget = null;
        }
        if (!contentOverview) pending.push(loadContentOverview('', []));
      } else if (targetTab === 'documents') {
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

        if (st.document) {
          if (st.document !== activeDocumentId || !activeDocument) {
            pending.push(openContentDocument(st.document));
          }
          if (!contentOverview) {
            pending.push(loadContentOverview('', []));
          }
        } else {
          if (activeDocumentId !== null) {
            clearActiveDocumentState();
          }
          if (!contentLoaded || prevFiltersKey !== nextFiltersKey) {
            pending.push(loadContentOverview(contentSpace, contentTags));
            pending.push(loadContentDocuments(true));
          } else if (!contentOverview) {
            pending.push(loadContentOverview(contentSpace, contentTags));
          }
        }
      } else if (targetTab === 'circles') {
        mobileSettingsRoot = false;
        drawerMode = null;
        drawerSourceId = null;
        feedLinkTarget = null;
        selectedCircleSlug = st.circle;
        clearActiveDocumentState();
        if (!contentOverview) pending.push(loadContentOverview('', []));
        pending.push(loadCircles(circlesIncludeArchived));
      } else if (targetTab === 'sources') {
        mobileSettingsRoot = false;
        selectedCircleSlug = null;
        clearActiveDocumentState();
        if (!contentOverview) pending.push(loadContentOverview('', []));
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
      } else if (targetTab === 'auth' || targetTab === 'secrets' || targetTab === 'agents') {
        mobileSettingsRoot = false;
        selectedCircleSlug = null;
        clearActiveDocumentState();
        if (!contentOverview) pending.push(loadContentOverview('', []));
        drawerMode = null;
        drawerSourceId = null;
        if (targetTab === 'auth' && !authData && !authLoading) {
          pending.push(loadAuth());
        }
      }
    } finally {
      applyingPopstate = false;
    }
    return Promise.allSettled(pending).then(() => {});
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
    initialHashForLogin = window.location.hash;
      if (!authenticated) return;
      readApprovalFocus();
      const parsed = parsePermalink(window.location.search);
      applyPermalinkState(parsed);
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  });

  function loginHrefForProvider(providerId?: string): string {
    const returnTo = buildLoginReturnTo(initialSearchForLogin, initialHashForLogin);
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

  const hasSourceErrors = $derived(sources.some((s) => Boolean(s.last_error)));
  const canImportFromEmail = $derived(sourcesEnabled && sources.length > 0);

  const showMobileTopBar = $derived(
    !isDesktopRail &&
      !isSettingsTab &&
      activeTab !== 'feed' &&
      !(activeTab === 'documents' && activeDocumentId !== null),
  );

  const mobileBarTitle = $derived.by(() => {
    if (activeTab === 'files') return 'Files';
    if (activeTab === 'agents') return 'Agents';
    if (activeTab === 'secrets') return 'Secret access';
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
    secretsEnabled = false;
    secretPendingCount = 0;
    accessRoute = defaultPermalinkState().access;
    sources = [];
    discoveredBySource = {};
    contentOverview = null;
    urgentExpiringDocuments = [];
    paletteFallbackRecent = [];
    settingsReturnPermalink = null;
    mobileSettingsRoot = false;
    selectedCircleSlug = null;
    displayName = '';
    uploadCapabilities = null;
    fileFilters = { q: '', kind: '', space: '' };
    overviewFetchSeq++;
    urgentExpiringSeq++;
    expandedSpaces = new Set();
    spaceTagsBySpace = {};
    loadingSpaceTags = new Set();
    sessionEpoch++;
    contentDocuments = [];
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
    loadedContentSpace = '';
    contentTags = [];
    contentOrigin = '';
    contentSourcePrefix = '';
    contentSourceLabel = '';
    contentExpiring = false;
    contentIncludeArchived = false;
    contentSort = '';
    contentPage?.controller.abort();
    contentPage = undefined;
    clearActiveDocumentState();
    activeDocumentMutating = false;
    bulkArchiving = false;
    documentDetailCache.clear();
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
    confirmModal = null;
    drawerMode = null;
    drawerSourceId = null;
    drawerDraft = null;
    drawerDraftNotice = null;
    drawerError = null;
    activeTab = 'documents';
    document.title = 'myctx';
    if (clearUrl && typeof window !== 'undefined') {
      window.history.replaceState(null, '', '/');
      initialSearchForLogin = '';
      initialHashForLogin = '';
    } else if (typeof window !== 'undefined') {
      initialSearchForLogin = window.location.search;
    initialHashForLogin = window.location.hash;
    }
    if (fetchProviders && typeof window !== 'undefined' && authProviders.length === 0) {
      void loadAuthProviders();
    }
  }

  function redirectIfFreshAuthRequired(err: unknown): boolean {
    if (
      err instanceof ApiError &&
      err.status === 403 &&
      err.code === 'fresh_auth_required' &&
      err.reauthUrl &&
      typeof window !== 'undefined'
    ) {
      const returnTo = window.location.pathname + window.location.search;
      const target = buildSafeReauthHref(err.reauthUrl, returnTo);
      if (target) {
        window.location.assign(target);
        return true;
      }
    }
    return false;
  }

  async function request<T>(
    path: string,
    options: { method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'; body?: unknown; signal?: AbortSignal } = {},
  ): Promise<T> {
    try {
      return await apiRequest<T>(path, { ...options, csrfToken });
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        if (err.code === 'eligibility_recheck_required' && err.reauthUrl) {
          const returnTo =
            typeof window !== 'undefined'
              ? window.location.pathname + window.location.search
              : '/';
          const target = buildSafeReauthHref(err.reauthUrl, returnTo);
          if (target && typeof window !== 'undefined') {
            window.location.assign(target);
            throw err;
          }
        }
        if (authenticated) {
          resetToSignedOut(false);
        }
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
      const res = await request<ContentDocumentsResponse>(
        '/api/content/documents?expiring_days=30&sort=expiring&limit=20',
      );
      if (seq !== urgentExpiringSeq) return;
      urgentExpiringDocuments = res.documents;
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

  function buildContentDocumentsUrl(offset = 0): string {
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
    params.set('offset', String(offset));
    return `/api/content/documents?${params.toString()}`;
  }

  async function loadContentDocuments(reset = true, preview?: DocumentPage) {
    contentPage?.controller.abort();
    const offset = reset ? 0 : (contentNextOffset ?? contentDocuments.length);
    const page = loadDocumentPage(request, buildContentDocumentsUrl(offset), preview);
    contentPage = page;
    if (reset) {
      contentLoading = true;
      contentError = null;
    } else {
      contentLoadingMore = true;
    }
    try {
      const res = await page.response;
      if (page !== contentPage) return;
      contentMode = res.mode;
      contentDocuments = reset ? res.documents : [...contentDocuments, ...res.documents];
      loadedContentSpace = contentSpace;
      contentRelatedTags = res.related_tags ?? [];
      contentHasMore = res.has_more;
      contentNextOffset = res.next_offset;
      contentLoaded = true;
    } catch (err) {
      if (page !== contentPage) return;
      contentError = errorMessage(err, 'Failed to load documents.');
    } finally {
      if (page === contentPage) {
        contentPage = undefined;
        contentLoading = false;
        contentLoadingMore = false;
      }
    }
  }

  async function loadContentInitial() {
    await Promise.all([
      loadContentOverview(contentSpace, contentTags),
      loadContentDocuments(true),
    ]);
  }

  function cacheDocumentDetail(detail: ContentDocumentDetail) {
    if (documentDetailCache.has(detail.id)) {
      documentDetailCache.delete(detail.id);
    }
    documentDetailCache.set(detail.id, detail);
    if (documentDetailCache.size > MAX_DOCUMENT_CACHE) {
      const oldestKey = documentDetailCache.keys().next().value;
      if (oldestKey !== undefined) documentDetailCache.delete(oldestKey);
    }
  }

  async function openContentDocument(id: string, focusFile?: string) {
    const seq = ++documentFetchSeq;
    activeDocumentId = id;
    activeDocumentError = null;
    activeDocumentMutationError = null;
    if (documentSlowTimer !== null) {
      clearTimeout(documentSlowTimer);
      documentSlowTimer = null;
    }
    activeDocumentSlow = false;

    const cached = focusFile ? undefined : documentDetailCache.get(id);
    if (cached) {
      activeDocument = cached;
      activeDocumentLoading = false;
    } else {
      activeDocumentLoading = true;
      documentSlowTimer = setTimeout(() => {
        if (seq === documentFetchSeq) activeDocumentSlow = true;
      }, 150);
    }

    try {
      if (!circlesLoaded && !circlesLoading) {
        void loadCircles(circlesIncludeArchived);
      }
      const focus = focusFile ? '&focus_file=' + encodeURIComponent(focusFile) : '';
      const detail = await request<ContentDocumentDetail>(
        `/api/content/documents/${encodeURIComponent(id)}?include_archived=true${focus}`,
      );
      if (seq !== documentFetchSeq) return;
      if (!focusFile) cacheDocumentDetail(detail);
      activeDocument = detail;
    } catch (err) {
      if (seq !== documentFetchSeq) return;
      if (!cached || (err instanceof ApiError && err.status === 404)) {
        documentDetailCache.delete(id);
        activeDocument = null;
      }
      activeDocumentError = errorMessage(err, 'Failed to load document.');
    } finally {
      if (seq === documentFetchSeq) {
        if (documentSlowTimer !== null) {
          clearTimeout(documentSlowTimer);
          documentSlowTimer = null;
        }
        activeDocumentLoading = false;
        activeDocumentSlow = false;
      }
    }
  }

  function resetReaderLocalForNewDocument() {
    readerSubTab = 'read';
    historyMode = 'compare';
    historyVersion = null;
    historyCompareFrom = null;
  }

  async function hydrateFeedLinkTarget(docId: string) {
    const epoch = sessionEpoch;
    try {
      const detail = await request<ContentDocumentDetail>(
        `/api/content/documents/${encodeURIComponent(docId)}?body_offset=0&max_body_chars=1000&include_archived=true`,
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
    clearActiveDocumentState();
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
      handleRailAllDocuments();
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
    if (linked && activeDocumentId === linked.id) {
      relationsReloadNonce++;
    }
  }

  function handleOpenDocument(id: string, hit?: SearchMatch) {
    mobileDrawerOpen = false;
    feedLinkTarget = null;
    if (drawerMode !== null) closeDrawer(false);
    activeTab = 'documents';
    traversalStack = [];
    resetReaderLocalForNewDocument();
    if (hit) {
      if (activeDocument?.id !== id) activeDocument = null;
      readerSubTab = hit.kind === 'secret_field' ? 'secret' : 'files';
    }
    const opened = openContentDocument(id, hit && hit.kind !== 'secret_field' ? hit.file_id : undefined);
    syncUrl('push');
    if (hit && hit.kind !== 'secret_field') {
      void opened.then(async () => {
        await tick();
        if (activeDocumentId !== id || readerSubTab !== 'files') return;
        const row = document.getElementById('attachment-' + hit.file_id);
        row?.scrollIntoView({ block: 'center' });
        row?.querySelector('button')?.focus({ preventScroll: true });
      });
    }
  }

  function handleOpenRelatedDocument(id: string) {
    if (activeDocument && activeDocument.id !== id) {
      const next = [
        ...traversalStack,
        { id: activeDocument.id, title: activeDocument.title },
      ];
      traversalStack =
        next.length > MAX_TRAVERSAL_DEPTH
          ? next.slice(next.length - MAX_TRAVERSAL_DEPTH)
          : next;
    }
    activeTab = 'documents';
    resetReaderLocalForNewDocument();
    void openContentDocument(id);
    syncUrl('push');
  }

  function handleNavigatePermalink(href: string, replace = false) {
    const hashIdx = href.indexOf('#');
    const hash = hashIdx >= 0 ? href.slice(hashIdx) : '';
    const beforeHash = hashIdx >= 0 ? href.slice(0, hashIdx) : href;
    const qIdx = beforeHash.indexOf('?');
    if (qIdx === -1) return;
    const next = parsePermalink(beforeHash.slice(qIdx));
    next.draft = null;
    const nextApproval = /^#approval-([0-9a-f-]{36})$/.exec(hash)?.[1] ?? '';
    approvalFocus = nextApproval;
    const preserveTraversal =
      next.tab === 'documents' &&
      next.document !== null &&
      activeDocument !== null &&
      next.document !== activeDocument.id;
    if (preserveTraversal && activeDocument) {
      const stack = [
        ...traversalStack,
        { id: activeDocument.id, title: activeDocument.title },
      ];
      traversalStack =
        stack.length > MAX_TRAVERSAL_DEPTH
          ? stack.slice(stack.length - MAX_TRAVERSAL_DEPTH)
          : stack;
    }
    void applyPermalinkState(next, { preserveTraversal });
    const targetUrl = `${buildPermalink(currentPermalinkState())}${nextApproval ? `#approval-${nextApproval}` : ''}`;
    if (typeof window !== 'undefined') {
      const current = window.location.pathname + window.location.search + window.location.hash;
      if (targetUrl !== current) {
        if (replace) window.history.replaceState(null, '', targetUrl);
        else window.history.pushState(null, '', targetUrl);
        initialSearchForLogin = window.location.search;
    initialHashForLogin = window.location.hash;
      }
    }
  }

  function handleDocumentFullBodyLoaded(full: ContentDocumentDetail) {
    cacheDocumentDetail(full);
    if (activeDocument && activeDocument.id === full.id) {
      activeDocument = full;
    }
  }

  function handleDocumentSaved(
    updated: ContentDocumentDetail,
    options: { refreshRelations?: boolean; refreshOverview?: boolean } = {},
  ) {
    cacheDocumentDetail(updated);
    if (activeDocument && activeDocument.id === updated.id) {
      activeDocument = updated;
    }
    if (contentLoaded) {
      contentDocuments = contentDocuments.map((row) => applyDetailToSummary(row, updated));
    }
    if (options.refreshOverview !== false) {
      spaceTagsBySpace = {};
      void loadContentOverview(contentSpace, contentTags);
    }
    if (options.refreshRelations !== false) {
      relationsReloadNonce++;
    }
  }

  async function handleReloadActiveDocument(): Promise<ContentDocumentDetail | null> {
    const id = activeDocumentId;
    if (!id) return null;
    documentDetailCache.delete(id);
    const detail = await request<ContentDocumentDetail>(
      `/api/content/documents/${encodeURIComponent(id)}?body_offset=0&max_body_chars=50000&include_archived=true`,
    );
    if (activeDocumentId !== id) return null;
    cacheDocumentDetail(detail);
    activeDocument = detail;
    if (contentLoaded) {
      contentDocuments = contentDocuments.map((row) => applyDetailToSummary(row, detail));
    }
    relationsReloadNonce++;
    return detail;
  }

  async function refreshSecretPendingCount() {
    if (!secretsEnabled || !authenticated) return;
    const epoch = sessionEpoch;
    try {
      const rows = await request<Approval[]>('/api/secret-approvals');
      if (epoch !== sessionEpoch || !authenticated) return;
      secretPendingCount = rows.filter((r) => r.decision === 'pending').length;
    } catch {
      // Non-fatal; badge simply stays hidden on failure.
    }
  }

  function handlePopTraversal() {
    const prev = traversalStack[traversalStack.length - 1];
    if (!prev) return;
    traversalStack = traversalStack.slice(0, -1);
    resetReaderLocalForNewDocument();
    void openContentDocument(prev.id);
    syncUrl('push');
  }

  async function loadMoreDocumentBody() {
    if (!activeDocument || !activeDocument.body_truncated || activeDocumentLoadingMore) return;
    const targetId = activeDocument.id;
    const nextOffset = activeDocument.next_body_offset ?? activeDocument.body.length;
    activeDocumentLoadingMore = true;
    activeDocumentError = null;
    try {
      const chunk = await request<ContentDocumentDetail>(
        `/api/content/documents/${encodeURIComponent(targetId)}?body_offset=${nextOffset}&include_archived=true`,
      );
      if (activeDocument && activeDocument.id === targetId) {
        activeDocument = {
          ...chunk,
          body: `${activeDocument.body}${chunk.body}`,
          body_offset: 0,
        };
      }
    } catch (err) {
      activeDocumentError = errorMessage(err, 'Failed to load remaining content.');
    } finally {
      activeDocumentLoadingMore = false;
    }
  }

  function closeContentReader(pushHistory = true) {
    clearActiveDocumentState();
    if (pushHistory) syncUrl('push');
    if (activeTab === 'documents' && !contentLoaded && !contentLoading) {
      void loadContentInitial();
    }
  }

  async function mutateDocumentArchiveState(
    target: ContentDocumentDetail,
    action: 'archive' | 'restore',
    reason?: string,
  ): Promise<boolean> {
    if (activeDocumentMutating) return false;
    activeDocumentMutating = true;
    activeDocumentMutationError = null;
    try {
      const body: Record<string, unknown> = { expected_version: target.version };
      if (reason) body.reason = reason;
      const res = await request<ContentDocumentMutationResponse>(
        `/api/content/documents/${encodeURIComponent(target.id)}/${action}`,
        { method: 'POST', body },
      );
      documentDetailCache.delete(target.id);
      if (activeDocument && activeDocument.id === target.id) {
        activeDocument = {
          ...activeDocument,
          version: res.version,
          archived_at: res.archived_at,
        };
        cacheDocumentDetail(activeDocument);
      }
      spaceTagsBySpace = {};
      await Promise.all([
        loadContentOverview(contentSpace, contentTags),
        loadContentDocuments(true),
        loadUrgentExpiring(),
      ]);
      const okMsg =
        action === 'archive'
          ? res.changed
            ? `Archived "${target.title}".`
            : `"${target.title}" is already archived.`
          : res.changed
            ? `Restored "${target.title}".`
            : `"${target.title}" is already active.`;
      showFlash('ok', okMsg);
      return true;
    } catch (err) {
      const msg = errorMessage(err, `Failed to ${action} document.`);
      if (err instanceof ApiError && err.status === 409) {
        documentDetailCache.delete(target.id);
        await openContentDocument(target.id);
      }
      activeDocumentMutationError = msg;
      return false;
    } finally {
      activeDocumentMutating = false;
    }
  }

  function handleArchiveDocument(target: ContentDocumentDetail, reason?: string): Promise<boolean> {
    return mutateDocumentArchiveState(target, 'archive', reason);
  }

  function handleRestoreDocument(target: ContentDocumentDetail, reason?: string): Promise<boolean> {
    return mutateDocumentArchiveState(target, 'restore', reason);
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
        '/api/content/documents/bulk-archive',
        { method: 'POST', body },
      );
      for (const id of res.archived_ids) {
        documentDetailCache.delete(id);
      }
      spaceTagsBySpace = {};
      const refreshes: Promise<unknown>[] = [
        loadContentOverview(contentSpace, contentTags),
        loadContentDocuments(true),
        loadUrgentExpiring(),
      ];
      if (activeDocumentId && res.archived_ids.includes(activeDocumentId)) {
        refreshes.push(openContentDocument(activeDocumentId));
      }
      await Promise.all(refreshes);

      const parts: string[] = [];
      if (res.archived_ids.length > 0) {
        parts.push(
          `Archived ${res.archived_ids.length} ${res.archived_ids.length === 1 ? 'document' : 'documents'}`,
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
        parts.length > 0 ? `${parts.join(' \u00B7 ')}.` : 'No documents changed.',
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
    clearActiveDocumentState();
    activeTab = 'documents';
  }

  function applyCollectionScope(
    opts: {
      query?: string;
      preview?: DocumentPage;
      space?: string;
      tags?: string[];
      expiring?: boolean;
      includeArchived?: boolean;
      keepSort?: boolean;
      enterScope?: boolean;
      urlMode?: 'push' | 'replace';
    } = {},
  ) {
    if (opts.enterScope !== false) enterCollectionScope();
    contentQuery = opts.query ?? '';
    contentSpace = opts.space ?? '';
    contentTags = opts.tags ?? [];
    contentOrigin = '';
    contentSourcePrefix = '';
    contentSourceLabel = '';
    contentExpiring = opts.expiring ?? false;
    contentIncludeArchived = opts.includeArchived ?? false;
    if (!opts.keepSort) contentSort = '';
    syncUrl(opts.urlMode ?? 'push');
    void Promise.all([
      loadContentOverview(contentSpace, contentTags),
      loadContentDocuments(true, opts.preview),
    ]);
  }

  function handleRailAllDocuments() {
    applyCollectionScope();
  }

  function handleRailExpiring() {
    applyCollectionScope({ expiring: true });
  }

  function handleRailArchived() {
    applyCollectionScope({ includeArchived: true });
  }

  function handleRailSpace(space: string) {
    applyCollectionScope({ space });
  }

  function handleRailSpaceTag(space: string, tag: string) {
    applyCollectionScope({ space, tags: [tag.trim().toLowerCase()] });
  }

  function handlePaletteSearchAll(q: string, preview?: DocumentPage) {
    applyCollectionScope({ query: q.trim(), preview });
  }

  function openCommandPalette() {
    mobileDrawerOpen = false;
    shortcutsOpen = false;
    commandPaletteOpen = true;
    if (paletteFallbackRecent.length === 0 && contentDocuments.length === 0) {
      void request<ContentDocumentsResponse>('/api/content/documents?sort=updated&limit=6')
        .then((res) => {
          if (authenticated && paletteFallbackRecent.length === 0) {
            paletteFallbackRecent = res.documents;
          }
        })
        .catch(() => {});
    }
  }

  function handleContentSearchChange(value: string) {
    if (!contentError && contentQuery.trim() === value.trim()) return;
    contentQuery = value;
    if (value.trim()) contentExpiring = false;
    syncUrl('replace');
    void loadContentDocuments(true);
  }

  function handleAddTag(tag: string) {
    const clean = tag.trim().toLowerCase();
    if (!clean || contentTags.includes(clean) || contentTags.length >= MAX_FILTER_TAGS) {
      return;
    }
    contentTags = [...contentTags, clean];
    syncUrl('replace');
    void Promise.all([
      loadContentOverview(contentSpace, contentTags),
      loadContentDocuments(true),
    ]);
  }

  function handleRemoveTag(tag: string) {
    contentTags = contentTags.filter((t) => t !== tag);
    syncUrl('replace');
    void Promise.all([
      loadContentOverview(contentSpace, contentTags),
      loadContentDocuments(true),
    ]);
  }

  function handlePopToTagIndex(idx: number) {
    contentTags = contentTags.slice(0, idx + 1);
    syncUrl('replace');
    void Promise.all([
      loadContentOverview(contentSpace, contentTags),
      loadContentDocuments(true),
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
      loadContentDocuments(true),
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
    void loadContentDocuments(true);
  }

  function handleToggleExpiring() {
    contentExpiring = !contentExpiring;
    if (contentExpiring) {
      contentIncludeArchived = false;
      contentQuery = '';
    }
    syncUrl('replace');
    void loadContentDocuments(true);
  }

  function handleOriginChange(nextOrigin: ContentOriginFilter) {
    contentOrigin = nextOrigin;
    syncUrl('replace');
    void loadContentDocuments(true);
  }

  function handleToggleArchived() {
    contentIncludeArchived = !contentIncludeArchived;
    if (contentIncludeArchived) {
      contentExpiring = false;
    }
    syncUrl('replace');
    void loadContentDocuments(true);
  }

  function handleSortChange(nextSort: ContentSort) {
    const isDefaultBrowse =
      !contentQuery.trim() && !contentExpiring && nextSort === 'updated';
    const isDefaultExpiring =
      !contentQuery.trim() && contentExpiring && nextSort === 'expiring';
    contentSort = isDefaultBrowse || isDefaultExpiring ? '' : nextSort;
    syncUrl('replace');
    void loadContentDocuments(true);
  }

  function handleClearSourcePrefix() {
    contentSourcePrefix = '';
    contentSourceLabel = '';
    syncUrl('replace');
    void loadContentDocuments(true);
  }

  function handleClearContentFilters() {
    applyCollectionScope({ enterScope: false, urlMode: 'replace' });
  }

  function handleReaderSelectSpace(space: string) {
    applyCollectionScope({ space, keepSort: true });
  }

  function handleReaderSelectTag(tag: string) {
    const clean = tag.trim().toLowerCase();
    if (!clean) return;
    enterCollectionScope();
    if (!contentTags.includes(clean)) {
      contentTags = contentTags.length < MAX_FILTER_TAGS ? [...contentTags, clean] : [clean];
    }
    syncUrl('push');
    void Promise.all([
      loadContentOverview(contentSpace, contentTags),
      loadContentDocuments(true),
    ]);
  }

  function handleReaderFilterSourcePrefix(prefix: string, label: string) {
    enterCollectionScope();
    contentSourcePrefix = prefix;
    contentSourceLabel = label;
    contentOrigin = '';
    contentExpiring = false;
    syncUrl('push');
    void loadContentDocuments(true);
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
    if (!activeDocument) return false;
    const rel = buildPermalink({
      ...defaultPermalinkState(),
      tab: 'documents',
      document: activeDocument.id,
      view: readerSubTab,
      hmode: historyMode,
      v: readerSubTab === 'history' ? historyVersion : null,
      cmp:
        readerSubTab === 'history' && historyMode === 'compare'
          ? historyCompareFrom
          : null,
    });
    const safeTitle = activeDocument.title.replace(/\[/g, '\\[').replace(/\]/g, '\\]');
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
      clearActiveDocumentState();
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
        errorMessage(err, 'Setup draft expired or could not be loaded.'),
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
        secretsEnabled = data.allow_secrets === true;
        // Preserve only the Console handle across login. It cannot redeem an MCP request.
        try {
          if (!approvalFocus && initialPermalink.tab === 'secrets' && !initialPermalink.access.selected) {
            const saved = sessionStorage.getItem('secret-review');
            if (saved && /^[0-9a-f-]{36}$/.test(saved)) approvalFocus = saved;
          }
          sessionStorage.removeItem('secret-review');
        } catch { /* The account panel also works without browser storage. */ }
        oidcDisplayName = data.oidc_display_name ?? 'SSO';
        sourcesEnabled = data.sources_enabled !== false;
        uploadCapabilities = data.uploads ?? null;
        defaults = data.defaults ?? {
          max_initial_messages: 50,
          poll_interval_secs: 300,
        };
        sources = data.sources ?? [];
        document.title = `myctx - ${data.user}`;
        const urgentPromise = loadUrgentExpiring();

        if (pendingDraftToken) {
          const tok = pendingDraftToken;
          if (sourcesEnabled) {
            await consumeDraft(tok);
          } else {
            pendingDraftToken = null;
            showFlash('err', 'Sources are not enabled on this server.');
            const fallbackReady = applyPermalinkState(defaultPermalinkState());
            syncUrl('replace');
            await Promise.race([
              Promise.allSettled([fallbackReady, urgentPromise]),
              new Promise<void>((resolve) => setTimeout(resolve, 600)),
            ]);
          }
        } else {
          const routeReady = applyPermalinkState(initialPermalink);
          syncUrl('replace');
          if (activeTab === 'secrets' && approvalFocus && !window.location.hash) {
            window.history.replaceState(null, '', window.location.search + '#approval-' + approvalFocus);
          }
          const initialPromises: Promise<unknown>[] = [routeReady];
          if (activeTab === 'documents' && activeDocumentId === null) {
            initialPromises.push(urgentPromise);
          }
          await Promise.race([
            Promise.allSettled(initialPromises),
            new Promise<void>((resolve) => setTimeout(resolve, 600)),
          ]);
        }
        if (secretsEnabled) {
          void refreshSecretPendingCount();
        }
      } else {
        oidcDisplayName = data.oidc_display_name ?? 'SSO';
        if (approvalFocus) {
          try { sessionStorage.setItem('secret-review', approvalFocus); } catch { /* Optional. */ }
        }
        resetToSignedOut(false, false);
        await loadAuthProviders();
      }
    } catch (err) {
      loadError = errorMessage(err, 'Unable to reach myctx.');
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    const params = new URLSearchParams(window.location.search);
    const errParam = params.get('err');
    const msgParam = params.get('msg');
    initialPermalink = parsePermalink(window.location.search);
    readApprovalFocus();
    if (approvalFocus && initialPermalink.tab === 'auth') initialPermalink.tab = 'secrets';
    window.addEventListener('hashchange', readApprovalFocus);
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
    initialHashForLogin = window.location.hash;
    void loadSession();
    return () => window.removeEventListener('hashchange', readApprovalFocus);
  });

  function captureSettingsReturnIfNeeded() {
    if (!isSettingsTab) {
      settingsReturnPermalink = { ...currentPermalinkState(), draft: null };
    }
  }

  function exitSettings() {
    mobileSettingsRoot = false;
    selectedCircleSlug = null;
    const target = settingsReturnPermalink;
    settingsReturnPermalink = null;
    if (
      target &&
      target.tab !== 'auth' &&
      target.tab !== 'sources' &&
      target.tab !== 'circles'
    ) {
      applyPermalinkState(target);
      syncUrl('push');
    } else {
      handleRailAllDocuments();
    }
  }

  function openSettingsEntry() {
    captureSettingsReturnIfNeeded();
    mobileDrawerOpen = false;
    feedLinkTarget = null;
    if (drawerMode !== null) closeDrawer(false);
    clearActiveDocumentState();
    activeTab = 'auth';
    mobileSettingsRoot = !isDesktopRail;
    selectedCircleSlug = null;
    syncUrl('push');
    if (!authData && !authLoading) void loadAuth(false);
    if (!circlesLoaded && !circlesLoading) void loadCircles(circlesIncludeArchived);
  }

  function openConnectorPicker() {
    captureSettingsReturnIfNeeded();
    mobileSettingsRoot = false;
    clearActiveDocumentState();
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
    clearActiveDocumentState();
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
    clearActiveDocumentState();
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
    clearActiveDocumentState();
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
          const reason = errorMessage(testErr, 'Connection test failed.');
          showFlash(
            'err',
            `Saved "${created.name}", but connection test failed: ${reason}`,
          );
        } finally {
          setBusy(created.id, null);
        }
      }
    } catch (err) {
      drawerError = errorMessage(err, 'Failed to save source.');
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
      if (res.outcome.imported_documents > 0) {
        contentLoaded = false;
        void loadUrgentExpiring();
      }
      const o = res.outcome;
      const parts = [
        `${o.fetched_messages} fetched`,
        `${o.imported_documents} imported`,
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
        errorMessage(err, `Sync failed for "${src.name}".`),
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
        errorMessage(err, `Connection test failed for "${src.name}".`),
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
        errorMessage(err, `Could not update "${src.name}".`),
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
        errorMessage(err, `Failed to delete "${src.name}".`),
      );
    } finally {
      setBusy(src.id, null);
    }
  }

  async function loadAuth(silent = false) {
    if (!silent) authLoading = true;
    authError = null;
    try {
      const [info] = await Promise.all([
        request<AuthInfoResponse>('/api/auth'),
        authProviders.length === 0 ? loadAuthProviders() : Promise.resolve(),
      ]);
      authData = info;
    } catch (err) {
      authError = errorMessage(err, 'Failed to load account info.');
    } finally {
      if (!silent) authLoading = false;
    }
  }

  async function refreshAuthSubresources() {
    if (!authData) {
      await loadAuth(true);
      return;
    }
    try {
      const [identRes, sessRes, actRes] = await Promise.all([
        request<AuthIdentitiesResponse>('/api/auth/identities'),
        request<AuthSessionsResponse>('/api/auth/sessions'),
        request<AuthActivityResponse>('/api/auth/activity'),
      ]);
      if (authData) {
        authData = {
          ...authData,
          current_session_id: sessRes.current_session_id,
          identities: identRes.identities,
          sessions: sessRes.sessions,
          audit_log: actRes.entries,
        };
      }
    } catch {
      await loadAuth(true);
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
      circlesError = errorMessage(err, 'Failed to load circles.');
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
      tasks.push(loadContentDocuments(true));
    }
    await Promise.all(tasks);
  }

  async function applyDocumentAclUpdate(
    resp: DocumentAclMutationResponse,
    extraPatch?: Partial<ContentDocumentDetail>,
    clearSpaceTags = false,
  ) {
    documentDetailCache.delete(resp.document_id);
    if (resp.my_access === null) {
      if (activeDocumentId === resp.document_id) {
        closeContentReader(true);
      }
    } else if (activeDocument && activeDocument.id === resp.document_id) {
      activeDocument = {
        ...activeDocument,
        ...extraPatch,
        my_access: resp.my_access,
        members: resp.members,
        circles: resp.circles,
        has_secret: resp.has_secret,
      };
      cacheDocumentDetail(activeDocument);
      relationsReloadNonce++;
    }
    if (clearSpaceTags) spaceTagsBySpace = {};
    const tasks: Promise<unknown>[] = [
      loadContentOverview(contentSpace, contentTags),
      loadCircles(circlesIncludeArchived, true),
      loadUrgentExpiring(),
    ];
    if (contentLoaded) {
      tasks.push(loadContentDocuments(true));
    }
    await Promise.all(tasks);
  }

  function handleDocumentAclUpdated(resp: DocumentAclMutationResponse) {
    return applyDocumentAclUpdate(resp);
  }

  function handleSpaceMoved(resp: MoveSpaceResponse) {
    return applyDocumentAclUpdate(
      resp,
      { space: resp.space, version: resp.version, updated_at: resp.updated_at },
      true,
    );
  }

  function handleSecretSaved(resp: PutSecretResponse) {
    documentDetailCache.delete(resp.document_id);
    if (activeDocument && activeDocument.id === resp.document_id) {
      activeDocument = {
        ...activeDocument,
        has_secret: true,
        secret_version: resp.version,
        can_reveal_secret: true,
      };
      cacheDocumentDetail(activeDocument);
    }
    if (contentLoaded) {
      contentDocuments = contentDocuments.map((it) =>
        it.id === resp.document_id ? { ...it, has_secret: true } : it,
      );
    }
  }

  async function refreshAttachments(documentId: string) {
    documentDetailCache.delete(documentId);
    if (activeDocumentId !== documentId) return;
    const detail = await request<ContentDocumentDetail>(
      `/api/content/documents/${encodeURIComponent(documentId)}?include_archived=true`,
    );
    if (activeDocumentId !== documentId) return;
    cacheDocumentDetail(detail);
    activeDocument = detail;
    contentDocuments = contentDocuments.map(it => it.id === documentId ? { ...it, has_secret: detail.has_secret } : it);
  }

  async function handleFileUploaded(result: MultipartCompleteResponse) {
    if (activeTab === 'files') {
      contentLoaded = false;
      void loadContentOverview('', []);
    }
    if (contentLoaded && !result.replaced_file_id) {
      contentDocuments = contentDocuments.map((it) =>
        it.id === result.document_id ? { ...it, file_count: it.file_count + 1 } : it,
      );
    }
    try {
      await refreshAttachments(result.document_id);
    } catch {
      showFlash('err', 'File saved. Refresh the document to see the updated attachments.');
    }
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
    if (tab !== 'sources' && drawerMode !== null) {
      closeDrawer(false);
    }
    if (tab !== 'circles') {
      selectedCircleSlug = null;
    }
    clearActiveDocumentState();
    activeTab = tab;
    syncUrl('push');
    if (tab === 'auth' && !authData && !authLoading) {
      void loadAuth();
    } else if (tab === 'circles') {
      void loadCircles(circlesIncludeArchived, true);
    }
  }

  async function handleLinkIdentity(providerId: string) {
    linkingProviderId = providerId;
    try {
      const res = await request<LinkIdentityResponse>('/api/auth/identities/link', {
        method: 'POST',
        body: { provider_id: providerId },
      });
      if (isSafeExternalNavUrl(res.authorize_url) && typeof window !== 'undefined') {
        window.location.assign(res.authorize_url);
        return;
      }
      showFlash('err', 'Server returned an invalid provider redirect URL.');
    } catch (err) {
      if (redirectIfFreshAuthRequired(err)) return;
      showFlash(
        'err',
        errorMessage(err, 'Failed to start identity linking.'),
      );
    } finally {
      linkingProviderId = null;
    }
  }

  async function handleUnlinkIdentity(identity: UserIdentityView) {
    unlinkingIdentityId = identity.id;
    try {
      await request<{ ok: boolean }>(
        `/api/auth/identities/${encodeURIComponent(identity.id)}`,
        { method: 'DELETE' },
      );
      showFlash('ok', 'Unlinked sign-in identity.');
      await refreshAuthSubresources();
    } catch (err) {
      if (redirectIfFreshAuthRequired(err)) return;
      showFlash(
        'err',
        errorMessage(err, 'Failed to unlink identity.'),
      );
    } finally {
      unlinkingIdentityId = null;
    }
  }

  async function handleRevokeSession(session: WebSessionView) {
    revokingSessionId = session.id;
    try {
      await request<{ ok: boolean }>(
        `/api/auth/sessions/${encodeURIComponent(session.id)}`,
        { method: 'DELETE' },
      );
      if (session.is_current) {
        resetToSignedOut(true);
        showFlash('ok', 'Signed out.');
        return;
      }
      if (authData) {
        authData = {
          ...authData,
          sessions: authData.sessions.filter((s) => s.id !== session.id),
        };
      }
      showFlash('ok', 'Signed out browser session.');
      void refreshAuthSubresources();
    } catch (err) {
      showFlash(
        'err',
        errorMessage(err, 'Failed to sign out browser session.'),
      );
    } finally {
      revokingSessionId = null;
    }
  }

  async function handleLogoutAllSessions() {
    loggingOutAll = true;
    try {
      await request<LogoutAllResponse>('/api/auth/logout-all', { method: 'POST' });
      resetToSignedOut(true);
      showFlash('ok', 'Signed out all browser sessions.');
    } catch (err) {
      if (redirectIfFreshAuthRequired(err)) return;
      showFlash(
        'err',
        errorMessage(err, 'Failed to sign out all browser sessions.'),
      );
    } finally {
      loggingOutAll = false;
    }
  }

  async function handleLogout() {
    signingOut = true;
    try {
      const res = await request<LogoutResponse>('/api/auth/logout', { method: 'POST' });
      if (isSafeExternalNavUrl(res.logout_url) && typeof window !== 'undefined') {
        window.location.assign(res.logout_url);
        return;
      }
      resetToSignedOut(true);
      showFlash('ok', 'Signed out.');
    } catch (err) {
      showFlash(
        'err',
        errorMessage(err, 'Sign out failed.'),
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
      } else if (modal.kind === 'logout-all-sessions') {
        await handleLogoutAllSessions();
      } else if (modal.kind === 'unlink-identity') {
        await handleUnlinkIdentity(modal.identity);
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

  function handleWindowKeydown(event: KeyboardEvent) {
    if (
      authenticated &&
      (event.metaKey || event.ctrlKey) &&
      !event.altKey &&
      event.key.toLowerCase() === 'k'
    ) {
      event.preventDefault();
      if (confirmModal !== null || lightboxOpen) return;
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
      } else if (lightboxOpen || copyMenuOpen || readerEditing) {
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
      } else if (isSettingsTab) {
        if (!isTypingTarget(event.target)) {
          event.preventDefault();
          if (!isDesktopRail && !mobileSettingsRoot) {
            mobileSettingsRoot = true;
          } else {
            exitSettings();
          }
        }
      } else if (activeTab === 'documents' && activeDocumentId !== null) {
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
      if (activeTab === 'files') {
        fileSearch?.focus();
        return;
      }
      if (activeTab === 'documents' && activeDocumentId === null) {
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

    if (activeTab === 'documents' && activeDocumentId !== null) {
      if (event.key === ']') {
        event.preventDefault();
        inspectorToggleNonce += 1;
        return;
      }
      if (event.key === 'e' && !readerEditing) {
        event.preventDefault();
        editTriggerNonce += 1;
        return;
      }
      if (readerEditing) return;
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
      if (event.key === '4') {
        event.preventDefault();
        handleReaderSubTabChange('files');
        return;
      }
    }
  }
</script>

<svelte:window onkeydown={handleWindowKeydown} />

<div class="app-shell">
  {#if loading}
    <div class="loading-box" role="status">Loading myctx...</div>
  {:else if loadError}
    <div class="auth-shell">
      <div class="auth-panel">
        <div class="auth-brand">
          <Icon name="brand" size="brand" />
          <span class="brand-name">myctx</span>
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
          <span class="brand-name">myctx</span>
        </div>
        <section class="auth-card">
          <h1>Sign in</h1>
          <p>You'll be redirected to your identity provider.</p>

          {#if flash}
            {@render renderFlashBanner()}
          {/if}

          {#if authProviders.length > 1}
            <div class="auth-provider-list">
              {#each authProviders as provider, idx (provider.id)}
                <a
                  class="btn {idx === 0 ? 'btn-primary' : ''} btn-block"
                  href={loginHrefForProvider(provider.id)}
                >
                  <Icon name="external" size="sm" />
                  <span>Continue to {provider.display_name.trim() || provider.id}</span>
                </a>
              {/each}
            </div>
          {:else}
            <a class="btn btn-primary btn-block" href={loginHref}>
              <Icon name="external" size="sm" />
              <span>{signInButtonLabel}</span>
            </a>
          {/if}
        </section>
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
        {@render renderAppRail(false)}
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
          <div class="flash-inset">{@render renderFlashBanner()}</div>
        {/if}

        {#if activeTab === 'agents'}
          <main class="canvas-pane" aria-label="Agents">
            <AgentAccess
              {request}
              {sourcesEnabled}
              {secretsEnabled}
              {isDesktopRail}
              selected={accessRoute.selected}
              connection={accessRoute.connection}
              onNavigate={(href, replace) => handleNavigatePermalink(href, replace)}
              onRequestConfirm={(modal) => (confirmModal = modal)}
              showRailExpand={isDesktopRail && railCollapsed}
              onExpandRail={() => (railCollapsed = false)}
              onOpenCommandPalette={openCommandPalette}
            />
          </main>
        {:else if activeTab === 'secrets'}
          <main class="canvas-pane" aria-label="Secret access">
            {#if secretsEnabled}
              <SecretApprovals
                {request}
                {isDesktopRail}
                focusId={approvalFocus}
                route={accessRoute}
                onNavigate={(href, replace) => handleNavigatePermalink(href, replace)}
                onPendingCountChange={(count) => (secretPendingCount = count)}
                showRailExpand={isDesktopRail && railCollapsed}
                onExpandRail={() => (railCollapsed = false)}
                onOpenCommandPalette={openCommandPalette}
                onRequestConfirm={(modal) => (confirmModal = modal)}
              />
            {:else}
              <p>Secret access is disabled on this server.</p>
            {/if}
          </main>
        {:else if activeTab === 'files'}
          <main class="canvas-pane" aria-label="Files">
            <FilesView
              {request}
              {csrfToken}
              {uploadCapabilities}
              overview={contentOverview}
              filters={fileFilters}
              bind:searchInput={fileSearch}
              onFilters={(next) => { fileFilters = next; syncUrl('replace'); }}
              onOpenDocument={handleOpenDocument}
              onFlash={showFlash}
              onUploaded={handleFileUploaded}
              onLightboxChange={(open) => (lightboxOpen = open)}
              {isDesktopRail}
              showRailExpand={isDesktopRail && railCollapsed}
              onExpandRail={() => (railCollapsed = false)}
              onOpenCommandPalette={openCommandPalette}
            />
          </main>
        {:else if activeTab === 'feed'}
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
              onOpenDocument={handleOpenDocument}
              onNavigatePermalink={handleNavigatePermalink}
              onImported={handleEmailImported}
              onCopyError={() => showFlash('err', 'Unable to copy to clipboard.')}
              onNavigateSources={() => selectUtilityTab('sources')}
            />
          </main>
        {:else if activeTab === 'documents'}
          {#if activeDocumentId !== null}
            <main class="canvas-pane" aria-label="Document reader">
              <ContentReader
                document={activeDocument}
                loading={activeDocumentLoading}
                switching={activeDocumentSlow}
                loadingMoreBody={activeDocumentLoadingMore}
                error={activeDocumentError}
                {sources}
                canImport={canImportFromEmail}
                {relationsReloadNonce}
                {isDesktopRail}
                {showTocRailViewport}
                showRailExpand={isDesktopRail && railCollapsed}
                mobileNavOpen={mobileDrawerOpen}
                {inspectorToggleNonce}
                {editTriggerNonce}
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
                onAclUpdated={handleDocumentAclUpdated}
                onSpaceMoved={handleSpaceMoved}
                onSecretSaved={handleSecretSaved}
                onExpandRail={() => (railCollapsed = false)}
                onOpenMobileMenu={() => (mobileDrawerOpen = true)}
                onOpenCommandPalette={openCommandPalette}
                onBack={() => closeContentReader(true)}
                onSubTabChange={handleReaderSubTabChange}
                onHistoryStateChange={handleHistoryStateChange}
                onPopTraversal={handlePopTraversal}
                onOpenRelated={handleOpenRelatedDocument}
                onNavigatePermalink={handleNavigatePermalink}
                onSelectSpace={handleReaderSelectSpace}
                onSelectTag={handleReaderSelectTag}
                onFilterSourcePrefix={handleReaderFilterSourcePrefix}
                onCopyLink={handleCopyCurrentViewLink}
                onCopyMarkdownLink={handleCopyMarkdownLink}
                onLoadMoreBody={loadMoreDocumentBody}
                onRetry={() => {
                  if (activeDocumentId) void openContentDocument(activeDocumentId);
                }}
                onImportAndLink={(target) => openEmailFeed({ linkTarget: target })}
                onCopyError={() => showFlash('err', 'Unable to copy to clipboard.')}
                mutatingDocument={activeDocumentMutating}
                mutationError={activeDocumentMutationError}
                onArchiveDocument={handleArchiveDocument}
                onRestoreDocument={handleRestoreDocument}
                onClearMutationError={() => (activeDocumentMutationError = null)}
                onLightboxChange={(open) => (lightboxOpen = open)}
                onCopyMenuChange={(open) => (copyMenuOpen = open)}
                onEditModeChange={(editing) => (readerEditing = editing)}
                onDocumentFullBodyLoaded={handleDocumentFullBodyLoaded}
                onDocumentSaved={handleDocumentSaved}
                onReloadDocument={handleReloadActiveDocument}
                {csrfToken}
                canAccessVault={contentOverview?.can_access_vault ?? true}
                {uploadCapabilities}
                onFileUploaded={handleFileUploaded}
                onProtectionChanged={refreshAttachments}
              />
            </main>
          {:else}
            <main class="canvas-pane" aria-label="Documents collection">
              <ContentTable
                overview={contentOverview}
                documents={contentDocuments}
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
                onOpenCommandPalette={openCommandPalette}
                onSearchChange={handleContentSearchChange}
                onAddTag={handleAddTag}
                onRemoveTag={handleRemoveTag}
                onPopToTagIndex={handlePopToTagIndex}
                onPopToSpace={handlePopToSpace}
                onSelectSpace={handleRailSpace}
                onSelectAllDocuments={handleRailAllDocuments}
                onSelectStatus={handleSelectStatus}
                onToggleExpiring={handleToggleExpiring}
                onOriginChange={handleOriginChange}
                onToggleArchived={handleToggleArchived}
                onSortChange={handleSortChange}
                onClearSourcePrefix={handleClearSourcePrefix}
                onClearFilters={handleClearContentFilters}
                onLoadMore={() => loadContentDocuments(false)}
                onOpenDocument={handleOpenDocument}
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
                  <div class="settings-flash-wrap">{@render renderFlashBanner()}</div>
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
                    onOpenSpace={handleRailSpace}
                    onToggleIncludeArchived={handleToggleCirclesIncludeArchived}
                    onRefresh={() => loadCircles(circlesIncludeArchived, true)}
                    onFlash={showFlash}
                    onRequestConfirm={(modal) => (confirmModal = modal)}
                    onMutated={handleCirclesMutated}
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
                            selectively import documents into your spaces.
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
                    data={authData}
                    providers={authProviders}
                    {user}
                    {displayName}
                    {targetSpace}
                    loading={authLoading}
                    error={authError}
                    {revokingSessionId}
                    {loggingOutAll}
                    {linkingProviderId}
                    {unlinkingIdentityId}
                    auditFilter={authAuditFilter}
                    onAuditFilterChange={handleAuditFilterChange}
                    onRefresh={() => loadAuth()}
                    onRequestRevokeSession={(session) => {
                      confirmModal = { kind: 'revoke-session', session };
                    }}
                    onRequestLogoutAll={(count) => {
                      confirmModal = { kind: 'logout-all-sessions', count };
                    }}
                    onLinkIdentity={handleLinkIdentity}
                    onRequestUnlinkIdentity={(identity) => {
                      confirmModal = { kind: 'unlink-identity', identity };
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
          {@render renderAppRail(true)}
        </div>
      </div>
    {/if}

    <CommandPalette
      open={commandPaletteOpen}
      overview={contentOverview}
      recentDocuments={paletteRecentDocuments}
      {sourcesEnabled}
      {secretsEnabled}
      canImport={canImportFromEmail}
      {request}
      onClose={() => (commandPaletteOpen = false)}
      onOpenDocument={handleOpenDocument}
      onSearchAll={handlePaletteSearchAll}
      onSearchEmail={(q) => openEmailFeed({ query: q, status: 'all' })}
      onOpenImporter={() => openEmailFeed()}
      onSelectAllDocuments={handleRailAllDocuments}
      onSelectFiles={() => {
        approvalFocus = '';
        if (window.location.hash) window.history.replaceState(null, '', window.location.search || '/');
        void applyPermalinkState({ ...defaultPermalinkState(), tab: 'files' });
        syncUrl('push');
      }}
      onSelectAgents={() => {
        approvalFocus = '';
        if (window.location.hash) window.history.replaceState(null, '', window.location.search || '/');
        void applyPermalinkState({ ...defaultPermalinkState(), tab: 'agents' });
        syncUrl('push');
      }}
      onSelectSecrets={() => {
        approvalFocus = '';
        if (window.location.hash) window.history.replaceState(null, '', window.location.search || '/');
        void applyPermalinkState({ ...defaultPermalinkState(), tab: 'secrets' });
        syncUrl('push');
      }}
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

{#snippet renderFlashBanner()}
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
{/snippet}

{#snippet renderAppRail(drawerMode: boolean)}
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
    {drawerMode}
    onSelectAllDocuments={handleRailAllDocuments}
    {secretsEnabled}
    {secretPendingCount}
    onSelectAgents={() => {
      mobileDrawerOpen = false;
      approvalFocus = '';
      if (window.location.hash) window.history.replaceState(null, '', window.location.search || '/');
      void applyPermalinkState({ ...defaultPermalinkState(), tab: 'agents' });
      syncUrl('push');
    }}
    onSelectSecrets={() => {
      mobileDrawerOpen = false;
      approvalFocus = '';
      if (window.location.hash) window.history.replaceState(null, '', window.location.search || '/');
      void applyPermalinkState({ ...defaultPermalinkState(), tab: 'secrets' });
      syncUrl('push');
    }}
    onSelectFiles={() => {
      mobileDrawerOpen = false;
      void applyPermalinkState({ ...defaultPermalinkState(), tab: 'files' });
      syncUrl('push');
    }}
    onSelectFeed={() => openEmailFeed()}
    onSelectFeedSource={(sourceId) => openEmailFeed({ sourceId })}
    onToggleFeedExpand={() => (feedExpanded = !feedExpanded)}
    onSelectSpace={handleRailSpace}
    onSelectSpaceTag={handleRailSpaceTag}
    onToggleSpaceExpand={handleToggleSpaceExpand}
    onOpenSettings={openSettingsEntry}
    onCollapseOrClose={() => {
      if (drawerMode) mobileDrawerOpen = false;
      else railCollapsed = true;
    }}
  />
{/snippet}
