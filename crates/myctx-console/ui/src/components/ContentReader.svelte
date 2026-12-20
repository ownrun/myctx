<script lang="ts">
  import { tick } from 'svelte';
  import { accessHref } from '../lib/permalink';
  import { accessGroups, agentLabel, expireApprovals, fieldLabel, type Approval } from '../lib/secretAccess';
  import Icon from '../Icon.svelte';
  import AccessPanel from './AccessPanel.svelte';
  import AttachmentPreviews from './AttachmentPreviews.svelte';
  import ContentHistory from './ContentHistory.svelte';
  import ContentRelations from './ContentRelations.svelte';
  import DropdownMenu, { type DropdownOption } from './DropdownMenu.svelte';
  import FilePreviewModal from './FilePreviewModal.svelte';
  import MarkdownBody from './MarkdownBody.svelte';
  import SecretPanel from './SecretPanel.svelte';
  import { extractEmailEnvelope, formatEmailDate } from '../lib/email';
  import {
    classifyFileFilter,
    isPreviewableFile,
    middleTruncateFilename,
  } from '../lib/fileDisplay';
  import {
    buildHeadingAncestors,
    collectCollapsibleSectionIds,
    groupBlocksIntoSections,
    parseMarkdown,
  } from '../lib/markdown';
  import { canShowAttachmentUploader } from '../lib/multipartUpload';
  import {
    copyValue,
    errorMessage,
    extractSecretEntries,
    extractSourcePrefix,
    formatBytes,
    formatExpirationCue,
    formatRelationLabel,
    formatRelativePast,
    formatShortDate,
    isEmailDocument,
    resolveDocumentSource,
    type CircleView,
    type ConfirmModalState,
    type ContentFile,
    type ContentDocumentDetail,
    type ContentRelationsResponse,
    type HistoryViewMode,
    type DocumentAclMutationResponse,
    type MoveSpaceResponse,
    type MultipartCompleteResponse,
    type PutSecretResponse,
    type ReaderSubTab,
    type SecretRevealResponse,
    type Source,
    type TraversalCrumb,
    type UploadCapabilities,
  } from '../types';

  const INSPECTOR_STORAGE_KEY = 'lc_reader_inspector_open';
  const SECRET_VISIBLE_CAP = 6;
  const INSPECTOR_FILES_CAP = 5;
  const INSPECTOR_LINKS_CAP = 3;

  interface Props {
    document: ContentDocumentDetail | null;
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
    mobileNavOpen?: boolean;
    inspectorToggleNonce?: number;
    traversalStack: TraversalCrumb[];
    subTab: ReaderSubTab;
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
    onAclUpdated: (resp: DocumentAclMutationResponse) => Promise<void>;
    onSpaceMoved: (resp: MoveSpaceResponse) => Promise<void>;
    onSecretSaved: (resp: PutSecretResponse) => void;
    onExpandRail: () => void;
    onOpenMobileMenu: () => void;
    onOpenCommandPalette: () => void;
    onBack: () => void;
    onSubTabChange: (tab: ReaderSubTab) => void;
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
    mutatingDocument: boolean;
    mutationError: string | null;
    onArchiveDocument: (document: ContentDocumentDetail, reason?: string) => Promise<boolean>;
    onRestoreDocument: (document: ContentDocumentDetail, reason?: string) => Promise<boolean>;
    onClearMutationError: () => void;
    onLightboxChange?: (open: boolean) => void;
    onCopyMenuChange?: (open: boolean) => void;
    csrfToken?: string;
    canAccessVault?: boolean;
    uploadCapabilities?: UploadCapabilities | null;
    onProtectionChanged: (id: string) => Promise<void>;
    onFileUploaded?: (result: MultipartCompleteResponse) => Promise<void> | void;
  }

  let {
    document,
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
    mobileNavOpen = false,
    inspectorToggleNonce = 0,
    traversalStack,
    subTab,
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
    onOpenCommandPalette,
    onBack,
    onSubTabChange,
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
    mutatingDocument,
    mutationError,
    onArchiveDocument,
    onRestoreDocument,
    onClearMutationError,
    onLightboxChange,
    onCopyMenuChange,
    csrfToken = '',
    canAccessVault = false,
    uploadCapabilities = null,
    onProtectionChanged,
    onFileUploaded,
  }: Props = $props();

  function readStoredInspectorOpen(): boolean {
    if (typeof window === 'undefined') return true;
    try {
      const saved = window.localStorage.getItem(INSPECTOR_STORAGE_KEY);
      if (saved === '0') return false;
      if (saved === '1') return true;
    } catch {
      // Ignore storage access errors in restricted environments.
    }
    return true;
  }

  let desktopInspectorOpen = $state<boolean>(readStoredInspectorOpen());
  let overlayInspectorOpen = $state(false);
  let lastInspectorToggleNonce = 0;

  let relationsData = $state<ContentRelationsResponse | null>(null);
  let relationsLoading = $state(false);
  let relationsError = $state<string | null>(null);
  let relationsFetchSeq = 0;

  let collapsedSections = $state<Set<string>>(new Set());
  let activeHeadingId = $state<string | null>(null);
  let copiedFeedback = $state(false);
  let copyTimer: ReturnType<typeof setTimeout> | null = null;
  let lastDocumentId = '';
  let lastRelationsReloadNonce = 0;
  let lastDocumentArchivedState = '';
  let confirmAction = $state<'archive' | 'restore' | null>(null);
  let reasonInput = $state('');
  let moreMenuOpen = $state(false);
  let copyDropdownOpen = $state(false);

  // Scrolled title tracking + Read scroll restoration
  let titleEl = $state<HTMLHeadingElement | null>(null);
  let titleScrolledOut = $state(false);
  let savedReadScrollY = 0;
  let prevSubTab: ReaderSubTab = 'read';

  // Unified on-demand file preview overlay + upload trigger
  let previewFile = $state<ContentFile | null>(null);
  let lastFocusedBeforePreview: HTMLElement | null = null;
  let triggerUploadNonce = $state(0);
  let uploadBusyLabel = $state<string | null>(null);

  // Ephemeral in-memory vault secret state: NEVER persisted to cache, storage, or URL.
  let revealedSecret = $state<SecretRevealResponse | null>(null);
  let revealingSecret = $state(false);
  let revealSecretError = $state<string | null>(null);
  let copiedSecretKey = $state<string | null>(null);
  let unmaskedSecretKeys = $state<Set<string>>(new Set());
  let showAllSecretFields = $state(false);
  let secretSecondsLeft = $state(0);
  let secretHideTimer: ReturnType<typeof setTimeout> | null = null;
  let secretCountdownInterval: ReturnType<typeof setInterval> | null = null;
  let secretCopyTimer: ReturnType<typeof setTimeout> | null = null;
  let secretRevealSeq = 0;

  const inspectorDocked = $derived(showTocRailViewport);
  const inspectorOpen = $derived(
    inspectorDocked ? desktopInspectorOpen : overlayInspectorOpen,
  );

  function setInspectorOpen(next: boolean) {
    if (inspectorDocked) {
      desktopInspectorOpen = next;
      try {
        window.localStorage.setItem(INSPECTOR_STORAGE_KEY, next ? '1' : '0');
      } catch {
        // Ignore storage errors.
      }
    } else {
      overlayInspectorOpen = next;
    }
  }

  function toggleInspector() {
    setInspectorOpen(!inspectorOpen);
  }

  $effect(() => {
    if (inspectorToggleNonce > 0 && inspectorToggleNonce !== lastInspectorToggleNonce) {
      lastInspectorToggleNonce = inspectorToggleNonce;
      toggleInspector();
    }
  });

  // Never show mobile navigation drawer and inspector overlay at the same time.
  $effect(() => {
    if (mobileNavOpen && overlayInspectorOpen) {
      overlayInspectorOpen = false;
    }
  });

  $effect(() => {
    if (inspectorDocked && overlayInspectorOpen) {
      overlayInspectorOpen = false;
    }
  });

  $effect(() => {
    onCopyMenuChange?.(copyDropdownOpen || moreMenuOpen);
  });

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
    unmaskedSecretKeys = new Set();
    showAllSecretFields = false;
    secretSecondsLeft = 0;
  }

  $effect(() => {
    return () => {
      clearRevealedSecret();
      if (copyTimer !== null) clearTimeout(copyTimer);
    };
  });

  // Never allow a historical secret version revealed in SecretPanel to appear as current on Read.
  $effect(() => {
    if (subTab === 'read' && revealedSecret?.is_historical) {
      clearRevealedSecret();
    }
  });

  async function handleRevealSecret(version?: number): Promise<SecretRevealResponse | null> {
    if (!document || revealingSecret) return null;
    const targetId = document.id;
    const seq = ++secretRevealSeq;
    revealingSecret = true;
    revealSecretError = null;
    try {
      const body = version !== undefined ? { version } : {};
      const res = await request<SecretRevealResponse>(
        `/api/content/documents/${encodeURIComponent(targetId)}/secret/reveal`,
        { method: 'POST', body },
      );
      if (seq !== secretRevealSeq || document?.id !== targetId) return null;
      revealedSecret = res;
      unmaskedSecretKeys = new Set();
      showAllSecretFields = false;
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
      revealSecretError = errorMessage(err, 'Failed to reveal vault secret.');
      return null;
    } finally {
      if (seq === secretRevealSeq) revealingSecret = false;
    }
  }

  const revealedSecretEntries = $derived(extractSecretEntries(revealedSecret));
  const visibleSecretEntries = $derived(
    showAllSecretFields
      ? revealedSecretEntries
      : revealedSecretEntries.slice(0, SECRET_VISIBLE_CAP),
  );

  function toggleSecretMask(key: string) {
    const next = new Set(unmaskedSecretKeys);
    if (next.has(key)) next.delete(key);
    else next.add(key);
    unmaskedSecretKeys = next;
  }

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
        `/api/content/documents/${encodeURIComponent(targetId)}/relations`,
      );
      if (seq !== relationsFetchSeq) return;
      relationsData = res;
    } catch (err) {
      if (seq !== relationsFetchSeq) return;
      relationsError = errorMessage(err, 'Failed to load document relations.');
    } finally {
      if (seq === relationsFetchSeq) relationsLoading = false;
    }
  }

  function openPreviewModal(file: ContentFile) {
    if (typeof window !== 'undefined' && window.document.activeElement instanceof HTMLElement) {
      lastFocusedBeforePreview = window.document.activeElement;
    }
    previewFile = file;
    onLightboxChange?.(true);
  }

  function closePreviewModal() {
    if (previewFile !== null) {
      previewFile = null;
      onLightboxChange?.(false);
      lastFocusedBeforePreview?.focus();
      lastFocusedBeforePreview = null;
    }
  }

  $effect(() => {
    const id = document?.id ?? '';
    const archKey = `${id}:${document?.archived_at ?? ''}`;
    if (archKey !== lastDocumentArchivedState) {
      lastDocumentArchivedState = archKey;
      confirmAction = null;
      reasonInput = '';
    }
    if (id && id !== lastDocumentId) {
      lastDocumentId = id;
      clearRevealedSecret();
      closePreviewModal();
      overlayInspectorOpen = false;
      collapsedSections = new Set();
      activeHeadingId = null;
      titleScrolledOut = false;
      savedReadScrollY = 0;
      void loadRelations(id);
      window.scrollTo({ top: 0 });
    } else if (!id && lastDocumentId) {
      lastDocumentId = '';
      clearRevealedSecret();
      closePreviewModal();
      overlayInspectorOpen = false;
      relationsFetchSeq++;
      relationsData = null;
      relationsError = null;
      relationsLoading = false;
    }
  });

  // Preserve reading scroll position when jumping into Files/History/Access/Links/Secret and returning.
  $effect(() => {
    if (subTab !== prevSubTab) {
      if (prevSubTab === 'read' && typeof window !== 'undefined') {
        savedReadScrollY = window.scrollY;
      }
      const returningToRead = subTab === 'read' && prevSubTab !== 'read';
      prevSubTab = subTab;
      if (returningToRead && typeof window !== 'undefined') {
        void tick().then(() => {
          window.scrollTo({ top: savedReadScrollY });
        });
      } else if (subTab !== 'read' && typeof window !== 'undefined') {
        window.scrollTo({ top: 0 });
      }
    }
  });

  $effect(() => {
    if (
      relationsReloadNonce > 0 &&
      relationsReloadNonce !== lastRelationsReloadNonce &&
      document?.id
    ) {
      lastRelationsReloadNonce = relationsReloadNonce;
      void loadRelations(document.id);
    }
  });

  const canRevealSecret = $derived(
    document ? (document.can_reveal_secret ?? document.has_secret) : false,
  );
  let grants = $state<Approval[]>([]);
  let grantError = $state(false);
  const shared = $derived(accessGroups(grants, 'fields'));

  const sharedFields = $derived(shared.filter(group => !group.first.file_id));

  // Refresh document badges without reading the vault or loading other documents.
  $effect(() => {
    const id = document?.id;
    const protectedFile = document?.files.some(f => f.is_secret);
    grants = [];
    grantError = false;
    if (!id || (!protectedFile && !canRevealSecret)) return;
    const path = '/api/secret-approvals?document_id=' + encodeURIComponent(id);
    let active = true;
    let loading = false;
    async function refresh() {
      if (loading) return;
      loading = true;
      try {
        const rows = await request<Approval[]>(path);
        if (active) {
          grants = rows.filter((row) => row.document_id === id);
          grantError = false;
        }
      } catch {
        if (active) grantError = true;
      } finally {
        loading = false;
      }
    }
    void refresh();
    window.addEventListener('focus', refresh);
    return () => {
      active = false;
      window.removeEventListener('focus', refresh);
    };
  });

  $effect(() => expireApprovals(grants, (live) => { grants = live; }));

  const canManageSecret = $derived(
    document
      ? (document.can_manage_secret ??
          (document.archived_at === null &&
            (document.my_access === 'owner' || document.my_access === 'write')))
      : false,
  );
  const showSecretView = $derived(
    document ? !!document.secret_version || canManageSecret : false,
  );

  $effect(() => {
    if (document && subTab === 'secret' && !showSecretView) {
      onSubTabChange('read');
    }
  });

  const canUploadDocument = $derived(
    document
      ? !document.archived_at &&
          (document.my_access === 'owner' || document.my_access === 'write')
      : false,
  );
  const showUploadAction = $derived(
    canShowAttachmentUploader(canUploadDocument, canAccessVault, uploadCapabilities),
  );

  const currentRelations = $derived(
    relationsData && document && relationsData.document_id === document.id
      ? relationsData
      : null,
  );

  const inspectorLinks = $derived.by(() => {
    if (!currentRelations) return [];
    const documents: Array<{ id: string; title: string; subtitle: string }> = [];
    const seen = new Set<string>();
    for (const link of currentRelations.links ?? []) {
      if (seen.has(link.document.id)) continue;
      seen.add(link.document.id);
      documents.push({
        id: link.document.id,
        title: link.document.title,
        subtitle: `${formatRelationLabel(link.relation)} \u00B7 ${link.document.space}`,
      });
    }
    for (const rel of currentRelations.related ?? []) {
      if (seen.has(rel.id)) continue;
      seen.add(rel.id);
      const kindLabel =
        rel.relation_kind === 'predecessor'
          ? 'predecessor'
          : rel.relation_kind === 'reference'
            ? rel.direction === 'incoming'
              ? 'referenced by'
              : 'references'
            : 'shared tags';
      documents.push({
        id: rel.id,
        title: rel.title,
        subtitle: `${kindLabel} \u00B7 ${rel.space}`,
      });
    }
    return documents;
  });

  const accessSummary = $derived.by(() => {
    if (!document) return { label: 'Private', initials: [] as string[] };
    const ms = document.members ?? [];
    const cs = document.circles ?? [];
    const owners = ms.filter((m) => m.role === 'owner').length;
    const initials = ms
      .slice(0, 4)
      .map((m) => (m.member.trim().charAt(0) || '?').toUpperCase());
    if (cs.length === 0 && ms.length <= 1) {
      return { label: 'Private', initials };
    }
    const parts: string[] = [];
    if (owners > 1) parts.push(`Joint (${owners} owners)`);
    else if (ms.length > 1) parts.push(`${ms.length} people`);
    if (cs.length > 0) parts.push(`${cs.length} ${cs.length === 1 ? 'circle' : 'circles'}`);
    return { label: parts.join(' \u00B7 ') || 'Shared', initials };
  });

  const emailParsed = $derived(
    document
      ? extractEmailEnvelope(document.body, document.external_key)
      : { envelope: null, body: '' },
  );
  const emailEnvelope = $derived(emailParsed.envelope);
  const renderBodyText = $derived(emailParsed.body);
  const formattedEmailDate = $derived(
    emailEnvelope ? formatEmailDate(emailEnvelope.date) : null,
  );
  const hasSecondaryEmailHeaders = $derived(
    Boolean(
      emailEnvelope &&
        (emailEnvelope.to ||
          emailEnvelope.cc ||
          emailEnvelope.source ||
          emailEnvelope.folder ||
          emailEnvelope.account ||
          emailEnvelope.replyTo ||
          emailEnvelope.messageId),
    ),
  );

  const parsed = $derived(
    document ? parseMarkdown(renderBodyText) : { blocks: [], headings: [] },
  );
  const baseSections = $derived(groupBlocksIntoSections(parsed.blocks));
  const collapsibleIds = $derived(collectCollapsibleSectionIds(baseSections));
  const headingAncestors = $derived(buildHeadingAncestors(baseSections));

  const allCollapsed = $derived(
    collapsibleIds.length > 0 &&
      collapsibleIds.every((id) => collapsedSections.has(id)),
  );

  const prevCrumb = $derived(
    traversalStack.length > 0 ? traversalStack[traversalStack.length - 1] : null,
  );

  const exp = $derived(document ? formatExpirationCue(document.days_left) : null);
  const startLabel = $derived(document ? formatShortDate(document.starts_on) : null);
  const endLabel = $derived(document ? formatShortDate(document.ends_on) : null);
  const matchedSource = $derived(document ? resolveDocumentSource(document, sources) : null);
  const fromEmail = $derived(document ? isEmailDocument(document) : false);
  const sourcePrefix = $derived(document ? extractSourcePrefix(document.external_key) : null);

  const subViewTitle = $derived.by(() => {
    switch (subTab) {
      case 'files':
        return 'Files';
      case 'secret':
        return 'Vault secret';
      case 'history':
        return 'History';
      case 'relations':
        return 'Links';
      case 'access':
        return 'Access';
      default:
        return '';
    }
  });

  const copyOptions: DropdownOption[] = [
    { value: 'link', label: 'Copy link', icon: 'link' },
    { value: 'md', label: 'Copy Markdown link', icon: 'file-text' },
    { value: 'body', label: 'Copy body', icon: 'copy' },
  ];

  const overflowOptions = $derived.by<DropdownOption[]>(() => {
    if (!document) return [];
    const opts: DropdownOption[] = [];
    if (subTab !== 'read') {
      opts.push({
        value: 'view:read',
        label: 'Document',
        icon: 'file-text',
        group: 'Views',
      });
    }
    if (document.files.length > 0 || showUploadAction) {
      opts.push({
        value: document.files.length > 0 ? 'view:files' : 'action:upload',
        label: document.files.length > 0 ? 'Attached files' : 'Attach file',
        detail: document.files.length > 0 ? String(document.files.length) : undefined,
        icon: document.files.length > 0 ? 'paperclip' : 'upload',
        checked: subTab === 'files',
        group: 'Views',
      });
    }
    opts.push({
      value: 'view:history',
      label: 'History',
      detail: `v${document.version}`,
      icon: 'history',
      checked: subTab === 'history',
      group: 'Views',
    });
    opts.push({
      value: 'view:access',
      label: 'Access',
      detail: accessSummary.label,
      icon: 'users',
      checked: subTab === 'access',
      group: 'Views',
    });
    opts.push({
      value: 'view:relations',
      label: 'Links',
      detail: inspectorLinks.length > 0 ? String(inspectorLinks.length) : undefined,
      icon: 'link',
      checked: subTab === 'relations',
      group: 'Views',
    });
    if (showSecretView) {
      opts.push({
        value: 'view:secret',
        label: document.secret_version ? 'Vault secret' : 'Add vault secret',
        detail: document.has_secret && document.secret_version ? `v${document.secret_version}` : undefined,
        icon: 'lock',
        checked: subTab === 'secret',
        group: 'Views',
      });
    }
    if (document.my_access === 'owner') {
      if (document.archived_at) {
        opts.push({
          value: 'action:restore',
          label: 'Restore document',
          icon: 'refresh',
          group: 'Document',
        });
      } else {
        opts.push({
          value: 'action:archive',
          label: 'Archive document',
          icon: 'archive',
          danger: true,
          group: 'Document',
        });
      }
    }
    return opts;
  });

  // Track H1 visibility so the topbar breadcrumb avoids repeating the visible H1 title.
  $effect(() => {
    const el = titleEl;
    if (!el || subTab !== 'read' || typeof IntersectionObserver === 'undefined') {
      titleScrolledOut = false;
      return;
    }
    const observer = new IntersectionObserver(
      (entries) => {
        const entry = entries[0];
        if (!entry) return;
        titleScrolledOut = !entry.isIntersecting && entry.boundingClientRect.top < 56;
      },
      { rootMargin: '-48px 0px 0px 0px', threshold: 0 },
    );
    observer.observe(el);
    return () => observer.disconnect();
  });

  $effect(() => {
    if (subTab !== 'read' || parsed.headings.length < 2) return;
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
      const el = window.document.getElementById(id);
      if (el) observer.observe(el);
    }

    return () => observer.disconnect();
  });

  function handleWindowKeydown(event: KeyboardEvent) {
    if (event.key !== 'Escape') return;
    if (previewFile !== null) return; // Handled by FilePreviewModal
    if (overlayInspectorOpen) {
      event.preventDefault();
      event.stopPropagation();
      overlayInspectorOpen = false;
      return;
    }
    if (confirmAction !== null) {
      event.preventDefault();
      event.stopPropagation();
      cancelConfirmAction();
    }
  }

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
    if (subTab !== 'read') {
      onSubTabChange('read');
      await tick();
    }
    const ancestors = headingAncestors.get(id) ?? [];
    expandSections(ancestors);
    activeHeadingId = id;
    if (!inspectorDocked) overlayInspectorOpen = false;
    await tick();
    const el = window.document.getElementById(id);
    el?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function navigateSubTab(tab: ReaderSubTab) {
    if (!inspectorDocked) overlayInspectorOpen = false;
    onSubTabChange(tab);
  }

  async function openFilesAndUpload() {
    if (!inspectorDocked) overlayInspectorOpen = false;
    if (subTab !== 'files') {
      onSubTabChange('files');
      await tick();
    }
    triggerUploadNonce += 1;
  }

  async function handleInspectorFileClick(file: ContentFile) {
    if (isPreviewableFile(file)) {
      if (!inspectorDocked) overlayInspectorOpen = false;
      openPreviewModal(file);
      return;
    }
    if (file.downloadable) {
      const a = window.document.createElement('a');
      a.href = `/api/content/files/${encodeURIComponent(file.id)}`;
      a.download = file.filename;
      a.click();
      return;
    }
    if (file.external_uri) {
      const ok = await copyValue(file.external_uri);
      if (ok) onFlash('ok', `Copied external link for ${file.filename}.`);
      else onCopyError();
    }
  }

  function fileIconName(file: ContentFile): 'image' | 'file-text' | 'link' | 'file' {
    const kind = classifyFileFilter(file);
    if (kind === 'image') return 'image';
    if (kind === 'pdf' || file.preview_kind === 'text') return 'file-text';
    if (file.external_uri && !file.downloadable) return 'link';
    return 'file';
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
    } else if (kind === 'body' && document) {
      ok = await copyValue(document.body);
      if (!ok) onCopyError();
    }
    if (ok) flashCopied();
  }

  function handleOverflowAction(val: string) {
    if (val === 'view:read') navigateSubTab('read');
    else if (val === 'view:files') navigateSubTab('files');
    else if (val === 'view:history') navigateSubTab('history');
    else if (val === 'view:access') navigateSubTab('access');
    else if (val === 'view:relations') navigateSubTab('relations');
    else if (val === 'view:secret') navigateSubTab('secret');
    else if (val === 'action:upload') void openFilesAndUpload();
    else if (val === 'action:archive') toggleConfirmAction('archive');
    else if (val === 'action:restore') toggleConfirmAction('restore');
  }

  function restoreVersion(file: ContentFile, older: ContentFile) {
    const id = document?.id;
    if (!id) return;
    onRequestConfirm({
      kind: 'custom',
      title: 'Restore version ' + older.revision + ' of ' + file.filename + '?',
      body: 'This adds a new version and counts toward file storage. The current version stays in history.' +
        (file.is_secret ? ' The file stays secret. Agents will need fresh approval.' : ''),
      confirmLabel: 'Restore version',
      onConfirm: async () => {
        try {
          await request('/api/content/files/' + file.id + '/versions/' + older.id + '/restore', { method: 'POST', body: {} });
          await onProtectionChanged(id);
          onFlash('ok', 'File restored as a new version.');
        } catch (e) { onFlash('err', errorMessage(e, 'Refresh to check file history.')); }
      },
    });
  }

  function changeProtection(file: ContentFile) {
    const id = document?.id;
    if (!id) return;
    const protect = !file.is_secret;
    onRequestConfirm({
      kind: 'custom',
      title: protect ? 'Make ' + file.filename + ' secret?' : 'Remove protection from ' + file.filename + '?',
      body: protect
        ? 'All versions will be protected. Agents will need approval to download this file. They can still see its name. Document readers can open it in the console.'
        : 'Protection will be removed from all versions. Agents with ordinary file access will be able to download this file without asking. This clears its approvals.',
      danger: !protect,
      confirmLabel: protect ? 'Make secret' : 'Remove protection',
      onConfirm: async () => {
        try {
          await request('/api/content/files/' + file.id + '/protection', { method: 'PUT', body: { is_secret: protect } });
          await onProtectionChanged(id);
          onFlash('ok', protect ? 'File marked secret.' : 'File protection removed.');
        } catch (e) { onFlash('err', errorMessage(e, 'Refresh to check file protection.')); }
      },
    });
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
    if (!document || !confirmAction || mutatingDocument) return;
    const trimmedReason = reasonInput.trim() || undefined;
    const ok =
      confirmAction === 'archive'
        ? await onArchiveDocument(document, trimmedReason)
        : await onRestoreDocument(document, trimmedReason);
    if (ok) {
      confirmAction = null;
      reasonInput = '';
    }
  }
</script>

<svelte:window onkeydown={handleWindowKeydown} />

<div class="reader-view">
  <div class="canvas-topbar reader-toolbar">
    <div class="canvas-topbar-inner reader-topbar-inner">
      <div class="canvas-topbar-left">
        {#if !isDesktopRail}
          <button
            type="button"
            class="rail-icon-btn"
            aria-label="Open navigation menu"
            onclick={() => {
              overlayInspectorOpen = false;
              onOpenMobileMenu();
            }}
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
        {:else if document}
          <nav class="topbar-breadcrumbs" aria-label="Document location">
            <button
              type="button"
              class="topbar-crumb-btn"
              onclick={() => onSelectSpace(document.space)}
              title="View all documents in {document.space}"
            >
              {document.space}
            </button>
            {#if subTab !== 'read'}
              <span class="topbar-crumb-sep" aria-hidden="true">/</span>
              <button
                type="button"
                class="topbar-crumb-btn topbar-crumb-doc-btn"
                onclick={() => navigateSubTab('read')}
                title="Back to {document.title}"
              >
                {document.title}
              </button>
              <span class="topbar-crumb-sep" aria-hidden="true">/</span>
              <span class="topbar-crumb-title">{subViewTitle}</span>
            {:else if titleScrolledOut}
              <span class="topbar-crumb-sep" aria-hidden="true">/</span>
              <span class="topbar-crumb-title" title={document.title}>{document.title}</span>
            {/if}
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

      <div class="canvas-topbar-right">
        {#if document}
          {#if document.files.length > 0}
            <button
              type="button"
              class="topbar-files-chip tabular {subTab === 'files' ? 'topbar-files-chip-active' : ''}"
              aria-pressed={subTab === 'files'}
              title={subTab === 'files' ? 'Back to document' : `View ${document.files.length} attached files`}
              onclick={() => navigateSubTab(subTab === 'files' ? 'read' : 'files')}
            >
              <Icon name="paperclip" size="sm" />
              <span>{document.files.length}</span>
            </button>
          {/if}

          <DropdownMenu
            label={copiedFeedback ? 'Copied' : 'Copy'}
            ariaLabel="Copy options"
            icon={copiedFeedback ? 'check' : 'copy'}
            options={copyOptions}
            variant="secondary"
            align="right"
            active={copiedFeedback}
            onSelect={runCopyAction}
            onOpenChange={(open) => (copyDropdownOpen = open)}
          />

          <DropdownMenu
            label="More"
            ariaLabel="Document actions and views"
            sheetTitle="Document actions"
            icon="more"
            iconOnly={true}
            options={overflowOptions}
            variant="ghost"
            align="right"
            title="Views & actions"
            onSelect={handleOverflowAction}
            onOpenChange={(open) => (moreMenuOpen = open)}
          />

          <button
            type="button"
            class="rail-icon-btn {inspectorOpen ? 'rail-icon-btn-active' : ''}"
            aria-label={inspectorOpen ? 'Hide details inspector' : 'Show details inspector'}
            aria-pressed={inspectorOpen}
            title={inspectorOpen ? 'Hide details (])' : 'Show details (])'}
            onclick={toggleInspector}
          >
            <Icon name="sidebar-right" size="sm" />
          </button>
        {/if}

        <span class="topbar-divider" aria-hidden="true"></span>

        <button
          type="button"
          class="global-search-btn"
          aria-label="Search everything and jump"
          title="Search everything & jump (&#x2318;K)"
          onclick={onOpenCommandPalette}
        >
          <Icon name="search" size="sm" />
          <kbd class="global-search-kbd" aria-hidden="true">&#x2318;K</kbd>
        </button>
      </div>
    </div>
  </div>

  {#if document && document.my_access === 'owner' && (confirmAction !== null || mutationError)}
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
                : 'Restore this document to active documents?'}
            </span>
            <input
              type="text"
              class="reader-confirm-reason"
              maxlength="500"
              bind:value={reasonInput}
              placeholder="Optional reason..."
              aria-label="Audit reason (optional)"
              disabled={mutatingDocument}
            />
            <div class="reader-confirm-actions">
              <button
                type="button"
                class="btn btn-sm"
                disabled={mutatingDocument}
                onclick={cancelConfirmAction}
              >
                Cancel
              </button>
              <button
                type="submit"
                class="btn btn-sm {confirmAction === 'archive' ? 'btn-danger' : 'btn-primary'}"
                disabled={mutatingDocument}
              >
                {#if mutatingDocument}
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

  <div class="reader-split">
    <div class="reader-canvas {switching ? 'reader-paper-switching' : ''}">
      {#if loading && !document}
        <div class="loading-box" role="status">Loading document...</div>
      {:else if error && !document}
        <div class="reader-measure">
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
      {:else if document}
        <div class="{subTab === 'read' ? 'reader-measure' : 'reader-subview-measure'}">
          {#if error}
            <div class="flash flash-err reader-inline-flash" role="alert">
              <span class="flash-content">
                <span class="flash-icon"><Icon name="alert" size="sm" /></span>
                <span>{error}</span>
              </span>
            </div>
          {/if}

          {#if document.archived_at}
            <div class="reader-archived-banner" role="status">
              <span class="reader-archived-copy">
                <Icon name="archive" size="sm" />
                <span>This document is archived.</span>
              </span>
              {#if document.my_access === 'owner'}
                <button
                  type="button"
                  class="btn btn-sm"
                  disabled={mutatingDocument}
                  onclick={() => toggleConfirmAction('restore')}
                >
                  <Icon name="refresh" size="sm" />
                  <span>Restore</span>
                </button>
              {/if}
            </div>
          {/if}

          {#if subTab === 'read'}
            <header class="reader-doc-header">
              <div class="reader-title-row">
                <h1 bind:this={titleEl}>{document.title}</h1>
                {#if exp && (exp.tone === 'danger' || exp.tone === 'warn')}
                  <span
                    class="reader-status-pill tabular {exp.tone === 'danger'
                      ? 'reader-status-pill-danger'
                      : 'reader-status-pill-warn'}"
                  >
                    {exp.label}
                  </span>
                {/if}
              </div>

              {#if emailEnvelope && (emailEnvelope.from || formattedEmailDate)}
                <div class="reader-email-byline">
                  {#if emailEnvelope.from}
                    <span class="reader-email-from">{emailEnvelope.from}</span>
                  {/if}
                  {#if emailEnvelope.from && formattedEmailDate}
                    <span class="meta-sep" aria-hidden="true">&middot;</span>
                  {/if}
                  {#if formattedEmailDate}
                    <span class="tabular" title={emailEnvelope.date ?? undefined}>
                      {formattedEmailDate}
                    </span>
                  {/if}
                </div>
              {/if}
            </header>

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

            {#if document.secret_version}
              {#if revealedSecret && revealedSecret.document_id === document.id && !revealedSecret.is_historical}
                <section class="vault-card-v2" aria-label="Vault secret">
                  <div class="vault-card-v2-head">
                    <span class="vault-v2-title">
                      <Icon name="lock" size="sm" />
                      <strong>Vault secret</strong>
                      <span class="vault-v2-ver tabular">v{revealedSecret.version}</span>
                    </span>
                    <div class="vault-v2-actions">
                      <span class="vault-v2-timer tabular">Hides in {secretSecondsLeft}s</span>
                      {#if showSecretView}
                        <button
                          type="button"
                          class="btn btn-ghost btn-sm"
                          onclick={() => navigateSubTab('secret')}
                        >
                          {canManageSecret ? 'Manage' : 'Versions'}
                        </button>
                      {/if}
                      <button
                        type="button"
                        class="btn btn-sm"
                        onclick={clearRevealedSecret}
                      >
                        Hide
                      </button>
                    </div>
                  </div>

                  {#if revealedSecretEntries.length === 0}
                    <div class="vault-v2-empty">Secret payload is empty.</div>
                  {:else}
                    <div class="vault-v2-rows">
                      {#each visibleSecretEntries as entry (entry.key)}
                        {@const unmasked = unmaskedSecretKeys.has(entry.key)}
                        {@const isMultiline = entry.value.includes('\n')}
                        <div class="vault-v2-row">
                          <div class="vault-v2-key">
                            <code title={entry.key}>{entry.key}</code>
                            {@render sharedAccess({ key: entry.key })}
                          </div>
                          <div class="vault-v2-val-cell">
                            {#if unmasked}
                              <code class="vault-v2-val {isMultiline ? 'vault-v2-val-multi' : ''}">
                                {entry.value}
                              </code>
                            {:else}
                              <span class="vault-v2-masked" aria-label="Hidden value">
                                &bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;
                              </span>
                            {/if}
                          </div>
                          <div class="vault-v2-row-actions">
                            <button
                              type="button"
                              class="icon-btn"
                              aria-label={unmasked ? `Hide ${entry.key}` : `Show ${entry.key}`}
                              title={unmasked ? 'Mask value' : 'Show value'}
                              onclick={() => toggleSecretMask(entry.key)}
                            >
                              <Icon name={unmasked ? 'eye-off' : 'eye'} size="sm" />
                            </button>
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
                        </div>
                      {/each}
                    </div>

                    {#if revealedSecretEntries.length > SECRET_VISIBLE_CAP}
                      <div class="vault-v2-foot">
                        <button
                          type="button"
                          class="inline-link"
                          onclick={() => (showAllSecretFields = !showAllSecretFields)}
                        >
                          {showAllSecretFields
                            ? `Show fewer fields`
                            : `Show all ${revealedSecretEntries.length} fields`}
                        </button>
                      </div>
                    {/if}
                  {/if}
                </section>
              {:else}
                <section class="vault-bar-v2" aria-label="Vault secret">
                  <div class="vault-bar-v2-left">
                    <span class="vault-bar-v2-icon" aria-hidden="true">
                      <Icon name="lock" size="sm" />
                    </span>
                    <span class="vault-bar-v2-text">
                      <strong>Vault secret</strong>
                      {#if document.secret_version}
                        <span class="vault-v2-ver tabular">v{document.secret_version}</span>
                      {/if}
                      <span class="vault-bar-v2-sub">
                        &middot; {canRevealSecret ? 'Read audited' : 'Reveal unavailable'}
                      </span>
                    </span>
                  </div>
                  <div class="vault-v2-actions">
                    {#if showSecretView}
                      <button
                        type="button"
                        class="btn btn-ghost btn-sm"
                        onclick={() => navigateSubTab('secret')}
                      >
                        {canManageSecret ? 'Manage' : 'Versions'}
                      </button>
                    {/if}
                    {#if canRevealSecret}
                      <button
                        type="button"
                        class="btn btn-sm"
                        disabled={revealingSecret}
                        onclick={() => void handleRevealSecret()}
                      >
                        {revealingSecret ? 'Revealing...' : 'Reveal'}
                      </button>
                    {/if}
                  </div>
                </section>
                {@render sharedAccess()}
              {/if}
            {/if}

            <article class="reader-prose">
              {#if renderBodyText.trim().length > 0}
                <MarkdownBody
                  sections={baseSections}
                  collapsible={true}
                  {collapsedSections}
                  onToggleSection={toggleSection}
                  {onNavigatePermalink}
                  {onCopyError}
                />
              {:else}
                <p class="hint">This document has no body text.</p>
              {/if}

              {#if document.body_truncated}
                <div class="reader-more">
                  <span class="hint tabular">
                    Showing {document.body.length.toLocaleString()} of
                    {document.body_total_chars.toLocaleString()} characters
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
          {:else}
            <div class="reader-subview-back">
              <button
                type="button"
                class="reader-back-link"
                onclick={() => navigateSubTab('read')}
              >
                <Icon name="arrow-left" size="sm" />
                <span>Back to document</span>
              </button>
            </div>

            {#if subTab === 'files'}
              <AttachmentPreviews
                documentId={document.id}
                files={document.files}
                {sharedAccess}
                {request}
                onRestore={restoreVersion}
                onProtect={document.my_access === 'owner' && !document.archived_at ? changeProtection : undefined}
                onPreviewFile={openPreviewModal}
                {onCopyError}
                canUpload={canUploadDocument}
                {canAccessVault}
                {csrfToken}
                {uploadCapabilities}
                {onFileUploaded}
                {onFlash}
                onUploadBusyChange={(busy, label) => {
                  uploadBusyLabel = busy ? label : null;
                }}
                {triggerUploadNonce}
              />
            {:else if subTab === 'secret' && showSecretView}
              <SecretPanel
                {sharedAccess}
                {document}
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
                documentId={document.id}
                currentVersion={document.version}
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
                {document}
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
                documentId={document.id}
                data={currentRelations}
                loading={relationsLoading && !currentRelations}
                error={relationsError}
                {canImport}
                canEditLinks={document.my_access !== 'read' && document.archived_at === null}
                {request}
                onRetry={() => {
                  if (document) void loadRelations(document.id);
                }}
                {onOpenRelated}
                onImportAndLink={() =>
                  onImportAndLink({
                    id: document.id,
                    title: document.title,
                    space: document.space,
                  })}
                onLinksMutated={() => loadRelations(document.id)}
                {onFlash}
                {onRequestConfirm}
              />
            {/if}
          {/if}
        </div>
      {/if}
    </div>

    {#if document && inspectorOpen}
      {#if inspectorDocked}
        <aside class="reader-inspector" aria-label="Document details">
          {@render inspectorBody(document)}
        </aside>
      {:else}
        <div class="inspector-drawer-layer">
          <button
            type="button"
            class="scrim"
            tabindex="-1"
            aria-label="Close details inspector"
            onclick={() => (overlayInspectorOpen = false)}
          ></button>
          <aside class="reader-inspector reader-inspector-drawer" aria-label="Document details">
            <div class="inspector-drawer-head">
              <span class="inspector-drawer-title">Details</span>
              <button
                type="button"
                class="icon-btn"
                aria-label="Close details"
                onclick={() => (overlayInspectorOpen = false)}
              >
                <Icon name="close" size="sm" />
              </button>
            </div>
            {@render inspectorBody(document)}
          </aside>
        </div>
      {/if}
    {/if}
  </div>
</div>

<FilePreviewModal
  file={previewFile}
  files={document?.files ?? []}
  {request}
  onSelectFile={(next) => (previewFile = next)}
  onClose={closePreviewModal}
  {onCopyError}
/>

{#snippet inspectorBody(doc: ContentDocumentDetail)}
  <div class="inspector-scroll">
    {#if parsed.headings.length >= 2}
      <section class="insp-section" aria-label="On this page">
        <div class="insp-head">
          <span class="insp-label">On this page</span>
          {#if collapsibleIds.length >= 3 && subTab === 'read'}
            <button
              type="button"
              class="insp-action-btn"
              onclick={toggleCollapseAll}
            >
              {allCollapsed ? 'Expand all' : 'Collapse all'}
            </button>
          {/if}
        </div>
        <nav class="insp-toc-list">
          {#each parsed.headings as h (h.id)}
            <button
              type="button"
              class="insp-toc-link toc-level-{h.level} {activeHeadingId === h.id && subTab === 'read' ? 'insp-toc-link-active' : ''}"
              onclick={() => void jumpToHeading(h.id)}
            >
              {h.text}
            </button>
          {/each}
        </nav>
      </section>
    {/if}

    {#if doc.files.length > 0 || uploadBusyLabel}
      <section class="insp-section" aria-label="Attached files">
        <div class="insp-head">
          <span class="insp-label tabular">
            Files{doc.files.length > 0 ? ` \u00B7 ${doc.files.length}` : ''}
          </span>
          <div class="insp-head-actions">
            {#if uploadBusyLabel}
              <span class="insp-upload-cue tabular">{uploadBusyLabel}</span>
            {:else if showUploadAction}
              <button
                type="button"
                class="insp-action-btn"
                onclick={() => void openFilesAndUpload()}
              >
                + Upload
              </button>
            {/if}
          </div>
        </div>

        {#if doc.files.length > 0}
          <div class="insp-file-list">
            {#each doc.files.slice(0, INSPECTOR_FILES_CAP) as file (file.id)}
              {@const sizeLabel = formatBytes(file.size_bytes)}
              <button
                type="button"
                class="insp-file-row"
                title={file.filename}
                onclick={() => void handleInspectorFileClick(file)}
              >
                <span class="insp-file-left">
                  <span class="insp-file-icon" aria-hidden="true">
                    <Icon name={fileIconName(file)} size="sm" />
                  </span>
                  <span class="insp-file-name">
                    {#if file.is_secret}Secret &middot; {/if}{middleTruncateFilename(file.filename, 26)}
                  </span>
                </span>
                {#if sizeLabel}
                  <span class="insp-file-size tabular">{sizeLabel}</span>
                {/if}
              </button>
            {/each}
          </div>

          {#if doc.files.length > INSPECTOR_FILES_CAP}
            <button
              type="button"
              class="insp-more-btn"
              onclick={() => navigateSubTab('files')}
            >
              View all {doc.files.length} files
            </button>
          {/if}
        {/if}
      </section>
    {/if}

    <section class="insp-section" aria-label="Document properties">
      <div class="insp-head">
        <span class="insp-label">Details</span>
      </div>
      <div class="insp-prop-list">
        <div class="insp-prop-row">
          <span class="insp-prop-key">Space</span>
          <span class="insp-prop-val">
            <button
              type="button"
              class="space-chip space-chip-btn"
              onclick={() => onSelectSpace(doc.space)}
              title="Filter documents to {doc.space}"
            >
              <code>{doc.space}</code>
            </button>
          </span>
        </div>

        {#if startLabel || endLabel || exp}
          <div class="insp-prop-row">
            <span class="insp-prop-key">{exp ? 'Expires' : 'Dates'}</span>
            <span class="insp-prop-val insp-prop-val-stack tabular">
              {#if startLabel && endLabel}
                <span>{startLabel === endLabel ? startLabel : `${startLabel} - ${endLabel}`}</span>
              {:else if endLabel}
                <span>{endLabel}</span>
              {:else if startLabel}
                <span>Starts {startLabel}</span>
              {/if}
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
              {/if}
            </span>
          </div>
        {/if}

        <div class="insp-prop-row">
          <span class="insp-prop-key">Updated</span>
          <span class="insp-prop-val insp-prop-muted tabular" title={doc.updated_at}>
            {formatRelativePast(doc.updated_at)}
          </span>
        </div>

        <div class="insp-prop-row">
          <span class="insp-prop-key">Version</span>
          <span class="insp-prop-val tabular">
            <span class="insp-prop-muted">v{doc.version}</span>
            <button
              type="button"
              class="insp-action-btn {subTab === 'history' ? 'insp-action-btn-active' : ''}"
              onclick={() => navigateSubTab('history')}
            >
              History
            </button>
          </span>
        </div>

        {#if matchedSource}
          <div class="insp-prop-row">
            <span class="insp-prop-key">Source</span>
            <span class="insp-prop-val">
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
            </span>
          </div>
        {:else if sourcePrefix}
          <div class="insp-prop-row">
            <span class="insp-prop-key">Source</span>
            <span class="insp-prop-val">
              <button
                type="button"
                class="provenance-link"
                onclick={() => onFilterSourcePrefix(sourcePrefix, 'Email source')}
              >
                <Icon name="mail" size="sm" />
                <span>Synced email</span>
              </button>
            </span>
          </div>
        {:else if fromEmail}
          <div class="insp-prop-row">
            <span class="insp-prop-key">Source</span>
            <span class="insp-prop-val insp-prop-muted">Synced email</span>
          </div>
        {:else if doc.external_key}
          <div class="insp-prop-row">
            <span class="insp-prop-key">Document key</span>
            <span class="insp-prop-val">
              <code class="insp-mono-key" title={doc.external_key}>{doc.external_key}</code>
            </span>
          </div>
        {/if}
      </div>

      {#if doc.tags.length > 0}
        <div class="insp-tag-list">
          {#each doc.tags as tag (tag)}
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
    </section>

    <section class="insp-section" aria-label="Document access">
      <div class="insp-head">
        <span class="insp-label">Access</span>
        <button
          type="button"
          class="insp-action-btn {subTab === 'access' ? 'insp-action-btn-active' : ''}"
          onclick={() => navigateSubTab('access')}
        >
          {doc.my_access === 'owner' && !doc.archived_at ? 'Manage' : 'View'}
        </button>
      </div>
      <div class="insp-access-row">
        {#if accessSummary.initials.length > 0}
          <span class="insp-avatar-stack" aria-hidden="true">
            {#each accessSummary.initials as initial, idx (idx)}
              <span class="insp-avatar-dot">{initial}</span>
            {/each}
          </span>
        {/if}
        <span class="insp-access-label">{accessSummary.label}</span>
      </div>
    </section>

    {#if inspectorLinks.length > 0}
      <section class="insp-section" aria-label="Linked documents">
        <div class="insp-head">
          <span class="insp-label tabular">Links &middot; {inspectorLinks.length}</span>
          <button
            type="button"
            class="insp-action-btn {subTab === 'relations' ? 'insp-action-btn-active' : ''}"
            onclick={() => navigateSubTab('relations')}
          >
            {doc.my_access !== 'read' && !doc.archived_at ? 'Manage' : 'View all'}
          </button>
        </div>
        <div class="insp-link-list">
          {#each inspectorLinks.slice(0, INSPECTOR_LINKS_CAP) as link (link.id)}
            <button
              type="button"
              class="insp-link-row"
              onclick={() => onOpenRelated(link.id)}
            >
              <span class="insp-link-title">{link.title}</span>
              <span class="insp-link-sub">{link.subtitle}</span>
            </button>
          {/each}
        </div>
      </section>
    {/if}

    {#if emailEnvelope && hasSecondaryEmailHeaders}
      <section class="insp-section" aria-label="Email headers">
        <details class="insp-email-details">
          <summary class="insp-email-summary">
            <span class="insp-label">Email headers</span>
            <span class="disclosure-chevron"><Icon name="chevron" size="sm" /></span>
          </summary>
          <div class="insp-email-grid">
            {#if emailEnvelope.to}
              <div class="insp-email-row">
                <span class="insp-prop-key">To</span>
                <span class="insp-prop-muted mono-wrap">{emailEnvelope.to}</span>
              </div>
            {/if}
            {#if emailEnvelope.cc}
              <div class="insp-email-row">
                <span class="insp-prop-key">Cc</span>
                <span class="insp-prop-muted mono-wrap">{emailEnvelope.cc}</span>
              </div>
            {/if}
            {#if emailEnvelope.source}
              <div class="insp-email-row">
                <span class="insp-prop-key">Source</span>
                <span class="insp-prop-muted">{emailEnvelope.source}</span>
              </div>
            {/if}
            {#if emailEnvelope.folder}
              <div class="insp-email-row">
                <span class="insp-prop-key">Folder</span>
                <code class="insp-mono-key">{emailEnvelope.folder}</code>
              </div>
            {/if}
            {#if emailEnvelope.account}
              <div class="insp-email-row">
                <span class="insp-prop-key">Account</span>
                <code class="insp-mono-key">{emailEnvelope.account}</code>
              </div>
            {/if}
            {#if emailEnvelope.replyTo}
              <div class="insp-email-row">
                <span class="insp-prop-key">Reply-To</span>
                <span class="insp-prop-muted mono-wrap">{emailEnvelope.replyTo}</span>
              </div>
            {/if}
            {#if emailEnvelope.messageId}
              <div class="insp-email-row">
                <span class="insp-prop-key">Msg-ID</span>
                <code class="insp-mono-key mono-wrap">{emailEnvelope.messageId}</code>
              </div>
            {/if}
          </div>
        </details>
      </section>
    {/if}
  </div>
{/snippet}

{#snippet sharedAccess(target?: { key: string } | { fileId: string })}
  {#if target}
    {@const grant = shared.find(({ first }) => 'fileId' in target
      ? first.file_id === target.fileId
      : !first.file_id && first.key === target.key)}
    {#if grant}
      <a class="shared" href={accessHref('fields', grant.id)}>{grant.related.length === 1 ? 'Your agent: ' + agentLabel(grant.first) : grant.related.length + ' of your agents'}</a>
    {:else if grantError}
      <a class="shared" href="/?tab=secrets">Check sharing</a>
    {/if}
  {:else}
    {#if grantError}
      <p role="status">Could not refresh sharing. <a href="/?tab=secrets">Review secret access</a></p>
    {/if}
    {#if sharedFields.length}
      <div class="shared-fields">
        <span>Your agents with access</span>
        {#each sharedFields as field (field.id)}
          <a class="shared" href={accessHref('fields', field.id)}><bdi>{fieldLabel(field.first.key)}</bdi> &middot; {field.related.length === 1 ? agentLabel(field.first) : field.related.length + ' agents'}</a>
        {/each}
      </div>
    {/if}
  {/if}
{/snippet}

<style>
  .shared-fields { display: flex; align-items: center; flex-wrap: wrap; gap: 0.5rem; font-size: 0.82rem; color: var(--muted); }
  .shared { color: var(--fg); font-size: 0.78rem; border: 1px solid var(--border); border-radius: var(--radius-sm); padding: 0.1rem 0.4rem; overflow-wrap: anywhere; }
  .vault-v2-key { display: flex; flex-wrap: wrap; align-items: center; gap: 0.4rem; white-space: normal; overflow-wrap: anywhere; }
</style>
