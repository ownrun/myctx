<script lang="ts">
  import { tick } from 'svelte';
  import { accessHref } from '../lib/permalink';
  import { accessGroups, agentLabel, expireApprovals, fieldLabel, type Approval } from '../lib/secretAccess';
  import Icon from '../Icon.svelte';
  import AccessPanel from './AccessPanel.svelte';
  import AttachmentPreviews from './AttachmentPreviews.svelte';
  import ContentHistory from './ContentHistory.svelte';
  import ContentRelations from './ContentRelations.svelte';
  import FilePreviewModal from './FilePreviewModal.svelte';
  import MarkdownBody from './MarkdownBody.svelte';
  import SecretPanel from './SecretPanel.svelte';
  import {
    AUTOSAVE_DELAY_MS,
    LOCAL_DRAFT_DEBOUNCE_MS,
    MAX_TAG_CHARS,
    MAX_TITLE_CHARS,
    addTagsFromInput,
    areTagsEqual,
    buildUpdatePayload,
    canEditDocument,
    clearStoredLocalDraft,
    fetchFullDocumentDetail,
    formatConflictMessage,
    isDocumentDraftDirty,
    readStoredLocalDraft,
    removeTag,
    writeStoredLocalDraft,
    type DocumentEditDraft,
  } from '../lib/documentEditor';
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
    ApiError,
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
    editTriggerNonce?: number;
    traversalStack: TraversalCrumb[];
    subTab: ReaderSubTab;
    historyMode: HistoryViewMode;
    historyVersion: number | null;
    historyCompareFrom: number | null;
    request: <T>(
      path: string,
      options?: { method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'; body?: unknown },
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
    onCopyMarkdownLink?: () => Promise<boolean>;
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
    onEditModeChange?: (editing: boolean) => void;
    onDocumentFullBodyLoaded?: (full: ContentDocumentDetail) => void;
    onDocumentSaved: (
      updated: ContentDocumentDetail,
      options?: { refreshRelations?: boolean; refreshOverview?: boolean },
    ) => void;
    onReloadDocument?: () => Promise<ContentDocumentDetail | null>;
    csrfToken?: string;
    canAccessVault?: boolean;
    uploadCapabilities?: UploadCapabilities | null;
    onProtectionChanged: (id: string) => Promise<void>;
    onFileUploaded?: (result: MultipartCompleteResponse) => Promise<void> | void;
  }

  let {
    document: item,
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
    editTriggerNonce = 0,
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
    onEditModeChange,
    onDocumentFullBodyLoaded,
    onDocumentSaved,
    onReloadDocument,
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
  let lastEditTriggerNonce = 0;

  // In-place document editor state (two-tier auto-save: instant local draft + calm 5s server save)
  type AutoSaveStatus = 'idle' | 'pending' | 'saving' | 'saved' | 'invalid' | 'error';
  let isEditing = $state(false);
  let loadingFullBody = $state(false);
  let savingEdit = $state(false);
  let reloadingConflict = $state(false);
  let editError = $state<string | null>(null);
  let editConflict = $state(false);
  let autoSaveStatus = $state<AutoSaveStatus>('idle');
  let editSavedOnce = $state(false);
  let editBaseVersion = $state(1);
  let editOriginal = $state<DocumentEditDraft>({ title: '', body: '', tags: [] });
  let draftTitle = $state('');
  let draftBody = $state('');
  let draftTags = $state<string[]>([]);
  let draftTagInput = $state('');
  let editBodyEl = $state<HTMLTextAreaElement | null>(null);
  let editInitSeq = 0;
  let editSessionDirtySaved = false;
  let autoSaveTimer: ReturnType<typeof setTimeout> | null = null;
  let localDraftTimer: ReturnType<typeof setTimeout> | null = null;
  let autoSaveQueued = false;
  let failedDraftKey = $state<string | null>(null);
  let inFlightSavePromise: Promise<boolean> | null = null;

  let relationsData = $state<ContentRelationsResponse | null>(null);
  let relationsLoading = $state(false);
  let relationsError = $state<string | null>(null);
  let relationsFetchSeq = 0;

  let collapsedSections = $state<Set<string>>(new Set());
  let activeHeadingId = $state<string | null>(null);
  let copiedLinkFeedback = $state(false);
  let copiedBodyFeedback = $state(false);
  let copyLinkTimer: ReturnType<typeof setTimeout> | null = null;
  let copyBodyTimer: ReturnType<typeof setTimeout> | null = null;
  let lastItemId = '';
  let lastRelationsReloadNonce = 0;
  let lastItemArchivedState = '';
  let confirmAction = $state<'archive' | 'restore' | null>(null);
  let reasonInput = $state('');

  // Scrolled title tracking + Read scroll restoration
  let titleEl = $state<HTMLHeadingElement | null>(null);
  let titleScrolledOut = $state(false);
  let savedReadScrollY = 0;
  let prevSubTab: ReaderSubTab = 'read';

  // Unified on-demand file preview overlay + upload trigger / drag-drop
  let previewFile = $state<ContentFile | null>(null);
  let lastFocusedBeforePreview: HTMLElement | null = null;
  let triggerUploadNonce = $state(0);
  let pendingDroppedFile = $state<File | null>(null);
  let readerDragDepth = $state(0);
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

  const canEditItem = $derived(canEditDocument(item));
  const isDraftDirty = $derived(
    isEditing &&
      isDocumentDraftDirty(
        editOriginal,
        { title: draftTitle, body: draftBody, tags: draftTags },
        draftTagInput,
      ),
  );
  const isAutoSaveDirty = $derived(
    isEditing &&
      isDocumentDraftDirty(
        editOriginal,
        { title: draftTitle, body: draftBody, tags: draftTags },
        '',
      ),
  );

  function draftFingerprint(title: string, body: string, tags: readonly string[]): string {
    return `${title}\u0000${body}\u0000${tags.join('\u0001')}`;
  }

  function clearAutoSaveTimer() {
    if (autoSaveTimer !== null) {
      clearTimeout(autoSaveTimer);
      autoSaveTimer = null;
    }
  }

  function clearLocalDraftTimer() {
    if (localDraftTimer !== null) {
      clearTimeout(localDraftTimer);
      localDraftTimer = null;
    }
  }

  function fireBackgroundFlush(useKeepalive = false) {
    if (!item || !isEditing || reloadingConflict || editConflict || savingEdit) return;
    if (item.body_truncated) return;
    const effectiveTags = draftTagInput.trim()
      ? addTagsFromInput(draftTags, draftTagInput)
      : draftTags;
    const trimmedTitle = draftTitle.trim();
    if (!trimmedTitle) return;
    const payload = buildUpdatePayload(
      editOriginal,
      { title: trimmedTitle, body: draftBody, tags: effectiveTags },
      editBaseVersion,
      '',
      '',
    );
    if (!payload) return;

    const targetId = item.id;
    const url = `/api/content/documents/${encodeURIComponent(targetId)}`;
    if (useKeepalive && typeof fetch !== 'undefined') {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (csrfToken) headers['X-CSRF-Token'] = csrfToken;
      void fetch(url, {
        method: 'PATCH',
        credentials: 'same-origin',
        keepalive: true,
        headers,
        body: JSON.stringify(payload),
      })
        .then((res) => {
          if (res.ok) clearStoredLocalDraft(targetId);
        })
        .catch(() => {
          // Local sessionStorage draft stays intact for recovery.
        });
      return;
    }

    void request<ContentDocumentDetail>(url, { method: 'PATCH', body: payload })
      .then((updated) => {
        clearStoredLocalDraft(targetId);
        onDocumentSaved(updated, { refreshRelations: true, refreshOverview: true });
      })
      .catch(() => {
        // Keep sessionStorage draft intact so returning to the doc recovers edits.
      });
  }

  function exitEditMode() {
    editInitSeq++;
    clearAutoSaveTimer();
    clearLocalDraftTimer();
    autoSaveQueued = false;
    failedDraftKey = null;
    const hadSaves = editSessionDirtySaved;
    editSessionDirtySaved = false;
    isEditing = false;
    loadingFullBody = false;
    savingEdit = false;
    reloadingConflict = false;
    editError = null;
    editConflict = false;
    autoSaveStatus = 'idle';
    editSavedOnce = false;
    draftTagInput = '';
    if (hadSaves && item) {
      onDocumentSaved(item, { refreshRelations: true, refreshOverview: true });
    }
  }

  function enterEditModeWith(doc: ContentDocumentDetail) {
    clearAutoSaveTimer();
    clearLocalDraftTimer();
    autoSaveQueued = false;
    failedDraftKey = null;
    editSessionDirtySaved = false;
    editBaseVersion = doc.version;
    editOriginal = {
      title: doc.title,
      body: doc.body,
      tags: [...doc.tags],
    };
    const recovered = readStoredLocalDraft(doc.id, doc.version);
    const hasRecoveredChanges =
      recovered !== null && isDocumentDraftDirty(editOriginal, recovered, '');
    draftTitle = hasRecoveredChanges ? recovered.title : doc.title;
    draftBody = hasRecoveredChanges ? recovered.body : doc.body;
    draftTags = hasRecoveredChanges ? [...recovered.tags] : [...doc.tags];
    if (!hasRecoveredChanges) {
      clearStoredLocalDraft(doc.id);
    }
    draftTagInput = '';
    editError = null;
    editConflict = false;
    autoSaveStatus = hasRecoveredChanges ? 'pending' : 'idle';
    editSavedOnce = false;
    isEditing = true;
    if (hasRecoveredChanges) {
      onFlash('ok', 'Restored unsaved local draft.');
    }
    void tick().then(() => {
      editBodyEl?.focus({ preventScroll: true });
    });
  }

  async function startEditing() {
    if (!item || !canEditDocument(item) || isEditing || loadingFullBody) return;
    if (subTab !== 'read') {
      onSubTabChange('read');
      await tick();
    }
    if (!item.body_truncated) {
      enterEditModeWith(item);
      return;
    }

    const targetId = item.id;
    const seq = ++editInitSeq;
    loadingFullBody = true;
    editError = null;
    editConflict = false;
    try {
      const full = await fetchFullDocumentDetail(item, (path) =>
        request<ContentDocumentDetail>(path),
      );
      if (seq !== editInitSeq || item?.id !== targetId) return;
      if (full.body_truncated) {
        throw new Error('Full document body could not be verified before editing.');
      }
      onDocumentFullBodyLoaded?.(full);
      if (!canEditDocument(full)) {
        onFlash('err', 'This document can no longer be edited.');
        return;
      }
      enterEditModeWith(full);
    } catch (err) {
      if (seq !== editInitSeq) return;
      onFlash(
        'err',
        errorMessage(err, 'Failed to load full document content before editing.'),
      );
    } finally {
      if (seq === editInitSeq) {
        loadingFullBody = false;
      }
    }
  }

  async function finishEditing(onDone?: () => void) {
    if (!isEditing) {
      onDone?.();
      return;
    }
    if (reloadingConflict) return;
    commitPendingTags();
    if (editConflict) {
      onRequestConfirm({
        kind: 'custom',
        title: 'Leave edit mode with unresolved conflict?',
        body: 'Your local edits could not be saved because a newer version exists. Leaving edit mode will discard unsaved edits.',
        confirmLabel: 'Discard edits',
        danger: true,
        onConfirm: () => {
          if (item) clearStoredLocalDraft(item.id);
          exitEditMode();
          onDone?.();
        },
      });
      return;
    }
    if (!draftTitle.trim()) {
      autoSaveStatus = 'invalid';
      editError = 'Document title cannot be empty.';
      return;
    }
    const ok = await flushAutoSave({ commitTagInput: true, forceRetry: true });
    if (ok) {
      exitEditMode();
      onDone?.();
    }
  }

  function guardEditNavigation(proceed: () => void) {
    if (!isEditing) {
      proceed();
      return;
    }
    void finishEditing(proceed);
  }

  function commitPendingTags() {
    if (!draftTagInput.trim()) {
      draftTagInput = '';
      return;
    }
    draftTags = addTagsFromInput(draftTags, draftTagInput);
    draftTagInput = '';
  }

  function handleTagInputKeydown(event: KeyboardEvent) {
    if (event.key === 'Enter' || event.key === ',') {
      event.preventDefault();
      commitPendingTags();
    } else if (
      event.key === 'Backspace' &&
      draftTagInput === '' &&
      draftTags.length > 0
    ) {
      draftTags = draftTags.slice(0, -1);
    }
  }

  function handleRemoveDraftTag(tag: string) {
    draftTags = removeTag(draftTags, tag);
  }

  async function flushAutoSave(
    options: { commitTagInput?: boolean; forceRetry?: boolean } = {},
  ): Promise<boolean> {
    clearAutoSaveTimer();
    if (!item || !isEditing || reloadingConflict) return true;
    if (editConflict) return false;
    if (options.commitTagInput) {
      commitPendingTags();
    }
    if (options.forceRetry) {
      failedDraftKey = null;
    }

    if (savingEdit && inFlightSavePromise) {
      autoSaveQueued = true;
      const firstOk = await inFlightSavePromise;
      if (!firstOk || !isEditing) return firstOk;
      if (isAutoSaveDirty) {
        return flushAutoSave({ commitTagInput: false, forceRetry: options.forceRetry });
      }
      return true;
    }

    if (!draftTitle.trim()) {
      autoSaveStatus = 'invalid';
      editConflict = false;
      editError = 'Document title cannot be empty.';
      return false;
    }
    if (item.body_truncated) {
      autoSaveStatus = 'error';
      editConflict = false;
      editError = 'Cannot save while document body is truncated. Reload and try again.';
      return false;
    }

    const payload = buildUpdatePayload(
      editOriginal,
      { title: draftTitle, body: draftBody, tags: draftTags },
      editBaseVersion,
      '',
      '',
    );
    if (!payload) {
      clearStoredLocalDraft(item.id);
      autoSaveStatus = editSavedOnce ? 'saved' : 'idle';
      editError = null;
      return true;
    }

    const targetId = item.id;
    const attemptKey = draftFingerprint(draftTitle, draftBody, draftTags);
    const sentTagsSnapshot = draftTags.join('\u0000');
    const tagsChanged = !areTagsEqual(editOriginal.tags, draftTags);
    savingEdit = true;
    autoSaveQueued = false;
    autoSaveStatus = 'saving';
    editError = null;
    editConflict = false;

    const run = (async (): Promise<boolean> => {
      try {
        const updated = await request<ContentDocumentDetail>(
          `/api/content/documents/${encodeURIComponent(targetId)}`,
          { method: 'PATCH', body: payload },
        );
        if (item?.id !== targetId || !isEditing) {
          clearStoredLocalDraft(targetId);
          onDocumentSaved(updated, { refreshRelations: true, refreshOverview: true });
          return true;
        }
        editBaseVersion = updated.version;
        editOriginal = {
          title: updated.title,
          body: updated.body,
          tags: [...updated.tags],
        };
        if (draftTags.join('\u0000') === sentTagsSnapshot) {
          draftTags = [...updated.tags];
        }
        failedDraftKey = null;
        editSavedOnce = true;
        editSessionDirtySaved = true;
        onDocumentSaved(updated, {
          refreshRelations: false,
          refreshOverview: tagsChanged,
        });
        return true;
      } catch (err) {
        if (item?.id !== targetId || !isEditing) return false;
        failedDraftKey = attemptKey;
        autoSaveStatus = 'error';
        if (err instanceof ApiError && err.status === 409) {
          editConflict = true;
          editError = formatConflictMessage(err);
        } else {
          editConflict = false;
          editError = errorMessage(err, 'Failed to save changes.');
        }
        return false;
      } finally {
        savingEdit = false;
        inFlightSavePromise = null;
      }
    })();

    inFlightSavePromise = run;
    const ok = await run;

    if (ok && isEditing && item?.id === targetId) {
      const stillDirty = isDocumentDraftDirty(
        editOriginal,
        { title: draftTitle, body: draftBody, tags: draftTags },
        '',
      );
      if (stillDirty || autoSaveQueued) {
        autoSaveQueued = false;
        if (!draftTitle.trim()) {
          autoSaveStatus = 'invalid';
        } else {
          autoSaveStatus = 'pending';
          clearAutoSaveTimer();
          autoSaveTimer = setTimeout(() => {
            autoSaveTimer = null;
            void flushAutoSave();
          }, AUTOSAVE_DELAY_MS);
        }
      } else {
        clearStoredLocalDraft(targetId);
        autoSaveStatus = 'saved';
      }
    }

    return ok;
  }

  // Tier 1: instant local sessionStorage backup (~300ms) for crash/refresh safety.
  $effect(() => {
    const id = item?.id ?? '';
    if (!isEditing || !id || reloadingConflict) {
      clearLocalDraftTimer();
      return;
    }
    const titleVal = draftTitle;
    const bodyVal = draftBody;
    const tagsVal = draftTags;
    const versionVal = editBaseVersion;
    const dirty = isDocumentDraftDirty(
      editOriginal,
      { title: titleVal, body: bodyVal, tags: tagsVal },
      '',
    );
    clearLocalDraftTimer();
    if (!dirty) {
      clearStoredLocalDraft(id);
      return;
    }
    localDraftTimer = setTimeout(() => {
      localDraftTimer = null;
      writeStoredLocalDraft(id, versionVal, {
        title: titleVal,
        body: bodyVal,
        tags: tagsVal,
      });
    }, LOCAL_DRAFT_DEBOUNCE_MS);
  });

  // Tier 2: calm debounced server auto-save (5s idle, no retry loop on failure).
  $effect(() => {
    if (!isEditing || reloadingConflict || editConflict) {
      clearAutoSaveTimer();
      return;
    }
    const titleVal = draftTitle;
    const bodyVal = draftBody;
    const tagsVal = draftTags;
    const currentKey = draftFingerprint(titleVal, bodyVal, tagsVal);
    const dirty = isDocumentDraftDirty(
      editOriginal,
      { title: titleVal, body: bodyVal, tags: tagsVal },
      '',
    );
    if (!dirty) {
      clearAutoSaveTimer();
      failedDraftKey = null;
      if (!savingEdit) {
        autoSaveStatus = editSavedOnce ? 'saved' : 'idle';
        editError = null;
      }
      return;
    }
    if (!titleVal.trim()) {
      clearAutoSaveTimer();
      autoSaveStatus = 'invalid';
      return;
    }
    if (failedDraftKey === currentKey) {
      clearAutoSaveTimer();
      return;
    }
    if (failedDraftKey !== null) {
      failedDraftKey = null;
    }
    if (savingEdit) {
      autoSaveQueued = true;
      return;
    }
    editError = null;
    autoSaveStatus = 'pending';
    clearAutoSaveTimer();
    autoSaveTimer = setTimeout(() => {
      autoSaveTimer = null;
      void flushAutoSave();
    }, AUTOSAVE_DELAY_MS);
  });

  // Flush pending edits when tab becomes hidden or page unloads.
  $effect(() => {
    if (typeof document === 'undefined' || !isEditing) return;
    const onVisibilityChange = () => {
      if (document.visibilityState === 'hidden') {
        void flushAutoSave({ commitTagInput: false });
      }
    };
    const onPageHide = () => {
      fireBackgroundFlush(true);
    };
    document.addEventListener('visibilitychange', onVisibilityChange);
    window.addEventListener('pagehide', onPageHide);
    return () => {
      document.removeEventListener('visibilitychange', onVisibilityChange);
      window.removeEventListener('pagehide', onPageHide);
    };
  });

  async function handleReloadAfterConflict() {
    if (reloadingConflict) return;
    reloadingConflict = true;
    try {
      if (item) clearStoredLocalDraft(item.id);
      if (onReloadDocument) {
        await onReloadDocument();
      } else {
        onRetry();
      }
      exitEditMode();
      onFlash('ok', 'Reloaded latest document version.');
    } catch (err) {
      editError = errorMessage(err, 'Failed to reload latest document.');
    } finally {
      reloadingConflict = false;
    }
  }

  $effect(() => {
    if (editTriggerNonce > 0 && editTriggerNonce !== lastEditTriggerNonce) {
      lastEditTriggerNonce = editTriggerNonce;
      if (canEditItem && !isEditing && !loadingFullBody) {
        void startEditing();
      }
    }
  });

  $effect(() => {
    onEditModeChange?.(isEditing);
  });

  $effect(() => {
    if (typeof window === 'undefined' || (!isDraftDirty && !savingEdit)) return;
    const onBeforeUnload = (event: BeforeUnloadEvent) => {
      event.preventDefault();
      event.returnValue = '';
    };
    window.addEventListener('beforeunload', onBeforeUnload);
    return () => window.removeEventListener('beforeunload', onBeforeUnload);
  });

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
    onCopyMenuChange?.(false);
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
      fireBackgroundFlush(false);
      clearAutoSaveTimer();
      clearLocalDraftTimer();
      clearRevealedSecret();
      if (copyLinkTimer !== null) clearTimeout(copyLinkTimer);
      if (copyBodyTimer !== null) clearTimeout(copyBodyTimer);
    };
  });

  // Never allow a historical secret version revealed in SecretPanel to appear as current on Read.
  $effect(() => {
    if (subTab === 'read' && revealedSecret?.is_historical) {
      clearRevealedSecret();
    }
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
        `/api/content/documents/${encodeURIComponent(targetId)}/secret/reveal`,
        { method: 'POST', body },
      );
      if (seq !== secretRevealSeq || item?.id !== targetId) return null;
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
      relationsError = errorMessage(err, 'Failed to load item relations.');
    } finally {
      if (seq === relationsFetchSeq) relationsLoading = false;
    }
  }

  function openPreviewModal(file: ContentFile) {
    if (typeof document !== 'undefined' && document.activeElement instanceof HTMLElement) {
      lastFocusedBeforePreview = document.activeElement;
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
    const id = item?.id ?? '';
    const archKey = `${id}:${item?.archived_at ?? ''}`;
    if (archKey !== lastItemArchivedState) {
      lastItemArchivedState = archKey;
      confirmAction = null;
      reasonInput = '';
    }
    if (id && id !== lastItemId) {
      if (lastItemId && isEditing) {
        fireBackgroundFlush(false);
      }
      lastItemId = id;
      exitEditMode();
      clearRevealedSecret();
      closePreviewModal();
      overlayInspectorOpen = false;
      collapsedSections = new Set();
      activeHeadingId = null;
      titleScrolledOut = false;
      savedReadScrollY = 0;
      void loadRelations(id);
      window.scrollTo({ top: 0 });
    } else if (!id && lastItemId) {
      if (isEditing) {
        fireBackgroundFlush(false);
      }
      lastItemId = '';
      exitEditMode();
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
      item?.id
    ) {
      lastRelationsReloadNonce = relationsReloadNonce;
      void loadRelations(item.id);
    }
  });

  const canRevealSecret = $derived(
    item ? (item.can_reveal_secret ?? item.has_secret) : false,
  );
  let grants = $state<Approval[]>([]);
  let grantError = $state(false);
  const shared = $derived(accessGroups(grants, 'fields'));

  const sharedFields = $derived(shared.filter(group => !group.first.file_id));

  // Refresh document badges without reading the vault or loading other documents.
  $effect(() => {
    const id = item?.id;
    const protectedFile = item?.files.some(f => f.is_secret);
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
    item
      ? (item.can_manage_secret ??
          (item.archived_at === null &&
            (item.my_access === 'owner' || item.my_access === 'write')))
      : false,
  );
  const showSecretView = $derived(
    item ? !!item.secret_version || canManageSecret : false,
  );

  $effect(() => {
    if (item && subTab === 'secret' && !showSecretView) {
      onSubTabChange('read');
    }
  });

  const canUploadItem = $derived(
    item
      ? !item.archived_at &&
          (item.my_access === 'owner' || item.my_access === 'write')
      : false,
  );
  const showUploadAction = $derived(
    canShowAttachmentUploader(canUploadItem, canAccessVault, uploadCapabilities),
  );

  const currentRelations = $derived(
    relationsData && item && relationsData.document_id === item.id
      ? relationsData
      : null,
  );

  const inspectorLinks = $derived.by(() => {
    if (!currentRelations) return [];
    const items: Array<{ id: string; title: string; subtitle: string }> = [];
    const seen = new Set<string>();
    for (const link of currentRelations.links ?? []) {
      if (seen.has(link.document.id)) continue;
      seen.add(link.document.id);
      items.push({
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
      items.push({
        id: rel.id,
        title: rel.title,
        subtitle: `${kindLabel} \u00B7 ${rel.space}`,
      });
    }
    return items;
  });

  const accessSummary = $derived.by(() => {
    if (!item) return { label: 'Private', initials: [] as string[] };
    const ms = item.members ?? [];
    const cs = item.circles ?? [];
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
    item
      ? extractEmailEnvelope(item.body, item.external_key)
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
    item ? parseMarkdown(renderBodyText) : { blocks: [], headings: [] },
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

  const exp = $derived(item ? formatExpirationCue(item.days_left) : null);
  const startLabel = $derived(item ? formatShortDate(item.starts_on) : null);
  const endLabel = $derived(item ? formatShortDate(item.ends_on) : null);
  const matchedSource = $derived(item ? resolveDocumentSource(item, sources) : null);
  const fromEmail = $derived(item ? isEmailDocument(item) : false);
  const sourcePrefix = $derived(item ? extractSourcePrefix(item.external_key) : null);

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
      const el = document.getElementById(id);
      if (el) observer.observe(el);
    }

    return () => observer.disconnect();
  });

  function handleWindowKeydown(event: KeyboardEvent) {
    if (event.defaultPrevented) return;
    if (
      isEditing &&
      (event.metaKey || event.ctrlKey) &&
      !event.altKey &&
      event.key.toLowerCase() === 's'
    ) {
      event.preventDefault();
      event.stopPropagation();
      void flushAutoSave({ commitTagInput: true, forceRetry: true });
      return;
    }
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
      return;
    }
    if (isEditing) {
      event.preventDefault();
      event.stopPropagation();
      void finishEditing();
    }
  }

  function handleInternalLinkClick(event: MouseEvent, href: string) {
    if (
      event.defaultPrevented ||
      event.button !== 0 ||
      event.metaKey ||
      event.ctrlKey ||
      event.shiftKey ||
      event.altKey
    ) {
      return;
    }
    event.preventDefault();
    guardEditNavigation(() => onNavigatePermalink(href));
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
    const el = document.getElementById(id);
    el?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function navigateSubTab(tab: ReaderSubTab) {
    if (tab !== 'read' && isEditing) {
      guardEditNavigation(() => {
        if (!inspectorDocked) overlayInspectorOpen = false;
        onSubTabChange(tab);
      });
      return;
    }
    if (!inspectorDocked) overlayInspectorOpen = false;
    onSubTabChange(tab);
  }

  function hasReaderDraggedFiles(event: DragEvent): boolean {
    const dt = event.dataTransfer;
    if (!dt) return false;
    return Array.from(dt.types ?? []).includes('Files');
  }

  function handleReaderDragEnter(event: DragEvent) {
    if (!showUploadAction || subTab !== 'read' || !hasReaderDraggedFiles(event)) return;
    event.preventDefault();
    readerDragDepth += 1;
  }

  function handleReaderDragOver(event: DragEvent) {
    if (!showUploadAction || subTab !== 'read' || !hasReaderDraggedFiles(event)) return;
    event.preventDefault();
    if (event.dataTransfer) event.dataTransfer.dropEffect = 'copy';
  }

  function handleReaderDragLeave(event: DragEvent) {
    if (subTab !== 'read' || !hasReaderDraggedFiles(event)) return;
    event.preventDefault();
    readerDragDepth = Math.max(0, readerDragDepth - 1);
  }

  async function handleReaderDrop(event: DragEvent) {
    if (!showUploadAction || subTab !== 'read' || !hasReaderDraggedFiles(event)) return;
    event.preventDefault();
    readerDragDepth = 0;
    const dropped = event.dataTransfer?.files?.[0] ?? null;
    if (!dropped) return;
    if (isEditing) {
      await finishEditing();
      if (isEditing) return;
    }
    pendingDroppedFile = dropped;
    if (!inspectorDocked) overlayInspectorOpen = false;
    onSubTabChange('files');
  }

  async function openFilesAndUpload() {
    if (isEditing) {
      await finishEditing();
      if (isEditing) return;
    }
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
      const a = document.createElement('a');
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

  async function handleCopyLink() {
    const ok = await onCopyLink();
    if (!ok) return;
    if (copyLinkTimer !== null) clearTimeout(copyLinkTimer);
    copiedLinkFeedback = true;
    copyLinkTimer = setTimeout(() => {
      copiedLinkFeedback = false;
      copyLinkTimer = null;
    }, 1500);
  }

  async function handleCopyBody() {
    if (!item) return;
    const ok = await copyValue(item.body);
    if (!ok) {
      onCopyError();
      return;
    }
    if (copyBodyTimer !== null) clearTimeout(copyBodyTimer);
    copiedBodyFeedback = true;
    copyBodyTimer = setTimeout(() => {
      copiedBodyFeedback = false;
      copyBodyTimer = null;
    }, 1500);
  }

  function restoreVersion(file: ContentFile, older: ContentFile) {
    const id = item?.id;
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
    const id = item?.id;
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
    if (!item || !confirmAction || mutatingDocument) return;
    const trimmedReason = reasonInput.trim() || undefined;
    const ok =
      confirmAction === 'archive'
        ? await onArchiveDocument(item, trimmedReason)
        : await onRestoreDocument(item, trimmedReason);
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

        {#if item && subTab === 'read' && titleScrolledOut && !isEditing}
          <span class="topbar-crumb-title reader-scrolled-title" title={item.title}>
            {item.title}
          </span>
        {:else if !item}
          <button type="button" class="toolbar-btn" onclick={onBack}>
            <Icon name="arrow-left" size="sm" />
            <span>Documents</span>
          </button>
        {/if}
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
        {#if item}
          <div class="topbar-view-group" role="group" aria-label="Document sections">
            {#if item.files.length > 0 || showUploadAction}
              <button
                type="button"
                class="topbar-view-btn tabular {subTab === 'files' ? 'topbar-view-btn-active' : ''}"
                aria-label={subTab === 'files' ? 'Back to document' : 'Attached files'}
                aria-pressed={subTab === 'files'}
                title={subTab === 'files'
                  ? 'Back to document'
                  : item.files.length > 0
                    ? `Attached files (${item.files.length})`
                    : 'Attach files'}
                onclick={() => navigateSubTab(subTab === 'files' ? 'read' : 'files')}
              >
                <Icon name="paperclip" size="sm" />
                {#if item.files.length > 0}
                  <span>{item.files.length}</span>
                {/if}
              </button>
            {/if}

            {#if showSecretView}
              <button
                type="button"
                class="topbar-view-btn {subTab === 'secret' ? 'topbar-view-btn-active' : ''}"
                aria-label={subTab === 'secret' ? 'Back to document' : 'Vault secret'}
                aria-pressed={subTab === 'secret'}
                title={subTab === 'secret'
                  ? 'Back to document'
                  : item.secret_version
                    ? `Vault secret (v${item.secret_version})`
                    : 'Add vault secret'}
                onclick={() => navigateSubTab(subTab === 'secret' ? 'read' : 'secret')}
              >
                <Icon name="lock" size="sm" />
              </button>
            {/if}

            <button
              type="button"
              class="topbar-view-btn tabular {subTab === 'history' ? 'topbar-view-btn-active' : ''}"
              aria-label={subTab === 'history' ? 'Back to document' : `Version history (v${item.version})`}
              aria-pressed={subTab === 'history'}
              title={subTab === 'history' ? 'Back to document' : `Version history (v${item.version})`}
              onclick={() => navigateSubTab(subTab === 'history' ? 'read' : 'history')}
            >
              <Icon name="history" size="sm" />
              <span>v{item.version}</span>
            </button>

            <button
              type="button"
              class="topbar-view-btn tabular {subTab === 'relations' ? 'topbar-view-btn-active' : ''}"
              aria-label={subTab === 'relations' ? 'Back to document' : 'Links'}
              aria-pressed={subTab === 'relations'}
              title={subTab === 'relations'
                ? 'Back to document'
                : inspectorLinks.length > 0
                  ? `Links (${inspectorLinks.length})`
                  : 'Links'}
              onclick={() => navigateSubTab(subTab === 'relations' ? 'read' : 'relations')}
            >
              <Icon name="link" size="sm" />
              {#if inspectorLinks.length > 0}
                <span>{inspectorLinks.length}</span>
              {/if}
            </button>

            <button
              type="button"
              class="topbar-view-btn {subTab === 'access' ? 'topbar-view-btn-active' : ''}"
              aria-label={subTab === 'access' ? 'Back to document' : 'Access and sharing'}
              aria-pressed={subTab === 'access'}
              title={subTab === 'access' ? 'Back to document' : `Access (${accessSummary.label})`}
              onclick={() => navigateSubTab(subTab === 'access' ? 'read' : 'access')}
            >
              <Icon name="users" size="sm" />
            </button>
          </div>

          <button
            type="button"
            class="rail-icon-btn {copiedLinkFeedback ? 'rail-icon-btn-active' : ''}"
            aria-label={copiedLinkFeedback ? 'Link copied' : 'Copy link'}
            title={copiedLinkFeedback ? 'Link copied' : 'Copy link'}
            onclick={() => void handleCopyLink()}
          >
            <Icon name={copiedLinkFeedback ? 'check' : 'share'} size="sm" />
          </button>

          {#if item.my_access === 'owner'}
            {#if item.archived_at}
              <button
                type="button"
                class="rail-icon-btn {confirmAction === 'restore' ? 'rail-icon-btn-active' : ''}"
                aria-label="Restore document"
                aria-pressed={confirmAction === 'restore'}
                title="Restore document"
                onclick={() => toggleConfirmAction('restore')}
              >
                <Icon name="refresh" size="sm" />
              </button>
            {:else}
              <button
                type="button"
                class="rail-icon-btn {confirmAction === 'archive' ? 'rail-icon-btn-active' : ''}"
                aria-label="Archive document"
                aria-pressed={confirmAction === 'archive'}
                title="Archive document"
                onclick={() => toggleConfirmAction('archive')}
              >
                <Icon name="archive" size="sm" />
              </button>
            {/if}
          {/if}
        {/if}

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
      </div>
    </div>
  </div>

  {#if item}
    <nav class="reader-mobile-tabs" aria-label="Document sections">
      <button
        type="button"
        class="reader-mobile-tab {subTab === 'read' ? 'reader-mobile-tab-active' : ''}"
        aria-current={subTab === 'read' ? 'page' : undefined}
        onclick={() => navigateSubTab('read')}
      >
        <span>Document</span>
      </button>

      {#if item.files.length > 0 || showUploadAction}
        <button
          type="button"
          class="reader-mobile-tab tabular {subTab === 'files' ? 'reader-mobile-tab-active' : ''}"
          aria-current={subTab === 'files' ? 'page' : undefined}
          onclick={() => navigateSubTab('files')}
        >
          <Icon name="paperclip" size="sm" />
          <span>Files</span>
          {#if item.files.length > 0}
            <span class="reader-mobile-tab-count">{item.files.length}</span>
          {/if}
        </button>
      {/if}

      {#if showSecretView}
        <button
          type="button"
          class="reader-mobile-tab {subTab === 'secret' ? 'reader-mobile-tab-active' : ''}"
          aria-current={subTab === 'secret' ? 'page' : undefined}
          onclick={() => navigateSubTab('secret')}
        >
          <Icon name="lock" size="sm" />
          <span>Secret</span>
        </button>
      {/if}

      <button
        type="button"
        class="reader-mobile-tab tabular {subTab === 'history' ? 'reader-mobile-tab-active' : ''}"
        aria-current={subTab === 'history' ? 'page' : undefined}
        onclick={() => navigateSubTab('history')}
      >
        <Icon name="history" size="sm" />
        <span>v{item.version}</span>
      </button>

      <button
        type="button"
        class="reader-mobile-tab tabular {subTab === 'relations' ? 'reader-mobile-tab-active' : ''}"
        aria-current={subTab === 'relations' ? 'page' : undefined}
        onclick={() => navigateSubTab('relations')}
      >
        <Icon name="link" size="sm" />
        <span>Links</span>
        {#if inspectorLinks.length > 0}
          <span class="reader-mobile-tab-count">{inspectorLinks.length}</span>
        {/if}
      </button>

      <button
        type="button"
        class="reader-mobile-tab {subTab === 'access' ? 'reader-mobile-tab-active' : ''}"
        aria-current={subTab === 'access' ? 'page' : undefined}
        onclick={() => navigateSubTab('access')}
      >
        <Icon name="users" size="sm" />
        <span>Access</span>
      </button>
    </nav>
  {/if}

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

  <div
    class="reader-split"
    role="region"
    aria-label="Document workspace"
    ondragenter={handleReaderDragEnter}
    ondragover={handleReaderDragOver}
    ondragleave={handleReaderDragLeave}
    ondrop={handleReaderDrop}
  >
    {#if item && subTab === 'history'}
      <ContentHistory
        documentId={item.id}
        currentVersion={item.version}
        mode={historyMode}
        selectedVersion={historyVersion}
        compareFrom={historyCompareFrom}
        {inspectorDocked}
        revisionsOpen={inspectorOpen}
        onCloseRevisions={() => (overlayInspectorOpen = false)}
        onBackToDocument={() => navigateSubTab('read')}
        {request}
        onStateChange={onHistoryStateChange}
        {onNavigatePermalink}
        {onCopyError}
      />
    {:else}
    <div class="reader-canvas {switching ? 'reader-paper-switching' : ''}">
      {#if loading && !item}
        <div class="reader-measure">
          <div class="reader-doc-sheet reader-doc-sheet-loading" role="status">
            {#if switching}
              <span class="hint">Loading document...</span>
            {/if}
          </div>
        </div>
      {:else if error && !item}
        <div class="reader-measure">
          <div class="reader-doc-sheet">
            <div class="flash flash-err reader-inline-flash" role="alert">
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
        </div>
      {:else if item}
        <div
          class="{subTab === 'read' ? 'reader-measure' : 'reader-subview-measure'} {subTab === 'read' && isEditing ? 'reader-measure-editing' : ''}"
        >
          {#if readerDragDepth > 0 && subTab === 'read' && showUploadAction}
            <div class="reader-drop-banner" role="status">
              <Icon name="upload" size="sm" />
              <span>Drop file to attach to "{item.title}"</span>
            </div>
          {/if}
          {#if error}
            <div class="flash flash-err reader-inline-flash" role="alert">
              <span class="flash-content">
                <span class="flash-icon"><Icon name="alert" size="sm" /></span>
                <span>{error}</span>
              </span>
            </div>
          {/if}

          {#if item.archived_at}
            <div class="reader-archived-banner" role="status">
              <span class="reader-archived-copy">
                <Icon name="archive" size="sm" />
                <span>This document is archived.</span>
              </span>
              {#if item.my_access === 'owner'}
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
            {@const spaceIsCircle = circles.some((c) => c.name === item.space)}
            <div class="reader-doc-sheet">
              <div class="reader-doc-action-bar">
                <div class="reader-doc-crumb-group">
                  {#if prevCrumb}
                    <button
                      type="button"
                      class="toolbar-btn traversal-back-btn"
                      onclick={() => guardEditNavigation(onPopTraversal)}
                      title="Back to {prevCrumb.title}"
                    >
                      <Icon name="arrow-left" size="sm" />
                      <span class="traversal-back-label">Back to {prevCrumb.title}</span>
                    </button>
                  {:else}
                    <nav class="topbar-breadcrumbs" aria-label="Document location">
                      <button
                        type="button"
                        class="topbar-crumb-btn"
                        onclick={() => guardEditNavigation(onBack)}
                        title="Back to Documents"
                      >
                        Documents
                      </button>
                      <span class="topbar-crumb-sep" aria-hidden="true">/</span>
                      <button
                        type="button"
                        class="topbar-crumb-btn topbar-crumb-space"
                        onclick={() => guardEditNavigation(() => onSelectSpace(item.space))}
                        title={spaceIsCircle ? `Circle: ${item.space}` : `Personal space: ${item.space}`}
                      >
                        <Icon name={spaceIsCircle ? 'users' : 'user'} size="sm" />
                        <span>{item.space}</span>
                      </button>
                    </nav>
                  {/if}

                  {#if isEditing}
                    {#if autoSaveStatus === 'saving'}
                      <span class="reader-autosave-status" role="status">Saving...</span>
                    {:else if autoSaveStatus === 'pending'}
                      <span class="reader-autosave-status" role="status">Auto-saving...</span>
                    {:else if autoSaveStatus === 'saved'}
                      <span class="reader-autosave-status reader-autosave-saved" role="status">
                        <Icon name="check" size="sm" />
                        <span>Saved</span>
                      </span>
                    {:else if autoSaveStatus === 'invalid'}
                      <span class="reader-autosave-status reader-autosave-warn" role="status">
                        Title required
                      </span>
                    {:else if autoSaveStatus === 'error'}
                      <span class="reader-autosave-status reader-autosave-error" role="status">
                        Not saved
                      </span>
                    {/if}
                  {:else if switching}
                    <span class="reader-switching-cue" role="status">Updating...</span>
                  {/if}
                </div>

                {#if canEditItem || (!isEditing && renderBodyText.trim().length > 0)}
                  <div class="reader-doc-controls">
                    {#if !isEditing && renderBodyText.trim().length > 0}
                      <button
                        type="button"
                        class="reader-copy-body-btn {copiedBodyFeedback ? 'reader-copy-body-btn-done' : ''}"
                        aria-label={copiedBodyFeedback ? 'Body copied' : 'Copy document body'}
                        title={copiedBodyFeedback ? 'Copied' : 'Copy body'}
                        onclick={() => void handleCopyBody()}
                      >
                        <Icon name={copiedBodyFeedback ? 'check' : 'copy'} size="sm" />
                        <span>{copiedBodyFeedback ? 'Copied' : 'Copy'}</span>
                      </button>
                    {/if}
                    {#if canEditItem}
                      {#if isEditing}
                        <button
                          type="button"
                          class="reader-mode-toggle reader-mode-toggle-editing"
                          disabled={reloadingConflict}
                          title="Finish editing (Esc)"
                          onclick={() => void finishEditing()}
                        >
                          <Icon name="check" size="sm" />
                          <span>Done</span>
                        </button>
                      {:else}
                        <button
                          type="button"
                          class="reader-mode-toggle"
                          disabled={loadingFullBody || reloadingConflict}
                          title="Edit document (e)"
                          onclick={() => void startEditing()}
                        >
                          <Icon name="edit" size="sm" />
                          <span>{loadingFullBody ? 'Loading...' : 'Edit'}</span>
                        </button>
                      {/if}
                    {/if}
                  </div>
                {/if}
              </div>

              {#if isEditing}
                {#if editError}
                  <div class="flash flash-err reader-edit-alert" role="alert">
                    <span class="flash-content">
                      <span class="flash-icon"><Icon name="alert" size="sm" /></span>
                      <span>{editError}</span>
                    </span>
                    <div class="reader-confirm-error-actions">
                      {#if editConflict}
                        <button
                          type="button"
                          class="btn btn-sm"
                          disabled={reloadingConflict}
                          onclick={() => void handleReloadAfterConflict()}
                        >
                          {reloadingConflict ? 'Reloading...' : 'Reload latest'}
                        </button>
                      {:else if draftTitle.trim()}
                        <button
                          type="button"
                          class="btn btn-sm"
                          disabled={savingEdit}
                          onclick={() =>
                            void flushAutoSave({ commitTagInput: true, forceRetry: true })}
                        >
                          Retry
                        </button>
                      {/if}
                      <button
                        type="button"
                        class="icon-btn"
                        aria-label="Dismiss edit error"
                        onclick={() => {
                          editError = null;
                          editConflict = false;
                        }}
                      >
                        <Icon name="close" size="sm" />
                      </button>
                    </div>
                  </div>
                {/if}

                <header class="reader-doc-header reader-edit-header">
                  <input
                    type="text"
                    class="reader-edit-title-input"
                    bind:value={draftTitle}
                    maxlength={MAX_TITLE_CHARS}
                    placeholder="Document title"
                    aria-label="Document title"
                    disabled={reloadingConflict}
                  />

                  <div class="reader-edit-tags-row" aria-label="Document tags">
                    {#each draftTags as tag (tag)}
                      <span class="reader-edit-tag-chip">
                        <span>#{tag}</span>
                        <button
                          type="button"
                          class="reader-edit-tag-remove"
                          aria-label="Remove tag {tag}"
                          disabled={reloadingConflict}
                          onclick={() => handleRemoveDraftTag(tag)}
                        >
                          <Icon name="close" size="sm" />
                        </button>
                      </span>
                    {/each}
                    <input
                      type="text"
                      class="reader-edit-tag-input"
                      bind:value={draftTagInput}
                      maxlength={MAX_TAG_CHARS}
                      placeholder="+ Add tag"
                      aria-label="Add tag"
                      disabled={reloadingConflict}
                      onkeydown={handleTagInputKeydown}
                      onblur={commitPendingTags}
                    />
                  </div>
                </header>

                <div class="reader-edit-autogrow" data-replicated-value={`${draftBody}\n`}>
                  <textarea
                    bind:this={editBodyEl}
                    class="reader-edit-textarea"
                    bind:value={draftBody}
                    placeholder="Write Markdown content..."
                    aria-label="Document Markdown body"
                    disabled={reloadingConflict}
                  ></textarea>
                </div>
              {:else}
                <header class="reader-doc-header">
                  <div class="reader-title-row">
                    <h1 bind:this={titleEl}>{item.title}</h1>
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

                {#if item.secret_version}
                  {#if revealedSecret && revealedSecret.document_id === item.id && !revealedSecret.is_historical}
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
                          {#if item.secret_version}
                            <span class="vault-v2-ver tabular">v{item.secret_version}</span>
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
              {/if}
            </div>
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

            <div class="reader-doc-sheet">
              {#if subTab === 'files'}
                <AttachmentPreviews
                  documentId={item.id}
                  files={item.files}
                  {sharedAccess}
                  {request}
                  onRestore={restoreVersion}
                  onProtect={item.my_access === 'owner' && !item.archived_at ? changeProtection : undefined}
                  onPreviewFile={openPreviewModal}
                  {onCopyError}
                  canUpload={canUploadItem}
                  {canAccessVault}
                  {csrfToken}
                  {uploadCapabilities}
                  {onFileUploaded}
                  {onFlash}
                  onUploadBusyChange={(busy, label) => {
                    uploadBusyLabel = busy ? label : null;
                  }}
                  {triggerUploadNonce}
                  droppedFile={pendingDroppedFile}
                  onDroppedFileConsumed={() => (pendingDroppedFile = null)}
                />
              {:else if subTab === 'secret' && showSecretView}
                <SecretPanel
                  {sharedAccess}
                  document={item}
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
              {:else if subTab === 'access'}
                <AccessPanel
                  document={item}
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
                  documentId={item.id}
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
          {/if}
        </div>
      {/if}
    </div>

    {#if inspectorDocked && desktopInspectorOpen}
      <aside class="reader-inspector" aria-label="Document details">
        {#if item}
          {@render inspectorBody(item)}
        {/if}
      </aside>
    {:else if item && inspectorOpen}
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
          {@render inspectorBody(item)}
        </aside>
      </div>
    {/if}
    {/if}
  </div>
</div>

<FilePreviewModal
  file={previewFile}
  files={item?.files ?? []}
  {request}
  onSelectFile={(next) => (previewFile = next)}
  onClose={closePreviewModal}
  {onCopyError}
/>

{#snippet inspectorBody(doc: ContentDocumentDetail)}
  <div class="inspector-scroll">
    {#if subTab === 'read' && parsed.headings.length >= 2}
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
                    {#if file.is_secret}Secret{' \u00B7 '}{/if}{middleTruncateFilename(file.filename, 26)}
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
              onclick={() => guardEditNavigation(() => onSelectSpace(doc.space))}
              title="Filter items to {doc.space}"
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
                  onclick={() =>
                    guardEditNavigation(() =>
                      onFilterSourcePrefix(sourcePrefix, matchedSource.name),
                    )}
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
            <span class="insp-prop-key">Item key</span>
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
              onclick={() => guardEditNavigation(() => onSelectTag(tag))}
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
      {#if doc.secret_version}
        {@render sharedAccess()}
      {/if}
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
              onclick={() => guardEditNavigation(() => onOpenRelated(link.id))}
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
      {@const href = accessHref('fields', grant.id)}
      <a class="shared" {href} onclick={(e) => handleInternalLinkClick(e, href)}>{grant.related.length === 1 ? 'Your agent: ' + agentLabel(grant.first) : grant.related.length + ' of your agents'}</a>
    {:else if grantError}
      <a class="shared" href="/?tab=secrets" onclick={(e) => handleInternalLinkClick(e, '/?tab=secrets')}>Check sharing</a>
    {/if}
  {:else}
    {#if grantError}
      <p class="shared-fields-status" role="status">Could not refresh sharing. <a href="/?tab=secrets" onclick={(e) => handleInternalLinkClick(e, '/?tab=secrets')}>Review secret access</a></p>
    {/if}
    {#if sharedFields.length}
      <div class="shared-fields">
        <span>Your agents with access</span>
        {#each sharedFields as field (field.id)}
          {@const href = accessHref('fields', field.id)}
          <a class="shared" {href} onclick={(e) => handleInternalLinkClick(e, href)}><bdi>{fieldLabel(field.first.key)}</bdi> &middot; {field.related.length === 1 ? agentLabel(field.first) : field.related.length + ' agents'}</a>
        {/each}
      </div>
    {/if}
  {/if}
{/snippet}

<style>
  .shared-fields { display: flex; align-items: center; flex-wrap: wrap; gap: 0.45rem; font-size: 0.78rem; color: var(--muted); margin-top: 2px; }
  .shared-fields-status { margin: 2px 0 0; font-size: 0.78rem; color: var(--muted); }
  .shared { color: var(--fg); font-size: 0.76rem; border: 1px solid var(--border); border-radius: var(--radius-sm); padding: 0.1rem 0.4rem; overflow-wrap: anywhere; text-decoration: none; }
  .shared:hover { border-color: var(--border-strong); background: var(--rail-hover); }
  .vault-v2-key { display: flex; flex-wrap: wrap; align-items: center; gap: 0.4rem; white-space: normal; overflow-wrap: anywhere; }
</style>
