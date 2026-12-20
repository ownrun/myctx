<script lang="ts">
  import Icon from '../Icon.svelte';
  import DropdownMenu, { type DropdownOption } from './DropdownMenu.svelte';
  import MarkdownBody from './MarkdownBody.svelte';
  import { computeLineDiff, computeMetadataDiff } from '../lib/diff';
  import {
    errorMessage,
    formatCharCount,
    formatRelativePast,
    type ContentVersionDetail,
    type ContentVersionsResponse,
    type HistoryViewMode,
  } from '../types';

  interface Props {
    documentId: string;
    currentVersion: number;
    mode: HistoryViewMode;
    selectedVersion: number | null;
    compareFrom: number | null;
    inspectorDocked?: boolean;
    revisionsOpen?: boolean;
    onCloseRevisions?: () => void;
    onBackToDocument?: () => void;
    request: <T>(path: string) => Promise<T>;
    onStateChange: (
      next: {
        mode: HistoryViewMode;
        version: number | null;
        compareFrom: number | null;
      },
      syncMode?: 'push' | 'replace',
    ) => void;
    onNavigatePermalink?: (href: string) => void;
    onCopyError: () => void;
  }

  let {
    documentId,
    currentVersion,
    mode,
    selectedVersion,
    compareFrom,
    inspectorDocked = true,
    revisionsOpen = true,
    onCloseRevisions,
    onBackToDocument,
    request,
    onStateChange,
    onNavigatePermalink,
    onCopyError,
  }: Props = $props();

  let listLoading = $state(true);
  let listError = $state<string | null>(null);
  let versionsData = $state<ContentVersionsResponse | null>(null);

  let snapshotCache = $state<Record<number, ContentVersionDetail>>({});
  let detailLoading = $state(false);
  let detailError = $state<string | null>(null);
  let loadingMoreSnapshot = $state(false);
  let expandedCollapseIds = $state<Set<number>>(new Set());

  let loadedKey = '';
  let listSeq = 0;
  let detailSeq = 0;

  async function loadVersionsList(targetId: string) {
    const seq = ++listSeq;
    listLoading = true;
    listError = null;
    versionsData = null;
    snapshotCache = {};
    detailError = null;
    expandedCollapseIds = new Set();

    try {
      const res = await request<ContentVersionsResponse>(
        `/api/content/documents/${encodeURIComponent(targetId)}/versions`,
      );
      if (seq !== listSeq) return;
      versionsData = res;
      const sorted = [...res.versions].sort((a, b) => b.version - a.version);
      const validSet = new Set(sorted.map((v) => v.version));

      const latest = sorted[0];
      const second = sorted[1];
      let initialNeeded: number[] = [];
      if (latest && second) {
        const nextTo =
          selectedVersion !== null && validSet.has(selectedVersion)
            ? selectedVersion
            : latest.version;
        const toIdx = sorted.findIndex((v) => v.version === nextTo);
        const defaultPrev = sorted[toIdx + 1]?.version ?? second.version;
        const nextFrom =
          compareFrom !== null && validSet.has(compareFrom)
            ? compareFrom
            : defaultPrev;
        if (nextTo !== selectedVersion || nextFrom !== compareFrom) {
          onStateChange(
            { mode, version: nextTo, compareFrom: nextFrom },
            'replace',
          );
        }
        initialNeeded =
          mode === 'compare' && nextFrom !== nextTo
            ? [nextFrom, nextTo]
            : [nextTo];
      } else if (latest) {
        const onlyVer = latest.version;
        if (mode !== 'snapshot' || selectedVersion !== onlyVer || compareFrom !== null) {
          onStateChange(
            { mode: 'snapshot', version: onlyVer, compareFrom: null },
            'replace',
          );
        }
        initialNeeded = [onlyVer];
      } else {
        if (mode !== 'snapshot' || selectedVersion !== null || compareFrom !== null) {
          onStateChange(
            { mode: 'snapshot', version: null, compareFrom: null },
            'replace',
          );
        }
      }
      if (initialNeeded.length > 0) {
        await ensureVersionsLoaded(targetId, initialNeeded);
      }
    } catch (err) {
      if (seq !== listSeq) return;
      listError = errorMessage(err, 'Failed to load version history.');
    } finally {
      if (seq === listSeq) listLoading = false;
    }
  }

  $effect(() => {
    const key = `${documentId}:${currentVersion}`;
    if (documentId && key !== loadedKey) {
      loadedKey = key;
      void loadVersionsList(documentId);
    }
  });

  const sortedVersions = $derived(
    versionsData
      ? [...versionsData.versions].sort((a, b) => b.version - a.version)
      : [],
  );

  const canCompare = $derived(sortedVersions.length >= 2);
  const effectiveMode = $derived<HistoryViewMode>(
    canCompare ? mode : 'snapshot',
  );
  const effectiveTo = $derived(
    selectedVersion ?? sortedVersions[0]?.version ?? null,
  );
  const effectiveFrom = $derived(
    compareFrom ?? sortedVersions[1]?.version ?? sortedVersions[0]?.version ?? null,
  );

  async function ensureVersionsLoaded(targetId: string, needed: number[]) {
    const missing = needed.filter((v) => snapshotCache[v] === undefined);
    if (missing.length === 0) return;

    const seq = ++detailSeq;
    detailLoading = true;
    detailError = null;
    try {
      const fetched = await Promise.all(
        missing.map((ver) =>
          request<ContentVersionDetail>(
            `/api/content/documents/${encodeURIComponent(targetId)}/versions/${ver}`,
          ),
        ),
      );
      if (seq !== detailSeq || !loadedKey.startsWith(`${targetId}:`)) return;
      const next = { ...snapshotCache };
      for (const snap of fetched) {
        next[snap.version] = snap;
      }
      snapshotCache = next;
    } catch (err) {
      if (seq !== detailSeq || !loadedKey.startsWith(`${targetId}:`)) return;
      detailError = errorMessage(err, 'Failed to load revision content.');
    } finally {
      if (seq === detailSeq) detailLoading = false;
    }
  }

  $effect(() => {
    if (!versionsData || versionsData.document_id !== documentId) return;
    const needed: number[] = [];
    if (effectiveMode === 'compare') {
      if (effectiveFrom !== null) needed.push(effectiveFrom);
      if (effectiveTo !== null && effectiveTo !== effectiveFrom) needed.push(effectiveTo);
    } else if (effectiveTo !== null) {
      needed.push(effectiveTo);
    }
    if (needed.length > 0) {
      void ensureVersionsLoaded(documentId, needed);
    }
  });

  const olderDetail = $derived(
    effectiveFrom !== null ? (snapshotCache[effectiveFrom] ?? null) : null,
  );
  const newerDetail = $derived(
    effectiveTo !== null ? (snapshotCache[effectiveTo] ?? null) : null,
  );
  const activeSnapshot = $derived(
    effectiveTo !== null ? (snapshotCache[effectiveTo] ?? null) : null,
  );

  const metaChanges = $derived(
    olderDetail && newerDetail
      ? computeMetadataDiff(olderDetail, newerDetail)
      : [],
  );

  const bodyDiff = $derived(
    olderDetail && newerDetail
      ? computeLineDiff(olderDetail.body, newerDetail.body)
      : null,
  );

  function setMode(nextMode: HistoryViewMode) {
    if (nextMode === 'compare' && !canCompare) return;
    expandedCollapseIds = new Set();
    let nextFrom = compareFrom;
    if (nextMode === 'compare' && (nextFrom === null || nextFrom === effectiveTo)) {
      const idx = sortedVersions.findIndex((v) => v.version === effectiveTo);
      nextFrom = sortedVersions[idx + 1]?.version ?? sortedVersions[1]?.version ?? effectiveTo;
    }
    onStateChange(
      {
        mode: nextMode,
        version: effectiveTo,
        compareFrom: nextMode === 'compare' ? nextFrom : compareFrom,
      },
      'replace',
    );
  }

  function selectCompareFrom(val: string) {
    const nextFrom = Number(val);
    expandedCollapseIds = new Set();
    onStateChange(
      { mode: 'compare', version: effectiveTo, compareFrom: nextFrom },
      'replace',
    );
  }

  function selectCompareTo(val: string) {
    const nextTo = Number(val);
    expandedCollapseIds = new Set();
    onStateChange(
      { mode: 'compare', version: nextTo, compareFrom: effectiveFrom },
      'replace',
    );
  }

  function versionLabel(ver: number | null): string {
    if (ver === null) return 'Select';
    return `v${ver}`;
  }

  function versionOptionsFor(activeVer: number | null): DropdownOption[] {
    return sortedVersions.map((v) => ({
      value: String(v.version),
      label: `v${v.version}${v.version === currentVersion ? ' (current)' : ''}`,
      detail: formatRelativePast(v.changed_at),
      checked: activeVer === v.version,
    }));
  }

  function toggleCollapsedRun(id: number) {
    const next = new Set(expandedCollapseIds);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    expandedCollapseIds = next;
  }

  function selectRevision(ver: number) {
    if (effectiveMode === 'compare' && canCompare) {
      const idx = sortedVersions.findIndex((v) => v.version === ver);
      const prev = sortedVersions[idx + 1] ?? sortedVersions[idx - 1] ?? sortedVersions[idx];
      if (prev && prev.version !== ver) {
        expandedCollapseIds = new Set();
        const fromVer = Math.min(prev.version, ver);
        const toVer = Math.max(prev.version, ver);
        onStateChange(
          { mode: 'compare', version: toVer, compareFrom: fromVer },
          'replace',
        );
      } else {
        onStateChange({ mode: 'snapshot', version: ver, compareFrom }, 'replace');
      }
    } else {
      onStateChange({ mode: 'snapshot', version: ver, compareFrom }, 'replace');
    }
    if (!inspectorDocked) onCloseRevisions?.();
  }

  function compareAgainstPrevious(ver: number) {
    const idx = sortedVersions.findIndex((v) => v.version === ver);
    if (idx === -1) return;
    const prev = sortedVersions[idx + 1];
    if (!prev) return;
    expandedCollapseIds = new Set();
    onStateChange(
      { mode: 'compare', version: ver, compareFrom: prev.version },
      'replace',
    );
    if (!inspectorDocked) onCloseRevisions?.();
  }

  async function loadMoreSnapshotBody() {
    if (!activeSnapshot || !activeSnapshot.body_truncated || loadingMoreSnapshot) return;
    const targetId = documentId;
    const ver = activeSnapshot.version;
    const nextOffset = activeSnapshot.next_body_offset ?? activeSnapshot.body.length;
    loadingMoreSnapshot = true;
    try {
      const chunk = await request<ContentVersionDetail>(
        `/api/content/documents/${encodeURIComponent(targetId)}/versions/${ver}?body_offset=${nextOffset}`,
      );
      if (!loadedKey.startsWith(`${targetId}:`)) return;
      const existing = snapshotCache[ver];
      if (existing) {
        snapshotCache = {
          ...snapshotCache,
          [ver]: {
            ...chunk,
            body: `${existing.body}${chunk.body}`,
            body_offset: 0,
          },
        };
      }
    } catch (err) {
      detailError = errorMessage(err, 'Failed to load remaining snapshot text.');
    } finally {
      loadingMoreSnapshot = false;
    }
  }
</script>

{#snippet revisionsRailBody()}
  <div class="history-rail-inner">
    <div class="history-rail-head">
      <div class="history-rail-title-row">
        <span class="insp-label">Version history</span>
        {#if sortedVersions.length > 0}
          <span class="insp-count tabular">{sortedVersions.length}</span>
        {/if}
      </div>

      {#if canCompare}
        <div class="reader-mode-switch history-rail-switch" role="group" aria-label="History view mode">
          <button
            type="button"
            class="reader-mode-btn {effectiveMode === 'snapshot' ? 'reader-mode-btn-active' : ''}"
            aria-pressed={effectiveMode === 'snapshot'}
            onclick={() => setMode('snapshot')}
          >
            Version
          </button>
          <button
            type="button"
            class="reader-mode-btn {effectiveMode === 'compare' ? 'reader-mode-btn-active' : ''}"
            aria-pressed={effectiveMode === 'compare'}
            onclick={() => setMode('compare')}
          >
            Compare
          </button>
        </div>
      {/if}

      {#if effectiveMode === 'compare' && canCompare}
        <div class="history-rail-compare-bar">
          <DropdownMenu
            label={versionLabel(effectiveFrom)}
            ariaLabel="Base version"
            sheetTitle="Base version"
            variant="select"
            size="sm"
            align="left"
            options={versionOptionsFor(effectiveFrom)}
            onSelect={selectCompareFrom}
          />
          <span class="version-arrow" aria-hidden="true">&rarr;</span>
          <DropdownMenu
            label={versionLabel(effectiveTo)}
            ariaLabel="Target version"
            sheetTitle="Target version"
            variant="select"
            size="sm"
            align="right"
            options={versionOptionsFor(effectiveTo)}
            onSelect={selectCompareTo}
          />
          {#if bodyDiff && !bodyDiff.tooLarge}
            <span class="diff-summary tabular history-rail-diff-stat">
              <span class="diff-stat-add">+{bodyDiff.added}</span>
              <span class="diff-stat-del">&minus;{bodyDiff.removed}</span>
            </span>
          {/if}
        </div>
      {/if}
    </div>

    <div class="history-rail-list" role="list" aria-label="Document revisions">
      {#if listLoading && !versionsData}
        <div class="history-rail-empty">Loading revisions...</div>
      {:else if sortedVersions.length === 0}
        <div class="history-rail-empty">No revisions visible.</div>
      {:else}
        {#each sortedVersions as rev, rIdx (rev.version)}
          {@const isSelected =
            effectiveMode === 'snapshot'
              ? effectiveTo === rev.version
              : effectiveTo === rev.version || effectiveFrom === rev.version}
          {@const isBase =
            effectiveMode === 'compare' &&
            effectiveFrom === rev.version &&
            effectiveTo !== rev.version}
          <div class="history-rev-item {isSelected ? 'history-rev-item-active' : ''}" role="listitem">
            <button
              type="button"
              class="history-rev-btn"
              aria-current={isSelected ? 'true' : undefined}
              onclick={() => selectRevision(rev.version)}
            >
              <span class="history-rev-top">
                <span class="history-rev-ver tabular">
                  <strong>v{rev.version}</strong>
                  {#if rev.version === currentVersion}
                    <span class="history-rev-badge">Current</span>
                  {:else if isBase}
                    <span class="history-rev-badge">Base</span>
                  {/if}
                </span>
                <span class="history-rev-when tabular" title={rev.changed_at}>
                  {formatRelativePast(rev.changed_at)}
                </span>
              </span>

              <span class="history-rev-meta">
                <span>{rev.changed_by}</span>
                {#if rev.actor_app}
                  <span aria-hidden="true">&middot;</span>
                  <span>{rev.actor_app}</span>
                {/if}
                {#if typeof rev.body_chars === 'number' && rev.body_chars > 0}
                  <span aria-hidden="true">&middot;</span>
                  <span class="tabular">{formatCharCount(rev.body_chars)}</span>
                {/if}
              </span>

              {#if rev.change_reason}
                <span class="history-rev-reason">{rev.change_reason}</span>
              {/if}
            </button>

            {#if canCompare && rIdx < sortedVersions.length - 1 && effectiveMode === 'snapshot' && isSelected}
              <div class="history-rev-quick">
                <button
                  type="button"
                  class="history-rev-diff-link"
                  onclick={() => compareAgainstPrevious(rev.version)}
                >
                  Compare with v{sortedVersions[rIdx + 1]?.version}
                </button>
              </div>
            {/if}
          </div>
        {/each}
      {/if}
    </div>
  </div>
{/snippet}

<div class="reader-canvas">
  <div class="reader-measure">
    <div class="reader-doc-sheet">
      {#if listLoading && !versionsData}
        <div class="loading-box" role="status">Loading revision history...</div>
      {:else if listError}
        <div class="flush-error-block">
          <div class="flash flash-err" role="alert">
            <span class="flash-content">
              <span class="flash-icon"><Icon name="alert" size="sm" /></span>
              <span>{listError}</span>
            </span>
          </div>
          <button type="button" class="btn btn-sm" onclick={() => loadVersionsList(documentId)}>
            <Icon name="refresh" size="sm" />
            <span>Retry</span>
          </button>
        </div>
      {:else if versionsData}
        {#if versionsData.hidden_earlier_versions}
          <div class="history-inline-notice">
            <Icon name="lock" size="sm" />
            <span>Earlier revisions before this item was shared with you are hidden by access policy.</span>
          </div>
        {/if}

        {#if detailError}
          <div class="flash flash-err reader-edit-alert" role="alert">
            <span class="flash-content">
              <span class="flash-icon"><Icon name="alert" size="sm" /></span>
              <span>{detailError}</span>
            </span>
          </div>
        {/if}

        {#if sortedVersions.length === 0}
          <p class="hint">This document is at v{currentVersion}. No earlier revisions are visible.</p>
        {:else if detailLoading && ((effectiveMode === 'snapshot' && !activeSnapshot) || (effectiveMode === 'compare' && (!olderDetail || !newerDetail)))}
          <div class="loading-box" role="status">Loading revision...</div>
        {:else if effectiveMode === 'snapshot' && activeSnapshot}
          <div class="history-doc-bar">
            <div class="history-doc-bar-meta tabular">
              <strong>v{activeSnapshot.version}</strong>
              {#if activeSnapshot.version === currentVersion}
                <span class="history-rev-badge">Current</span>
              {/if}
              <span aria-hidden="true">&middot;</span>
              <span>{formatRelativePast(activeSnapshot.changed_at)} by {activeSnapshot.changed_by}</span>
              {#if activeSnapshot.change_reason}
                <span aria-hidden="true">&middot;</span>
                <span class="history-doc-bar-reason">{activeSnapshot.change_reason}</span>
              {/if}
            </div>
            {#if onBackToDocument}
              <button type="button" class="btn btn-sm" onclick={onBackToDocument}>
                Back to document
              </button>
            {/if}
          </div>

          <header class="reader-doc-header">
            <div class="reader-title-row">
              <h1>{activeSnapshot.title}</h1>
            </div>
            {#if activeSnapshot.tags && activeSnapshot.tags.length > 0}
              <div class="history-doc-tags">
                {#each activeSnapshot.tags as tag (tag)}
                  <span class="history-doc-tag">#{tag}</span>
                {/each}
              </div>
            {/if}
          </header>

          <article class="reader-prose">
            {#if activeSnapshot.body.trim().length > 0}
              <MarkdownBody
                content={activeSnapshot.body}
                {onNavigatePermalink}
                {onCopyError}
              />
            {:else}
              <p class="hint">This revision has no body text.</p>
            {/if}

            {#if activeSnapshot.body_truncated}
              <div class="reader-more">
                <span class="hint tabular">
                  Showing {activeSnapshot.body.length.toLocaleString()} of
                  {activeSnapshot.body_total_chars.toLocaleString()} characters
                </span>
                <button
                  type="button"
                  class="btn"
                  disabled={loadingMoreSnapshot}
                  onclick={loadMoreSnapshotBody}
                >
                  {loadingMoreSnapshot ? 'Loading...' : 'Load more content'}
                </button>
              </div>
            {/if}
          </article>
        {:else if effectiveMode === 'compare' && olderDetail && newerDetail && bodyDiff}
          <div class="history-doc-bar">
            <div class="history-doc-bar-meta tabular">
              <strong>Comparing v{olderDetail.version} &rarr; v{newerDetail.version}</strong>
              {#if !bodyDiff.tooLarge}
                <span aria-hidden="true">&middot;</span>
                <span class="diff-summary">
                  <span class="diff-stat-add">+{bodyDiff.added}</span>
                  <span class="diff-stat-del">&minus;{bodyDiff.removed}</span>
                </span>
              {/if}
              {#if newerDetail.change_reason}
                <span aria-hidden="true">&middot;</span>
                <span class="history-doc-bar-reason">{newerDetail.change_reason}</span>
              {/if}
            </div>
            {#if onBackToDocument}
              <button type="button" class="btn btn-sm" onclick={onBackToDocument}>
                Back to document
              </button>
            {/if}
          </div>

          <header class="reader-doc-header">
            <div class="reader-title-row">
              <h1>{newerDetail.title}</h1>
            </div>
          </header>

          <section class="flush-diff diff-card">
            {#if metaChanges.length > 0}
              <div class="diff-meta-changes">
                {#each metaChanges as mc (mc.field)}
                  <div class="diff-meta-row">
                    <span class="diff-meta-field">{mc.field}</span>
                    <span class="diff-meta-del mono-wrap">{mc.before}</span>
                    <span class="diff-meta-arrow" aria-hidden="true">&rarr;</span>
                    <span class="diff-meta-add mono-wrap">{mc.after}</span>
                  </div>
                {/each}
              </div>
            {/if}

            {#if bodyDiff.tooLarge}
              <div class="empty-row">
                This document exceeds 1,500 lines for inline diff. Switch to <strong>Version</strong> view to inspect each revision.
              </div>
            {:else if bodyDiff.added === 0 && bodyDiff.removed === 0 && metaChanges.length === 0}
              <div class="empty-row">
                No differences between v{olderDetail.version} and v{newerDetail.version}.
              </div>
            {:else if bodyDiff.added === 0 && bodyDiff.removed === 0}
              <div class="empty-row">Body text unchanged (metadata updated above).</div>
            {:else}
              {#if bodyDiff.fallbackUsed}
                <div class="diff-notice">
                  Large edit between revisions - showing full before/after blocks.
                </div>
              {/if}
              <div class="diff-lines" role="region" aria-label="Line diff">
                {#each bodyDiff.items as entry, eIdx (eIdx)}
                  {#if entry.kind === 'collapsed'}
                    {#if expandedCollapseIds.has(entry.id)}
                      {#each entry.lines as line, lIdx (lIdx)}
                        <div class="diff-line diff-line-context">
                          <span class="diff-ln tabular">{line.oldLine ?? ''}</span>
                          <span class="diff-ln tabular">{line.newLine ?? ''}</span>
                          <span class="diff-sign" aria-hidden="true"> </span>
                          <span class="diff-code">{line.text}</span>
                        </div>
                      {/each}
                    {:else}
                      <button
                        type="button"
                        class="diff-collapse-btn tabular"
                        onclick={() => toggleCollapsedRun(entry.id)}
                      >
                        &#x22EF; {entry.lines.length} unchanged lines
                      </button>
                    {/if}
                  {:else}
                    <div
                      class="diff-line {entry.line.kind === 'add'
                        ? 'diff-line-add'
                        : entry.line.kind === 'del'
                          ? 'diff-line-del'
                          : 'diff-line-context'}"
                    >
                      <span class="diff-ln tabular">{entry.line.oldLine ?? ''}</span>
                      <span class="diff-ln tabular">{entry.line.newLine ?? ''}</span>
                      <span class="diff-sign" aria-hidden="true">
                        {entry.line.kind === 'add' ? '+' : entry.line.kind === 'del' ? '\u2212' : ' '}
                      </span>
                      <span class="diff-code">{entry.line.text}</span>
                    </div>
                  {/if}
                {/each}
              </div>
            {/if}
          </section>
        {/if}
      {/if}
    </div>
  </div>
</div>

{#if inspectorDocked}
  {#if revisionsOpen}
    <aside class="reader-inspector" aria-label="Version history">
      {@render revisionsRailBody()}
    </aside>
  {/if}
{:else if revisionsOpen}
  <div class="inspector-drawer-layer">
    <button
      type="button"
      class="scrim"
      tabindex="-1"
      aria-label="Close version history"
      onclick={() => onCloseRevisions?.()}
    ></button>
    <aside class="reader-inspector reader-inspector-drawer" aria-label="Version history">
      <div class="inspector-drawer-head">
        <span class="inspector-drawer-title">Version history</span>
        <button
          type="button"
          class="icon-btn"
          aria-label="Close version history"
          onclick={() => onCloseRevisions?.()}
        >
          <Icon name="close" size="sm" />
        </button>
      </div>
      {@render revisionsRailBody()}
    </aside>
  </div>
{/if}
