<script lang="ts">
  import Icon from '../Icon.svelte';
  import FolderMascot from './FolderMascot.svelte';
  import DropdownMenu, { type DropdownOption } from './DropdownMenu.svelte';
  import MarkdownBody from './MarkdownBody.svelte';
  import {
    computeLineDiff,
    computeMetadataDiff,
  } from '../lib/diff';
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
    request,
    onStateChange,
    onNavigatePermalink,
    onCopyError,
  }: Props = $props();

  let listLoading = $state(false);
  let listError = $state<string | null>(null);
  let versionsData = $state<ContentVersionsResponse | null>(null);

  let snapshotCache = $state<Record<number, ContentVersionDetail>>({});
  let detailLoading = $state(false);
  let detailError = $state<string | null>(null);
  let loadingMoreSnapshot = $state(false);
  let expandedCollapseIds = $state<Set<number>>(new Set());

  let loadedDocumentId = '';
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
      } else if (latest) {
        const onlyVer = latest.version;
        if (mode !== 'snapshot' || selectedVersion !== onlyVer || compareFrom !== null) {
          onStateChange(
            { mode: 'snapshot', version: onlyVer, compareFrom: null },
            'replace',
          );
        }
      } else {
        if (mode !== 'snapshot' || selectedVersion !== null || compareFrom !== null) {
          onStateChange(
            { mode: 'snapshot', version: null, compareFrom: null },
            'replace',
          );
        }
      }
    } catch (err) {
      if (seq !== listSeq) return;
      listError = errorMessage(err, 'Failed to load version history.');
    } finally {
      if (seq === listSeq) listLoading = false;
    }
  }

  $effect(() => {
    if (documentId && documentId !== loadedDocumentId) {
      loadedDocumentId = documentId;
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
            `/api/content/documents/${encodeURIComponent(targetId)}/versions/${ver}?body_offset=0&max_body_chars=50000`,
          ),
        ),
      );
      if (seq !== detailSeq || targetId !== loadedDocumentId) return;
      const next = { ...snapshotCache };
      for (const snap of fetched) {
        next[snap.version] = snap;
      }
      snapshotCache = next;
    } catch (err) {
      if (seq !== detailSeq || targetId !== loadedDocumentId) return;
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
    onStateChange(
      {
        mode: nextMode,
        version: effectiveTo,
        compareFrom: nextMode === 'compare' ? effectiveFrom : compareFrom,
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

  function selectSnapshot(val: string) {
    const nextVer = Number(val);
    onStateChange(
      { mode: 'snapshot', version: nextVer, compareFrom },
      'replace',
    );
  }

  function versionLabel(ver: number | null, includeCurrent = false): string {
    if (ver === null) return 'Select version';
    const v = sortedVersions.find((document) => document.version === ver);
    if (!v) return `v${ver}`;
    const currentSuffix = includeCurrent && v.version === currentVersion ? ' (current)' : '';
    return `v${v.version}${currentSuffix} (${formatRelativePast(v.changed_at)})`;
  }

  function versionOptionsFor(activeVer: number | null, includeCurrent = false): DropdownOption[] {
    return sortedVersions.map((v) => ({
      value: String(v.version),
      label: `v${v.version}${includeCurrent && v.version === currentVersion ? ' (current)' : ''}`,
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

  function compareAgainstPrevious(ver: number) {
    const idx = sortedVersions.findIndex((v) => v.version === ver);
    if (idx === -1) return;
    const prev = sortedVersions[idx + 1] ?? sortedVersions[idx];
    if (!prev) return;
    expandedCollapseIds = new Set();
    onStateChange(
      { mode: 'compare', version: ver, compareFrom: prev.version },
      'replace',
    );
  }

  function openSnapshot(ver: number) {
    onStateChange(
      { mode: 'snapshot', version: ver, compareFrom },
      'replace',
    );
  }

  async function loadMoreSnapshotBody() {
    if (!activeSnapshot || !activeSnapshot.body_truncated || loadingMoreSnapshot) return;
    const targetId = documentId;
    const ver = activeSnapshot.version;
    const nextOffset = activeSnapshot.next_body_offset ?? activeSnapshot.body.length;
    loadingMoreSnapshot = true;
    try {
      const chunk = await request<ContentVersionDetail>(
        `/api/content/documents/${encodeURIComponent(targetId)}/versions/${ver}?body_offset=${nextOffset}&max_body_chars=50000`,
      );
      if (targetId !== loadedDocumentId) return;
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

<div class="history-panel">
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
      <div class="flush-inline-note history-policy-note">
        <span class="flush-note-icon" aria-hidden="true">
          <Icon name="lock" size="sm" />
        </span>
        <span>
          Earlier revisions before this document was shared with you are hidden by access policy.
        </span>
      </div>
    {/if}

    {#if sortedVersions.length === 0}
      <div class="flush-empty history-intro">
        <FolderMascot scene="history" />
        <span>This document is at v{currentVersion}. No earlier revisions are visible.</span>
      </div>
    {:else}
      <div class="history-controls-bar">
        <div class="history-intro">
          <FolderMascot scene="history" />
          <div class="segmented-control" role="group" aria-label="History view mode">
            <button
              type="button"
              class="seg-btn {effectiveMode === 'compare' ? 'seg-btn-active' : ''}"
              disabled={!canCompare}
              onclick={() => setMode('compare')}
            >
              Compare
            </button>
            <button
              type="button"
              class="seg-btn {effectiveMode === 'snapshot' ? 'seg-btn-active' : ''}"
              onclick={() => setMode('snapshot')}
            >
              Snapshot
            </button>
          </div>
        </div>

        {#if effectiveMode === 'compare' && canCompare}
          <div class="version-compare-selects">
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
              align="left"
              options={versionOptionsFor(effectiveTo)}
              onSelect={selectCompareTo}
            />

            {#if bodyDiff && !bodyDiff.tooLarge}
              <span class="diff-summary tabular">
                <span class="diff-stat-add">+{bodyDiff.added}</span>
                <span class="diff-stat-del">&minus;{bodyDiff.removed}</span>
              </span>
            {/if}
          </div>
        {:else}
          <div class="version-compare-selects">
            <DropdownMenu
              label={versionLabel(effectiveTo, true)}
              ariaLabel="Snapshot version"
              sheetTitle="Snapshot version"
              variant="select"
              size="sm"
              align="left"
              options={versionOptionsFor(effectiveTo, true)}
              onSelect={selectSnapshot}
            />
          </div>
        {/if}
      </div>

      {#if detailError}
        <div class="flash flash-err" role="alert">
          <span class="flash-content">
            <span class="flash-icon"><Icon name="alert" size="sm" /></span>
            <span>{detailError}</span>
          </span>
        </div>
      {/if}

      {#if detailLoading}
        <div class="flush-empty">Loading revision content...</div>
      {:else if effectiveMode === 'compare' && olderDetail && newerDetail && bodyDiff}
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
              This document exceeds 1,500 lines for inline diff. Switch to <strong>Snapshot</strong> view to inspect each revision.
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
      {:else if effectiveMode === 'snapshot' && activeSnapshot}
        <article class="flush-snapshot reader-card snapshot-card">
          <div class="snapshot-banner tabular">
            <span>
              Viewing <strong>v{activeSnapshot.version}</strong>
              &middot; {formatRelativePast(activeSnapshot.changed_at)} by {activeSnapshot.changed_by}
              {#if activeSnapshot.actor_app}
                &middot; {activeSnapshot.actor_app}
              {/if}
            </span>
            {#if activeSnapshot.change_reason}
              <span class="snapshot-reason">{activeSnapshot.change_reason}</span>
            {/if}
          </div>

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
      {/if}

      <section class="section-block timeline-section">
        <div class="section-head">
          <h2>Revision timeline</h2>
        </div>

        <div class="flush-list timeline-list">
          {#each sortedVersions as rev, rIdx (rev.version)}
            {@const isSelected =
              effectiveMode === 'snapshot'
                ? effectiveTo === rev.version
                : effectiveTo === rev.version || effectiveFrom === rev.version}
            <div class="timeline-row {isSelected ? 'timeline-row-active' : ''}">
              <div class="timeline-rail" aria-hidden="true">
                <span class="timeline-dot {rev.version === currentVersion ? 'timeline-dot-current' : ''}"></span>
                {#if rIdx < sortedVersions.length - 1}
                  <span class="timeline-stem"></span>
                {/if}
              </div>
              <div class="timeline-body">
                <div class="timeline-head">
                  <span class="timeline-ver tabular">
                    <span>v{rev.version}</span>
                    {#if rev.version === currentVersion}
                      <span class="micro-label">Current</span>
                    {/if}
                  </span>
                  <span class="timeline-when tabular" title={rev.changed_at}>
                    {formatRelativePast(rev.changed_at)}
                  </span>
                </div>

                <div class="timeline-actor">
                  <span>{rev.changed_by}</span>
                  {#if rev.actor_app}
                    <span class="meta-sep" aria-hidden="true">&middot;</span>
                    <code>{rev.actor_app}</code>
                  {/if}
                  <span class="meta-sep" aria-hidden="true">&middot;</span>
                  <span class="tabular">{formatCharCount(rev.body_chars)}</span>
                </div>

                {#if rev.change_reason}
                  <p class="timeline-reason">{rev.change_reason}</p>
                {/if}

                {#if rev.changed_fields && rev.changed_fields.length > 0}
                  <div class="timeline-fields">
                    {#each rev.changed_fields as field (field)}
                      <span class="field-chip">{field}</span>
                    {/each}
                  </div>
                {/if}
              </div>

              <div class="timeline-actions">
                {#if canCompare && rIdx < sortedVersions.length - 1}
                  <button
                    type="button"
                    class="btn btn-compact"
                    onclick={() => compareAgainstPrevious(rev.version)}
                  >
                    Diff
                  </button>
                {/if}
                <button
                  type="button"
                  class="btn btn-compact"
                  onclick={() => openSnapshot(rev.version)}
                >
                  View
                </button>
              </div>
            </div>
          {/each}
        </div>
      </section>
    {/if}
  {/if}
</div>
