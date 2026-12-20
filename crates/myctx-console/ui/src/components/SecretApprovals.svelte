<script lang="ts">
  import { onMount } from 'svelte';
  import { errorMessage, type ConfirmModalState } from '../types';
  import Icon from '../Icon.svelte';
  import { accessHref, type AccessRoute } from '../lib/permalink';
  import { accessAgentId, accessGroups, agentLabel, deadline, fieldLabel, secretLabel, expireApprovals, grantView, searchGroups, timeLeft, type Approval } from '../lib/secretAccess';

  let { request, route, rows = $bindable([]), onNavigate, onPendingCountChange, focusId = '', onRequestConfirm, showRailExpand, onExpandRail, isDesktopRail = true, onOpenCommandPalette }: {
    request: <T>(path: string, options?: { method: 'POST' | 'PUT'; body: unknown }) => Promise<T>;
    route: AccessRoute;
    rows?: Approval[];
    onNavigate?: (href: string, replace?: boolean) => void;
    onPendingCountChange?: (count: number) => void;
    focusId?: string;
    showRailExpand?: boolean;
    onExpandRail?: () => void;
    isDesktopRail?: boolean;
    onOpenCommandPalette?: () => void;
    onRequestConfirm: (modal: ConfirmModalState) => void;
  } = $props();

  let search = $state('');
  const { directory, selected, connection } = $derived(route);
  let directorySearch = $state('');
  let sharedLink = '';
  const byAgent = $derived(directory === 'agents' && !!selected && !focusId);
  const groups = $derived(byAgent || focusId ? [] : accessGroups(rows, 'fields'));
  const matches = $derived(searchGroups(groups, directorySearch));
  const group = $derived(groups.find((g) => g.id === selected));
  const members = $derived(byAgent
    ? rows.filter((r) => accessAgentId(r) === selected || r.agent_id === selected)
    : group?.rows ?? []);
  const scoped = $derived(members.filter((r) => !connection || r.connection_id === connection));
  const grants = $derived(grantView(members, connection, search));
  const canRevokeAll = $derived(grants.selected.length > 1 && (!byAgent || grants.sameAgent));
  const showTools = $derived(grants.selected.length > 1 || search.length > 0);
  const pending = $derived((selected ? scoped : rows).filter((r) => r.decision === 'pending'));
  const focused = $derived(rows.filter((r) => r.id === focusId));
  let now = $state(Date.now());
  let busy = $state(false);
  let loaded = $state(false);
  let message = $state('');
  let error = $state('');
  let prevFocusId = '';
  const isInitialLoading = $derived(!byAgent && !loaded);
  const path = '/api/secret-approvals';

  function follow(event: MouseEvent & { currentTarget: HTMLAnchorElement }) {
    if (!onNavigate || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    const href = event.currentTarget.getAttribute('href');
    if (!href || !href.startsWith('/?')) return;
    event.preventDefault();
    directorySearch = '';
    message = '';
    search = '';
    onNavigate(href);
  }

  function replaceRows(next: Approval[]) {
    now = Date.now();
    rows = next;
    if (!byAgent) {
      onPendingCountChange?.(next.filter((r) => r.decision === 'pending').length);
    }
    if (sharedLink) {
      const field = rows.find((r) => r.id === sharedLink && r.decision !== 'pending');
      if (!field) message = 'This grant is no longer available.';
      sharedLink = '';
      onNavigate?.(accessHref('fields', field?.field_id), true);
    }
  }

  async function refresh() {
    busy = true;
    error = '';
    try {
      replaceRows(await request<Approval[]>(path));
      if (focusId && !rows.some((r) => r.id === focusId) && !message) {
        message = 'This request expired, was already handled or belongs to another account.';
      }
    } catch (err) {
      error = errorMessage(err, 'Unable to load secret access.');
    } finally {
      loaded = true;
      busy = false;
    }
  }

  async function decide(row: Approval, action: 'once' | 'always' | 'deny' | 'revoke') {
    if (busy) return;
    busy = true;
    message = '';
    error = '';
    try {
      await request(path + '/' + row.id, { method: 'POST', body: { action } });
      message = action === 'deny' ? 'Request denied.' : action === 'revoke'
        ? 'Access revoked.' : 'Approved. Go back to the chat and say "Retry the same request."';
      await refresh();
    } catch (err) {
      error = errorMessage(err, 'Unable to update access. Refresh and try again.');
    } finally {
      busy = false;
    }
  }

  function confirmRevoke() {
    const target = grants.selected[0];
    if (!target || busy) return;
    const ids = grants.selected.map((row) => row.id);
    const count = ids.length;
    const hidden = count - grants.visible.length;
    const action = !byAgent ? 'revoke_field' : connection ? 'revoke_connection' : 'revoke_agent';
    const name = agentLabel(target);
    const scope = !byAgent ? 'to ' + JSON.stringify(target.key) + ' on ' + (target.title ?? 'this document')
      : 'for ' + name + (connection ? ' requested with this token' : ' on all devices using this account');
    onRequestConfirm({
      kind: 'custom',
      title: byAgent ? 'Revoke secret access for ' + name + '?' : 'Stop sharing this secret?',
      body: 'Remove ' + count + (count === 1 ? ' grant ' : ' grants ') + scope + '.' +
        (hidden ? ' This includes ' + hidden + ' hidden by search.' : '') +
        ' Pending requests stay unchanged.',
      confirmLabel: 'Revoke all',
      danger: true,
      onConfirm: async () => {
        busy = true;
        error = '';
        message = '';
        try {
          await request(path + '/' + target.id, {
            method: 'POST', body: { action, expected_ids: ids },
          });
          message = 'Access revoked.';
          search = '';
          await refresh();
        } catch (err) {
          error = errorMessage(err, 'Unable to revoke access. Refresh and try again.');
        } finally {
          busy = false;
        }
      },
    });
  }

  onMount(() => {
    prevFocusId = focusId;
    if (!focusId && !byAgent) {
      sharedLink = /^#shared-([0-9a-f-]{36})$/.exec(window.location.hash)?.[1] ?? '';
    }
    if (!byAgent) void refresh();
    else loaded = true;
    const onFocus = () => { if (!busy) void refresh(); };
    window.addEventListener('focus', onFocus);
    return () => window.removeEventListener('focus', onFocus);
  });

  $effect(() => {
    const nextFocus = focusId;
    if (nextFocus === prevFocusId) return;
    prevFocusId = nextFocus;
    message = '';
    search = '';
    if (nextFocus && loaded && !rows.some((r) => r.id === nextFocus)) {
      void refresh();
    }
  });

  $effect(() => {
    if (!rows.some((r) => r.expires_at !== null)) return;
    const timer = setInterval(() => { now = Date.now(); }, 10000);
    return () => clearInterval(timer);
  });

  $effect(() => {
    if (busy) return;
    return expireApprovals(rows, (live) => {
      replaceRows(live);
      if (focusId && !live.some((r) => r.id === focusId)) message = 'This request or approval expired.';
    });
  });
</script>

{#snippet searchBox(directoryView: boolean)}
  {@const label = directoryView ? 'Filter shared secrets...' : (byAgent ? 'Filter secrets...' : 'Filter agents...')}
  <label class="search">
    <Icon name="filter" size="sm" />
    {#if directoryView}
      <input type="search" aria-label={label} placeholder={label} bind:value={directorySearch} />
    {:else}
      <input type="search" aria-label={label} placeholder={label} bind:value={search} />
    {/if}
  </label>
{/snippet}

{#snippet documentLink(row: Approval)}
  {#if row.title}
    <a class="document" href={'/?document=' + row.document_id} onclick={follow}><bdi>{row.title}</bdi></a>
    <small><bdi>{row.space}</bdi></small>
  {:else}
    <span>Document unavailable</span>
  {/if}
{/snippet}

{#if !byAgent && isDesktopRail}
  <div class="canvas-topbar">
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

        <nav class="topbar-breadcrumbs topbar-breadcrumbs-primary" aria-label="Secret access scope">
          {#if selected && group}
            <a class="topbar-crumb-btn" href={accessHref('fields')} onclick={follow}>Secret access</a>
            <span class="topbar-crumb-sep" aria-hidden="true">/</span>
            <span class="topbar-crumb-title">{secretLabel(group.first)}</span>
          {:else}
            <span class="topbar-title-crumb">Secret access</span>
          {/if}
        </nav>
      </div>

      {#if onOpenCommandPalette}
        <div class="canvas-topbar-center">
          <button
            type="button"
            class="topbar-center-search-btn"
            aria-label="Search everything and jump"
            title="Search or jump (&#x2318;K)"
            onclick={onOpenCommandPalette}
          >
            <span class="topbar-center-search-left">
              <Icon name="search" size="sm" />
              <span>Search or jump...</span>
            </span>
            <kbd class="global-search-kbd" aria-hidden="true">&#x2318;K</kbd>
          </button>
        </div>
      {/if}

      <div class="canvas-topbar-right">
        {#if !focusId || error}
          <button
            type="button"
            class="rail-icon-btn"
            aria-label="Refresh secret access"
            title="Refresh"
            disabled={busy}
            onclick={refresh}
          >
            <Icon name="refresh" size="sm" />
          </button>
        {/if}
      </div>
    </div>
  </div>
{/if}

<section class="approvals" class:review={!!focusId} class:embedded={byAgent} aria-label="Secret approvals">
  {#if !byAgent}
    <header>
      <div class="heading-copy">
        <h1>Secret access</h1>
        {#if !focusId && !selected}
          <p class="subtitle">Approve or revoke agent access to document secret fields and secret files. Manage secret values inside each document.</p>
        {/if}
      </div>
      {#if !isDesktopRail && (!focusId || error)}
        <button class="icon-btn" aria-label="Refresh" title="Refresh" disabled={busy} onclick={refresh}><Icon name="refresh" /></button>
      {/if}
    </header>
  {/if}
  <div aria-live="polite">
    {#if error}<p class="warning">{error}</p>
    {:else if message}<p class="notice">{message}</p>
    {:else if (busy || isInitialLoading) && !rows.length}<p>Loading access...</p>{/if}
  </div>
  {#if !focusId}
    {#if byAgent && connection}
      <a class="back" href={accessHref('agents',selected)} onclick={follow}>All approvals for this agent</a>
      <p>Showing requests from the same token. Remembered approvals apply across devices on this account.</p>
    {/if}
    {#if pending.length}
      <h3>Pending requests</h3>
      {#each pending as row (row.id)}
        <a class="request" href={'/?tab=secrets#approval-' + row.id} onclick={follow}>
          <span class="request-summary">{#if !byAgent}<bdi>{agentLabel(row)}</bdi>{' \u00B7 '}{/if}<bdi>{secretLabel(row)}</bdi>{' \u00B7 '}{row.title ?? 'Unavailable document'}</span>
          <strong>Review <Icon name="chevron" size="sm" /></strong>
        </a>
      {/each}
    {/if}
    {#if !selected}
      <div class="toolbar">
        <h3>Secrets shared with your agents</h3>
        {#if groups.length}{@render searchBox(true)}{/if}
      </div>
      {#if matches.length}
        <table class="directory" aria-label="Secrets shared with your agents">
          <thead><tr><th>Secret</th><th>Document</th><th>Your agents</th><th aria-label="Actions"></th></tr></thead>
          <tbody>
            {#each matches as entry (entry.id)}
              {@const row = entry.first}
              {@const href = accessHref('fields',entry.id)}
              <tr>
                <td>
                  <a class="entity" {href} onclick={follow}>
                    <span class="symbol"><Icon name={row.file_id ? 'paperclip' : 'key'} /></span>
                    <bdi class="mono">{secretLabel(row)}</bdi>
                  </a>
                </td>
                <td>{@render documentLink(row)}</td>
                <td><div class="links">
                  {#each entry.related.slice(0,3) as document}
                    <a class="tag" href={accessHref('agents',accessAgentId(document))} onclick={follow}><bdi>{agentLabel(document)}</bdi></a>
                  {/each}
                  {#if entry.related.length > 3}<a {href} onclick={follow}>+{entry.related.length - 3} more</a>{/if}
                </div></td>
                <td class="action"><a class="open" {href} onclick={follow}>View access <Icon name="chevron" size="sm" /></a></td>
              </tr>
            {/each}
          </tbody>
        </table>
      {:else if groups.length}
        <p>No matches. <button class="btn btn-ghost btn-sm" onclick={() => directorySearch = ''}>Clear search</button></p>
      {:else if !busy && !isInitialLoading && !error}
        <p>None of your agents have approved access to a secret.</p>
      {/if}
    {:else if !byAgent}
      <a class="back" href={accessHref('fields')} onclick={follow}><Icon name="arrow-left" size="sm" /> All secrets</a>
      {#if group}
        <div class="subject">
          <span class="symbol"><Icon name={group.first.file_id ? 'paperclip' : 'key'} /></span>
          <div><h2><bdi class="mono">{secretLabel(group.first)}</bdi></h2>{@render documentLink(group.first)}</div>
        </div>
      {:else if !busy && !isInitialLoading && !error && !message}
        <p>None of your agents have access to this secret.</p>
      {/if}
    {:else if !scoped.length && !busy && !error && !message}
      <p>No secret approvals or pending requests.</p>
    {/if}
  {/if}
  {#each focused as row (row.id)}
    {@const pendingRead = row.decision === 'pending'}
    {@const agentHref = accessHref('agents',accessAgentId(row))}
    <article class="focused">
      {#if !pendingRead}
        <strong>{row.decision === 'once' ? 'One read available' : 'Always allowed'}</strong>
      {/if}
      <p>
        <a href={agentHref} onclick={follow}><bdi>{agentLabel(row)}</bdi></a>
        {#if row.file_id}
          {pendingRead ? ' wants to download ' : ' can download '}
        {:else}
          {pendingRead ? ' wants to read ' : ' can read '}
        {/if}
        {#if pendingRead}
          <code><bdi>{fieldLabel(row.key)}</bdi></code>
        {:else}
          <a href={accessHref('fields', row.field_id)} onclick={follow}><code><bdi>{fieldLabel(row.key)}</bdi></code></a>
        {/if}
      </p>
      <div class="origin">
        {#if row.title}
          <a href={'/?document=' + row.document_id} target="_blank" rel="noopener noreferrer"><bdi>{row.title}</bdi>{#if row.space} / <bdi>{row.space}</bdi>{/if}</a>
        {:else}Document unavailable{/if}
        {#if row.expires_at} &middot; {timeLeft(row.expires_at, now) ?? 'No time'} left{/if}
      </div>
      {#if !row.available}
        <p class="warning">This secret is missing, changed or inaccessible.</p>
      {:else if pendingRead && row.file_id}
        <p>The agent can keep a copy. <a href={'/api/content/files/' + row.file_id} download={row.key}>Download to review</a></p>
      {:else if pendingRead && row.nested}
        <p class="warning">This includes all values inside the selected field.</p>
      {/if}
      <div class="actions">
        {#if pendingRead}
          {#if row.available}
            <button class="btn btn-primary" disabled={busy} onclick={() => decide(row, 'once')}>Allow once</button>
            {#if row.can_remember}
              <button class="btn" disabled={busy} onclick={() => decide(row, 'always')}>Always allow</button>
            {/if}
          {/if}
          <button class="btn btn-ghost" disabled={busy} onclick={() => decide(row, 'deny')}>Deny</button>
        {:else}
          <button class="btn btn-sm" disabled={busy} onclick={() => decide(row, 'revoke')}>Revoke access</button>
        {/if}
      </div>
      {#if row.decision === 'always' || (pendingRead && row.available && row.can_remember)}
        <small class="scope-note">Always allow applies to this agent on all devices using this account. It ends if you revoke it, {row.file_id ? 'this file' : 'this field'} changes or you lose document access.</small>
      {/if}
      <details>
        <summary>Details</summary>
        {#if row.expires_at}
          <div>{pendingRead ? 'Request expires' : 'Access expires'} <time datetime={row.expires_at}>{deadline(row.expires_at)}</time></div>
        {/if}
        {#if pendingRead && row.available && !row.can_remember}
          <div>Only one read is available because the provider did not identify a unique OAuth client.</div>
        {/if}
        {#if row.reported_name}<div>Reported name <bdi>{row.reported_name}</bdi></div>{/if}
        {#if row.can_remember}<div>Client ID <bdi>{row.client_id}</bdi></div>{/if}
        <div>Provider <bdi>{row.issuer}</bdi></div>
        {#if row.granted_at}<div>Approved <time datetime={row.granted_at}>{deadline(row.granted_at)}</time></div>{/if}
        <div>Requested <time datetime={row.requested_at}>{deadline(row.requested_at)}</time></div>
        {#if rows.some(r => r.id !== row.id && r.connection_id === row.connection_id && r.agent_id === row.agent_id)}
          <a href={accessHref('agents',accessAgentId(row),row.connection_id)} onclick={follow}>View requests from the same token</a>
        {/if}
      </details>
    </article>
  {/each}
  {#if focusId}<a class="back" href="/?tab=agents" onclick={follow}><Icon name="arrow-left" size="sm" /> All agents</a>{/if}
  {#if !focusId && grants.selected.length}
    {#if byAgent || showTools || pending.length}
      <div class="heading">
        <h3>{byAgent ? 'Approved secrets' : 'Your agents with access'}</h3>
        {#if showTools}{@render searchBox(false)}{/if}
        {#if canRevokeAll}
          <button class="btn btn-sm btn-danger" disabled={busy} onclick={confirmRevoke}>Revoke all</button>
        {/if}
      </div>
    {/if}
    {#if grants.visible.length}
      <table aria-label="Granted secret access">
        <thead>
          <tr><th>{byAgent ? 'Secret' : 'Your agent'}</th>{#if byAgent}<th>Document</th>{/if}<th>Access</th><th aria-label="Actions"></th></tr>
        </thead>
        <tbody>
          {#each grants.visible as row (row.id)}
            <tr>
              <td>
                <a class="entity" href={byAgent ? accessHref('fields', row.field_id) : accessHref('agents', accessAgentId(row))} onclick={follow}>
                  <span class="symbol"><Icon name={byAgent ? (row.file_id ? 'paperclip' : 'key') : 'user'} size="sm" /></span>
                  <bdi class:mono={byAgent}>{byAgent ? secretLabel(row) : agentLabel(row)}</bdi>
                </a>
                {#if !byAgent && scoped.some(r => r.agent_id !== row.agent_id && agentLabel(r) === agentLabel(row))}
                  <small class="identifier">{row.can_remember ? row.client_id : row.issuer}</small>
                {/if}
                {#if !row.available}<small class="warning">Currently unavailable</small>{/if}
              </td>
              {#if byAgent}<td>{@render documentLink(row)}</td>{/if}
              <td>
                <a class="status" class:once={row.decision === 'once'} href={'/?tab=secrets#approval-' + row.id} onclick={follow}>
                  {row.decision === 'once' ? 'One read' : 'Always'}
                </a>
                {#if row.expires_at}
                  <small><time datetime={row.expires_at} title={deadline(row.expires_at)}>{timeLeft(row.expires_at, now) ?? 'No time'} left</time></small>
                {/if}
              </td>
              <td class="action">
                <button class="btn btn-sm btn-danger" disabled={busy}
                  aria-label={'Revoke ' + row.key + ' on ' + (row.title ?? 'unavailable document') + ' for ' + agentLabel(row)}
                  onclick={() => decide(row, 'revoke')}>Revoke</button>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    {:else}
      <p>No matches. <button class="btn btn-ghost btn-sm" onclick={() => search = ''}>Clear search</button></p>
    {/if}
  {/if}
</section>

<style>
  .approvals { width: 100%; max-width: var(--page-max-width, 1160px); padding: 24px 28px 72px; container-type: inline-size; margin: 0 auto 1.5rem; font-size: 0.9rem; line-height: 1.55; overflow-wrap: anywhere; }
  .approvals.review { max-width: 38rem; }
  .approvals.embedded { padding: 0; max-width: none; }
  .origin { font-size: 0.87rem; color: var(--muted); }
  .origin a { color: inherit; }
  .request { display: flex; justify-content: space-between; align-items: center; gap: 1rem; border-bottom: 1px solid var(--border); padding: 0.7rem 0; }
  .request-summary { color: var(--fg); font-size: 0.88rem; min-width: 0; flex: 1; }
  .request strong { display: inline-flex; align-items: center; gap: 2px; font-size: 0.85rem; white-space: nowrap; flex-shrink: 0; }
  .toolbar h3 { margin: 0 0 0.6rem; }
  header, .toolbar, .heading, .actions, .links, .subject { display: flex; align-items: center; gap: 0.65rem; flex-wrap: wrap; }
  header { align-items: flex-start; flex-wrap: nowrap; }
  .heading-copy { margin: 0 auto 0 0; display: flex; flex-direction: column; gap: 4px; flex: 1; min-width: 0; }
  header > .icon-btn { flex-shrink: 0; }
  h1 { margin: 0; font-size: 26px; letter-spacing: -0.035em; line-height: 1.2; }
  .subtitle { margin: 0; font-size: 13px; color: var(--muted); line-height: 1.45; }
  h2 { margin: 0; font-size: 1.25rem; letter-spacing: -0.02em; }
  h3 { font-size: 1rem; margin: 1.65rem 0 0.6rem; }
  .heading { margin-top: 1.65rem; }
  .heading h3 { margin: 0 auto 0 0; }
  .toolbar { margin: 1.35rem 0 1rem; justify-content: space-between; border-bottom: 1px solid var(--border); }
  .search { display: flex; align-items: center; gap: 0.4rem; border: 1px solid var(--border-input); padding: 0 0.65rem; background: var(--surface); border-radius: var(--radius); color: var(--muted); height: 2.1rem; width: 15rem; max-width: 100%; }
  .toolbar .search { margin-bottom: 0.6rem; }
  .search:focus-within { outline: 2px solid var(--focus); }
  .search input { background: none; color: var(--fg); border: 0; outline: none; min-width: 0; flex: 1; font: inherit; font-size: 0.83rem; }
  a, code { color: var(--fg); }
  a { text-underline-offset: 0.19em; }
  a:not(:hover) { text-decoration: none; }
  a:hover { text-decoration: underline; }
  .back, .open { display: inline-flex; align-items: center; gap: 0.35rem; font-size: 0.84rem; font-weight: 500; white-space: nowrap; flex-shrink: 0; }
  .back { color: var(--muted); margin: 0.4rem 0 1.25rem; }
  article + .back { margin-top: 1.25rem; }
  .subject { align-items: start; gap: 0.85rem; flex-wrap: nowrap; }
  .subject .symbol { width: 2.8rem; height: 2.8rem; border-radius: 12px; margin-top: 0.15rem; }
  .subject small::before { content: ' / '; }
  .subject .document { font-size: 0.85rem; }
  .symbol { background: var(--surface-subtle); border-radius: var(--radius); display: inline-grid; place-items: center; width: 2rem; height: 2rem; flex: none; color: var(--muted); }
  .entity { display: inline-flex; align-items: center; gap: 0.7rem; font-weight: 600; max-width: 100%; }
  .entity bdi, .subject > div { min-width: 0; }
  .mono, code { font-family: ui-monospace, monospace; font-size: 0.95em; white-space: pre-wrap; font-weight: 600; }
  .links { gap: 0.38rem; }
  .tag, .status { display: inline-flex; align-items: center; gap: 0.4rem; font-size: 0.8rem; padding: 0.16rem 0.55rem; border-radius: var(--radius-sm); background: var(--surface-subtle); font-weight: 500; max-width: 100%; }
  .status { color: var(--diff-add-fg); background: var(--diff-add-bg); border-radius: 1rem; }
  .status::before { content: ''; height: 6px; width: 6px; border-radius: 50%; background: currentColor; }
  .once { background: color-mix(in srgb, var(--warn) 9%, transparent); color: var(--warn); border-radius: 1rem; }
  article { padding: clamp(1rem, 3vw, 1.5rem); background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); margin-top: 1rem; }
  article p a { font-weight: 600; }
  strong { font-size: 1.05rem; }
  .focused { font-size: 1rem; }
  .focused > p:first-child { margin-top: 0; }
  details { color: var(--muted); font-size: 0.82rem; }
  article details { margin-top: 1rem; }
  summary { cursor: pointer; width: fit-content; }
  details[open] summary { margin-bottom: 0.4rem; }
  p { margin: 0.8rem 0; }
  span, small { color: var(--muted); font-size: 0.8rem; }
  .topbar-title-crumb { color: var(--fg); font-size: 14px; font-weight: 600; }
  .warning { color: var(--warn); }
  .notice { font-weight: 600; }
  .scope-note { display: block; margin-top: 0.55rem; }
  .actions { margin-top: 1.2rem; }
  table { width: 100%; border-collapse: collapse; table-layout: fixed; margin-top: 0.8rem; font-size: 0.88rem; }
  th, td { text-align: left; padding: 0.85rem 0.65rem; border-bottom: 1px solid var(--border); vertical-align: middle; }
  th { color: var(--muted); font-weight: 500; background: var(--surface-elevated); font-size: 0.8rem; padding-block: 0.52rem; }
  th:first-child { width: 34%; border-radius: var(--radius-sm) 0 0 var(--radius-sm); }
  th:last-child { width: 6rem; border-radius: 0 var(--radius-sm) var(--radius-sm) 0; }
  .directory th:last-child { width: 8.2rem; }
  td.action { text-align: right; }
  td small { display: block; margin: 0.1rem 0; }
  .identifier { margin-left: 2.7rem; }
  .subject + table { margin-top: 1.6rem; }
  @media(max-width: 959px) {
    .approvals { padding: 16px; }
    header { margin-bottom: 0.75rem; justify-content: space-between; }
    .toolbar { margin-top: 0; display: block; }
    .toolbar .search { margin-top: 0.5rem; width: 100%; }
    .toolbar { border: 0; }
  }
  @media(max-width: 540px) { .actions button { width: 100%; } }
  @container (max-width: 630px) {
    .toolbar { border: 0; }
    .toolbar .search, .heading .search { width: 100%; margin: 0.3rem 0; order: 3; }
    table, tbody { display: block; }
    thead { position: absolute; clip-path: inset(50%); height: 1px; overflow: hidden; }
    tr { display: grid; grid-template-columns: minmax(0, 1fr) auto; column-gap: 0.5rem; padding: 0.9rem 0; border-bottom: 1px solid var(--border); align-items: center; }
    td { grid-column: 1 / -1; padding: 0.18rem 0; border: 0; }
    td:first-child { grid-column: 1; }
    td.action { grid-column: 2; grid-row: 1; }
    td:not(:first-child):not(.action) { padding-left: 2.7rem; }
    td small { display: inline; margin-left: 0.3rem; }
    .identifier { display: block; }
    .directory .links::before { content: 'Your agents'; font-size: 0.8rem; color: var(--muted); }
  }
</style>
