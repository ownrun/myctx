<script lang="ts">
  import { onMount, tick } from 'svelte';
  import { errorMessage, type ConfirmModalState } from '../types';
  import Icon from '../Icon.svelte';
  import { accessHref, type AccessRoute } from '../lib/permalink';
  import { accessGroups, agentLabel, deadline, fieldLabel, expireApprovals, grantView, searchGroups, timeLeft, type Approval } from '../lib/secretAccess';

  let { request, route, onNavigate, focusId, onRequestConfirm, showRailExpand, onExpandRail }: {
    request: <T>(path: string, options?: { method: 'POST' | 'PUT'; body: unknown }) => Promise<T>;
    route: AccessRoute;
    onNavigate: (href: string, replace?: boolean) => void;
    focusId: string;
    showRailExpand: boolean;
    onExpandRail: () => void;
    onRequestConfirm: (modal: ConfirmModalState) => void;
  } = $props();

  type InactiveAgent = { agent_id: string; name: string };
  let inactive = $state<InactiveAgent[]>([]);
  let rows = $state<Approval[]>([]);
  let search = $state('');
  const { directory, selected, connection } = $derived(route);
  let directorySearch = $state('');
  let sharedLink = '';
  const byAgent = $derived(directory === 'agents');
  const groups = $derived(accessGroups(rows, directory));
  const matches = $derived(searchGroups(groups, directorySearch));
  const group = $derived(groups.find((g) => g.id === selected));
  const scoped = $derived((group?.rows ?? []).filter((r) => !connection || r.connection_id === connection));
  const name = $derived(group?.label ?? '');
  let editingAgent = $state('');
  let draftName = $state('');
  let nameInput = $state<HTMLInputElement>();
  let nameError = $state('');
  const pending = $derived(rows.filter((r) => r.decision === 'pending').length);
  const grants = $derived(grantView(group?.rows ?? [], connection, search));
  const showTools = $derived(grants.selected.length > 1 || search.length > 0);
  const requests = $derived(focusId ? rows.filter((r) => r.id === focusId) : scoped.filter((r) => r.decision === 'pending'));
  let now = $state(Date.now());
  let busy = $state(false);
  let message = $state('');
  let error = $state('');
  const path = '/api/secret-approvals';

  function follow(event: MouseEvent & { currentTarget: HTMLAnchorElement }) {
    if (event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    const href = event.currentTarget.getAttribute('href');
    if (!href) return;
    editingAgent = '';
    if (event.currentTarget.closest('nav')) directorySearch = '';
    message = '';
    search = '';
    onNavigate(href);
  }

  function replaceRows(next: Approval[]) {
    now = Date.now();
    rows = next;
    if (sharedLink) {
      const field = rows.find((r) => r.id === sharedLink && r.decision !== 'pending');
      if (!field) message = 'This grant is no longer available.';
      sharedLink = '';
      onNavigate(accessHref('fields', field?.field_id), true);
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
      busy = false;
    }
  }

  function forgetAgent(agent: InactiveAgent) {
    onRequestConfirm({
      kind: 'custom',
      title: 'Forget ' + agent.name + '?',
      body: 'This releases the saved name. Future requests get a new default name. Audit history stays available.',
      confirmLabel: 'Forget',
      danger: true,
      onConfirm: async () => {
        busy = true;
        error = '';
        message = '';
        try {
          await request('/api/secret-agents/' + agent.agent_id + '/forget', { method: 'POST', body: {} });
          await refresh();
        } catch (err) {
          error = errorMessage(err, 'Unable to forget this agent.');
        } finally {
          busy = false;
        }
      },
    });
  }

  async function editName(row: Approval) {
    nameError = '';
    draftName = agentLabel(row);
    editingAgent = row.agent_id;
    await tick();
    nameInput?.select();
  }

  async function saveName(row: Approval, value: string) {
    if (busy || !value.trim() || editingAgent !== row.agent_id) return;
    busy = true;
    nameError = '';
    try {
      await request('/api/secret-agents/' + row.agent_id + '/name', {
        method: 'PUT', body: { name: value.trim() },
      });
      editingAgent = '';
      directorySearch = '';
      await refresh();
    } catch (err) {
      nameError = errorMessage(err, 'Unable to save this name.');
    } finally {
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
    const scope = !byAgent ? 'to ' + JSON.stringify(target.key) + ' on ' + (target.title ?? 'this document')
      : 'for ' + name + (connection ? ' requested with this token' : ' across all sign-ins');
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
    if (!focusId) {
      sharedLink = /^#shared-([0-9a-f-]{36})$/.exec(window.location.hash)?.[1] ?? '';
    }
    void refresh();
    const onFocus = () => { if (!busy) void refresh(); };
    window.addEventListener('focus', onFocus);
    return () => window.removeEventListener('focus', onFocus);
  });

  // Refresh saved names on directory entry and when an approval expires.
  // The primary access list stays usable if this secondary request fails.
  $effect(() => {
    if (busy || focusId || selected || !byAgent) return;
    const active = new Set(rows.map((row) => row.agent_id));
    let stale = false;
    void request<InactiveAgent[]>('/api/secret-agents/inactive').then((saved) => {
      if (!stale) inactive = saved.filter((agent) => !active.has(agent.agent_id));
    }).catch((err) => {
      if (!stale) error = errorMessage(err, 'Unable to load inactive agents.');
    });
    return () => { stale = true; };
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
  {@const label = directoryView ? (byAgent ? 'Search agents' : 'Search shared secrets') : (byAgent ? 'Search secrets' : 'Search agents')}
  <label class="search">
    <Icon name="search" size="sm" />
    {#if directoryView}
      <input type="search" aria-label={label} placeholder={label} bind:value={directorySearch} />
    {:else}
      <input type="search" aria-label={label} placeholder={label} bind:value={search} />
    {/if}
  </label>
{/snippet}

{#snippet documentLink(row: Approval)}
  {#if row.title}
    <a class="document" href={'/?item=' + row.item_id}><bdi>{row.title}</bdi></a>
    <small><bdi>{row.space}</bdi></small>
  {:else}
    <span>Document unavailable</span>
  {/if}
{/snippet}

{#snippet renameAgent(row: Approval)}
  {#if row.default_name && row.can_remember}
    {#if editingAgent === row.agent_id}
      <form class="rename" onsubmit={(e) => { e.preventDefault(); void saveName(row, draftName); }}>
        <label>
          Agent name
          <input bind:this={nameInput} bind:value={draftName} maxlength="80" required
            autocomplete="off" placeholder={row.default_name} disabled={busy}
            onkeydown={(e) => { if (e.key === 'Escape') editingAgent = ''; }} />
        </label>
        <div class="rename-actions">
          <button class="btn btn-sm btn-primary" type="submit" disabled={busy || !draftName.trim()}>Save</button>
          <button class="btn btn-sm" type="button" disabled={busy} onclick={() => editingAgent = ''}>Cancel</button>
          {#if row.custom_name}
            <button class="btn btn-ghost btn-sm" type="button" disabled={busy}
              onclick={() => saveName(row, row.default_name!)}>Reset to {row.default_name}</button>
          {/if}
        </div>
        {#if !focusId}<small>This name applies across devices using this account and client ID.</small>{/if}
        {#if nameError}<div class="warning" role="alert">{nameError}</div>{/if}
      </form>
    {:else}
      <button type="button" class="rename-button" disabled={busy} onclick={() => editName(row)}>Rename</button>
    {/if}
  {/if}
{/snippet}

{#snippet agentInfo(row: Approval)}
  <details>
    <summary>Agent details</summary>
    {#if row.custom_name}<div>Default name <bdi>{row.default_name}</bdi></div>{/if}
    {#if row.reported_name}<div>Self-reported name <bdi>{row.reported_name}</bdi></div>{/if}
    {#if row.can_remember}<div>Client ID <bdi>{row.client_id}</bdi></div>{/if}
    <div>Provider <bdi>{row.issuer}</bdi></div>
  </details>
{/snippet}

<section class="approvals" class:review={!!focusId} aria-label="Agent access to secrets">
  <header>
    {#if showRailExpand}
      <button class="icon-btn" aria-label="Show navigation sidebar" onclick={onExpandRail}><Icon name="sidebar" size="sm" /></button>
    {/if}
    <h1>Secret access</h1>
    {#if !focusId || error}
      <button class="icon-btn" aria-label="Refresh" title="Refresh" disabled={busy} onclick={refresh}><Icon name="refresh" /></button>
    {/if}
  </header>
  {#if !focusId}
    <div class="toolbar">
      <nav aria-label="Browse access">
        <a href={accessHref('agents')} aria-current={byAgent ? 'page' : undefined} onclick={follow}>Agents{#if pending} <span class="pending">{pending} pending</span>{/if}</a>
        <a href={accessHref('fields')} aria-current={!byAgent ? 'page' : undefined} onclick={follow}>Shared secrets</a>
      </nav>
      {#if !selected && groups.length}{@render searchBox(true)}{/if}
    </div>
  {/if}
  <div aria-live="polite">
    {#if error}<p class="warning">{error}</p>
    {:else if message}<p class="notice">{message}</p>
    {:else if busy && !rows.length}<p>Loading access...</p>{/if}
  </div>
  {#if !focusId && !selected}
    {#if matches.length}
      <table class="directory" class:by-agent={byAgent} aria-label={byAgent ? 'Agents' : 'Shared secrets'}>
        <thead>
          <tr><th>{byAgent ? 'Agent' : 'Secret'}</th>
            {#if !byAgent}<th>Document</th>{/if}
            <th>{byAgent ? 'Can read' : 'Shared with'}</th>
            <th aria-label="Actions"></th></tr>
        </thead>
        <tbody>
          {#each matches as entry (entry.id)}
            {@const row = entry.first}
            {@const href = accessHref(directory, entry.id)}
            {@const title = byAgent ? entry.label : fieldLabel(row.key)}
            <tr>
              <td>
                <a class="entity" {href} onclick={follow}>
                  <span class="symbol"><Icon name={byAgent ? 'user' : 'key'} size="sm" /></span>
                  <bdi class:mono={!byAgent}>{title}</bdi>
                </a>
                {#if byAgent && groups.some(g => g.id !== entry.id && g.label === title)}
                  <small class="identifier">{row.can_remember ? row.client_id : row.issuer}</small>
                {/if}
                {#if byAgent && entry.pending}<a {href} class="pending" onclick={follow}>{entry.pending} pending</a>{/if}
              </td>
              {#if !byAgent}<td>{@render documentLink(row)}</td>{/if}
              <td>
                <div class="links">
                  {#each entry.related.slice(0, 3) as item}
                    <a class="tag" class:mono={byAgent} href={byAgent ? accessHref('fields', item.field_id) : accessHref('agents', item.agent_id)}
                      title={byAgent ? item.title ?? undefined : item.client_id} onclick={follow}>
                      <bdi>{byAgent ? fieldLabel(item.key) : agentLabel(item)}{#if byAgent && entry.related.some(r => r !== item && r.key === item.key)} &middot; {item.title ?? item.space}{/if}</bdi>
                    </a>
                  {:else}
                    <span>No access yet</span>
                  {/each}
                  {#if entry.related.length > 3}<a {href} onclick={follow}>+{entry.related.length - 3} more</a>{/if}
                </div>
              </td>
              <td class="action"><a class="open" {href} onclick={follow}>View access <Icon name="chevron" size="sm" /></a></td>
            </tr>
          {/each}
        </tbody>
      </table>
    {:else if groups.length}
      <p>No matches. <button class="btn btn-ghost btn-sm" onclick={() => directorySearch = ''}>Clear search</button></p>
    {:else if !busy && !error && !(byAgent && inactive.length)}
      <div class="empty">
        <Icon name={byAgent ? 'users' : 'lock'} />
        <strong>{byAgent ? 'No agent requests or access' : 'No shared secrets'}</strong>
        <span>{byAgent ? 'When an agent asks to read a secret, you can review it here.' : 'Fields appear here when you allow an agent to read them.'}</span>
      </div>
    {/if}
    {#if byAgent && inactive.length}
      <details class="inactive" open={!groups.length}>
        <summary>Inactive agents ({inactive.length})</summary>
        <p>These agents have no pending requests or access. Forget an agent to release its saved name.</p>
        {#each inactive as agent (agent.agent_id)}
          <div>
            <bdi>{agent.name}</bdi>
            <button type="button" class="btn btn-sm" disabled={busy}
              aria-label={'Forget ' + agent.name} onclick={() => forgetAgent(agent)}>Forget</button>
          </div>
        {/each}
      </details>
    {/if}
  {:else if !focusId}
    <a class="back" href={accessHref(directory, connection ? selected : '')} onclick={follow}>
      <Icon name="arrow-left" size="sm" /> {connection ? 'All access for this agent' : byAgent ? 'All agents' : 'All shared secrets'}
    </a>
    {#if group && scoped.length}
      {@const row = scoped[0]!}
      <div class="subject">
        <span class="symbol"><Icon name={byAgent ? 'user' : 'key'} /></span>
        <div>
          <div class="agent-heading">
            <h2><bdi class:mono={!byAgent}>{byAgent ? name : fieldLabel(row.key)}</bdi></h2>
            {#if byAgent}{@render renameAgent(row)}{/if}
          </div>
          {#if byAgent}
            {@render agentInfo(row)}
          {:else}
            {@render documentLink(row)}
          {/if}
        </div>
      </div>
      {#if connection}<p>Showing requests made with the same access token. Persistent access applies across sign-ins.</p>{/if}
    {:else if !busy && !error && !message}
      <p>No active access or requests remain here for this account.</p>
    {/if}
  {/if}
  {#if !focusId && requests.length}<h3>Pending requests</h3>{/if}
  {#each requests as row (row.id)}
    {@const pendingRead = row.decision === 'pending'}
    <article class:focused={row.id === focusId}>
      {#if !focusId}
        <a class="review-link" href={'/?tab=secrets#approval-' + row.id}>Review request <Icon name="arrow-right" size="sm" /></a>
      {:else if !pendingRead}
        <strong>{row.decision === 'once' ? 'One read available' : 'Always allowed'}</strong>
        {#if row.expires_at}<span> &middot; {timeLeft(row.expires_at, now) ?? 'No time'} left</span>{/if}
      {/if}
      <p>
        <a href={accessHref('agents', row.agent_id)}><bdi>{agentLabel(row)}</bdi></a>
        {row.decision === 'pending' ? ' wants to read ' : ' can read '}
        {#if row.decision === 'pending'}
          <code><bdi>{fieldLabel(row.key)}</bdi></code>
        {:else}
          <a href={accessHref('fields', row.field_id)}><code><bdi>{fieldLabel(row.key)}</bdi></code></a>
        {/if}
        from
        <a href={'/?item=' + row.item_id} target="_blank" rel="noopener noreferrer">
          <bdi>{row.space ?? 'Unavailable'} / {row.title ?? row.item_id}</bdi>
        </a>
      </p>
      {#if pendingRead}
        {#if !row.available}
          <p class="warning">This field is missing, changed or inaccessible.</p>
        {:else if row.nested}
          <p class="warning">This includes all values inside the selected field.</p>
        {/if}
        <div class="actions">
          {#if row.available}
            <button class="btn btn-primary" disabled={busy} onclick={() => decide(row, 'once')}>Allow once</button>
            {#if row.can_remember}
              <button class="btn" disabled={busy}
                onclick={() => decide(row, 'always')}>Always allow</button>
            {/if}
          {/if}
          <button class="btn btn-ghost" disabled={busy} onclick={() => decide(row, 'deny')}>Deny</button>
        </div>
        {#if row.available && row.can_remember}
          <small class="scope-note">Always allow covers every device using this account and client ID.</small>
        {/if}
      {:else}
        <div class="actions">
          <button class="btn btn-sm" disabled={busy} onclick={() => decide(row, 'revoke')}>Revoke access</button>
        </div>
      {/if}
      <details>
        <summary>Details</summary>
        {#if focusId && row.default_name}
          <div class="agent-heading">
            {#if editingAgent !== row.agent_id}<bdi>{agentLabel(row)}</bdi>{/if}
            {@render renameAgent(row)}
          </div>
        {/if}
        {#if row.expires_at}
          <div>{pendingRead ? 'Request expires' : 'Access expires'} <time datetime={row.expires_at}>{deadline(row.expires_at)}</time></div>
        {/if}
        {#if row.decision === 'always'}
          <div>Access ends if you revoke it, the secret changes or you lose access to the document.</div>
        {:else if pendingRead && row.available && !row.can_remember}
          <div>Only one read is available because the provider did not identify a unique OAuth client.</div>
        {/if}
        {#if row.reported_name}<div>Self-reported name <bdi>{row.reported_name}</bdi></div>{/if}
        {#if row.can_remember}<div>Client ID <bdi>{row.client_id}</bdi></div>{/if}
        <div>Provider <bdi>{row.issuer}</bdi></div>
        {#if row.granted_at}<div>Approved <time datetime={row.granted_at}>{deadline(row.granted_at)}</time></div>{/if}
        <div>Requested <time datetime={row.requested_at}>{deadline(row.requested_at)}</time></div>
        {#if !connection && rows.some(r => r.id !== row.id && r.connection_id === row.connection_id)}
          <a href={accessHref('agents', row.agent_id, row.connection_id)}>View requests from the same token</a>
        {/if}
      </details>
    </article>
  {/each}
  {#if focusId}<a class="back" href="/?tab=secrets"><Icon name="arrow-left" size="sm" /> All agents</a>{/if}
  {#if !focusId && grants.selected.length}
    {#if showTools || requests.length}
      <div class="heading">
        <h3>{byAgent ? 'Granted access' : 'Agents with access'}</h3>
        {#if showTools}{@render searchBox(false)}{/if}
        {#if grants.selected.length > 1}
          <button class="btn btn-sm btn-danger" disabled={busy} onclick={confirmRevoke}>Revoke all</button>
        {/if}
      </div>
    {/if}
    {#if grants.visible.length}
      <table aria-label="Granted secret access">
        <thead>
          <tr><th>{byAgent ? 'Secret' : 'Agent'}</th>{#if byAgent}<th>Document</th>{/if}<th>Access</th><th aria-label="Actions"></th></tr>
        </thead>
        <tbody>
          {#each grants.visible as row (row.id)}
            <tr>
              <td>
                <a class="entity" href={byAgent ? accessHref('fields', row.field_id) : accessHref('agents', row.agent_id)} onclick={follow}>
                  <span class="symbol"><Icon name={byAgent ? 'key' : 'user'} size="sm" /></span>
                  <bdi class:mono={byAgent}>{byAgent ? fieldLabel(row.key) : agentLabel(row)}</bdi>
                </a>
                {#if !byAgent && scoped.some(r => r.agent_id !== row.agent_id && agentLabel(r) === agentLabel(row))}
                  <small class="identifier">{row.can_remember ? row.client_id : row.issuer}</small>
                {/if}
                {#if !row.available}<small class="warning">Currently unavailable</small>{/if}
              </td>
              {#if byAgent}<td>{@render documentLink(row)}</td>{/if}
              <td>
                <a class="status" class:once={row.decision === 'once'} href={'/?tab=secrets#approval-' + row.id}>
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
  .approvals { width: 100%; max-width: 1120px; padding: 40px 48px; container-type: inline-size; margin: 0 auto 1.5rem; font-size: 0.9rem; line-height: 1.55; overflow-wrap: anywhere; }
  .approvals.review { max-width: 43rem; }
  header, .toolbar, nav, .heading, .actions, .links, .subject { display: flex; align-items: center; gap: 0.65rem; flex-wrap: wrap; }
  h1 { margin: 0 auto 0 0; font-size: 26px; letter-spacing: -0.035em; }
  h2 { margin: 0; font-size: 1.25rem; letter-spacing: -0.02em; }
  h3 { font-size: 1rem; margin: 1.65rem 0 0.6rem; }
  .heading { margin-top: 1.65rem; }
  .heading h3 { margin: 0 auto 0 0; }
  .toolbar { margin: 1.35rem 0 1rem; justify-content: space-between; border-bottom: 1px solid var(--border); }
  nav { gap: 1.5rem; }
  nav a { display: flex; gap: 0.4rem; align-items: center; text-decoration: none; color: var(--muted); font-weight: 600; padding: 0.6rem 0 0.8rem; margin-bottom: -1px; border-bottom: 2px solid transparent; }
  nav a[aria-current="page"] { color: var(--fg); border-color: currentColor; }
  .search { display: flex; align-items: center; gap: 0.4rem; border: 1px solid var(--border-input); padding: 0 0.65rem; background: var(--surface); border-radius: var(--radius); color: var(--muted); height: 2.1rem; width: 15rem; max-width: 100%; }
  .toolbar .search { margin-bottom: 0.6rem; }
  .search:focus-within { outline: 2px solid var(--focus); }
  .search input { background: none; color: var(--fg); border: 0; outline: none; min-width: 0; flex: 1; font: inherit; font-size: 0.83rem; }
  a, code { color: var(--fg); }
  a { text-underline-offset: 0.19em; }
  a:not(:hover) { text-decoration: none; }
  a:hover { text-decoration: underline; }
  .back, .open, .review-link { display: inline-flex; align-items: center; gap: 0.35rem; font-size: 0.84rem; font-weight: 500; }
  .back { color: var(--muted); margin: 0.4rem 0 1.25rem; }
  article + .back { margin-top: 1.25rem; }
  .subject { align-items: start; gap: 0.85rem; flex-wrap: nowrap; }
  .subject .symbol { width: 2.8rem; height: 2.8rem; border-radius: 12px; margin-top: 0.15rem; }
  .subject small::before { content: ' / '; }
  .agent-heading, .rename-actions { display: flex; align-items: center; gap: 0.5rem; flex-wrap: wrap; }
  .rename-button { background: transparent; color: var(--muted); font: inherit; font-size: 0.82rem; border: 0; cursor: pointer; padding: 0.2rem 0.35rem; }
  .rename-button:hover { color: var(--fg); text-decoration: underline; }
  .rename { display: grid; gap: 0.55rem; flex-basis: 100%; width: min(100%, 25rem); min-width: 0; margin-bottom: 0.5rem; }
  .rename label { display: grid; gap: 0.25rem; color: var(--fg); font-size: 0.85rem; }
  .rename input { min-width: 0; border: 1px solid var(--border-input); border-radius: var(--radius-sm); background: var(--surface); color: var(--fg); font: inherit; padding: 0.5rem; }
  .rename .btn { white-space: normal; height: auto; min-height: 2rem; overflow-wrap: anywhere; }
  .subject .document { font-size: 0.85rem; }
  .symbol { background: var(--surface-subtle); border-radius: var(--radius); display: inline-grid; place-items: center; width: 2rem; height: 2rem; flex: none; color: var(--muted); }
  .entity { display: inline-flex; align-items: center; gap: 0.7rem; font-weight: 600; max-width: 100%; }
  .entity bdi, .subject > div { min-width: 0; }
  .mono, code { font-family: ui-monospace, monospace; font-size: 0.95em; white-space: pre-wrap; font-weight: 600; }
  .links { gap: 0.38rem; }
  .tag, .pending, .status { display: inline-flex; align-items: center; gap: 0.4rem; font-size: 0.8rem; padding: 0.16rem 0.55rem; border-radius: var(--radius-sm); background: var(--surface-subtle); font-weight: 500; max-width: 100%; }
  .status { color: var(--diff-add-fg); background: var(--diff-add-bg); border-radius: 1rem; }
  .status::before { content: ''; height: 6px; width: 6px; border-radius: 50%; background: currentColor; }
  .pending, .once { background: color-mix(in srgb, var(--warn) 9%, transparent); color: var(--warn); border-radius: 1rem; }
  td .pending { margin-left: 0.45rem; }
  .empty { text-align: center; display: grid; gap: 0.5rem; justify-items: center; margin: 5rem auto; }
  article { padding: clamp(1rem, 3vw, 1.5rem); background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); margin-top: 1rem; }
  article p a { font-weight: 600; }
  strong { font-size: 1.05rem; }
  .focused { font-size: 1rem; }
  .focused > p:first-child { margin-top: 0; }
  details { color: var(--muted); font-size: 0.82rem; }
  .inactive { margin-top: 1.5rem; }
  .inactive > div { display: flex; align-items: center; justify-content: space-between; padding: 0.6rem 0; border-top: 1px solid var(--border); color: var(--fg); }
  article details { margin-top: 1rem; }
  summary { cursor: pointer; width: fit-content; }
  details[open] summary { margin-bottom: 0.4rem; }
  p { margin: 0.8rem 0; }
  span, small { color: var(--muted); font-size: 0.8rem; }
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
    h1 { position: absolute; clip-path: inset(50%); width: 1px; height: 1px; overflow: hidden; }
    header { float: right; margin-left: 0.4rem; }
    .toolbar { margin-top: 0; display: block; }
    .toolbar .search { margin-top: 0.5rem; width: 100%; }
    nav { border-bottom: 1px solid var(--border); }
    .toolbar { border: 0; }
  }
  @media(max-width: 540px) { .actions button { width: 100%; } }
  @container (max-width: 630px) {
    .toolbar { border: 0; }
    nav { gap: 1rem; border-bottom: 1px solid var(--border); }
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
    .directory.by-agent .links:has(.tag)::before { content: 'Can read'; font-size: 0.8rem; color: var(--muted); }
    .directory:not(.by-agent) .links::before { content: 'Shared with'; font-size: 0.8rem; color: var(--muted); }
  }
</style>
