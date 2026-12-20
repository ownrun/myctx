<script lang="ts">
  import { onMount } from 'svelte';
  import Icon from '../Icon.svelte';
  import SecretApprovals from './SecretApprovals.svelte';
  import { errorMessage, type ConfirmModalState } from '../types';
  import { accessHref } from '../lib/permalink';
  import { accessGroups, agentLabel, type Approval } from '../lib/secretAccess';

  type Agent = {
    id: string; name: string; client: string; issuer: string; seen: string;
    revision: number; selected: boolean; files: boolean; documents: string[]; circles: string[];
    tokens: { until: string; scopes: string[] }[];
  };
  type AgentDocument = {
    id: string; title: string; space: string; role: string; archived: boolean;
    has_secret: boolean; files: string[]; circles: string[];
  };
  type Page = { revision: number; circles: string[]; documents: AgentDocument[] };
  let { request, selected, connection, onNavigate, onRequestConfirm, sourcesEnabled, secretsEnabled, showRailExpand, onExpandRail, isDesktopRail = true, onOpenCommandPalette }: {
    request: <T>(path: string, options?: { method: 'POST' | 'PUT'; body: unknown }) => Promise<T>;
    selected: string;
    connection: string;
    onNavigate?: (href: string, replace?: boolean) => void;
    onRequestConfirm: (modal: ConfirmModalState) => void;
    secretsEnabled: boolean;
    sourcesEnabled: boolean;
    showRailExpand: boolean;
    onExpandRail: () => void;
    isDesktopRail?: boolean;
    onOpenCommandPalette?: () => void;
  } = $props();
  let agents = $state<Agent[]>([]);
  let approvals = $state<Approval[]>([]);
  type Inactive = { agent_id: string; name: string };
  let inactive = $state<Inactive[]>([]);
  let page = $state<Page | null>(null);
  // Older grants and the SQL demo can predate the first observed sign-in.
  const live = $derived(approvals.filter(r => !r.expires_at || Date.parse(r.expires_at) > now));
  const byAgent = $derived(new Map(accessGroups(live, 'agents').map(group => [group.id, group])));
  const agent = $derived(agents.find(a => a.id === selected));
  const accessRows = $derived(byAgent.get(selected)?.rows ?? live.filter(r => r.agent_id === selected));
  const fallback = $derived(accessRows[0]);
  const inactiveNames = $derived(new Set(inactive.map(row => row.agent_id)));
  let editing = $state(false);
  let name = $state('');
  let renaming = $state(false);
  async function rename() {
    if (!agent || !name.trim() || saving) return;
    saving = true;
    try {
      await request(url + '/' + agent.id + '/name', { method: 'PUT', body: { name: name.trim() } });
      renaming = false;
      await refresh();
    } catch (e) {
      error = errorMessage(e, 'Could not rename this agent.');
    } finally {
      saving = false;
    }
  }
  let limited = $state(false);
  let files = $state(true);
  let documents = $state<string[]>([]);
  let circles = $state<string[]>([]);
  let q = $state('');
  let offset = $state(0);
  let pending = $state(true);
  let saving = $state(false);
  let error = $state('');
  let message = $state('');
  let now = $state(Date.now());
  let seq = 0;
  let initialized = false;
  let prevSelected = '';
  const url = '/api/agents';
  const perPage = 50;

  function follow(event: MouseEvent & { currentTarget: HTMLAnchorElement }) {
    if (!onNavigate || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    const href = event.currentTarget.getAttribute('href');
    if (!href || !href.startsWith('/?')) return;
    event.preventDefault();
    onNavigate(href);
  }
  const directory = $derived.by(() => {
    const existing = new Set(agents.map(a => a.id));
    const list = agents.map(a => ({ id: a.id, name: a.name, agent: a as Agent | null }));
    for (const [id, group] of byAgent) {
      if (!existing.has(id)) list.push({ id, name: group.label, agent: null });
    }
    return list;
  });
  const matches = $derived(directory.filter(({ id, name, agent: a }) =>
    [name, a?.client, a?.issuer, byAgent.get(id)?.first.default_name].some(
      v => v?.toLowerCase().includes(q.toLowerCase().trim()))));
  function connected(a: Agent) {
    return a.tokens.some(t => Date.parse(t.until) > now);
  }
  function scopes(a: Agent) {
    return new Set(a.tokens.filter(t => Date.parse(t.until) > now).flatMap(t => t.scopes));
  }
  const active = $derived(agent ? scopes(agent) : new Set<string>());
  const empty = $derived(agent?.selected && !agent.documents.length && !agent.circles.length);
  const notes = $derived(!empty && active.has('context:read'));
  const downloads = $derived(!empty && active.has('vault:read'));
  const secrets = $derived(secretsEnabled && (notes || downloads));
  const granted = $derived(accessRows.filter(f => f.available && f.decision !== 'pending'));
  function date(s: string) { return new Date(s).toLocaleString(); }
  // Keep selections outside the current filter or page.
  function toggle(list: string[], id: string) {
    return list.includes(id) ? list.filter(v => v !== id) : [...list, id];
  }
  function access(row: AgentDocument) {
    if (agent && !connected(agent)) return 'Disconnected';
    const labels = [];
    const write = row.role !== 'read';
    if (notes) labels.push(write && active.has('context:write') ? 'Edit' : 'Read');
    if (downloads && !row.archived) {
      if (write && active.has('vault:write')) labels.push('Upload');
    }
    if (active.has('sharing:write') && row.role === 'owner') labels.push('Share');
    if (secrets && !row.archived && row.has_secret) {
      const allowed = accessRows.some(f => f.document_id === row.id && f.available && f.decision !== 'pending');
      labels.push(allowed ? 'Approved secrets' : 'Ask first');
    }
    return labels.join(' / ') || (downloads && !row.archived && row.files.length ? 'Files only' : 'No access');
  }
  async function browse(start = 0) {
    if (!agent) return;
    const id = ++seq;
    pending = true;
    error = '';
    try {
      const filter = new URLSearchParams({ q, offset: String(start), edit: String(editing) });
      const result = await request<Page>(url + '/' + selected + '?' + filter);
      if (seq !== id) return;
      if (result.revision !== agent.revision) throw new Error('Access changed. Refresh to review it.');
      offset = start;
      page = result;
    } catch (e) {
      if (seq === id) error = errorMessage(e, 'Could not load documents.');
    } finally {
      if (seq === id) pending = false;
    }
  }
  async function refresh() {
    seq++;
    editing = false;
    renaming = false;
    pending = true;
    error = '';
    q = '';
    page = null;
    try {
      agents = await request<Agent[]>(url);
      if (secretsEnabled) {
        approvals = await request<Approval[]>('/api/secret-approvals');
        if (!selected) {
          try {
            inactive = await request<Inactive[]>('/api/secret-agents/inactive');
          } catch (e) {
            inactive = [];
            error = errorMessage(e, 'Could not load saved names.');
          }
        }
      }
      if (selected && agent && connected(agent)) await browse();
      else if (selected && !agent && !fallback) throw new Error('This agent is unavailable.');
    } catch (e) {
      error = errorMessage(e, 'Could not load agent access.');
    } finally {
      pending = false;
    }
  }
  function edit(value: boolean) {
    if (!agent) return;
    editing = value;
    limited = agent.selected;
    files = agent.files;
    documents = agent.documents.slice();
    circles = agent.circles.slice();
    message = '';
    q = '';
    void browse();
  }
  async function save() {
    if (!agent || saving || pending) return;
    saving = true;
    error = '';
    try {
      await request(url + '/' + selected, { method: 'PUT', body: {
        revision: agent.revision, selected: limited, files,
        documents: limited ? documents : [], circles: limited ? circles : [],
      } });
      await refresh();
      message = 'Access updated.';
    } catch (e) {
      error = errorMessage(e, 'Could not update access.');
    } finally {
      saving = false;
    }
  }
  function forget(id: string, label: string) {
    onRequestConfirm({
      kind: 'custom', title: 'Forget ' + label + '?',
      body: 'This releases the saved name. Audit history stays available.',
      confirmLabel: 'Forget', danger: true,
      onConfirm: async () => {
        saving = true;
        try {
          await request('/api/secret-agents/' + id + '/forget', { method: 'POST', body: {} });
          await refresh();
        } catch (e) { error = errorMessage(e, 'Could not forget this agent.'); }
        finally { saving = false; }
      },
    });
  }
  onMount(() => {
    prevSelected = selected;
    initialized = true;
    void refresh();
    const timer = setInterval(() => now = Date.now(), 1000);
    const onFocus = () => {
      if (!pending && !saving && !editing && !renaming && !selected && !q) void refresh();
    };
    window.addEventListener('focus', onFocus);
    return () => {
      clearInterval(timer);
      window.removeEventListener('focus', onFocus);
    };
  });

  $effect(() => {
    const nextSelected = selected;
    if (!initialized || nextSelected === prevSelected) return;
    prevSelected = nextSelected;
    seq++;
    editing = false;
    renaming = false;
    error = '';
    message = '';
    q = '';
    offset = 0;
    page = null;
    if (nextSelected) {
      const target = agents.find((a) => a.id === nextSelected);
      if (target) {
        if (connected(target)) {
          void browse(0);
        }
      } else {
        void refresh();
      }
    } else if (!agents.length) {
      void refresh();
    }
  });
</script>

{#snippet secretList()}
  <SecretApprovals {request} {onNavigate} {onRequestConfirm} bind:rows={approvals}
    route={{ directory: 'agents', selected, connection }} />
{/snippet}

{#if isDesktopRail}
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

        <nav class="topbar-breadcrumbs topbar-breadcrumbs-primary" aria-label="Agents scope">
          {#if selected}
            <a class="topbar-crumb-btn" href="/?tab=agents" onclick={follow}>Agents</a>
            <span class="topbar-crumb-sep" aria-hidden="true">/</span>
            <span class="topbar-crumb-title">
              {agent?.name ?? (fallback ? agentLabel(fallback) : 'Agent')}
            </span>
          {:else}
            <span class="topbar-title-crumb">Agents</span>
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
        <button
          type="button"
          class="rail-icon-btn"
          aria-label="Refresh agents"
          title="Refresh"
          disabled={pending || saving}
          onclick={() => { message = ''; void refresh(); }}
        >
          <Icon name="refresh" size="sm" />
        </button>
      </div>
    </div>
  </div>
{/if}

<section class="agents">
  <header>
    {#if selected}
      <a href="/?tab=agents" onclick={follow}>All agents</a>
    {:else}
      <div class="heading-copy">
        <h1>Agents</h1>
        <p class="subtitle">Control which documents, ordinary files, and circles each connected AI assistant can access.</p>
      </div>
    {/if}
    {#if !isDesktopRail}
      <button class="icon-btn" aria-label="Refresh" title="Refresh" disabled={pending || saving} onclick={() => { message = ''; void refresh(); }}><Icon name="refresh" /></button>
    {/if}
  </header>
  {#if error}<p role="alert">{error}</p>{:else if message}<p role="status">{message}</p>{/if}
  {#if !selected}
    {#if directory.length}
      <label class="agent-filter-box">
        <Icon name="filter" size="sm" />
        <input type="search" placeholder="Filter agents..." aria-label="Filter agents" bind:value={q} />
      </label>
      <table>
        <thead>
          <tr><th>Agent</th><th>Document limit</th>{#if secretsEnabled}<th>Secrets</th>{/if}<th class="wide">Last seen</th></tr>
        </thead>
        <tbody>
          {#each matches as entry (entry.id)}
            {@const a = entry.agent}
            {@const group = byAgent.get(entry.id)}
            {@const href = accessHref('agents',entry.id)}
            <tr>
              <td>
                <a {href} onclick={follow}><strong><bdi>{entry.name}</bdi></strong></a>
                {#if a && !connected(a)}<small>Disconnected</small>{/if}
                {#if a && directory.some(other => other.id !== a.id && other.name === entry.name)}
                  <small>{a.client === 'external-as' ? a.issuer : a.client}</small>
                {/if}
                {#if inactiveNames.has(entry.id)}
                  <button class="btn btn-ghost btn-sm" disabled={saving} onclick={() => forget(entry.id,entry.name)}>Forget</button>
                {/if}
              </td>
              <td>{!a ? '-' : a.selected ? a.documents.length || a.circles.length ? 'Selected' : 'None' : 'All documents'}</td>
              {#if secretsEnabled}
                <td>
                  {#if group?.pending}<a {href} onclick={follow}>{group.pending} pending</a>
                  {:else if group?.granted}<a {href} onclick={follow}>{group.granted} approved</a>
                  {:else}None{/if}
                </td>
              {/if}
              <td class="wide">{a ? date(a.seen) : '-'}</td>
            </tr>
          {/each}
        </tbody>
      </table>
      {#if !matches.length}<p>No matching agents.</p>{/if}
    {:else if !pending && !error}
      <p>Connected agents appear here after their first request.</p>
    {/if}
    {@const older = inactive.filter(a => !directory.some(entry => entry.id === a.agent_id))}
    {#if older.length}
      <details><summary>Saved names ({older.length})</summary>
        {#each older as saved (saved.agent_id)}
          <p><bdi>{saved.name}</bdi> <button class="btn btn-sm" disabled={saving} onclick={() => forget(saved.agent_id,saved.name)}>Forget</button></p>
        {/each}
      </details>
    {/if}
  {:else if agent}
    <div class="row">
      <h1>{agent.name}</h1>
      {#if !editing && !renaming}
        {#if agent.client !== 'external-as'}
          <button class="btn btn-ghost" disabled={pending || saving} onclick={() => { name = agent?.name ?? ''; renaming = true; }}>Rename</button>
        {/if}
        <button class="btn" disabled={pending || saving || !!error} onclick={() => edit(true)}>Edit access</button>
      {/if}
    </div>
    {#if renaming}
      <form class="row" onsubmit={(e) => { e.preventDefault(); void rename(); }}>
        <input type="text" aria-label="Agent name" maxlength="80" bind:value={name}/>
        <button class="btn" disabled={saving || !name.trim()}>Save name</button>
        {#if fallback?.default_name && fallback.custom_name}
          <button type="button" class="btn" disabled={saving} onclick={() => { name = fallback?.default_name ?? ''; void rename(); }}>Reset to {fallback.default_name}</button>
        {/if}
        <button type="button" class="btn" disabled={saving} onclick={() => { renaming = false; error = ''; }}>Cancel</button>
      </form>
    {/if}
    {#if agent.client === 'external-as'}
      <p>These limits apply to all unidentified apps on this account.</p>
    {:else if editing}
      <p>Changes apply to this agent on all devices using this account.</p>
    {/if}
    <details>
      <summary>Sign-in and permissions</summary>
      <p>{agent.issuer} / {agent.client}</p>
      <p>Last seen {date(agent.seen)}. Permissions reflect tokens seen here until their expiry. Signing out or revoking a token can end access sooner.</p>
      {#each agent.tokens.filter(t => Date.parse(t.until) > now) as token}
        <p><code>{token.scopes.join(', ') || 'No permissions'}</code><small>Expires {date(token.until)}</small></p>
      {/each}
    </details>
    {#if editing}
      <fieldset disabled={saving}>
        <legend>Document access</legend>
        <label><input type="radio" bind:group={limited} value={false} /> All documents I can access</label>
        <label><input type="radio" bind:group={limited} value={true} /> Only selected documents and circles</label>
        {#if limited}
          <p>Includes future documents in these circles. The agent cannot create documents, change sharing or use external sources.</p>
          <div class="row">
            {#each page?.circles ?? [] as circle}
              <label><input type="checkbox" checked={circles.includes(circle)} onchange={() => circles = toggle(circles, circle)} /> {circle}</label>
            {/each}
          </div>
          <p>{documents.length} {documents.length === 1 ? 'document' : 'documents'} and {circles.length} {circles.length === 1 ? 'circle' : 'circles'} selected. {#if !documents.length && !circles.length}<strong>No documents will be accessible.</strong>{/if}</p>
          <p>Saving removes secret approvals and requests for excluded documents.</p>
        {/if}
        <label><input type="checkbox" bind:checked={files} /> Allow ordinary files</label>
        <small>Secret files and fields still require your approval.</small>
        <div class="row actions">
          <button class="btn btn-primary" disabled={pending || !page || !!error} onclick={save}>Save access</button>
          <button class="btn" onclick={() => edit(false)}>Cancel</button>
        </div>
      </fieldset>
    {:else}
      {#if !connected(agent)}
        <p><strong>Disconnected</strong> &middot; Last seen {date(agent.seen)}</p>
        <p>Saved limits and approvals apply when this agent reconnects.</p>
      {:else}
      <div class="summary">
        <div>Documents<strong>{notes && active.has('context:write') ? 'Read and edit' : notes ? 'Read' : 'No access'}</strong></div>
        <div>Ordinary files<strong>{downloads && active.has('vault:write') ? 'Read and upload' : downloads ? 'Read' : 'No access'}</strong></div>
        {#if secretsEnabled}
          <div>Secrets<strong>{secrets ? granted.length ? granted.length + ' approved' : 'Ask first' : 'No access'}</strong></div>
        {/if}
      </div>
      {#if sourcesEnabled && active.has('sources:read')}
        <p>Connected sources can be {active.has('sources:write') ? 'read and managed' : 'read'}.</p>
      {/if}
      {/if}
      {#if empty}
        <p>No documents or circles selected. This agent cannot access your documents.</p>
      {:else if agent.selected}
        <p>Selected documents only. {#if agent.circles.length}Included through {agent.circles.join(', ')}.{/if}</p>
      {:else}<p>All documents you can access, subject to your role on each one.</p>{/if}
      {#if secretsEnabled}
        {@render secretList()}
      {/if}
    {/if}
    {#if editing ? limited : connected(agent)}
      <h2>{editing ? 'Select documents' : 'Documents in scope'}</h2>
      <form onsubmit={(e) => { e.preventDefault(); void browse(); }} class="row">
        <input type="search" aria-label="Search documents" placeholder="Title or space" bind:value={q} />
        <button class="btn" disabled={pending || saving}>Search</button>
      </form>
      {#if page && !pending}
        <table>
          <thead><tr><th>Document</th><th>{editing ? 'Included by' : 'Access'}</th></tr></thead>
          <tbody>
            {#each page.documents.slice(0,perPage) as row (row.id)}
              {@const included = row.circles.filter(c => circles.includes(c))}
              <tr><td>
                {#if editing}
                  <input type="checkbox" aria-label={'Include ' + row.title} checked={documents.includes(row.id)} onchange={() => documents = toggle(documents, row.id)} disabled={saving} />
                  <a href={'/?document=' + row.id} target="_blank" rel="noopener noreferrer">{row.title}</a>
                {:else}
                  <a href={'/?document=' + row.id} onclick={follow}>{row.title}</a>
                {/if}
                <small>{row.space}{row.archived ? ' / Archived' : ''}</small>
              </td><td>
                {#if editing}
                  {[...included, ...(documents.includes(row.id) ? ['Direct'] : [])].join(', ') || 'Excluded'}
                {:else}
                  {access(row)}
                  {#if downloads && !row.archived && row.files.length}
                    <details>
                      <summary>{row.files.length} {row.files.length === 1 ? 'file' : 'files'}</summary>
                      {#each row.files as filename}<small>{filename}</small>{/each}
                    </details>
                  {/if}
                {/if}
              </td></tr>
            {/each}
          </tbody>
        </table>
        {#if !page.documents.length}<p>No matching documents.</p>{/if}
        {#if offset || page.documents.length > perPage}
          <div class="row actions">
            <button class="btn" disabled={!offset} onclick={() => browse(offset - perPage)}>Previous</button>
            <button class="btn" disabled={page.documents.length <= perPage} onclick={() => browse(offset + perPage)}>Next</button>
          </div>
        {/if}
      {/if}
    {/if}
  {:else if fallback && secretsEnabled}
    <h1><bdi>{agentLabel(fallback)}</bdi></h1>
    {@render secretList()}
  {/if}
  {#if pending}<p role="status">Loading access...</p>{/if}
</section>

<style>
  .agents { width: 100%; max-width: var(--page-max-width, 1160px); margin: 0 auto 2rem; padding: 24px 28px 72px; font-size: 0.9rem; line-height: 1.5; overflow-wrap: anywhere; }
  header, .row { display: flex; align-items: center; gap: 0.7rem; flex-wrap: wrap; }
  header { align-items: flex-start; flex-wrap: nowrap; }
  header, .actions, form { margin-bottom: 1.1rem; }
  header > :last-child { margin-left: auto; flex-shrink: 0; }
  .heading-copy { margin: 0 auto 0 0; display: flex; flex-direction: column; gap: 4px; flex: 1; min-width: 0; }
  h1 { font-size: 26px; margin: 0; letter-spacing: -0.035em; line-height: 1.2; }
  .subtitle { margin: 0; font-size: 13px; color: var(--muted); line-height: 1.45; }
  h2 { margin: 0.6rem auto 0.6rem 0; font-size: 1rem; }
  p, summary, small { color: var(--muted); }
  small { display: block; }
  a, strong { color: var(--fg); text-underline-offset: 0.18em; }
  label, summary { cursor: pointer; }
  input[type="search"], input[type="text"] { min-width: 0; width: min(17rem,100%); border: 1px solid var(--border-input); border-radius: var(--radius); padding: 0.55rem; background: var(--surface); color: var(--fg); }
  .agent-filter-box { display: inline-flex; align-items: center; gap: 0.45rem; height: 2.1rem; width: min(17rem, 100%); padding: 0 0.65rem; border: 1px solid var(--border-input); border-radius: var(--radius-sm); background: var(--input-bg); color: var(--muted); margin: 0 0 0.6rem; }
  .agent-filter-box:focus-within { outline: 2px solid var(--focus); }
  .agent-filter-box input[type="search"] { border: 0; padding: 0; background: transparent; outline: none; width: 100%; font: inherit; font-size: 0.83rem; }
  table { border-collapse: collapse; width: 100%; table-layout: fixed; }
  td, th { text-align: left; padding: 0.8rem 0.4rem; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 500; }
  th:first-child { width: 38%; }
  fieldset { min-width: 0; border-radius: var(--radius); border: 1px solid var(--border); margin: 1rem 0; padding: 1rem; }
  label { display: flex; align-items: center; gap: 0.5rem; margin: 0.5rem 0; }
  .actions { margin: 1rem 0 0; }
  .summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(10rem, 1fr)); border-block: 1px solid var(--border); margin: 1.25rem 0; }
  .summary div { padding: 0.9rem 0; color: var(--muted); }
  .summary strong { display: block; }
  [role="alert"] { color: var(--danger); }
  @media (max-width: 760px) {
    .agents { padding: 20px 16px; }
    .wide { display: none; }
    .summary { grid-template-columns: 1fr; }
    .summary div { display: flex; justify-content: space-between; padding: 0.45rem; }
  }
</style>
