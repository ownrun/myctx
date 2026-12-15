<script lang="ts">
  import Icon from './Icon.svelte';
  import {
    copyValue,
    formatActivityKeyChip,
    formatActivitySentence,
    formatRelativeFuture,
    formatRelativePast,
    isAuditAuth,
    isAuditError,
    isAuditSource,
    type AuditFilter,
    type AuthInfoResponse,
    type McpSessionView,
  } from './types';

  interface Props {
    section: 'account' | 'ai' | 'activity';
    data: AuthInfoResponse | null;
    user: string;
    displayName?: string;
    targetSpace: string;
    sourcesEnabled: boolean;
    loading: boolean;
    error: string | null;
    sourceNames: Map<string, string>;
    revokingSessionId: string | null;
    revokingAll: boolean;
    auditFilter: AuditFilter;
    onAuditFilterChange: (filter: AuditFilter) => void;
    onRefresh: () => void;
    onRequestRevokeSession: (session: McpSessionView) => void;
    onRequestRevokeAll: (count: number) => void;
    onCopyError: () => void;
  }

  let {
    section,
    data,
    user,
    displayName = '',
    targetSpace,
    sourcesEnabled,
    loading,
    error,
    sourceNames,
    revokingSessionId,
    revokingAll,
    auditFilter,
    onAuditFilterChange,
    onRefresh,
    onRequestRevokeSession,
    onRequestRevokeAll,
    onCopyError,
  }: Props = $props();

  const userInitial = $derived(
    ((displayName.trim() || user.trim()).charAt(0) || '?').toUpperCase(),
  );

  let copiedKey = $state<string | null>(null);
  let copyTimer: ReturnType<typeof setTimeout> | null = null;

  const recentEntries = $derived((data?.audit_log ?? []).slice(0, 30));

  const filteredEntries = $derived.by(() => {
    if (auditFilter === 'auth') return recentEntries.filter(isAuditAuth);
    if (auditFilter === 'sources') return recentEntries.filter(isAuditSource);
    if (auditFilter === 'errors') return recentEntries.filter(isAuditError);
    return recentEntries;
  });

  async function handleCopy(key: string, value: string) {
    const ok = await copyValue(value);
    if (!ok) {
      onCopyError();
      return;
    }
    if (copyTimer !== null) clearTimeout(copyTimer);
    copiedKey = key;
    copyTimer = setTimeout(() => {
      copiedKey = null;
      copyTimer = null;
    }, 1500);
  }

  function sessionMetaLine(sess: McpSessionView): string {
    const used = sess.last_used_at
      ? `Last used ${formatRelativePast(sess.last_used_at)}`
      : 'Never used';
    return `${used} \u00B7 Expires ${formatRelativeFuture(sess.expires_at)}`;
  }
</script>

{#if section === 'account'}
  <div class="settings-d2-pane-head">
    <div class="settings-d2-pane-copy">
      <h1>Account</h1>
      <p class="settings-d2-pane-sub">Identity, personal space, and access isolation.</p>
    </div>
  </div>

  <section class="section-block" aria-label="Account identity">
    <div class="surface-box">
      <div class="list-row account-card-row">
        <div class="account-card-id">
          <span class="account-avatar" aria-hidden="true">{userInitial}</span>
          <div class="row-main">
            <div class="row-title-line">
              <span class="row-title">{displayName.trim() || user}</span>
              {#if displayName.trim()}
                <code class="micro-mono">@{user}</code>
              {/if}
            </div>
            <div class="row-sub">
              Personal space: <code>{targetSpace}</code> &middot; Signed in
            </div>
          </div>
        </div>
      </div>

      <div class="list-row">
        <div class="row-main">
          <div class="row-title">Row-level isolation</div>
          <div class="row-sub">
            Every query runs under account <code>{user}</code> with row-level security.
          </div>
        </div>
      </div>
    </div>
  </section>
{:else if section === 'ai'}
  <div class="settings-d2-pane-head">
    <div class="settings-d2-pane-copy">
      <h1>AI Clients</h1>
      <p class="settings-d2-pane-sub">Connect Claude, ChatGPT, or Grok over OAuth PKCE MCP.</p>
    </div>
    {#if data}
      <div class="section-head-actions">
        <button
          type="button"
          class="btn btn-sm"
          disabled={loading}
          onclick={onRefresh}
        >
          <Icon name="refresh" size="sm" />
          <span>{loading ? 'Refreshing...' : 'Refresh'}</span>
        </button>
        {#if data.mcp_sessions.length > 1}
          <button
            type="button"
            class="btn btn-sm btn-danger"
            disabled={revokingAll || revokingSessionId !== null}
            onclick={() => onRequestRevokeAll(data.mcp_sessions.length)}
          >
            <span>{revokingAll ? 'Revoking...' : 'Revoke all'}</span>
          </button>
        {/if}
      </div>
    {/if}
  </div>

  {#if loading && !data}
    <div class="loading-box" role="status">Loading connected AI clients...</div>
  {:else if error && !data}
    <div class="surface-box surface-pad">
      <div class="flash flash-err" role="alert">
        <span class="flash-content">
          <span class="flash-icon"><Icon name="alert" size="sm" /></span>
          <span>{error}</span>
        </span>
      </div>
      <button type="button" class="btn btn-primary" onclick={onRefresh}>
        <Icon name="refresh" size="sm" />
        <span>Retry</span>
      </button>
    </div>
  {:else if data}
    {#if error}
      <div class="flash flash-err" role="alert">
        <span class="flash-content">
          <span class="flash-icon"><Icon name="alert" size="sm" /></span>
          <span>{error}</span>
        </span>
      </div>
    {/if}

    <div class="settings-mobile-actions-bar">
      <button
        type="button"
        class="btn btn-sm"
        disabled={loading}
        onclick={onRefresh}
      >
        <Icon name="refresh" size="sm" />
        <span>{loading ? 'Refreshing...' : 'Refresh'}</span>
      </button>
      {#if data.mcp_sessions.length > 1}
        <button
          type="button"
          class="btn btn-sm btn-danger"
          disabled={revokingAll || revokingSessionId !== null}
          onclick={() => onRequestRevokeAll(data.mcp_sessions.length)}
        >
          <span>{revokingAll ? 'Revoking...' : 'Revoke all'}</span>
        </button>
      {/if}
    </div>

    <div class="endpoint-bar">
      <div class="endpoint-copy">
        <span class="endpoint-label">MCP Endpoint</span>
        <code class="endpoint-url">{data.mcp_url}</code>
      </div>
      <button
        type="button"
        class="btn btn-sm {copiedKey === 'mcp_url' ? 'btn-active-subtle' : ''}"
        onclick={() => handleCopy('mcp_url', data.mcp_url)}
      >
        <Icon name={copiedKey === 'mcp_url' ? 'check' : 'copy'} size="sm" />
        <span>{copiedKey === 'mcp_url' ? 'Copied' : 'Copy'}</span>
      </button>
    </div>

    <div class="surface-box">
      {#if data.mcp_sessions.length === 0}
        <div class="empty-row">No AI clients connected yet.</div>
      {:else}
        {#each data.mcp_sessions as sess (sess.family_id)}
          <div class="list-row">
            <div class="row-main">
              <div class="row-title-line">
                <span class="row-title">
                  {sess.client_name?.trim() || sess.client_id}
                </span>
                {#if sess.client_name && sess.client_name.trim() !== sess.client_id}
                  <code class="micro-mono">{sess.client_id}</code>
                {/if}
              </div>
              <div class="row-sub tabular" title="Created {sess.created_at}">
                {sessionMetaLine(sess)}
              </div>
            </div>

            <button
              type="button"
              class="btn btn-sm btn-danger"
              disabled={revokingAll || revokingSessionId === sess.family_id}
              onclick={() => onRequestRevokeSession(sess)}
            >
              {revokingSessionId === sess.family_id ? 'Revoking...' : 'Revoke'}
            </button>
          </div>
        {/each}
      {/if}
    </div>
  {/if}
{:else}
  <div class="settings-d2-pane-head">
    <div class="settings-d2-pane-copy">
      <h1>Activity &amp; Keys</h1>
      <p class="settings-d2-pane-sub">Recent security events and server key identifiers.</p>
    </div>
    {#if data}
      <div class="section-head-actions">
        <button
          type="button"
          class="btn btn-sm"
          disabled={loading}
          onclick={onRefresh}
        >
          <Icon name="refresh" size="sm" />
          <span>{loading ? 'Refreshing...' : 'Refresh'}</span>
        </button>
      </div>
    {/if}
  </div>

  {#if loading && !data}
    <div class="loading-box" role="status">Loading activity &amp; keys...</div>
  {:else if error && !data}
    <div class="surface-box surface-pad">
      <div class="flash flash-err" role="alert">
        <span class="flash-content">
          <span class="flash-icon"><Icon name="alert" size="sm" /></span>
          <span>{error}</span>
        </span>
      </div>
      <button type="button" class="btn btn-primary" onclick={onRefresh}>
        <Icon name="refresh" size="sm" />
        <span>Retry</span>
      </button>
    </div>
  {:else if data}
    {#if error}
      <div class="flash flash-err" role="alert">
        <span class="flash-content">
          <span class="flash-icon"><Icon name="alert" size="sm" /></span>
          <span>{error}</span>
        </span>
      </div>
    {/if}

    {#if sourcesEnabled || recentEntries.length > 0}
      <section class="section-block">
        <div class="section-head">
          <h2>Recent Activity</h2>
          <div class="filter-chips" role="group" aria-label="Filter activity">
            <button
              type="button"
              class="filter-chip {auditFilter === 'all' ? 'filter-chip-active' : ''}"
              onclick={() => onAuditFilterChange('all')}
            >
              <span>All</span>
            </button>
            <button
              type="button"
              class="filter-chip {auditFilter === 'auth' ? 'filter-chip-active' : ''}"
              onclick={() => onAuditFilterChange('auth')}
            >
              <span>Auth</span>
            </button>
            <button
              type="button"
              class="filter-chip {auditFilter === 'sources' ? 'filter-chip-active' : ''}"
              onclick={() => onAuditFilterChange('sources')}
            >
              <span>Connectors</span>
            </button>
            <button
              type="button"
              class="filter-chip {auditFilter === 'errors' ? 'filter-chip-active' : ''}"
              onclick={() => onAuditFilterChange('errors')}
            >
              <span>Errors</span>
            </button>
          </div>
        </div>

        <div class="surface-box">
          {#if filteredEntries.length === 0}
            <div class="empty-row">
              {recentEntries.length === 0
                ? 'No activity recorded yet.'
                : 'No activity matches this filter.'}
            </div>
          {:else}
            {#each filteredEntries as entry (entry.id)}
              {@const keyChip = formatActivityKeyChip(entry)}
              {@const failed = isAuditError(entry)}
              <div class="list-row activity-row">
                <div class="row-main">
                  <div class="row-title-line">
                    {#if failed}
                      <span class="status-dot status-dot-err" aria-hidden="true"></span>
                    {/if}
                    <span class="row-title {failed ? 'text-danger' : ''}">
                      {formatActivitySentence(entry, sourceNames)}
                    </span>
                  </div>
                  <div class="row-sub tabular" title={entry.occurred_at}>
                    {formatRelativePast(entry.occurred_at)} &middot; {entry.actor}
                  </div>
                </div>

                {#if keyChip}
                  <code class="key-chip" title={keyChip.full}>{keyChip.label}</code>
                {/if}
              </div>
            {/each}
          {/if}
        </div>
      </section>
    {/if}

    <section class="section-block">
      <div class="section-head">
        <h2>Encryption &amp; Signing Keys</h2>
      </div>

      <div class="surface-box">
        <div class="list-row">
          <div class="row-main">
            <div class="row-title-line">
              <span class="row-title">Session signing key</span>
              <span class="micro-label micro-label-case">Ed25519</span>
            </div>
            <code class="row-sub mono-wrap">{data.keys.jwt_kid}</code>
          </div>
          <button
            type="button"
            class="btn btn-sm {copiedKey === 'jwt_kid' ? 'btn-active-subtle' : ''}"
            onclick={() => handleCopy('jwt_kid', data.keys.jwt_kid)}
          >
            <Icon name={copiedKey === 'jwt_kid' ? 'check' : 'copy'} size="sm" />
            <span>{copiedKey === 'jwt_kid' ? 'Copied' : 'Copy'}</span>
          </button>
        </div>

        {#if data.keys.enc_key_id}
          <div class="list-row">
            <div class="row-main">
              <div class="row-title-line">
                <span class="row-title">Credential vault key</span>
                <span class="micro-label">{data.keys.enc_alg || 'AES-256-GCM'}</span>
              </div>
              <code class="row-sub mono-wrap">{data.keys.enc_key_id}</code>
            </div>
            <button
              type="button"
              class="btn btn-sm {copiedKey === 'enc_key_id' ? 'btn-active-subtle' : ''}"
              onclick={() => handleCopy('enc_key_id', data.keys.enc_key_id ?? '')}
            >
              <Icon name={copiedKey === 'enc_key_id' ? 'check' : 'copy'} size="sm" />
              <span>{copiedKey === 'enc_key_id' ? 'Copied' : 'Copy'}</span>
            </button>
          </div>
        {/if}
      </div>

      <details class="disclosure disclosure-spaced">
        <summary>
          <span class="disclosure-chevron">
            <Icon name="chevron" size="sm" />
          </span>
          <span>Session &amp; IdP details</span>
        </summary>
        <div class="disclosure-body">
          <div class="detail-row">
            <div class="detail-main">
              <span class="detail-label">Identity Provider Issuer</span>
              <code class="mono-wrap">{data.oidc_issuer}</code>
            </div>
          </div>

          <div class="detail-row">
            <div class="detail-main">
              <span class="detail-label">Identity Provider Subject (sub)</span>
              <code class="mono-wrap">{data.oidc_subject}</code>
            </div>
            <button
              type="button"
              class="btn btn-sm {copiedKey === 'oidc_subject' ? 'btn-active-subtle' : ''}"
              onclick={() => handleCopy('oidc_subject', data.oidc_subject)}
            >
              <Icon name={copiedKey === 'oidc_subject' ? 'check' : 'copy'} size="sm" />
              <span>{copiedKey === 'oidc_subject' ? 'Copied' : 'Copy'}</span>
            </button>
          </div>

          <div class="detail-row">
            <div class="detail-main">
              <span class="detail-label">Active Web Session (jti)</span>
              <code class="mono-wrap">{data.keys.session_jti}</code>
            </div>
            <button
              type="button"
              class="btn btn-sm {copiedKey === 'session_jti' ? 'btn-active-subtle' : ''}"
              onclick={() => handleCopy('session_jti', data.keys.session_jti)}
            >
              <Icon name={copiedKey === 'session_jti' ? 'check' : 'copy'} size="sm" />
              <span>{copiedKey === 'session_jti' ? 'Copied' : 'Copy'}</span>
            </button>
          </div>
        </div>
      </details>
    </section>
  {/if}
{/if}
