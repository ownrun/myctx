<script lang="ts">
  import Icon from './Icon.svelte';
  import {
    readThemePreference,
    saveThemePreference,
    type ThemePreference,
  } from './lib/theme';
  import {
    copyValue,
    formatActivitySentence,
    formatRelativeFuture,
    formatRelativePast,
    formatUserAgentLabel,
    isAuditError,
    isAuditIdentity,
    isAuditSession,
    shortId,
    type AuditFilter,
    type AuthInfoResponse,
    type AuthProviderInfo,
    type UserIdentityView,
    type WebSessionView,
  } from './types';

  interface Props {
    data: AuthInfoResponse | null;
    providers: AuthProviderInfo[];
    user: string;
    displayName?: string;
    targetSpace: string;
    loading: boolean;
    error: string | null;
    revokingSessionId: string | null;
    loggingOutAll: boolean;
    linkingProviderId: string | null;
    unlinkingIdentityId: string | null;
    auditFilter: AuditFilter;
    onAuditFilterChange: (filter: AuditFilter) => void;
    onRefresh: () => void;
    onRequestRevokeSession: (session: WebSessionView) => void;
    onRequestLogoutAll: (count: number) => void;
    onLinkIdentity: (providerId: string) => void;
    onRequestUnlinkIdentity: (identity: UserIdentityView) => void;
    onCopyError: () => void;
  }

  let {
    data,
    providers,
    user,
    displayName = '',
    targetSpace,
    loading,
    error,
    revokingSessionId,
    loggingOutAll,
    linkingProviderId,
    unlinkingIdentityId,
    auditFilter,
    onAuditFilterChange,
    onRefresh,
    onRequestRevokeSession,
    onRequestLogoutAll,
    onLinkIdentity,
    onRequestUnlinkIdentity,
    onCopyError,
  }: Props = $props();

  const userInitial = $derived(
    ((displayName.trim() || user.trim()).charAt(0) || '?').toUpperCase(),
  );

  let copiedKey = $state<string | null>(null);
  let copyTimer: ReturnType<typeof setTimeout> | null = null;
  let selectedLinkProviderId = $state('');
  let activityOpen = $state(false);
  let themePreference = $state<ThemePreference>(readThemePreference());

  const THEME_OPTIONS: ReadonlyArray<{
    value: ThemePreference;
    label: string;
    icon: 'monitor' | 'sun' | 'moon';
  }> = [
    { value: 'system', label: 'System', icon: 'monitor' },
    { value: 'light', label: 'Light', icon: 'sun' },
    { value: 'dark', label: 'Dark', icon: 'moon' },
  ];

  function selectTheme(next: ThemePreference) {
    themePreference = next;
    saveThemePreference(next);
  }

  const providerNameById = $derived.by(() => {
    const map = new Map<string, string>();
    for (const p of providers) {
      map.set(p.id, p.display_name.trim() || p.id);
    }
    return map;
  });

  const unlinkedProviders = $derived.by(() => {
    const linkedIds = new Set(
      (data?.identities ?? [])
        .map((id) => id.provider_id)
        .filter((v): v is string => Boolean(v)),
    );
    return providers.filter((p) => !linkedIds.has(p.id));
  });

  $effect(() => {
    if (
      !selectedLinkProviderId ||
      !unlinkedProviders.some((p) => p.id === selectedLinkProviderId)
    ) {
      selectedLinkProviderId = unlinkedProviders[0]?.id ?? '';
    }
  });

  const recentEntries = $derived((data?.audit_log ?? []).slice(0, 50));

  const filteredEntries = $derived.by(() => {
    if (auditFilter === 'sessions') return recentEntries.filter(isAuditSession);
    if (auditFilter === 'identities') return recentEntries.filter(isAuditIdentity);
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

  function providerDisplayName(providerId: string | null, fallbackIssuer: string): string {
    if (providerId) {
      const found = providerNameById.get(providerId);
      if (found) return found;
      return providerId;
    }
    try {
      return new URL(fallbackIssuer).host || fallbackIssuer;
    } catch {
      return fallbackIssuer;
    }
  }

  function sessionMetaLine(sess: WebSessionView): string {
    const active = `Active ${formatRelativePast(sess.last_seen_at)}`;
    const idle = `Expires ${formatRelativeFuture(sess.idle_expires_at)}`;
    return `${active} \u00B7 ${idle}`;
  }

  function sessionTitleTooltip(sess: WebSessionView): string {
    const provider = providerDisplayName(sess.provider_id, sess.issuer);
    return `${provider} | Created ${sess.created_at} | Max ${formatRelativeFuture(sess.absolute_expires_at)}`;
  }

  function identityMetaLine(ident: UserIdentityView): string {
    const parts: string[] = [];
    if (ident.email) {
      parts.push(ident.email);
    }
    if (ident.last_login_at) {
      parts.push(`Last sign-in ${formatRelativePast(ident.last_login_at)}`);
    } else {
      parts.push(`Linked ${formatRelativePast(ident.created_at)}`);
    }
    return parts.join(' \u00B7 ');
  }

  function identityTitleTooltip(ident: UserIdentityView): string {
    return `${ident.issuer} (sub: ${shortId(ident.subject, 24)})`;
  }
</script>

<div class="settings-d2-pane-head">
  <div class="settings-d2-pane-copy">
    <h1>Account</h1>
    <p class="settings-d2-pane-sub">Profile, appearance, MCP endpoint, and active sessions.</p>
  </div>
</div>

<section class="section-block" aria-label="Account profile and MCP endpoint">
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
            Personal space: <code>{targetSpace}</code>
          </div>
        </div>
      </div>
    </div>

    {#if data}
      <div class="list-row">
        <div class="row-main">
          <div class="row-title">MCP endpoint</div>
          <code class="row-sub endpoint-url" title="OAuth AS: {data.external_as_issuer}">
            {data.mcp_url}
          </code>
        </div>
        {@render copyButton('mcp_url', data.mcp_url)}
      </div>
    {/if}
  </div>
</section>

<section class="section-block" aria-label="Appearance">
  <div class="section-head">
    <h2>Appearance</h2>
  </div>
  <div class="surface-box">
    <div class="list-row theme-setting-row">
      <div class="row-main">
        <div class="row-title">Theme</div>
        <div class="row-sub">Choose dark, light, or follow your system setting.</div>
      </div>
      <div class="theme-segment" role="radiogroup" aria-label="Color theme">
        {#each THEME_OPTIONS as opt (opt.value)}
          <button
            type="button"
            role="radio"
            aria-checked={themePreference === opt.value}
            class="theme-segment-btn {themePreference === opt.value ? 'theme-segment-btn-active' : ''}"
            onclick={() => selectTheme(opt.value)}
          >
            <Icon name={opt.icon} size="sm" />
            <span>{opt.label}</span>
          </button>
        {/each}
      </div>
    </div>
  </div>
</section>

{#if loading && !data}
  <div class="loading-box" role="status">Loading account details...</div>
{:else if error && !data}
  {@render errorRetryBox()}
{:else if data}
  {#if error}
    {@render errorFlashBanner()}
  {/if}

  <section class="section-block" aria-label="Sign-in">
    <div class="section-head">
      <h2>Sign-in</h2>
      {#if unlinkedProviders.length > 0}
        <div class="section-head-actions">
          {#if unlinkedProviders.length > 1}
            <select
              class="input input-sm"
              aria-label="Provider to link"
              bind:value={selectedLinkProviderId}
              disabled={linkingProviderId !== null}
            >
              {#each unlinkedProviders as p (p.id)}
                <option value={p.id}>{p.display_name.trim() || p.id}</option>
              {/each}
            </select>
          {/if}
          <button
            type="button"
            class="btn btn-sm"
            disabled={linkingProviderId !== null || !selectedLinkProviderId}
            onclick={() => onLinkIdentity(selectedLinkProviderId)}
          >
            <Icon name="plus" size="sm" />
            <span>{linkingProviderId !== null ? 'Redirecting...' : 'Link provider'}</span>
          </button>
        </div>
      {/if}
    </div>

    <div class="surface-box">
      {#if data.identities.length === 0}
        <div class="empty-row">No sign-in identities linked.</div>
      {:else}
        {#each data.identities as ident (ident.id)}
          {@const isLast = data.identities.length <= 1}
          <div class="list-row">
            <div class="row-main">
              <div class="row-title-line">
                <span class="row-title">
                  {providerDisplayName(ident.provider_id, ident.issuer)}
                </span>
              </div>
              <div class="row-sub tabular" title={identityTitleTooltip(ident)}>
                {identityMetaLine(ident)}
              </div>
            </div>

            {#if !isLast}
              <button
                type="button"
                class="btn btn-sm btn-danger"
                disabled={unlinkingIdentityId !== null || loggingOutAll}
                onclick={() => onRequestUnlinkIdentity(ident)}
              >
                {unlinkingIdentityId === ident.id ? 'Unlinking...' : 'Unlink'}
              </button>
            {/if}
          </div>
        {/each}
      {/if}
    </div>
  </section>

  <section class="section-block" aria-label="Browser sessions">
    <div class="section-head">
      <h2>Sessions</h2>
      {#if data.sessions.length > 1}
        <div class="section-head-actions">
          <button
            type="button"
            class="btn btn-sm btn-danger"
            disabled={loggingOutAll || revokingSessionId !== null}
            onclick={() => onRequestLogoutAll(data.sessions.length)}
          >
            <span>{loggingOutAll ? 'Signing out...' : 'Sign out all'}</span>
          </button>
        </div>
      {/if}
    </div>

    <div class="surface-box">
      {#if data.sessions.length === 0}
        <div class="empty-row">No active browser sessions.</div>
      {:else}
        {#each data.sessions as sess (sess.id)}
          <div class="list-row">
            <div class="row-main">
              <div class="row-title-line">
                <span class="row-title">{formatUserAgentLabel(sess.user_agent)}</span>
                {#if sess.is_current}
                  <span class="micro-label">Current</span>
                {/if}
              </div>
              <div class="row-sub tabular" title={sessionTitleTooltip(sess)}>
                {sessionMetaLine(sess)}
              </div>
            </div>

            <button
              type="button"
              class="btn btn-sm"
              disabled={loggingOutAll || revokingSessionId === sess.id}
              onclick={() => onRequestRevokeSession(sess)}
            >
              {revokingSessionId === sess.id ? 'Signing out...' : 'Sign out'}
            </button>
          </div>
        {/each}
      {/if}
    </div>
  </section>

  <section class="section-block" aria-label="Recent security activity">
    <div class="section-head">
      <button
        type="button"
        class="activity-toggle {activityOpen ? 'activity-toggle-open' : ''}"
        aria-expanded={activityOpen}
        onclick={() => {
          activityOpen = !activityOpen;
        }}
      >
        <span class="activity-chevron" aria-hidden="true">
          <Icon name="chevron" size="sm" />
        </span>
        <span>Recent activity</span>
        <span class="micro-mono">({recentEntries.length})</span>
      </button>
    </div>

    {#if activityOpen}
      <div class="surface-box">
        {#if recentEntries.length > 0}
          <div class="activity-toolbar">
            <div class="filter-chips" role="group" aria-label="Filter activity">
              {#each [
                ['all', 'All'],
                ['sessions', 'Sessions'],
                ['identities', 'Identities'],
              ] as const as [filterId, filterLabel]}
                <button
                  type="button"
                  class="filter-chip {auditFilter === filterId ? 'filter-chip-active' : ''}"
                  onclick={() => onAuditFilterChange(filterId)}
                >
                  <span>{filterLabel}</span>
                </button>
              {/each}
            </div>
          </div>
        {/if}

        {#if filteredEntries.length === 0}
          <div class="empty-row">
            {recentEntries.length === 0
              ? 'No security activity recorded yet.'
              : 'No activity matches this filter.'}
          </div>
        {:else}
          {#each filteredEntries as entry (entry.id)}
            {@const failed = isAuditError(entry)}
            <div class="list-row activity-row">
              <div class="row-main">
                <div class="row-title-line">
                  {#if failed}
                    <span class="status-dot status-dot-err" aria-hidden="true"></span>
                  {/if}
                  <span class="row-title {failed ? 'text-danger' : ''}">
                    {formatActivitySentence(entry)}
                  </span>
                </div>
                <div class="row-sub tabular" title={entry.occurred_at}>
                  {formatRelativePast(entry.occurred_at)} &middot; {entry.actor}
                </div>
              </div>

              {#if entry.provider_id}
                <code class="key-chip" title="Provider: {entry.provider_id}">
                  {entry.provider_id}
                </code>
              {/if}
            </div>
          {/each}
        {/if}
      </div>
    {/if}
  </section>
{/if}

{#snippet errorFlashBanner()}
  <div class="flash flash-err" role="alert">
    <span class="flash-content">
      <span class="flash-icon"><Icon name="alert" size="sm" /></span>
      <span>{error}</span>
    </span>
  </div>
{/snippet}

{#snippet errorRetryBox()}
  <div class="surface-box surface-pad">
    {@render errorFlashBanner()}
    <button type="button" class="btn btn-primary" onclick={onRefresh}>
      <Icon name="refresh" size="sm" />
      <span>Retry</span>
    </button>
  </div>
{/snippet}

{#snippet copyButton(key: string, value: string)}
  <button
    type="button"
    class="btn btn-sm {copiedKey === key ? 'btn-active-subtle' : ''}"
    onclick={() => handleCopy(key, value)}
  >
    <Icon name={copiedKey === key ? 'check' : 'copy'} size="sm" />
    <span>{copiedKey === key ? 'Copied' : 'Copy'}</span>
  </button>
{/snippet}
