<script lang="ts">
  import Icon from '../Icon.svelte';
  import {
    copyValue,
    formatRelativeFuture,
    formatRelativePast,
    type AdminUserEnvelope,
    type AdminUserView,
    type ConfirmModalState,
    type CreateAdminUserResponse,
    type CreatedInviteEnvelope,
    type CreatedInviteView,
    type PendingInviteView,
    type RevokeUserSessionsResponse,
    type UserIdentityView,
  } from '../types';

  interface Props {
    users: AdminUserView[];
    ownedCircles: string[];
    currentUser: string;
    loading: boolean;
    error: string | null;
    selectedPersonSlug: string | null;
    isDesktopRail: boolean;
    request: <T>(
      path: string,
      options?: {
        method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
        body?: unknown;
      },
    ) => Promise<T>;
    onSelectPerson: (slug: string | null) => void;
    onRefresh: () => Promise<void>;
    onFlash: (kind: 'ok' | 'err', text: string) => void;
    onRequestConfirm: (modal: ConfirmModalState) => void;
    onMutated: (affectsSelf?: boolean) => Promise<void>;
    onSelfStatusChanged: (signedOut: boolean) => Promise<void>;
    onInviteModalChange?: (open: boolean) => void;
  }

  let {
    users,
    ownedCircles,
    currentUser,
    loading,
    error,
    selectedPersonSlug,
    isDesktopRail,
    request,
    onSelectPerson,
    onRefresh,
    onFlash,
    onRequestConfirm,
    onMutated,
    onSelfStatusChanged,
    onInviteModalChange,
  }: Props = $props();

  const USERNAME_RE = /^[a-z][a-z0-9_]{0,62}$/;
  const FORBIDDEN_USERNAMES = new Set([
    'postgres',
    'context',
    'lifecontext_mcp',
    'lifecontext_user',
    'lifecontext_vault',
    'lifecontext_app',
    'public',
  ]);
  const TTL_OPTIONS: Array<{ hours: number; label: string }> = [
    { hours: 1, label: '1 hour' },
    { hours: 24, label: '24 hours' },
    { hours: 168, label: '7 days' },
  ];

  // Add person form state
  let createUsername = $state('');
  let createDisplayName = $state('');
  let createVault = $state(false);
  let createAdmin = $state(false);
  let createInviteNow = $state(true);
  let createStarterCircles = $state<string[]>([]);
  let createTtlHours = $state(24);
  let creating = $state(false);
  let createError = $state<string | null>(null);

  // Selected person detail state
  let editUsername = $state('');
  let editDisplayName = $state('');
  let savingProfile = $state(false);
  let profileError = $state<string | null>(null);
  let lastHydratedUserKey = '';

  // Invite creation on existing person
  let inviteCircles = $state<string[]>([]);
  let inviteTtlHours = $state(24);
  let creatingInvite = $state(false);
  let inviteError = $state<string | null>(null);

  // Per-action busy flags
  let busyAction = $state<string | null>(null);
  let actionError = $state<string | null>(null);

  // One-time invite URL modal state
  let createdInvite = $state<CreatedInviteView | null>(null);
  let copiedInviteUrl = $state(false);
  let copyTimer: ReturnType<typeof setTimeout> | null = null;
  let inviteDialogEl = $state<HTMLDivElement | null>(null);
  let previousFocusEl: HTMLElement | null = null;

  const isCreating = $derived(selectedPersonSlug === 'new');

  const selectedPerson = $derived.by(() => {
    if (!selectedPersonSlug || selectedPersonSlug === 'new') return null;
    return users.find((u) => u.username === selectedPersonSlug) ?? null;
  });

  const enabledAdminCount = $derived(
    users.filter((u) => u.is_admin && u.enabled).length,
  );

  const normalizedCreateUsername = $derived(createUsername.trim().toLowerCase());

  const createUsernameValidationError = $derived.by(() => {
    if (!normalizedCreateUsername) return null;
    if (!USERNAME_RE.test(normalizedCreateUsername)) {
      return 'Must start with a lowercase letter and use only a-z, 0-9, or _.';
    }
    if (
      FORBIDDEN_USERNAMES.has(normalizedCreateUsername) ||
      normalizedCreateUsername.startsWith('space_') ||
      normalizedCreateUsername.startsWith('pg_')
    ) {
      return 'This username is reserved.';
    }
    if (users.some((u) => u.username === normalizedCreateUsername)) {
      return 'A user with this username already exists.';
    }
    return null;
  });

  function resetCreateForm() {
    createUsername = '';
    createDisplayName = '';
    createVault = false;
    createAdmin = false;
    createInviteNow = true;
    createStarterCircles = [];
    createTtlHours = 24;
    createError = null;
  }

  function handleCancelCreate() {
    resetCreateForm();
    onSelectPerson(null);
  }

  $effect(() => {
    const p = selectedPerson;
    const key = p ? `${p.user_id}:${p.username}` : '';
    if (key !== lastHydratedUserKey) {
      lastHydratedUserKey = key;
      if (p) {
        editUsername = p.username;
        editDisplayName = p.display_name;
        profileError = null;
        actionError = null;
        inviteError = null;
        inviteCircles = [];
        inviteTtlHours = 24;
      }
    }
  });

  $effect(() => {
    if (!isCreating) {
      resetCreateForm();
    } else {
      createError = null;
    }
  });

  $effect(() => {
    const open = createdInvite !== null;
    onInviteModalChange?.(open);
    if (open && inviteDialogEl) {
      inviteDialogEl.focus();
    }
    return () => {
      if (open) {
        onInviteModalChange?.(false);
      }
    };
  });

  const normalizedEditUsername = $derived(editUsername.trim().toLowerCase());

  const editUsernameValidationError = $derived.by(() => {
    if (!selectedPerson) return null;
    if (!normalizedEditUsername) return 'Username cannot be empty.';
    if (normalizedEditUsername === selectedPerson.username) return null;
    if (!USERNAME_RE.test(normalizedEditUsername)) {
      return 'Must start with a lowercase letter and use only a-z, 0-9, or _.';
    }
    if (
      FORBIDDEN_USERNAMES.has(normalizedEditUsername) ||
      normalizedEditUsername.startsWith('space_') ||
      normalizedEditUsername.startsWith('pg_')
    ) {
      return 'This username is reserved.';
    }
    if (
      users.some(
        (u) =>
          u.user_id !== selectedPerson.user_id &&
          u.username === normalizedEditUsername,
      )
    ) {
      return 'A user with this username already exists.';
    }
    return null;
  });

  const profileDirty = $derived(
    selectedPerson !== null &&
      (editDisplayName.trim() !== selectedPerson.display_name.trim() ||
        normalizedEditUsername !== selectedPerson.username),
  );

  function formatPersonSummary(person: AdminUserView): string {
    const parts: string[] = [];
    const idCount = person.identities.length;
    const id0 = person.identities[0];
    if (idCount === 0) {
      parts.push('No linked identity');
    } else if (idCount === 1 && id0) {
      parts.push(id0.email ? id0.email : '1 linked identity');
    } else {
      parts.push(`${idCount} linked identities`);
    }
    const invCount = person.active_invites.length;
    if (invCount > 0) {
      parts.push(invCount === 1 ? '1 pending invite' : `${invCount} pending invites`);
    }
    if (!person.enabled) {
      parts.push('Disabled');
    }
    return parts.join(' \u00B7 ');
  }

  function toggleCircleSelection(list: string[], circle: string): string[] {
    if (list.includes(circle)) {
      return list.filter((c) => c !== circle);
    }
    return [...list, circle].sort();
  }

  function canDemoteOrDisable(person: AdminUserView): {
    allowed: boolean;
    reason: string | null;
  } {
    const isSelf = person.username === currentUser;
    if (person.is_admin && !isSelf) {
      return {
        allowed: false,
        reason: 'Co-admins cannot be demoted or disabled by another admin.',
      };
    }
    if (person.is_admin && person.enabled && enabledAdminCount <= 1) {
      return {
        allowed: false,
        reason: 'Cannot demote or disable the last enabled admin. Promote another admin first.',
      };
    }
    return { allowed: true, reason: null };
  }

  function showCreatedInviteModal(invite: CreatedInviteView) {
    previousFocusEl =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    createdInvite = invite;
    copiedInviteUrl = false;
  }

  function closeCreatedInviteModal() {
    if (createdInvite === null) return;
    createdInvite = null;
    copiedInviteUrl = false;
    if (copyTimer !== null) {
      clearTimeout(copyTimer);
      copyTimer = null;
    }
    const returnTarget = previousFocusEl;
    previousFocusEl = null;
    if (returnTarget && returnTarget.isConnected) {
      returnTarget.focus();
    }
  }

  function handleWindowKeydown(event: KeyboardEvent) {
    if (createdInvite === null) return;
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      closeCreatedInviteModal();
    }
  }

  async function handleCopyInviteUrl() {
    if (!createdInvite) return;
    const ok = await copyValue(createdInvite.invite_url);
    if (!ok) {
      onFlash('err', 'Unable to copy invite URL to clipboard.');
      return;
    }
    if (copyTimer !== null) clearTimeout(copyTimer);
    copiedInviteUrl = true;
    copyTimer = setTimeout(() => {
      copiedInviteUrl = false;
      copyTimer = null;
    }, 2000);
  }

  async function handleCreatePerson(event: SubmitEvent) {
    event.preventDefault();
    if (creating) return;
    createError = null;
    if (!normalizedCreateUsername) {
      createError = 'Username is required.';
      return;
    }
    if (createUsernameValidationError) {
      createError = createUsernameValidationError;
      return;
    }

    creating = true;
    try {
      const body: Record<string, unknown> = {
        username: normalizedCreateUsername,
        display_name: createDisplayName.trim(),
        can_access_vault: createVault,
        is_admin: createAdmin,
        create_invite: createInviteNow,
      };
      if (createInviteNow) {
        body.starter_circles = createStarterCircles;
        body.ttl_hours = createTtlHours;
      }
      const res = await request<CreateAdminUserResponse>('/api/admin/users', {
        method: 'POST',
        body,
      });

      resetCreateForm();

      await onMutated();
      onSelectPerson(res.user.username);
      if (res.invite) {
        showCreatedInviteModal(res.invite);
        onFlash('ok', `Created "${res.user.username}" and generated a one-time invite link.`);
      } else {
        onFlash('ok', `Created account "${res.user.username}".`);
      }
    } catch (err) {
      createError = err instanceof Error ? err.message : 'Failed to create person.';
    } finally {
      creating = false;
    }
  }

  async function handleSaveProfile(event: SubmitEvent) {
    event.preventDefault();
    if (!selectedPerson || savingProfile || !profileDirty) return;
    if (editUsernameValidationError) {
      profileError = editUsernameValidationError;
      return;
    }
    const targetId = selectedPerson.user_id;
    const oldUsername = selectedPerson.username;
    const trimmedDisplay = editDisplayName.trim();
    const displayChanged = trimmedDisplay !== selectedPerson.display_name.trim();
    const usernameChanged = normalizedEditUsername !== oldUsername;
    const body: { display_name?: string; new_username?: string } = {};
    if (displayChanged) body.display_name = trimmedDisplay;
    if (usernameChanged) body.new_username = normalizedEditUsername;
    savingProfile = true;
    profileError = null;
    try {
      const res = await request<AdminUserEnvelope>(
        `/api/admin/users/${encodeURIComponent(targetId)}`,
        {
          method: 'PATCH',
          body,
        },
      );
      editDisplayName = res.user.display_name;
      editUsername = res.user.username;
      await onMutated(oldUsername === currentUser);
      if (usernameChanged) {
        onSelectPerson(res.user.username);
      }
      onFlash(
        'ok',
        usernameChanged
          ? `Renamed "${oldUsername}" to "${res.user.username}".`
          : `Saved display name for "${res.user.username}".`,
      );
    } catch (err) {
      profileError =
        err instanceof Error ? err.message : 'Failed to update profile.';
    } finally {
      savingProfile = false;
    }
  }

  async function executePatchUser(
    userId: string,
    patch: {
      can_access_vault?: boolean;
      is_admin?: boolean;
      enabled?: boolean;
    },
    successMessage: string,
    affectsSelfAccess: boolean,
    signsOutSelf: boolean,
    refreshSelfProfile = false,
  ) {
    busyAction = 'patch';
    actionError = null;
    try {
      await request<AdminUserEnvelope>(
        `/api/admin/users/${encodeURIComponent(userId)}`,
        {
          method: 'PATCH',
          body: patch,
        },
      );
      if (affectsSelfAccess || signsOutSelf) {
        onFlash('ok', successMessage);
        await onSelfStatusChanged(signsOutSelf);
        return;
      }
      await onMutated(refreshSelfProfile);
      onFlash('ok', successMessage);
    } catch (err) {
      actionError = err instanceof Error ? err.message : 'Failed to update account.';
    } finally {
      busyAction = null;
    }
  }

  function requestToggleVault(person: AdminUserView) {
    const nextVault = !person.can_access_vault;
    const target = person.username;
    const targetId = person.user_id;
    const isSelf = target === currentUser;
    onRequestConfirm({
      kind: 'custom',
      title: nextVault
        ? `Grant vault access to ${target}?`
        : `Remove vault access from ${target}?`,
      body: nextVault
        ? `${target} will immediately be able to read and store raw secrets and attachments on documents they have access to.`
        : `${target} will immediately lose access to vault secrets and file attachments. Document notes and circles remain unchanged.`,
      confirmLabel: nextVault ? 'Grant Vault Access' : 'Remove Vault Access',
      danger: !nextVault,
      onConfirm: () =>
        executePatchUser(
          targetId,
          { can_access_vault: nextVault },
          nextVault
            ? `Granted vault access to "${target}".`
            : `Removed vault access from "${target}".`,
          false,
          false,
          isSelf,
        ),
    });
  }

  function requestToggleAdmin(person: AdminUserView) {
    const nextAdmin = !person.is_admin;
    const target = person.username;
    const targetId = person.user_id;
    const isSelf = target === currentUser;
    onRequestConfirm({
      kind: 'custom',
      title: nextAdmin
        ? `Promote ${target} to administrator?`
        : `Step down from administrator?`,
      body: nextAdmin
        ? 'Administrators can create accounts, manage vault access, and issue invite links. Under the Iron Admin Rule, co-admins cannot demote or disable each other - only self-demote.'
        : 'You will immediately lose access to Settings -> People unless another administrator promotes you again.',
      confirmLabel: nextAdmin ? 'Promote to Admin' : 'Step Down',
      danger: true,
      onConfirm: () =>
        executePatchUser(
          targetId,
          { is_admin: nextAdmin },
          nextAdmin
            ? `Promoted "${target}" to administrator.`
            : 'Stepped down from administrator.',
          isSelf && !nextAdmin,
          false,
        ),
    });
  }

  function requestToggleEnabled(person: AdminUserView) {
    const nextEnabled = !person.enabled;
    const target = person.username;
    const targetId = person.user_id;
    const isSelf = target === currentUser;
    if (nextEnabled) {
      void executePatchUser(
        targetId,
        { enabled: true },
        `Re-enabled "${target}".`,
        false,
        false,
      );
      return;
    }
    onRequestConfirm({
      kind: 'custom',
      title: `Disable account "${target}"?`,
      body: 'Disabling immediately revokes active MCP tokens, web sessions, and pending invites. Existing documents and audit history stay preserved, and you can re-enable the account anytime.',
      confirmLabel: 'Disable Account',
      danger: true,
      onConfirm: () =>
        executePatchUser(
          targetId,
          { enabled: false },
          `Disabled account "${target}".`,
          isSelf,
          isSelf,
        ),
    });
  }

  async function executeRevokeSessions(
    userId: string,
    username: string,
    isSelf: boolean,
  ) {
    busyAction = 'revoke-sessions';
    actionError = null;
    try {
      const res = await request<RevokeUserSessionsResponse>(
        `/api/admin/users/${encodeURIComponent(userId)}/revoke-sessions`,
        { method: 'POST', body: {} },
      );
      const count = res.revoked_refresh_tokens;
      const msg =
        count > 0
          ? `Signed out "${username}" everywhere (${count} ${count === 1 ? 'MCP token' : 'MCP tokens'} revoked).`
          : `Signed out "${username}" everywhere. All active sessions invalidated.`;
      if (isSelf) {
        onFlash('ok', msg);
        await onSelfStatusChanged(true);
        return;
      }
      await onMutated();
      onFlash('ok', msg);
    } catch (err) {
      actionError =
        err instanceof Error ? err.message : 'Failed to revoke sessions.';
    } finally {
      busyAction = null;
    }
  }

  function requestRevokeSessions(person: AdminUserView) {
    const target = person.username;
    const targetId = person.user_id;
    const isSelf = target === currentUser;
    onRequestConfirm({
      kind: 'custom',
      title: `Sign out "${target}" everywhere?`,
      body: isSelf
        ? 'All your active MCP refresh tokens, access tokens, and browser sessions (including this one) will be invalidated immediately.'
        : `All active MCP refresh tokens, access tokens, and browser sessions for "${target}" will be invalidated immediately across restarts.`,
      confirmLabel: 'Sign Out Everywhere',
      danger: true,
      onConfirm: () => executeRevokeSessions(targetId, target, isSelf),
    });
  }

  async function handleCreateUserInvite(event: SubmitEvent) {
    event.preventDefault();
    if (!selectedPerson || creatingInvite) return;
    const targetId = selectedPerson.user_id;
    const targetUsername = selectedPerson.username;
    creatingInvite = true;
    inviteError = null;
    try {
      const res = await request<CreatedInviteEnvelope>(
        `/api/admin/users/${encodeURIComponent(targetId)}/invites`,
        {
          method: 'POST',
          body: {
            starter_circles: inviteCircles,
            ttl_hours: inviteTtlHours,
          },
        },
      );
      inviteCircles = [];
      inviteTtlHours = 24;
      await onMutated();
      showCreatedInviteModal(res.invite);
      onFlash('ok', `Created a one-time invite link for "${targetUsername}".`);
    } catch (err) {
      inviteError =
        err instanceof Error ? err.message : 'Failed to create invite link.';
    } finally {
      creatingInvite = false;
    }
  }

  async function executeRevokeInvite(invite: PendingInviteView) {
    busyAction = `revoke-invite:${invite.id}`;
    inviteError = null;
    try {
      await request<{ revoked: boolean }>(
        `/api/admin/invites/${encodeURIComponent(invite.id)}`,
        { method: 'DELETE' },
      );
      await onMutated();
      onFlash('ok', 'Revoked pending invite link.');
    } catch (err) {
      inviteError =
        err instanceof Error ? err.message : 'Failed to revoke invite.';
    } finally {
      busyAction = null;
    }
  }

  async function executeUnlinkIdentity(
    userId: string,
    username: string,
    identity: UserIdentityView,
  ) {
    busyAction = `unlink:${identity.issuer}:${identity.subject}`;
    actionError = null;
    try {
      await request<{ unlinked: boolean }>(
        `/api/admin/users/${encodeURIComponent(userId)}/identities`,
        {
          method: 'DELETE',
          body: {
            issuer: identity.issuer,
            subject: identity.subject,
          },
        },
      );
      await onMutated();
      onFlash('ok', `Unlinked identity from "${username}".`);
    } catch (err) {
      actionError =
        err instanceof Error ? err.message : 'Failed to unlink identity.';
    } finally {
      busyAction = null;
    }
  }

  function requestUnlinkIdentity(
    person: AdminUserView,
    identity: UserIdentityView,
  ) {
    const target = person.username;
    const targetId = person.user_id;
    onRequestConfirm({
      kind: 'custom',
      title: `Unlink identity from "${target}"?`,
      body: `This removes the OIDC binding (${identity.issuer}) and revokes matching MCP refresh tokens. You can issue a new invite link to bind a replacement identity.`,
      confirmLabel: 'Unlink Identity',
      danger: true,
      onConfirm: () => executeUnlinkIdentity(targetId, target, identity),
    });
  }
</script>

<svelte:window onkeydown={handleWindowKeydown} />

<div class="people-view">
  {#if isCreating}
    {#if isDesktopRail}
      <div class="settings-d2-editor-crumb">
        <button
          type="button"
          class="settings-d2-back-btn"
          onclick={handleCancelCreate}
        >
          <Icon name="arrow-left" size="sm" />
          <span>People</span>
        </button>
        <span class="topbar-crumb-sep" aria-hidden="true">/</span>
        <span class="topbar-crumb-title">Add person</span>
      </div>
    {/if}

    <form class="surface-box" onsubmit={handleCreatePerson}>
      <div class="circles-detail-form">
        {#if createError}
          <div class="flash flash-err" role="alert">
            <span class="flash-content">
              <span class="flash-icon"><Icon name="alert" size="sm" /></span>
              <span>{createError}</span>
            </span>
          </div>
        {/if}

        <div class="field">
          <label for="new-person-username">Username</label>
          <input
            id="new-person-username"
            type="text"
            bind:value={createUsername}
            placeholder="e.g. bob, kid1, alex"
            maxlength="63"
            autocomplete="off"
            required
            disabled={creating}
          />
          {#if createUsernameValidationError}
            <span class="hint text-danger">{createUsernameValidationError}</span>
          {:else}
            <span class="hint">
              Immutable account slug: lowercase letters, digits, or underscores.
            </span>
          {/if}
        </div>

        <div class="field">
          <label for="new-person-display">Display name</label>
          <input
            id="new-person-display"
            type="text"
            bind:value={createDisplayName}
            placeholder="Optional full or friendly name"
            maxlength="120"
            disabled={creating}
          />
        </div>
      </div>

      <div class="toggle-row">
        <div class="row-main">
          <div class="row-title">Vault access</div>
          <div class="row-sub">
            Allow reading and storing raw secrets and attachments in the vault.
          </div>
        </div>
        <button
          type="button"
          role="switch"
          aria-checked={createVault}
          aria-label="Toggle vault access"
          class="toggle-switch {createVault ? '' : 'toggle-switch-off'}"
          disabled={creating}
          onclick={() => (createVault = !createVault)}
        ></button>
      </div>

      <div class="toggle-row">
        <div class="row-main">
          <div class="row-title">Administrator</div>
          <div class="row-sub">
            Can manage accounts and issue invites. Co-admins cannot demote or disable each other.
          </div>
        </div>
        <button
          type="button"
          role="switch"
          aria-checked={createAdmin}
          aria-label="Toggle administrator role"
          class="toggle-switch {createAdmin ? '' : 'toggle-switch-off'}"
          disabled={creating}
          onclick={() => (createAdmin = !createAdmin)}
        ></button>
      </div>

      <div class="toggle-row">
        <div class="row-main">
          <div class="row-title">Create invite link now</div>
          <div class="row-sub">
            Generate a single-use onboarding link so this person can bind their identity provider.
          </div>
        </div>
        <button
          type="button"
          role="switch"
          aria-checked={createInviteNow}
          aria-label="Toggle immediate invite link"
          class="toggle-switch {createInviteNow ? '' : 'toggle-switch-off'}"
          disabled={creating}
          onclick={() => (createInviteNow = !createInviteNow)}
        ></button>
      </div>

      {#if createInviteNow}
        <div class="circles-detail-form people-invite-options">
          <div class="field">
            <span class="field-label-text">Starter circles</span>
            {#if ownedCircles.length === 0}
              <span class="hint">
                You do not own any active circles yet. You can add members to circles later.
              </span>
            {:else}
              <div class="filter-chips" role="group" aria-label="Starter circles">
                {#each ownedCircles as circle (circle)}
                  {@const selected = createStarterCircles.includes(circle)}
                  <button
                    type="button"
                    class="filter-chip {selected ? 'filter-chip-active' : ''}"
                    aria-pressed={selected}
                    disabled={creating}
                    onclick={() =>
                      (createStarterCircles = toggleCircleSelection(
                        createStarterCircles,
                        circle,
                      ))}
                  >
                    <span>{circle}</span>
                  </button>
                {/each}
              </div>
              <span class="hint">
                Only active circles you own can be pre-selected as starter circles.
              </span>
            {/if}
          </div>

          <div class="field">
            <span class="field-label-text">Invite expires in</span>
            <div class="filter-chips" role="group" aria-label="Invite expiration">
              {#each TTL_OPTIONS as opt (opt.hours)}
                <button
                  type="button"
                  class="filter-chip {createTtlHours === opt.hours ? 'filter-chip-active' : ''}"
                  aria-pressed={createTtlHours === opt.hours}
                  disabled={creating}
                  onclick={() => (createTtlHours = opt.hours)}
                >
                  <span>{opt.label}</span>
                </button>
              {/each}
            </div>
          </div>
        </div>
      {/if}

      <div class="circles-form-footer">
        <span class="hint">
          {createInviteNow
            ? 'The one-time invite URL will be displayed once after creation.'
            : 'Account starts with no linked identity until an invite is redeemed.'}
        </span>
        <div class="circles-form-actions">
          <button
            type="button"
            class="btn btn-sm"
            disabled={creating}
            onclick={handleCancelCreate}
          >
            Cancel
          </button>
          <button
            type="submit"
            class="btn btn-primary btn-sm"
            disabled={creating || !normalizedCreateUsername || createUsernameValidationError !== null}
          >
            {creating
              ? 'Creating...'
              : createInviteNow
                ? 'Create & generate invite'
                : 'Create account'}
          </button>
        </div>
      </div>
    </form>
  {:else if selectedPerson}
    {@const isSelf = selectedPerson.username === currentUser}
    {@const adminGuard = canDemoteOrDisable(selectedPerson)}
    {@const canChangeAdmin = !selectedPerson.is_admin || adminGuard.allowed}
    {@const canChangeEnabled = !selectedPerson.enabled || adminGuard.allowed}
    {@const canUnlinkIdentities = !selectedPerson.is_admin || isSelf}

    {#if isDesktopRail}
      <div class="settings-d2-editor-crumb">
        <button
          type="button"
          class="settings-d2-back-btn"
          onclick={() => onSelectPerson(null)}
        >
          <Icon name="arrow-left" size="sm" />
          <span>People</span>
        </button>
        <span class="topbar-crumb-sep" aria-hidden="true">/</span>
        <span class="topbar-crumb-title">
          {selectedPerson.display_name.trim() || selectedPerson.username}
        </span>
        {#if selectedPerson.display_name.trim()}
          <code class="micro-mono">@{selectedPerson.username}</code>
        {/if}
        {#if !selectedPerson.enabled}
          <span class="archived-badge">Disabled</span>
        {/if}
      </div>
    {/if}

    {#if actionError}
      <div class="flash flash-err" role="alert">
        <span class="flash-content">
          <span class="flash-icon"><Icon name="alert" size="sm" /></span>
          <span>{actionError}</span>
        </span>
      </div>
    {/if}

    <!-- 1. Profile & Permissions -->
    <section class="section-block" aria-label="Account profile and permissions">
      <div class="section-head">
        <h2>Profile &amp; Permissions</h2>
      </div>
      <form class="surface-box" onsubmit={handleSaveProfile}>
        {#if profileError}
          <div class="circles-inline-flash">
            <div class="flash flash-err" role="alert">
              <span class="flash-content">
                <span class="flash-icon"><Icon name="alert" size="sm" /></span>
                <span>{profileError}</span>
              </span>
            </div>
          </div>
        {/if}

        <div class="circles-detail-form">
          <div class="field">
            <label for="person-username-input">Account slug</label>
            <input
              id="person-username-input"
              type="text"
              bind:value={editUsername}
              placeholder="e.g. alice"
              maxlength="63"
              autocomplete="off"
              autocapitalize="none"
              spellcheck="false"
              disabled={savingProfile || (selectedPerson.is_admin && !isSelf)}
            />
            {#if editUsernameValidationError}
              <span class="hint field-err">{editUsernameValidationError}</span>
            {:else if selectedPerson.is_admin && !isSelf}
              <span class="hint">
                User ID: <code>{selectedPerson.user_id}</code> (immutable) &middot; Co-admins can only rename their own account.
              </span>
            {:else}
              <span class="hint">
                User ID: <code>{selectedPerson.user_id}</code> (immutable)
              </span>
            {/if}
          </div>
          <div class="field">
            <label for="person-display-input">Display name</label>
            <input
              id="person-display-input"
              type="text"
              bind:value={editDisplayName}
              placeholder="Optional display name"
              maxlength="120"
              disabled={savingProfile}
            />
          </div>
        </div>

        {#if profileDirty}
          <div class="circles-form-footer">
            <span class="hint">Unsaved changes</span>
            <div class="circles-form-actions">
              <button
                type="button"
                class="btn btn-sm"
                disabled={savingProfile}
                onclick={() => {
                  editUsername = selectedPerson.username;
                  editDisplayName = selectedPerson.display_name;
                  profileError = null;
                }}
              >
                Reset
              </button>
              <button
                type="submit"
                class="btn btn-primary btn-sm"
                disabled={savingProfile || editUsernameValidationError !== null}
              >
                {savingProfile ? 'Saving...' : 'Save'}
              </button>
            </div>
          </div>
        {/if}

        <div class="toggle-row">
          <div class="row-main">
            <div class="row-title">Vault access</div>
            <div class="row-sub">
              Instant effect &middot; Allow reading and storing raw secrets and attachments.
            </div>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={selectedPerson.can_access_vault}
            aria-label="Toggle vault access for {selectedPerson.username}"
            class="toggle-switch {selectedPerson.can_access_vault ? '' : 'toggle-switch-off'}"
            disabled={busyAction !== null}
            onclick={() => requestToggleVault(selectedPerson)}
          ></button>
        </div>

        <div class="toggle-row">
          <div class="row-main">
            <div class="row-title">Administrator</div>
            <div class="row-sub">
              {#if !canChangeAdmin && adminGuard.reason}
                {adminGuard.reason}
              {:else if selectedPerson.is_admin && isSelf}
                You can voluntarily step down when another enabled administrator exists.
              {:else}
                Manage user accounts, vault permissions, and single-use invite links.
              {/if}
            </div>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={selectedPerson.is_admin}
            aria-label="Toggle administrator role for {selectedPerson.username}"
            title={!canChangeAdmin ? (adminGuard.reason ?? undefined) : undefined}
            class="toggle-switch {selectedPerson.is_admin ? '' : 'toggle-switch-off'}"
            disabled={busyAction !== null || !canChangeAdmin}
            onclick={() => requestToggleAdmin(selectedPerson)}
          ></button>
        </div>
      </form>
    </section>

    <!-- 2. Invite Links -->
    <section class="section-block" aria-label="Invite links">
      <div class="section-head">
        <h2>Invite Links</h2>
      </div>
      <div class="surface-box">
        {#if inviteError}
          <div class="circles-inline-flash">
            <div class="flash flash-err" role="alert">
              <span class="flash-content">
                <span class="flash-icon"><Icon name="alert" size="sm" /></span>
                <span>{inviteError}</span>
              </span>
            </div>
          </div>
        {/if}

        {#if selectedPerson.active_invites.length === 0}
          <div class="empty-row">No pending invite links for this account.</div>
        {:else}
          {#each selectedPerson.active_invites as inv (inv.id)}
            <div class="list-row">
              <div class="row-main">
                <div class="row-title-line">
                  <span class="row-title">Pending invite</span>
                  <span class="micro-label">
                    Expires {formatRelativeFuture(inv.expires_at)}
                  </span>
                </div>
                <div class="row-sub tabular" title="Created {inv.created_at}">
                  Created by {inv.created_by} {formatRelativePast(inv.created_at)}
                  {#if inv.starter_circles.length > 0}
                    &middot; Starter circles: {inv.starter_circles.join(', ')}
                  {/if}
                </div>
              </div>
              <button
                type="button"
                class="btn btn-sm btn-danger"
                disabled={busyAction !== null}
                onclick={() => void executeRevokeInvite(inv)}
              >
                {busyAction === `revoke-invite:${inv.id}` ? 'Revoking...' : 'Revoke'}
              </button>
            </div>
          {/each}
        {/if}

        {#if selectedPerson.enabled}
          <form class="people-create-invite-form" onsubmit={handleCreateUserInvite}>
            <div class="row-title">Create new invite link</div>
            <div class="row-sub">
              Issue a fresh single-use link to onboard this person or re-link a new identity provider.
            </div>

            {#if ownedCircles.length > 0}
              <div class="field people-inline-field">
                <span class="field-label-text">Starter circles (optional)</span>
                <div class="filter-chips" role="group" aria-label="Starter circles for invite">
                  {#each ownedCircles as circle (circle)}
                    {@const selected = inviteCircles.includes(circle)}
                    <button
                      type="button"
                      class="filter-chip {selected ? 'filter-chip-active' : ''}"
                      aria-pressed={selected}
                      disabled={creatingInvite}
                      onclick={() =>
                        (inviteCircles = toggleCircleSelection(inviteCircles, circle))}
                    >
                      <span>{circle}</span>
                    </button>
                  {/each}
                </div>
              </div>
            {/if}

            <div class="people-inline-invite-footer">
              <div class="filter-chips" role="group" aria-label="Invite expiration">
                {#each TTL_OPTIONS as opt (opt.hours)}
                  <button
                    type="button"
                    class="filter-chip {inviteTtlHours === opt.hours ? 'filter-chip-active' : ''}"
                    aria-pressed={inviteTtlHours === opt.hours}
                    disabled={creatingInvite}
                    onclick={() => (inviteTtlHours = opt.hours)}
                  >
                    <span>{opt.label}</span>
                  </button>
                {/each}
              </div>
              <button
                type="submit"
                class="btn btn-primary btn-sm"
                disabled={creatingInvite}
              >
                <Icon name="link" size="sm" />
                <span>{creatingInvite ? 'Generating...' : 'Create invite link'}</span>
              </button>
            </div>
          </form>
        {/if}
      </div>
    </section>

    <!-- 3. Linked OIDC Identities -->
    <section class="section-block" aria-label="Linked identities">
      <div class="section-head">
        <h2>Linked Identities</h2>
      </div>
      <div class="surface-box">
        {#if selectedPerson.identities.length === 0}
          <div class="empty-row">
            No identity linked yet. Create an invite link above so this person can sign in.
          </div>
        {:else}
          {#each selectedPerson.identities as id (`${id.issuer}:${id.subject}`)}
            <div class="list-row">
              <div class="row-main">
                <div class="row-title-line">
                  <span class="row-title mono-wrap">{id.issuer}</span>
                </div>
                <div class="row-sub tabular">
                  <code>{id.subject}</code>
                  {#if id.email}
                    &middot; {id.email}
                  {/if}
                  &middot; {id.last_login_at
                    ? `Last sign-in ${formatRelativePast(id.last_login_at)}`
                    : `Linked ${formatRelativePast(id.created_at)}`}
                </div>
              </div>
              <button
                type="button"
                class="btn btn-sm btn-danger"
                disabled={busyAction !== null || !canUnlinkIdentities}
                title={!canUnlinkIdentities
                  ? 'Co-admin identities cannot be unlinked by another admin.'
                  : undefined}
                onclick={() => requestUnlinkIdentity(selectedPerson, id)}
              >
                {busyAction === `unlink:${id.issuer}:${id.subject}`
                  ? 'Unlinking...'
                  : 'Unlink'}
              </button>
            </div>
          {/each}
        {/if}
      </div>
    </section>

    <!-- 4. Sessions & Account Status -->
    <section class="section-block" aria-label="Sessions and account status">
      <div class="section-head">
        <h2>Danger zone</h2>
      </div>
      <div class="surface-box danger-box">
        <div class="list-row">
          <div class="row-main">
            <div class="row-title">Sign out everywhere</div>
            <div class="row-sub">
              Immediately revoke all active MCP tokens and browser sessions across restarts.
              {#if selectedPerson.tokens_valid_after}
                <span class="tabular">
                  &middot; Last cutoff {formatRelativePast(selectedPerson.tokens_valid_after)}
                </span>
              {/if}
            </div>
          </div>
          <button
            type="button"
            class="btn btn-sm btn-danger"
            disabled={busyAction !== null}
            onclick={() => requestRevokeSessions(selectedPerson)}
          >
            {busyAction === 'revoke-sessions' ? 'Revoking...' : 'Sign out everywhere'}
          </button>
        </div>

        <div class="list-row">
          <div class="row-main">
            <div class="row-title">
              {selectedPerson.enabled ? 'Disable account' : 'Re-enable account'}
            </div>
            <div class="row-sub">
              {#if !canChangeEnabled && adminGuard.reason}
                {adminGuard.reason}
              {:else if selectedPerson.enabled}
                Blocks sign-in and revokes active MCP tokens, web sessions, and pending invites.
              {:else}
                Allow this account to sign in and redeem invites again.
              {/if}
            </div>
          </div>
          {#if selectedPerson.enabled}
            <button
              type="button"
              class="btn btn-sm btn-danger"
              disabled={busyAction !== null || !canChangeEnabled}
              title={!canChangeEnabled ? (adminGuard.reason ?? undefined) : undefined}
              onclick={() => requestToggleEnabled(selectedPerson)}
            >
              Disable
            </button>
          {:else}
            <button
              type="button"
              class="btn btn-sm"
              disabled={busyAction !== null}
              onclick={() => requestToggleEnabled(selectedPerson)}
            >
              Re-enable
            </button>
          {/if}
        </div>
      </div>
    </section>
  {:else}
    <!-- List view -->
    <div class="settings-d2-pane-head circles-pane-head">
      <div class="settings-d2-pane-copy">
        <h1>People</h1>
        <p class="settings-d2-pane-sub">
          Manage user accounts, vault access, linked identities, and one-time invite links.
        </p>
      </div>
      <div class="section-head-actions">
        <button
          type="button"
          class="btn btn-sm"
          disabled={loading}
          onclick={() => void onRefresh()}
        >
          <Icon name="refresh" size="sm" />
          <span>{loading ? 'Refreshing...' : 'Refresh'}</span>
        </button>
        <button
          type="button"
          class="btn btn-primary btn-sm"
          onclick={() => onSelectPerson('new')}
        >
          <Icon name="plus" size="sm" />
          <span>Add person</span>
        </button>
      </div>
    </div>

    {#if error}
      <div class="flash flash-err" role="alert">
        <span class="flash-content">
          <span class="flash-icon"><Icon name="alert" size="sm" /></span>
          <span>{error}</span>
        </span>
        <button type="button" class="btn btn-sm" onclick={() => void onRefresh()}>
          Retry
        </button>
      </div>
    {/if}

    {#if loading && users.length === 0}
      <div class="loading-box" role="status">Loading people...</div>
    {:else if users.length === 0}
      <div class="surface-box empty-state">
        <h2>No accounts found</h2>
        <p>Add a person and generate a single-use invite link to onboard them.</p>
        <button
          type="button"
          class="btn btn-primary"
          onclick={() => onSelectPerson('new')}
        >
          <Icon name="plus" size="sm" />
          <span>Add person</span>
        </button>
      </div>
    {:else}
      <div class="surface-box" aria-label="User accounts">
        {#each users as person (person.username)}
          {@const isSelf = person.username === currentUser}
          <button
            type="button"
            class="settings-dir-row {person.enabled ? '' : 'circle-row-archived'}"
            onclick={() => onSelectPerson(person.username)}
          >
            <span class="settings-dir-left">
              <span class="settings-dir-text">
                <span class="row-title-line">
                  <span class="row-title">
                    {person.display_name.trim() || person.username}
                  </span>
                  {#if person.display_name.trim()}
                    <code class="micro-mono">@{person.username}</code>
                  {/if}
                  {#if isSelf}
                    <span class="micro-label">You</span>
                  {/if}
                  {#if person.is_admin}
                    <span class="people-badge people-badge-admin">Admin</span>
                  {/if}
                  {#if person.can_access_vault}
                    <span class="people-badge people-badge-vault">Vault</span>
                  {/if}
                  {#if !person.enabled}
                    <span class="archived-badge">Disabled</span>
                  {/if}
                </span>
                <span class="settings-dir-sub">{formatPersonSummary(person)}</span>
              </span>
            </span>
            <span class="settings-dir-right">
              <Icon name="chevron" size="sm" />
            </span>
          </button>
        {/each}
      </div>
    {/if}
  {/if}
</div>

{#if createdInvite !== null}
  <div class="modal-layer">
    <button
      type="button"
      class="scrim"
      tabindex="-1"
      aria-label="Close invite dialog"
      onclick={closeCreatedInviteModal}
    ></button>
    <div
      class="modal-dialog people-invite-modal"
      bind:this={inviteDialogEl}
      tabindex="-1"
      role="dialog"
      aria-modal="true"
      aria-labelledby="invite-modal-title"
    >
      <h2 id="invite-modal-title" class="modal-title">
        Invite link for {createdInvite.username}
      </h2>
      <p class="modal-body">
        This single-use link is shown once and cannot be retrieved again. Share it privately so
        they can bind their identity provider.
      </p>

      <div class="endpoint-bar people-invite-url-bar">
        <div class="endpoint-copy people-invite-url-copy">
          <label class="endpoint-label" for="people-invite-url-input">One-time invite URL</label>
          <input
            id="people-invite-url-input"
            type="text"
            class="people-invite-url-input"
            value={createdInvite.invite_url}
            readonly
            onclick={(e) => e.currentTarget.select()}
          />
        </div>
        <button
          type="button"
          class="btn btn-sm {copiedInviteUrl ? 'btn-active-subtle' : 'btn-primary'}"
          onclick={handleCopyInviteUrl}
        >
          <Icon name={copiedInviteUrl ? 'check' : 'copy'} size="sm" />
          <span>{copiedInviteUrl ? 'Copied' : 'Copy'}</span>
        </button>
      </div>

      <p class="hint people-invite-meta">
        Expires {formatRelativeFuture(createdInvite.expires_at)}
        {#if createdInvite.starter_circles.length > 0}
          &middot; Starter circles: {createdInvite.starter_circles.join(', ')}
        {/if}
      </p>

      <div class="modal-actions">
        <button type="button" class="btn btn-primary" onclick={closeCreatedInviteModal}>
          Done
        </button>
      </div>
    </div>
  </div>
{/if}
