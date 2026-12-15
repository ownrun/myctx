<script lang="ts">
  import Icon from '../Icon.svelte';
  import DropdownMenu, { type DropdownOption } from './DropdownMenu.svelte';
  import {
    isAclRole,
    type AclRole,
    type CircleEnvelope,
    type CircleMemberView,
    type CircleView,
    type ConfirmModalState,
    type RemoveCircleMemberResponse,
  } from '../types';

  interface Props {
    circles: CircleView[];
    knownUsers: string[];
    currentUser: string;
    loading: boolean;
    error: string | null;
    includeArchived: boolean;
    selectedCircleSlug: string | null;
    isDesktopRail: boolean;
    request: <T>(
      path: string,
      options?: { method?: 'GET' | 'POST' | 'PUT' | 'DELETE'; body?: unknown },
    ) => Promise<T>;
    onSelectCircle: (slug: string | null) => void;
    onToggleIncludeArchived: (include: boolean) => void;
    onRefresh: () => Promise<void>;
    onFlash: (kind: 'ok' | 'err', text: string) => void;
    onRequestConfirm: (modal: ConfirmModalState) => void;
    onMutated: () => Promise<void>;
  }

  let {
    circles,
    knownUsers,
    currentUser,
    loading,
    error,
    includeArchived,
    selectedCircleSlug,
    isDesktopRail,
    request,
    onSelectCircle,
    onToggleIncludeArchived,
    onRefresh,
    onFlash,
    onRequestConfirm,
    onMutated,
  }: Props = $props();

  // Create circle form state
  let createName = $state('');
  let createDesc = $state('');
  let createAutoCoOwn = $state(false);
  let creating = $state(false);
  let createError = $state<string | null>(null);

  // Edit circle detail state
  let editDesc = $state('');
  let editAutoCoOwn = $state(false);
  let savingSettings = $state(false);
  let settingsError = $state<string | null>(null);
  let lastHydratedCircleKey = '';

  // Invite & member action state
  let inviteMember = $state('');
  let inviteRole = $state<AclRole>('write');
  let inviting = $state(false);
  let memberActionError = $state<string | null>(null);
  let busyMember = $state<string | null>(null);
  let busyArchive = $state(false);

  const isCreating = $derived(selectedCircleSlug === 'new');

  const selectedCircle = $derived.by(() => {
    if (!selectedCircleSlug || selectedCircleSlug === 'new') return null;
    return circles.find((c) => c.name === selectedCircleSlug) ?? null;
  });

  $effect(() => {
    const c = selectedCircle;
    const key = c ? `${c.name}:${c.description}:${c.auto_co_own ? '1' : '0'}` : '';
    if (key !== lastHydratedCircleKey) {
      lastHydratedCircleKey = key;
      if (c) {
        editDesc = c.description;
        editAutoCoOwn = c.auto_co_own;
        settingsError = null;
        memberActionError = null;
        inviteMember = '';
        inviteRole = 'write';
      }
    }
  });

  $effect(() => {
    if (isCreating) {
      createError = null;
    }
  });

  const isSelectedOwner = $derived(
    selectedCircle !== null && selectedCircle.my_role === 'owner',
  );
  const isSelectedArchived = $derived(
    selectedCircle !== null && selectedCircle.archived_at !== null,
  );
  const ownerCount = $derived(
    selectedCircle
      ? selectedCircle.members.filter((m) => m.role === 'owner').length
      : 0,
  );

  const availableInvitees = $derived.by(() => {
    if (!selectedCircle) return [];
    const existing = new Set(selectedCircle.members.map((m) => m.member));
    return knownUsers.filter((u) => !existing.has(u));
  });

  const inviteeOptions = $derived<DropdownOption[]>(
    availableInvitees.map((u) => ({
      value: u,
      label: u,
      checked: inviteMember === u,
    })),
  );

  const roleSelectOptions: Array<{ value: AclRole; label: string; hint: string }> = [
    { value: 'read', label: 'read', hint: 'Read-only access to shared documents' },
    { value: 'write', label: 'write', hint: 'Can edit documents and upload files' },
    { value: 'owner', label: 'owner', hint: 'Full control including members & settings' },
  ];

  function roleOptionsFor(current: AclRole): DropdownOption[] {
    return roleSelectOptions.map((r) => ({
      value: r.value,
      label: r.label,
      hint: r.hint,
      checked: current === r.value,
    }));
  }

  const settingsDirty = $derived(
    selectedCircle !== null &&
      (editDesc.trim() !== selectedCircle.description.trim() ||
        editAutoCoOwn !== selectedCircle.auto_co_own),
  );

  function formatCircleSummary(circle: CircleView): string {
    const names = circle.members.map((m) => m.member);
    const shown =
      names.length <= 3
        ? names.join(', ')
        : `${names.slice(0, 3).join(', ')} +${names.length - 3}`;
    const parts: string[] = [];
    if (shown) parts.push(shown);
    if (circle.auto_co_own) parts.push('Joint ownership');
    return parts.join(' \u00B7 ') || circle.description || 'Shared space';
  }

  function memberSubtitle(m: CircleMemberView): string {
    if (m.role === 'owner') {
      return m.member === currentUser
        ? 'Circle owner \u00B7 Can invite members and archive circle'
        : `Co-owner \u00B7 Only ${m.member} can step down from ownership`;
    }
    if (m.role === 'write') {
      return 'Can edit documents and upload files in this circle';
    }
    return 'Read-only access to documents in this circle';
  }

  async function handleCreateCircle(event: SubmitEvent) {
    event.preventDefault();
    if (creating) return;
    createError = null;
    const trimmedName = createName.trim().toLowerCase();
    if (!/^[a-z][a-z0-9_-]{0,62}$/.test(trimmedName)) {
      createError = 'Name must start with a lowercase letter and use only a-z, 0-9, _ or -.';
      return;
    }
    creating = true;
    try {
      const res = await request<CircleEnvelope>('/api/circles', {
        method: 'POST',
        body: {
          name: trimmedName,
          description: createDesc.trim(),
          auto_co_own: createAutoCoOwn,
        },
      });
      createName = '';
      createDesc = '';
      createAutoCoOwn = false;
      await onMutated();
      onSelectCircle(res.circle.name);
      onFlash('ok', `Created circle "${res.circle.name}".`);
    } catch (err) {
      createError = err instanceof Error ? err.message : 'Failed to create circle.';
    } finally {
      creating = false;
    }
  }

  async function handleSaveSettings(event: SubmitEvent) {
    event.preventDefault();
    if (!selectedCircle || savingSettings || !settingsDirty) return;
    savingSettings = true;
    settingsError = null;
    try {
      await request<CircleEnvelope>(
        `/api/circles/${encodeURIComponent(selectedCircle.name)}`,
        {
          method: 'PUT',
          body: {
            description: editDesc.trim(),
            auto_co_own: editAutoCoOwn,
          },
        },
      );
      await onMutated();
      onFlash('ok', `Saved settings for "${selectedCircle.name}".`);
    } catch (err) {
      settingsError = err instanceof Error ? err.message : 'Failed to update circle settings.';
    } finally {
      savingSettings = false;
    }
  }

  async function executeInvite(circleName: string, member: string, role: AclRole) {
    inviting = true;
    memberActionError = null;
    try {
      await request<CircleEnvelope>(
        `/api/circles/${encodeURIComponent(circleName)}/members`,
        {
          method: 'POST',
          body: { member, role },
        },
      );
      inviteMember = '';
      inviteRole = 'write';
      await onMutated();
      onFlash('ok', `Added ${member} to "${circleName}" as ${role}.`);
    } catch (err) {
      memberActionError = err instanceof Error ? err.message : 'Failed to add member.';
    } finally {
      inviting = false;
    }
  }

  function handleInviteSubmit(event: SubmitEvent) {
    event.preventDefault();
    if (!selectedCircle || inviting) return;
    const member = inviteMember.trim().toLowerCase();
    if (!member) {
      memberActionError = 'Select or enter a username to invite.';
      return;
    }
    if (inviteRole === 'owner') {
      const targetCircle = selectedCircle.name;
      onRequestConfirm({
        kind: 'custom',
        title: `Make ${member} a co-owner of "${targetCircle}"?`,
        body: 'Co-owners have full control over circle membership and settings. Under the Iron Ownership Rule, another owner cannot be demoted or removed - only self-deassigned.',
        confirmLabel: 'Add as Owner',
        danger: true,
        onConfirm: () => executeInvite(targetCircle, member, 'owner'),
      });
    } else {
      void executeInvite(selectedCircle.name, member, inviteRole);
    }
  }

  async function executeRoleChange(circleName: string, member: string, nextRole: AclRole) {
    busyMember = member;
    memberActionError = null;
    try {
      await request<CircleEnvelope>(
        `/api/circles/${encodeURIComponent(circleName)}/members/${encodeURIComponent(member)}`,
        {
          method: 'PUT',
          body: { role: nextRole },
        },
      );
      await onMutated();
      onFlash('ok', `Updated ${member}'s role in "${circleName}" to ${nextRole}.`);
    } catch (err) {
      memberActionError = err instanceof Error ? err.message : 'Failed to update role.';
    } finally {
      busyMember = null;
    }
  }

  function handleRoleChange(member: CircleMemberView, nextRole: AclRole) {
    if (!selectedCircle || nextRole === member.role) return;
    const targetCircle = selectedCircle.name;
    if (nextRole === 'owner') {
      onRequestConfirm({
        kind: 'custom',
        title: `Promote ${member.member} to owner of "${targetCircle}"?`,
        body: 'Once promoted, owners cannot be demoted or removed by another owner - they can only step down themselves.',
        confirmLabel: 'Promote to Owner',
        danger: true,
        onConfirm: () => executeRoleChange(targetCircle, member.member, 'owner'),
      });
    } else if (member.member === currentUser && member.role === 'owner') {
      onRequestConfirm({
        kind: 'custom',
        title: `Step down from owner of "${targetCircle}"?`,
        body: `Your role will change from owner to ${nextRole}. You will no longer be able to manage members or archive this circle unless another owner promotes you again.`,
        confirmLabel: `Change to ${nextRole}`,
        danger: true,
        onConfirm: () => executeRoleChange(targetCircle, member.member, nextRole),
      });
    } else {
      void executeRoleChange(targetCircle, member.member, nextRole);
    }
  }

  async function executeRemoveMember(circleName: string, member: string, isSelf: boolean) {
    busyMember = member;
    memberActionError = null;
    try {
      const res = await request<RemoveCircleMemberResponse>(
        `/api/circles/${encodeURIComponent(circleName)}/members/${encodeURIComponent(member)}`,
        { method: 'DELETE' },
      );
      await onMutated();
      if (isSelf) {
        onSelectCircle(null);
        const detached =
          res.detached_item_count > 0
            ? ` (${res.detached_item_count} sole-owned ${res.detached_item_count === 1 ? 'item' : 'items'} detached back to your personal space)`
            : '';
        onFlash('ok', `Left circle "${circleName}"${detached}.`);
      } else {
        onFlash('ok', `Removed ${member} from "${circleName}".`);
      }
    } catch (err) {
      memberActionError = err instanceof Error ? err.message : 'Failed to remove member.';
    } finally {
      busyMember = null;
    }
  }

  function requestRemoveMember(member: CircleMemberView) {
    if (!selectedCircle) return;
    const targetCircle = selectedCircle.name;
    onRequestConfirm({
      kind: 'custom',
      title: `Remove ${member.member} from "${targetCircle}"?`,
      body: `${member.member} will immediately lose access to items shared exclusively through "${targetCircle}".`,
      confirmLabel: 'Remove Member',
      danger: true,
      onConfirm: () => executeRemoveMember(targetCircle, member.member, false),
    });
  }

  function requestLeaveCircle(circle: CircleView) {
    onRequestConfirm({
      kind: 'custom',
      title: `Leave circle "${circle.name}"?`,
      body: `You will lose access to items shared exclusively through "${circle.name}". Any items you solely own will be detached from this circle and remain in your personal space.`,
      confirmLabel: 'Leave Circle',
      danger: true,
      onConfirm: () => executeRemoveMember(circle.name, currentUser, true),
    });
  }

  async function executeArchiveToggle(circle: CircleView, archive: boolean) {
    busyArchive = true;
    memberActionError = null;
    try {
      await request<CircleEnvelope>(
        `/api/circles/${encodeURIComponent(circle.name)}/${archive ? 'archive' : 'restore'}`,
        { method: 'POST', body: {} },
      );
      await onMutated();
      if (archive && !includeArchived) {
        onSelectCircle(null);
      }
      onFlash(
        'ok',
        archive
          ? `Archived circle "${circle.name}".`
          : `Restored circle "${circle.name}".`,
      );
    } catch (err) {
      memberActionError =
        err instanceof Error
          ? err.message
          : archive
            ? 'Failed to archive circle.'
            : 'Failed to restore circle.';
    } finally {
      busyArchive = false;
    }
  }

  function requestArchiveCircle(circle: CircleView) {
    onRequestConfirm({
      kind: 'custom',
      title: `Archive circle "${circle.name}"?`,
      body: 'Archiving hides this circle from active spaces and blocks new shares into it. Existing owners can restore it anytime.',
      confirmLabel: 'Archive Circle',
      danger: true,
      onConfirm: () => executeArchiveToggle(circle, true),
    });
  }
</script>

<div class="circles-view">
  {#if isCreating}
    {#if isDesktopRail}
      <div class="settings-d2-editor-crumb">
        <button
          type="button"
          class="settings-d2-back-btn"
          onclick={() => onSelectCircle(null)}
        >
          <Icon name="arrow-left" size="sm" />
          <span>Circles</span>
        </button>
        <span class="topbar-crumb-sep" aria-hidden="true">/</span>
        <span class="topbar-crumb-title">New circle</span>
      </div>
    {/if}

    <form class="surface-box" onsubmit={handleCreateCircle}>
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
          <label for="new-circle-name">Circle name</label>
          <input
            id="new-circle-name"
            type="text"
            bind:value={createName}
            placeholder="e.g. kids, tax-2026, cabin"
            maxlength="63"
            required
            disabled={creating}
          />
          <span class="hint">Lowercase letters, digits, hyphens, or underscores.</span>
        </div>

        <div class="field">
          <label for="new-circle-desc">Description</label>
          <input
            id="new-circle-desc"
            type="text"
            bind:value={createDesc}
            placeholder="What belongs in this shared space?"
            maxlength="300"
            disabled={creating}
          />
        </div>
      </div>

      <div class="toggle-row">
        <div class="row-main">
          <div class="row-title">Joint ownership</div>
          <div class="row-sub">
            Every circle owner automatically co-owns new documents added here.
          </div>
        </div>
        <button
          type="button"
          role="switch"
          aria-checked={createAutoCoOwn}
          aria-label="Toggle joint ownership"
          class="toggle-switch {createAutoCoOwn ? '' : 'toggle-switch-off'}"
          disabled={creating}
          onclick={() => (createAutoCoOwn = !createAutoCoOwn)}
        ></button>
      </div>

      <div class="circles-form-footer">
        <span class="hint">You will be created as the first owner.</span>
        <div class="circles-form-actions">
          <button
            type="button"
            class="btn btn-sm"
            disabled={creating}
            onclick={() => onSelectCircle(null)}
          >
            Cancel
          </button>
          <button type="submit" class="btn btn-primary btn-sm" disabled={creating}>
            {creating ? 'Creating...' : 'Create circle'}
          </button>
        </div>
      </div>
    </form>
  {:else if selectedCircle}
    {@const cannotLeave = isSelectedOwner && ownerCount <= 1}
    {#if isDesktopRail}
      <div class="settings-d2-editor-crumb">
        <button
          type="button"
          class="settings-d2-back-btn"
          onclick={() => onSelectCircle(null)}
        >
          <Icon name="arrow-left" size="sm" />
          <span>Circles</span>
        </button>
        <span class="topbar-crumb-sep" aria-hidden="true">/</span>
        <span class="topbar-crumb-title">{selectedCircle.name}</span>
        {#if isSelectedArchived}
          <span class="archived-badge">Archived</span>
        {/if}
      </div>
    {/if}

    {#if memberActionError}
      <div class="flash flash-err" role="alert">
        <span class="flash-content">
          <span class="flash-icon"><Icon name="alert" size="sm" /></span>
          <span>{memberActionError}</span>
        </span>
      </div>
    {/if}

    <!-- 1. Overview -->
    <section class="section-block" aria-label="Circle overview">
      <div class="section-head">
        <h2>Overview</h2>
      </div>
      <form class="surface-box" onsubmit={handleSaveSettings}>
        {#if settingsError}
          <div class="circles-inline-flash">
            <div class="flash flash-err" role="alert">
              <span class="flash-content">
                <span class="flash-icon"><Icon name="alert" size="sm" /></span>
                <span>{settingsError}</span>
              </span>
            </div>
          </div>
        {/if}

        <div class="circles-detail-form">
          <div class="field">
            <label for="circle-desc-input">Description</label>
            <input
              id="circle-desc-input"
              type="text"
              bind:value={editDesc}
              placeholder="Short description of this shared space"
              maxlength="300"
              disabled={!isSelectedOwner || isSelectedArchived || savingSettings}
            />
          </div>
        </div>

        <div class="toggle-row">
          <div class="row-main">
            <div class="row-title">Joint ownership</div>
            <div class="row-sub">
              Every circle owner automatically co-owns new documents added here.
            </div>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={editAutoCoOwn}
            aria-label="Toggle joint ownership"
            class="toggle-switch {editAutoCoOwn ? '' : 'toggle-switch-off'}"
            disabled={!isSelectedOwner || isSelectedArchived || savingSettings}
            onclick={() => (editAutoCoOwn = !editAutoCoOwn)}
          ></button>
        </div>

        {#if isSelectedOwner && !isSelectedArchived && settingsDirty}
          <div class="circles-form-footer">
            <span class="hint">Unsaved changes</span>
            <div class="circles-form-actions">
              <button
                type="button"
                class="btn btn-sm"
                disabled={savingSettings}
                onclick={() => {
                  editDesc = selectedCircle.description;
                  editAutoCoOwn = selectedCircle.auto_co_own;
                  settingsError = null;
                }}
              >
                Reset
              </button>
              <button
                type="submit"
                class="btn btn-primary btn-sm"
                disabled={savingSettings}
              >
                {savingSettings ? 'Saving...' : 'Save'}
              </button>
            </div>
          </div>
        {/if}
      </form>
    </section>

    <!-- 2. Members -->
    <section class="section-block" aria-label="Circle members">
      <div class="section-head">
        <h2>Members</h2>
      </div>
      <div class="surface-box">
        {#each selectedCircle.members as m (m.member)}
          {@const isSelf = m.member === currentUser}
          {@const isTargetOwner = m.role === 'owner'}
          {@const canEditRole =
            isSelectedOwner &&
            !isSelectedArchived &&
            (!isTargetOwner || (isSelf && ownerCount > 1))}
          {@const canRemove =
            isSelectedOwner && !isSelectedArchived && !isTargetOwner && !isSelf}
          <div class="list-row">
            <div class="row-main">
              <div class="row-title-line">
                <span class="row-title">{m.member}</span>
                {#if isSelf}
                  <span class="micro-label">You</span>
                {/if}
              </div>
              <div class="row-sub">{memberSubtitle(m)}</div>
            </div>

            <div class="member-row-controls">
              {#if canEditRole && !isTargetOwner}
                <DropdownMenu
                  label={m.role}
                  ariaLabel="Role for {m.member}"
                  sheetTitle="Role for {m.member}"
                  variant="select"
                  size="sm"
                  align="right"
                  options={roleOptionsFor(m.role)}
                  disabled={busyMember !== null}
                  onSelect={(val) => {
                    if (isAclRole(val)) handleRoleChange(m, val);
                  }}
                />
              {:else}
                <span class="role-static">{m.role}</span>
              {/if}

              {#if canRemove}
                <button
                  type="button"
                  class="btn btn-sm btn-danger"
                  disabled={busyMember !== null}
                  onclick={() => requestRemoveMember(m)}
                >
                  Remove
                </button>
              {/if}
            </div>
          </div>
        {/each}

        {#if isSelectedOwner && !isSelectedArchived}
          <form class="invite-inline-row" onsubmit={handleInviteSubmit}>
            {#if availableInvitees.length > 0}
              <div class="invite-grow">
                <DropdownMenu
                  label={inviteMember || 'Invite member...'}
                  ariaLabel="Select user to invite"
                  sheetTitle="Invite member"
                  variant="select"
                  size="md"
                  fullWidth={true}
                  placeholder={!inviteMember}
                  align="left"
                  options={inviteeOptions}
                  disabled={inviting}
                  onSelect={(val) => (inviteMember = val)}
                />
              </div>
            {:else}
              <input
                type="text"
                class="invite-text-input invite-grow"
                bind:value={inviteMember}
                placeholder="Username to invite..."
                maxlength="63"
                disabled={inviting}
              />
            {/if}

            <DropdownMenu
              label={inviteRole}
              ariaLabel="Role for invited member"
              sheetTitle="Member role"
              variant="select"
              size="md"
              align="right"
              options={roleOptionsFor(inviteRole)}
              disabled={inviting}
              onSelect={(val) => {
                if (isAclRole(val)) inviteRole = val;
              }}
            />

            <button
              type="submit"
              class="btn btn-primary btn-sm"
              disabled={inviting || !inviteMember.trim()}
            >
              {inviting ? 'Adding...' : 'Invite'}
            </button>
          </form>
        {/if}
      </div>
    </section>

    <!-- 3. Danger zone -->
    <section class="section-block" aria-label="Danger zone">
      <div class="section-head">
        <h2>Danger zone</h2>
      </div>
      <div class="surface-box danger-box">
        {#if !isSelectedArchived}
          <div class="list-row">
            <div class="row-main">
              <div class="row-title">Leave circle</div>
              <div class="row-sub">
                {#if cannotLeave}
                  Promote another member to owner before leaving this circle.
                {:else}
                  Step down from {selectedCircle.name}. Sole-owned documents return to your personal space.
                {/if}
              </div>
            </div>
            <button
              type="button"
              class="btn btn-sm btn-danger"
              disabled={busyMember !== null || cannotLeave}
              title={cannotLeave ? 'Cannot leave as the last owner' : undefined}
              onclick={() => requestLeaveCircle(selectedCircle)}
            >
              Leave
            </button>
          </div>
        {/if}

        {#if isSelectedOwner}
          <div class="list-row">
            <div class="row-main">
              <div class="row-title">
                {isSelectedArchived ? 'Restore circle' : 'Archive circle'}
              </div>
              <div class="row-sub">
                {isSelectedArchived
                  ? 'Make this circle active again for browsing and new shares.'
                  : 'Hide from active spaces and block new shares. Restorable anytime.'}
              </div>
            </div>
            {#if isSelectedArchived}
              <button
                type="button"
                class="btn btn-sm"
                disabled={busyArchive}
                onclick={() => void executeArchiveToggle(selectedCircle, false)}
              >
                {busyArchive ? 'Restoring...' : 'Restore'}
              </button>
            {:else}
              <button
                type="button"
                class="btn btn-sm btn-danger"
                disabled={busyArchive}
                onclick={() => requestArchiveCircle(selectedCircle)}
              >
                {busyArchive ? 'Archiving...' : 'Archive'}
              </button>
            {/if}
          </div>
        {/if}
      </div>
    </section>
  {:else}
    <!-- List view (Calm rows matching Settings -> Connectors) -->
    <div class="settings-d2-pane-head circles-pane-head">
      <div class="settings-d2-pane-copy">
        <h1>Circles</h1>
        <p class="settings-d2-pane-sub">
          Shared spaces with joint ownership and role-based access.
        </p>
      </div>
      <div class="section-head-actions">
        <button
          type="button"
          class="btn btn-primary btn-sm"
          onclick={() => onSelectCircle('new')}
        >
          <Icon name="plus" size="sm" />
          <span>New circle</span>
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

    {#if loading && circles.length === 0}
      <div class="loading-box" role="status">Loading circles...</div>
    {:else if circles.length === 0}
      <div class="surface-box empty-state">
        <h2>No shared circles yet</h2>
        <p>
          Create a circle (for example <code>family</code> or <code>home</code>) to share
          documents with joint ownership and role-based access.
        </p>
        <button
          type="button"
          class="btn btn-primary"
          onclick={() => onSelectCircle('new')}
        >
          <Icon name="plus" size="sm" />
          <span>Create your first circle</span>
        </button>
      </div>
    {:else}
      <div class="surface-box" aria-label="Shared circles">
        {#each circles as circle (circle.name)}
          {@const isArchived = circle.archived_at !== null}
          <button
            type="button"
            class="settings-dir-row {isArchived ? 'circle-row-archived' : ''}"
            onclick={() => onSelectCircle(circle.name)}
          >
            <span class="settings-dir-left">
              <span class="settings-dir-text">
                <span class="row-title-line">
                  <span class="row-title">{circle.name}</span>
                  {#if circle.my_role}
                    <span class="role-static">{circle.my_role}</span>
                  {/if}
                  {#if isArchived}
                    <span class="archived-badge">Archived</span>
                  {/if}
                </span>
                <span class="settings-dir-sub">{formatCircleSummary(circle)}</span>
              </span>
            </span>
            <span class="settings-dir-right">
              <Icon name="chevron" size="sm" />
            </span>
          </button>
        {/each}
      </div>
    {/if}

    <div class="circles-footer-toggle">
      <button
        type="button"
        class="inline-link"
        disabled={loading}
        onclick={() => onToggleIncludeArchived(!includeArchived)}
      >
        {includeArchived ? 'Hide archived circles' : 'Show archived circles'}
      </button>
    </div>
  {/if}
</div>
