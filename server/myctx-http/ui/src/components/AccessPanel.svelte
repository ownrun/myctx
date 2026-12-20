<script lang="ts">
  import Icon from '../Icon.svelte';
  import DropdownMenu, { type DropdownOption } from './DropdownMenu.svelte';
  import {
    errorMessage,
    ApiError,
    isAclRole,
    isCircleLinkAccess,
    type AclRole,
    type CircleLinkAccess,
    type CircleView,
    type ConfirmModalState,
    type ContentAccessCircle,
    type ContentAccessMember,
    type ContentDocumentDetail,
    type DocumentAclMutationResponse,
    type MoveSpaceResponse,
  } from '../types';

  interface Props {
    document: ContentDocumentDetail;
    currentUser: string;
    knownUsers: string[];
    circles: CircleView[];
    request: <T>(
      path: string,
      options?: { method?: 'GET' | 'POST' | 'PUT' | 'DELETE'; body?: unknown },
    ) => Promise<T>;
    onRequestConfirm: (modal: ConfirmModalState) => void;
    onFlash: (kind: 'ok' | 'err', text: string) => void;
    onAclUpdated: (resp: DocumentAclMutationResponse) => Promise<void>;
    onSpaceMoved: (resp: MoveSpaceResponse) => Promise<void>;
  }

  let {
    document,
    currentUser,
    knownUsers,
    circles,
    request,
    onRequestConfirm,
    onFlash,
    onAclUpdated,
    onSpaceMoved,
  }: Props = $props();

  let moveTarget = $state('');
  let movingSpace = $state(false);
  let lastSpaceDocumentKey = '';

  let addMemberName = $state('');
  let addMemberRole = $state<AclRole>('read');
  let addCircleName = $state('');
  let addCircleAccess = $state<CircleLinkAccess>('write');
  let busy = $state(false);
  let error = $state<string | null>(null);

  const members = $derived(document.members ?? []);
  const linkedCircles = $derived(document.circles ?? []);
  const isOwner = $derived(document.my_access === 'owner');
  const isArchived = $derived(document.archived_at !== null);
  const ownerCount = $derived(members.filter((m) => m.role === 'owner').length);

  $effect(() => {
    const key = `${document.id}:${document.space}`;
    if (key !== lastSpaceDocumentKey) {
      lastSpaceDocumentKey = key;
      moveTarget = document.space;
      error = null;
    }
  });

  const circleByName = $derived.by(() => {
    const map = new Map<string, CircleView>();
    for (const c of circles) map.set(c.name, c);
    return map;
  });

  // Valid spaces owner can move this document to: personal space + writable active circles
  const spaceMoveOptions = $derived.by<DropdownOption[]>(() => {
    const seen = new Set<string>();
    const opts: DropdownOption[] = [];
    if (currentUser) {
      seen.add(currentUser);
      opts.push({
        value: currentUser,
        label: currentUser,
        hint: 'Personal space',
        icon: 'user',
        checked: moveTarget === currentUser,
      });
    }
    for (const c of circles) {
      if (c.archived_at !== null) continue;
      if (c.my_role !== 'owner' && c.my_role !== 'write' && c.name !== document.space) continue;
      if (seen.has(c.name)) continue;
      seen.add(c.name);
      opts.push({
        value: c.name,
        label: c.name,
        hint: c.auto_co_own ? 'Shared circle \u00B7 Joint ownership' : 'Shared circle',
        icon: 'users',
        checked: moveTarget === c.name,
      });
    }
    if (document.space && !seen.has(document.space)) {
      opts.push({
        value: document.space,
        label: document.space,
        icon: 'users',
        checked: moveTarget === document.space,
      });
    }
    return opts;
  });

  const roleRank: Record<AclRole, number> = { read: 1, write: 2, owner: 3 };

  interface MergedPersonRow {
    member: string;
    direct: ContentAccessMember | null;
    viaCircles: Array<{ circle: string; effectiveRole: AclRole }>;
    effectiveRole: AclRole;
  }

  // Merged People with access list: direct members + inherited circle members (ZERO duplicates)
  const mergedPeople = $derived.by<MergedPersonRow[]>(() => {
    const byMember = new Map<string, MergedPersonRow>();

    for (const m of members) {
      byMember.set(m.member, {
        member: m.member,
        direct: m,
        viaCircles: [],
        effectiveRole: m.role,
      });
    }

    for (const lc of linkedCircles) {
      const cView = circleByName.get(lc.circle);
      if (!cView) continue;
      const capRank = lc.access === 'write' ? 2 : 1;
      for (const cm of cView.members) {
        const effRank = Math.min(roleRank[cm.role], capRank);
        const effRole: AclRole = effRank >= 2 ? 'write' : 'read';
        const existing = byMember.get(cm.member);
        if (existing) {
          existing.viaCircles.push({ circle: lc.circle, effectiveRole: effRole });
          if (roleRank[effRole] > roleRank[existing.effectiveRole]) {
            existing.effectiveRole = effRole;
          }
        } else {
          byMember.set(cm.member, {
            member: cm.member,
            direct: null,
            viaCircles: [{ circle: lc.circle, effectiveRole: effRole }],
            effectiveRole: effRole,
          });
        }
      }
    }

    return Array.from(byMember.values()).sort((a, b) => {
      const rankDiff = roleRank[b.effectiveRole] - roleRank[a.effectiveRole];
      if (rankDiff !== 0) return rankDiff;
      if (a.member === currentUser) return -1;
      if (b.member === currentUser) return 1;
      return a.member.localeCompare(b.member);
    });
  });

  const availableUsers = $derived.by(() => {
    const existing = new Set(members.map((m) => m.member));
    return knownUsers.filter((u) => !existing.has(u));
  });

  const availableUserOptions = $derived<DropdownOption[]>(
    availableUsers.map((u) => ({
      value: u,
      label: u,
      checked: addMemberName === u,
    })),
  );

  const availableCircles = $derived.by(() => {
    const existing = new Set(linkedCircles.map((c) => c.circle));
    return circles.filter((c) => c.archived_at === null && !existing.has(c.name));
  });

  const availableCircleOptions = $derived<DropdownOption[]>(
    availableCircles.map((c) => ({
      value: c.name,
      label: c.name,
      hint: c.auto_co_own ? 'Joint ownership' : undefined,
      checked: addCircleName === c.name,
    })),
  );

  function memberRoleOptions(current: AclRole): DropdownOption[] {
    return [
      { value: 'read', label: 'read', hint: 'Read-only access', checked: current === 'read' },
      { value: 'write', label: 'write', hint: 'Can edit content & files', checked: current === 'write' },
      { value: 'owner', label: 'owner', hint: 'Full control & sharing', checked: current === 'owner' },
    ];
  }

  function circleAccessOptions(current: CircleLinkAccess): DropdownOption[] {
    return [
      { value: 'read', label: 'read', hint: 'Cap circle members to read-only', checked: current === 'read' },
      { value: 'write', label: 'write', hint: 'Allow up to write (per circle role)', checked: current === 'write' },
    ];
  }

  function formatPersonSubtitle(row: MergedPersonRow): string {
    const viaNames = row.viaCircles.map((v) => v.circle);
    if (row.direct) {
      if (row.direct.role === 'owner') {
        const base = ownerCount > 1 ? 'Joint owner' : 'Direct owner';
        return viaNames.length > 0 ? `${base} \u00B7 Also in ${viaNames.join(', ')}` : base;
      }
      return viaNames.length > 0
        ? `Direct share \u00B7 Also in ${viaNames.join(', ')}`
        : 'Direct share';
    }
    return viaNames.length > 0 ? `Via ${viaNames.join(', ')}` : 'Inherited';
  }

  function isSecretShareConfirmRequired(err: unknown, alreadyConfirmed: boolean): boolean {
    return (
      !alreadyConfirmed &&
      err instanceof ApiError &&
      err.status === 409 &&
      err.code === 'secret_share_confirmation_required'
    );
  }

  function requestMoveSpaceWithSecretConfirm(target: string) {
    onRequestConfirm({
      kind: 'custom',
      title: `Move document with vault secret to "${target}"?`,
      body: `Members of "${target}" will be able to open the secret fields and files on this document.`,
      confirmLabel: `Move to ${target}`,
      danger: true,
      onConfirm: () => executeMoveSpace(target, true),
    });
  }

  async function executeMoveSpace(targetSpace: string, confirmShareSecret: boolean) {
    movingSpace = true;
    error = null;
    try {
      const resp = await request<MoveSpaceResponse>(
        `/api/content/documents/${encodeURIComponent(document.id)}/space`,
        {
          method: 'PUT',
          body: {
            space: targetSpace,
            confirm_share_secret: confirmShareSecret,
          },
        },
      );
      await onSpaceMoved(resp);
      onFlash('ok', `Moved document to "${resp.space}".`);
    } catch (err) {
      if (isSecretShareConfirmRequired(err, confirmShareSecret)) {
        requestMoveSpaceWithSecretConfirm(targetSpace);
      } else {
        error = errorMessage(err, 'Failed to move document space.');
      }
    } finally {
      movingSpace = false;
    }
  }

  function handleMoveSpaceClick() {
    if (!isOwner || isArchived || movingSpace || !moveTarget || moveTarget === document.space) {
      return;
    }
    const target = moveTarget;
    if (document.has_secret && target !== currentUser) {
      requestMoveSpaceWithSecretConfirm(target);
    } else {
      void executeMoveSpace(target, false);
    }
  }

  async function executeAddMember(
    member: string,
    role: AclRole,
    confirmShareSecret: boolean,
  ) {
    busy = true;
    error = null;
    try {
      const resp = await request<DocumentAclMutationResponse>(
        `/api/content/documents/${encodeURIComponent(document.id)}/members`,
        {
          method: 'POST',
          body: {
            member,
            role,
            confirm_share_secret: confirmShareSecret,
          },
        },
      );
      addMemberName = '';
      addMemberRole = 'read';
      await onAclUpdated(resp);
      onFlash('ok', `Shared with ${member} (${role}).`);
    } catch (err) {
      if (isSecretShareConfirmRequired(err, confirmShareSecret)) {
        onRequestConfirm({
          kind: 'custom',
          title: `Share vault secret with ${member}?`,
          body: `Granting ${member} ${role} access lets them open secret fields and files too.`,
          confirmLabel: 'Share Including Secret',
          danger: true,
          onConfirm: () => executeAddMember(member, role, true),
        });
      } else {
        error = errorMessage(err, 'Failed to share document.');
      }
    } finally {
      busy = false;
    }
  }

  function handleAddMemberSubmit(event: SubmitEvent) {
    event.preventDefault();
    if (busy || !isOwner || isArchived) return;
    const member = addMemberName.trim().toLowerCase();
    if (!member) {
      error = 'Select or enter a username to share with.';
      return;
    }
    if (document.has_secret || addMemberRole === 'owner') {
      const notes: string[] = [];
      if (addMemberRole === 'owner') {
        notes.push(
          'Joint owners have full control and cannot be removed or demoted by another owner.',
        );
      }
      if (document.has_secret) {
        notes.push(
          'This person will be able to open secret fields and files on this document.',
        );
      }
      onRequestConfirm({
        kind: 'custom',
        title: `Share with ${member} as ${addMemberRole}?`,
        body: notes.join(' '),
        confirmLabel: document.has_secret ? 'Share Including Secret' : `Add as ${addMemberRole}`,
        danger: true,
        onConfirm: () => executeAddMember(member, addMemberRole, document.has_secret),
      });
    } else {
      void executeAddMember(member, addMemberRole, false);
    }
  }

  async function executeUpdateMember(member: string, role: AclRole) {
    busy = true;
    error = null;
    try {
      const resp = await request<DocumentAclMutationResponse>(
        `/api/content/documents/${encodeURIComponent(document.id)}/members/${encodeURIComponent(member)}`,
        {
          method: 'PUT',
          body: { role },
        },
      );
      await onAclUpdated(resp);
      onFlash('ok', `Updated ${member}'s access to ${role}.`);
    } catch (err) {
      error = errorMessage(err, 'Failed to update access.');
    } finally {
      busy = false;
    }
  }

  function handleMemberRoleChange(m: ContentAccessMember, nextRole: AclRole) {
    if (nextRole === m.role) return;
    if (nextRole === 'owner') {
      onRequestConfirm({
        kind: 'custom',
        title: `Promote ${m.member} to joint owner?`,
        body: 'Joint owners cannot be demoted or removed by another owner - only self-deassigned.',
        confirmLabel: 'Promote to Owner',
        danger: true,
        onConfirm: () => executeUpdateMember(m.member, 'owner'),
      });
    } else if (m.member === currentUser && m.role === 'owner') {
      onRequestConfirm({
        kind: 'custom',
        title: 'Step down from ownership?',
        body: `Your direct access will change from owner to ${nextRole}. You will no longer be able to manage sharing or archive this document.`,
        confirmLabel: `Change to ${nextRole}`,
        danger: true,
        onConfirm: () => executeUpdateMember(m.member, nextRole),
      });
    } else {
      void executeUpdateMember(m.member, nextRole);
    }
  }

  async function executeRemoveMember(member: string, isSelf: boolean) {
    busy = true;
    error = null;
    try {
      const resp = await request<DocumentAclMutationResponse>(
        `/api/content/documents/${encodeURIComponent(document.id)}/members/${encodeURIComponent(member)}`,
        { method: 'DELETE' },
      );
      await onAclUpdated(resp);
      onFlash('ok', isSelf ? 'Removed yourself from this document.' : `Removed ${member}'s direct access.`);
    } catch (err) {
      error = errorMessage(err, 'Failed to remove access.');
    } finally {
      busy = false;
    }
  }

  function requestRemoveMember(m: ContentAccessMember) {
    const isSelf = m.member === currentUser;
    onRequestConfirm({
      kind: 'custom',
      title: isSelf ? 'Leave this document?' : `Remove ${m.member}'s direct access?`,
      body: isSelf
        ? 'You will lose direct access to this document (any linked circle access may still apply).'
        : `${m.member} will lose direct access to this document.`,
      confirmLabel: isSelf ? 'Leave Document' : 'Remove Access',
      danger: true,
      onConfirm: () => executeRemoveMember(m.member, isSelf),
    });
  }

  async function executeLinkCircle(
    circle: string,
    access: CircleLinkAccess,
    confirmShareSecret: boolean,
  ) {
    busy = true;
    error = null;
    try {
      const resp = await request<DocumentAclMutationResponse>(
        `/api/content/documents/${encodeURIComponent(document.id)}/circles`,
        {
          method: 'POST',
          body: {
            circle,
            access,
            confirm_share_secret: confirmShareSecret,
          },
        },
      );
      addCircleName = '';
      addCircleAccess = 'write';
      await onAclUpdated(resp);
      onFlash('ok', `Linked to circle "${circle}" (${access}).`);
    } catch (err) {
      if (isSecretShareConfirmRequired(err, confirmShareSecret)) {
        onRequestConfirm({
          kind: 'custom',
          title: `Share vault secret with circle "${circle}"?`,
          body: `Linking to "${circle}" lets circle members open secret fields and files too.`,
          confirmLabel: 'Link Including Secret',
          danger: true,
          onConfirm: () => executeLinkCircle(circle, access, true),
        });
      } else {
        error = errorMessage(err, 'Failed to link circle.');
      }
    } finally {
      busy = false;
    }
  }

  function handleLinkCircleSubmit(event: SubmitEvent) {
    event.preventDefault();
    if (busy || !isOwner || isArchived) return;
    const circle = addCircleName.trim().toLowerCase();
    if (!circle) {
      error = 'Select a circle to link.';
      return;
    }
    if (document.has_secret) {
      onRequestConfirm({
        kind: 'custom',
        title: `Link document with vault secret to "${circle}"?`,
        body: `Members of "${circle}" can open secret fields and files with ${addCircleAccess} access.`,
        confirmLabel: 'Link Including Secret',
        danger: true,
        onConfirm: () => executeLinkCircle(circle, addCircleAccess, true),
      });
    } else {
      void executeLinkCircle(circle, addCircleAccess, false);
    }
  }

  async function executeUpdateCircleAccess(circle: string, access: CircleLinkAccess) {
    busy = true;
    error = null;
    try {
      const resp = await request<DocumentAclMutationResponse>(
        `/api/content/documents/${encodeURIComponent(document.id)}/circles/${encodeURIComponent(circle)}`,
        {
          method: 'PUT',
          body: { access },
        },
      );
      await onAclUpdated(resp);
      onFlash('ok', `Updated circle "${circle}" access cap to ${access}.`);
    } catch (err) {
      error = errorMessage(err, 'Failed to update circle link.');
    } finally {
      busy = false;
    }
  }

  async function executeUnlinkCircle(circle: ContentAccessCircle) {
    busy = true;
    error = null;
    try {
      const resp = await request<DocumentAclMutationResponse>(
        `/api/content/documents/${encodeURIComponent(document.id)}/circles/${encodeURIComponent(circle.circle)}`,
        { method: 'DELETE' },
      );
      await onAclUpdated(resp);
      onFlash('ok', `Unlinked circle "${circle.circle}".`);
    } catch (err) {
      error = errorMessage(err, 'Failed to unlink circle.');
    } finally {
      busy = false;
    }
  }

  function requestUnlinkCircle(circle: ContentAccessCircle) {
    onRequestConfirm({
      kind: 'custom',
      title: `Unlink circle "${circle.circle}"?`,
      body: `Members who only had access through "${circle.circle}" will lose access to this document.`,
      confirmLabel: 'Unlink Circle',
      danger: true,
      onConfirm: () => executeUnlinkCircle(circle),
    });
  }
</script>

<div class="access-panel">
  {#if isArchived}
    <p class="flush-note">
      This document is archived. Restore it before moving spaces or changing access.
    </p>
  {/if}

  {#if error}
    <div class="flash flash-err" role="alert">
      <span class="flash-content">
        <span class="flash-icon"><Icon name="alert" size="sm" /></span>
        <span>{error}</span>
      </span>
    </div>
  {/if}

  <!-- 1. Space -->
  <section class="section-block" aria-label="Space">
    <div class="section-head">
      <h2>Space</h2>
    </div>

    <div class="flush-list">
      <div class="flush-row access-space-row">
        <div class="row-main">
          <div class="row-title-line">
            <span class="row-cue" aria-hidden="true">
              <Icon name={document.space === currentUser ? 'user' : 'users'} size="sm" />
            </span>
            <span class="row-title"><code>{document.space}</code></span>
          </div>
          <div class="access-space-desc">
            Controls where this document lives. Moving to a shared circle redacts pre-share drafts.
          </div>
        </div>

        {#if isOwner && !isArchived}
          <div class="access-space-controls">
            <DropdownMenu
              label={moveTarget || document.space}
              ariaLabel="Move document to space"
              sheetTitle="Move to space"
              variant="select"
              size="sm"
              align="right"
              options={spaceMoveOptions}
              disabled={movingSpace || busy}
              onSelect={(val) => (moveTarget = val)}
            />
            <button
              type="button"
              class="btn btn-sm"
              disabled={movingSpace || busy || !moveTarget || moveTarget === document.space}
              onclick={handleMoveSpaceClick}
            >
              {movingSpace ? 'Moving...' : 'Move'}
            </button>
          </div>
        {/if}
      </div>
    </div>
  </section>

  <!-- 2. People with access (merged direct + inherited via circles, zero duplicates) -->
  <section class="section-block" aria-label="People with access">
    <div class="section-head">
      <h2>People with access</h2>
      <span class="section-head-state">
        {mergedPeople.length <= 1 && linkedCircles.length === 0
          ? 'Private \u00B7 Only you'
          : 'Shared'}
      </span>
    </div>

    {#if mergedPeople.length === 0}
      <div class="flush-empty">No people listed.</div>
    {:else}
      <div class="flush-list">
        {#each mergedPeople as row (row.member)}
          {@const direct = row.direct}
          {@const isSelf = row.member === currentUser}
          {@const isDirectOwner = direct?.role === 'owner'}
          {@const canChangeRole =
            direct !== null &&
            isOwner &&
            !isArchived &&
            !isDirectOwner}
          {@const canRemove =
            direct !== null &&
            isOwner &&
            !isArchived &&
            (!isDirectOwner || (isSelf && ownerCount > 1))}
          <div class="flush-row">
            <div class="row-main">
              <div class="row-title-line">
                <span class="row-title">{row.member}</span>
                {#if isSelf}
                  <span class="micro-label">You</span>
                {/if}
              </div>
              <div class="row-sub">{formatPersonSubtitle(row)}</div>
            </div>

            <div class="member-row-controls">
              {#if canChangeRole && direct}
                <DropdownMenu
                  label={direct.role}
                  ariaLabel="Access role for {row.member}"
                  sheetTitle="Access for {row.member}"
                  variant="select"
                  size="sm"
                  align="right"
                  options={memberRoleOptions(direct.role)}
                  disabled={busy}
                  onSelect={(val) => {
                    if (isAclRole(val)) handleMemberRoleChange(direct, val);
                  }}
                />
              {:else}
                <span class="role-static">{row.effectiveRole}</span>
              {/if}

              {#if canRemove && direct}
                <button
                  type="button"
                  class="btn btn-sm {isSelf ? 'btn-ghost' : 'btn-danger'}"
                  disabled={busy}
                  onclick={() => requestRemoveMember(direct)}
                >
                  {isSelf ? 'Leave' : 'Remove'}
                </button>
              {/if}
            </div>
          </div>
        {/each}
      </div>
    {/if}

    {#if document.has_secret}
      <div class="flush-inline-note">
        <span class="access-exposure-icon" aria-hidden="true">
          <Icon name="lock" size="sm" />
        </span>
        <span>
          Everyone above can open secret fields and files on this document.
        </span>
      </div>
    {/if}

    {#if isOwner && !isArchived}
      <form class="flush-inline-bar" onsubmit={handleAddMemberSubmit}>
        {#if availableUsers.length > 0}
          <div class="invite-grow">
            <DropdownMenu
              label={addMemberName || 'Add person...'}
              ariaLabel="Select person to share with"
              sheetTitle="Add person"
              variant="select"
              size="md"
              fullWidth={true}
              placeholder={!addMemberName}
              align="left"
              options={availableUserOptions}
              disabled={busy}
              onSelect={(val) => (addMemberName = val)}
            />
          </div>
        {:else}
          <input
            type="text"
            class="invite-text-input invite-grow"
            bind:value={addMemberName}
            placeholder="Username..."
            maxlength="63"
            disabled={busy}
          />
        {/if}

        <DropdownMenu
          label={addMemberRole}
          ariaLabel="Access role for new person"
          sheetTitle="Access role"
          variant="select"
          size="md"
          align="right"
          options={memberRoleOptions(addMemberRole)}
          disabled={busy}
          onSelect={(val) => {
            if (isAclRole(val)) addMemberRole = val;
          }}
        />

        <button
          type="submit"
          class="btn btn-sm"
          disabled={busy || !addMemberName.trim()}
        >
          Add
        </button>
      </form>
    {/if}
  </section>

  <!-- 3. Shared circles -->
  <section class="section-block" aria-label="Shared circles">
    <div class="section-head">
      <h2>Shared circles</h2>
    </div>

    {#if linkedCircles.length === 0}
      <div class="flush-empty">Not shared with any circle.</div>
    {:else}
      <div class="flush-list">
        {#each linkedCircles as c (c.circle)}
          <div class="flush-row">
            <div class="row-main">
              <div class="row-title-line">
                <span class="row-title">{c.circle}</span>
                {#if c.circle === document.space}
                  <span class="micro-label">Home circle</span>
                {/if}
              </div>
              <div class="row-sub">
                Members inherit up to {c.access} access (capped by their circle role).
              </div>
            </div>

            <div class="member-row-controls">
              {#if isOwner && !isArchived}
                <DropdownMenu
                  label={c.access}
                  ariaLabel="Access cap for circle {c.circle}"
                  sheetTitle="Access cap for {c.circle}"
                  variant="select"
                  size="sm"
                  align="right"
                  options={circleAccessOptions(c.access)}
                  disabled={busy}
                  onSelect={(val) => {
                    if (isCircleLinkAccess(val)) {
                      void executeUpdateCircleAccess(c.circle, val);
                    }
                  }}
                />
                <button
                  type="button"
                  class="btn btn-sm btn-danger"
                  disabled={busy}
                  onclick={() => requestUnlinkCircle(c)}
                >
                  Unlink
                </button>
              {:else}
                <span class="role-static">{c.access}</span>
              {/if}
            </div>
          </div>
        {/each}
      </div>
    {/if}

    {#if isOwner && !isArchived}
      <form class="flush-inline-bar" onsubmit={handleLinkCircleSubmit}>
        {#if availableCircles.length > 0}
          <div class="invite-grow">
            <DropdownMenu
              label={addCircleName || 'Link circle...'}
              ariaLabel="Select circle to link"
              sheetTitle="Link circle"
              variant="select"
              size="md"
              fullWidth={true}
              placeholder={!addCircleName}
              align="left"
              options={availableCircleOptions}
              disabled={busy}
              onSelect={(val) => (addCircleName = val)}
            />
          </div>
        {:else}
          <input
            type="text"
            class="invite-text-input invite-grow"
            bind:value={addCircleName}
            placeholder="Circle name..."
            maxlength="63"
            disabled={busy}
          />
        {/if}

        <DropdownMenu
          label={addCircleAccess}
          ariaLabel="Access cap for linked circle"
          sheetTitle="Circle access cap"
          variant="select"
          size="md"
          align="right"
          options={circleAccessOptions(addCircleAccess)}
          disabled={busy}
          onSelect={(val) => {
            if (isCircleLinkAccess(val)) addCircleAccess = val;
          }}
        />

        <button
          type="submit"
          class="btn btn-sm"
          disabled={busy || !addCircleName.trim()}
        >
          Link
        </button>
      </form>
    {/if}
  </section>
</div>
