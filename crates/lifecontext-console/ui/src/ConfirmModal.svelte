<script lang="ts">
  import type { ConfirmModalState } from './types';

  interface Props {
    modal: ConfirmModalState | null;
    busy: boolean;
    onCancel: () => void;
    onConfirm: () => void;
  }

  let { modal, busy, onCancel, onConfirm }: Props = $props();
  let cancelBtn = $state<HTMLButtonElement | null>(null);

  $effect(() => {
    if (modal !== null) {
      queueMicrotask(() => {
        cancelBtn?.focus();
      });
    }
  });

  const title = $derived.by(() => {
    if (!modal) return '';
    if (modal.kind === 'custom') return modal.title;
    if (modal.kind === 'delete-source') return `Delete "${modal.source.name}"?`;
    if (modal.kind === 'revoke-session') {
      const client = modal.session.client_name?.trim() || modal.session.client_id;
      return `Revoke "${client}" session?`;
    }
    return `Revoke all ${modal.count} MCP sessions?`;
  });

  const body = $derived.by(() => {
    if (!modal) return '';
    if (modal.kind === 'custom') return modal.body;
    if (modal.kind === 'delete-source') {
      return 'Syncing will stop and the encrypted credentials for this source will be permanently removed. Previously imported items and attachments will stay in your space.';
    }
    if (modal.kind === 'revoke-session') {
      return 'This client will be signed out immediately and must sign in again.';
    }
    return 'Every connected MCP client and active browser session will be signed out immediately and will need to sign in again.';
  });

  const actionLabel = $derived.by(() => {
    if (!modal) return '';
    if (modal.kind === 'custom') return busy ? 'Working...' : modal.confirmLabel;
    if (modal.kind === 'delete-source') return busy ? 'Deleting...' : 'Delete Source';
    if (modal.kind === 'revoke-session') return busy ? 'Revoking...' : 'Revoke Session';
    return busy ? 'Revoking...' : 'Revoke All';
  });

  const isDangerAction = $derived(
    modal?.kind === 'custom' ? modal.danger !== false : true,
  );
</script>

{#if modal !== null}
  <div class="modal-layer">
    <button
      type="button"
      class="scrim"
      tabindex="-1"
      aria-label="Close confirmation dialog"
      disabled={busy}
      onclick={onCancel}
    ></button>
    <div
      class="modal-dialog"
      role="dialog"
      aria-modal="true"
      aria-labelledby="confirm-modal-title"
      aria-describedby="confirm-modal-body"
    >
      <h2 id="confirm-modal-title" class="modal-title">{title}</h2>
      <p id="confirm-modal-body" class="modal-body">{body}</p>
      <div class="modal-actions">
        <button
          type="button"
          class="btn"
          bind:this={cancelBtn}
          disabled={busy}
          onclick={onCancel}
        >
          Cancel
        </button>
        <button
          type="button"
          class="btn {isDangerAction ? 'btn-danger-solid' : 'btn-primary'}"
          disabled={busy}
          onclick={onConfirm}
        >
          {actionLabel}
        </button>
      </div>
    </div>
  </div>
{/if}
