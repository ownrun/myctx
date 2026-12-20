<script lang="ts">
  import Icon from '../Icon.svelte';

  interface Props {
    open: boolean;
    onClose: () => void;
  }

  let { open, onClose }: Props = $props();

  const shortcuts = [
    { keys: ['\u2318K'], desc: 'Global search & jump' },
    { keys: ['/'], desc: 'Filter current table by keyword' },
    { keys: ['['], desc: 'Toggle navigation sidebar' },
    { keys: [']'], desc: 'Toggle document details inspector' },
    { keys: ['e'], desc: 'Edit current document' },
    { keys: ['1', '2', '3', '4'], desc: 'Switch Document / History / Links / Files' },
    { keys: ['j', 'k'], desc: 'Next / previous email in Email Feed' },
    { keys: ['i', 's', 'u'], desc: 'Import / Skip / Restore in Email Feed' },
    { keys: ['c', 'r'], desc: 'Customize & link / Refresh Email Feed' },
    { keys: ['Esc'], desc: 'Close modal or return' },
    { keys: ['?'], desc: 'Toggle keyboard shortcuts' },
  ];
</script>

{#if open}
  <div class="modal-layer">
    <button
      type="button"
      class="scrim"
      tabindex="-1"
      aria-label="Close keyboard shortcuts"
      onclick={onClose}
    ></button>
    <div
      class="modal-dialog shortcuts-dialog"
      role="dialog"
      aria-modal="true"
      aria-label="Keyboard shortcuts"
    >
      <div class="shortcuts-head">
        <h2 class="modal-title">Keyboard shortcuts</h2>
        <button
          type="button"
          class="icon-btn"
          aria-label="Close"
          onclick={onClose}
        >
          <Icon name="close" size="sm" />
        </button>
      </div>

      <div class="shortcuts-list">
        {#each shortcuts as row (row.desc)}
          <div class="shortcut-row">
            <span class="shortcut-desc">{row.desc}</span>
            <span class="shortcut-keys">
              {#each row.keys as k (k)}
                <kbd class="kbd-key">{k}</kbd>
              {/each}
            </span>
          </div>
        {/each}
      </div>
    </div>
  </div>
{/if}
