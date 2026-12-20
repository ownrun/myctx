<script lang="ts">
  let { checked = $bindable(false), disabled }: { checked: boolean; disabled: boolean } = $props();
</script>

<label><input type="checkbox" bind:checked {disabled} /> Secret file</label>
{#if checked}
  <small>Agents see the filename and need your approval to download. Document readers can still open it.</small>
{/if}

<style>
  label { display: flex; align-items: center; gap: 7px; font-size: 0.88rem; }
</style>
