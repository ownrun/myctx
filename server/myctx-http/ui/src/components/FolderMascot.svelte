<script lang="ts">
  let { scene }: { scene: 'empty' | 'search' | 'shared' | 'history' } = $props();
</script>

<svg
  class:compact={scene === 'history'}
  viewBox="0 0 120 88"
  width="120"
  height="88"
  fill="none"
  stroke="#123d36"
  stroke-width="3"
  stroke-linecap="round"
  stroke-linejoin="round"
  aria-hidden="true"
>
  {#snippet folder(color: string, expression: 'smile' | 'surprise' | 'sleep')}
    <path
      d="M-39 -9Q-40 -15 -33 -15H-17Q-14 -15 -11 -12L-6 -7H33Q40 -7 39 0L36 26Q35 33 28 33H-28Q-35 33 -36 26Z"
      fill={color}
    />
    {#if expression === 'sleep'}
      <path d="M-24 9q6 6 12 0M12 9q6 6 12 0M-5 18q5 4 10 0" stroke-width="5" />
    {:else}
      <path d="M-18 6v7M18 6v7" stroke-width="7" />
      {#if expression === 'surprise'}
        <circle cx="-3" cy="20" r="3" fill="#123d36" />
      {:else}
        <path d="M-7 16q7 9 14 0" stroke-width="5" />
      {/if}
    {/if}
  {/snippet}

  {#if scene === 'shared'}
    <g transform="translate(27 20) rotate(-15) scale(.52)">
      {@render folder('#94c7e4', 'smile')}
    </g>
    <g transform="translate(93 20) rotate(15) scale(.52)">
      {@render folder('#f48b58', 'smile')}
    </g>
  {:else if scene === 'history'}
    <g transform="translate(41 22) rotate(-9) scale(.9)">
      {@render folder('#94c7e4', 'sleep')}
    </g>
    <g transform="translate(57 34) rotate(-5)">
      {@render folder('#f48b58', 'sleep')}
    </g>
  {:else}
    <path d="M27 43V32q0 -5 5 -5h56q5 0 5 5v11" fill="#f48b58" />
    {#if scene === 'empty'}
      <g transform="rotate(-8 60 25)">
        <rect x="34" y="5" width="52" height="39" rx="6" fill="#fffced" stroke-dasharray="4 5" />
        <path d="M60 13v15m-6 -6 6 6 6 -6" />
      </g>
    {:else}
      <rect x="34" y="9" width="52" height="40" rx="6" fill="#fffced" transform="rotate(-9 60 25)" />
      <path d="M43 21l25 -4M44 28l15 -2" />
    {/if}
  {/if}

  <g transform={scene === 'history' ? 'translate(73 51)' : 'translate(60 49)'}>
    {@render folder('#ffc452', scene === 'search' ? 'surprise' : 'smile')}
    {#if scene === 'search'}
      <path d="M30 19l14 14" stroke-width="10" />
      <path d="M30 19l14 14" stroke="#ed875d" stroke-width="4" />
      <circle cx="18" cy="9" r="16" fill="#d7f1fa" />
      <path d="M18 4v10" stroke-width="9" />
      <path d="M7 8q0 -4 4 -7" stroke="#fff" />
    {/if}
  </g>
</svg>

<style>
  svg { display: block; margin: 0 auto 16px; }
  .compact { width: 52px; height: auto; flex: none; margin: 0; }
</style>
