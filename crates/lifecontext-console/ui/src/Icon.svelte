<script lang="ts">
  export type IconName =
    | 'brand'
    | 'plus'
    | 'sync'
    | 'test'
    | 'pause'
    | 'play'
    | 'trash'
    | 'key'
    | 'copy'
    | 'check'
    | 'close'
    | 'logout'
    | 'lock'
    | 'alert'
    | 'refresh'
    | 'chevron'
    | 'chevron-left'
    | 'chevron-down'
    | 'arrow-left'
    | 'arrow-up'
    | 'arrow-down'
    | 'search'
    | 'filter'
    | 'mail'
    | 'paperclip'
    | 'download'
    | 'clock'
    | 'users'
    | 'archive'
    | 'expand'
    | 'columns'
    | 'history'
    | 'link'
    | 'external'
    | 'file-text'
    | 'image'
    | 'sidebar'
    | 'menu'
    | 'layers'
    | 'user'
    | 'shield'
    | 'help'
    | 'home'
    | 'arrow-right'
    | 'settings';

  interface Props {
    name: IconName;
    size?: 'sm' | 'md' | 'brand';
  }

  let { name, size = 'md' }: Props = $props();

  const sizeClass = $derived(
    size === 'brand' ? 'brand-mark' : size === 'sm' ? 'icon icon-sm' : 'icon',
  );
</script>

{#if name === 'brand'}
  <svg class={sizeClass} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <rect x="3" y="3" width="11" height="11" rx="2.5"></rect>
    <path d="M14 10h4.5A2.5 2.5 0 0 1 21 12.5v6A2.5 2.5 0 0 1 18.5 21h-6A2.5 2.5 0 0 1 10 18.5V14"></path>
  </svg>
{:else if name === 'plus'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M8 3.25v9.5M3.25 8h9.5"></path>
  </svg>
{:else if name === 'sync' || name === 'refresh'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M13.25 8A5.25 5.25 0 1 1 11.7 4.28L13.5 6"></path>
    <path d="M13.5 2.75V6h-3.25"></path>
  </svg>
{:else if name === 'test'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M2.5 8.25h2.4l1.5-3.5 2.4 6.5 1.7-3h3"></path>
  </svg>
{:else if name === 'pause'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M5.75 3.5v9M10.25 3.5v9"></path>
  </svg>
{:else if name === 'play'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M5 3.25 12.25 8 5 12.75z"></path>
  </svg>
{:else if name === 'trash'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M2.75 4.25h10.5M6 4.25V3a1 1 0 0 1 1-1h2a1 1 0 0 1 1 1v1.25M4.25 4.25l.65 8.5a1 1 0 0 0 1 .95h4.2a1 1 0 0 0 1-.95l.65-8.5"></path>
  </svg>
{:else if name === 'key'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <circle cx="5.5" cy="9.5" r="3"></circle>
    <path d="M7.75 7.25 13 2m-2.5 2.5 1.75 1.75M12 3l1.5 1.5"></path>
  </svg>
{:else if name === 'copy'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <rect x="5.5" y="5.5" width="7.75" height="7.75" rx="1.5"></rect>
    <path d="M3.75 10.5h-.5a1.5 1.5 0 0 1-1.5-1.5V3.25a1.5 1.5 0 0 1 1.5-1.5H9a1.5 1.5 0 0 1 1.5 1.5v.5"></path>
  </svg>
{:else if name === 'check'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M3.25 8.5 6.5 11.75 12.75 4.5"></path>
  </svg>
{:else if name === 'close'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M4 4l8 8M12 4l-8 8"></path>
  </svg>
{:else if name === 'logout'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M6.25 2.75H4a1.25 1.25 0 0 0-1.25 1.25v8A1.25 1.25 0 0 0 4 13.25h2.25M10.5 11l3-3-3-3M13.5 8H6.25"></path>
  </svg>
{:else if name === 'lock'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <rect x="3.25" y="7" width="9.5" height="6.5" rx="1.5"></rect>
    <path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2"></path>
  </svg>
{:else if name === 'alert'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M8 2.25 14 13H2z"></path>
    <path d="M8 6.25v3M8 11.25h.01"></path>
  </svg>
{:else if name === 'chevron'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M6 4.25 9.75 8 6 11.75"></path>
  </svg>
{:else if name === 'chevron-left'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M10 4.25 6.25 8 10 11.75"></path>
  </svg>
{:else if name === 'chevron-down'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M4.25 6 8 9.75 11.75 6"></path>
  </svg>
{:else if name === 'arrow-left'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M12.75 8H3.5M7.25 4.25 3.5 8l3.75 3.75"></path>
  </svg>
{:else if name === 'arrow-up'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M8 12.75V3.5M4.25 7.25 8 3.5l3.75 3.75"></path>
  </svg>
{:else if name === 'arrow-down'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M8 3.25v9.25M4.25 8.75 8 12.5l3.75-3.75"></path>
  </svg>
{:else if name === 'search'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <circle cx="7.25" cy="7.25" r="4.5"></circle>
    <path d="m10.75 10.75 3 3"></path>
  </svg>
{:else if name === 'filter'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M2.5 4.25h11M4.5 8h7M6.5 11.75h3"></path>
  </svg>
{:else if name === 'mail'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <rect x="2" y="3.25" width="12" height="9.5" rx="1.5"></rect>
    <path d="m2.75 4.25 5.25 4 5.25-4"></path>
  </svg>
{:else if name === 'paperclip'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M11.75 4.75 6.5 10a1.5 1.5 0 0 1-2.12-2.12l5.65-5.66a2.75 2.75 0 0 1 3.89 3.89l-5.65 5.66a4 4 0 0 1-5.66-5.66l4.95-4.95"></path>
  </svg>
{:else if name === 'download'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M8 2.5v7.75M5 7.5 8 10.5l3-3M2.75 12.75h10.5"></path>
  </svg>
{:else if name === 'clock'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <circle cx="8" cy="8" r="5.5"></circle>
    <path d="M8 5v3.25l2.25 1.25"></path>
  </svg>
{:else if name === 'users'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <circle cx="6" cy="5.5" r="2.25"></circle>
    <path d="M2.25 13a3.75 3.75 0 0 1 7.5 0"></path>
    <circle cx="11.25" cy="6" r="1.75"></circle>
    <path d="M11.25 9.75a3 3 0 0 1 2.75 3.25"></path>
  </svg>
{:else if name === 'archive'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <rect x="2" y="2.75" width="12" height="3" rx="0.75"></rect>
    <path d="M3.25 5.75v6.5a1 1 0 0 0 1 1h7.5a1 1 0 0 0 1-1v-6.5"></path>
    <path d="M6.5 8.5h3"></path>
  </svg>
{:else if name === 'expand'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M9.75 2.75h3.5v3.5M13.25 2.75 9 7M6.25 13.25h-3.5v-3.5M2.75 13.25 7 9"></path>
  </svg>
{:else if name === 'columns'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <rect x="2" y="2.75" width="12" height="10.5" rx="1.5"></rect>
    <path d="M6.5 2.75v10.5"></path>
  </svg>
{:else if name === 'history'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M3.25 8a4.75 4.75 0 1 0 1.3-3.25L2.75 6.5"></path>
    <path d="M2.75 3.5v3h3"></path>
    <path d="M8 5.25v2.9l2 1.1"></path>
  </svg>
{:else if name === 'link'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M6.5 9.5 9.5 6.5"></path>
    <path d="M7.75 4.75 9.25 3.25a2.5 2.5 0 0 1 3.54 3.54l-1.5 1.5"></path>
    <path d="M8.25 11.25 6.75 12.75a2.5 2.5 0 0 1-3.54-3.54l1.5-1.5"></path>
  </svg>
{:else if name === 'external'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M9.5 2.75h3.75V6.5M13.25 2.75 7.5 8.5"></path>
    <path d="M12.25 9.25v3a1 1 0 0 1-1 1h-7.5a1 1 0 0 1-1-1v-7.5a1 1 0 0 1 1-1h3"></path>
  </svg>
{:else if name === 'file-text'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M4 2.25h5.25L12.75 5.75v8a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-10.5a1 1 0 0 1 1-1z"></path>
    <path d="M9 2.25v3.5h3.5M5.5 8.5h5M5.5 11h3.5"></path>
  </svg>
{:else if name === 'image'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <rect x="2" y="2.75" width="12" height="10.5" rx="1.5"></rect>
    <circle cx="5.75" cy="6.25" r="1"></circle>
    <path d="m13.5 10.5-3.25-3.25L4.5 13"></path>
  </svg>
{:else if name === 'sidebar'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <rect x="2" y="2.75" width="12" height="10.5" rx="1.5"></rect>
    <path d="M5.75 2.75v10.5"></path>
  </svg>
{:else if name === 'menu'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M2.5 4.25h11M2.5 8h11M2.5 11.75h11"></path>
  </svg>
{:else if name === 'layers'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M8 2.25 13.5 5.25 8 8.25 2.5 5.25z"></path>
    <path d="m2.5 8.25 5.5 3 5.5-3"></path>
    <path d="m2.5 11.25 5.5 3 5.5-3"></path>
  </svg>
{:else if name === 'user'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <circle cx="8" cy="5.25" r="2.5"></circle>
    <path d="M3.25 13.25a4.75 4.75 0 0 1 9.5 0"></path>
  </svg>
{:else if name === 'shield'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M8 2 13 4v3.75c0 3.05-2.05 5.15-5 6.25-2.95-1.1-5-3.2-5-6.25V4z"></path>
  </svg>
{:else if name === 'help'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <circle cx="8" cy="8" r="5.75"></circle>
    <path d="M6.25 6.25a1.8 1.8 0 0 1 3.45.7c0 1.05-1.7 1.3-1.7 2.3"></path>
    <path d="M8 11.5h.01"></path>
  </svg>
{:else if name === 'home'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M2.5 7.25 8 2.75l5.5 4.5"></path>
    <path d="M4 6.5v6.25a.75.75 0 0 0 .75.75h6.5a.75.75 0 0 0 .75-.75V6.5"></path>
  </svg>
{:else if name === 'arrow-right'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M3.25 8h9.25M8.75 4.25 12.5 8l-3.75 3.75"></path>
  </svg>
{:else if name === 'settings'}
  <svg class={sizeClass} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <circle cx="8" cy="8" r="2.25"></circle>
    <path d="M12.9 9.7a1.1 1.1 0 0 0 .22 1.21l.04.04a1.33 1.33 0 1 1-1.88 1.88l-.04-.04a1.1 1.1 0 0 0-1.21-.22 1.1 1.1 0 0 0-.67 1.01v.12a1.33 1.33 0 1 1-2.66 0v-.06a1.1 1.1 0 0 0-.72-1.01 1.1 1.1 0 0 0-1.21.22l-.04.04a1.33 1.33 0 1 1-1.88-1.88l.04-.04a1.1 1.1 0 0 0 .22-1.21 1.1 1.1 0 0 0-1.01-.67h-.12a1.33 1.33 0 1 1 0-2.66h.06a1.1 1.1 0 0 0 1.01-.72 1.1 1.1 0 0 0-.22-1.21l-.04-.04a1.33 1.33 0 1 1 1.88-1.88l.04.04a1.1 1.1 0 0 0 1.21.22h.05a1.1 1.1 0 0 0 .67-1.01v-.12a1.33 1.33 0 1 1 2.66 0v.06a1.1 1.1 0 0 0 .67 1.01 1.1 1.1 0 0 0 1.21-.22l.04-.04a1.33 1.33 0 1 1 1.88 1.88l-.04.04a1.1 1.1 0 0 0-.22 1.21v.05a1.1 1.1 0 0 0 1.01.67h.12a1.33 1.33 0 1 1 0 2.66h-.06a1.1 1.1 0 0 0-1.01.67z"></path>
  </svg>
{/if}
