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
    | 'columns'
    | 'history'
    | 'link'
    | 'external'
    | 'file-text'
    | 'image'
    | 'sidebar'
    | 'sidebar-right'
    | 'more'
    | 'eye'
    | 'eye-off'
    | 'upload'
    | 'file'
    | 'menu'
    | 'layers'
    | 'user'
    | 'shield'
    | 'help'
    | 'arrow-right'
    | 'settings'
    | 'edit'
    | 'share'
    | 'sun'
    | 'moon'
    | 'monitor';

  interface Props {
    name: IconName;
    size?: 'sm' | 'md' | 'brand';
  }

  let { name, size = 'md' }: Props = $props();

  const STROKE_WIDTH: Partial<Record<IconName, number>> = {
    check: 1.8,
    plus: 1.75,
    pause: 1.75,
    close: 1.75,
    chevron: 1.75,
    'chevron-down': 1.75,
    mail: 1.5,
    paperclip: 1.5,
    clock: 1.5,
    users: 1.5,
    archive: 1.5,
    columns: 1.5,
    history: 1.5,
    link: 1.5,
    'file-text': 1.5,
    image: 1.5,
    sidebar: 1.5,
    'sidebar-right': 1.5,
    eye: 1.5,
    'eye-off': 1.5,
    upload: 1.5,
    file: 1.5,
    layers: 1.5,
    user: 1.5,
    shield: 1.5,
    help: 1.5,
    settings: 1.5,
    edit: 1.5,
    share: 1.5,
    sun: 1.5,
    moon: 1.5,
    monitor: 1.5,
  };

  const sizeClass = $derived(
    size === 'brand' ? 'brand-mark' : size === 'sm' ? 'icon icon-sm' : 'icon',
  );
  const viewBox = $derived(name === 'brand' ? '0 0 24 24' : '0 0 16 16');
  const strokeWidth = $derived(STROKE_WIDTH[name] ?? 1.6);
</script>

<svg
  class={sizeClass}
  {viewBox}
  fill="none"
  stroke="currentColor"
  stroke-width={strokeWidth}
  stroke-linecap="round"
  stroke-linejoin="round"
  aria-hidden="true"
>
  {#if name === 'brand'}
    <image href="/icon.svg" width="24" height="24"></image>
  {:else if name === 'plus'}
    <path d="M8 3.25v9.5M3.25 8h9.5"></path>
  {:else if name === 'sync' || name === 'refresh'}
    <path d="M13.25 8A5.25 5.25 0 1 1 11.7 4.28L13.5 6"></path>
    <path d="M13.5 2.75V6h-3.25"></path>
  {:else if name === 'test'}
    <path d="M2.5 8.25h2.4l1.5-3.5 2.4 6.5 1.7-3h3"></path>
  {:else if name === 'pause'}
    <path d="M5.75 3.5v9M10.25 3.5v9"></path>
  {:else if name === 'play'}
    <path d="M5 3.25 12.25 8 5 12.75z"></path>
  {:else if name === 'trash'}
    <path d="M2.75 4.25h10.5M6 4.25V3a1 1 0 0 1 1-1h2a1 1 0 0 1 1 1v1.25M4.25 4.25l.65 8.5a1 1 0 0 0 1 .95h4.2a1 1 0 0 0 1-.95l.65-8.5"></path>
  {:else if name === 'key'}
    <circle cx="5.5" cy="9.5" r="3"></circle>
    <path d="M7.75 7.25 13 2m-2.5 2.5 1.75 1.75M12 3l1.5 1.5"></path>
  {:else if name === 'copy'}
    <rect x="5.5" y="5.5" width="7.75" height="7.75" rx="1.5"></rect>
    <path d="M3.75 10.5h-.5a1.5 1.5 0 0 1-1.5-1.5V3.25a1.5 1.5 0 0 1 1.5-1.5H9a1.5 1.5 0 0 1 1.5 1.5v.5"></path>
  {:else if name === 'check'}
    <path d="M3.25 8.5 6.5 11.75 12.75 4.5"></path>
  {:else if name === 'close'}
    <path d="M4 4l8 8M12 4l-8 8"></path>
  {:else if name === 'logout'}
    <path d="M6.25 2.75H4a1.25 1.25 0 0 0-1.25 1.25v8A1.25 1.25 0 0 0 4 13.25h2.25M10.5 11l3-3-3-3M13.5 8H6.25"></path>
  {:else if name === 'lock'}
    <rect x="3.25" y="7" width="9.5" height="6.5" rx="1.5"></rect>
    <path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2"></path>
  {:else if name === 'alert'}
    <path d="M8 2.25 14 13H2z"></path>
    <path d="M8 6.25v3M8 11.25h.01"></path>
  {:else if name === 'chevron'}
    <path d="M6 4.25 9.75 8 6 11.75"></path>
  {:else if name === 'chevron-down'}
    <path d="M4.25 6 8 9.75 11.75 6"></path>
  {:else if name === 'arrow-left'}
    <path d="M12.75 8H3.5M7.25 4.25 3.5 8l3.75 3.75"></path>
  {:else if name === 'arrow-up'}
    <path d="M8 12.75V3.5M4.25 7.25 8 3.5l3.75 3.75"></path>
  {:else if name === 'arrow-down'}
    <path d="M8 3.25v9.25M4.25 8.75 8 12.5l3.75-3.75"></path>
  {:else if name === 'search'}
    <circle cx="7.25" cy="7.25" r="4.5"></circle>
    <path d="m10.75 10.75 3 3"></path>
  {:else if name === 'filter'}
    <path d="M2.5 4.25h11M4.5 8h7M6.5 11.75h3"></path>
  {:else if name === 'mail'}
    <rect x="2" y="3.25" width="12" height="9.5" rx="1.5"></rect>
    <path d="m2.75 4.25 5.25 4 5.25-4"></path>
  {:else if name === 'paperclip'}
    <path d="M11.75 4.75 6.5 10a1.5 1.5 0 0 1-2.12-2.12l5.65-5.66a2.75 2.75 0 0 1 3.89 3.89l-5.65 5.66a4 4 0 0 1-5.66-5.66l4.95-4.95"></path>
  {:else if name === 'download'}
    <path d="M8 2.5v7.75M5 7.5 8 10.5l3-3M2.75 12.75h10.5"></path>
  {:else if name === 'clock'}
    <circle cx="8" cy="8" r="5.5"></circle>
    <path d="M8 5v3.25l2.25 1.25"></path>
  {:else if name === 'users'}
    <circle cx="6" cy="5.5" r="2.25"></circle>
    <path d="M2.25 13a3.75 3.75 0 0 1 7.5 0"></path>
    <circle cx="11.25" cy="6" r="1.75"></circle>
    <path d="M11.25 9.75a3 3 0 0 1 2.75 3.25"></path>
  {:else if name === 'archive'}
    <rect x="2" y="2.75" width="12" height="3" rx="0.75"></rect>
    <path d="M3.25 5.75v6.5a1 1 0 0 0 1 1h7.5a1 1 0 0 0 1-1v-6.5"></path>
    <path d="M6.5 8.5h3"></path>
  {:else if name === 'columns'}
    <rect x="2" y="2.75" width="12" height="10.5" rx="1.5"></rect>
    <path d="M6.5 2.75v10.5"></path>
  {:else if name === 'history'}
    <path d="M3.25 8a4.75 4.75 0 1 0 1.3-3.25L2.75 6.5"></path>
    <path d="M2.75 3.5v3h3"></path>
    <path d="M8 5.25v2.9l2 1.1"></path>
  {:else if name === 'link'}
    <path d="M6.5 9.5 9.5 6.5"></path>
    <path d="M7.75 4.75 9.25 3.25a2.5 2.5 0 0 1 3.54 3.54l-1.5 1.5"></path>
    <path d="M8.25 11.25 6.75 12.75a2.5 2.5 0 0 1-3.54-3.54l1.5-1.5"></path>
  {:else if name === 'external'}
    <path d="M9.5 2.75h3.75V6.5M13.25 2.75 7.5 8.5"></path>
    <path d="M12.25 9.25v3a1 1 0 0 1-1 1h-7.5a1 1 0 0 1-1-1v-7.5a1 1 0 0 1 1-1h3"></path>
  {:else if name === 'file-text'}
    <path d="M4 2.25h5.25L12.75 5.75v8a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-10.5a1 1 0 0 1 1-1z"></path>
    <path d="M9 2.25v3.5h3.5M5.5 8.5h5M5.5 11h3.5"></path>
  {:else if name === 'image'}
    <rect x="2" y="2.75" width="12" height="10.5" rx="1.5"></rect>
    <circle cx="5.75" cy="6.25" r="1"></circle>
    <path d="m13.5 10.5-3.25-3.25L4.5 13"></path>
  {:else if name === 'sidebar'}
    <rect x="2" y="2.75" width="12" height="10.5" rx="1.5"></rect>
    <path d="M5.75 2.75v10.5"></path>
  {:else if name === 'sidebar-right'}
    <rect x="2" y="2.75" width="12" height="10.5" rx="1.5"></rect>
    <path d="M10.25 2.75v10.5"></path>
  {:else if name === 'more'}
    <circle cx="3.75" cy="8" r="1" fill="currentColor" stroke="none"></circle>
    <circle cx="8" cy="8" r="1" fill="currentColor" stroke="none"></circle>
    <circle cx="12.25" cy="8" r="1" fill="currentColor" stroke="none"></circle>
  {:else if name === 'eye'}
    <path d="M1.75 8s2.25-4 6.25-4 6.25 4 6.25 4-2.25 4-6.25 4-6.25-4-6.25-4z"></path>
    <circle cx="8" cy="8" r="1.75"></circle>
  {:else if name === 'eye-off'}
    <path d="M2.25 2.25 13.75 13.75"></path>
    <path d="M6.7 4.2A6.4 6.4 0 0 1 8 4c4 0 6.25 4 6.25 4a11.3 11.3 0 0 1-2.2 2.65"></path>
    <path d="M9.75 11.75A6.5 6.5 0 0 1 8 12c-4 0-6.25-4-6.25-4a11.4 11.4 0 0 1 2.7-2.95"></path>
  {:else if name === 'upload'}
    <path d="M8 10.5V2.75M5 5.75 8 2.75l3 3M2.75 12.75h10.5"></path>
  {:else if name === 'file'}
    <path d="M4 2.25h5.25L12.75 5.75v8a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-10.5a1 1 0 0 1 1-1z"></path>
    <path d="M9 2.25v3.5h3.5"></path>
  {:else if name === 'menu'}
    <path d="M2.5 4.25h11M2.5 8h11M2.5 11.75h11"></path>
  {:else if name === 'layers'}
    <path d="M8 2.25 13.5 5.25 8 8.25 2.5 5.25z"></path>
    <path d="m2.5 8.25 5.5 3 5.5-3"></path>
    <path d="m2.5 11.25 5.5 3 5.5-3"></path>
  {:else if name === 'user'}
    <circle cx="8" cy="5.25" r="2.5"></circle>
    <path d="M3.25 13.25a4.75 4.75 0 0 1 9.5 0"></path>
  {:else if name === 'shield'}
    <path d="M8 2 13 4v3.75c0 3.05-2.05 5.15-5 6.25-2.95-1.1-5-3.2-5-6.25V4z"></path>
  {:else if name === 'help'}
    <circle cx="8" cy="8" r="5.75"></circle>
    <path d="M6.25 6.25a1.8 1.8 0 0 1 3.45.7c0 1.05-1.7 1.3-1.7 2.3"></path>
    <path d="M8 11.5h.01"></path>
  {:else if name === 'arrow-right'}
    <path d="M3.25 8h9.25M8.75 4.25 12.5 8l-3.75 3.75"></path>
  {:else if name === 'settings'}
    <circle cx="8" cy="8" r="2.25"></circle>
    <path d="M12.9 9.7a1.1 1.1 0 0 0 .22 1.21l.04.04a1.33 1.33 0 1 1-1.88 1.88l-.04-.04a1.1 1.1 0 0 0-1.21-.22 1.1 1.1 0 0 0-.67 1.01v.12a1.33 1.33 0 1 1-2.66 0v-.06a1.1 1.1 0 0 0-.72-1.01 1.1 1.1 0 0 0-1.21.22l-.04.04a1.33 1.33 0 1 1-1.88-1.88l.04-.04a1.1 1.1 0 0 0 .22-1.21 1.1 1.1 0 0 0-1.01-.67h-.12a1.33 1.33 0 1 1 0-2.66h.06a1.1 1.1 0 0 0 1.01-.72 1.1 1.1 0 0 0-.22-1.21l-.04-.04a1.33 1.33 0 1 1 1.88-1.88l.04.04a1.1 1.1 0 0 0 1.21.22h.05a1.1 1.1 0 0 0 .67-1.01v-.12a1.33 1.33 0 1 1 2.66 0v.06a1.1 1.1 0 0 0 .67 1.01 1.1 1.1 0 0 0 1.21-.22l.04-.04a1.33 1.33 0 1 1 1.88 1.88l-.04.04a1.1 1.1 0 0 0-.22 1.21v.05a1.1 1.1 0 0 0 1.01.67h.12a1.33 1.33 0 1 1 0 2.66h-.06a1.1 1.1 0 0 0-1.01.67z"></path>
  {:else if name === 'edit'}
    <path d="M11.25 2.5a1.59 1.59 0 0 1 2.25 2.25L5.75 12.5 2.5 13.5l1-3.25z"></path>
    <path d="m9.75 4 2.25 2.25"></path>
  {:else if name === 'share'}
    <circle cx="11.75" cy="3.75" r="1.75"></circle>
    <circle cx="4.25" cy="8" r="1.75"></circle>
    <circle cx="11.75" cy="12.25" r="1.75"></circle>
    <path d="m5.8 7.1 4.4-2.45M5.8 8.9l4.4 2.45"></path>
  {:else if name === 'sun'}
    <circle cx="8" cy="8" r="2.75"></circle>
    <path d="M8 2v1.5M8 12.5V14M3.76 3.76l1.06 1.06M11.18 11.18l1.06 1.06M2 8h1.5M12.5 8H14M3.76 12.24l1.06-1.06M11.18 4.82l1.06-1.06"></path>
  {:else if name === 'moon'}
    <path d="M13 9.75A5.25 5.25 0 0 1 6.25 3a5.25 5.25 0 1 0 6.75 6.75z"></path>
  {:else if name === 'monitor'}
    <rect x="2" y="2.75" width="12" height="8" rx="1.25"></rect>
    <path d="M5.5 13.25h5M8 10.75v2.5"></path>
  {/if}
</svg>
