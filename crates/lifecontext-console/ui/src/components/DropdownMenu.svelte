<script lang="ts">
  import Icon, { type IconName } from '../Icon.svelte';

  export interface DropdownOption {
    value: string;
    label: string;
    hint?: string;
    detail?: string;
    group?: string;
    icon?: IconName;
    checked?: boolean;
    disabled?: boolean;
  }

  interface Props {
    label: string;
    ariaLabel: string;
    options: DropdownOption[];
    id?: string;
    icon?: IconName;
    align?: 'left' | 'right';
    variant?: 'ghost' | 'secondary' | 'select';
    size?: 'sm' | 'md';
    fullWidth?: boolean;
    placeholder?: boolean;
    sheetTitle?: string;
    compact?: boolean;
    active?: boolean;
    disabled?: boolean;
    title?: string;
    onSelect: (value: string) => void;
    onOpenChange?: (open: boolean) => void;
  }

  let {
    label,
    ariaLabel,
    options,
    id,
    icon,
    align = 'right',
    variant = 'ghost',
    size = 'sm',
    fullWidth = false,
    placeholder = false,
    sheetTitle,
    compact = false,
    active = false,
    disabled = false,
    title,
    onSelect,
    onOpenChange,
  }: Props = $props();

  let open = $state(false);
  let flipUp = $state(false);
  let isMobileSheet = $state(false);
  let focusIdx = $state(-1);
  let rootEl = $state<HTMLDivElement | null>(null);
  let triggerEl = $state<HTMLButtonElement | null>(null);

  const effectiveSheetTitle = $derived(sheetTitle || ariaLabel);

  function computePlacement() {
    if (typeof window === 'undefined') return;
    isMobileSheet = window.matchMedia('(max-width: 639px)').matches;
    if (isMobileSheet || !triggerEl) {
      flipUp = false;
      return;
    }
    const rect = triggerEl.getBoundingClientRect();
    const spaceBelow = window.innerHeight - rect.bottom;
    const spaceAbove = rect.top;
    flipUp = spaceBelow < 240 && spaceAbove > spaceBelow;
  }

  function setOpen(next: boolean) {
    if (disabled && next) return;
    if (open !== next) {
      if (next) {
        computePlacement();
        const checkedIdx = options.findIndex((o) => o.checked && !o.disabled);
        const firstEnabled = options.findIndex((o) => !o.disabled);
        focusIdx = checkedIdx >= 0 ? checkedIdx : firstEnabled;
      } else {
        focusIdx = -1;
      }
      open = next;
      onOpenChange?.(next);
    }
  }

  function handleTriggerKeydown(event: KeyboardEvent) {
    if (disabled) return;
    if (
      !open &&
      (event.key === 'ArrowDown' ||
        event.key === 'ArrowUp' ||
        event.key === ' ' ||
        event.key === 'Enter')
    ) {
      if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
        event.preventDefault();
        setOpen(true);
      }
    }
  }

  $effect(() => {
    if (!open) return;
    const onPointerDown = (event: MouseEvent) => {
      if (
        !isMobileSheet &&
        rootEl &&
        event.target instanceof Node &&
        !rootEl.contains(event.target)
      ) {
        setOpen(false);
      }
    };
    const onResize = () => {
      computePlacement();
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        event.stopPropagation();
        setOpen(false);
        triggerEl?.focus();
      } else if (
        event.key === 'ArrowDown' ||
        event.key === 'ArrowUp' ||
        event.key === 'Home' ||
        event.key === 'End'
      ) {
        event.preventDefault();
        event.stopPropagation();
        const enabledIndices = options
          .map((o, i) => (o.disabled ? -1 : i))
          .filter((i) => i !== -1);
        const firstEnabled = enabledIndices[0];
        const lastEnabled = enabledIndices[enabledIndices.length - 1];
        if (firstEnabled === undefined || lastEnabled === undefined) return;
        if (event.key === 'Home') {
          focusIdx = firstEnabled;
          return;
        }
        if (event.key === 'End') {
          focusIdx = lastEnabled;
          return;
        }
        const pos = enabledIndices.indexOf(focusIdx);
        if (event.key === 'ArrowDown') {
          focusIdx = enabledIndices[(pos + 1) % enabledIndices.length] ?? firstEnabled;
        } else {
          focusIdx = pos <= 0 ? lastEnabled : (enabledIndices[pos - 1] ?? lastEnabled);
        }
      } else if ((event.key === 'Enter' || event.key === ' ') && focusIdx >= 0) {
        const chosen = options[focusIdx];
        if (chosen && !chosen.disabled) {
          event.preventDefault();
          event.stopPropagation();
          setOpen(false);
          onSelect(chosen.value);
          triggerEl?.focus();
        }
      }
    };
    window.addEventListener('mousedown', onPointerDown);
    window.addEventListener('resize', onResize);
    window.addEventListener('keydown', onKeyDown, true);
    return () => {
      window.removeEventListener('mousedown', onPointerDown);
      window.removeEventListener('resize', onResize);
      window.removeEventListener('keydown', onKeyDown, true);
    };
  });

  function handleSelect(opt: DropdownOption) {
    if (opt.disabled) return;
    setOpen(false);
    onSelect(opt.value);
    triggerEl?.focus();
  }
</script>

<div class="menu-anchor {fullWidth ? 'menu-anchor-full' : ''} {open ? 'menu-anchor-open' : ''}" bind:this={rootEl}>
  <button
    bind:this={triggerEl}
    {id}
    type="button"
    class="menu-trigger {variant === 'secondary'
      ? 'menu-trigger-secondary'
      : variant === 'select'
        ? 'menu-trigger-select'
        : ''} {size === 'md' ? 'menu-trigger-md' : ''} {fullWidth
      ? 'menu-trigger-full'
      : ''} {placeholder ? 'menu-trigger-placeholder' : ''} {compact
      ? 'menu-trigger-compact'
      : ''} {open || active ? 'menu-trigger-open' : ''}"
    aria-label={ariaLabel}
    aria-haspopup={variant === 'select' ? 'listbox' : 'menu'}
    aria-expanded={open}
    {disabled}
    {title}
    onclick={() => setOpen(!open)}
    onkeydown={handleTriggerKeydown}
  >
    <span class="menu-trigger-body">
      {#if icon}
        <Icon name={icon} size="sm" />
      {/if}
      <span class="menu-trigger-label">{label}</span>
    </span>
    <span class="menu-caret"><Icon name="chevron-down" size="sm" /></span>
  </button>

  {#if open}
    {#if isMobileSheet}
      <div class="sheet-layer">
        <button
          type="button"
          class="scrim"
          tabindex="-1"
          aria-label="Close {effectiveSheetTitle}"
          onclick={() => setOpen(false)}
        ></button>
        <div
          class="menu-sheet"
          role={variant === 'select' ? 'listbox' : 'menu'}
          aria-label={effectiveSheetTitle}
        >
          <div class="menu-sheet-head">
            <span class="menu-sheet-title">{effectiveSheetTitle}</span>
            <button
              type="button"
              class="icon-btn"
              aria-label="Close"
              onclick={() => setOpen(false)}
            >
              <Icon name="close" size="sm" />
            </button>
          </div>
          <div class="menu-sheet-list">
            {#each options as opt, i (opt.value)}
              {@const showGroup =
                opt.group && (i === 0 || options[i - 1]?.group !== opt.group)}
              {#if showGroup}
                <div class="menu-group-label {i > 0 ? 'menu-group-label-spaced' : ''}">
                  {opt.group}
                </div>
              {/if}
              <button
                type="button"
                role={variant === 'select' ? 'option' : 'menuitem'}
                aria-selected={variant === 'select' ? Boolean(opt.checked) : undefined}
                disabled={opt.disabled}
                class="menu-item menu-sheet-item {opt.checked ? 'menu-item-checked' : ''} {focusIdx === i ? 'menu-item-focused' : ''}"
                onclick={() => handleSelect(opt)}
              >
                <span class="menu-item-main">
                  {#if opt.icon}
                    <Icon name={opt.icon} size="sm" />
                  {/if}
                  <span class="menu-item-copy">
                    <span class="menu-item-label">{opt.label}</span>
                    {#if opt.hint}
                      <span class="menu-item-hint">{opt.hint}</span>
                    {/if}
                  </span>
                </span>
                <span class="menu-item-end">
                  {#if opt.detail}
                    <span class="menu-item-detail tabular">{opt.detail}</span>
                  {/if}
                  {#if opt.checked}
                    <span class="menu-item-check" aria-hidden="true">
                      <Icon name="check" size="sm" />
                    </span>
                  {/if}
                </span>
              </button>
            {/each}
          </div>
        </div>
      </div>
    {:else}
      <div
        class="menu-popover {align === 'left'
          ? 'menu-popover-left'
          : 'menu-popover-right'} {flipUp ? 'menu-popover-up' : ''} {fullWidth
          ? 'menu-popover-match-width'
          : ''}"
        role={variant === 'select' ? 'listbox' : 'menu'}
        aria-label={ariaLabel}
      >
        {#each options as opt, i (opt.value)}
          {@const showGroup =
            opt.group && (i === 0 || options[i - 1]?.group !== opt.group)}
          {#if showGroup}
            <div class="menu-group-label {i > 0 ? 'menu-group-label-spaced' : ''}">
              {opt.group}
            </div>
          {/if}
          <button
            type="button"
            role={variant === 'select' ? 'option' : 'menuitem'}
            aria-selected={variant === 'select' ? Boolean(opt.checked) : undefined}
            disabled={opt.disabled}
            class="menu-item {opt.checked ? 'menu-item-checked' : ''} {focusIdx === i ? 'menu-item-focused' : ''}"
            onclick={() => handleSelect(opt)}
            onmouseenter={() => (focusIdx = i)}
          >
            <span class="menu-item-main">
              {#if opt.icon}
                <Icon name={opt.icon} size="sm" />
              {/if}
              <span class="menu-item-copy">
                <span class="menu-item-label">{opt.label}</span>
                {#if opt.hint}
                  <span class="menu-item-hint">{opt.hint}</span>
                {/if}
              </span>
            </span>
            <span class="menu-item-end">
              {#if opt.detail}
                <span class="menu-item-detail tabular">{opt.detail}</span>
              {/if}
              {#if opt.checked}
                <span class="menu-item-check" aria-hidden="true">
                  <Icon name="check" size="sm" />
                </span>
              {/if}
            </span>
          </button>
        {/each}
      </div>
    {/if}
  {/if}
</div>
