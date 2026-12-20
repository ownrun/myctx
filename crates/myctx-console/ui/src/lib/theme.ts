export type ThemePreference = 'system' | 'light' | 'dark';

export const THEME_STORAGE_KEY = 'myctx_console_theme';

export function isThemePreference(value: unknown): value is ThemePreference {
  return value === 'system' || value === 'light' || value === 'dark';
}

export function readThemePreference(storage?: Pick<Storage, 'getItem'> | null): ThemePreference {
  try {
    const store = storage === undefined ? globalThis.localStorage : storage;
    const raw = store?.getItem(THEME_STORAGE_KEY);
    return isThemePreference(raw) ? raw : 'system';
  } catch {
    return 'system';
  }
}

export function applyThemePreference(
  pref: ThemePreference,
  root?: HTMLElement | null,
): void {
  const target =
    root === undefined
      ? typeof document !== 'undefined'
        ? document.documentElement
        : null
      : root;
  if (!target) return;
  if (pref === 'system') {
    target.removeAttribute('data-theme');
  } else {
    target.setAttribute('data-theme', pref);
  }
}

export function saveThemePreference(
  pref: ThemePreference,
  storage?: Pick<Storage, 'setItem' | 'removeItem'> | null,
  root?: HTMLElement | null,
): void {
  try {
    const store = storage === undefined ? globalThis.localStorage : storage;
    if (pref === 'system') {
      store?.removeItem(THEME_STORAGE_KEY);
    } else {
      store?.setItem(THEME_STORAGE_KEY, pref);
    }
  } catch {
    // Ignore storage quota or private-mode restrictions; still apply live.
  }
  applyThemePreference(pref, root);
}
