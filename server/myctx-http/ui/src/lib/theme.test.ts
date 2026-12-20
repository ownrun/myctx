import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  THEME_STORAGE_KEY,
  applyThemePreference,
  isThemePreference,
  readThemePreference,
  saveThemePreference,
} from './theme.ts';

function makeMemoryStorage() {
  const map = new Map<string, string>();
  return {
    getItem(key: string) {
      return map.has(key) ? (map.get(key) ?? null) : null;
    },
    setItem(key: string, value: string) {
      map.set(key, value);
    },
    removeItem(key: string) {
      map.delete(key);
    },
  };
}

function makeFakeRoot() {
  const attrs = new Map<string, string>();
  return {
    attrs,
    setAttribute(name: string, value: string) {
      attrs.set(name, value);
    },
    removeAttribute(name: string) {
      attrs.delete(name);
    },
  } as unknown as HTMLElement & { attrs: Map<string, string> };
}

describe('theme preference persistence and application', () => {
  it('validates allowed theme preference values', () => {
    assert.equal(isThemePreference('system'), true);
    assert.equal(isThemePreference('light'), true);
    assert.equal(isThemePreference('dark'), true);
    assert.equal(isThemePreference('sepia'), false);
    assert.equal(isThemePreference(null), false);
  });

  it('defaults to system when unset or invalid', () => {
    const storage = makeMemoryStorage();
    assert.equal(readThemePreference(storage), 'system');
    storage.setItem(THEME_STORAGE_KEY, 'unknown');
    assert.equal(readThemePreference(storage), 'system');
  });

  it('persists light and dark choices and clears storage for system', () => {
    const storage = makeMemoryStorage();
    const root = makeFakeRoot();

    saveThemePreference('dark', storage, root);
    assert.equal(storage.getItem(THEME_STORAGE_KEY), 'dark');
    assert.equal(readThemePreference(storage), 'dark');
    assert.equal(root.attrs.get('data-theme'), 'dark');

    saveThemePreference('light', storage, root);
    assert.equal(storage.getItem(THEME_STORAGE_KEY), 'light');
    assert.equal(readThemePreference(storage), 'light');
    assert.equal(root.attrs.get('data-theme'), 'light');

    saveThemePreference('system', storage, root);
    assert.equal(storage.getItem(THEME_STORAGE_KEY), null);
    assert.equal(readThemePreference(storage), 'system');
    assert.equal(root.attrs.has('data-theme'), false);
  });

  it('applies attribute safely when storage throws', () => {
    const brokenStorage = {
      getItem() {
        throw new Error('blocked');
      },
      setItem() {
        throw new Error('blocked');
      },
      removeItem() {
        throw new Error('blocked');
      },
    };
    const root = makeFakeRoot();
    assert.equal(readThemePreference(brokenStorage), 'system');
    saveThemePreference('dark', brokenStorage, root);
    assert.equal(root.attrs.get('data-theme'), 'dark');
    applyThemePreference('system', root);
    assert.equal(root.attrs.has('data-theme'), false);
  });
});
