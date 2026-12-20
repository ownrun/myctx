import { mount } from 'svelte';
import './app.css';
import App from './App.svelte';
import { applyThemePreference, readThemePreference } from './lib/theme';

applyThemePreference(readThemePreference());

const target = document.getElementById('app');
if (!target) {
  throw new Error('Missing #app mount element');
}

mount(App, { target });
