import '@sumunjang/ui-shared/fonts/fonts.css';
import '@sumunjang/ui-shared/tokens.css';
import '@sumunjang/ui-shared/base.css';
import './app.css';
import { mount } from 'svelte';
import { registerMessages } from '@sumunjang/ui-shared';
import ko from './i18n/ko.json';
import App from './App.svelte';
import { initApi } from './lib/api';
import { applyLocale } from './lib/prefs.svelte';

registerMessages('ko', ko);
registerMessages('en', async () => (await import('./i18n/en.json')).default);

await Promise.all([initApi(), applyLocale()]);
mount(App, { target: document.getElementById('app')! });
