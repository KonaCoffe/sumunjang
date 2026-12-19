<script lang="ts">
  import { Button, ErrorState, Loading, Select, locale, t } from '@sumunjang/ui-shared';
  import { api } from '../lib/api';
  import type { ServerInfo } from '../lib/api/types';
  import { live } from '../lib/live.svelte';
  import { applyLocale, applyTheme, prefs, type Theme } from '../lib/prefs.svelte';
  import { session, signOut } from '../lib/session.svelte';
  import SsoConfigEditor from '../components/SsoConfigEditor.svelte';

  let s = $state.raw<ServerInfo | null>(null);
  let err = $state<unknown>(null);
  async function load() {
    err = null;
    try { s = await api.serverInfo(); } catch (e) { err = e; }
  }
  $effect(() => { load(); });

  let theme = $state<Theme>(prefs.theme);
  let lang = $state<'auto' | 'ko' | 'en'>(prefs.locale ?? 'auto');
</script>

<div class="page">
  <div class="page-head"><div><h1>{t('nav.settings')}</h1></div></div>

  <section class="card stack" aria-labelledby="ui">
    <h2 id="ui">{t('settings.display')}</h2>
    <fieldset class="themes">
      <legend>{t('settings.theme')}</legend>
      {#each ['auto', 'light', 'dark'] as const as v (v)}
        <label><input type="radio" name="theme" value={v} bind:group={theme} onchange={() => applyTheme(theme)} /> {t(`settings.theme.${v}`)}</label>
      {/each}
    </fieldset>
    <div class="lang">
      <Select label={t('settings.language')} bind:value={lang} onchange={(v) => applyLocale(v === 'auto' ? null : v)} options={[{ value: 'auto', label: t('settings.langAuto', { current: locale() === 'ko' ? '한국어' : 'English' }) }, { value: 'ko', label: '한국어' }, { value: 'en', label: 'English' }]} />
    </div>
    <p class="muted small">{t('settings.localOnly')}</p>
  </section>

  <section class="card stack" aria-labelledby="acc">
    <h2 id="acc">{t('settings.account')}</h2>
    {#if session.admin}
      <dl class="kv">
        <dt>{t('settings.adminId')}</dt><dd class="mono">{session.admin.admin_id}</dd>
        <dt>{t('settings.adminName')}</dt><dd>{session.admin.name || '—'}</dd>
        <dt>{t('settings.adminRole')}</dt><dd class="mono">{session.admin.role}</dd>
      </dl>
    {/if}
    <p class="muted small">{t('settings.sessionNote')}</p>
    <div class="actions"><Button onclick={signOut}>{t('shell.signOut')}</Button></div>
  </section>

  <section class="card stack" aria-labelledby="srv">
    <h2 id="srv">{t('settings.server')}</h2>
    {#if err}
      <ErrorState title={t('settings.loadFailed')} details={String(err)} onretry={load} />
    {:else if !s}
      <Loading lines={3} />
    {:else}
      <dl class="kv">
        <dt>{t('settings.product')}</dt><dd class="mono">{s.product}</dd>
        <dt>{t('settings.version')}</dt><dd class="mono">{s.version}</dd>
        <dt>{t('settings.protocol')}</dt><dd class="mono">{s.protocol_version}</dd>
        <dt>{t('settings.generation')}</dt><dd class="mono">{live.generation ?? '—'}</dd>
      </dl>
    {/if}
    <p class="muted small">{t('settings.todo')}</p>
  </section>

  <SsoConfigEditor />
</div>

<style>
  .themes { border: 0; padding: 0; margin: 0; display: flex; gap: var(--sp-4); flex-wrap: wrap; }
  .themes legend { font-size: var(--fs-13); font-weight: 550; margin-bottom: var(--sp-2); padding: 0; }
  .themes label { display: inline-flex; align-items: center; gap: 6px; cursor: pointer; }
  .themes input { accent-color: var(--accent); width: 16px; height: 16px; }
  .lang { max-width: 280px; }
  .small { font-size: var(--fs-12); }
</style>
