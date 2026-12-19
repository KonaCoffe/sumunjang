<script lang="ts">
  // SSO 서버 설정(GET/PUT /api/admin/config). 서버가 시크릿을 "********"로 가려 보내고, 저장할 때 가려진 값은
  // 기존 값으로 되살린다. 관리자 토큰 비밀·MFA 등록·SCIM 토큰은 서버가 설정 저장으로 바꾸지 못하게 막는다.
  // 저장은 항상 차이 보기 → 확인을 거친다(requestChange). SUPER_ADMIN만 저장할 수 있다.
  import { Banner, Button, ErrorState, Loading, t } from '@sumunjang/ui-shared';
  import { api } from '../lib/api';
  import type { SsoConfig } from '../lib/api/types';
  import { requestChange } from '../lib/change.svelte';
  import { session } from '../lib/session.svelte';
  import { configDiff, isSuper, parseConfig, prettyJson } from '../lib/sso';
  import TextArea from './TextArea.svelte';

  let base = $state.raw<SsoConfig | null>(null);
  let text = $state('');
  let err = $state<unknown>(null);
  const sup = $derived(isSuper(session.admin));

  async function load() {
    err = null;
    try { base = await api.ssoConfig(); text = prettyJson(base); } catch (e) { err = e; }
  }
  $effect(() => { load(); });

  const parsed = $derived(parseConfig(text));
  const diff = $derived(base && parsed.ok ? configDiff(base, parsed.value) : []);
  const sections = $derived(base ? Object.keys(base) : []);

  async function review() {
    if (!base || !parsed.ok || !diff.length) return;
    const next = parsed.value;
    const changed = diff.filter((l) => l.op !== ' ').length;
    const r = await requestChange({
      type: 'action',
      title: t('ssoCfg.reviewTitle', { count: changed }),
      lines: [],
      diff,
      button: t('ssoCfg.apply'),
      danger: true,
      run: async () => { await api.saveSsoConfig(next); return t('ssoCfg.saved'); },
    });
    if (r) await load();
  }
</script>

<section class="card stack" aria-labelledby="sso-cfg">
  <div class="section-head">
    <h2 id="sso-cfg">{t('ssoCfg.title')}</h2>
    <Button size="s" icon="refresh" onclick={load}>{t('ssoCfg.reload')}</Button>
  </div>
  <p class="muted small">{t('ssoCfg.lead')}</p>
  {#if err}
    <ErrorState title={t('ssoCfg.loadFailed')} details={String(err)} onretry={load} />
  {:else if !base}
    <Loading lines={4} />
  {:else}
    {#if !sup}<Banner kind="info"><p>{t('ssoCfg.readOnly')}</p></Banner>{/if}
    <p class="muted small">{t('ssoCfg.sections')}: <span class="mono">{sections.join(', ')}</span></p>
    <TextArea label={t('ssoCfg.json')} bind:value={text} mono rows={18} readonly={!sup}
      error={parsed.ok ? null : t('ssoCfg.parseError', { error: parsed.error })} hint={t('ssoCfg.maskHint')} />
    <div class="actions">
      <span class="muted small grow" role="status">{parsed.ok ? (diff.length ? t('ssoCfg.changed', { count: diff.filter((l) => l.op !== ' ').length }) : t('ssoCfg.unchanged')) : ''}</span>
      <Button disabled={!diff.length} onclick={() => (text = prettyJson(base))}>{t('ssoCfg.discard')}</Button>
      <Button variant="primary" disabled={!sup || !parsed.ok || !diff.length} onclick={review}>{t('common.reviewSave')}</Button>
    </div>
  {/if}
</section>

<style>
  .small { font-size: var(--fs-12); }
  .grow { flex: 1; align-self: center; }
</style>
