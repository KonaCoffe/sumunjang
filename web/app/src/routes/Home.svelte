<script lang="ts">
  // 홈: 연결 상태, 메시 IP, 연결·끊기. 출구 경로 요약은 자리만(출구 화면은 다른 단계에서 만든다).
  import { Banner, Button, Icon, StatusBadge, absTime, relTime, t, toast } from '@sumunjang/ui-shared';
  import { api, errText } from '../lib/api';
  import { app, dismissError, dismissed, errorSince } from '../lib/app.svelte';
  import { egressSummary, errorKey, meshIp, phaseView } from '../lib/logic';
  import AgentPanel from '../components/AgentPanel.svelte';

  const pv = $derived(phaseView(app.status));
  const st = $derived(app.status?.data ?? null);
  const ip = $derived(meshIp(st));
  const egress = $derived(egressSummary(st));
  let busy = $state(false);
  const errAt = $derived(st?.last_error ? (st.last_error_at ?? errorSince(st.last_error)) : null);
  const errKey = $derived(st?.last_error && errAt !== null ? errorKey(st.last_error, errAt) : '');

  async function toggle() {
    busy = true;
    try {
      app.status = pv.connected ? await api.agentDisconnect() : await api.agentConnect();
    } catch (e) {
      toast(errText(e), { kind: 'danger' });
    } finally {
      busy = false;
    }
  }

  async function copyIp() {
    try {
      await navigator.clipboard.writeText(ip);
      toast(t('home.copied'), { kind: 'ok' });
    } catch {
      /* 클립보드를 못 쓰면 조용히 넘어간다 */
    }
  }
</script>

<div class="page">
  <div class="page-head">
    <div>
      <h1>{t('nav.home')}</h1>
      <p class="lead">{app.info?.settings.server_url}</p>
    </div>
  </div>

  {#if app.status && !app.status.ok}
    <Banner kind="danger">
      <strong>{t('home.agentDown')}</strong>
      <span>{app.info?.service.installable ? t('home.agentDownInstall') : t('home.agentDownHint')}</span>
      {#if app.status.error}<span class="small mono">{app.status.error}</span>{/if}
    </Banner>
  {:else if st?.phase === 'needs_login' || st?.phase === 'logged_out'}
    <Banner kind="warn">{t(`home.${st.phase}`)}</Banner>
  {/if}
  {#if st?.last_error && errAt !== null && dismissed.error !== errKey}
    <Banner kind="warn" onclose={() => dismissError(errKey)}>
      <span>{st.last_error}</span>
      <span class="small when" title={absTime(errAt)}>{t('home.errorAt', { time: absTime(errAt), ago: relTime(errAt) })}</span>
    </Banner>
  {/if}

  <section class="card status" aria-labelledby="h-conn">
    <div class="row">
      <h2 id="h-conn" class="grow">{t('home.connection')}</h2>
      <StatusBadge kind={pv.kind}>{t(pv.label)}</StatusBadge>
    </div>
    <div class="big">
      <span class="muted small">{t('home.meshIp')}</span>
      {#if ip}
        <button class="ip mono selectable" onclick={copyIp} title={t('home.copy')}>{ip}</button>
      {:else}
        <span class="ip muted">—</span>
      {/if}
    </div>
    <dl class="kv">
      <dt>{t('home.device')}</dt><dd class="mono">{st?.name || app.info?.settings.device_name || '—'}</dd>
      <dt>{t('home.user')}</dt><dd>{app.info?.user || '—'}</dd>
    </dl>
    <div class="row">
      <Button variant={pv.connected ? 'secondary' : 'primary'} loading={busy} disabled={!pv.canToggle} onclick={toggle}>
        {pv.connected ? t('home.disconnect') : t('home.connect')}
      </Button>
    </div>
  </section>

  <section class="card" aria-labelledby="h-egress">
    <div class="row">
      <h2 id="h-egress" class="grow">{t('home.egress')}</h2>
      <Icon name="lock" size={14} label={t('home.egressLocked')} />
    </div>
    <p class="lead">
      {#if egress.rules === 0}
        {t('home.egressNone')}
      {:else if egress.failover > 0}
        {t('home.egressFailover', { rules: egress.rules, failover: egress.failover })}
      {:else}
        {t('home.egressRules', { rules: egress.rules })}
      {/if}
    </p>
    <p class="small muted">{t('home.egressPlaceholder')}</p>
  </section>

  <AgentPanel />
</div>

<style>
  .status { max-width: 640px; }
  .big { display: flex; flex-direction: column; gap: 2px; }
  .ip { font-size: var(--fs-24); font-weight: 600; background: none; border: 0; padding: 0; color: var(--text); text-align: left; cursor: copy; width: fit-content; }
  .ip:focus-visible { outline: 2px solid var(--accent); }
  .card:not(.status) { max-width: 640px; }
</style>
