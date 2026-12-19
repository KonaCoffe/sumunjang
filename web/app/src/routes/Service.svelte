<script lang="ts">
  // 서비스(mesh-agent) 관리: 실행 상태, 시작·중지·재시작, 부팅 시 자동 시작, 제거, 피어, 로그.
  // 제어는 모두 관리자 권한이라 OS 승인 창이 뜬다(apps/sumunjang-app/src/agent_setup.rs).
  import { Banner, Button, Dialog, StatusBadge, Toggle, t, toast } from '@sumunjang/ui-shared';
  import { api, errText } from '../lib/api';
  import { app, installAgent, serviceAction } from '../lib/app.svelte';
  import type { PeerStatus, ServiceAction } from '../lib/types';
  import AgentPanel from '../components/AgentPanel.svelte';

  const svc = $derived(app.info?.service);
  const running = $derived(!!app.status?.ok);
  const eng = $derived(app.status?.data?.engine ?? null);
  const peers = $derived<PeerStatus[]>(eng?.peers ?? []);
  const drops = $derived(Object.entries(eng?.drops ?? {}).filter(([, n]) => n > 0));

  let busy = $state<ServiceAction | 'install' | null>(null);
  let confirmRemove = $state(false);

  async function act(action: ServiceAction) {
    busy = action;
    const r = await serviceAction(action);
    busy = null;
    if (r.ok) toast(t(`svc.done.${action}`), { kind: 'ok' });
    else toast(r.error ?? t('svc.failed'), { kind: 'danger' });
    if (action === 'uninstall') confirmRemove = false;
  }

  async function install() {
    busy = 'install';
    const r = await installAgent();
    busy = null;
    if (r.ok) toast(t('agent.installed'), { kind: 'ok' });
    else toast(r.error ?? t('agent.installFailed'), { kind: 'danger' });
  }

  // ---- 로그 ----
  let logText = $state('');
  let logErr = $state<string | null>(null);
  let follow = $state(true);
  let logEl = $state<HTMLPreElement | null>(null);

  async function loadLog() {
    try {
      logText = await api.agentLogs(400);
      logErr = null;
      if (follow && logEl) requestAnimationFrame(() => logEl && (logEl.scrollTop = logEl.scrollHeight));
    } catch (e) {
      logErr = errText(e);
    }
  }
  $effect(() => {
    void loadLog();
    const h = setInterval(() => follow && void loadLog(), 3000);
    return () => clearInterval(h);
  });

  async function copyLog() {
    try {
      await navigator.clipboard.writeText(logText);
      toast(t('home.copied'), { kind: 'ok' });
    } catch {
      /* 클립보드를 못 쓰면 조용히 넘어간다 */
    }
  }

  function bytes(n?: number): string {
    if (!n) return '0 B';
    const u = ['B', 'KB', 'MB', 'GB'];
    let i = 0;
    let v = n;
    while (v >= 1024 && i < u.length - 1) {
      v /= 1024;
      i++;
    }
    return `${v.toFixed(i ? 1 : 0)} ${u[i]}`;
  }
  function ago(s?: number | null): string {
    if (s == null) return '—';
    if (s < 60) return t('svc.secAgo', { n: s });
    if (s < 3600) return t('svc.minAgo', { n: Math.floor(s / 60) });
    return t('svc.hourAgo', { n: Math.floor(s / 3600) });
  }
</script>

<div class="page">
  <div class="page-head">
    <div>
      <h1>{t('nav.service')}</h1>
      <p class="lead">{t('svc.lead')}</p>
    </div>
  </div>

  {#if app.info?.fake_agent}<Banner kind="info">{t('svc.fake')}</Banner>{/if}

  <section class="card stack" aria-labelledby="h-ctl">
    <div class="row">
      <h2 id="h-ctl" class="grow">{t('svc.control')}</h2>
      {#if running}
        <StatusBadge kind="ok">{t('agent.running')}</StatusBadge>
      {:else if svc?.installed}
        <StatusBadge kind="danger">{t('agent.stopped')}</StatusBadge>
      {:else}
        <StatusBadge kind="danger">{t('agent.notInstalled')}</StatusBadge>
      {/if}
    </div>

    {#if !svc?.installed}
      <p class="muted">{t('svc.notInstalled')}</p>
      {#if svc?.installable}
        <div class="row"><Button variant="primary" loading={busy === 'install'} onclick={install}>{t('agent.install')}</Button></div>
      {/if}
    {:else if !svc.controllable}
      <p class="muted">{t('svc.noControl')}</p>
    {:else}
      <div class="row wrap">
        {#if running}
          <Button loading={busy === 'restart'} disabled={!!busy} icon="refresh" onclick={() => act('restart')}>{t('svc.restart')}</Button>
          <Button loading={busy === 'stop'} disabled={!!busy} onclick={() => act('stop')}>{t('svc.stop')}</Button>
        {:else}
          <Button variant="primary" loading={busy === 'start'} disabled={!!busy} onclick={() => act('start')}>{t('svc.start')}</Button>
        {/if}
      </div>
      <div class="row">
        <Toggle
          label={t('svc.autostart')}
          checked={!!svc.autostart}
          disabled={!!busy || svc.autostart == null}
          onchange={(v) => act(v ? 'enable' : 'disable')}
        />
      </div>
      <p class="small muted">{t('svc.adminHint')}</p>
      {#if svc.removable}
        <div class="row danger-zone">
          <span class="grow small muted">{t('svc.removeHint')}</span>
          <Button variant="danger" icon="trash" disabled={!!busy} onclick={() => (confirmRemove = true)}>{t('svc.remove')}</Button>
        </div>
      {/if}
    {/if}
  </section>

  <AgentPanel />

  <section class="card stack" aria-labelledby="h-peers">
    <h2 id="h-peers">{t('svc.peers', { count: peers.length })}</h2>
    {#if !peers.length}
      <p class="muted">{running ? t('svc.noPeers') : '—'}</p>
    {:else}
      <div class="tbl-wrap">
        <table class="tbl">
          <thead>
            <tr><th>{t('svc.peerName')}</th><th>{t('svc.peerIp')}</th><th>{t('svc.peerPath')}</th><th>{t('svc.peerSeen')}</th><th class="end">{t('svc.peerTraffic')}</th></tr>
          </thead>
          <tbody>
            {#each peers as p (p.device_id ?? p.name)}
              <tr>
                <td><strong>{p.name || p.device_id}</strong></td>
                <td class="mono">{(p.addresses ?? []).map((a) => a.split('/')[0]).join(', ')}</td>
                <td>
                  {#if !p.online}<StatusBadge kind="offline">{t('svc.offline')}</StatusBadge>
                  {:else if p.path === 'direct'}<StatusBadge kind="ok">{t('svc.direct')}</StatusBadge>
                  {:else if p.path}<StatusBadge kind="relay">{t('svc.relayed')}</StatusBadge>
                  {:else}<StatusBadge kind="offline">{t('svc.idle')}</StatusBadge>{/if}
                </td>
                <td class="small">{ago(p.last_handshake_secs)}</td>
                <td class="end mono small">↑{bytes(p.tx_bytes)} ↓{bytes(p.rx_bytes)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
    {#if drops.length}
      <p class="small muted">{t('svc.drops')}: <span class="mono">{drops.map(([k, n]) => `${k} ${n}`).join(', ')}</span></p>
    {/if}
  </section>

  <section class="card stack log-card" aria-labelledby="h-log">
    <div class="row">
      <h2 id="h-log" class="grow">{t('svc.log')}</h2>
      <Toggle label={t('svc.follow')} bind:checked={follow} />
      <Button size="s" icon="refresh" onclick={loadLog}>{t('svc.reload')}</Button>
      <Button size="s" onclick={copyLog} disabled={!logText}>{t('svc.copy')}</Button>
    </div>
    {#if logErr}
      <Banner kind="warn">{logErr}</Banner>
    {:else}
      <pre class="log mono selectable" bind:this={logEl}>{logText || '—'}</pre>
    {/if}
  </section>
</div>

<Dialog bind:open={confirmRemove} title={t('svc.removeTitle')} description={t('svc.removeLead')} size="s">
  <p class="small muted">{t('svc.removeKeep')}</p>
  {#snippet footer()}
    <Button onclick={() => (confirmRemove = false)}>{t('svc.cancel')}</Button>
    <Button variant="danger" loading={busy === 'uninstall'} onclick={() => act('uninstall')}>{t('svc.remove')}</Button>
  {/snippet}
</Dialog>

<style>
  .card { max-width: 860px; }
  .wrap { flex-wrap: wrap; }
  .danger-zone { border-top: 1px solid var(--border); padding-top: var(--sp-3); }
  .small { font-size: var(--fs-12); }
  .tbl-wrap { border: 1px solid var(--border); border-radius: var(--radius-m); overflow: auto; background: var(--surface); }
  .tbl { width: 100%; border-collapse: collapse; font-size: var(--fs-13); font-variant-numeric: tabular-nums; }
  .tbl th, .tbl td { text-align: left; padding: 8px var(--sp-3); border-bottom: 1px solid var(--border); vertical-align: middle; }
  .tbl th { background: var(--surface-2); color: var(--text-muted); font-weight: 600; }
  .tbl tr:last-child td { border-bottom: 0; }
  .tbl .end { text-align: right; }
  .log { margin: 0; max-height: 360px; overflow: auto; padding: var(--sp-3); background: var(--surface-2); border-radius: var(--radius-s); font-size: 11.5px; line-height: 1.5; white-space: pre-wrap; word-break: break-all; }
</style>
