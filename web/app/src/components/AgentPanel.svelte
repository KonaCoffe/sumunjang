<script lang="ts">
  // 서비스(mesh-agent) 상태: 실행 여부, 판, 서버, 어댑터, 중계, 피어. 서비스가 없으면 설치·시작 버튼.
  import { Button, StatusBadge, t, toast } from '@sumunjang/ui-shared';
  import { app, installAgent } from '../lib/app.svelte';

  const ev = $derived(app.status);
  const st = $derived(ev?.data ?? null);
  const eng = $derived(st?.engine ?? null);
  const svc = $derived(app.info?.service);
  const running = $derived(!!ev?.ok);
  let busy = $state(false);

  async function install() {
    busy = true;
    const r = await installAgent();
    busy = false;
    if (r.ok) toast(t('agent.installed'), { kind: 'ok' });
    else toast(r.error ?? t('agent.installFailed'), { kind: 'danger' });
  }

  const dash = '—';
</script>

<section class="card" aria-labelledby="h-agent">
  <div class="row">
    <h2 id="h-agent" class="grow">{t('agent.title')}</h2>
    {#if running}
      <StatusBadge kind="ok">{t('agent.running')}</StatusBadge>
    {:else if svc?.installed}
      <StatusBadge kind="danger">{t('agent.stopped')}</StatusBadge>
    {:else}
      <StatusBadge kind="danger">{t('agent.notInstalled')}</StatusBadge>
    {/if}
  </div>

  <dl class="kv">
    <dt>{t('agent.version')}</dt>
    <dd class="mono">{st?.version ?? dash}{#if st?.pid} <span class="muted">(pid {st.pid})</span>{/if}</dd>
    <dt>{t('agent.server')}</dt><dd class="mono">{st?.server_url || dash}</dd>
    <dt>{t('agent.phase')}</dt><dd class="mono">{st?.phase ?? dash}</dd>
    <dt>{t('agent.adapter')}</dt><dd class="mono">{eng?.tun ?? dash}{#if eng?.listen_port} <span class="muted">udp {eng.listen_port}</span>{/if}</dd>
    <dt>{t('agent.endpoints')}</dt><dd class="mono">{eng?.endpoints?.length ? eng.endpoints.join(', ') : dash}</dd>
    <dt>{t('agent.relay')}</dt>
    <dd>
      {#if eng}
        <StatusBadge kind={eng.relay_connected ? 'ok' : 'warn'}>{eng.relay_connected ? t('agent.relayUp') : t('agent.relayDown')}</StatusBadge>
        {#if eng.relay}<span class="small mono muted">{eng.relay}</span>{/if}
      {:else}{dash}{/if}
    </dd>
    <dt>{t('agent.peers')}</dt><dd class="mono">{eng ? (eng.peers?.length ?? 0) : dash}</dd>
    <dt>{t('agent.netmap')}</dt><dd class="mono">{eng?.netmap_version ?? dash}</dd>
    {#if !running && ev?.error}
      <dt>{t('agent.error')}</dt><dd class="small mono">{ev.error}</dd>
    {/if}
  </dl>

  {#if !running && svc?.installable}
    <div class="row">
      <Button variant="primary" loading={busy} onclick={install}>{svc.installed ? t('agent.start') : t('agent.install')}</Button>
      <span class="small muted">{t('agent.installHint')}</span>
    </div>
  {/if}
</section>

<style>
  .card { max-width: 640px; }
</style>
