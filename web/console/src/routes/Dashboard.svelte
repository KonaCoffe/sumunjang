<script lang="ts">
  // 대시보드(frontend-design.md 4.1): 이상이 있는지 3초 안에 알게 한다. GET /api/v1/console/summary
  import { ErrorState, Loading, fmtNum, t } from '@sumunjang/ui-shared';
  import { api } from '../lib/api';
  import type { Summary } from '../lib/api/types';
  import { onLive } from '../lib/live.svelte';
  import EgressNodesTable from '../components/EgressNodesTable.svelte';
  import AuditTable from '../components/AuditTable.svelte';

  let s = $state.raw<Summary | null>(null);
  let err = $state<unknown>(null);

  async function load() {
    err = null;
    try { s = await api.summary(); } catch (e) { err = e; }
  }
  $effect(() => { load(); });

  // 실시간 이벤트는 모아서 2초 뒤 한 번만 요약을 다시 받는다.
  $effect(() => {
    let pending: ReturnType<typeof setTimeout> | undefined;
    const again = () => { pending ??= setTimeout(async () => { pending = undefined; const x = await api.summary().catch(() => null); if (x) s = x; }, 2000); };
    const offs = [onLive('devices', again), onLive('generation', again)];
    return () => { offs.forEach((f) => f()); clearTimeout(pending); };
  });

  const nodesDown = $derived(s ? s.egress_nodes.filter((n) => !n.online).length : 0);
</script>

<div class="page">
  <h1>{t('nav.dashboard')}</h1>
  {#if err}
    <ErrorState title={t('dash.loadFailed')} message={t('apiErr.network')} details={String(err)} onretry={load} />
  {:else if !s}
    <Loading lines={6} />
  {:else}
    <div class="cards">
      <section class="card" aria-labelledby="c1">
        <h2 id="c1">{t('dash.online')}</h2>
        <p class="big mono">{fmtNum(s.devices.online)} <span class="muted">/ {fmtNum(s.devices.total)}</span></p>
        <a class="line" href="/devices">{t('dash.toDevices')} →</a>
      </section>
      <section class="card" aria-labelledby="c2">
        <h2 id="c2">{t('dash.users')}</h2>
        <p class="big mono">{fmtNum(s.users.active)} <span class="muted">/ {fmtNum(s.users.total)}</span></p>
        <p class="line muted">{t('dash.usersActive')}</p>
      </section>
      <section class="card" aria-labelledby="c3">
        <h2 id="c3">{t('dash.egress')}</h2>
        <p class="line"><span class="ok-t" aria-hidden="true">●</span> {t('dash.nodesOk', { count: s.egress_nodes.length - nodesDown })}</p>
        {#if nodesDown}<p class="line danger-t"><span aria-hidden="true">▲</span> {t('dash.nodesDown', { count: nodesDown })}</p>{/if}
        <p class="line muted">{t('dash.rules', { count: s.counts.egress_rules })}</p>
      </section>
      <section class="card" aria-labelledby="c4">
        <h2 id="c4">{t('dash.warnings')}</h2>
        {#if !s.warnings.length}
          <p class="line ok-t">✓ {t('dash.noWarnings')}</p>
        {:else}
          {#each s.warnings.slice(0, 4) as w, i (i)}<p class="line warn-t">▲ {w.message}</p>{/each}
          {#if s.warnings.length > 4}<p class="line muted">{t('dash.moreWarnings', { count: s.warnings.length - 4 })}</p>{/if}
        {/if}
      </section>
    </div>

    <section class="card counts" aria-labelledby="k1">
      <h2 id="k1" class="sr-only">{t('dash.directory')}</h2>
      <a href="/groups"><b class="mono">{s.counts.groups}</b> {t('nav.groups')}</a>
      <a href="/sites"><b class="mono">{s.counts.sites}</b> {t('dash.sites')} · <b class="mono">{s.counts.subnets}</b> {t('dash.subnets')}</a>
      <a href="/services"><b class="mono">{s.counts.services}</b> {t('dash.services')} · <b class="mono">{s.counts.access}</b> {t('dash.access')}</a>
      <span class="muted">{t('dash.generation', { generation: s.generation })} · v{s.version}</span>
    </section>

    <section class="stack" aria-labelledby="n1">
      <div class="section-head"><h2 id="n1">{t('dash.nodeStatus')}</h2><a href="/egress/rules">{t('dash.toRules')} →</a></div>
      <EgressNodesTable nodes={s.egress_nodes} />
    </section>

    <section class="stack" aria-labelledby="r1">
      <div class="section-head"><h2 id="r1">{t('dash.recent')}</h2><a href="/audit">{t('dash.toAudit')} →</a></div>
      <AuditTable rows={s.recent} />
    </section>
  {/if}
</div>

<style>
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: var(--sp-3); }
  .card { display: flex; flex-direction: column; gap: var(--sp-1); }
  .card h2 { font-size: var(--fs-13); color: var(--text-muted); font-weight: 600; margin-bottom: var(--sp-1); }
  .big { font-size: var(--fs-24); font-weight: 650; }
  .line { font-size: var(--fs-14); display: block; }
  a.line { text-decoration: none; font-size: var(--fs-13); }
  a.line:hover { text-decoration: underline; }
  .counts { flex-direction: row; flex-wrap: wrap; gap: var(--sp-2) var(--sp-6); align-items: center; font-size: var(--fs-14); }
  .counts a { text-decoration: none; color: var(--text); }
  .counts a:hover { text-decoration: underline; }
</style>
