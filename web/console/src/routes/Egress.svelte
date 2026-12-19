<script lang="ts">
  // 출구: 규칙(4.3) · 노드 · 경로 시뮬레이터. 탭은 주소(/egress/:tab)와 함께 바뀐다.
  // 규칙과 노드 정의는 기준정보에서, 노드의 온라인 상태는 콘솔 요약에서 온다.
  import { ErrorState, Loading, Tabs, t } from '@sumunjang/ui-shared';
  import { api, devicesAll, listAll } from '../lib/api';
  import type { ConsoleDevice, EgressNode, EgressRule, GroupRule, SummaryEgressNode } from '../lib/api/types';
  import { onLive } from '../lib/live.svelte';
  import { navigate, query } from '../lib/router.svelte';
  import EgressNodesTable from '../components/EgressNodesTable.svelte';
  import EgressRules from '../components/EgressRules.svelte';
  import Simulator from '../components/Simulator.svelte';

  let { params }: { params: Record<string, string> } = $props();
  const TABS = ['rules', 'nodes', 'simulator'];
  const tab = $derived(TABS.includes(params.tab) ? params.tab : 'rules');

  let nodes = $state.raw<EgressNode[] | null>(null);
  let rules = $state.raw<EgressRule[] | null>(null);
  let groups = $state.raw<GroupRule[]>([]);
  let status = $state.raw<SummaryEgressNode[]>([]);
  let devices = $state.raw<ConsoleDevice[]>([]);
  let err = $state<unknown>(null);

  async function load() {
    err = null;
    try {
      const [n, r, g, s] = await Promise.all([listAll(api, 'egress-nodes'), listAll(api, 'egress-rules'), listAll(api, 'groups'), api.summary()]);
      nodes = n; rules = r.slice().sort((a, b) => a.priority - b.priority || a.id.localeCompare(b.id)); groups = g; status = s.egress_nodes;
    } catch (e) { err = e; }
  }
  $effect(() => { load(); });
  $effect(() => {
    if (tab === 'simulator' && !devices.length) {
      devicesAll(api, (all) => (devices = all.slice().sort((a, b) => a.name.localeCompare(b.name)))).catch(() => {});
    }
  });

  // 노드가 붙고 끊기면 상태만 다시 받는다.
  $effect(() => onLive('devices', async () => { const s = await api.summary().catch(() => null); if (s) status = s.egress_nodes; }));

  const nat = $derived(Object.fromEntries((nodes ?? []).map((n) => [n.id, n.nat])));
</script>

<div class="page">
  <div class="page-head">
    <div>
      <h1>{t('nav.egress')}</h1>
      <p class="lead">{t('egress.pageLead')}</p>
    </div>
  </div>
  {#if err}
    <ErrorState title={t('egress.loadFailed')} details={String(err)} onretry={load} />
  {:else if !nodes || !rules}
    <Loading />
  {:else}
    <Tabs
      label={t('nav.egress')}
      selected={tab}
      onchange={(id) => navigate(`/egress/${id}`, { replace: true })}
      tabs={[{ id: 'rules', label: t('egress.tabRules'), count: rules.length }, { id: 'nodes', label: t('egress.tabNodes'), count: nodes.length }, { id: 'simulator', label: t('egress.tabSim') }]}
    >
      {#snippet children(sel)}
        {#if sel === 'rules'}
          <EgressRules saved={rules!} nodes={nodes!} {groups} onapplied={load} />
        {:else if sel === 'nodes'}
          <EgressNodesTable nodes={status} {nat} />
        {:else}
          <Simulator {devices} initial={query('device')} />
        {/if}
      {/snippet}
    </Tabs>
  {/if}
</div>
