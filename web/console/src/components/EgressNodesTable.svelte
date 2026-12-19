<script lang="ts">
  // 출구 노드 표. 상태(온라인)는 콘솔 요약에서, 나머지는 기준정보에서 온다.
  import { StatusBadge, t } from '@sumunjang/ui-shared';
  import type { SummaryEgressNode } from '../lib/api/types';

  let { nodes, nat = {} }: { nodes: SummaryEgressNode[]; nat?: Record<string, boolean | undefined> } = $props();
  const detail = $derived(Object.keys(nat).length > 0);

  function state(n: SummaryEgressNode): { kind: 'ok' | 'danger' | 'offline'; label: string } {
    if (!n.registered) return { kind: 'offline', label: t('node.unregistered') };
    return n.online ? { kind: 'ok', label: t('node.ok') } : { kind: 'danger', label: t('node.down') };
  }
</script>

{#if !nodes.length}
  <p class="muted">{t('egress.noNodes')}</p>
{:else}
  <div class="tbl-wrap">
    <table class="tbl">
      <caption class="sr-only">{t('egress.nodesTitle')}</caption>
      <thead>
        <tr>
          <th scope="col">{t('egress.col.node')}</th>
          <th scope="col">{t('egress.col.device')}</th>
          <th scope="col">{t('egress.col.status')}</th>
          <th scope="col" class="end">{t('egress.col.rules')}</th>
          {#if detail}<th scope="col">{t('egress.col.nat')}</th>{/if}
          <th scope="col">{t('egress.col.allowed')}</th>
          <th scope="col">{t('egress.col.note')}</th>
        </tr>
      </thead>
      <tbody>
        {#each nodes as n (n.id)}
          {@const st = state(n)}
          <tr>
            <td class="mono">{n.id}</td>
            <td>{#if n.registered}<a class="mono" href="/devices/{encodeURIComponent(n.device)}">{n.device_name ?? n.device}</a>{:else}<span class="mono muted">{n.device}</span>{/if}</td>
            <td><StatusBadge kind={st.kind} subtle>{st.label}</StatusBadge></td>
            <td class="end mono">{n.rules}</td>
            {#if detail}<td>{nat[n.id] === false ? '—' : 'SNAT'}</td>{/if}
            <td class="mono">{n.allowed_prefixes.join(', ')}</td>
            <td>{n.description}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}
