<script lang="ts">
  // 사이트와 서브넷(기준정보 sites, subnets). 라우터 기기 이름은 콘솔 기기 목록에서 찾는다.
  import { EmptyState, ErrorState, Loading, t } from '@sumunjang/ui-shared';
  import { api, listAll } from '../lib/api';
  import type { Site, Subnet } from '../lib/api/types';

  let sites = $state.raw<Site[] | null>(null);
  let subnets = $state.raw<Subnet[]>([]);
  let names = $state.raw<Record<string, string>>({});
  let err = $state<unknown>(null);
  async function load() {
    err = null;
    try {
      const [s, n] = await Promise.all([listAll(api, 'sites'), listAll(api, 'subnets')]);
      sites = s; subnets = n;
      const routers = s.map((x) => x.router).filter((x): x is string => !!x);
      const devs = await Promise.all(routers.map((id) => api.device(id).catch(() => null)));
      names = Object.fromEntries(devs.filter((d) => !!d).map((d) => [d!.device_id, d!.name]));
    } catch (e) { err = e; }
  }
  $effect(() => { load(); });

  const of = (site: string) => subnets.filter((n) => n.site_id === site);
  const orphans = $derived(subnets.filter((n) => !sites?.some((s) => s.id === n.site_id)));
</script>

<div class="page">
  <div class="page-head"><div><h1>{t('nav.sites')}</h1><p class="lead">{t('sites.lead')}</p></div></div>
  {#if err}
    <ErrorState title={t('sites.loadFailed')} details={String(err)} onretry={load} />
  {:else if !sites}
    <Loading />
  {:else if !sites.length && !subnets.length}
    <div class="card"><EmptyState icon="site" title={t('sites.empty')} /></div>
  {:else}
    <div class="tbl-wrap">
      <table class="tbl">
        <caption class="sr-only">{t('nav.sites')}</caption>
        <thead><tr><th scope="col">{t('sites.col.name')}</th><th scope="col">{t('sites.col.subnets')}</th><th scope="col">{t('sites.col.router')}</th><th scope="col">{t('sites.col.desc')}</th></tr></thead>
        <tbody>
          {#each sites as s (s.id)}
            <tr>
              <td>{s.name || s.id} <span class="muted mono">({s.id})</span></td>
              <td class="mono">{#each of(s.id) as n (n.id)}<div title={n.description}>{n.cidr} <span class="muted">({n.id})</span></div>{:else}—{/each}</td>
              <td>{#if s.router}<a class="mono" href="/devices/{encodeURIComponent(s.router)}">{names[s.router] ?? s.router}</a>{:else}—{/if}</td>
              <td>{s.description ?? ''}</td>
            </tr>
          {/each}
          {#each orphans as n (n.id)}
            <tr><td class="muted">{n.site_id}</td><td class="mono">{n.cidr} <span class="muted">({n.id})</span></td><td>—</td><td>{n.description ?? ''}</td></tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</div>
