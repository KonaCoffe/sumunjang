<script lang="ts">
  // 서비스와 접근 규칙(기준정보 services, access).
  import { ErrorState, Loading, Tabs, t } from '@sumunjang/ui-shared';
  import { api, listAll } from '../lib/api';
  import type { Access, Service } from '../lib/api/types';
  import { selectorLabel, targetLabel } from '../lib/format';

  let services = $state.raw<Service[] | null>(null);
  let access = $state.raw<Access[]>([]);
  let err = $state<unknown>(null);
  let tab = $state('services');
  async function load() {
    err = null;
    try { [services, access] = await Promise.all([listAll(api, 'services'), listAll(api, 'access')]); } catch (e) { err = e; }
  }
  $effect(() => { load(); });
  const names = $derived(Object.fromEntries((services ?? []).map((s) => [`svc:${s.id}`, s.name || s.id])));
  const hostText = (s: Service) => (s.host.kind === 'device' ? s.host.id : s.host.addr);
  const ports = (a: Access) => (a.ports?.length ? a.ports.map((p) => (p.first === p.last ? `${p.first}` : `${p.first}-${p.last}`)).join(',') : '*');
</script>

<div class="page">
  <div class="page-head"><div><h1>{t('nav.services')}</h1><p class="lead">{t('services.lead')}</p></div></div>
  {#if err}
    <ErrorState title={t('services.loadFailed')} details={String(err)} onretry={load} />
  {:else if !services}
    <Loading />
  {:else}
    <Tabs label={t('nav.services')} bind:selected={tab} tabs={[{ id: 'services', label: t('services.tabServices'), count: services.length }, { id: 'access', label: t('services.tabAccess'), count: access.length }]}>
      {#snippet children(sel)}
        {#if sel === 'services'}
          {#if !services!.length}<p class="muted">{t('services.empty')}</p>{:else}
            <div class="tbl-wrap">
              <table class="tbl">
                <caption class="sr-only">{t('services.tabServices')}</caption>
                <thead><tr><th scope="col">{t('services.col.name')}</th><th scope="col">{t('services.col.type')}</th><th scope="col">{t('services.col.target')}</th><th scope="col" class="end">{t('services.col.port')}</th><th scope="col">{t('services.col.desc')}</th></tr></thead>
                <tbody>
                  {#each services! as s (s.id)}
                    <tr>
                      <td>{s.name || s.id} <span class="muted mono">({s.id})</span></td>
                      <td>{s.kind.toUpperCase()}</td>
                      <td>{#if s.host.kind === 'device'}<a class="mono" href="/devices/{encodeURIComponent(s.host.id)}">{hostText(s)}</a>{:else}<span class="mono">{hostText(s)}</span>{/if}</td>
                      <td class="end mono">{s.proto}/{s.port}</td>
                      <td>{s.description ?? ''}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            </div>
          {/if}
        {:else if !access.length}
          <p class="muted">{t('services.accessEmpty')}</p>
        {:else}
          <div class="tbl-wrap">
            <table class="tbl">
              <caption class="sr-only">{t('services.tabAccess')}</caption>
              <thead><tr><th scope="col">{t('services.col.id')}</th><th scope="col">{t('services.col.from')}</th><th scope="col">{t('services.col.to')}</th><th scope="col">{t('services.col.ports')}</th><th scope="col">{t('services.col.desc')}</th></tr></thead>
              <tbody>
                {#each access as a (a.id)}
                  <tr class:muted={a.enabled === false}>
                    <td class="mono">{a.id}{#if a.enabled === false} <span class="muted">({t('services.off')})</span>{/if}</td>
                    <td class="chips">{#each a.from as s, i (i)}<span class="chip">{selectorLabel(s)}</span>{/each}</td>
                    <td class="chips">{#each a.to as x, i (i)}<span class="chip">{targetLabel(x, names)}</span>{/each}</td>
                    <td class="mono">{a.proto ?? 'any'} {ports(a)}</td>
                    <td>{a.description ?? ''}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      {/snippet}
    </Tabs>
  {/if}
</div>
