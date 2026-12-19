<script lang="ts">
  // 원격 데스크톱 대상(기준정보 services 중 sumunjang-remote·rdp·vnc)과, 서비스 대상 접근 규칙으로 허용된 쪽.
  // 사용자는 Sumunjang 앱이 GET /api/v1/me/desk(기기 토큰)로 받은 목록에서 메시 IP로 바로 붙는다.
  import { EmptyState, ErrorState, Loading, t } from '@sumunjang/ui-shared';
  import { api, devicesAll, listAll } from '../lib/api';
  import type { Access, ConsoleDevice, Service } from '../lib/api/types';
  import { selectorLabel } from '../lib/format';

  const DESK_KINDS = ['sumunjang-remote', 'rdp', 'vnc'];
  let services = $state.raw<Service[] | null>(null);
  let access = $state.raw<Access[]>([]);
  let devices = $state.raw<ConsoleDevice[]>([]);
  let err = $state<unknown>(null);
  async function load() {
    err = null;
    try {
      const [s, a, d] = await Promise.all([listAll(api, 'services'), listAll(api, 'access'), devicesAll(api)]);
      services = s.filter((x) => DESK_KINDS.includes(x.kind));
      access = a;
      devices = d;
    } catch (e) { err = e; }
  }
  $effect(() => { load(); });
  const byId = $derived(Object.fromEntries(devices.map((d) => [d.device_id, d])));
  const names = $derived(Object.fromEntries(devices.map((d) => [d.device_id, d.name])));
  const host = (s: Service) => {
    if (s.host.kind === 'address') return s.host.addr;
    const d = byId[s.host.id];
    return d ? `${d.name} (${d.addresses[0]?.split('/')[0] ?? '-'})` : s.host.id;
  };
  /** 이 서비스를 대상으로 삼는 켜진 접근 규칙의 "누가". 그룹·기기 대상 규칙으로 열린 경우는 여기 나오지 않는다. */
  const allowed = (s: Service) =>
    access
      .filter((a) => a.enabled !== false && a.to.some((x) => x.kind === 'service' && x.id === s.id))
      .flatMap((a) => a.from.map((f) => selectorLabel(f, names)));
</script>

<div class="page">
  <div class="page-head"><div><h1>{t('nav.desk')}</h1><p class="lead">{t('desk.lead')}</p></div></div>
  <section class="card">
    {#if err}
      <ErrorState title={t('desk.loadFailed')} details={String(err)} onretry={load} />
    {:else if !services}
      <Loading />
    {:else if !services.length}
      <EmptyState icon="desktop" title={t('desk.emptyTitle')}>{t('desk.empty')}</EmptyState>
    {:else}
      <div class="tbl-wrap">
        <table class="tbl">
          <caption class="sr-only">{t('nav.desk')}</caption>
          <thead><tr><th scope="col">{t('services.col.name')}</th><th scope="col">{t('desk.col.method')}</th><th scope="col">{t('services.col.target')}</th><th scope="col" class="end">{t('services.col.port')}</th><th scope="col">{t('desk.col.allowed')}</th></tr></thead>
          <tbody>
            {#each services as s (s.id)}
              {@const who = allowed(s)}
              <tr>
                <td>{s.name || s.id} <span class="muted mono">({s.id})</span></td>
                <td>{t(`desk.method.${s.kind}`)}</td>
                <td>{#if s.host.kind === 'device'}<a class="mono" href="/devices/{encodeURIComponent(s.host.id)}">{host(s)}</a>{:else}<span class="mono">{host(s)}</span>{/if}</td>
                <td class="end mono">{s.proto}/{s.port}</td>
                <td>{#if who.length}{who.join(', ')}{:else}<span class="muted">{t('desk.denied')}</span>{/if}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      <p class="muted">{t('desk.note')}</p>
    {/if}
  </section>
</div>
