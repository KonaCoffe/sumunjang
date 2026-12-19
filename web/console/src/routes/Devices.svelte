<script lang="ts">
  // 기기 목록과 상세(frontend-design.md 4.4). 1만 대까지 가상 스크롤 표로 그린다.
  // 서버(GET /api/v1/console/devices)는 활성 기기만 돌려준다. 키 만료·마지막 접속은 아직 서버가 주지 않는다.
  import { DataTable, ErrorState, Select, StatusBadge, TextInput, fmtNum, t, type Column } from '@sumunjang/ui-shared';
  import { api, devicesAll } from '../lib/api';
  import type { ConsoleDevice } from '../lib/api/types';
  import { host, osLabel } from '../lib/format';
  import { onLive } from '../lib/live.svelte';
  import { navigate, query } from '../lib/router.svelte';
  import DeviceDetail from '../components/DeviceDetail.svelte';

  let { params }: { params: Record<string, string> } = $props();

  let rows = $state.raw<ConsoleDevice[]>([]);
  let total = $state(0);
  let loading = $state(true);
  let err = $state<unknown>(null);
  let q = $state(query('q') ?? '');
  let owner = $state('all');
  let os = $state('all');
  let status = $state('all');
  let count = $state(0);

  async function load() {
    loading = true; err = null;
    try {
      await devicesAll(api, (all, tot) => { rows = all; total = tot; });
    } catch (e) { err = e; } finally { loading = false; }
  }
  $effect(() => { load(); });

  // 실시간: 바뀐 행만 새 객체로 바꾼다. 새 기기·지운 기기가 있으면 다시 읽는다.
  $effect(() => onLive('devices', (e) => {
    if (e.removed.length || e.changed.some((c) => !rows.some((d) => d.device_id === c.device_id))) { load(); return; }
    const next = rows.slice();
    for (const c of e.changed) {
      const i = next.findIndex((d) => d.device_id === c.device_id);
      if (i >= 0) next[i] = { ...next[i], online: c.online, name: c.name };
    }
    rows = next;
    total = e.total;
  }));

  const owners = $derived([...new Set(rows.map((d) => d.user_sub).filter((x): x is string => !!x))].sort());
  const filtered = $derived(rows.filter((d) => {
    if (owner === 'none' ? d.user_sub !== null : owner !== 'all' && d.user_sub !== owner) return false;
    if (os !== 'all' && d.os !== os) return false;
    if (status === 'online') return d.online;
    if (status === 'offline') return !d.online;
    if (status === 'nopolicy') return !d.user_active;
    if (status === 'egress') return d.egress_nodes.length > 0 || d.router_of.length > 0;
    return true;
  }));

  const columns: Column<ConsoleDevice>[] = [
    { key: 'name', label: t('device.col.name'), width: 'minmax(160px,1.4fr)', sortable: true, mono: true },
    { key: 'owner', label: t('device.col.owner'), width: 'minmax(110px,1fr)', sortable: true, value: (d) => d.user_sub ?? '' },
    { key: 'address', label: t('device.col.address'), width: 'minmax(120px,1fr)', sortable: true, mono: true, value: (d) => host(d.addresses[0] ?? '') },
    { key: 'os', label: t('device.col.os'), width: '90px', sortable: true, value: (d) => osLabel(d.os) },
    { key: 'tags', label: t('device.tags'), width: 'minmax(80px,0.8fr)', value: (d) => [...d.tags, ...d.egress_nodes.map((n) => `egress:${n}`), ...d.router_of.map((s) => `router:${s}`)].join(', ') },
    { key: 'online', label: t('device.col.conn'), width: '96px', sortable: true, value: (d) => (d.online ? t('conn.online') : t('conn.offline')) },
  ];

  let selected = $state<string | null>(null);
  $effect(() => { selected = params.id ?? null; });
</script>

<div class="page">
  <div class="page-head">
    <div><h1>{t('nav.devices')} <span class="mono muted">{fmtNum(total)}</span></h1></div>
  </div>

  <div class="filters" role="search">
    <div class="grow"><TextInput label={t('device.search')} hideLabel type="search" placeholder={t('device.searchPh')} bind:value={q} /></div>
    <Select label={t('device.col.owner')} hideLabel bind:value={owner} options={[{ value: 'all', label: t('device.ownerAll') }, { value: 'none', label: t('device.ownerNone') }, ...owners.map((o) => ({ value: o, label: o }))]} />
    <Select label={t('device.col.os')} hideLabel bind:value={os} options={[{ value: 'all', label: t('device.osAll') }, { value: 'macos', label: 'macOS' }, { value: 'windows', label: 'Windows' }, { value: 'linux', label: 'Linux' }, { value: 'other', label: t('os.other') }]} />
    <Select label={t('device.col.conn')} hideLabel bind:value={status} options={[{ value: 'all', label: t('device.statusAll') }, { value: 'online', label: t('conn.online') }, { value: 'offline', label: t('conn.offline') }, { value: 'nopolicy', label: t('device.statusNoPolicy') }, { value: 'egress', label: t('device.statusEgress') }]} />
  </div>
  <p class="sr-only" aria-live="polite">{t('device.shown', { count })}</p>

  {#if err}
    <ErrorState title={t('device.loadFailed')} message={t('apiErr.network')} details={String(err)} onretry={load} />
  {:else}
    <div class="split" class:one={!selected}>
      <div class="stack">
        <DataTable
          label={t('nav.devices')}
          {columns}
          rows={filtered}
          rowKey={(d) => d.device_id}
          filter={q}
          bind:selected
          bind:count
          height={560}
          rowHeight={36}
          onactivate={(d) => navigate(`/devices/${encodeURIComponent(d.device_id)}`, { replace: true })}
        >
          {#snippet cell(d, c)}
            {#if c.key === 'online'}
              <StatusBadge kind={d.online ? 'ok' : 'offline'} subtle>{d.online ? t('conn.online') : t('conn.offline')}</StatusBadge>
            {:else if c.key === 'owner'}
              {#if d.user_sub}<span class:muted={!d.user_active} title={d.user_active ? undefined : t('device.noPolicy')}>{d.user_sub}{d.user_active ? '' : ' ⚠'}</span>{:else}<span class="muted">—</span>{/if}
            {:else}
              {c.value ? c.value(d) : d.name}
            {/if}
          {/snippet}
        </DataTable>
        <p class="muted small">{loading ? t('common.loading') : t('device.shown', { count })} · {t('device.tableHelp')}</p>
      </div>
      {#if selected}
        <DeviceDetail id={selected} onchanged={load} />
      {/if}
    </div>
  {/if}
</div>

<style>
  .split.one { grid-template-columns: minmax(0, 1fr); }
  .small { font-size: var(--fs-12); }
</style>
