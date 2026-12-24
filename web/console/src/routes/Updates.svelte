<script lang="ts">
  // 중앙 배포(docs/installer.md 4.4): 서버에 올려 둔 서명된 업데이트를 골라 기기에 "지금 올려라" 신호를 보내고 진행을 본다.
  // 서명 확인은 기기가 한다. 이 화면이 올려 둔 버전을 보여 줘도 기기가 믿는다는 뜻은 아니다.
  import { Banner, Button, DataTable, EmptyState, ErrorState, Loading, Select, StatusBadge, TextInput, absTime, fmtNum, t, type BadgeKind, type Column } from '@sumunjang/ui-shared';
  import { api } from '../lib/api';
  import type { DeviceUpdateView, Rollout, UpdatesOverview } from '../lib/api/types';
  import { requestChange } from '../lib/change.svelte';
  import { errText, osLabel } from '../lib/format';
  import { live, onLive } from '../lib/live.svelte';
  import { SPREADS, canReceive, eligible, needsUpdate } from '../lib/updates';

  let data = $state.raw<UpdatesOverview | null>(null);
  let err = $state<unknown>(null);
  let pick = $state('');
  let scope = $state<'all' | 'some'>('all');
  let spread = $state('0');
  let chosen = $state.raw<ReadonlySet<string>>(new Set());
  let q = $state('');
  let count = $state(0);

  async function load() {
    try {
      const d = await api.updates();
      data = d;
      err = null;
      if (!d.available.some((a) => `${a.os}/${a.channel}` === pick)) pick = d.available[0] ? `${d.available[0].os}/${d.available[0].channel}` : '';
    } catch (e) { err = e; }
  }
  $effect(() => { load(); });
  $effect(() => onLive('devices', () => { load(); }));
  const active = $derived((data?.rollouts ?? []).filter((r) => !r.stopped_at));
  const past = $derived((data?.rollouts ?? []).filter((r) => r.stopped_at));
  // 진행 보고는 SSE로 오지 않으므로 배포가 있는 동안만 다시 읽는다.
  $effect(() => {
    if (!active.length || live.state !== 'open') return;
    const timer = setInterval(load, 10_000);
    return () => clearInterval(timer);
  });

  const update = $derived(data?.available.find((a) => `${a.os}/${a.channel}` === pick) ?? null);
  const targets = $derived(update ? eligible(data!.devices, update).filter((d) => scope === 'all' || chosen.has(d.device_id)) : []);
  const pending = $derived(update ? targets.filter((d) => needsUpdate(d, update)) : []);
  const legacy = $derived((data?.devices ?? []).filter((d) => !d.update).length);

  async function start() {
    if (!update) return;
    const u = update;
    const ids = scope === 'some' ? targets.map((d) => d.device_id) : [];
    const r = await requestChange({
      type: 'action',
      title: t('updates.startTitle', { os: osLabel(u.os), channel: u.channel, version: u.version }),
      lines: [
        `+ ${t(scope === 'all' ? 'updates.startAll' : 'updates.startSome', { count: pending.length })}`,
        `  ${t('updates.startRestart')}`,
        `  ${t('updates.startReplace')}`,
      ],
      button: t('updates.start'),
      run: async () => {
        await api.startRollout({ os: u.os, channel: u.channel, version: u.version, device_ids: ids, spread_secs: Number(spread) });
        return t('updates.started', { version: u.version });
      },
    });
    if (r) { chosen = new Set(); load(); }
  }

  async function stop(x: Rollout) {
    const r = await requestChange({
      type: 'action',
      title: t('updates.stopTitle', { version: x.version }),
      lines: [`− ${t('updates.stopLine1')}`, `  ${t('updates.stopLine2')}`],
      button: t('updates.stop'),
      danger: true,
      run: async () => { await api.stopRollout(x.id); return t('updates.stopped', { version: x.version }); },
    });
    if (r) load();
  }

  function choose(id: string, on: boolean) {
    const next = new Set(chosen);
    if (on) next.add(id); else next.delete(id);
    chosen = next;
  }

  const stateOf = (d: DeviceUpdateView): { kind: BadgeKind; text: string } => {
    if (!d.update) return { kind: 'offline', text: t('updates.state.legacy') };
    if (d.progress === 'done') return { kind: 'ok', text: t('updates.state.done') };
    if (d.progress === 'failed') return { kind: 'danger', text: t(d.update.state === 'disabled' ? 'updates.state.disabled' : 'updates.state.failed') };
    if (d.progress === 'pending') return { kind: 'offline', text: t(d.online ? 'updates.state.pending' : 'updates.state.offline') };
    if (d.progress === 'in_progress') return { kind: 'warn', text: t(`updates.state.${d.update.state}`) };
    return { kind: 'offline', text: t('updates.state.idle') };
  };

  const columns = $derived<Column<DeviceUpdateView>[]>([
    ...(scope === 'some' ? [{ key: 'pick', label: t('updates.col.pick'), width: '56px', value: () => '' }] : []),
    { key: 'name', label: t('device.col.name'), width: 'minmax(150px,1.2fr)', sortable: true, mono: true },
    { key: 'os', label: t('device.col.os'), width: '90px', sortable: true, value: (d) => osLabel(d.os) },
    { key: 'channel', label: t('updates.col.channel'), width: '90px', sortable: true, value: (d) => d.update?.channel ?? '—' },
    { key: 'version', label: t('updates.col.version'), width: '100px', sortable: true, mono: true },
    { key: 'state', label: t('updates.col.state'), width: '150px', sortable: true, value: (d) => stateOf(d).text },
    { key: 'detail', label: t('updates.col.detail'), width: 'minmax(140px,1.6fr)', value: (d) => d.update?.detail ?? '' },
  ]);
</script>

<div class="page">
  <div class="page-head"><div><h1>{t('nav.updates')}</h1><p class="lead">{t('updates.lead')}</p></div></div>

  {#if err && !data}
    <ErrorState title={t('updates.loadFailed')} message={errText(err)} onretry={load} />
  {:else if !data}
    <Loading />
  {:else}
    <section class="card stack" aria-labelledby="new-rollout">
      <h2 id="new-rollout">{t('updates.new')}</h2>
      {#if !data.available.length}
        <EmptyState icon="arrow-down" title={t('updates.noneTitle')}>{t('updates.noneBody')}</EmptyState>
      {:else}
        <div class="filters">
          <Select label={t('updates.what')} bind:value={pick} options={data.available.map((a) => ({ value: `${a.os}/${a.channel}`, label: `${osLabel(a.os)} · ${a.channel} · ${a.version}` }))} />
          <Select label={t('updates.scope')} bind:value={scope} options={[{ value: 'all', label: t('updates.scopeAll') }, { value: 'some', label: t('updates.scopeSome') }]} />
          <Select label={t('updates.spread')} bind:value={spread} options={SPREADS.map((s) => ({ value: String(s), label: t(`updates.spread.${s}`) }))} />
          <Button variant="primary" onclick={start} disabled={!update || update.expired || !pending.length}>{t('updates.start')}</Button>
        </div>
        {#if update?.expired}
          <Banner kind="danger">{t('updates.expired')}</Banner>
        {:else if update}
          <p class="muted small" aria-live="polite">
            {t('updates.targets', { count: pending.length, done: targets.length - pending.length })} · {t('updates.published', { at: absTime(update.published_at) })}{update.notes ? ` · ${update.notes}` : ''}
          </p>
        {/if}
      {/if}
      {#if legacy}<Banner kind="info">{t('updates.legacy', { count: legacy })}</Banner>{/if}
    </section>

    <section class="stack" aria-labelledby="active-rollouts">
      <h2 id="active-rollouts">{t('updates.active')}</h2>
      {#if !active.length}<p class="muted">{t('updates.activeNone')}</p>{:else}
        <div class="tbl-wrap"><table class="tbl">
          <caption class="sr-only">{t('updates.active')}</caption>
          <thead><tr><th scope="col">{t('updates.col.target')}</th><th scope="col">{t('updates.col.version')}</th><th scope="col" class="end">{t('updates.col.done')}</th><th scope="col" class="end">{t('updates.col.inProgress')}</th><th scope="col" class="end">{t('updates.col.pending')}</th><th scope="col" class="end">{t('updates.col.failed')}</th><th scope="col">{t('updates.col.by')}</th><th scope="col"><span class="sr-only">{t('updates.stop')}</span></th></tr></thead>
          <tbody>
            {#each active as r (r.id)}
              <tr>
                <td>{osLabel(r.os)} · {r.channel}{#if r.device_ids.length} <span class="muted">({t('updates.someDevices', { count: r.device_ids.length })})</span>{/if}</td>
                <td class="mono">{r.version}</td>
                <td class="end">{fmtNum(r.counts?.done ?? 0)} / {fmtNum(r.counts?.total ?? 0)}</td>
                <td class="end">{fmtNum(r.counts?.in_progress ?? 0)}</td>
                <td class="end">{fmtNum(r.counts?.pending ?? 0)}</td>
                <td class="end" class:danger-t={!!r.counts?.failed}>{fmtNum(r.counts?.failed ?? 0)}</td>
                <td>{r.created_by} · {absTime(r.created_at)}</td>
                <td class="end"><Button size="s" variant="danger" onclick={() => stop(r)}>{t('updates.stop')}</Button></td>
              </tr>
            {/each}
          </tbody>
        </table></div>
      {/if}
    </section>

    <section class="stack" aria-labelledby="update-devices">
      <div class="section-head"><h2 id="update-devices">{t('nav.devices')} <span class="mono muted">{fmtNum(count)}</span></h2>
        <TextInput label={t('device.search')} hideLabel type="search" placeholder={t('updates.searchPh')} bind:value={q} /></div>
      <DataTable label={t('nav.devices')} {columns} rows={data.devices} rowKey={(d) => d.device_id} filter={q} bind:count height={420}>
        {#snippet cell(d, c)}
          {#if c.key === 'pick'}
            <input type="checkbox" aria-label={t('updates.pickDevice', { name: d.name })} checked={chosen.has(d.device_id)}
              disabled={!update || !canReceive(d, update) || !needsUpdate(d, update)} onchange={(e) => choose(d.device_id, e.currentTarget.checked)} />
          {:else if c.key === 'state'}
            {@const s = stateOf(d)}<StatusBadge kind={s.kind} subtle>{s.text}</StatusBadge>
          {:else if c.key === 'detail'}
            <span title={d.update?.detail}>{d.update?.detail ?? ''}</span>
          {:else}
            {c.value ? c.value(d) : c.key === 'version' ? d.version : d.name}
          {/if}
        {/snippet}
      </DataTable>
    </section>

    {#if past.length}
      <section class="stack" aria-labelledby="past-rollouts">
        <h2 id="past-rollouts">{t('updates.past')}</h2>
        <div class="tbl-wrap"><table class="tbl">
          <caption class="sr-only">{t('updates.past')}</caption>
          <thead><tr><th scope="col">{t('updates.col.target')}</th><th scope="col">{t('updates.col.version')}</th><th scope="col">{t('updates.col.by')}</th><th scope="col">{t('updates.col.ended')}</th></tr></thead>
          <tbody>
            {#each past as r (r.id)}
              <tr><td>{osLabel(r.os)} · {r.channel}</td><td class="mono">{r.version}</td><td>{r.created_by} · {absTime(r.created_at)}</td><td>{r.stopped_by} · {absTime(r.stopped_at ?? 0)}</td></tr>
            {/each}
          </tbody>
        </table></div>
      </section>
    {/if}
  {/if}
</div>

<style>
  h2 { font-size: var(--fs-16); }
  .small { font-size: var(--fs-12); }
</style>
