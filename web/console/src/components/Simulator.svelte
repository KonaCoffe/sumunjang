<script lang="ts">
  // 경로 시뮬레이터(design.md 3.5 확인 도구): "이 기기에서 이 주소는 어디로 가나?" POST /directory/simulate
  import { Button, Icon, Select, TextInput, t } from '@sumunjang/ui-shared';
  import { api } from '../lib/api';
  import type { ConsoleDevice, RouteTrace } from '../lib/api/types';
  import { errText } from '../lib/format';

  let { devices, initial = null }: { devices: ConsoleDevice[]; initial?: string | null } = $props();

  let device = $state('');
  let address = $state('203.0.113.25');
  let result = $state.raw<RouteTrace | null>(null);
  let busy = $state(false);
  let failed = $state<string | null>(null);

  $effect(() => {
    if (device || !devices.length) return;
    device = (devices.find((d) => d.device_id === initial) ?? devices[0]).device_id;
  });

  async function run() {
    if (!device || !address.trim()) return;
    busy = true; failed = null;
    try { result = await api.simulate({ device_id: device, dst: address.trim() }); }
    catch (e) { failed = errText(e); result = null; }
    finally { busy = false; }
  }

  // 기기나 주소가 바뀌면 바로 다시 계산한다(입력은 250ms 모아서).
  $effect(() => {
    void device; void address;
    const h = setTimeout(run, 250);
    return () => clearTimeout(h);
  });

  const nameOf = (id: string | null | undefined) => (id ? devices.find((d) => d.device_id === id)?.name ?? id : '—');
  const options = $derived(devices.slice(0, 1000).map((d) => ({ value: d.device_id, label: d.user_sub ? `${d.name} (${d.user_sub})` : d.name })));
  const EXAMPLES = ['203.0.113.25', '10.20.4.8', '198.51.100.10', '8.8.8.8'];
</script>

<section class="stack" aria-labelledby="sim-h">
  <h2 id="sim-h">{t('sim.title')}</h2>
  {#if !devices.length}
    <p class="muted">{t('sim.noDevices')}</p>
  {:else}
    <form class="filters" onsubmit={(e) => { e.preventDefault(); run(); }}>
      <Select label={t('sim.device')} bind:value={device} {options} />
      <div class="grow"><TextInput label={t('sim.address')} bind:value={address} mono spellcheck={false} autocomplete="off" /></div>
      <Button type="submit" variant="primary" icon="route" loading={busy}>{t('sim.check')}</Button>
    </form>
    <div class="row" role="group" aria-label={t('sim.examples')}>
      <span class="muted small">{t('sim.examples')}:</span>
      {#each EXAMPLES as x (x)}<Button size="s" onclick={() => (address = x)}><span class="mono">{x}</span></Button>{/each}
    </div>
  {/if}

  <div class="card" aria-live="polite" aria-busy={busy}>
    {#if failed}
      <p class="danger-t"><Icon name="alert" /> {t('sim.failed')} <span class="muted">{failed}</span></p>
    {:else if !result}
      <p class="muted">{t('sim.prompt')}</p>
    {:else}
      {#if result.rules.length}
        <ol class="steps">
          {#each result.rules as r (r.rule_id)}
            <li class:muted={r.outcome !== 'selected'}>
              {t('sim.rule', { priority: r.priority, rule: r.rule_id, prefix: r.matched_prefix })} → {t(`sim.outcome.${r.outcome}`)}
              {#if r.reason}<span class="muted"> · {r.reason}</span>{/if}
            </li>
          {/each}
        </ol>
      {:else}
        <p class="muted small">{t('sim.noMatch')}</p>
      {/if}
      {@const d = result.decision}
      <p class="out">
        {#if d.kind === 'via'}
          <span class="ok-t">→ {t(d.snat ? 'sim.outViaSnat' : 'sim.outVia', { node: d.node_id, device: nameOf(d.device_id) })}</span>
        {:else if d.kind === 'direct'}
          <span>→ {t('sim.outDirect')}</span>
        {:else if d.kind === 'mesh'}
          <span class="ok-t">→ {t('sim.outMesh')}</span>
        {:else}
          <span class="danger-t">■ {t('sim.outBlocked', { rule: d.rule_id })}</span>
        {/if}
      </p>
      <p class="muted small">{d.reason}</p>
      {#if result.mesh}
        <p class="small">{t(result.mesh.allowed ? 'sim.meshAllowed' : 'sim.meshDenied', { peer: nameOf(result.mesh.peer) })} <span class="muted">· {result.mesh.reason}</span></p>
      {/if}
      {#if result.fallback.length}
        <h3 class="small">{t('sim.fallback')}</h3>
        <ul class="steps">
          {#each result.fallback as f (f.node_id)}
            <li>{f.node_id} <span class="muted">({nameOf(f.device_id)})</span> · {f.online ? t('node.ok') : t('node.down')} · {f.on_down}</li>
          {/each}
        </ul>
      {/if}
      <p class="muted small">{t('dash.generation', { generation: result.generation })}</p>
    {/if}
  </div>
</section>

<style>
  .steps { margin: 0 0 var(--sp-2); padding-left: var(--sp-6); display: flex; flex-direction: column; gap: 2px; font-size: var(--fs-13); }
  .out { font-size: var(--fs-16); font-weight: 600; }
  .small { font-size: var(--fs-12); }
</style>
