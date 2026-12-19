<script lang="ts">
  import { Button, ErrorState, Loading, StatusBadge, t } from '@sumunjang/ui-shared';
  import { api } from '../lib/api';
  import type { ConsoleDevice } from '../lib/api/types';
  import { host, osLabel } from '../lib/format';
  import { requestChange } from '../lib/change.svelte';
  import { navigate } from '../lib/router.svelte';

  let { id, onchanged }: { id: string; onchanged?: () => void } = $props();
  let d = $state.raw<ConsoleDevice | null>(null);
  let err = $state<unknown>(null);

  async function load() {
    err = null;
    d = null;
    try { d = await api.device(id); } catch (e) { err = e; }
  }
  $effect(() => { void id; load(); });

  // 기기 삭제: 서버 미리보기가 없는 동작이라 무엇이 일어나는지 글로 보이고 이름을 입력받는다.
  async function remove() {
    if (!d) return;
    const dev = d;
    const r = await requestChange({
      type: 'action',
      title: t('device.removeTitle', { name: dev.name }),
      lines: [`− ${t('device.removeLine1', { name: dev.name })}`, `− ${t('device.removeLine2')}`, `  ${t('device.removeLine3')}`],
      confirm_name: dev.name,
      button: t('device.removeButton'),
      danger: true,
      run: async () => { await api.deleteDevice(dev.device_id); return t('device.removed', { name: dev.name }); },
    });
    if (r) { onchanged?.(); navigate('/devices', { replace: true }); }
  }
</script>

<aside class="card aside stack" aria-label={t('device.detail')}>
  {#if err}
    <ErrorState title={t('device.loadFailed')} details={String(err)} onretry={load} />
  {:else if !d}
    <Loading />
  {:else}
    <h2>{d.name}</h2>
    <p class="row">
      <StatusBadge kind={d.online ? 'ok' : 'offline'}>{d.online ? t('conn.online') : t('conn.offline')}</StatusBadge>
      {#if d.user_sub && !d.user_active}<StatusBadge kind="warn" subtle>{t('device.noPolicy')}</StatusBadge>{/if}
    </p>
    <dl class="kv">
      <dt>{t('device.col.owner')}</dt><dd>{#if d.user_sub}<a href="/users/{encodeURIComponent(d.user_sub)}">{d.user_name ? `${d.user_name} (${d.user_sub})` : d.user_sub}</a>{:else}—{/if}</dd>
      <dt>{t('device.col.address')}</dt><dd class="mono">{d.addresses.map(host).join(', ')}</dd>
      <dt>{t('device.col.os')}</dt><dd>{osLabel(d.os)}</dd>
      <dt>{t('device.tags')}</dt><dd class="mono">{d.tags.length ? d.tags.join(', ') : '—'}</dd>
      <dt>{t('device.egressRole')}</dt><dd>{#if d.egress_nodes.length}<a class="mono" href="/egress/nodes">{d.egress_nodes.join(', ')}</a>{:else}{t('common.none')}{/if}</dd>
      <dt>{t('device.routerOf')}</dt><dd>{#if d.router_of.length}<a class="mono" href="/sites">{d.router_of.join(', ')}</a>{:else}{t('common.none')}{/if}</dd>
      <dt>ID</dt><dd class="mono small">{d.device_id}</dd>
    </dl>
    <div class="actions">
      <a class="btnlink" href="/egress/simulator?device={encodeURIComponent(d.device_id)}">{t('device.simulate')}</a>
      <Button variant="danger" icon="trash" onclick={remove}>{t('device.remove')}</Button>
    </div>
  {/if}
</aside>

<style>
  .small { font-size: var(--fs-12); word-break: break-all; }
  .btnlink { align-self: center; font-size: var(--fs-13); }
</style>
