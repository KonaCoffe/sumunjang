<script lang="ts">
  // 비밀번호 없는 원격 로그인 기록(GET /console/remote-audit). 새것이 먼저다.
  import { Button, DataTable, ErrorState, Loading, StatusBadge, absTime, t, type BadgeKind, type Column } from '@sumunjang/ui-shared';
  import { api } from '../lib/api';
  import type { RemoteAuditEntry } from '../lib/api/types';

  const LIMIT = 100;
  let rows = $state.raw<RemoteAuditEntry[]>([]);
  let total = $state(0);
  let offset = $state(0);
  let loading = $state(true);
  let err = $state<unknown>(null);

  async function load() {
    loading = true; err = null;
    try {
      const p = await api.remoteAudit({ offset, limit: LIMIT });
      rows = p.items; total = p.total;
    } catch (e) { err = e; } finally { loading = false; }
  }
  $effect(() => { void offset; load(); });

  const KIND: Record<RemoteAuditEntry['event'], BadgeKind> = { issued: 'offline', redeemed: 'ok', refused: 'danger' };
  const columns: Column<RemoteAuditEntry>[] = [
    { key: 'at', label: t('audit.col.at'), width: '170px', value: (r) => absTime(r.at) },
    { key: 'event', label: t('remoteAudit.event'), width: '130px' },
    { key: 'user', label: t('ssoAudit.col.user'), width: 'minmax(100px,0.8fr)', value: (r) => r.user_name ?? r.user_sub },
    { key: 'from', label: t('remoteAudit.from'), width: 'minmax(110px,1fr)', value: (r) => r.from_name || r.from_device },
    { key: 'to', label: t('remoteAudit.to'), width: 'minmax(110px,1fr)', value: (r) => r.to_name || r.to_device },
    { key: 'reason', label: t('remoteAudit.reason'), width: 'minmax(160px,1.6fr)', value: (r) => (r.reason ? t(`remoteAudit.why.${r.reason}`) : '') },
  ];
</script>

<div class="stack">
  <p class="muted">{t('remoteAudit.lead')}</p>
  {#if err}
    <ErrorState title={t('audit.loadFailed')} details={String(err)} onretry={load} />
  {:else if loading && !rows.length}
    <Loading />
  {:else if !rows.length}
    <p class="muted">{t('audit.empty')}</p>
  {:else}
    <DataTable label={t('audit.tab.remote')} {columns} {rows} rowKey={(r) => String(r.id)} height={520}>
      {#snippet cell(r, c)}
        {#if c.key === 'event'}<StatusBadge kind={KIND[r.event] ?? 'offline'} subtle>{t(`remoteAudit.${r.event}`)}</StatusBadge>
        {:else}{@const text = String(c.value?.(r) ?? '')}<span title={text}>{text}</span>{/if}
      {/snippet}
    </DataTable>
    <div class="pager" role="navigation" aria-label={t('ssoAudit.pages')}>
      <span class="muted">{t('ssoAudit.range', { from: total ? offset + 1 : 0, to: Math.min(offset + LIMIT, total), total })}</span>
      <Button size="s" disabled={offset === 0 || loading} onclick={() => (offset = Math.max(0, offset - LIMIT))}>{t('ssoAudit.prev')}</Button>
      <Button size="s" disabled={offset + LIMIT >= total || loading} onclick={() => (offset += LIMIT)}>{t('ssoAudit.next')}</Button>
    </div>
  {/if}
</div>

<style>
  .pager { display: flex; gap: var(--sp-2); align-items: center; justify-content: flex-end; font-size: var(--fs-13); }
</style>
