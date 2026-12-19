<script lang="ts">
  // SSO 감사 로그(GET /api/admin/audit). 필터와 페이지는 서버가 한다(최근 5000건 안에서 찾는다).
  import { Button, DataTable, ErrorState, Loading, TextInput, t, type Column } from '@sumunjang/ui-shared';
  import { api } from '../lib/api';
  import type { SsoAuditEntry, SsoAuditQuery } from '../lib/api/types';

  const LIMIT = 100;
  let rows = $state.raw<SsoAuditEntry[]>([]);
  let total = $state(0);
  let offset = $state(0);
  let loading = $state(true);
  let err = $state<unknown>(null);
  let q = $state(''), user = $state(''), event = $state(''), from = $state(''), to = $state('');
  let open = $state<SsoAuditEntry | null>(null);
  let applied = $state<SsoAuditQuery>({});

  async function load() {
    loading = true; err = null;
    try {
      const p = await api.ssoAudit({ ...applied, offset, limit: LIMIT });
      rows = p.items; total = p.total;
    } catch (e) { err = e; } finally { loading = false; }
  }
  $effect(() => { void applied; void offset; load(); });

  function search() {
    open = null; offset = 0;
    applied = { q: q.trim() || undefined, username: user.trim() || undefined, event_type: event.trim() || undefined, from: from || undefined, to: to || undefined };
  }
  function reset() { q = user = event = from = to = ''; search(); }

  const columns: Column<SsoAuditEntry>[] = [
    { key: 'created_at', label: t('ssoAudit.col.at'), width: '160px', mono: true },
    { key: 'event_type', label: t('ssoAudit.col.event'), width: 'minmax(150px,1fr)', mono: true },
    { key: 'username', label: t('ssoAudit.col.user'), width: 'minmax(100px,0.8fr)' },
    { key: 'sub_id', label: t('ssoAudit.col.target'), width: 'minmax(100px,0.8fr)', mono: true },
    { key: 'detail', label: t('ssoAudit.col.detail'), width: 'minmax(200px,2fr)' },
  ];
  const failish = (e: string) => /FAIL|LOCK|DENIED|REVOKED|RESET/i.test(e);
</script>

<div class="stack">
  <form class="filters" role="search" onsubmit={(e) => { e.preventDefault(); search(); }}>
    <div class="grow"><TextInput label={t('ssoAudit.q')} hideLabel type="search" placeholder={t('ssoAudit.qPh')} bind:value={q} /></div>
    <TextInput label={t('ssoAudit.user')} hideLabel placeholder={t('ssoAudit.user')} bind:value={user} />
    <TextInput label={t('ssoAudit.event')} hideLabel placeholder="LOGIN_FAIL" bind:value={event} mono />
    <TextInput label={t('ssoAudit.from')} type="date" bind:value={from} />
    <TextInput label={t('ssoAudit.to')} type="date" bind:value={to} />
    <Button type="submit" variant="primary" icon="search">{t('ssoAudit.search')}</Button>
    <Button onclick={reset}>{t('ssoAudit.reset')}</Button>
  </form>
  {#if err}
    <ErrorState title={t('audit.loadFailed')} details={String(err)} onretry={load} />
  {:else if loading && !rows.length}
    <Loading />
  {:else}
    <div class="split" class:one={!open}>
      <DataTable label={t('audit.tab.sso')} {columns} {rows} rowKey={(r) => String(r.id)} height={520} onactivate={(r) => (open = r)}>
        {#snippet cell(r, c)}
          {#if c.key === 'event_type'}<span class:danger-t={failish(r.event_type)}>{#if failish(r.event_type)}▲ {/if}{r.event_type}</span>
          {:else}{String((r as unknown as Record<string, unknown>)[c.key] ?? '')}{/if}
        {/snippet}
      </DataTable>
      {#if open}
        <aside class="card aside stack" aria-label={t('audit.detail')}>
          <h2>{open.event_type}</h2>
          <dl class="kv">
            <dt>{t('ssoAudit.col.at')}</dt><dd class="mono">{open.created_at}</dd>
            <dt>{t('ssoAudit.col.user')}</dt><dd>{open.username}</dd>
            <dt>{t('ssoAudit.col.target')}</dt><dd class="mono">{open.sub_id}</dd>
            <dt>{t('ssoAudit.col.detail')}</dt><dd>{open.detail}</dd>
            <dt>ID</dt><dd class="mono">{open.id}</dd>
          </dl>
          <div class="actions"><button class="linkbtn" onclick={() => (open = null)}>{t('common.close')}</button></div>
        </aside>
      {/if}
    </div>
    <div class="pager" role="navigation" aria-label={t('ssoAudit.pages')}>
      <span class="muted">{t('ssoAudit.range', { from: total ? offset + 1 : 0, to: Math.min(offset + LIMIT, total), total })}</span>
      <Button size="s" disabled={offset === 0 || loading} onclick={() => (offset = Math.max(0, offset - LIMIT))}>{t('ssoAudit.prev')}</Button>
      <Button size="s" disabled={offset + LIMIT >= total || loading} onclick={() => (offset += LIMIT)}>{t('ssoAudit.next')}</Button>
    </div>
  {/if}
</div>

<style>
  .split.one { grid-template-columns: minmax(0, 1fr); }
  .pager { display: flex; gap: var(--sp-2); align-items: center; justify-content: flex-end; font-size: var(--fs-13); }
  .linkbtn { background: none; border: 0; color: var(--accent); cursor: pointer; font: inherit; }
</style>
