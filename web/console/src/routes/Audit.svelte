<script lang="ts">
  // 감사 로그를 탭으로 나눈다.
  // - 기준정보(GET /directory/audit): 새 세대가 오면 다시 읽는다.
  // - 원격 접속(GET /console/remote-audit): 비밀번호 없는 원격 로그인.
  // - SSO(GET /api/admin/audit, mesh-identity): 로그인·관리 동작. SsoAudit가 서버 쪽 필터·페이지로 읽는다.
  import { DataTable, ErrorState, Loading, Select, Tabs, TextInput, absTime, relTime, t, type Column } from '@sumunjang/ui-shared';
  import { navigate } from '../lib/router.svelte';
  import RemoteAudit from '../components/RemoteAudit.svelte';
  import SsoAudit from '../components/SsoAudit.svelte';

  let { params }: { params: Record<string, string> } = $props();
  const tab = $derived(params.tab === 'sso' || params.tab === 'remote' ? params.tab : 'directory');
  import { api, pageAll } from '../lib/api';
  import type { AuditEntry } from '../lib/api/types';
  import { onLive } from '../lib/live.svelte';
  import { clock } from '../lib/clock.svelte';
  import { auditText } from '../lib/format';

  let rows = $state.raw<AuditEntry[]>([]);
  let loading = $state(true);
  let err = $state<unknown>(null);
  let q = $state('');
  let actor = $state('all');
  let kind = $state('all');
  let open = $state<AuditEntry | null>(null);

  async function load() {
    loading = true; err = null;
    try { await pageAll((offset) => api.audit({ offset, limit: 500 }), (all) => (rows = all)); } catch (e) { err = e; } finally { loading = false; }
  }
  $effect(() => { load(); });
  $effect(() => onLive('generation', () => { load(); }));

  const actors = $derived([...new Set(rows.map((r) => r.actor))].sort());
  const kinds = $derived([...new Set(rows.map((r) => r.kind))].sort());
  const shown = $derived(rows.filter((r) => (actor === 'all' || r.actor === actor) && (kind === 'all' || r.kind === kind)));
  const columns: Column<AuditEntry>[] = [
    { key: 'at', label: t('audit.col.at'), width: '120px', sortable: true, noFilter: true },
    { key: 'actor', label: t('audit.col.actor'), width: 'minmax(90px,0.8fr)', sortable: true },
    { key: 'summary', label: t('audit.col.summary'), width: 'minmax(220px,2.4fr)', value: (r) => auditText(r) },
    { key: 'entity_id', label: 'ID', width: 'minmax(100px,1fr)', sortable: true, mono: true },
    { key: 'generation', label: t('audit.col.generation'), width: '80px', sortable: true, align: 'end', mono: true },
  ];
  const json = (v: object | null) => (v ? JSON.stringify(v, null, 2) : '—');
</script>

<div class="page">
  <div class="page-head"><div><h1>{t('nav.audit')}</h1><p class="lead">{t('audit.lead')}</p></div></div>
  <Tabs label={t('nav.audit')} selected={tab} onchange={(id) => navigate(id === 'directory' ? '/audit' : `/audit/${id}`, { replace: true })}
    tabs={[{ id: 'directory', label: t('audit.tab.directory') }, { id: 'sso', label: t('audit.tab.sso') }, { id: 'remote', label: t('audit.tab.remote') }]}>
  {#snippet children(sel)}
  {#if sel === 'sso'}
  <SsoAudit />
  {:else if sel === 'remote'}
  <RemoteAudit />
  {:else}
  <div class="filters" role="search">
    <div class="grow"><TextInput label={t('audit.search')} hideLabel type="search" placeholder={t('audit.searchPh')} bind:value={q} /></div>
    <Select label={t('audit.col.actor')} hideLabel bind:value={actor} options={[{ value: 'all', label: t('audit.actorAll') }, ...actors.map((a) => ({ value: a, label: a }))]} />
    <Select label={t('audit.kind')} hideLabel bind:value={kind} options={[{ value: 'all', label: t('audit.kindAll') }, ...kinds.map((k) => ({ value: k, label: t(`kind.${k}`) }))]} />
  </div>
  {#if err}
    <ErrorState title={t('audit.loadFailed')} details={String(err)} onretry={load} />
  {:else if loading && !rows.length}
    <Loading />
  {:else}
    <div class="split" class:one={!open}>
      <DataTable label={t('nav.audit')} {columns} rows={shown} rowKey={(r) => String(r.seq)} filter={q} sort={{ key: 'at', dir: 'desc' }} height={560} onactivate={(r) => (open = r)}>
        {#snippet cell(r, c)}
          {#if c.key === 'at'}<span title={absTime(r.at)}>{relTime(r.at, clock.now)}</span>
          {:else if c.value}{c.value(r)}
          {:else}{String((r as unknown as Record<string, unknown>)[c.key] ?? '')}{/if}
        {/snippet}
      </DataTable>
      {#if open}
        <aside class="card aside stack" aria-label={t('audit.detail')}>
          <h2>{auditText(open)}</h2>
          <p class="muted">{open.actor} · {absTime(open.at)} · {t('audit.col.generation')} {open.generation}</p>
          <h3>{t('audit.before')}</h3><pre class="mono">{json(open.before)}</pre>
          <h3>{t('audit.after')}</h3><pre class="mono">{json(open.after)}</pre>
          <div class="actions"><button class="linkbtn" onclick={() => (open = null)}>{t('common.close')}</button></div>
        </aside>
      {/if}
    </div>
  {/if}
  {/if}
  {/snippet}
  </Tabs>
</div>

<style>
  .split.one { grid-template-columns: minmax(0, 1fr); }
  pre { font-size: var(--fs-12); background: var(--bg); border: 1px solid var(--border); border-radius: var(--radius-s); padding: var(--sp-2); max-height: 240px; overflow: auto; margin: 0; white-space: pre-wrap; word-break: break-all; }
  h3 { font-size: var(--fs-13); }
  .linkbtn { background: none; border: 0; color: var(--accent); cursor: pointer; font: inherit; }
</style>
