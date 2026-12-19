<script lang="ts">
  // SSO 사용자 스냅샷(동적 SQL 속성 매핑 결과, GET /api/admin/overview의 users)과 무중단 사용자 동기화(POST /api/sync/users).
  // 동기화는 SUPER_ADMIN 전용이고, 몇 명을 어떤 방식으로 넣는지 확인(requestChange)한 뒤 보낸다.
  import { Banner, Button, EmptyState, ErrorState, Loading, TextInput, t, toast } from '@sumunjang/ui-shared';
  import { api } from '../../lib/api';
  import type { SsoUser, SyncStatus } from '../../lib/api/types';
  import { requestChange } from '../../lib/change.svelte';
  import { session } from '../../lib/session.svelte';
  import { isSuper } from '../../lib/sso';
  import { cell, parseSync } from '../../lib/ssoTools';
  import TextArea from '../TextArea.svelte';
  import SsoUserDialog from './SsoUserDialog.svelte';

  const sup = $derived(isSuper(session.admin));
  let users = $state.raw<SsoUser[] | null>(null);
  let info = $state.raw<Record<string, unknown>>({});
  let status = $state.raw<SyncStatus | null>(null);
  let err = $state<unknown>(null);
  let filter = $state('');
  let adding = $state(false);

  async function load() {
    err = null;
    try { const [o, s] = await Promise.all([api.ssoOverview(), api.syncStatus()]); users = o.users; info = o.server_info ?? {}; status = s; } catch (e) { err = e; }
  }
  $effect(() => { load(); });

  const shown = $derived.by(() => {
    const q = filter.trim().toLowerCase();
    const all = users ?? [];
    return (q ? all.filter((u) => JSON.stringify(u).toLowerCase().includes(q)) : all).slice(0, 500);
  });

  const SAMPLE = JSON.stringify({ sync_mode: 'upsert', table_name: 'TB_EMP_MASTER', users: [{ EMP_NO: 'E1001', LOGIN_ID: 'gildong', KOR_NM: '홍길동', USE_YN: 'Y' }] }, null, 2);
  let syncText = $state(SAMPLE);
  const parsed = $derived(parseSync(syncText));

  async function remove(u: SsoUser) {
    const r = await requestChange({
      type: 'action',
      title: t('tools.delUser.title', { username: u.username }),
      lines: [`- ${u.username} (${u.name}, sub ${u.sub})`, `  ${t('tools.delUser.note')}`],
      confirm_name: u.username,
      button: t('tools.delUser.button'), danger: true,
      run: async () => t('tools.delUser.done', { username: (await api.deleteSsoUser(u.username)).username }),
    });
    if (r) await load();
  }

  async function sync() {
    if (!parsed.ok) return;
    const req = parsed.value;
    const r = await requestChange({
      type: 'action',
      title: t('tools.users.syncTitle', { count: req.users.length }),
      lines: [
        `${req.sync_mode === 'full_replace' ? '±' : '+'} ${t(`tools.users.mode.${req.sync_mode}`, { count: req.users.length, table: req.table_name ?? 'TB_EMP_MASTER' })}`,
        `  ${t('tools.users.syncNote')}`,
      ],
      confirm_name: req.sync_mode === 'full_replace' ? 'full_replace' : undefined,
      button: t('tools.users.sync'), danger: req.sync_mode === 'full_replace',
      run: async () => (await api.syncUsers(req)).message,
    });
    if (r) await load();
  }
</script>

<section class="card stack" aria-labelledby="su-h">
  <div class="section-head">
    <h2 id="su-h">{t('tools.users.title')}</h2>
    <div class="row">
      {#if sup}<Button size="s" variant="primary" icon="plus" onclick={() => (adding = true)}>{t('tools.newUser.add')}</Button>{/if}
      <Button size="s" icon="refresh" onclick={load}>{t('sec.refresh')}</Button>
    </div>
  </div>
  <p class="muted small">{t('tools.users.lead')}</p>
  {#if err}
    <ErrorState title={t('tools.loadFailed')} details={String(err)} onretry={load} />
  {:else if !users}
    <Loading />
  {:else}
    <details><summary>{t('tools.users.server')}</summary>
      <dl class="kv">{#each Object.entries(info) as [k, v] (k)}<dt class="mono">{k}</dt><dd class="mono">{cell(v)}</dd>{/each}</dl>
    </details>
    {#if status}<p class="small mono">{t('tools.users.snapshot', { version: status.snapshot_version, count: status.total_active_users, at: status.loaded_at_iso })}</p>{/if}
    <div class="filter"><TextInput label={t('tools.users.filter')} bind:value={filter} /></div>
    {#if !shown.length}<EmptyState icon="user" title={t('tools.users.none')} />
    {:else}
      <div class="tbl-wrap"><table class="tbl">
        <thead><tr><th>sub</th><th>username</th><th>{t('tools.users.name')}</th><th>{t('tools.users.dept')}</th><th>{t('tools.users.email')}</th><th>{t('tools.users.roles')}</th><th>{t('tools.users.attrs')}</th>{#if sup}<th></th>{/if}</tr></thead>
        <tbody>
          {#each shown as u (u.sub)}
            <tr><td class="mono">{u.sub}</td><td><strong>{u.username}</strong></td><td>{u.name}</td><td>{u.department}</td><td>{u.email}</td><td class="mono">{u.roles.join(', ')}</td><td class="mono attrs">{JSON.stringify(u.attributes)}</td>{#if sup}<td><Button size="s" variant="danger" onclick={() => remove(u)}>{t('tools.delUser.button')}</Button></td>{/if}</tr>
          {/each}
        </tbody>
      </table></div>
      {#if users.length > shown.length}<p class="muted small">{t('tools.users.capped', { shown: shown.length, total: users.length })}</p>{/if}
    {/if}
  {/if}
</section>

<SsoUserDialog bind:open={adding} oncreated={(u) => { toast(t('tools.newUser.created', { username: u.username }), { kind: 'ok' }); load(); }} />

<section class="card stack" aria-labelledby="sync-h">
  <h2 id="sync-h">{t('tools.users.syncHead')}</h2>
  <p class="muted small">{t('tools.users.syncLead')}</p>
  {#if !sup}<Banner kind="info"><p>{t('tools.superOnly')}</p></Banner>{/if}
  <TextArea label="JSON" bind:value={syncText} mono rows={10} readonly={!sup} error={parsed.ok ? null : t('tools.users.parseError', { error: parsed.error })} />
  <div class="actions"><Button variant="primary" disabled={!sup || !parsed.ok} onclick={sync}>{t('common.reviewSave')}</Button></div>
</section>

<style>
  .small { font-size: var(--fs-12); }
  .filter { max-width: 320px; }
  .attrs { font-size: var(--fs-12); max-width: 360px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
</style>
