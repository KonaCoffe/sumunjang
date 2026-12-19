<script lang="ts">
  // SQL 콘솔(SUPER_ADMIN, mesh-identity 내장 SQLite). 조회는 바로 돌린다.
  // 쓰기는 서버 미리보기(트랜잭션에서 돌린 뒤 되돌림)로 문장별 변경 행 수를 보여 주고, 확인하면 미리보기의 digest와 함께 실행한다.
  import { Banner, Button, t } from '@sumunjang/ui-shared';
  import { api } from '../../lib/api';
  import type { SqlRunResult } from '../../lib/api/types';
  import { requestChange } from '../../lib/change.svelte';
  import { session } from '../../lib/session.svelte';
  import { isSuper } from '../../lib/sso';
  import { cell, columnsOf, sqlPreviewLines } from '../../lib/ssoTools';
  import TextArea from '../TextArea.svelte';

  const sup = $derived(isSuper(session.admin));
  const PRESETS = [
    'SELECT ADMIN_ID, ADMIN_NAME, EMAIL, ROLE, USE_YN, LAST_LOGIN_AT, UPDATED_AT FROM SSO_ADMIN_ACCOUNTS',
    'SELECT * FROM TB_EMP_MASTER',
    'SELECT * FROM SSO_AUDIT_LOGS ORDER BY ID DESC LIMIT 10',
    "SELECT name, type FROM sqlite_master WHERE type IN ('table', 'view') ORDER BY name",
  ];
  let sql = $state(PRESETS[1]);
  let res = $state.raw<SqlRunResult | null>(null);
  let error = $state<string | null>(null);
  let busy = $state(false);

  async function run() {
    const text = sql.trim();
    if (!text) return;
    busy = true; error = null;
    try {
      const p = await api.previewSql(text);
      if (p.readonly) { res = await api.runSql(text); return; }
      busy = false;
      const r = await requestChange({
        type: 'action', title: t('tools.sql.confirmTitle', { count: p.statements.length }),
        lines: sqlPreviewLines(p, t), button: t('tools.sql.apply'), danger: true,
        run: async () => { res = await api.runSql(text, p.digest); return res.message; },
      });
      if (!r) return;
    } catch (e) { error = e instanceof Error ? e.message : String(e); } finally { busy = false; }
  }
  const rows = $derived(res?.sync_result.rows ?? null);
  const cols = $derived(rows ? columnsOf(rows) : []);
</script>

<section class="card stack" aria-labelledby="sql-h">
  <h2 id="sql-h">{t('tools.sql.title')}</h2>
  <p class="muted small">{t('tools.sql.lead')}</p>
  {#if !sup}<Banner kind="info"><p>{t('tools.superOnly')}</p></Banner>{/if}
  <div class="presets">
    {#each PRESETS as p (p)}<Button size="s" onclick={() => (sql = p)}>{p.replace(/^SELECT .* FROM (\w+).*$/s, '$1')}</Button>{/each}
  </div>
  <TextArea label={t('tools.sql.sql')} bind:value={sql} mono rows={6} readonly={!sup} />
  <div class="actions">
    <span class="muted small grow">{t('tools.sql.flowNote')}</span>
    <Button variant="primary" loading={busy} disabled={!sup || busy || !sql.trim()} onclick={run}>{t('tools.sql.run')}</Button>
  </div>
  {#if error}<Banner kind="danger"><p>{error}</p></Banner>{/if}
  {#if res}
    <p class="small" role="status">{res.message}</p>
    {#if rows && rows.length}
      <div class="tbl-wrap"><table class="tbl">
        <thead><tr>{#each cols as c (c)}<th class="mono">{c}</th>{/each}</tr></thead>
        <tbody>{#each rows as r, i (i)}<tr>{#each cols as c (c)}<td class="mono">{cell(r[c])}</td>{/each}</tr>{/each}</tbody>
      </table></div>
    {/if}
  {/if}
</section>

<style>
  .small { font-size: var(--fs-12); }
  .grow { flex: 1; align-self: center; }
  .presets { display: flex; gap: var(--sp-2); flex-wrap: wrap; }
  td.mono { font-size: var(--fs-12); max-width: 360px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
</style>
