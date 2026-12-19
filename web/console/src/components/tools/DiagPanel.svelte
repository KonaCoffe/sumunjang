<script lang="ts">
  // SSO 진단(POST /api/admin/test/*, /api/crypto/hash). 진단은 상태를 바꾸지 않으므로 확인 창 없이 바로 돌린다.
  // SUPER_ADMIN 전용 진단(DB 연결, 메일)은 서버 규칙대로 버튼을 끈다. DB 연결 시험은 저장된 연결 정보를 서버가 채운다.
  import { Banner, Button, Select, StatusBadge, TextInput, t } from '@sumunjang/ui-shared';
  import { api } from '../../lib/api';
  import type { DiagResult } from '../../lib/api/types';
  import { DIAGS, diagBody, diagOk, diagSteps } from '../../lib/ssoTools';
  import { session } from '../../lib/session.svelte';
  import { isSuper } from '../../lib/sso';

  const sup = $derived(isSuper(session.admin));
  let kind = $state(DIAGS[0].kind);
  const def = $derived(DIAGS.find((d) => d.kind === kind) ?? DIAGS[0]);
  let values = $state<Record<string, string>>({});
  let result = $state.raw<DiagResult | null>(null);
  let error = $state<string | null>(null);
  let busy = $state(false);

  function pick(k: string) { kind = k as typeof kind; values = {}; result = null; error = null; }

  async function run() {
    const b = diagBody(def, values);
    if (!b.ok) { error = t('tools.diag.missing', { field: t(`tools.field.${b.missing}`) }); return; }
    busy = true; error = null; result = null;
    try { result = await api.diagnose(def.kind, b.body); } catch (e) { error = e instanceof Error ? e.message : String(e); } finally { busy = false; }
  }
  const steps = $derived(result ? diagSteps(result) : null);
  const ok = $derived(result ? diagOk(result) : null);
</script>

<section class="card stack" aria-labelledby="diag-h">
  <h2 id="diag-h">{t('tools.diag.title')}</h2>
  <p class="muted small">{t('tools.diag.lead')}</p>
  <div class="pick">
    <Select label={t('tools.diag.kind')} value={kind} onchange={pick} options={DIAGS.map((d) => ({ value: d.kind, label: t(`tools.diag.${d.kind}`) }))} />
  </div>
  <p class="muted small">{t(`tools.diag.${def.kind}.hint`)}</p>
  {#if def.superOnly && !sup}<Banner kind="info"><p>{t('tools.superOnly')}</p></Banner>{/if}
  <form class="grid" onsubmit={(e) => { e.preventDefault(); run(); }}>
    {#each def.fields as f (def.kind + f.key)}
      {#if f.kind === 'select'}
        <Select label={t(`tools.field.${f.key}`)} value={values[f.key] ?? f.options?.[0] ?? ''} onchange={(v) => (values[f.key] = v)} options={(f.options ?? []).map((o) => ({ value: o, label: o }))} />
      {:else}
        <TextInput label={t(`tools.field.${f.key}`) + (f.required ? ' *' : '')} type={f.kind === 'password' ? 'password' : 'text'} autocomplete="off"
          value={values[f.key] ?? ''} oninput={(e) => (values[f.key] = (e.currentTarget as HTMLInputElement).value)} />
      {/if}
    {/each}
    <div class="actions"><Button type="submit" variant="primary" loading={busy} disabled={busy || (def.superOnly && !sup)}>{t('tools.diag.run')}</Button></div>
  </form>
  {#if error}<Banner kind="danger"><p>{error}</p></Banner>{/if}
  {#if result}
    <div class="stack" role="status">
      {#if ok !== null}<div><StatusBadge kind={ok ? 'ok' : 'danger'}>{ok ? t('tools.diag.ok') : t('tools.diag.fail')}</StatusBadge></div>{/if}
      {#if steps}
        <ol class="steps">
          {#each steps as s, i (i)}<li><StatusBadge kind={s.ok ? 'ok' : 'danger'} subtle>{s.step}</StatusBadge> <span>{s.detail}</span></li>{/each}
        </ol>
      {/if}
      <details><summary>{t('tools.diag.raw')}</summary><pre class="mono raw">{JSON.stringify(result, null, 2)}</pre></details>
    </div>
  {/if}
</section>

<style>
  .small { font-size: var(--fs-12); }
  .pick { max-width: 320px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: var(--sp-3); align-items: end; }
  .steps { margin: 0; padding-left: 1.2em; display: grid; gap: var(--sp-2); }
  .raw { max-height: 320px; overflow: auto; font-size: var(--fs-12); background: var(--surface-2, transparent); padding: var(--sp-2); white-space: pre-wrap; word-break: break-all; }
</style>
