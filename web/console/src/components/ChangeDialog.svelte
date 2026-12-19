<script lang="ts">
  // 변경 확인(frontend-design.md 4.5): 미리보기로 "무엇이 바뀌고 누가 무엇을 얻고 잃는지"를 보이고,
  // 결과를 적은 버튼("12대에 적용")으로만 적용한다. 위험한 동작은 대상 이름을 입력해야 버튼이 켜진다.
  // 기준정보 변경은 서버 미리보기의 base_generation을 그대로 적용 조건으로 넘긴다(그 사이 바뀌면 409).
  import { Banner, Button, Dialog, DiffView, ErrorState, Loading, Tabs, TextInput, t, type DiffLine } from '@sumunjang/ui-shared';
  import { tick } from 'svelte';
  import { api, ApiFailure } from '../lib/api';
  import type { Applied, DiffItem, Preview, ValidationError } from '../lib/api/types';
  import { changeState, finishChange, type ChangeResult } from '../lib/change.svelte';

  let open = $state(false);
  let preview = $state.raw<Preview | null>(null);
  let error = $state<{ title: string; message: string; details: string; stale: boolean } | null>(null);
  let tab = $state('summary');
  let typed = $state('');
  let confirmBox = $state<HTMLElement>();
  let applying = $state(false);
  let done = $state<ChangeResult | null>(null);
  let attempt = $state(0);

  const req = $derived(changeState.current?.req ?? null);

  function explain(e: unknown) {
    if (e instanceof ApiFailure) {
      const key = `apiErr.${e.code}`;
      const msg = t(key, { detail: e.message });
      return { title: t('change.failed'), message: msg === key ? e.message : msg, details: `${e.status} ${e.code}: ${e.message}`, stale: e.code === 'generation_mismatch' };
    }
    return { title: t('change.failed'), message: t('apiErr.network'), details: String(e), stale: false };
  }

  $effect(() => {
    const c = changeState.current;
    void attempt;
    if (!c) { open = false; return; }
    open = true;
    preview = null; error = null; done = null; typed = ''; tab = 'summary'; applying = false;
    if (c.req.type === 'action') {
      if (c.req.confirm_name) tick().then(() => confirmBox?.querySelector('input')?.focus());
      return;
    }
    let live = true;
    api.previewChanges(c.req.changes).then(
      (p) => { if (live) preview = p; },
      (e) => { if (live) error = explain(e); },
    );
    return () => { live = false; };
  });

  const confirmName = $derived(req?.type === 'action' ? req.confirm_name ?? null : null);
  const canApply = $derived(
    !applying && !error && (req?.type === 'action' ? !confirmName || typed === confirmName : !!preview && preview.valid),
  );

  async function apply() {
    if (!req || !canApply) return;
    applying = true;
    try {
      if (req.type === 'action') {
        done = { message: await req.run() };
      } else {
        const p = preview!;
        const r = await api.applyChanges(req.changes, p.base_generation);
        done = { generation: r.generation, message: p.policy.affected > 0 ? t('change.done', { count: p.policy.affected }) : t('change.saved') };
      }
    } catch (e) {
      error = explain(e);
    } finally {
      applying = false;
    }
  }

  function close() {
    if (!changeState.current) return;
    finishChange(done);
  }

  // ── 글로 바꾸기 ──
  const kindName = (k: string) => t(`kind.${k}`);

  function changedLines(list: Applied[]): DiffLine[] {
    const out: DiffLine[] = [];
    for (const a of list) {
      out.push({ op: a.action === 'create' ? '+' : a.action === 'delete' ? '-' : ' ', text: `${t(`change.action.${a.action}`)} · ${kindName(a.kind)} ${a.id}` });
      if (a.action === 'update' && a.before && a.after) {
        const b = a.before as Record<string, unknown>, f = a.after as Record<string, unknown>;
        for (const k of new Set([...Object.keys(b), ...Object.keys(f)])) {
          const x = JSON.stringify(b[k] ?? null), y = JSON.stringify(f[k] ?? null);
          if (x === y) continue;
          out.push({ op: '-', text: `    ${k}: ${x}` });
          out.push({ op: '+', text: `    ${k}: ${y}` });
        }
      }
    }
    return out;
  }

  function policyLines(p: Preview): DiffLine[] {
    const out: DiffLine[] = [];
    for (const m of p.membership) {
      out.push({ op: ' ', text: t('change.members', { group: m.group }) });
      for (const s of m.added) out.push({ op: '+', text: `    ${s}` });
      for (const s of m.removed) out.push({ op: '-', text: `    ${s}` });
    }
    for (const g of p.policy.groups) {
      const names = g.device_ids.map((id) => p.policy.devices.find((d) => d.device_id === id)?.name ?? id);
      out.push({ op: ' ', text: t('change.devGroup', { count: g.device_ids.length, names: names.slice(0, 5).join(', ') + (names.length > 5 ? ' …' : '') }) });
      for (const l of g.lines) out.push({ op: l.startsWith('+') ? '+' : '-', text: `    ${l.replace(/^[+−-]\s*/, '')}` });
    }
    return out;
  }

  function itemText(i: DiffItem): string {
    switch (i.kind) {
      case 'peer': return t('change.item.peer', { peer: i.peer });
      case 'inbound': return t('change.item.inbound', { src: i.src, dst: i.dst.join(', '), proto: i.proto, ports: i.ports.join(',') || '*' });
      case 'route': return t('change.item.route', { prefix: i.prefix, via: i.via.join(' → ') || '■', rule: i.rule_id });
      case 'grant': return t('change.item.grant', { src: i.src, dst: i.dst.join(', '), rule: i.rule_id });
    }
  }

  const errLine = (e: ValidationError) => `${kindName(e.kind)} ${e.id} · ${e.field}: ${e.message}`;

  const actionLines = $derived<DiffLine[]>(
    req?.type === 'action'
      ? req.diff ?? req.lines.map((l) => ({ op: l.startsWith('+') ? '+' : l.startsWith('−') || l.startsWith('-') ? '-' : ' ', text: l.replace(/^[+−-]\s*/, '') }))
      : [],
  );

  const buttonText = $derived.by(() => {
    if (!req) return '';
    if (req.type === 'action') return req.button;
    if (!preview) return '';
    return preview.policy.affected > 0 ? t('change.applyTo', { count: preview.policy.affected }) : t('change.apply');
  });
  const danger = $derived(req?.type === 'action' && !!req.danger);
</script>

<Dialog bind:open title={done ? t('change.doneTitle') : (req?.title ?? t('change.title'))} size="l" onclose={close}>
  {#if done}
    <div class="done" role="status">
      <p class="big ok-t">✓ {done.message}</p>
      {#if done.generation !== undefined}<p class="muted">{t('change.doneDetail', { generation: done.generation })}</p>{/if}
    </div>
  {:else if error}
    <ErrorState title={error.title} message={error.message} details={error.details} onretry={error.stale ? () => attempt++ : undefined} />
  {:else if req?.type === 'action'}
    <div class="stack">
      <DiffView label={t('change.diff')} lines={actionLines} />
      {#if confirmName}
        <div bind:this={confirmBox}>
          <TextInput label={t('dialog.typeToConfirm', { name: confirmName })} bind:value={typed} autocomplete="off" spellcheck={false} mono />
        </div>
      {/if}
    </div>
  {:else if !preview}
    <Loading lines={5} />
  {:else}
    <div class="stack">
      <p class="lead">{t('change.lead', { count: preview.changed.length })} → {t('change.affected', { count: preview.policy.affected })}</p>
      {#if !preview.valid}
        <Banner kind="danger">
          <p>{t('change.invalid', { count: preview.errors.length })}</p>
          <ul class="errs">{#each preview.errors as e, i (i)}<li>{errLine(e)}</li>{/each}</ul>
        </Banner>
      {/if}
      <Tabs label={t('change.view')} tabs={[{ id: 'summary', label: t('change.tabSummary') }, { id: 'devices', label: t('change.tabDevices'), count: preview.policy.devices.length }]} bind:selected={tab}>
        {#snippet children(sel)}
          {#if sel === 'summary'}
            <div class="stack">
              <DiffView label={t('change.what')} lines={changedLines(preview!.changed)} />
              {#if preview!.membership.length || preview!.policy.groups.length}
                <DiffView label={t('change.diff')} lines={policyLines(preview!)} />
              {:else}
                <p class="muted">{t('change.noPolicy')}</p>
              {/if}
            </div>
          {:else if preview!.policy.devices.length === 0}
            <p class="muted">{t('change.noDevices')}</p>
          {:else}
            <ul class="devs">
              {#each preview!.policy.devices.slice(0, 200) as d (d.device_id)}
                <li>
                  <span class="mono">{d.name}</span>{#if d.user_sub}<span class="muted"> · {d.user_sub}</span>{/if}
                  <ul>
                    {#each d.added as i, k (k)}<li class="ok-t">+ {itemText(i)}</li>{/each}
                    {#each d.removed as i, k (k)}<li class="danger-t">− {itemText(i)}</li>{/each}
                  </ul>
                </li>
              {/each}
              {#if preview!.policy.devices.length > 200}<li class="muted">{t('change.more', { count: preview!.policy.devices.length - 200 })}</li>{/if}
            </ul>
          {/if}
        {/snippet}
      </Tabs>
      {#each preview.warnings as w, i (i)}
        <Banner kind="warn">{w.message}</Banner>
      {/each}
    </div>
  {/if}

  {#snippet footer()}
    {#if done}
      <Button variant="primary" onclick={() => (open = false)}>{t('common.close')}</Button>
    {:else}
      <Button onclick={() => (open = false)}>{t('common.cancel')}</Button>
      {#if req && !error && (req.type === 'action' || preview)}
        <Button variant={danger ? 'danger' : 'primary'} disabled={!canApply} loading={applying} onclick={apply}>{buttonText}</Button>
      {/if}
    {/if}
  {/snippet}
</Dialog>

<style>
  .lead { font-size: var(--fs-14); }
  .errs { margin: var(--sp-1) 0 0; padding-left: var(--sp-4); }
  .devs { margin: 0; padding-left: var(--sp-4); font-size: var(--fs-13); max-height: 320px; overflow: auto; }
  .devs ul { margin: 2px 0 var(--sp-2); padding-left: var(--sp-4); list-style: none; font-family: var(--font-mono); font-size: var(--fs-12); }
  .done { display: flex; flex-direction: column; gap: var(--sp-2); padding: var(--sp-4) 0; }
  .big { font-size: var(--fs-20); font-weight: 650; }
</style>
