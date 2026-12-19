<script lang="ts">
  // 출구 규칙 편집(frontend-design.md 4.3). 초안을 고친 뒤 "차이 보기 후 저장"으로 4.5 확인을 거친다.
  // 저장은 바뀐 규칙만 기준정보 변경 묶음으로 보낸다. 겹침·덮임 경고는 서버 미리보기가 준다.
  import { Banner, Button, EmptyState, Icon, PriorityList, Toggle, t, undoable } from '@sumunjang/ui-shared';
  import type { EgressNode, EgressRule, GroupRule } from '../lib/api/types';
  import { findOutOfRange, newRuleId, renumber, ruleChanges } from '../lib/egress';
  import { failLabel, selectorLabel } from '../lib/format';
  import { requestChange } from '../lib/change.svelte';
  import RuleDialog from './RuleDialog.svelte';

  let { saved, nodes, groups, onapplied }: { saved: EgressRule[]; nodes: EgressNode[]; groups: GroupRule[]; onapplied: () => void } = $props();

  let draft = $state<EgressRule[]>([]);
  $effect(() => { draft = structuredClone($state.snapshot(saved)) as EgressRule[]; });

  let dialogOpen = $state(false);
  let editing = $state<EgressRule | null>(null);

  const snap = () => $state.snapshot(draft) as EgressRule[];
  const changes = $derived(ruleChanges(saved, snap()));
  const dirty = $derived(changes.length > 0);
  const outOfRange = $derived(findOutOfRange(draft, nodes));

  function add() { editing = null; dialogOpen = true; }
  function edit(r: EgressRule) { editing = $state.snapshot(r) as EgressRule; dialogOpen = true; }

  $effect(() => {
    const h = () => { if (!dialogOpen) add(); };
    window.addEventListener('sumunjang:new', h);
    return () => window.removeEventListener('sumunjang:new', h);
  });

  function upsert(r: EgressRule) {
    const i = draft.findIndex((x) => x.id === r.id);
    if (i >= 0) draft[i] = r;
    else draft = renumber([...draft, { ...r, id: r.id || newRuleId(snap()) }]);
  }

  function remove(r: EgressRule) {
    const before = snap();
    draft = renumber(draft.filter((x) => x.id !== r.id));
    // 초안에서만 지운다. 10초 안에 되돌릴 수 있고, 실제 삭제는 저장 확인 뒤에 일어난다.
    undoable(t('egress.removed', { prefix: r.match.join(', ') }), t('common.undo'), () => {}, () => { draft = before; });
  }

  async function save() {
    const res = await requestChange({ type: 'directory', title: t('egress.saveTitle', { count: changes.length }), changes });
    if (res) onapplied();
  }

  const groupNames = $derived(Object.fromEntries(groups.map((g) => [g.id, g.id])));
</script>

<div class="stack">
  <div class="section-head">
    <p class="muted">{t('egress.lead')}</p>
    <div class="actions">
      <Button icon="plus" onclick={add} disabled={!nodes.length}>{t('egress.addRule')} <kbd>N</kbd></Button>
      {#if dirty}<Button onclick={() => (draft = structuredClone($state.snapshot(saved)) as EgressRule[])}>{t('egress.discard')}</Button>{/if}
      <Button variant="primary" disabled={!dirty || outOfRange.length > 0} onclick={save}>{t('common.reviewSave')}</Button>
    </div>
  </div>

  {#if !nodes.length}
    <Banner kind="info">{t('egress.needNode')}</Banner>
  {/if}

  {#if draft.length === 0}
    <div class="card"><EmptyState icon="egress" title={t('egress.empty')}>{#snippet action()}{#if nodes.length}<Button variant="primary" icon="plus" onclick={add}>{t('egress.addRule')}</Button>{/if}{/snippet}</EmptyState></div>
  {:else}
    <div style="--plist-cols: 92px 64px minmax(140px,1.2fr) minmax(150px,1.6fr) minmax(70px,0.7fr) minmax(80px,0.8fr) 56px 68px">
      <PriorityList label={t('egress.rulesTitle')} bind:items={draft} key={(r) => r.id} name={(r) => `${t('egress.rule')} ${r.priority} (${r.match.join(', ')})`} onreorder={(x) => (draft = renumber(x))}>
        {#snippet header()}
          <div role="columnheader">{t('egress.col.order')}</div>
          <div role="columnheader">{t('egress.col.priority')}</div>
          <div role="columnheader">{t('egress.col.dest')}</div>
          <div role="columnheader">{t('egress.col.via')}</div>
          <div role="columnheader">{t('egress.col.target')}</div>
          <div role="columnheader">{t('egress.col.onFailure')}</div>
          <div role="columnheader">{t('egress.col.enabled')}</div>
          <div role="columnheader"><span class="sr-only">{t('egress.col.actions')}</span></div>
        {/snippet}
        {#snippet row(r, i)}
          <div role="cell" class="mono">{r.priority}</div>
          <div role="cell" class="mono" title={r.description}>{r.match.join(', ')}{#if r.description}<span class="desc">{r.description}</span>{/if}</div>
          <div role="cell" class="mono">{r.via.join(' → ')}</div>
          <div role="cell">{r.apply_to.map((s) => selectorLabel(s, groupNames)).join(', ')}</div>
          <div role="cell" class:danger-t={(r.on_failure ?? 'block') === 'block'}>{failLabel(r.on_failure)}</div>
          <div role="cell"><Toggle hideLabel label={t('egress.toggleNamed', { prefix: r.match.join(', ') })} checked={r.enabled ?? true} onchange={(v) => (draft[i].enabled = v)} /></div>
          <div role="cell" class="rowact">
            <Button size="s" variant="ghost" icon="settings" label={t('egress.editNamed', { prefix: r.match.join(', ') })} onclick={() => edit(r)} />
            <Button size="s" variant="ghost" icon="trash" label={t('egress.removeNamed', { prefix: r.match.join(', ') })} onclick={() => remove(r)} />
          </div>
        {/snippet}
      </PriorityList>
    </div>

    <div aria-live="polite">
      {#if outOfRange.length}
        <Banner kind="danger">
          {#each outOfRange as o (o.rule.id + o.prefix + o.node)}<div>{t('egress.outOfRangeLine', { priority: o.rule.priority, prefix: o.prefix, node: o.node })}</div>{/each}
        </Banner>
      {:else}
        <p class="ok-t small"><Icon name="check" /> {t('egress.allInRange')}</p>
      {/if}
    </div>
    <p class="muted small">{t('egress.reorderHelp')}</p>
  {/if}
</div>

<RuleDialog bind:open={dialogOpen} rule={editing} {nodes} {groups} onsave={upsert} />

<style>
  .desc { display: block; font-family: var(--font-ui); color: var(--text-muted); font-size: var(--fs-12); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .rowact { display: flex; gap: 2px; }
  .small { font-size: var(--fs-12); display: flex; align-items: center; gap: 6px; }
  kbd { margin-left: 4px; }
</style>
