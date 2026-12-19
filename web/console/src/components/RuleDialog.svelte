<script lang="ts">
  // 출구 규칙 추가·편집. 저장하면 초안에만 들어가고, 실제 적용은 "차이 보기 후 저장"에서 한다.
  import { Button, CidrInput, Dialog, Select, TextInput, parseCidr, t } from '@sumunjang/ui-shared';
  import type { EgressNode, EgressRule, GroupRule, OnFailure, Selector } from '../lib/api/types';
  import { allowedFor } from '../lib/egress';
  import { selectorLabel } from '../lib/format';

  let {
    open = $bindable(false),
    rule,
    nodes,
    groups,
    onsave,
  }: { open?: boolean; rule: EgressRule | null; nodes: EgressNode[]; groups: GroupRule[]; onsave: (r: EgressRule) => void } = $props();

  let prefix = $state('');
  let via1 = $state('');
  let via2 = $state('');
  let target = $state('all');
  let onFailure = $state<OnFailure>('block');
  let desc = $state('');
  let validPrefix = $state(false);

  // 화면에서 고를 수 있는 대상은 "모두"와 그룹 하나다. 그 밖의 조합(태그·여러 그룹 등)은 그대로 둔다.
  const encode = (a: Selector[]): string =>
    a.length === 1 && a[0].kind === 'all' ? 'all' : a.length === 1 && a[0].kind === 'group' ? `group:${a[0].id}` : 'keep';

  $effect(() => {
    if (!open) return;
    prefix = rule?.match[0] ?? '';
    via1 = rule?.via[0] ?? nodes[0]?.id ?? '';
    via2 = rule?.via[1] ?? '';
    target = rule ? encode(rule.apply_to) : 'all';
    onFailure = rule?.on_failure ?? 'block';
    desc = rule?.description ?? '';
  });

  const via = $derived([via1, via2].filter((v, i, a) => v && a.indexOf(v) === i));
  const validate = (p: string) => {
    const bad = allowedFor(p, via, nodes);
    if (!bad) return null;
    const n = nodes.find((x) => x.id === bad);
    return t('egress.outOfRange', { node: bad, allowed: n?.allowed_prefixes.join(', ') ?? '' });
  };
  const ok = $derived(validPrefix && via.length > 0);

  function applyTo(): Selector[] {
    if (target === 'keep' && rule) return rule.apply_to;
    if (target.startsWith('group:')) return [{ kind: 'group', id: target.slice(6) }];
    return [{ kind: 'all' }];
  }

  function save() {
    if (!ok) return;
    const p = parseCidr(prefix);
    if (!p.ok) return;
    onsave({
      id: rule?.id ?? '',
      priority: rule?.priority ?? 0,
      match: [p.value.normalized, ...(rule?.match.slice(1) ?? [])],
      via,
      apply_to: applyTo(),
      on_failure: onFailure,
      enabled: rule?.enabled ?? true,
      description: desc.trim(),
    });
    open = false;
  }

  const nodeOpts = $derived(nodes.map((n) => ({ value: n.id, label: `${n.id} (${n.allowed_prefixes.join(', ')})` })));
  const targetOpts = $derived([
    ...(rule && encode(rule.apply_to) === 'keep' ? [{ value: 'keep', label: rule.apply_to.map((s) => selectorLabel(s)).join(', ') }] : []),
    { value: 'all', label: t('sel.all') },
    ...groups.map((g) => ({ value: `group:${g.id}`, label: t('sel.group', { id: g.id }) })),
  ]);
</script>

<Dialog bind:open title={rule ? t('egress.editRule') : t('egress.addRule')} description={t('egress.ruleHint')}>
  <form class="stack" id="rule-form" onsubmit={(e) => { e.preventDefault(); save(); }}>
    <CidrInput label={t('egress.col.dest')} bind:value={prefix} bind:valid={validPrefix} {validate} placeholder="203.0.113.0/24" />
    {#if rule && rule.match.length > 1}<p class="muted small">{t('egress.morePrefixes', { list: rule.match.slice(1).join(', ') })}</p>{/if}
    <div class="g2">
      <Select label={t('egress.via1')} bind:value={via1} options={nodeOpts} />
      <Select label={t('egress.via2')} bind:value={via2} options={[{ value: '', label: t('common.none') }, ...nodeOpts.filter((o) => o.value !== via1)]} />
    </div>
    <div class="g2">
      <Select label={t('egress.col.target')} bind:value={target} options={targetOpts} />
      <Select label={t('egress.col.onFailure')} bind:value={onFailure} options={[{ value: 'block', label: t('onFailure.block') + ' ' + t('egress.default') }, { value: 'next', label: t('onFailure.next') }, { value: 'direct', label: t('onFailure.direct') }]} />
    </div>
    {#if onFailure === 'direct'}<p class="warn-t small">▲ {t('egress.directWarn')}</p>{/if}
    <TextInput label={t('egress.desc')} bind:value={desc} />
  </form>
  {#snippet footer()}
    <Button onclick={() => (open = false)}>{t('common.cancel')}</Button>
    <Button variant="primary" type="submit" form="rule-form" disabled={!ok}>{rule ? t('egress.updateDraft') : t('egress.addDraft')}</Button>
  {/snippet}
</Dialog>

<style>
  .g2 { display: grid; grid-template-columns: 1fr 1fr; gap: var(--sp-3); }
  .small { font-size: var(--fs-12); }
  @media (max-width: 560px) { .g2 { grid-template-columns: 1fr; } }
</style>
