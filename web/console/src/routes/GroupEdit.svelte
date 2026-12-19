<script lang="ts">
  // 그룹 규칙 편집기(frontend-design.md 4.2): 입력하는 동안 300ms 간격으로 서버(POST /directory/groups/preview)에
  // 검증과 소속 미리보기를 요청한다. /groups/new는 새 규칙 만들기다. 저장은 기준정보 변경(미리보기 → 적용)을 거친다.
  import { Button, ErrorState, ExprEditor, Loading, TextInput, t, type ExprIssueLike } from '@sumunjang/ui-shared';
  import { api } from '../lib/api';
  import type { GroupPreview, GroupRule } from '../lib/api/types';
  import { requestChange } from '../lib/change.svelte';
  import { navigate } from '../lib/router.svelte';

  let { params }: { params: Record<string, string> } = $props();
  const isNew = $derived(params.id === 'new');

  let group = $state.raw<GroupRule | null>(null);
  let err = $state<unknown>(null);
  let id = $state('');
  let desc = $state('');
  let expiresField = $state('');
  let expr = $state('');
  let valid = $state(true);
  let preview = $state.raw<GroupPreview | null>(null);
  let checkedFor = $state<string | null>(null);
  let previewing = $state(false);

  async function load(gid: string) {
    err = null; group = null; preview = null; checkedFor = null;
    if (gid === 'new') {
      group = { id: '', match: '', description: '' };
      id = ''; desc = ''; expiresField = ''; expr = '';
      return;
    }
    try {
      group = await api.get('groups', gid);
      id = group.id; desc = group.description ?? ''; expiresField = group.expires_field ?? ''; expr = group.match;
    } catch (e) { err = e; }
  }
  $effect(() => { load(params.id); });

  $effect(() => {
    const g = group, x = expr, ef = expiresField.trim();
    if (!g) return;
    if (!x.trim()) { preview = null; checkedFor = null; return; }
    let live = true;
    previewing = true;
    const h = setTimeout(async () => {
      try {
        const p = await api.groupPreview({ match: x, expires_field: ef || undefined, id: g.id || undefined });
        if (live) { preview = p; checkedFor = x; }
      } catch { /* 미리보기 실패는 저장 단계(서버 미리보기)에서 다시 드러난다 */ } finally {
        if (live) previewing = false;
      }
    }, 300);
    return () => { live = false; clearTimeout(h); };
  });

  // 서버 조건식 오류를 편집기 밑줄 형식으로
  const serverError = $derived<ExprIssueLike | null>(
    preview?.error && checkedFor === expr ? { code: 'server', pos: preview.error.start, end: preview.error.end, detail: preview.error.message } : null,
  );

  const ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
  const idError = $derived(isNew && id && !ID_RE.test(id) ? t('groups.idRule') : undefined);

  const draft = $derived<GroupRule>({
    id: isNew ? id.trim() : (group?.id ?? ''),
    match: expr.trim(),
    description: desc.trim(),
    expires_field: expiresField.trim() || null,
  });
  const changed = $derived(
    !!group && (isNew || draft.match !== group.match || draft.description !== (group.description ?? '') || (draft.expires_field ?? null) !== (group.expires_field ?? null)),
  );
  const canSave = $derived(changed && valid && !!draft.id && !idError && !!draft.match && !serverError && !previewing);

  async function save() {
    if (!group || !canSave) return;
    const r = await requestChange({
      type: 'directory',
      title: isNew ? t('groups.createTitle', { id: draft.id }) : t('groups.editTitle', { id: draft.id }),
      changes: [{ op: isNew ? 'create' : 'update', kind: 'group', data: draft }],
    });
    if (r) {
      if (isNew) navigate(`/groups/${encodeURIComponent(draft.id)}`, { replace: true });
      else await load(draft.id);
    }
  }

  async function remove() {
    if (!group || isNew) return;
    const r = await requestChange({ type: 'directory', title: t('groups.deleteTitle', { id: group.id }), changes: [{ op: 'delete', kind: 'group', id: group.id }] });
    if (r) navigate('/groups', { replace: true });
  }

  const EXAMPLES = ['dept == "dev" and status == "active"', '"home" in sites', 'role == "admin" or dept == "ops"'];
</script>

<div class="page">
  {#if err}
    <ErrorState title={t('groups.loadFailed')} details={String(err)} onretry={() => load(params.id)} />
  {:else if !group}
    <Loading />
  {:else}
    <div class="page-head">
      <div>
        <p class="crumb"><a href="/groups">{t('nav.groups')}</a> / {isNew ? t('groups.new') : group.id}</p>
        <h1>{isNew ? t('groups.new') : t('groups.editTitle', { id: group.id })}</h1>
      </div>
    </div>

    <section class="card stack">
      <div class="g2">
        {#if isNew}
          <TextInput label={t('groups.col.id')} bind:value={id} mono spellcheck={false} autocomplete="off" hint={t('groups.idHint')} error={idError} required />
        {/if}
        <TextInput label={t('groups.col.desc')} bind:value={desc} />
      </div>
      <ExprEditor label={t('groups.expr')} bind:value={expr} bind:valid attrs={preview?.available_attributes ?? []} {serverError} serverChecked={checkedFor === expr} examples={EXAMPLES} />
      <div class="g2">
        <TextInput label={t('groups.expiresField')} bind:value={expiresField} mono spellcheck={false} autocomplete="off" hint={t('groups.expiresHint')} />
      </div>
    </section>

    <div class="two" aria-busy={previewing}>
      <section class="card stack" aria-labelledby="pv">
        <h2 id="pv">{t('groups.preview')} <span class="mono muted">({t('groups.people', { count: preview?.member_count ?? 0 })})</span></h2>
        {#if !expr.trim()}
          <p class="muted">{t('groups.typeExpr')}</p>
        {:else if preview && !preview.error}
          {#if preview.members.length}
            <div class="chips">
              {#each preview.members as m (m)}<a class="chip" href="/users/{encodeURIComponent(m)}">{m}</a>{/each}
            </div>
            {#if preview.member_count > preview.members.length}<p class="muted">{t('change.more', { count: preview.member_count - preview.members.length })}</p>{/if}
          {:else}
            <p class="muted">{t('groups.noMembers')}</p>
          {/if}
          {#if preview.eval_errors.length}
            <p class="warn-t small">▲ {t('groups.evalErrors', { count: preview.eval_errors.length, subs: preview.eval_errors.slice(0, 5).map((e) => e.sub).join(', ') })}</p>
          {/if}
        {:else if preview?.error}
          <p class="muted">{t('groups.fixFirst')}</p>
        {:else}
          <Loading lines={2} />
        {/if}
      </section>

      <section class="card stack" aria-labelledby="ch">
        <h2 id="ch">{t('groups.thisChange')}</h2>
        {#if preview && !preview.error}
          <p><span class="ok-t" aria-hidden="true">+</span> {t('groups.added')}: {preview.added.length ? preview.added.join(', ') : t('common.none')}</p>
          <p><span class="danger-t" aria-hidden="true">−</span> {t('groups.removed')}: {preview.removed.length ? preview.removed.join(', ') : t('common.none')}</p>
          {#if !isNew}<p class="muted">{t('groups.saved')}: <span class="mono">{group.match}</span></p>{/if}
          <p class="muted small">{t('groups.policyNote')}</p>
        {:else}
          <p class="muted">—</p>
        {/if}
      </section>
    </div>

    <div class="actions">
      {#if !isNew}<Button variant="danger" icon="trash" onclick={remove}>{t('groups.delete')}</Button><span class="grow"></span>{/if}
      <Button onclick={() => navigate('/groups')}>{t('common.cancel')}</Button>
      <Button variant="primary" disabled={!canSave} onclick={save}>{t('common.reviewSave')}</Button>
    </div>
  {/if}
</div>

<style>
  .two { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: var(--sp-4); }
  .two[aria-busy='true'] { opacity: 0.85; }
  .g2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: var(--sp-3); }
  .small { font-size: var(--fs-12); }
  .grow { flex: 1; }
</style>
