<script lang="ts">
  // 전역 검색(`/`): 사용자·기기·IP·그룹. 각 목록 API의 q 검색을 함께 불러 합친다. WAI-ARIA combobox(목록 자동완성).
  import { Icon, t, type IconName } from '@sumunjang/ui-shared';
  import { api } from '../lib/api';
  import { host } from '../lib/format';
  import { navigate } from '../lib/router.svelte';

  type Kind = 'user' | 'device' | 'group';
  interface Hit { kind: Kind; id: string; label: string; sub: string }

  let q = $state('');
  let hits = $state<Hit[]>([]);
  let open = $state(false);
  let active = $state(-1);
  let input: HTMLInputElement | undefined = $state();
  let seq = 0;

  export function focus() {
    input?.focus();
    input?.select();
  }

  const ICON: Record<Kind, IconName> = { user: 'user', device: 'device', group: 'group' };
  const href = (h: Hit): string => `/${h.kind}s/${encodeURIComponent(h.id)}`;

  async function search(s: string): Promise<Hit[]> {
    const lim = { q: s, limit: 8 };
    const [u, d, g] = await Promise.all([
      api.list('users', lim).catch(() => null),
      api.devices(lim).catch(() => null),
      api.list('groups', lim).catch(() => null),
    ]);
    return [
      ...(d?.items ?? []).map((x) => ({ kind: 'device' as const, id: x.device_id, label: x.name, sub: [host(x.addresses[0] ?? ''), x.user_sub].filter(Boolean).join(' · ') })),
      ...(u?.items ?? []).map((x) => ({ kind: 'user' as const, id: x.sub, label: x.sub, sub: [x.display_name, x.email].filter(Boolean).join(' · ') })),
      ...(g?.items ?? []).map((x) => ({ kind: 'group' as const, id: x.id, label: x.id, sub: x.match })),
    ];
  }

  $effect(() => {
    const s = q;
    if (!s.trim()) { hits = []; return; }
    const my = ++seq;
    const h = setTimeout(async () => {
      const r = await search(s.trim());
      if (my === seq) { hits = r; active = r.length ? 0 : -1; open = true; }
    }, 150);
    return () => clearTimeout(h);
  });

  function go(h: Hit) {
    open = false;
    q = '';
    navigate(href(h));
  }

  function onkeydown(e: KeyboardEvent) {
    if (e.key === 'ArrowDown') { e.preventDefault(); open = true; active = Math.min(hits.length - 1, active + 1); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); active = Math.max(0, active - 1); }
    else if (e.key === 'Enter' && open && hits[active]) { e.preventDefault(); go(hits[active]); }
    else if (e.key === 'Escape') { if (open) { open = false; e.stopPropagation(); } else { q = ''; input?.blur(); } }
  }
</script>

<div class="gs">
  <label for="gsearch" class="sr-only">{t('search.label')}</label>
  <span class="ic" aria-hidden="true"><Icon name="search" /></span>
  <input
    bind:this={input}
    id="gsearch"
    type="search"
    role="combobox"
    autocomplete="off"
    spellcheck="false"
    placeholder={t('search.placeholder')}
    aria-expanded={open && hits.length > 0}
    aria-controls="gsearch-list"
    aria-autocomplete="list"
    aria-activedescendant={open && active >= 0 ? `gs-${active}` : undefined}
    bind:value={q}
    {onkeydown}
    onfocus={() => (open = hits.length > 0)}
    onblur={() => setTimeout(() => (open = false), 120)}
  />
  <kbd class="k" aria-hidden="true">/</kbd>
  {#if open && hits.length}
    <ul id="gsearch-list" role="listbox" aria-label={t('search.results')}>
      {#each hits as h, i (h.kind + h.id)}
        <li id="gs-{i}" role="option" aria-selected={i === active} onmousedown={(e) => { e.preventDefault(); go(h); }} onmouseenter={() => (active = i)}>
          <Icon name={ICON[h.kind]} />
          <span class="lbl">{h.label}</span>
          <span class="sub">{h.sub}</span>
          <span class="kind">{t(`search.kind.${h.kind}`)}</span>
        </li>
      {/each}
    </ul>
  {:else if open && q.trim()}
    <div class="none" role="status">{t('search.none')}</div>
  {/if}
</div>

<style>
  .gs { position: relative; flex: 1 1 280px; max-width: 440px; }
  .ic { position: absolute; left: 10px; top: 50%; transform: translateY(-50%); color: var(--text-muted); display: inline-flex; }
  input {
    width: 100%; height: 34px; padding: 0 32px 0 32px; border: 1px solid var(--control-border); border-radius: 6px;
    background: var(--bg); color: var(--text); font-size: var(--fs-14);
  }
  input::-webkit-search-cancel-button { display: none; }
  .k { position: absolute; right: 8px; top: 50%; transform: translateY(-50%); }
  ul, .none {
    position: absolute; left: 0; right: 0; top: calc(100% + 4px); z-index: 40; margin: 0; padding: 4px;
    list-style: none; background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius-m); box-shadow: var(--shadow-1);
    max-height: 60vh; overflow: auto;
  }
  .none { padding: var(--sp-3); color: var(--text-muted); font-size: var(--fs-13); }
  li { display: flex; align-items: center; gap: var(--sp-2); padding: 6px var(--sp-2); border-radius: var(--radius-s); cursor: pointer; font-size: var(--fs-13); }
  li[aria-selected='true'] { background: var(--accent-soft); }
  li :global(svg) { color: var(--text-muted); }
  .lbl { font-weight: 600; white-space: nowrap; }
  .sub { color: var(--text-muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; flex: 1; font-family: var(--font-mono); font-size: var(--fs-12); }
  .kind { color: var(--text-muted); font-size: var(--fs-12); white-space: nowrap; }
</style>
