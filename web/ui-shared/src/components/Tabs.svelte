<script lang="ts">
  // 탭(WAI-ARIA tabs, 자동 활성화). ←→ Home End 로 이동.
  import type { Snippet } from 'svelte';

  type Tab = { id: string; label: string; count?: number };
  let {
    label,
    tabs,
    selected = $bindable(),
    onchange,
    children,
  }: { label: string; tabs: Tab[]; selected: string; onchange?: (id: string) => void; children?: Snippet<[string]> } = $props();

  const uid = $props.id();
  let list: HTMLDivElement | undefined = $state();

  function pick(id: string, focus = false) {
    selected = id;
    onchange?.(id);
    if (focus) queueMicrotask(() => list?.querySelector<HTMLElement>(`#tab-${uid}-${id}`)?.focus());
  }

  function onkeydown(e: KeyboardEvent) {
    const i = tabs.findIndex((t) => t.id === selected);
    let j = i;
    if (e.key === 'ArrowRight') j = (i + 1) % tabs.length;
    else if (e.key === 'ArrowLeft') j = (i - 1 + tabs.length) % tabs.length;
    else if (e.key === 'Home') j = 0;
    else if (e.key === 'End') j = tabs.length - 1;
    else return;
    e.preventDefault();
    pick(tabs[j].id, true);
  }
</script>

<div class="tabs">
  <div class="list" role="tablist" aria-label={label} bind:this={list} tabindex="-1" {onkeydown}>
    {#each tabs as tab (tab.id)}
      <button
        type="button"
        role="tab"
        id="tab-{uid}-{tab.id}"
        aria-selected={selected === tab.id}
        aria-controls="panel-{uid}"
        tabindex={selected === tab.id ? 0 : -1}
        onclick={() => pick(tab.id)}
      >{tab.label}{#if tab.count !== undefined}<span class="count num">{tab.count}</span>{/if}</button>
    {/each}
  </div>
  {#if children}
    <div class="tabpanel" role="tabpanel" id="panel-{uid}" aria-labelledby="tab-{uid}-{selected}" tabindex="-1">
      {@render children(selected)}
    </div>
  {/if}
</div>

<style>
  .list { display: flex; gap: var(--sp-1); border-bottom: 1px solid var(--border); overflow-x: auto; }
  .list:focus { outline: none; }
  button {
    background: none; border: 0; border-bottom: 2px solid transparent; margin-bottom: -1px;
    padding: var(--sp-2) var(--sp-3); font-size: var(--fs-14); color: var(--text-muted); cursor: pointer; white-space: nowrap;
  }
  button:hover { color: var(--text); }
  button[aria-selected='true'] { color: var(--accent-text); border-bottom-color: var(--accent); font-weight: 600; }
  button:focus-visible { outline-offset: -2px; }
  .count { margin-left: 6px; font-size: var(--fs-12); color: var(--text-muted); }
  .tabpanel { padding-top: var(--sp-4); }
  .tabpanel:focus { outline: none; }
</style>
