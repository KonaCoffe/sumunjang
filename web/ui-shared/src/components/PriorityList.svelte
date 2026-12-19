<script lang="ts" generics="T">
  // 끌어서 순서 바꾸는 목록(frontend-design.md 4.3). 키보드는 손잡이에서 Alt+↑/↓, 또는 위/아래 버튼.
  // 순서가 바뀌면 aria-live로 알린다.
  import type { Snippet } from 'svelte';
  import { t } from '../i18n/index.svelte';
  import Icon from './Icon.svelte';

  let {
    label,
    items = $bindable(),
    key,
    name,
    row,
    header,
    onreorder,
    disabled = false,
  }: {
    label: string;
    items: T[];
    key: (x: T) => string;
    name: (x: T) => string;
    row: Snippet<[T, number]>;
    header?: Snippet;
    onreorder?: (items: T[]) => void;
    disabled?: boolean;
  } = $props();

  let dragFrom = $state<number | null>(null);
  let dragOver = $state<number | null>(null);
  let announce = $state('');
  let root: HTMLElement | undefined = $state();

  function move(from: number, to: number, focusHandle = false) {
    if (to < 0 || to >= items.length || from === to) return;
    const next = items.slice();
    const [x] = next.splice(from, 1);
    next.splice(to, 0, x);
    items = next;
    onreorder?.(next);
    announce = t('priority.moved', { name: name(x), pos: to + 1 });
    if (focusHandle) queueMicrotask(() => root?.querySelectorAll<HTMLElement>('.handle')[to]?.focus());
  }

  function handleKey(e: KeyboardEvent, i: number) {
    if (!e.altKey) return;
    if (e.key === 'ArrowUp') { e.preventDefault(); move(i, i - 1, true); }
    else if (e.key === 'ArrowDown') { e.preventDefault(); move(i, i + 1, true); }
  }
</script>

<div class="plist" bind:this={root} role="table" aria-label={label}>
  {#if header}<div class="ph" role="row">{@render header()}</div>{/if}
  {#each items as it, i (key(it))}
    <!-- 끌어 놓기 대상일 뿐이다. 키보드는 손잡이·위/아래 버튼이 맡는다 -->
    <!-- svelte-ignore a11y_interactive_supports_focus -->
    <div
      class="pi"
      class:over={dragOver === i && dragFrom !== i}
      class:dragging={dragFrom === i}
      role="row"
      ondragover={(e) => { if (dragFrom !== null) { e.preventDefault(); dragOver = i; } }}
      ondrop={(e) => { e.preventDefault(); if (dragFrom !== null) move(dragFrom, i); dragFrom = dragOver = null; }}
    >
      <div class="ctl" role="cell">
        <button
          type="button"
          class="handle"
          draggable={!disabled}
          {disabled}
          aria-label={t('priority.handle', { name: name(it) })}
          title={t('priority.handle', { name: name(it) })}
          onkeydown={(e) => handleKey(e, i)}
          ondragstart={(e) => { dragFrom = i; e.dataTransfer?.setData('text/plain', key(it)); }}
          ondragend={() => (dragFrom = dragOver = null)}
        ><Icon name="drag" /></button>
        <button type="button" class="mv" disabled={disabled || i === 0} aria-label={t('priority.moveUp', { name: name(it) })} onclick={() => move(i, i - 1)}><Icon name="arrow-up" size={14} /></button>
        <button type="button" class="mv" disabled={disabled || i === items.length - 1} aria-label={t('priority.moveDown', { name: name(it) })} onclick={() => move(i, i + 1)}><Icon name="arrow-down" size={14} /></button>
      </div>
      {@render row(it, i)}
    </div>
  {/each}
  <p class="sr-only" aria-live="polite">{announce}</p>
</div>

<style>
  .plist {
    display: grid; grid-template-columns: var(--plist-cols, 96px 1fr);
    border: 1px solid var(--border); border-radius: var(--radius-m); background: var(--surface); overflow-x: auto; font-size: var(--fs-13);
  }
  /* 모든 행이 같은 열 트랙을 쓰도록 subgrid로 묶는다. */
  .ph, .pi { grid-column: 1 / -1; display: grid; grid-template-columns: subgrid; align-items: center; min-height: 40px; }
  .ph { white-space: nowrap; background: var(--surface-2); color: var(--text-muted); font-weight: 600; border-bottom: 1px solid var(--border); }
  .pi { border-bottom: 1px solid var(--border); transition: background var(--dur); }
  .pi:last-of-type { border-bottom: 0; }
  .pi.over { box-shadow: inset 0 2px 0 var(--accent); }
  .pi.dragging { opacity: 0.5; }
  .ctl { display: flex; align-items: center; gap: 2px; padding-left: var(--sp-2); }
  .handle, .mv {
    display: inline-flex; align-items: center; justify-content: center; width: 26px; height: 26px;
    border: 0; background: none; color: var(--text-muted); border-radius: var(--radius-s); cursor: pointer;
  }
  .handle { cursor: grab; }
  .handle:hover, .mv:hover:not(:disabled) { background: var(--surface-2); color: var(--text); }
  .mv:disabled { opacity: 0.3; cursor: default; }
  .ph :global(> *), .pi :global(> [role='cell']) { padding: var(--sp-2) var(--sp-3); min-width: 0; }
  .pi :global(> .ctl) { padding: 0 0 0 var(--sp-2); }
</style>
