<script lang="ts" generics="T">
  // 가상 스크롤 표(frontend-design.md 5장 DataTable). 1만 행도 보이는 행만 그린다.
  // 키보드: ↑↓ PageUp/PageDown Home/End 로 이동, Enter로 열기. 포커스는 grid 하나에 두고
  // aria-activedescendant로 현재 행을 알린다(행이 가상화돼 사라져도 포커스를 잃지 않게).
  import type { Snippet } from 'svelte';
  import { cellValue, filterRows, sortRows, windowRange, type Column, type SortState } from '../lib/table';
  import { t } from '../i18n/index.svelte';
  import Icon from './Icon.svelte';

  type Props = {
    label: string;
    columns: Column<T>[];
    rows: T[];
    rowKey: (row: T) => string;
    cell?: Snippet<[T, Column<T>]>;
    filter?: string;
    sort?: SortState | null;
    selected?: string | null;
    height?: number;
    rowHeight?: number;
    onactivate?: (row: T) => void;
    /** 걸러진 행 수(밖에서 "N대" 표시용). */
    count?: number;
    empty?: Snippet;
  };
  let {
    label, columns, rows, rowKey, cell, filter = '', sort = $bindable(null), selected = $bindable(null),
    height = 480, rowHeight = 36, onactivate, count = $bindable(0), empty,
  }: Props = $props();

  const uid = $props.id();
  let scroller: HTMLDivElement | undefined = $state();
  let scrollTop = $state(0);
  let active = $state(0);

  const view = $derived(sortRows(filterRows(rows, columns, filter), columns, sort));
  const tracks = $derived(columns.map((c) => c.width ?? 'minmax(0,1fr)').join(' '));
  const headerH = $derived(rowHeight);
  const bodyH = $derived(Math.max(0, height - headerH));
  const range = $derived(windowRange(view.length, scrollTop, bodyH, rowHeight));
  const visible = $derived(view.slice(range[0], range[1]));

  $effect(() => { count = view.length; });
  $effect(() => { if (active >= view.length) active = Math.max(0, view.length - 1); });

  function toggleSort(key: string) {
    if (!sort || sort.key !== key) sort = { key, dir: 'asc' };
    else if (sort.dir === 'asc') sort = { key, dir: 'desc' };
    else sort = null;
  }

  function ensureVisible(i: number) {
    if (!scroller) return;
    const top = i * rowHeight;
    if (top < scroller.scrollTop) scroller.scrollTop = top;
    else if (top + rowHeight > scroller.scrollTop + bodyH) scroller.scrollTop = top + rowHeight - bodyH;
  }

  function move(to: number) {
    if (!view.length) return;
    active = Math.min(view.length - 1, Math.max(0, to));
    ensureVisible(active);
  }

  function onkeydown(e: KeyboardEvent) {
    if (e.target !== scroller) return;
    const page = Math.max(1, Math.floor(bodyH / rowHeight) - 1);
    switch (e.key) {
      case 'ArrowDown': move(active + 1); break;
      case 'ArrowUp': move(active - 1); break;
      case 'PageDown': move(active + page); break;
      case 'PageUp': move(active - page); break;
      case 'Home': move(0); break;
      case 'End': move(view.length - 1); break;
      case 'Enter':
      case ' ': {
        const r = view[active];
        if (r) { selected = rowKey(r); onactivate?.(r); }
        break;
      }
      default: return;
    }
    e.preventDefault();
  }

  function rowClick(i: number, r: T) {
    active = i;
    selected = rowKey(r);
    onactivate?.(r);
  }

  const rowId = (i: number) => `dt-${uid}-r${i}`;
</script>

<div
  bind:this={scroller}
  class="grid"
  role="grid"
  tabindex="0"
  aria-label={label}
  aria-rowcount={view.length + 1}
  aria-colcount={columns.length}
  aria-activedescendant={view.length ? rowId(active) : undefined}
  style:height="{height}px"
  style:--tracks={tracks}
  style:--rh="{rowHeight}px"
  onscroll={() => (scrollTop = scroller!.scrollTop)}
  {onkeydown}
>
  <div class="head" role="row" aria-rowindex="1">
    {#each columns as c (c.key)}
      <div
        class="th"
        class:end={c.align === 'end'}
        role="columnheader"
        aria-sort={sort?.key === c.key ? (sort.dir === 'asc' ? 'ascending' : 'descending') : c.sortable ? 'none' : undefined}
      >
        {#if c.sortable}
          <button type="button" class="sortbtn" onclick={() => toggleSort(c.key)}>
            {c.label}
            <span class="sorti" class:on={sort?.key === c.key} aria-hidden="true">
              {#if sort?.key === c.key}<Icon name={sort.dir === 'asc' ? 'arrow-up' : 'arrow-down'} size={12} />{:else}<Icon name="sort" size={12} />{/if}
            </span>
          </button>
        {:else}
          {c.label}
        {/if}
      </div>
    {/each}
  </div>

  {#if view.length === 0}
    <div class="empty" role="row"><div role="gridcell">{#if empty}{@render empty()}{:else}{t('table.empty')}{/if}</div></div>
  {:else}
    <div class="body" style:height="{view.length * rowHeight}px">
      {#each visible as r, j (rowKey(r))}
        {@const i = range[0] + j}
        <!-- 행 클릭은 마우스 편의. 키보드는 grid의 onkeydown이 같은 동작을 한다. -->
        <!-- svelte-ignore a11y_click_events_have_key_events -->
        <div
          id={rowId(i)}
          class="tr"
          class:active={i === active}
          class:sel={selected === rowKey(r)}
          role="row"
          tabindex="-1"
          aria-rowindex={i + 2}
          aria-selected={selected === rowKey(r)}
          style:transform="translateY({i * rowHeight}px)"
          onclick={() => rowClick(i, r)}
        >
          {#each columns as c (c.key)}
            <div class="td" class:end={c.align === 'end'} class:mono={c.mono} role="gridcell">
              {#if cell}{@render cell(r, c)}{:else}{cellValue(r, c) ?? '—'}{/if}
            </div>
          {/each}
        </div>
      {/each}
    </div>
  {/if}
</div>

<style>
  .grid {
    position: relative; overflow: auto; contain: strict;
    border: 1px solid var(--border); border-radius: var(--radius-m); background: var(--surface);
    font-size: var(--fs-13); line-height: var(--lh-table); font-variant-numeric: tabular-nums;
  }
  .grid:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }
  .head, .tr { display: grid; grid-template-columns: var(--tracks); min-width: 100%; height: var(--rh); }
  .head {
    position: sticky; top: 0; z-index: 1; background: var(--surface-2);
    border-bottom: 1px solid var(--border); color: var(--text-muted); font-weight: 600;
  }
  .th, .td { display: flex; align-items: center; padding: 0 var(--sp-3); min-width: 0; overflow: hidden; white-space: nowrap; text-overflow: ellipsis; }
  .end { justify-content: flex-end; text-align: right; }
  .sortbtn { all: unset; display: inline-flex; align-items: center; gap: 4px; cursor: pointer; color: inherit; font-weight: inherit; }
  .sortbtn:hover { color: var(--text); }
  .sortbtn:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; border-radius: 2px; }
  .sorti { opacity: 0.45; display: inline-flex; }
  .sorti.on { opacity: 1; color: var(--accent); }
  .body { position: relative; }
  .tr {
    position: absolute; left: 0; right: 0; top: 0; cursor: default;
    border-bottom: 1px solid var(--border); will-change: transform;
  }
  .tr:hover { background: var(--surface-2); }
  .tr.sel { background: var(--accent-soft); }
  .grid:focus-visible .tr.active { outline: 2px solid var(--accent); outline-offset: -2px; }
  .td > :global(*) { min-width: 0; overflow: hidden; text-overflow: ellipsis; }
  .empty { padding: var(--sp-8) var(--sp-4); text-align: center; color: var(--text-muted); }
</style>
