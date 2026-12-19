<script lang="ts">
  // 트리(WAI-ARIA tree 패턴). ↑↓ 이동, → 펼치기/첫 자식, ← 접기/부모, Enter 선택, Home/End.
  // onmove를 주면 끌어다 놓아 순서를 바꾸고 폴더로 옮길 수 있다. Tauri 창은 HTML5 드래그를 파일 끌어다 놓기가
  // 가로채므로(Windows) 포인터 이벤트로 직접 한다. 폴더는 children이 있는(빈 배열 포함) 노드다.
  import type { Snippet } from 'svelte';
  import { SvelteSet } from 'svelte/reactivity';
  import { flatten, type TreeNode } from '../lib/tree';
  import Icon from './Icon.svelte';

  let {
    label,
    nodes = $bindable(),
    selected = $bindable(null),
    onselect,
    loadChildren,
    item,
    onmove,
  }: {
    label: string;
    nodes: TreeNode[];
    selected?: string | null;
    onselect?: (n: TreeNode) => void;
    loadChildren?: (n: TreeNode) => Promise<TreeNode[]>;
    item?: Snippet<[TreeNode]>;
    /** 노드 id를 부모 parentId(맨 위면 null) 아래 index 자리로 옮긴다. index는 원래 자리에서 빠진 뒤 기준이고, null이면 맨 끝. */
    onmove?: (id: string, parentId: string | null, index: number | null) => void;
  } = $props();

  const uid = $props.id();
  const expanded = new SvelteSet<string>();
  const loading = new SvelteSet<string>();
  let focusId = $state<string | null>(null);
  const flat = $derived(flatten(nodes, expanded));
  const current = $derived(flat.find((f) => f.node.id === focusId) ?? flat[0]);
  let root: HTMLUListElement | undefined = $state();

  const hasKids = (n: TreeNode) => !!n.lazy || (n.children?.length ?? 0) > 0;

  async function expand(n: TreeNode) {
    if (n.lazy && loadChildren && !loading.has(n.id)) {
      loading.add(n.id);
      try {
        n.children = await loadChildren(n);
        n.lazy = false;
        nodes = [...nodes];
      } finally {
        loading.delete(n.id);
      }
    }
    expanded.add(n.id);
  }

  // ---- 끌어다 놓기 ----
  type DropPos = 'before' | 'after' | 'into';
  /** 목록 밖(위·아래 빈 곳)에 놓으면 맨 위 단계의 맨 앞·맨 끝으로 뺀다. */
  type RootDrop = 'root-start' | 'root-end';
  let rootDrop = $state<RootDrop | null>(null);
  let drag = $state<{ id: string; x: number; y: number; started: boolean } | null>(null);
  let drop = $state<{ id: string; pos: DropPos } | null>(null);
  let justDragged = false;
  const isFolder = (n: TreeNode) => n.children !== undefined;
  const contains = (n: TreeNode, id: string): boolean => n.id === id || (n.children ?? []).some((c) => contains(c, id));

  function startDrag(e: PointerEvent, n: TreeNode) {
    if (!onmove || e.button !== 0) return;
    drag = { id: n.id, x: e.clientX, y: e.clientY, started: false };
    window.addEventListener('pointermove', moveDrag);
    window.addEventListener('pointerup', endDrag, { once: true });
    window.addEventListener('pointercancel', endDrag, { once: true });
  }

  function moveDrag(e: PointerEvent) {
    if (!drag) return;
    if (!drag.started) {
      if (Math.hypot(e.clientX - drag.x, e.clientY - drag.y) < 5) return;
      drag.started = true;
    }
    const el = document.elementFromPoint(e.clientX, e.clientY)?.closest<HTMLElement>('li[data-id]');
    const target = el && root?.contains(el) ? flat.find((f) => f.node.id === el.dataset.id) : undefined;
    const source = flat.find((f) => f.node.id === drag!.id);
    rootDrop = null;
    if (!el && root) {
      // 목록 바로 위(제목 쪽)나 아래 빈 곳: 폴더 밖 맨 위 단계로 뺀다.
      const r = root.getBoundingClientRect();
      if (e.clientX >= r.left && e.clientX <= r.right) {
        if (e.clientY > r.bottom - 4) rootDrop = 'root-end';
        else if (e.clientY < r.top + 4 && e.clientY > r.top - 48) rootDrop = 'root-start';
      }
      drop = null;
      return;
    }
    // 자기 자신이나 자기 아래로는 놓을 수 없다.
    if (!el || !target || !source || contains(source.node, target.node.id)) {
      drop = null;
      return;
    }
    const r = el.getBoundingClientRect();
    const y = (e.clientY - r.top) / r.height;
    const pos: DropPos = isFolder(target.node) ? (y < 0.25 ? 'before' : y > 0.75 ? 'after' : 'into') : y < 0.5 ? 'before' : 'after';
    drop = { id: target.node.id, pos };
  }

  function endDrag() {
    window.removeEventListener('pointermove', moveDrag);
    window.removeEventListener('pointerup', endDrag);
    window.removeEventListener('pointercancel', endDrag);
    if (drag?.started) {
      // 놓은 뒤 따라오는 click이 선택·펼치기를 하지 않게 한다.
      justDragged = true;
      setTimeout(() => (justDragged = false), 0);
      if (drop) commitDrop(drag.id, drop);
      else if (rootDrop) commitRoot(drag.id, rootDrop);
    }
    drag = null;
    drop = null;
    rootDrop = null;
  }

  function commitRoot(id: string, where: RootDrop) {
    const source = flat.find((f) => f.node.id === id);
    if (!source || !onmove) return;
    const last = nodes.length - (source.parent === null ? 1 : 0);
    const index = where === 'root-start' ? 0 : last;
    if (source.parent === null && source.index === index) return;
    onmove(id, null, index);
  }

  function commitDrop(id: string, d: { id: string; pos: DropPos }) {
    const source = flat.find((f) => f.node.id === id);
    const target = flat.find((f) => f.node.id === d.id);
    if (!source || !target || !onmove) return;
    if (d.pos === 'into') {
      onmove(id, target.node.id, null);
      expanded.add(target.node.id);
      return;
    }
    let index = target.index + (d.pos === 'after' ? 1 : 0);
    if (source.parent === target.parent && source.index < index) index -= 1;
    if (source.parent === target.parent && source.index === index) return;
    onmove(id, target.parent, index);
  }

  function focus(id: string) {
    focusId = id;
    queueMicrotask(() => root?.querySelector<HTMLElement>(`[data-id="${CSS.escape(id)}"]`)?.focus());
  }

  function choose(n: TreeNode) {
    selected = n.id;
    onselect?.(n);
  }

  function onkeydown(e: KeyboardEvent) {
    if (!current) return;
    const i = flat.indexOf(current);
    const n = current.node;
    switch (e.key) {
      case 'ArrowDown': if (flat[i + 1]) focus(flat[i + 1].node.id); break;
      case 'ArrowUp': if (flat[i - 1]) focus(flat[i - 1].node.id); break;
      case 'Home': focus(flat[0].node.id); break;
      case 'End': focus(flat[flat.length - 1].node.id); break;
      case 'ArrowRight':
        if (hasKids(n) && !expanded.has(n.id)) expand(n);
        else if (expanded.has(n.id) && flat[i + 1]?.parent === n.id) focus(flat[i + 1].node.id);
        break;
      case 'ArrowLeft':
        if (expanded.has(n.id)) expanded.delete(n.id);
        else if (current.parent) focus(current.parent);
        break;
      case 'Enter': case ' ': choose(n); break;
      default: return;
    }
    e.preventDefault();
  }
</script>

<ul class="tree" class:movable={!!onmove} class:moving={drag?.started} class:drop-root-start={rootDrop === 'root-start'} class:drop-root-end={rootDrop === 'root-end'} role="tree" aria-label={label} bind:this={root} {onkeydown}>
  {#each flat as f (f.node.id)}
    {@const n = f.node}
    <!-- 키 입력은 tree(ul)의 onkeydown이 맡는다 -->
    <!-- svelte-ignore a11y_click_events_have_key_events -->
    <li
      role="treeitem"
      data-id={n.id}
      id="tr-{uid}-{n.id}"
      aria-level={f.depth + 1}
      aria-setsize={f.setSize}
      aria-posinset={f.index + 1}
      aria-expanded={hasKids(n) ? expanded.has(n.id) : undefined}
      aria-selected={selected === n.id}
      aria-busy={loading.has(n.id) || undefined}
      tabindex={current?.node.id === n.id ? 0 : -1}
      style:padding-left="{8 + f.depth * 16}px"
      class:dragging={drag?.started && drag.id === n.id}
      class:drop-before={drop?.id === n.id && drop.pos === 'before'}
      class:drop-after={drop?.id === n.id && drop.pos === 'after'}
      class:drop-into={drop?.id === n.id && drop.pos === 'into'}
      onpointerdown={(e) => startDrag(e, n)}
      onclick={() => { if (justDragged) return; focusId = n.id; choose(n); if (hasKids(n)) { if (expanded.has(n.id)) expanded.delete(n.id); else expand(n); } }}
    >
      <span class="tw" aria-hidden="true">
        {#if hasKids(n)}<span class="chev" class:open={expanded.has(n.id)}><Icon name="chevron-right" size={12} /></span>{/if}
      </span>
      {#if item}{@render item(n)}{:else}<span class="lbl">{n.label}</span>{#if n.meta}<span class="meta">{n.meta}</span>{/if}{/if}
    </li>
  {/each}
</ul>

<style>
  .tree { list-style: none; margin: 0; padding: var(--sp-1) 0; font-size: var(--fs-13); }
  li {
    display: flex; align-items: center; gap: 4px; height: var(--row-h); padding-right: var(--sp-2);
    border-radius: var(--radius-s); cursor: default; white-space: nowrap;
  }
  li:hover { background: var(--surface-2); }
  li[aria-selected='true'] { background: var(--accent-soft); color: var(--text); font-weight: 600; }
  li:focus-visible { outline: 2px solid var(--accent); outline-offset: -2px; }
  .tree.movable li { user-select: none; -webkit-user-select: none; }
  .tree.moving, .tree.moving li { cursor: grabbing; }
  li.dragging { opacity: 0.45; }
  .tree.drop-root-start { box-shadow: inset 0 2px 0 var(--accent); }
  .tree.drop-root-end { box-shadow: inset 0 -2px 0 var(--accent); }
  li.drop-before { box-shadow: inset 0 2px 0 var(--accent); }
  li.drop-after { box-shadow: inset 0 -2px 0 var(--accent); }
  li.drop-into { background: var(--accent-soft); outline: 1px dashed var(--accent); outline-offset: -1px; }
  .tw { width: 14px; display: inline-flex; color: var(--text-muted); }
  .chev { display: inline-flex; transition: transform var(--dur); }
  .chev.open { transform: rotate(90deg); }
  .lbl { overflow: hidden; text-overflow: ellipsis; }
  .meta { margin-left: auto; padding-left: var(--sp-2); color: var(--text-muted); font-size: var(--fs-12); }
</style>
