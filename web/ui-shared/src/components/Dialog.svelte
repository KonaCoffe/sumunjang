<script lang="ts">
  // 대화상자: 네이티브 <dialog>.showModal()로 포커스 가두기·Esc·배경 비활성을 브라우저에 맡긴다.
  import type { Snippet } from 'svelte';
  import { t } from '../i18n/index.svelte';
  import Icon from './Icon.svelte';

  let {
    open = $bindable(false),
    title,
    description,
    size = 'm',
    onclose,
    children,
    footer,
  }: {
    open?: boolean;
    title: string;
    description?: string;
    size?: 's' | 'm' | 'l';
    onclose?: () => void;
    children: Snippet;
    footer?: Snippet;
  } = $props();

  const uid = $props.id();
  let el: HTMLDialogElement | undefined = $state();
  let opener: Element | null = null;

  $effect(() => {
    if (!el) return;
    if (open && !el.open) {
      opener = document.activeElement;
      if (typeof el.showModal === 'function') el.showModal();
      else el.setAttribute('open', '');
      // 본문의 첫 입력 요소로 포커스를 옮긴다(없으면 브라우저 기본: 첫 포커스 가능 요소).
      queueMicrotask(() => el?.querySelector<HTMLElement>('.content :is(input, select, textarea):not([disabled])')?.focus());
    } else if (!open && el.open) {
      if (typeof el.close === 'function') el.close();
      else el.removeAttribute('open');
    }
  });

  function handleClose() {
    open = false;
    onclose?.();
    // 연 버튼으로 포커스를 돌려준다.
    if (opener instanceof HTMLElement) opener.focus();
  }
</script>

<dialog
  bind:this={el}
  class="dlg {size}"
  aria-labelledby="dlg-{uid}-t"
  aria-describedby={description ? `dlg-${uid}-d` : undefined}
  onclose={handleClose}
  oncancel={(e) => { e.preventDefault(); handleClose(); }}
>
  {#if open}
    <header>
      <h2 id="dlg-{uid}-t">{title}</h2>
      <button type="button" class="x" aria-label={t('common.close')} onclick={handleClose}><Icon name="close" /></button>
    </header>
    {#if description}<p id="dlg-{uid}-d" class="desc">{description}</p>{/if}
    <div class="content">{@render children()}</div>
    {#if footer}<footer>{@render footer()}</footer>{/if}
  {/if}
</dialog>

<style>
  .dlg {
    width: min(560px, calc(100vw - 32px)); max-height: calc(100vh - 64px); padding: 0;
    border: 1px solid var(--border); border-radius: var(--radius-m);
    background: var(--surface); color: var(--text); box-shadow: var(--shadow-2);
  }
  .dlg.s { width: min(420px, calc(100vw - 32px)); }
  .dlg.l { width: min(800px, calc(100vw - 32px)); }
  .dlg::backdrop { background: rgb(10 12 16 / 0.45); }
  .dlg[open] { display: flex; flex-direction: column; }
  header { display: flex; align-items: center; gap: var(--sp-2); padding: var(--sp-4) var(--sp-4) var(--sp-2) var(--sp-6); }
  header h2 { flex: 1; font-size: var(--fs-16); }
  .x { display: inline-flex; padding: 6px; border: 0; border-radius: var(--radius-s); background: none; cursor: pointer; color: var(--text-muted); }
  .x:hover { background: var(--surface-2); color: var(--text); }
  .desc { padding: 0 var(--sp-6); color: var(--text-muted); }
  .content { padding: var(--sp-3) var(--sp-6) var(--sp-4); overflow: auto; }
  footer { display: flex; justify-content: flex-end; flex-wrap: wrap; gap: var(--sp-2); padding: var(--sp-3) var(--sp-6) var(--sp-4); border-top: 1px solid var(--border); }
</style>
