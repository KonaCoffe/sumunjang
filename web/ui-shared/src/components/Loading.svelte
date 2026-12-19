<script lang="ts">
  // 자리 표시 줄. 300ms 안에 끝나는 로딩은 아예 보이지 않는다(frontend-design.md 4.10).
  import { t } from '../i18n/index.svelte';

  let { lines = 4, delay = 300 }: { lines?: number; delay?: number } = $props();
  let show = $state(false);
  $effect(() => {
    const h = setTimeout(() => (show = true), delay);
    return () => clearTimeout(h);
  });
</script>

<div class="sk" aria-busy="true" aria-label={t('common.loading')}>
  {#if show}
    {#each Array(lines) as _, i (i)}<div class="line" style:width="{90 - (i % 3) * 18}%"></div>{/each}
  {/if}
</div>

<style>
  .sk { display: flex; flex-direction: column; gap: var(--sp-3); padding: var(--sp-4) 0; min-height: 40px; }
  .line { height: 14px; border-radius: var(--radius-s); background: var(--surface-2); animation: pulse 1.2s ease-in-out infinite; }
  @keyframes pulse { 50% { opacity: 0.5; } }
</style>
