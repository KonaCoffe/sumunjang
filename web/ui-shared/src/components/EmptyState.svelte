<script lang="ts">
  import type { Snippet } from 'svelte';
  import Icon from './Icon.svelte';
  import type { IconName } from '../lib/icons';

  let { icon = 'info', title, children, action }: { icon?: IconName; title: string; children?: Snippet; action?: Snippet } = $props();
</script>

<div class="empty">
  <span class="ic"><Icon name={icon} size={28} /></span>
  <p class="title">{title}</p>
  {#if children}<p class="desc">{@render children()}</p>{/if}
  {#if action}<div class="act">{@render action()}</div>{/if}
</div>

<style>
  .empty { display: flex; flex-direction: column; align-items: center; text-align: center; gap: var(--sp-2); padding: var(--sp-8) var(--sp-4); }
  .ic { color: var(--text-muted); }
  .title { font-weight: 600; font-size: var(--fs-16); }
  .desc { color: var(--text-muted); max-width: 48ch; }
  .act { margin-top: var(--sp-2); }
</style>
