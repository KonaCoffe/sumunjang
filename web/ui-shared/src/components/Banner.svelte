<script lang="ts">
  import type { Snippet } from 'svelte';
  import Icon from './Icon.svelte';
  import { t } from '../i18n/index.svelte';

  /** `onclose`를 주면 오른쪽에 닫기(X) 단추가 생긴다. */
  let { kind = 'warn', children, onclose }: { kind?: 'info' | 'warn' | 'danger' | 'ok'; children: Snippet; onclose?: () => void } = $props();
</script>

<div class="banner {kind}" role={kind === 'danger' ? 'alert' : 'status'}>
  <Icon name={kind === 'ok' ? 'check' : kind === 'info' ? 'info' : 'alert'} />
  <div class="body">{@render children()}</div>
  {#if onclose}
    <button type="button" class="x" aria-label={t('common.close')} title={t('common.close')} onclick={onclose}><Icon name="close" /></button>
  {/if}
</div>

<style>
  .banner { display: flex; gap: var(--sp-2); align-items: flex-start; padding: var(--sp-2) var(--sp-3); border-radius: var(--radius-s); font-size: var(--fs-13); border: 1px solid; }
  .banner :global(svg) { margin-top: 3px; }
  .body { flex: 1; min-width: 0; }
  .x { flex: none; display: grid; place-items: center; width: 22px; height: 22px; margin: -1px -4px -1px 0; padding: 0; border: 0; border-radius: var(--radius-s); background: none; color: var(--text-dim, var(--text)); cursor: pointer; }
  .x :global(svg) { margin-top: 0; color: inherit; }
  .x:hover { background: color-mix(in srgb, var(--text) 10%, transparent); color: var(--text); }
  .info { color: var(--text); background: var(--accent-soft); border-color: color-mix(in srgb, var(--accent) 35%, transparent); }
  .warn { color: var(--text); background: var(--warn-soft); border-color: color-mix(in srgb, var(--warn) 40%, transparent); }
  .warn :global(svg) { color: var(--warn); }
  .danger { color: var(--text); background: var(--danger-soft); border-color: color-mix(in srgb, var(--danger) 40%, transparent); }
  .danger :global(svg) { color: var(--danger); }
  .ok { color: var(--text); background: var(--ok-soft); border-color: color-mix(in srgb, var(--ok) 40%, transparent); }
  .ok :global(svg) { color: var(--ok); }
</style>
