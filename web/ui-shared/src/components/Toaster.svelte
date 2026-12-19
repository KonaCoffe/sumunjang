<script lang="ts">
  import { dismiss, toasts } from '../lib/toast.svelte';
  import { t } from '../i18n/index.svelte';
  import Icon from './Icon.svelte';
  import type { IconName } from '../lib/icons';

  const ICON: Record<string, IconName> = { info: 'info', ok: 'check', warn: 'alert', danger: 'alert' };
</script>

<div class="toaster" role="status" aria-live="polite" aria-relevant="additions">
  {#each toasts as x (x.id)}
    <div class="toast {x.kind}">
      <span class="ic"><Icon name={ICON[x.kind]} /></span>
      <span class="msg">{x.message}</span>
      {#if x.action}
        <button type="button" class="act" onclick={x.action.run}>{x.action.label}</button>
      {/if}
      <button type="button" class="x" aria-label={t('common.dismiss')} onclick={() => dismiss(x.id)}><Icon name="close" size={14} /></button>
    </div>
  {/each}
</div>

<style>
  .toaster {
    position: fixed; right: var(--sp-6); bottom: var(--sp-6); z-index: 50;
    display: flex; flex-direction: column; gap: var(--sp-2); max-width: min(440px, calc(100vw - 32px));
  }
  .toast {
    display: flex; align-items: center; gap: var(--sp-2); padding: var(--sp-2) var(--sp-2) var(--sp-2) var(--sp-3);
    background: var(--surface); border: 1px solid var(--border); border-left-width: 4px;
    border-radius: var(--radius-m); box-shadow: var(--shadow-1); font-size: var(--fs-13);
  }
  .info { border-left-color: var(--accent); } .info .ic { color: var(--accent); }
  .ok { border-left-color: var(--ok); } .ok .ic { color: var(--ok); }
  .warn { border-left-color: var(--warn); } .warn .ic { color: var(--warn); }
  .danger { border-left-color: var(--danger); } .danger .ic { color: var(--danger); }
  .ic { display: inline-flex; }
  .msg { flex: 1; }
  .act { border: 0; background: none; color: var(--accent-text); font-weight: 600; cursor: pointer; padding: 4px 6px; border-radius: var(--radius-s); }
  .act:hover { background: var(--accent-soft); }
  .x { display: inline-flex; border: 0; background: none; color: var(--text-muted); cursor: pointer; padding: 4px; border-radius: var(--radius-s); }
  .x:hover { background: var(--surface-2); }
</style>
