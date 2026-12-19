<script lang="ts">
  let {
    label,
    checked = $bindable(false),
    disabled = false,
    onchange,
    hideLabel = false,
  }: { label: string; checked?: boolean; disabled?: boolean; onchange?: (v: boolean) => void; hideLabel?: boolean } = $props();
</script>

<button
  type="button"
  role="switch"
  class="toggle"
  aria-checked={checked}
  {disabled}
  onclick={() => { checked = !checked; onchange?.(checked); }}
>
  <span class="track" aria-hidden="true"><span class="thumb"></span></span>
  <span class="lbl" class:sr-only={hideLabel}>{label}</span>
</button>

<style>
  .toggle { display: inline-flex; align-items: center; gap: var(--sp-2); background: none; border: 0; padding: 2px; cursor: pointer; font-size: var(--fs-14); text-align: left; }
  .track {
    position: relative; width: 34px; height: 20px; flex: none; border-radius: 10px;
    background: var(--surface-2); border: 1px solid var(--text-muted); transition: background var(--dur);
  }
  .thumb {
    position: absolute; top: 2px; left: 2px; width: 14px; height: 14px; border-radius: 50%;
    background: var(--text-muted); transition: transform var(--dur), background var(--dur);
  }
  [aria-checked='true'] .track { background: var(--accent); border-color: var(--accent); }
  [aria-checked='true'] .thumb { transform: translateX(14px); background: var(--on-accent); }
  .toggle:disabled { opacity: 0.5; cursor: not-allowed; }
</style>
