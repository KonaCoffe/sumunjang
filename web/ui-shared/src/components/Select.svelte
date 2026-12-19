<script lang="ts" generics="V extends string">
  type Option = { value: V; label: string; disabled?: boolean };
  let {
    label,
    options,
    value = $bindable(),
    hideLabel = false,
    onchange,
    disabled = false,
  }: { label: string; options: Option[]; value: V; hideLabel?: boolean; onchange?: (v: V) => void; disabled?: boolean } = $props();
  const uid = $props.id();
</script>

<div class="field">
  <label for="sel-{uid}" class:sr-only={hideLabel}>{label}</label>
  <div class="wrap">
    <select id="sel-{uid}" bind:value {disabled} onchange={() => onchange?.(value)}>
      {#each options as o (o.value)}
        <option value={o.value} disabled={o.disabled}>{o.label}</option>
      {/each}
    </select>
    <svg class="chev" width="12" height="12" viewBox="0 0 24 24" aria-hidden="true"><path d="m6 9 6 6 6-6" fill="none" stroke="currentColor" stroke-width="2" /></svg>
  </div>
</div>

<style>
  .field { display: flex; flex-direction: column; gap: var(--sp-1); min-width: 0; }
  label { font-size: var(--fs-13); font-weight: 550; }
  .wrap { position: relative; }
  select {
    appearance: none; width: 100%; height: var(--control-h); padding: 0 28px 0 var(--sp-3);
    border: 1px solid var(--control-border); border-radius: var(--radius-s);
    background: var(--bg); color: var(--text); font-size: var(--fs-14); cursor: pointer;
  }
  select:hover { border-color: var(--text-muted); }
  .chev { position: absolute; right: 10px; top: 50%; transform: translateY(-50%); pointer-events: none; color: var(--text-muted); }
</style>
