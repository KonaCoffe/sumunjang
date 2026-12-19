<script lang="ts">
  import type { HTMLInputAttributes } from 'svelte/elements';

  type Props = Omit<HTMLInputAttributes, 'value'> & {
    label: string;
    value?: string;
    /** 오류 문구. 있으면 aria-invalid와 함께 보인다. */
    error?: string;
    hint?: string;
    mono?: boolean;
    hideLabel?: boolean;
    input?: HTMLInputElement;
  };
  let { label, value = $bindable(''), error, hint, mono = false, hideLabel = false, input = $bindable(), id, ...rest }: Props = $props();
  const uid = $props.id();
  const fid = $derived(id ?? `in-${uid}`);
</script>

<div class="field">
  <label for={fid} class:sr-only={hideLabel}>{label}</label>
  <input
    {...rest}
    id={fid}
    bind:this={input}
    bind:value
    class:mono
    aria-invalid={error ? 'true' : undefined}
    aria-describedby={error || hint ? `${fid}-msg` : undefined}
  />
  {#if error}
    <p id="{fid}-msg" class="msg err" role="alert">{error}</p>
  {:else if hint}
    <p id="{fid}-msg" class="msg">{hint}</p>
  {/if}
</div>

<style>
  .field { display: flex; flex-direction: column; gap: var(--sp-1); min-width: 0; }
  label { font-size: var(--fs-13); font-weight: 550; color: var(--text); }
  input {
    height: var(--control-h); padding: 0 var(--sp-3); min-width: 0;
    border: 1px solid var(--control-border); border-radius: var(--radius-s);
    background: var(--bg); color: var(--text); font-size: var(--fs-14);
  }
  input:hover { border-color: var(--text-muted); }
  input[aria-invalid='true'] { border-color: var(--danger); }
  input:disabled { opacity: 0.55; }
  .msg { font-size: var(--fs-12); color: var(--text-muted); }
  .err { color: var(--danger-text); }
</style>
