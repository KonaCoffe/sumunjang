<script lang="ts">
  // 여러 줄 입력(줄마다 값 하나, 설정 JSON 등). 모양은 ui-shared TextInput과 맞춘다.
  import type { HTMLTextareaAttributes } from 'svelte/elements';

  type Props = Omit<HTMLTextareaAttributes, 'value'> & { label: string; value?: string; error?: string | null; warn?: string | null; hint?: string; mono?: boolean };
  let { label, value = $bindable(''), error, warn, hint, mono = false, rows = 3, ...rest }: Props = $props();
  const uid = $props.id();
  const fid = `ta-${uid}`;
</script>

<div class="field">
  <label for={fid}>{label}</label>
  <textarea
    {...rest}
    id={fid}
    {rows}
    bind:value
    class:mono
    spellcheck="false"
    aria-invalid={error ? 'true' : undefined}
    aria-describedby={error || warn || hint ? `${fid}-msg` : undefined}
  ></textarea>
  {#if error}
    <p id="{fid}-msg" class="msg err" role="alert">{error}</p>
  {:else if warn}
    <p id="{fid}-msg" class="msg warn-t">▲ {warn}</p>
  {:else if hint}
    <p id="{fid}-msg" class="msg">{hint}</p>
  {/if}
</div>

<style>
  .field { display: flex; flex-direction: column; gap: var(--sp-1); min-width: 0; }
  label { font-size: var(--fs-13); font-weight: 550; color: var(--text); }
  textarea {
    padding: var(--sp-2) var(--sp-3); min-width: 0; resize: vertical;
    border: 1px solid var(--control-border); border-radius: var(--radius-s);
    background: var(--bg); color: var(--text); font-size: var(--fs-13); line-height: 1.45;
  }
  textarea.mono { font-family: var(--font-mono); }
  textarea:hover { border-color: var(--text-muted); }
  textarea[aria-invalid='true'] { border-color: var(--danger); }
  textarea:disabled { opacity: 0.55; }
  .msg { font-size: var(--fs-12); color: var(--text-muted); }
  .err { color: var(--danger-text); }
</style>
