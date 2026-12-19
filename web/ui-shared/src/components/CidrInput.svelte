<script lang="ts">
  // CIDR 입력: 즉시 검증, 호스트 비트가 남으면 정규화 제안(frontend-design.md 4.3).
  import { parseCidr } from '../lib/cidr';
  import { t } from '../i18n/index.svelte';
  import Button from './Button.svelte';

  let {
    label,
    value = $bindable(''),
    valid = $bindable(false),
    hideLabel = false,
    /** 추가 검사(예: 출구 노드 허용 범위). 오류 문구를 돌려주면 보인다. */
    validate,
    placeholder = '10.20.0.0/16',
  }: {
    label: string;
    value?: string;
    valid?: boolean;
    hideLabel?: boolean;
    validate?: (normalized: string) => string | null;
    placeholder?: string;
  } = $props();

  const uid = $props.id();
  let touched = $state(false);
  const res = $derived(parseCidr(value));
  const extra = $derived(res.ok && validate ? validate(res.value.normalized) : null);
  const error = $derived(!res.ok ? (res.error === 'empty' && !touched ? null : t(`cidr.err.${res.error}`)) : extra);
  $effect(() => { valid = res.ok && !res.value.hostBitsSet && !extra; });
</script>

<div class="field">
  <label for="cidr-{uid}" class:sr-only={hideLabel}>{label}</label>
  <input
    id="cidr-{uid}"
    class="mono"
    bind:value
    {placeholder}
    spellcheck="false"
    autocomplete="off"
    inputmode="text"
    aria-invalid={error ? 'true' : undefined}
    aria-describedby="cidr-{uid}-m"
    onblur={() => (touched = true)}
  />
  <div id="cidr-{uid}-m" class="msg" aria-live="polite">
    {#if error}
      <span class="err">{error}</span>
    {:else if res.ok && res.value.hostBitsSet}
      <span class="warn">{t('cidr.hostBits', { normalized: res.value.normalized })}</span>
      <Button size="s" onclick={() => { if (res.ok) value = res.value.normalized; }}>{t('cidr.normalize', { normalized: res.value.normalized })}</Button>
    {/if}
  </div>
</div>

<style>
  .field { display: flex; flex-direction: column; gap: var(--sp-1); min-width: 0; }
  label { font-size: var(--fs-13); font-weight: 550; }
  input {
    height: var(--control-h); padding: 0 var(--sp-3); border: 1px solid var(--control-border); border-radius: var(--radius-s);
    background: var(--bg); color: var(--text); font-size: var(--fs-14); min-width: 0;
  }
  input[aria-invalid='true'] { border-color: var(--danger); }
  .msg { display: flex; align-items: center; gap: var(--sp-2); flex-wrap: wrap; min-height: 0; font-size: var(--fs-12); }
  .msg:empty { display: none; }
  .err { color: var(--danger-text); }
  .warn { color: var(--warn-text); }
</style>
