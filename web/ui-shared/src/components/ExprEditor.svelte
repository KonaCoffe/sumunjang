<script lang="ts">
  // 조건식 편집기: 입력하는 동안 문법을 검사하고, 오류 구간에 물결 밑줄을 긋는다(frontend-design.md 4.2).
  // 밑줄은 입력창 뒤에 같은 글꼴로 겹친 거울 층에 그린다. 서버 검증 결과(serverError)가 오면 그것을 우선한다.
  import { parseExpr, type ExprIssueLike } from '../lib/expr';
  import { t } from '../i18n/index.svelte';
  import Icon from './Icon.svelte';

  let {
    label,
    value = $bindable(''),
    attrs = [],
    serverError = null,
    valid = $bindable(false),
    examples = [],
    serverChecked = false,
  }: {
    label: string;
    value?: string;
    attrs?: readonly string[];
    serverError?: ExprIssueLike | null;
    valid?: boolean;
    examples?: string[];
    /** 지금 값에 대한 서버 검증 결과가 있으면 true. 그때는 서버 판정만 따른다(문법이 서버와 조금 다를 수 있다). */
    serverChecked?: boolean;
  } = $props();

  const uid = $props.id();
  let input: HTMLInputElement | undefined = $state();
  let mirror: HTMLDivElement | undefined = $state();

  const parsed = $derived(parseExpr(value, attrs.length ? attrs : undefined));
  const err = $derived<ExprIssueLike | null>(serverError ?? (serverChecked || parsed.ok ? null : parsed.error));
  $effect(() => { valid = !err; });

  // 빈 구간(끝에서 값이 빠짐 등)도 보이게 최소 한 칸을 칠한다.
  const seg = $derived.by(() => {
    if (!err) return null;
    const s = Math.min(err.pos, value.length);
    const e = Math.max(s + 1, Math.min(err.end, value.length + 1));
    return { before: value.slice(0, s), bad: (value + ' ').slice(s, e), after: value.slice(e) };
  });

  function sync() {
    if (mirror && input) mirror.scrollLeft = input.scrollLeft;
  }
</script>

<div class="expr">
  <label for="ex-{uid}">{label}</label>
  <div class="box" class:invalid={!!err}>
    <div class="mirror mono" bind:this={mirror} aria-hidden="true">
      {#if seg}{seg.before}<span class="bad">{seg.bad}</span>{seg.after}{:else}{value}{/if}
    </div>
    <input
      bind:this={input}
      id="ex-{uid}"
      class="mono"
      bind:value
      spellcheck="false"
      autocomplete="off"
      aria-invalid={err ? 'true' : undefined}
      aria-describedby="ex-{uid}-s ex-{uid}-h"
      oninput={sync}
      onscroll={sync}
      onkeyup={sync}
    />
  </div>
  <p id="ex-{uid}-s" class="status" class:bad-t={!!err} aria-live="polite">
    {#if err}
      <Icon name="alert" /> {t(`expr.err.${err.code}`, { detail: err.detail ?? '' })}
      <span class="pos mono">({err.pos + 1})</span>
    {:else}
      <Icon name="check" /> {t('expr.ok')}
    {/if}
  </p>
  <p id="ex-{uid}-h" class="help">
    {#if attrs.length}{t('expr.attrs')}: <span class="mono">{attrs.join(', ')}</span> · {/if}{t('expr.ops')}:
    <span class="mono">==  !=  in  and  or  not  &lt;  &gt;</span>
  </p>
  {#if examples.length}
    <div class="ex">
      {#each examples as x (x)}
        <button type="button" class="chip mono" onclick={() => { value = x; input?.focus(); }}>{x}</button>
      {/each}
    </div>
  {/if}
</div>

<style>
  .expr { display: flex; flex-direction: column; gap: var(--sp-1); }
  label { font-size: var(--fs-13); font-weight: 550; }
  .box { position: relative; }
  .mirror, input {
    height: 36px; padding: 0 var(--sp-3); font-size: var(--fs-14); line-height: 34px;
    border: 1px solid var(--control-border); border-radius: var(--radius-s); white-space: pre; letter-spacing: 0;
  }
  .mirror {
    position: absolute; inset: 0; overflow: hidden; color: transparent; pointer-events: none;
    border-color: transparent;
  }
  input { position: relative; width: 100%; background: transparent; color: var(--text); }
  .box { background: var(--bg); border-radius: var(--radius-s); }
  .invalid input { border-color: var(--danger); }
  .bad { text-decoration: underline wavy var(--danger); text-decoration-thickness: 1.5px; text-underline-offset: 4px; background: var(--danger-soft); border-radius: 2px; }
  .status { display: flex; align-items: center; gap: 6px; font-size: var(--fs-13); color: var(--ok-text); }
  .status.bad-t { color: var(--danger-text); }
  .pos { color: var(--text-muted); font-size: var(--fs-12); }
  .help { font-size: var(--fs-12); color: var(--text-muted); }
  .ex { display: flex; flex-wrap: wrap; gap: var(--sp-2); margin-top: var(--sp-1); }
  .chip {
    border: 1px solid var(--border); background: var(--surface); color: var(--text);
    border-radius: var(--radius-s); padding: 2px 8px; font-size: var(--fs-12); cursor: pointer;
  }
  .chip:hover { background: var(--surface-2); }
</style>
