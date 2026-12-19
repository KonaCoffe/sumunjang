<script lang="ts">
  // 정책 차이 보기. 색과 함께 +/− 기호와 숨은 글자("추가"/"제거")로 구분한다.
  import { t } from '../i18n/index.svelte';

  import type { DiffLine } from '../lib/diff';
  let { lines, label }: { lines: DiffLine[]; label: string } = $props();
</script>

<ul class="diff" aria-label={label}>
  {#each lines as l, i (i)}
    <li class:add={l.op === '+'} class:del={l.op === '-'}>
      <span class="op" aria-hidden="true">{l.op === ' ' ? '' : l.op === '-' ? '−' : '+'}</span>
      <span class="sr-only">{l.op === '+' ? t('diff.added') : l.op === '-' ? t('diff.removed') : t('diff.context')}:</span>
      <span class="txt mono">{l.text}</span>
      {#if l.note}<span class="note">{l.note}</span>{/if}
    </li>
  {/each}
</ul>

<style>
  .diff { list-style: none; margin: 0; padding: var(--sp-2) 0; border: 1px solid var(--border); border-radius: var(--radius-m); background: var(--surface); font-size: var(--fs-13); }
  li { display: flex; gap: var(--sp-2); padding: 3px var(--sp-3); align-items: baseline; }
  .op { width: 1ch; flex: none; font-family: var(--font-mono); font-weight: 700; }
  .add { background: var(--ok-soft); }
  .add .op { color: var(--ok-text); }
  .del { background: var(--danger-soft); }
  .del .op { color: var(--danger-text); }
  .txt { white-space: pre-wrap; word-break: break-word; }
  .note { margin-left: auto; color: var(--text-muted); font-size: var(--fs-12); white-space: nowrap; }
</style>
