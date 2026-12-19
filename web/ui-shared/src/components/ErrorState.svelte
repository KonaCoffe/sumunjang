<script lang="ts">
  // 오류: 무엇이 실패했는지, 다음에 할 일, 다시 시도. 기술 정보는 접어 둔다(frontend-design.md 4.10).
  import { t } from '../i18n/index.svelte';
  import Button from './Button.svelte';
  import Icon from './Icon.svelte';

  let { title, message, details, onretry }: { title: string; message?: string; details?: string; onretry?: () => void } = $props();
</script>

<div class="err" role="alert">
  <span class="ic"><Icon name="alert" size={28} /></span>
  <p class="title">{title}</p>
  {#if message}<p class="desc">{message}</p>{/if}
  {#if onretry}<Button icon="refresh" onclick={onretry}>{t('common.retry')}</Button>{/if}
  {#if details}
    <details>
      <summary>{t('common.details')}</summary>
      <pre class="mono">{details}</pre>
    </details>
  {/if}
</div>

<style>
  .err { display: flex; flex-direction: column; align-items: center; text-align: center; gap: var(--sp-2); padding: var(--sp-8) var(--sp-4); }
  .ic { color: var(--danger); }
  .title { font-weight: 600; font-size: var(--fs-16); }
  .desc { color: var(--text-muted); max-width: 52ch; }
  details { margin-top: var(--sp-2); max-width: 100%; text-align: left; font-size: var(--fs-12); color: var(--text-muted); }
  summary { cursor: pointer; }
  pre { white-space: pre-wrap; word-break: break-all; background: var(--surface-2); padding: var(--sp-2); border-radius: var(--radius-s); }
</style>
