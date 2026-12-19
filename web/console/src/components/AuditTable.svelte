<script lang="ts">
  // 감사 기록 몇 줄(대시보드 "최근 변경").
  import { absTime, relTime, t } from '@sumunjang/ui-shared';
  import type { AuditEntry } from '../lib/api/types';
  import { clock } from '../lib/clock.svelte';
  import { auditText } from '../lib/format';

  let { rows }: { rows: AuditEntry[] } = $props();
</script>

{#if !rows.length}
  <p class="muted">{t('audit.empty')}</p>
{:else}
  <div class="tbl-wrap">
    <table class="tbl">
      <caption class="sr-only">{t('dash.recent')}</caption>
      <thead><tr><th scope="col">{t('audit.col.at')}</th><th scope="col">{t('audit.col.actor')}</th><th scope="col">{t('audit.col.summary')}</th><th scope="col" class="end">{t('audit.col.generation')}</th></tr></thead>
      <tbody>
        {#each rows as a (a.seq)}
          <tr><td title={absTime(a.at)}>{relTime(a.at, clock.now)}</td><td>{a.actor}</td><td>{auditText(a)}</td><td class="end mono">{a.generation}</td></tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}
