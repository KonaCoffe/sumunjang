<script lang="ts">
  // 새로 만든 비밀값(앱 client_secret, SCIM 토큰)을 한 번만 보여 준다. 닫으면 화면 상태에서도 지운다.
  import { Banner, Button, Dialog, t, toast } from '@sumunjang/ui-shared';

  let { open = $bindable(false), title, items = $bindable([]) }: { open?: boolean; title: string; items?: { label: string; value: string; secret?: boolean }[] } = $props();

  async function copy(v: string) {
    try { await navigator.clipboard.writeText(v); toast(t('secret.copied'), { kind: 'ok' }); }
    catch { toast(t('secret.copyFailed'), { kind: 'warn' }); }
  }
  function close() { items = []; }
</script>

<Dialog bind:open {title} onclose={close}>
  <div class="stack">
    <Banner kind="warn"><p>{t('secret.once')}</p></Banner>
    <dl class="kv">
      {#each items as it (it.label)}
        <dt>{it.label}</dt>
        <dd class="row"><code class="mono val">{it.value}</code><Button size="s" icon="check" onclick={() => copy(it.value)}>{t('secret.copy')}</Button></dd>
      {/each}
    </dl>
  </div>
  {#snippet footer()}
    <Button variant="primary" onclick={() => (open = false)}>{t('secret.done')}</Button>
  {/snippet}
</Dialog>

<style>
  .row { display: flex; gap: var(--sp-2); align-items: center; }
  .val { flex: 1; min-width: 0; overflow-wrap: anywhere; background: var(--bg); border: 1px solid var(--border); border-radius: var(--radius-s); padding: 4px var(--sp-2); font-size: var(--fs-13); user-select: all; }
</style>
