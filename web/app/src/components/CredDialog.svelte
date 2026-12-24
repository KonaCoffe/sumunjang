<script lang="ts">
  // 접속할 때 묻는 비밀번호. '비밀번호 저장'을 켜면 접속에 성공한 뒤 앱이 OS 비밀 저장소에 계정별로 저장한다
  // (화면에는 남기지 않는다). 저장된 비밀번호가 틀렸을 때도 이 창이 다시 뜬다(`notice`).
  import { Banner, Button, Dialog, TextInput, Toggle, t } from '@sumunjang/ui-shared';
  import type { Node } from '../lib/types';

  let {
    open = $bindable(false),
    node,
    notice = null,
    once = false,
    onsubmit,
  }: {
    open?: boolean;
    node: Node | null;
    notice?: string | null;
    /** 내 PC에 처음 접속할 때: 한 번만 쓰고 저장하지 않는다. */
    once?: boolean;
    onsubmit: (c: { password: string; passphrase: string; save: boolean }) => void;
  } = $props();

  let password = $state('');
  let passphrase = $state('');
  let save = $state(true);
  const usesKey = $derived(!!node?.conn?.keyFile);

  $effect(() => {
    if (open) {
      password = '';
      passphrase = '';
    }
  });

  function submit(e: SubmitEvent) {
    e.preventDefault();
    const c = { password, passphrase, save: save && !once };
    password = '';
    passphrase = '';
    open = false;
    onsubmit(c);
  }
</script>

<Dialog bind:open title={t('cred.title', { name: node?.name ?? '' })} description={node?.conn ? `${node.conn.user ? node.conn.user + '@' : ''}${node.conn.host}` : ''} size="s">
  <form id="cred-form" class="form" onsubmit={submit}>
    {#if notice}<Banner kind="warn">{notice}</Banner>{/if}
    {#if usesKey}
      <TextInput label={t('cred.passphrase')} type="password" bind:value={passphrase} autocomplete="off" hint={t('cred.passphraseHint')} />
    {:else}
      <TextInput label={t('cred.password')} type="password" bind:value={password} autocomplete="off" />
    {/if}
    {#if once}
      <p class="small muted">{t('cred.onceHint')}</p>
    {:else}
      <Toggle label={t('cred.save')} bind:checked={save} />
      <p class="small muted">{t('cred.saveHint')}</p>
    {/if}
  </form>
  {#snippet footer()}
    <Button onclick={() => (open = false)}>{t('common.cancel')}</Button>
    <Button variant="primary" type="submit" form="cred-form">{t('remote.connect')}</Button>
  {/snippet}
</Dialog>
