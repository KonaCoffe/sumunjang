<script lang="ts">
  // SSO 사용자 한 명 만들기(내장 사용자 DB, SUPER_ADMIN). 비밀번호는 서버가 정책을 확인하고 argon2id로 해시한다.
  // 화면 검사는 서버 검사에 덧붙일 뿐이다. 비밀번호는 저장하거나 화면에 다시 보이지 않는다.
  import { Banner, Button, Dialog, TextInput, t } from '@sumunjang/ui-shared';
  import { api } from '../../lib/api';
  import type { SsoUserCreated } from '../../lib/api/types';
  import { errText } from '../../lib/format';

  let { open = $bindable(false), oncreated }: { open?: boolean; oncreated: (u: SsoUserCreated) => void } = $props();

  let username = $state(''), name = $state(''), email = $state(''), department = $state('');
  let password = $state(''), password2 = $state('');
  let roles = $state('USER, SSO_USER');
  let saving = $state(false);
  let error = $state<string | null>(null);

  $effect(() => {
    if (open) {
      username = name = email = department = password = password2 = '';
      roles = 'USER, SSO_USER';
      error = null;
    }
  });

  const idErr = $derived(username && !/^[A-Za-z0-9._@-]{1,64}$/.test(username.trim()) ? t('tools.newUser.idInvalid') : null);
  const pwErr = $derived(password2 && password !== password2 ? t('tools.newUser.pwMismatch') : null);
  const roleList = $derived(roles.split(/[\s,]+/).map((r) => r.trim().toUpperCase()).filter(Boolean));
  const roleErr = $derived(roleList.some((r) => !/^[A-Z0-9_]{1,64}$/.test(r)) ? t('tools.newUser.roleInvalid') : null);
  const ready = $derived(!!username.trim() && !!name.trim() && !!password && password === password2 && !idErr && !roleErr);

  async function save() {
    if (!ready) return;
    saving = true;
    error = null;
    try {
      const r = await api.createSsoUser({
        username: username.trim(),
        password,
        name: name.trim(),
        email: email.trim() || undefined,
        department: department.trim() || undefined,
        roles: roleList,
      });
      password = password2 = '';
      open = false;
      oncreated(r);
    } catch (e) {
      error = errText(e);
    } finally {
      saving = false;
    }
  }
</script>

<Dialog bind:open title={t('tools.newUser.title')} description={t('tools.newUser.lead')} size="m">
  <form class="stack" onsubmit={(e) => { e.preventDefault(); save(); }}>
    {#if error}<Banner kind="danger"><p>{error}</p></Banner>{/if}
    <div class="g2">
      <TextInput label={t('tools.newUser.username')} bind:value={username} mono autocomplete="off" error={idErr ?? undefined} />
      <TextInput label={t('tools.users.name')} bind:value={name} />
      <TextInput label={t('tools.newUser.password')} type="password" bind:value={password} autocomplete="new-password" hint={t('tools.newUser.pwHint')} />
      <TextInput label={t('tools.newUser.password2')} type="password" bind:value={password2} autocomplete="new-password" error={pwErr ?? undefined} />
      <TextInput label={t('tools.users.email')} bind:value={email} type="email" />
      <TextInput label={t('tools.users.dept')} bind:value={department} />
    </div>
    <TextInput label={t('tools.users.roles')} bind:value={roles} mono hint={t('tools.newUser.rolesHint')} error={roleErr ?? undefined} />
  </form>
  {#snippet footer()}
    <Button onclick={() => (open = false)}>{t('common.cancel')}</Button>
    <Button variant="primary" loading={saving} disabled={!ready} onclick={save}>{t('tools.newUser.create')}</Button>
  {/snippet}
</Dialog>

<style>
  .g2 { display: grid; grid-template-columns: 1fr 1fr; gap: var(--sp-3, 12px); }
</style>
