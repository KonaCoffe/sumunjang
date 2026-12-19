<script lang="ts">
  // 하나뿐인 로그인 화면(게이트웨이 주소 그대로). 관리자·사용자가 같은 계정으로 로그인하고,
  // 관리자는 콘솔로, 사용자는 앱 내려받기 화면으로, 앱에서 왔으면(client_id 등이 붙은 /login) 앱으로 돌아간다.
  // 비밀번호는 어디에도 남기지 않는다(단계가 바뀌면 입력칸을 비운다).
  import { Banner, Button, Icon, TextInput, t } from '@sumunjang/ui-shared';
  import { tick } from 'svelte';
  import { api } from '../lib/api';
  import { errText } from '../lib/format';
  import { loc } from '../lib/router.svelte';
  import { oauthParams, returnTo, session, signIn } from '../lib/session.svelte';

  let username = $state('');
  let password = $state('');
  let next = $state('');
  let next2 = $state('');
  let code = $state('');
  let busy = $state(false);
  let error = $state<string | null>(null);
  let form: HTMLFormElement | undefined = $state();

  const oauth = $derived(oauthParams(loc.search));
  // SAML 등이 보낸 돌아갈 경로와 외부 IdP 로그인 오류(`/sso/login?return_to=…`, `?idp_error=…`).
  const ret = $derived(returnTo(loc.search));
  const idpError = $derived(new URLSearchParams(loc.search).get('idp_error'));
  const fromApp = $derived(oauth?.client_id === 'sumunjang-app');

  // 단계가 바뀌면 비밀번호 칸을 비우고 첫 입력칸에 초점을 둔다(아이디는 남긴다).
  $effect(() => {
    void session.stage;
    next = ''; next2 = ''; code = ''; error = null;
    tick().then(() => form?.querySelector<HTMLInputElement>('input:not([disabled]):not([readonly])')?.focus());
  });

  const pwError = $derived(
    next && next.length < 8 ? t('login.pwTooShort') : next2 && next !== next2 ? t('login.pwMismatch') : undefined,
  );

  async function run(fn: () => Promise<void>) {
    if (busy) return;
    busy = true; error = null;
    try { await fn(); } catch (e) { error = errText(e); } finally { busy = false; }
  }

  function submit(e: SubmitEvent) {
    e.preventDefault();
    const id = username.trim();
    switch (session.stage) {
      case 'login':
        if (!id || !password) return;
        return run(() => signIn({ username: id, password }, oauth, ret));
      case 'mfa':
        if (!code.trim()) return;
        return run(() => signIn({ username: id, password, mfa_code: code.trim() }, oauth, ret));
      case 'password_change':
        if (!next || pwError || next !== next2) return;
        return run(async () => {
          await api.changeUserPassword(id, password, next);
          // 새 비밀번호로 바로 이어서 로그인한다.
          password = next;
          await signIn({ username: id, password: next }, oauth, ret);
        });
    }
  }

  function back() {
    session.stage = 'login';
    password = '';
  }
</script>

<div class="wrap">
  {#if session.stage === 'checking'}
    <p class="muted" role="status">{t('common.loading')}</p>
  {:else if session.stage === 'redirecting'}
    <div class="card stack box" role="status">
      <p class="brand"><Icon name="logo" size={22} /> sumunjang</p>
      <h1>{t('login.title.redirecting')}</h1>
      <p class="muted">{t(fromApp ? 'login.lead.backToApp' : 'login.lead.redirecting')}</p>
    </div>
  {:else}
    <form class="card stack box" bind:this={form} onsubmit={submit} aria-labelledby="login-h" novalidate>
      <p class="brand"><Icon name="logo" size={22} /> sumunjang</p>
      <h1 id="login-h">{t(`login.title.${session.stage}`)}</h1>
      <p class="muted">{t(fromApp ? `login.app.${session.stage}` : `login.lead.${session.stage}`)}</p>

      {#if idpError && session.stage === 'login'}
        <Banner kind="danger">{t('login.idpError', { code: idpError })}</Banner>
      {/if}
      {#if session.lost && session.stage === 'login'}
        <Banner kind="warn">{t(`login.lost.${session.lost}`)}</Banner>
      {/if}

      {#if session.stage === 'login'}
        <TextInput label={t('login.username')} bind:value={username} autocomplete="username" autocapitalize="none" spellcheck={false} required />
        <TextInput label={t('login.password')} type="password" bind:value={password} autocomplete="current-password" required />
      {:else if session.stage === 'password_change'}
        <TextInput label={t('login.username')} value={username} readonly />
        <TextInput label={t('login.new')} type="password" bind:value={next} autocomplete="new-password" hint={t('login.pwRule')} required />
        <TextInput label={t('login.new2')} type="password" bind:value={next2} autocomplete="new-password" error={pwError} required />
      {:else if session.stage === 'mfa'}
        <TextInput label={t('login.code')} bind:value={code} inputmode="numeric" autocomplete="one-time-code" hint={t('login.codeHint')} mono required />
      {/if}

      <div aria-live="assertive">
        {#if error}<p class="danger-t err" role="alert">{error}</p>{/if}
      </div>

      <div class="actions">
        {#if session.stage === 'login'}
          <a class="forgot" href="/sso/forgot" data-external>{t('login.forgot')}</a>
        {:else}
          <Button onclick={back}>{t('login.other')}</Button>
        {/if}
        <Button type="submit" variant="primary" loading={busy}>{t(`login.submit.${session.stage}`)}</Button>
      </div>
    </form>
  {/if}
</div>

<style>
  .wrap { min-height: 100vh; display: grid; place-items: center; padding: var(--sp-6) var(--sp-4); background: var(--bg); }
  .box { width: min(400px, 100%); padding: var(--sp-6); }
  .brand { display: flex; align-items: center; gap: var(--sp-2); font-weight: 700; color: var(--text); }
  .brand :global(svg) { color: var(--accent); }
  h1 { font-size: var(--fs-20); }
  .err { font-size: var(--fs-13); }
  .actions { justify-content: flex-end; align-items: center; }
  .forgot { margin-right: auto; font-size: var(--fs-13); }
</style>
