<script lang="ts">
  import { Button, Dialog, Select, TextInput, Toggle, t, toast } from '@sumunjang/ui-shared';
  import { api, errText } from '../lib/api';
  import { app, applySettings, reloadInfo } from '../lib/app.svelte';
  import { remoteHostProblems } from '../lib/logic';
  import type { RemoteHostStatus, Settings, Theme } from '../lib/types';

  const s = $derived(app.info!.settings);
  let theme = $state<Theme>(app.info!.settings.theme);
  let locale = $state<'ko' | 'en'>(app.info!.settings.locale);
  let fontSize = $state(String(app.info!.settings.terminal_font_size));
  let keepInTray = $state(app.info!.settings.keep_in_tray);
  let confirmForget = $state(false);
  // 로그인할 때 실행: OS 설정을 바로 읽고 쓴다(앱 설정 파일에 두지 않는다).
  let autostart = $state(false);
  let autostartReady = $state(false);
  api.autostartGet().then((v) => { autostart = v; autostartReady = true; }).catch(() => { autostartReady = false; });
  async function setAutostart() {
    try {
      autostart = await api.autostartSet(autostart);
    } catch (e) {
      autostart = !autostart;
      toast(errText(e), { kind: 'danger' });
    }
  }
  // 원격 접속 허용(Windows만): agent가 원격 호스트 서비스를 등록하고 지운다. 등록돼 있으면 켠 것이다.
  const isWindows = app.info!.os === 'windows';
  let remote = $state<RemoteHostStatus | null>(null);
  let remoteOn = $state(false);
  let remoteBusy = $state(false);
  let remoteFailed = $state(false);
  // 포트·계정·비밀번호. 꺼져 있을 때는 켤 때, 켜져 있을 때는 "적용"을 누를 때 쓴다.
  let rPort = $state('');
  let rOwner = $state('');
  let rMode = $state<'windows' | 'own'>('windows');
  let rPassword = $state('');
  const rBad = $derived(remoteHostProblems({ port: rPort, owner: rOwner, mode: rMode, password: rPassword }, remote ?? {}));
  const rOk = $derived(!Object.keys(rBad).length);
  const rChanged = $derived(
    !!remote && (rPort.trim() !== String(remote.port) || rOwner.trim() !== (remote.owner ?? '') || (rMode === 'own') !== !!remote.has_password || !!rPassword),
  );
  function showRemote(st: RemoteHostStatus) {
    remote = st;
    remoteOn = st.state !== 'not_installed';
    rPort = String(st.port);
    rOwner = st.owner ?? st.default_owner ?? '';
    rMode = st.has_password ? 'own' : 'windows';
    rPassword = '';
    ssoOn = !!st.sso?.enabled;
  }
  if (isWindows) api.remoteHostGet().then(showRemote).catch(() => (remoteFailed = true));
  async function setRemote(on: boolean) {
    const was = !!remote && remote.state !== 'not_installed';
    remoteBusy = true;
    try {
      showRemote(await api.remoteHostSet(on, on ? { port: Number(rPort), owner: rOwner.trim(), password: rPassword && rMode === 'own' ? rPassword : undefined, windowsPassword: rMode === 'windows' } : undefined));
      if (on && was) toast(t('set.remoteApplied'), { kind: 'ok' });
    } catch (e) {
      remoteOn = was;
      toast(errText(e), { kind: 'danger' });
    } finally {
      remoteBusy = false;
    }
  }
  // 내 다른 장비의 비밀번호 없는 접속. agent가 켜고 끄며, 목록은 이 PC에만 있다.
  let ssoOn = $state(false);
  async function changeSso(change: () => Promise<RemoteHostStatus>) {
    remoteBusy = true;
    try {
      const st = await change();
      if (remote) remote = { ...remote, sso: st.sso };
    } catch (e) {
      toast(errText(e), { kind: 'danger' });
    } finally {
      ssoOn = !!remote?.sso?.enabled;
      remoteBusy = false;
    }
  }
  const day = (at: number) => new Date(at * 1000).toLocaleDateString(locale);
  let busy = $state(false);

  const fontProblem = $derived.by(() => {
    const n = Number(fontSize);
    return Number.isInteger(n) && n >= 8 && n <= 32 ? null : t('set.fontRange');
  });

  async function save(patch: Partial<Settings> = {}) {
    if (fontProblem) return;
    try {
      const next = await api.savePrefs({ theme, locale, terminal_font_size: Number(fontSize), keep_in_tray: keepInTray, ...patch });
      app.info = { ...app.info!, settings: next };
      await applySettings(next);
    } catch (e) {
      toast(errText(e), { kind: 'danger' });
    }
  }

  // 로그인이 풀렸을 때(서버 재시작 등으로 갱신이 거절됨) 여기서 다시 로그인한다. 끝나면 개인 설정도 서버와 맞춘다.
  async function signIn() {
    busy = true;
    try {
      await api.ssoLogin();
      await reloadInfo();
    } catch (e) {
      toast(errText(e), { kind: 'danger' });
    } finally {
      busy = false;
    }
  }

  async function signOut(forget: boolean) {
    busy = true;
    try {
      await api.signOut(forget);
      confirmForget = false;
      await reloadInfo();
    } catch (e) {
      toast(errText(e), { kind: 'danger' });
    } finally {
      busy = false;
    }
  }
</script>

<div class="page">
  <div class="page-head"><div><h1>{t('nav.settings')}</h1></div></div>

  <section class="card" aria-labelledby="h-look">
    <h2 id="h-look">{t('set.look')}</h2>
    <div class="grid">
      <Select
        label={t('set.theme')}
        bind:value={theme}
        options={[{ value: 'auto', label: t('set.theme.auto') }, { value: 'light', label: t('set.theme.light') }, { value: 'dark', label: t('set.theme.dark') }]}
        onchange={() => save()}
      />
      <Select label={t('set.locale')} bind:value={locale} options={[{ value: 'ko', label: '한국어' }, { value: 'en', label: 'English' }]} onchange={() => save()} />
      <TextInput label={t('set.fontSize')} type="number" min="8" max="32" bind:value={fontSize} error={fontProblem ?? undefined} onchange={() => save()} />
    </div>
    <Toggle label={t('set.keepInTray')} bind:checked={keepInTray} onchange={() => save()} />
    <p class="small muted">{t('set.keepInTrayHint')}</p>
    <Toggle label={t('set.autostart')} bind:checked={autostart} disabled={!autostartReady} onchange={setAutostart} />
    <p class="small muted">{t('set.autostartHint')}</p>
  </section>

  {#if isWindows}
    <section class="card" aria-labelledby="h-remote">
      <h2 id="h-remote">{t('set.remote')}</h2>
      <Toggle label={t('set.remoteHost')} bind:checked={remoteOn} disabled={!remote || remoteBusy || (!remoteOn && !rOk)} onchange={setRemote} />
      {#if remote}
        <dl class="kv">
          <dt>{t('set.remoteState')}</dt><dd>{t(`set.remote.${remote.state}`)}</dd>
        </dl>
        <form class="stack" onsubmit={(e) => { e.preventDefault(); if (remoteOn && rOk && rChanged) void setRemote(true); }}>
          <div class="grid">
            <TextInput label={t('set.remotePort')} bind:value={rPort} inputmode="numeric" mono disabled={remoteBusy} error={rBad.port ? t('net.portBad') : undefined} hint={t('set.remotePortHint')} />
            <TextInput label={t('set.remoteOwner')} bind:value={rOwner} mono spellcheck={false} autocomplete="off" disabled={remoteBusy} error={rBad.owner ? t('set.remoteOwnerBad') : undefined} hint={t('set.remoteOwnerHint')} />
            <Select label={t('set.remotePw')} bind:value={rMode} disabled={remoteBusy} options={[{ value: 'windows', label: t('set.remotePw.windows') }, { value: 'own', label: t('set.remotePw.own') }]} />
            {#if rMode === 'own'}
              <TextInput label={t('set.remotePw.own')} type="password" bind:value={rPassword} autocomplete="new-password" disabled={remoteBusy}
                error={rPassword && rBad.password ? t('set.remotePw.short') : undefined}
                hint={t(rBad.password === 'ownerChanged' ? 'set.remotePw.ownerChanged' : remote.has_password ? 'set.remotePw.keep' : 'set.remotePw.short')} />
            {/if}
          </div>
          {#if remoteOn}
            <div class="row"><Button type="submit" loading={remoteBusy} disabled={!rOk || !rChanged}>{t('set.remoteApply')}</Button></div>
          {/if}
        </form>
        <p class="small muted">{t('set.remoteHint')}</p>
        {#if remoteOn && remote.sso}
          <Toggle label={t('set.remoteSso')} bind:checked={ssoOn} disabled={remoteBusy} onchange={(on: boolean) => changeSso(() => api.remoteHostSso(on))} />
          <p class="small muted">{t('set.remoteSsoHint')}</p>
          {#if remote.sso.enabled}
            {#if remote.sso.trusted.length}
              <ul class="trusted" aria-label={t('set.remoteTrusted')}>
                {#each remote.sso.trusted as d (d.node_key)}
                  <li>
                    <span class="grow">{d.name} <span class="small muted">{t('set.remoteTrustedAt', { date: day(d.added_at) })}</span></span>
                    <Button size="s" variant="ghost" disabled={remoteBusy} label={t('set.remoteForget', { name: d.name })} onclick={() => changeSso(() => api.remoteHostForget(d.node_key))}>{t('set.remoteForgetShort')}</Button>
                  </li>
                {/each}
              </ul>
            {:else}
              <p class="small muted">{t('set.remoteTrustedEmpty')}</p>
            {/if}
          {/if}
        {/if}
      {:else if remoteFailed}
        <p class="small muted">{t('set.remoteUnavailable')}</p>
      {/if}
    </section>
  {/if}

  <section class="card" aria-labelledby="h-acct">
    <h2 id="h-acct">{t('set.account')}</h2>
    <dl class="kv">
      <dt>{t('set.server')}</dt><dd class="mono selectable">{s.server_url || '—'}</dd>
      <dt>{t('home.user')}</dt><dd>{app.info!.user || '—'}</dd>
      <dt>{t('home.device')}</dt><dd class="mono">{s.device_name || '—'}</dd>
    </dl>
    {#if !app.info!.signed_in}
      <p class="small muted">{t('set.signedOut')}</p>
    {/if}
    <div class="row">
      {#if app.info!.signed_in}
        <Button loading={busy} onclick={() => signOut(false)}>{t('set.signOut')}</Button>
      {:else}
        <Button variant="primary" loading={busy} onclick={signIn}>{t('onb.login.button')}</Button>
      {/if}
      <Button variant="danger" onclick={() => (confirmForget = true)}>{t('set.forget')}</Button>
    </div>
  </section>

  <section class="card" aria-labelledby="h-about">
    <h2 id="h-about">{t('set.about')}</h2>
    <dl class="kv">
      <dt>{t('set.version')}</dt><dd class="mono">{app.info!.version}</dd>
      <dt>{t('set.rdp')}</dt><dd>{app.info!.rdp_builtin ? t('set.rdpBuiltin') : t('set.rdpExternal')}</dd>
    </dl>
  </section>
</div>

<Dialog bind:open={confirmForget} title={t('set.forget')} description={t('set.forgetBody')} size="s">
  <p class="small muted">{t('set.forgetHint')}</p>
  {#snippet footer()}
    <Button onclick={() => (confirmForget = false)}>{t('common.cancel')}</Button>
    <Button variant="danger" loading={busy} onclick={() => signOut(true)}>{t('set.forgetConfirm')}</Button>
  {/snippet}
</Dialog>

<style>
  .trusted { list-style: none; margin: 0; padding: 0; }
  .trusted li { display: flex; align-items: center; gap: var(--sp-2); padding: var(--sp-1) 0; border-top: 1px solid var(--border); }
  .trusted .grow { flex: 1; min-width: 0; }
  .card { max-width: 640px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(180px, 1fr)); gap: var(--sp-3); }
</style>
