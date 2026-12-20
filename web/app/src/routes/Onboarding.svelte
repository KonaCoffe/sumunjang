<script lang="ts">
  // 첫 실행: 로그인 하나. 게이트웨이 주소는 사내 배포판이면 빌드에 들어 있고(입력하지 않음),
  // 공개 배포판이면 설치 프로그램이 agent.json에 넣는다. 둘 다 없으면(macOS .pkg는 설치 중에 물을 수 없다)
  // 여기서 서버 주소·업데이트 채널·로그인 때 실행을 묻고, 관리자 승인을 받아 agent.json에 쓴다.
  // 브라우저 SSO(PKCE)로 로그인하면 컴퓨터 이름으로 만든 기기 이름으로 바로 등록한다.
  // 그 이름을 쓸 수 없을 때(이름 규칙·중복 등)만 기기 이름을 묻는다.
  // again: 첫 실행을 마친 뒤 agent가 등록을 잃은 때(재설치로 기기 키를 잃음 등). 앱 로그인이 살아 있으면 바로 다시 등록한다.
  import { Banner, BrandMark, Button, Select, TextInput, Toggle, t } from '@sumunjang/ui-shared';
  import { onMount } from 'svelte';
  import { api, errText } from '../lib/api';
  import { app, reloadInfo, watchStatus } from '../lib/app.svelte';
  import { channelProblem, deviceNameProblem, isNeedLogin, serverUrlProblem } from '../lib/logic';

  let { again = false }: { again?: boolean } = $props();

  type Step = 'login' | 'registering' | 'device';
  const info = $derived(app.info!);
  const noServer = $derived(!info.settings.server_url);
  // 앱에서 서버를 정할 수 있는지: 빌드에 주소가 없고 진짜 agent로 실행 중.
  const canSetServer = $derived(noServer && !info.settings.server_locked && !info.fake_agent);

  let serverUrl = $state('');
  let channel = $state(app.info?.settings.update_channel || 'stable');
  let autostart = $state(true);
  let serverError = $state('');
  let saving = $state(false);
  const serverProblem = $derived(serverUrlProblem(serverUrl) ?? channelProblem(channel));
  const channels = $derived(
    [...new Set(['stable', 'beta', channel])].map((v) => ({ value: v, label: t(`onb.server.channel.${v}`) === `onb.server.channel.${v}` ? v : t(`onb.server.channel.${v}`) }))
  );

  let step = $state<Step>('login');
  let device = $state(app.info?.settings.device_name || app.info?.device_name_suggestion || '');
  let busy = $state(false);
  let waiting = $state(false);
  let error = $state('');

  const deviceProblem = $derived(deviceNameProblem(device));

  // 이미 로그인한 채로 첫 실행을 못 마쳤으면(앱을 껐다 켬) 등록부터 이어간다.
  onMount(() => {
    if (app.info?.signed_in && app.info.settings.server_url) void register();
    if (canSetServer) void api.autostartGet().then((v) => (autostart = v), () => {});
  });

  async function saveServer(e: SubmitEvent) {
    e.preventDefault();
    if (serverProblem) return;
    saving = true;
    serverError = '';
    try {
      await api.setServer(serverUrl.trim(), channel.trim());
      // 로그인 때 실행은 사용자 권한이라 관리자 승인 없이 바로 정한다. 실패해도 서버 설정은 그대로 둔다.
      await api.autostartSet(autostart).catch(() => {});
      await reloadInfo();
    } catch (err) {
      const m = errText(err);
      serverError = m.includes('취소') || m.toLowerCase().includes('cancel') ? t('onb.server.cancelled') : m;
    } finally {
      saving = false;
    }
  }

  async function login() {
    waiting = true;
    error = '';
    try {
      await api.ssoLogin();
      await reloadInfo();
    } catch (err) {
      error = errText(err);
      return;
    } finally {
      waiting = false;
    }
    await register();
  }

  async function cancelLogin() {
    await api.ssoCancel();
  }

  /** 제안 이름이 규칙에 맞으면 묻지 않고 등록한다. 실패하면 기기 이름 단계로. */
  async function register(name = device.trim().toLowerCase()) {
    if (deviceNameProblem(name)) { step = 'device'; return; }
    step = 'registering';
    busy = true;
    error = '';
    try {
      await api.registerDevice(name);
      await reloadInfo();
      await watchStatus();
      app.view = 'home';
    } catch (err) {
      error = errText(err);
      // 앱 로그인이 만료됐으면 기기 이름이 아니라 로그인을 다시 묻는다.
      step = isNeedLogin(error) ? 'login' : 'device';
    } finally {
      busy = false;
    }
  }

  function submitDevice(e: SubmitEvent) {
    e.preventDefault();
    if (!deviceProblem) void register();
  }
</script>

<div class="wrap">
  <section class="box" aria-labelledby="onb-title">
    <div class="logo"><BrandMark variant="mark" size={72} /></div>
    <h1 id="onb-title">{t('onb.title')}</h1>

    {#if again && step === 'login'}
      <Banner kind="warn">{t('onb.again')}</Banner>
    {/if}
    {#if info.vault_error}
      <Banner kind="warn">{t('onb.vaultError', { error: info.vault_error })}</Banner>
    {/if}

    {#if canSetServer}
      <form class="form" onsubmit={saveServer}>
        <p class="lead">{t('onb.server.lead')}</p>
        {#if serverError}<Banner kind="danger">{serverError}</Banner>{/if}
        <TextInput
          label={t('onb.server.label')}
          bind:value={serverUrl}
          mono
          spellcheck={false}
          placeholder="https://mesh.example.com"
          hint={t('onb.server.hint')}
          error={serverUrl && serverUrlProblem(serverUrl) ? t(serverUrlProblem(serverUrl)!) : undefined}
        />
        <Select label={t('onb.server.channel')} options={channels} bind:value={channel} />
        <Toggle label={t('onb.server.autostart')} bind:checked={autostart} />
        <div class="row end">
          <Button variant="primary" type="submit" icon="lock" loading={saving} disabled={!!serverProblem}>{t('onb.server.button')}</Button>
        </div>
      </form>
    {:else if noServer}
      <Banner kind="danger">{t('onb.noServer')}</Banner>
    {:else if step === 'login'}
      <div class="form">
        <p class="lead">{t('onb.login.lead')}</p>
        <p class="server mono selectable">{info.settings.server_url}</p>
        {#if waiting}
          <Banner kind="info">{t('onb.login.waiting')}</Banner>
        {/if}
        {#if error}<Banner kind="danger">{error}</Banner>{/if}
        <div class="row end">
          {#if waiting}
            <Button onclick={cancelLogin}>{t('common.cancel')}</Button>
          {/if}
          <Button variant="primary" icon="external" loading={waiting} onclick={login}>
            {error ? t('common.retry') : t('onb.login.button')}
          </Button>
        </div>
      </div>
    {:else if step === 'registering'}
      <p class="lead" role="status">{t('onb.registering', { device })}</p>
    {:else}
      <form class="form" onsubmit={submitDevice}>
        <p class="lead">{t('onb.device.lead', { user: info.user })}</p>
        {#if error}<Banner kind="danger">{error}</Banner>{/if}
        <TextInput
          label={t('onb.device.label')}
          bind:value={device}
          mono
          spellcheck={false}
          hint={t('onb.device.hint')}
          error={device && deviceProblem ? t(deviceProblem) : undefined}
        />
        <div class="row end"><Button variant="primary" type="submit" loading={busy} disabled={!!deviceProblem}>{t('onb.device.button')}</Button></div>
      </form>
    {/if}
  </section>
</div>

<style>
  .wrap { height: 100%; display: grid; place-items: center; overflow: auto; padding: var(--sp-8); box-sizing: border-box; }
  .box { width: min(460px, 100%); display: flex; flex-direction: column; gap: var(--sp-4); }
  .logo { line-height: 0; }
  h1 { font-size: var(--fs-24); margin: 0; }
  .server { margin: 0; font-size: var(--fs-13); color: var(--text-muted); }
  .end { justify-content: flex-end; }
</style>
