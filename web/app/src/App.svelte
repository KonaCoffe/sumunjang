<script lang="ts">
  import { Banner, BrandMark, Button, Icon, StatusBadge, Toaster, t, type IconName } from '@sumunjang/ui-shared';
  import { app, ensureAgent, layout, registerToAccount, saveLayout, watchStatus, type View } from './lib/app.svelte';
  import { errText } from './lib/api';
  import { needsRegistration, ownerMismatch, phaseView } from './lib/logic';
  import Onboarding from './routes/Onboarding.svelte';
  import Home from './routes/Home.svelte';
  import Remote from './routes/Remote.svelte';
  import Network from './routes/Network.svelte';
  import Settings from './routes/Settings.svelte';
  import Service from './routes/Service.svelte';

  const nav: { id: View; icon: IconName; key: string }[] = [
    { id: 'home', icon: 'dashboard', key: 'nav.home' },
    { id: 'service', icon: 'service', key: 'nav.service' },
    { id: 'remote', icon: 'desktop', key: 'nav.remote' },
    { id: 'network', icon: 'egress', key: 'nav.network' },
    { id: 'settings', icon: 'settings', key: 'nav.settings' },
  ];

  const onboarded = $derived(!!app.info?.settings.onboarded);
  // 첫 실행을 마쳤어도 agent가 기기 키를 잃었거나(재설치 등) 기기 인증이 거부되면 로그인 화면으로 돌아가 다시 등록한다.
  const reRegister = $derived(onboarded && needsRegistration(app.status));
  const pv = $derived(phaseView(app.status));
  const visitors = $derived((app.status?.data?.remote_sessions ?? []).map((s) => s.name).join(', '));
  // 앱 계정과 기기를 등록한 계정이 다르면 내 장비끼리 이어지지 않는다. 함께 쓰는 PC일 수 있어 묻고 옮긴다.
  const mismatch = $derived(ownerMismatch(app.info, app.status));
  let moving = $state(false);
  let moveError = $state('');
  async function move() {
    moving = true;
    moveError = '';
    try {
      await registerToAccount();
    } catch (e) {
      moveError = errText(e);
    } finally {
      moving = false;
    }
  }
  const isMac = $derived(app.info?.os === 'macos');

  $effect(() => {
    if (onboarded) watchStatus();
  });
  // 서비스(agent)가 없거나 꺼져 있으면 관리자 승인 창으로 설치·시작한다(첫 실행 등록 전에도 필요하다).
  $effect(() => {
    if (app.info) void ensureAgent();
  });

  function toggleNav() {
    layout.navCollapsed = !layout.navCollapsed;
    saveLayout();
  }

  // 원격접속 화면은 한 번 열면 계속 살려 둔다(다른 화면으로 가도 세션이 끊기지 않게).
  let remoteMounted = $state(false);
  $effect(() => {
    if (app.view === 'remote') remoteMounted = true;
  });
</script>

<div class="shell" class:mac={isMac} class:collapsed={layout.navCollapsed}>
  <!-- macOS: 제목 막대가 창 내용 위에 겹친다(Overlay). 위쪽 띠를 끌어 창을 옮기고, 두 번 누르면 창이 화면을 채운다
       (Tauri가 `internal_toggle_maximize`를 부른다. capabilities/main.json에 허용이 있어야 한다). -->
  <div class="drag" data-tauri-drag-region></div>
  {#if !app.info}
    <div class="center"><Banner kind="danger">{t('app.loadFailed')}</Banner></div>
  {:else if !onboarded || reRegister}
    <Onboarding again={reRegister} />
  {:else}
    <nav class="side" aria-label={t('nav.label')}>
      <div class="brand" data-tauri-drag-region>
        {#if !layout.navCollapsed}<BrandMark size={22} /> <span class="grow">Sumunjang</span>{/if}
        <button class="fold" aria-label={t(layout.navCollapsed ? 'nav.expand' : 'nav.collapse')} title={t(layout.navCollapsed ? 'nav.expand' : 'nav.collapse')} aria-expanded={!layout.navCollapsed} onclick={toggleNav}>
          <Icon name="sidebar" size={16} />
        </button>
      </div>
      <ul>
        {#each nav as n (n.id)}
          <li>
            <button class="nav" aria-current={app.view === n.id ? 'page' : undefined} aria-label={layout.navCollapsed ? t(n.key) : undefined} title={layout.navCollapsed ? t(n.key) : undefined} onclick={() => (app.view = n.id)}>
              <Icon name={n.icon} size={16} /> {#if !layout.navCollapsed}<span>{t(n.key)}</span>{/if}
            </button>
          </li>
        {/each}
      </ul>
      <div class="foot">
        {#if visitors}
          <span title={t('app.visitors', { names: visitors })}><StatusBadge kind="warn" subtle>{layout.navCollapsed ? '!' : t('app.visitors', { names: visitors })}</StatusBadge></span>
        {/if}
        {#if layout.navCollapsed}
          <span class="pdot {pv.kind}" title={t(pv.label)} role="img" aria-label={t(pv.label)}></span>
        {:else}
          <StatusBadge kind={pv.kind} subtle>{t(pv.label)}</StatusBadge>
          {#if app.info.fake_agent}<span class="small muted">{t('app.fakeAgent')}</span>{/if}
        {/if}
      </div>
    </nav>
    <main class="main">
      {#if mismatch || moving || moveError}
        <div class="owner">
          <Banner kind="warn">
            {t('app.ownerMismatch', { user: app.info.user })}
            {#if moveError}<p>{moveError}</p>{/if}
            <p><Button size="s" loading={moving} onclick={move}>{t('app.ownerMove')}</Button></p>
          </Banner>
        </div>
      {/if}
      {#if app.view === 'home'}<Home />{/if}
      {#if app.view === 'service'}<Service />{/if}
      {#if remoteMounted}<div class="keep" hidden={app.view !== 'remote'}><Remote /></div>{/if}
      {#if app.view === 'network'}<Network />{/if}
      {#if app.view === 'settings'}<Settings />{/if}
    </main>
  {/if}
</div>
<Toaster />

<style>
  .shell { display: grid; grid-template-columns: 200px 1fr; height: 100%; background: var(--bg); position: relative; }
  .shell.collapsed { grid-template-columns: 56px 1fr; }
  .shell:has(> .center), .shell:not(:has(> .side)) { grid-template-columns: 1fr; }
  .drag { position: absolute; inset: 0 0 auto 0; height: 28px; z-index: 5; }
  .shell:not(.mac) .drag { display: none; }
  .center { display: grid; place-items: center; padding: var(--sp-8); }
  .side { display: flex; flex-direction: column; gap: var(--sp-2); padding: var(--sp-3); border-right: 1px solid var(--border); background: var(--surface); }
  .mac .side { padding-top: 40px; }
  .brand { display: flex; align-items: center; gap: var(--sp-2); font-weight: 700; padding: var(--sp-2); }
  .collapsed .side { padding-left: var(--sp-2); padding-right: var(--sp-2); }
  .collapsed .brand { justify-content: center; padding: var(--sp-2) 0; }
  .collapsed .nav { justify-content: center; padding: 8px 0; }
  .collapsed .foot { align-items: center; }
  .fold { display: grid; place-items: center; width: 26px; height: 26px; border: 0; border-radius: var(--radius-s); background: none; color: var(--text-muted); cursor: default; }
  .fold:hover { background: var(--surface-2); color: var(--text); }
  .fold:focus-visible { outline: 2px solid var(--accent); outline-offset: -2px; }
  .pdot { width: 9px; height: 9px; border-radius: 50%; background: var(--text-muted); }
  .pdot.ok { background: var(--ok); }
  .pdot.warn, .pdot.relay { background: var(--warn); }
  .pdot.danger { background: var(--danger); }
  ul { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 2px; }
  .nav {
    width: 100%; display: flex; align-items: center; gap: var(--sp-2); padding: 8px var(--sp-2); border: 0; border-radius: var(--radius-s);
    background: none; color: var(--text); font: inherit; font-size: var(--fs-14); text-align: left; cursor: default;
  }
  .nav:hover { background: var(--surface-2); }
  .nav[aria-current='page'] { background: var(--accent-soft); font-weight: 600; }
  .nav:focus-visible { outline: 2px solid var(--accent); outline-offset: -2px; }
  .foot { margin-top: auto; display: flex; flex-direction: column; gap: var(--sp-1); padding: var(--sp-2); }
  .main { min-width: 0; min-height: 0; height: 100%; overflow: hidden; display: flex; flex-direction: column; }
  .main > :global(*) { min-height: 0; }
  .owner { flex: none; padding: var(--sp-3) var(--sp-4); }
  .mac .main { padding-top: 0; }
  .keep { height: 100%; }
  .keep[hidden] { display: none; }
</style>
