<script lang="ts">
  // 콘솔 껍데기: 왼쪽 사이드바 IA, 묶음 메뉴의 탭 줄, 상단 검색, 본문(경로별 지연 로딩), 연결 끊김 띠, 토스트, 변경 확인.
  // 로그인 전에는 로그인 화면, 관리자가 아닌 사용자는 앱 내려받기 화면만 본다.
  import type { Component } from 'svelte';
  import { Button, ErrorState, Icon, Loading, Toaster, t } from '@sumunjang/ui-shared';
  import { NAV, SUBNAV, installLinkInterceptor, loc, match } from './lib/router.svelte';
  import { live, startLive, stopLive } from './lib/live.svelte';
  import { initSession, session, signOut } from './lib/session.svelte';
  import { applyTheme, prefs } from './lib/prefs.svelte';
  import GlobalSearch from './components/GlobalSearch.svelte';
  import ChangeDialog from './components/ChangeDialog.svelte';
  import Login from './components/Login.svelte';
  import Download from './components/Download.svelte';

  let root: HTMLDivElement | undefined = $state();
  let main: HTMLElement | undefined = $state();
  let search: { focus: () => void } | undefined = $state();
  let navOpen = $state(false);
  initSession();
  const ready = $derived(session.stage === 'ready');

  const m = $derived(match(loc.path));
  const tabs = $derived(m.route ? SUBNAV[m.route.nav] ?? null : null);
  let Page = $state<Component<{ params: Record<string, string> }> | null>(null);
  let loadError = $state<string | null>(null);
  let first = true;

  $effect(() => { if (root) return installLinkInterceptor(root); });
  // 로그인한 동안만 실시간 연결을 연다. 세션을 잃으면 끊는다.
  $effect(() => {
    if (!ready) return;
    startLive();
    return stopLive;
  });

  $effect(() => {
    if (!ready) { Page = null; first = true; return; }
    const r = m.route;
    loadError = null;
    navOpen = false;
    if (!r) { Page = null; return; }
    let cancelled = false;
    r.load().then(
      (mod) => {
        if (cancelled) return;
        Page = mod.default;
        document.title = `${t(`nav.${r.sub ?? r.nav}`)} · sumunjang`;
        // 경로가 바뀌면 본문으로 포커스를 옮겨 스크린 리더가 새 화면을 읽게 한다.
        if (!first) queueMicrotask(() => main?.focus({ preventScroll: true }));
        first = false;
      },
      (e) => { if (!cancelled) loadError = String(e); },
    );
    return () => { cancelled = true; };
  });

  function onkeydown(e: KeyboardEvent) {
    const el = e.target as HTMLElement;
    const typing = el.closest('input, textarea, select, [contenteditable=""], [contenteditable="true"]');
    if (!ready || typing || e.metaKey || e.ctrlKey || e.altKey) return;
    if (e.key === '/') { e.preventDefault(); search?.focus(); }
    else if (e.key === 'n' || e.key === 'N') {
      if (document.querySelector('dialog[open]')) return;
      // 새로 열린 입력칸에 글자 'n'이 들어가지 않게 막는다.
      e.preventDefault();
      // 화면이 'sumunjang:new'를 들으면 새 항목을 연다(예: 출구 규칙 추가).
      window.dispatchEvent(new CustomEvent('sumunjang:new'));
    }
  }

  function toggleTheme() {
    const dark = prefs.theme === 'dark' || (prefs.theme === 'auto' && matchMedia('(prefers-color-scheme: dark)').matches);
    applyTheme(dark ? 'light' : 'dark');
  }
  const darkNow = $derived(prefs.theme === 'dark' || (prefs.theme === 'auto' && typeof matchMedia !== 'undefined' && matchMedia('(prefers-color-scheme: dark)').matches));
</script>

<svelte:window {onkeydown} />

{#if session.stage === 'user'}
<Download standalone name={session.user?.name || session.user?.username} onsignout={() => void signOut()} />
{:else if !ready}
<Login />
{:else}
<div class="shell" data-density="compact" bind:this={root}>
  <a class="skip" href="#main" onclick={(e) => { e.preventDefault(); main?.focus(); }}>{t('shell.skip')}</a>

  <nav class="side" class:open={navOpen} aria-label={t('shell.nav')}>
    <a class="brand" href="/"><Icon name="logo" size={20} /><span>sumunjang</span></a>
    <ul>
      {#each NAV as n (n.id)}
        {@const on = m.route?.nav === n.id}
        <li>
          <a href={n.href} class:on aria-current={on ? 'page' : undefined}>
            <Icon name={n.icon} size={18} /><span>{t(`nav.${n.id}`)}</span>
          </a>
        </li>
      {/each}
    </ul>
    <p class="hint"><kbd>/</kbd> {t('shell.searchHint')} · <kbd>N</kbd> {t('shell.newHint')}</p>
  </nav>
  {#if navOpen}<button class="scrim" aria-label={t('common.close')} onclick={() => (navOpen = false)}></button>{/if}

  <div class="col">
    <header class="top">
      <span class="menu"><Button variant="ghost" icon="menu" label={t('shell.menu')} aria-expanded={navOpen} onclick={() => (navOpen = !navOpen)} /></span>
      <GlobalSearch bind:this={search} />
      <div class="status">
        <span class="srv" role="status">
          {#if live.state === 'open'}
            <span class="ok-t" aria-hidden="true">●</span> {t('shell.serverOk')}{#if live.devices}{' · '}{t('shell.devicesOnline', { online: live.devices.online, total: live.devices.total })}{/if}
          {:else if live.state === 'connecting'}
            <span class="muted" aria-hidden="true">○</span> {t('shell.connecting')}
          {:else}
            <span class="warn-t" aria-hidden="true">▲</span> {t('shell.serverDown')}
          {/if}
        </span>
        <Button variant="ghost" icon={darkNow ? 'sun' : 'moon'} label={darkNow ? t('shell.toLight') : t('shell.toDark')} onclick={toggleTheme} />
        {#if session.admin}<span class="me" title={session.admin.role}><Icon name="user" /> {session.admin.name || session.admin.admin_id}</span>{/if}
        <Button variant="ghost" size="s" onclick={() => void signOut()}>{t('shell.signOut')}</Button>
      </div>
    </header>

    {#if live.state === 'down'}
      <div class="lost" role="status"><Icon name="alert" /> {t('shell.lost')}</div>
    {/if}

    {#if tabs}
      <nav class="subnav" aria-label={t(`nav.${m.route?.nav}`)}>
        {#each tabs as s (s.id)}
          {@const on = m.route?.sub === s.id}
          <a href={s.href} class:on aria-current={on ? 'page' : undefined}>{t(`nav.${s.id}`)}</a>
        {/each}
      </nav>
    {/if}

    <main id="main" bind:this={main} tabindex="-1">
      {#if loadError}
        <ErrorState title={t('shell.loadFailed')} message={t('shell.loadFailedHint')} details={loadError} onretry={() => location.reload()} />
      {:else if !m.route}
        <div class="page"><ErrorState title={t('shell.notFound')} message={loc.path} /></div>
      {:else if Page}
        <Page params={m.params} />
      {:else}
        <div class="page"><Loading /></div>
      {/if}
    </main>
  </div>
</div>

<ChangeDialog />
{/if}

<Toaster />

<style>
  .shell { display: grid; grid-template-columns: 232px minmax(0, 1fr); min-height: 100vh; }
  .skip { position: absolute; left: -9999px; top: 8px; z-index: 100; padding: 8px 12px; background: var(--surface); border-radius: var(--radius-s); box-shadow: var(--shadow-1); }
  .skip:focus { left: 8px; }
  .side {
    position: sticky; top: 0; height: 100vh; overflow-y: auto; display: flex; flex-direction: column;
    background: var(--surface-2); border-right: 1px solid var(--border); padding: var(--sp-4) var(--sp-3);
  }
  .brand { display: flex; align-items: center; gap: var(--sp-2); padding: var(--sp-1) var(--sp-3) var(--sp-4); color: var(--text); text-decoration: none; font-weight: 700; font-size: var(--fs-16); }
  .brand :global(svg) { color: var(--accent); }
  ul { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 2px; }
  ul a {
    display: flex; align-items: center; gap: 10px; padding: 7px var(--sp-3); border-radius: 6px;
    color: var(--text); text-decoration: none; font-size: var(--fs-14);
  }
  ul a :global(svg) { color: var(--text-muted); }
  ul a:hover { background: var(--surface); }
  ul a.on { background: var(--surface); color: var(--accent-text); font-weight: 600; box-shadow: inset 3px 0 0 var(--accent); }
  ul a.on :global(svg) { color: var(--accent); }
  .hint { margin-top: auto; padding: var(--sp-4) var(--sp-3) 0; font-size: var(--fs-12); color: var(--text-muted); }
  .col { display: flex; flex-direction: column; min-width: 0; }
  .top {
    position: sticky; top: 0; z-index: 10; display: flex; align-items: center; gap: var(--sp-3);
    padding: 10px var(--sp-8); background: var(--surface); border-bottom: 1px solid var(--border);
  }
  .menu { display: none; }
  .status { margin-left: auto; display: flex; align-items: center; gap: var(--sp-2); font-size: var(--fs-13); color: var(--text-muted); }
  .srv { white-space: nowrap; }
  .me { display: inline-flex; align-items: center; gap: 4px; color: var(--text); white-space: nowrap; }
  .lost {
    display: flex; align-items: center; gap: var(--sp-2); padding: 6px var(--sp-8);
    background: var(--warn-soft); color: var(--text); border-bottom: 1px solid color-mix(in srgb, var(--warn) 40%, transparent); font-size: var(--fs-13);
  }
  .lost :global(svg) { color: var(--warn); }
  .subnav { display: flex; gap: var(--sp-1); padding: 0 var(--sp-8); border-bottom: 1px solid var(--border); background: var(--surface); overflow-x: auto; }
  .subnav a { padding: 10px var(--sp-3); color: var(--text-muted); text-decoration: none; font-size: var(--fs-14); white-space: nowrap; border-bottom: 2px solid transparent; margin-bottom: -1px; }
  .subnav a:hover { color: var(--text); }
  .subnav a.on { color: var(--accent-text); border-bottom-color: var(--accent); font-weight: 600; }
  main { flex: 1; min-width: 0; }
  main:focus { outline: none; }
  .scrim { display: none; }
  @media (max-width: 900px) {
    .shell { grid-template-columns: minmax(0, 1fr); }
    .side { position: fixed; left: 0; top: 0; z-index: 30; width: 260px; transform: translateX(-100%); transition: transform var(--dur); box-shadow: var(--shadow-2); }
    .side.open { transform: none; }
    .scrim { display: block; position: fixed; inset: 0; z-index: 20; background: rgb(30 36 34 / 0.35); border: 0; }
    .menu { display: inline-flex; }
    .top { padding: 8px var(--sp-4); }
    .srv { display: none; }
    .lost { padding: 6px var(--sp-4); }
    .subnav { padding: 0 var(--sp-4); }
  }
</style>
