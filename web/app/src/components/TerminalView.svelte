<script lang="ts">
  // SSH 터미널: xterm.js ↔ term-cli 세션. 출력은 Tauri channel로 날 바이트, 입력은 term_write.
  import '@xterm/xterm/css/xterm.css';
  import { onDestroy } from 'svelte';
  import { api, errText } from '../lib/api';
  import { toBytes } from '../lib/logic';
  import type { ConnCreds } from '../lib/types';
  import { t } from '@sumunjang/ui-shared';
  import SftpPanel from './SftpPanel.svelte';

  let {
    nodeId,
    creds,
    fontSize = 13,
    active = true,
    companion = false,
    onclosed,
    onopened,
    onfailed,
  }: {
    nodeId: string;
    creds: ConnCreds;
    fontSize?: number;
    active?: boolean;
    /** Sumunjang Remote 화면 옆의 SSH(같은 노드를 SSH로 하나 더 연다). */
    companion?: boolean;
    onclosed: (reason: string | null) => void;
    onopened?: () => void;
    onfailed?: (message: string) => void;
  } = $props();

  let host: HTMLDivElement | undefined = $state();
  let sid: number | null = $state(null);
  let live = $state(false);
  let closed = false;

  // SSH 옆 SFTP 패널. 처음에는 닫혀 있고 필요할 때만 연다(열고 닫은 상태는 저장하지 않는다).
  // 닫혀 있어도 파일을 터미널로 끌어다 놓으면 올린다. 너비는 다음 실행에도 남는다.
  const SFTP_WIDTH = 'sumunjang.sftpWidth';
  let showSftp = $state(false);
  let sftpWidth = $state(Math.min(600, Math.max(180, Number(localStorage.getItem(SFTP_WIDTH)) || 280)));

  // 접속하면 SFTP를 한 번 열어 본다. 서버가 지원하지 않으면 패널을 접은 채로 둔다.
  let sftp = $state<{ state: 'checking' } | { state: 'ok'; home: string } | { state: 'none'; why: string }>({ state: 'checking' });

  async function probeSftp(id: number) {
    try {
      const home = await api.fsOpen(id);
      if (sid === id) sftp = { state: 'ok', home };
    } catch (e) {
      if (sid === id) sftp = { state: 'none', why: errText(e) };
    }
  }

  function toggleSftp() {
    if (sftp.state !== 'ok') return;
    showSftp = !showSftp;
  }

  function dragSplit(ev: PointerEvent) {
    const el = ev.currentTarget as HTMLElement;
    el.setPointerCapture(ev.pointerId);
    const start = ev.clientX;
    const from = sftpWidth;
    const move = (e: PointerEvent) => (sftpWidth = Math.min(600, Math.max(180, from + e.clientX - start)));
    const up = () => {
      el.removeEventListener('pointermove', move);
      el.removeEventListener('pointerup', up);
      localStorage.setItem(SFTP_WIDTH, String(sftpWidth));
    };
    el.addEventListener('pointermove', move);
    el.addEventListener('pointerup', up);
  }
  let dispose: (() => void) | null = null;
  let fit: (() => void) | null = null;

  $effect(() => {
    if (!host) return;
    let cancelled = false;
    const el = host;
    const setup = async () => {
      const [{ Terminal }, { FitAddon }] = await Promise.all([import('@xterm/xterm'), import('@xterm/addon-fit')]);
      // 글꼴이 늦게 오면 xterm이 글자 폭을 잘못 재서 줄이 어긋난다. 글꼴과 배치가 끝난 뒤에 만든다.
      // requestAnimationFrame은 창이 가려져 있으면 멈추므로 쓰지 않는다. 글꼴은 최대 1초만 기다린다.
      await Promise.race([document.fonts?.ready, new Promise((r) => setTimeout(r, 1000))]);
      await new Promise((r) => setTimeout(r, 0));
      if (cancelled) return;
      const css = getComputedStyle(document.documentElement);
      const term = new Terminal({
        fontSize,
        fontFamily: css.getPropertyValue('--font-mono').trim() || 'monospace',
        cursorBlink: true,
        scrollback: 5000,
        allowProposedApi: false,
        theme: { background: '#1b1d21', foreground: '#e6e6e6' },
      });
      const fitter = new FitAddon();
      term.loadAddon(fitter);
      term.open(el);
      fitter.fit();
      fit = () => {
        if (!el.offsetParent || el.clientWidth === 0 || el.clientHeight === 0) return; // 숨은 탭은 크기를 재지 않는다
        fitter.fit();
      };

      const ro = new ResizeObserver(() => fit?.());
      ro.observe(el);
      const subs = [
        term.onData((d) => {
          if (sid !== null) api.termWrite(sid, d).catch(() => undefined);
        }),
        term.onResize(({ cols, rows }) => {
          if (sid !== null) api.termResize(sid, cols, rows).catch(() => undefined);
        }),
      ];
      dispose = () => {
        ro.disconnect();
        subs.forEach((s) => s.dispose());
        term.dispose();
      };

      try {
        const open = companion ? api.termOpenCompanion : api.termOpen;
        const opened = await open(
          nodeId,
          creds,
          term.cols,
          term.rows,
          (m) => term.write(toBytes(m)),
          (ev) => {
            if (ev.type === 'closed' && !closed) {
              closed = true;
              live = false;
              term.write(`\r\n\x1b[90m[${ev.reason ?? '세션 종료'}]\x1b[0m\r\n`);
              onclosed(ev.reason);
            }
          },
        );
        sid = opened.sid;
        live = opened.kind === 'terminal';
        if (live) void probeSftp(opened.sid);
        // 여는 동안 창 크기가 바뀌었을 수 있다. 지금 크기를 서버에 다시 알린다.
        fit?.();
        api.termResize(sid, term.cols, term.rows).catch(() => undefined);
        term.focus();
        onopened?.();
      } catch (e) {
        closed = true;
        term.write(`\x1b[31m${errText(e)}\x1b[0m\r\n`);
        onclosed(errText(e));
        onfailed?.(errText(e));
      }
    };
    // 터미널을 만들다 실패하면(모듈 로드 등) 빈 탭으로 두지 않고 이유를 보인다.
    setup().catch((e) => {
      if (cancelled || closed) return;
      closed = true;
      el.textContent = `터미널을 열지 못했습니다: ${errText(e)}`;
      el.classList.add('fail');
      onclosed(errText(e));
    });
    return () => {
      cancelled = true;
    };
  });

  // 탭이 다시 보이면 크기를 맞춘다.
  $effect(() => {
    if (active) queueMicrotask(() => fit?.());
  });

  onDestroy(() => {
    if (sid !== null && sftp.state === 'ok') api.fsClose(sid).catch(() => undefined);
    if (sid !== null && !closed) api.termClose(sid).catch(() => undefined);
    dispose?.();
  });
</script>

<div class="tv">
  {#if live}
    <div class="bar">
      <button
        class="tog"
        class:on={sftp.state === 'ok' && showSftp}
        aria-pressed={sftp.state === 'ok' && showSftp}
        disabled={sftp.state !== 'ok'}
        title={sftp.state === 'none' ? t('sftp.unsupported', { why: sftp.why }) : sftp.state === 'checking' ? t('sftp.opening') : t('sftp.toggleHint')}
        onclick={toggleSftp}
      >{showSftp && sftp.state === 'ok' ? '◂' : '▸'} {t('sftp.toggle')}</button>
      {#if sftp.state === 'checking'}<span class="note">{t('sftp.opening')}</span>{/if}
      {#if sftp.state === 'none'}<span class="note" title={sftp.why}>{t('sftp.unsupportedShort')}</span>{/if}
    </div>
  {/if}
  <div class="body">
    {#if live && sid !== null && sftp.state === 'ok'}
      <!-- 닫혀 있어도 붙여 둔다: 파일을 끌어다 놓으면 올릴 수 있어야 한다. -->
      <div class="side" style:width="{sftpWidth}px" style:display={showSftp ? undefined : 'none'}><SftpPanel {sid} home={sftp.home} {active} visible={showSftp} /></div>
      {#if showSftp}
        <!-- svelte-ignore a11y_no_static_element_interactions -->
        <div class="split" role="separator" aria-orientation="vertical" aria-label={t('sftp.resize')} onpointerdown={dragSplit}></div>
      {/if}
    {/if}
    <div class="term" bind:this={host}></div>
  </div>
</div>

<style>
  .tv { display: flex; flex-direction: column; width: 100%; height: 100%; }
  .bar { display: flex; align-items: center; gap: 4px; padding: 2px 6px; background: var(--surface); border-bottom: 1px solid var(--border); }
  .tog { font-size: var(--fs-12); padding: 1px 8px; border: 1px solid var(--border); border-radius: var(--radius-s, 4px); background: transparent; color: inherit; cursor: pointer; }
  .tog:disabled { opacity: 0.45; cursor: default; }
  .note { font-size: var(--fs-12); color: var(--muted, #888); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .tog.on { background: var(--selected, rgba(76, 141, 255, 0.2)); border-color: var(--accent, #4c8dff); }
  .body { flex: 1; min-height: 0; display: flex; }
  .side { flex: none; min-width: 0; height: 100%; }
  .split { flex: none; width: 5px; cursor: col-resize; background: var(--border); touch-action: none; }
  .split:hover { background: var(--accent, #4c8dff); }
  .term { flex: 1; min-width: 0; height: 100%; background: #1b1d21; padding: 6px; box-sizing: border-box; }
  .term :global(.xterm) { height: 100%; }
  .term:global(.fail) { color: #ff8a80; font-family: var(--font-mono); font-size: 13px; padding: 12px; }
</style>
