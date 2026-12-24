<script lang="ts">
  // 원격 화면(방식 a): Rust가 보내는 갱신 사각형을 canvas에 putImageData로 그린다.
  // proto 'rdp': IronRDP(apps/sumunjang-app/src/rdp.rs). 'sumunjang': Sumunjang Remote(src/sumunjang.rs).
  //   Sumunjang Remote는 실제 화면을 나눠 보는 것이라 원격 해상도를 바꾸지 않고, 장치 픽셀 크기를 알려 그만큼 줄여 받는다.
  // - 크기: 화면 영역 크기로 접속하고, 영역이 바뀌면 rdp_resize로 원격 해상도를 맞춘다(Display Control).
  //   서버가 해상도를 못 바꾸면 비율을 지켜 영역에 맞춰 늘이거나 줄여 보인다.
  // - 전체화면: 앱 창을 OS 전체화면으로 바꾸고 원격 화면이 창 전체를 덮는다. Ctrl+Alt+Enter(mstsc와 같음)로 켜고 끈다.
  // 입력은 한 애니메이션 프레임 동안 모아 rdp_input 한 번으로 보낸다.
  import { onDestroy } from 'svelte';
  import { t, toast } from '@sumunjang/ui-shared';
  import { api, errText } from '../lib/api';
  import { keyInput, nextMonitor, orderMonitors, parseFrame, remotePoint, toBytes, wheelInput } from '../lib/logic';
  import TerminalView from './TerminalView.svelte';
  import type { ConnCreds, MonitorInfo, RdpInput } from '../lib/types';

  let {
    proto = 'rdp',
    nodeId,
    creds,
    active = true,
    onclosed,
    onopened,
    onfailed,
  }: {
    proto?: 'rdp' | 'sumunjang';
    nodeId: string;
    creds: ConnCreds;
    active?: boolean;
    onclosed: (reason: string | null) => void;
    onopened?: () => void;
    onfailed?: (message: string) => void;
  } = $props();

  // 프로토콜별 명령. 입력·프레임 형식은 같다.
  const ops = $derived(
    proto === 'sumunjang'
      ? { open: api.sumunjangOpen, input: api.sumunjangInput, resize: api.sumunjangResize, close: api.sumunjangClose, scale: () => window.devicePixelRatio || 1, min: [200, 200] }
      : { open: api.rdpOpen, input: api.rdpInput, resize: api.rdpResize, close: api.rdpClose, scale: () => 1, min: [640, 480] },
  );

  let box: HTMLDivElement | undefined = $state();
  let canvas: HTMLCanvasElement | undefined = $state();
  let status = $state<'connecting' | 'live' | 'closed'>('connecting');
  let message = $state('');
  let full = $state(false);
  let sid: number | null = null;
  // Sumunjang Remote 화면 아래의 SSH·SFTP 패널. 처음에는 닫혀 있고, 연 뒤에는 세션을 이어 둔 채 숨기거나 보인다.
  // 같은 노드·자격 증명으로 SSH를 하나 더 연다(SFTP는 그 SSH 위에서 열린다). 닫으면 세션을 끝낸다.
  const DOCK_HEIGHT = 'sumunjang.dockHeight';
  let dock = $state<'closed' | 'open' | 'hidden'>('closed');
  let dockHeight = $state(Math.min(700, Math.max(140, Number(localStorage.getItem(DOCK_HEIGHT)) || 260)));
  function toggleDock() {
    dock = dock === 'open' ? 'hidden' : 'open';
  }
  function closeDock() {
    dock = 'closed';
  }
  function dragDock(ev: PointerEvent) {
    const el = ev.currentTarget as HTMLElement;
    el.setPointerCapture(ev.pointerId);
    const start = ev.clientY;
    const from = dockHeight;
    const move = (e: PointerEvent) => (dockHeight = Math.min(700, Math.max(140, from - (e.clientY - start))));
    const up = () => {
      el.removeEventListener('pointermove', move);
      el.removeEventListener('pointerup', up);
      localStorage.setItem(DOCK_HEIGHT, String(dockHeight));
    };
    el.addEventListener('pointermove', move);
    el.addEventListener('pointerup', up);
  }
  // Sumunjang Remote: 원격 모니터들(버전 6 에이전트만 알린다). 연결마다 마지막에 본 모니터를 기억해 다음에도 그것을 연다.
  let monitors = $state<MonitorInfo[]>([]);
  let currentMonitor = $state('');
  let monitorRestored = false;
  const ordered = $derived(orderMonitors(monitors));
  const monitorKey = () => `sumunjang.monitor.${nodeId}`;
  function selectMonitor(name: string) {
    if (sid === null || !name) return;
    currentMonitor = name;
    localStorage.setItem(monitorKey(), name);
    api.sumunjangSelectMonitor(sid, name).catch((e) => toast(errText(e), { kind: 'danger' }));
    canvas?.focus();
  }
  function onMonitors(list: MonitorInfo[], current: string) {
    monitors = list;
    currentMonitor = current;
    if (monitorRestored) return;
    monitorRestored = true;
    const want = localStorage.getItem(monitorKey());
    if (want && want !== current && list.some((m) => m.name === want) && sid !== null) {
      currentMonitor = want;
      api.sumunjangSelectMonitor(sid, want).catch(() => undefined);
    }
  }
  let size = $state({ w: 0, h: 0 });
  let view = $state({ w: 0, h: 0 }); // 화면 영역 크기(CSS px)
  let queue: RdpInput[] = [];
  let raf = 0;
  let resizeTimer: ReturnType<typeof setTimeout> | undefined;
  let sentSize = { w: 0, h: 0 };

  // canvas를 영역 안에 비율을 지켜 맞춘 크기.
  const fit = $derived.by(() => {
    if (!size.w || !view.w || !view.h) return null;
    const s = Math.min(view.w / size.w, view.h / size.h);
    return { w: Math.floor(size.w * s), h: Math.floor(size.h * s) };
  });

  function flush() {
    raf = 0;
    if (sid === null || queue.length === 0) return;
    const batch = queue;
    queue = [];
    ops.input(sid, batch).catch(() => undefined);
  }

  function push(ev: RdpInput) {
    // 연속 이동은 마지막 것만 보낸다.
    if (ev.type === 'move' && queue.at(-1)?.type === 'move') queue[queue.length - 1] = ev;
    else queue.push(ev);
    // 창이 가려져 requestAnimationFrame이 멈춰도 입력이 쌓이지 않게 시간으로도 보낸다.
    if (!raf) raf = window.setTimeout(flush, 16);
  }

  function draw(m: unknown) {
    const f = parseFrame(toBytes(m));
    if (!f || !canvas) return;
    const ctx = canvas.getContext('2d')!;
    if (canvas.width !== f.fullW || canvas.height !== f.fullH) {
      // 크기를 바꾸면 canvas가 비워진다. 새 그림이 다 덮을 때까지 앞 그림을 늘이거나 줄여 남겨 검게 깜빡이지 않게 한다.
      const old = canvas.width && canvas.height ? document.createElement('canvas') : null;
      if (old) {
        old.width = canvas.width;
        old.height = canvas.height;
        old.getContext('2d')!.drawImage(canvas, 0, 0);
      }
      canvas.width = f.fullW;
      canvas.height = f.fullH;
      if (old) ctx.drawImage(old, 0, 0, f.fullW, f.fullH);
      size = { w: f.fullW, h: f.fullH };
    }
    status = 'live';
    ctx.putImageData(new ImageData(new Uint8ClampedArray(f.rgba), f.w, f.h), f.x, f.y);
  }

  /** 원격 해상도 요청(짝수 폭). 같은 크기는 다시 보내지 않는다. */
  function requestSize() {
    if (sid === null || !view.w || !view.h) return;
    const k = ops.scale();
    const w = Math.floor(view.w * k) & ~1;
    const h = Math.floor(view.h * k);
    if (w === sentSize.w && h === sentSize.h) return;
    sentSize = { w, h };
    ops.resize(sid, w, h).catch(() => undefined);
  }

  async function setFull(on: boolean) {
    full = on;
    try {
      await api.setFullscreen(on);
    } catch {
      /* 창 API가 없으면(브라우저 미리보기) 창 안에서만 덮는다 */
    }
    canvas?.focus();
  }

  // 화면 영역 크기를 잰다. 처음 0이 아닌 크기가 나오면 그 크기로 접속한다.
  $effect(() => {
    if (!box) return;
    const el = box;
    const ro = new ResizeObserver(() => {
      const w = el.clientWidth;
      const h = el.clientHeight;
      if (!w || !h) return; // 숨은 탭
      view = { w, h };
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(requestSize, 300);
    });
    ro.observe(el);
    return () => ro.disconnect();
  });

  let started = false;
  $effect(() => {
    if (started || !canvas || !view.w) return;
    started = true;
    const k = ops.scale();
    const w = Math.max(ops.min[0], Math.floor(view.w * k) & ~1);
    const h = Math.max(ops.min[1], Math.floor(view.h * k));
    sentSize = { w, h };
    ops
      .open(nodeId, creds, w, h, draw, (ev) => {
        if (ev.type === 'notice') {
          if (active) toast(ev.text, { kind: 'ok' });
          return;
        }
        if (ev.type === 'monitors') {
          onMonitors(ev.list, ev.current);
          return;
        }
        if (ev.type === 'closed') {
          const neverShown = status === 'connecting';
          status = 'closed';
          message = ev.reason ?? '';
          // 화면이 뜨기 전에 로그인이 거절되면 저장된 비밀번호가 틀린 것이다. 다시 묻게 한다.
          if (neverShown && message.startsWith('로그인 실패:')) onfailed?.(message);
          sid = null;
          if (full) void setFull(false);
          onclosed(ev.reason);
        }
      })
      .then((o) => {
        sid = o.sid;
        onopened?.();
        requestSize(); // 여는 동안 영역 크기가 바뀌었으면 맞춘다
      })
      .catch((e) => {
        status = 'closed';
        message = errText(e);
        onclosed(message);
        onfailed?.(message);
      });
  });

  $effect(() => {
    if (!canvas) return;
    const c = canvas;
    // 캔버스에 키보드 포커스를 줄 수 있게 한다(원격 화면이라 모든 키를 원격으로 보낸다).
    c.tabIndex = 0;
    const pos = (e: MouseEvent) => remotePoint(e.clientX, e.clientY, c.getBoundingClientRect(), size.w || c.width, size.h || c.height);
    const onMove = (e: PointerEvent) => push({ type: 'move', ...pos(e) });
    const onDown = (e: PointerEvent) => {
      c.focus();
      c.setPointerCapture(e.pointerId);
      push({ type: 'move', ...pos(e) });
      push({ type: 'button', button: e.button, down: true });
      e.preventDefault();
    };
    const onUp = (e: PointerEvent) => {
      push({ type: 'move', ...pos(e) });
      push({ type: 'button', button: e.button, down: false });
    };
    const onWheel = (e: WheelEvent) => {
      const w = wheelInput(e.deltaX, e.deltaY, e.deltaMode);
      if (w) push(w);
      e.preventDefault();
    };
    const onKey = (e: KeyboardEvent) => {
      e.preventDefault();
      // Ctrl+Alt+Enter: 전체화면 켜고 끄기(원격으로 보내지 않는다).
      if (e.code === 'Enter' && e.ctrlKey && e.altKey) {
        if (e.type === 'keydown' && !e.repeat) {
          push({ type: 'releaseall' });
          void setFull(!full);
        }
        return;
      }
      // Ctrl+Alt+←/→: 옆 원격 모니터로(모니터가 여럿일 때만, 원격으로 보내지 않는다).
      if ((e.code === 'ArrowLeft' || e.code === 'ArrowRight') && e.ctrlKey && e.altKey && monitors.length > 1) {
        if (e.type === 'keydown') {
          push({ type: 'releaseall' });
          const next = nextMonitor(monitors, currentMonitor, e.code === 'ArrowRight' ? 1 : -1);
          if (next) selectMonitor(next);
        }
        return;
      }
      const k = keyInput(e.code, e.type === 'keydown', e.repeat);
      if (k) push(k);
    };
    const onBlur = () => push({ type: 'releaseall' });
    const onMenu = (e: Event) => e.preventDefault();
    c.addEventListener('pointermove', onMove);
    c.addEventListener('pointerdown', onDown);
    c.addEventListener('pointerup', onUp);
    c.addEventListener('wheel', onWheel, { passive: false });
    c.addEventListener('keydown', onKey);
    c.addEventListener('keyup', onKey);
    c.addEventListener('blur', onBlur);
    c.addEventListener('contextmenu', onMenu);
    return () => {
      c.removeEventListener('pointermove', onMove);
      c.removeEventListener('pointerdown', onDown);
      c.removeEventListener('pointerup', onUp);
      c.removeEventListener('wheel', onWheel);
      c.removeEventListener('keydown', onKey);
      c.removeEventListener('keyup', onKey);
      c.removeEventListener('blur', onBlur);
      c.removeEventListener('contextmenu', onMenu);
    };
  });

  // OS 쪽에서(초록 버튼, ⌃⌘F) 전체화면을 끝내면 덮기도 끝낸다.
  $effect(() => {
    if (!full) return;
    // 전환 애니메이션 동안은 아직 꺼진 것으로 보인다. 켜진 것을 한 번 본 뒤에 꺼지면 그때 따른다.
    let seenOn = false;
    const check = () => {
      api
        .isFullscreen()
        .then((on) => {
          if (on) seenOn = true;
          else if (seenOn && full) full = false;
        })
        .catch(() => undefined);
    };
    const h = setInterval(check, 1000);
    return () => clearInterval(h);
  });

  $effect(() => {
    if (!active && sid !== null) {
      push({ type: 'releaseall' });
      if (full) void setFull(false);
    }
  });

  function cad() {
    push({ type: 'cad' });
    canvas?.focus();
  }

  // Sumunjang Remote: 화면에 끌어다 놓은 파일을 원격 클립보드로 보낸다(원격에서 Ctrl+V로 붙여넣는다).
  $effect(() => {
    if (proto !== 'sumunjang' || !active) return;
    let off: (() => void) | undefined;
    let gone = false;
    void api
      .onFileDrop((paths, x, y) => {
        if (sid === null || !paths.length || !box) return;
        const r = box.getBoundingClientRect();
        if (x < r.left || x > r.right || y < r.top || y > r.bottom) return;
        api.sumunjangSendFiles(sid, paths).catch((e) => toast(errText(e), { kind: 'danger' }));
      })
      .then((f) => (gone ? f() : (off = f)));
    return () => {
      gone = true;
      off?.();
    };
  });

  onDestroy(() => {
    clearTimeout(raf);
    clearTimeout(resizeTimer);
    if (full) api.setFullscreen(false).catch(() => undefined);
    if (sid !== null) ops.close(sid).catch(() => undefined);
  });
</script>

<div class="rdp" class:full>
  <div class="bar">
    <span class="small muted">{status === 'connecting' ? t('rdp.connecting') : status === 'live' ? t('rdp.live') : t('rdp.closed')}</span>
    {#if size.w}<span class="small muted mono">{size.w}×{size.h}</span>{/if}
    {#if message}<span class="small mono msg" title={message}>{message}</span>{/if}
    {#if proto === 'sumunjang' && status === 'live'}<span class="small muted hint" title={t('rdp.dropHint')}>{t('rdp.dropHint')}</span>{/if}
    <span class="grow"></span>
    {#if proto === 'sumunjang' && status === 'live' && ordered.length > 1}
      <div class="monitors" role="group" aria-label={t('rdp.monitors')}>
        {#each ordered as m, i (m.name)}
          <button
            class="mini"
            class:on={m.name === currentMonitor}
            aria-pressed={m.name === currentMonitor}
            aria-label={t('rdp.monitor', { n: i + 1 })}
            title={t('rdp.monitorHint', { size: `${m.w}×${m.h}`, primary: m.primary ? t('rdp.primary') : '' })}
            onclick={() => selectMonitor(m.name)}
          >{i + 1}{#if m.primary}<span class="star" aria-hidden="true">•</span>{/if}</button>
        {/each}
      </div>
    {/if}
    <!-- 비밀번호 없이 들어간 세션은 화면만 열린다. -->
    {#if proto === 'sumunjang' && status === 'live' && !creds.own}
      <button class="mini" class:on={dock === 'open'} aria-pressed={dock === 'open'} onclick={toggleDock} title={t('rdp.dockHint')}>{t('rdp.dock')}</button>
    {/if}
    <button class="mini" onclick={cad} disabled={status !== 'live'}>Ctrl+Alt+Del</button>
    <button class="mini" onclick={() => setFull(!full)} disabled={status === 'closed'} title={t('rdp.fullHint')}>
      {full ? t('rdp.exitFullscreen') : t('rdp.fullscreen')}
    </button>
  </div>
  <div class="box" bind:this={box}>
    <canvas bind:this={canvas} aria-label={t('rdp.canvas')} style:width={fit ? `${fit.w}px` : null} style:height={fit ? `${fit.h}px` : null}></canvas>
  </div>
  {#if proto === 'sumunjang' && dock !== 'closed'}
    <div class="dock" hidden={dock === 'hidden'}>
      <!-- svelte-ignore a11y_no_static_element_interactions -->
      <div class="dsplit" role="separator" aria-orientation="horizontal" aria-label={t('rdp.dockResize')} onpointerdown={dragDock}></div>
      <div class="dhead">
        <span class="small">{t('rdp.dock')}</span>
        <span class="grow"></span>
        <button class="mini" onclick={closeDock}>{t('rdp.dockClose')}</button>
      </div>
      <div class="dbody" style:height="{dockHeight}px">
        <TerminalView {nodeId} {creds} companion active={active && dock === 'open'} onclosed={() => undefined} />
      </div>
    </div>
  {/if}
</div>

<style>
  .rdp { display: flex; flex-direction: column; height: 100%; background: #111; }
  .rdp.full { position: fixed; inset: 0; z-index: 1000; }
  .bar { display: flex; align-items: center; gap: var(--sp-2); padding: 4px var(--sp-2); background: var(--surface); border-bottom: 1px solid var(--border); }
  /* 전체화면에서는 막대를 숨겼다가 화면 위쪽에 마우스를 올리면 보인다. */
  .rdp.full .bar { position: absolute; top: 0; left: 50%; transform: translate(-50%, -100%); min-width: 420px; border: 1px solid var(--border); border-top: 0; border-radius: 0 0 var(--radius-m) var(--radius-m); transition: transform 0.15s; z-index: 1; }
  .rdp.full .bar::after { content: ''; position: absolute; left: 0; right: 0; top: 100%; height: 6px; }
  .rdp.full .bar:hover, .rdp.full .bar:focus-within { transform: translate(-50%, 0); }
  /* 좁은 창에서도 막대는 한 줄: 단추와 상태는 줄바꿈하지 않고, 끌어놓기 안내만 줄어든다. */
  .bar > * { flex: none; white-space: nowrap; }
  .bar > .hint { flex: 0 1 auto; min-width: 0; overflow: hidden; text-overflow: ellipsis; }
  .bar > .grow { flex: 1 1 0; }
  .msg { flex: 1; min-width: 0; color: var(--danger-text); white-space: normal; overflow-wrap: anywhere; user-select: text; }
  .mini { font: inherit; font-size: var(--fs-12); padding: 2px 8px; border: 1px solid var(--control-border); border-radius: var(--radius-s); background: var(--surface-2); color: var(--text); }
  .monitors { display: flex; gap: 2px; }
  .monitors .mini { min-width: 26px; position: relative; }
  .star { position: absolute; top: -3px; right: 2px; font-size: 10px; color: var(--accent); }
  .mini.on { background: var(--selected, rgba(76, 141, 255, 0.2)); border-color: var(--accent); }
  .dock { flex: none; display: flex; flex-direction: column; background: var(--surface); }
  .dock[hidden] { display: none; }
  .dsplit { height: 5px; cursor: row-resize; background: var(--border); touch-action: none; }
  .dsplit:hover { background: var(--accent, #4c8dff); }
  .dhead { display: flex; align-items: center; gap: var(--sp-2); padding: 2px var(--sp-2); border-bottom: 1px solid var(--border); }
  .dbody { min-height: 0; }
  .rdp.full .dock { display: none; }
  .box { flex: 1; min-height: 0; display: grid; place-items: center; overflow: hidden; }
  canvas { display: block; outline: none; cursor: default; image-rendering: auto; }
  canvas:focus-visible { box-shadow: 0 0 0 2px var(--accent); }
</style>
