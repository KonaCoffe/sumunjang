<script lang="ts">
  // SSH 터미널 옆 SFTP 목록: 같은 호스트·자격 증명으로 따로 연 SFTP를 보인다.
  // 올리기: 파일을 끌어다 놓으면 지금 폴더에 올린다(폴더 줄 위에 놓으면 그 폴더, 패널이 닫혀 있으면 터미널 위에 놓아도 된다).
  // 받기: 두 번 누르면 다운로드 폴더로 받고, 줄을 탐색기·바탕화면으로 끌어내면 그 자리에 받는다.
  import { Button, Icon, t, toast } from '@sumunjang/ui-shared';
  import { api, errText } from '../lib/api';
  import { fmtSize, joinPath, parentPath } from '../lib/logic';
  import type { FileEntry, FsProgress } from '../lib/types';

  let { sid, home, active = true, visible = true }: { sid: number; home: string; active?: boolean; visible?: boolean } = $props();

  // 끌어내기: 파일은 누르는 순간 임시 폴더에 받아 두고(작은 파일만), 끌기 시작하면 그 경로를 OS에 넘긴다.
  const STAGE_AUTO = 64 * 1024 * 1024;
  const staged = new Map<string, string>();
  const staging = new Map<string, Promise<string>>();
  let pressed = false;
  let dragging = false;
  let dropRow = $state<string | null>(null);

  let path = $state('');
  let entries: FileEntry[] = $state([]);
  let selected = $state<string | null>(null);
  let loading = $state(false);
  let error = $state<string | null>(null);
  let transfer = $state<{ label: string; done: number; total: number } | null>(null);
  let lastDownload = $state<string | null>(null);
  let box: HTMLDivElement | undefined = $state();
  let dragOver = $state(false);
  let gen = 0;

  async function go(to: string) {
    const mine = ++gen;
    loading = true;
    error = null;
    try {
      const list = await api.fsList(sid, to);
      if (mine !== gen) return;
      entries = list;
      path = to;
      selected = null;
      staged.clear();
    } catch (e) {
      if (mine === gen) error = errText(e);
    } finally {
      if (mine === gen) loading = false;
    }
  }

  // 처음에는 홈 폴더를 보인다. SFTP는 터미널 쪽에서 이미 열어 두었다.
  $effect(() => {
    void go(home);
  });

  function progress(label: string) {
    return (p: FsProgress) => (transfer = { label, done: p.done, total: p.total });
  }

  async function download(e: FileEntry) {
    if (transfer) return;
    transfer = { label: t('sftp.downloading', { name: e.name }), done: 0, total: 0 };
    try {
      const local = await api.fsDownload(sid, joinPath(path, e.name), progress(t('sftp.downloading', { name: e.name })));
      lastDownload = local;
      toast(t('sftp.downloaded', { name: e.name }), { kind: 'ok' });
    } catch (err) {
      toast(errText(err), { kind: 'danger' });
    } finally {
      transfer = null;
    }
  }

  function stage(e: FileEntry): Promise<string> {
    const remote = joinPath(path, e.name);
    const have = staged.get(remote);
    if (have) return Promise.resolve(have);
    let p = staging.get(remote);
    if (!p) {
      p = api
        .fsStage(sid, remote, () => undefined)
        .then((local) => {
          staged.set(remote, local);
          return local;
        })
        .finally(() => staging.delete(remote));
      staging.set(remote, p);
    }
    return p;
  }

  function rowDown(e: FileEntry) {
    pressed = true;
    selected = e.name;
    if (!e.isDir && e.size <= STAGE_AUTO) stage(e).catch(() => undefined);
  }

  async function rowDrag(ev: DragEvent, e: FileEntry) {
    // 브라우저 자체 끌기는 쓰지 않고, 받아 둔 파일로 OS 끌기를 시작한다.
    ev.preventDefault();
    if (dragging) return;
    dragging = true;
    try {
      let local = staged.get(joinPath(path, e.name));
      if (!local) {
        transfer = { label: t('sftp.staging', { name: e.name }), done: 0, total: 0 };
        local = await stage(e);
        transfer = null;
        if (!pressed) {
          toast(t('sftp.staged', { name: e.name }), { kind: 'ok' });
          return;
        }
      }
      await api.dragOut([local]);
    } catch (err) {
      toast(errText(err), { kind: 'danger' });
    } finally {
      transfer = null;
      dragging = false;
    }
  }

  // 끌고 있는 곳 아래의 폴더 줄(이름). 없으면 null.
  function rowAt(x: number, y: number): string | null {
    if (!box || !visible) return null;
    for (const li of box.querySelectorAll<HTMLElement>('li[data-dir]')) {
      const r = li.getBoundingClientRect();
      if (x >= r.left && x <= r.right && y >= r.top && y <= r.bottom) return li.dataset.dir ?? null;
    }
    return null;
  }

  async function upload(paths: string[], into?: string) {
    if (transfer || !path) return;
    const dir = into ?? path;
    for (const local of paths) {
      const name = local.split(/[\\/]/).pop() ?? local;
      transfer = { label: t('sftp.uploading', { name }), done: 0, total: 0 };
      try {
        await api.fsUpload(sid, local, dir, progress(t('sftp.uploading', { name })));
        toast(t('sftp.uploaded', { name }), { kind: 'ok' });
      } catch (err) {
        toast(errText(err), { kind: 'danger' });
        break;
      } finally {
        transfer = null;
      }
    }
    staged.clear();
    if (path === dir) await go(dir);
    else if (into) await go(path);
  }

  function activate(e: FileEntry) {
    if (e.isDir) void go(joinPath(path, e.name));
    else void download(e);
  }

  function onKey(ev: KeyboardEvent) {
    const cur = entries.find((e) => e.name === selected);
    if (ev.key === 'Enter' && cur) {
      ev.preventDefault();
      activate(cur);
    } else if (ev.key === 'Backspace') {
      ev.preventDefault();
      void go(parentPath(path));
    } else if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp') {
      ev.preventDefault();
      const i = entries.findIndex((e) => e.name === selected);
      const next = ev.key === 'ArrowDown' ? Math.min(entries.length - 1, i + 1) : Math.max(0, i - 1);
      selected = entries[next]?.name ?? null;
    }
  }

  // 창에 끌어다 놓은 파일을 올린다. 패널이 보이면 패널 위(또는 폴더 줄 위)에, 닫혀 있으면 어디에 놓아도 올린다.
  $effect(() => {
    if (!active) return;
    let offDrop: (() => void) | undefined;
    let offOver: (() => void) | undefined;
    let offLeave: (() => void) | undefined;
    let gone = false;
    const inside = (x: number, y: number) => {
      if (!box) return false;
      const r = box.getBoundingClientRect();
      return x >= r.left && x <= r.right && y >= r.top && y <= r.bottom;
    };
    void api
      .onFileDrop((paths, x, y) => {
        const folder = rowAt(x, y);
        dragOver = false;
        dropRow = null;
        if (!paths.length) return;
        if (visible && !inside(x, y)) return;
        void upload(paths, folder ? joinPath(path, folder) : undefined);
      })
      .then((f) => (gone ? f() : (offDrop = f)));
    void api
      .onFileDragOver((x, y) => {
        dragOver = visible && inside(x, y);
        dropRow = dragOver ? rowAt(x, y) : null;
      })
      .then((f) => (gone ? f() : (offOver = f)));
    void api
      .onFileDragLeave(() => {
        dragOver = false;
        dropRow = null;
      })
      .then((f) => (gone ? f() : (offLeave = f)));
    return () => {
      gone = true;
      offDrop?.();
      offOver?.();
      offLeave?.();
    };
  });

  const pct = $derived(transfer && transfer.total > 0 ? Math.min(100, Math.round((transfer.done / transfer.total) * 100)) : null);
  const current = $derived(entries.find((e) => e.name === selected) ?? null);
</script>

<svelte:window onpointerup={() => (pressed = false)} />

<div class="sftp" class:over={dragOver && !dropRow} bind:this={box}>
  <div class="head">
    <button class="ib" title={t('sftp.up')} aria-label={t('sftp.up')} disabled={!path || path === '/'} onclick={() => go(parentPath(path))}><Icon name="arrow-up" size={14} /></button>
    <button class="ib home" title={t('sftp.home')} aria-label={t('sftp.home')} disabled={!home} onclick={() => go(home)}>~</button>
    <button class="ib" title={t('sftp.refresh')} aria-label={t('sftp.refresh')} disabled={!path} onclick={() => go(path)}><Icon name="refresh" size={14} /></button>
    <span class="path mono" title={path}><span dir="ltr">{path || '…'}</span></span>
  </div>

  {#if error}
    <div class="msg err">
      <span>{error}</span>
      <Button size="s" onclick={() => go(path || home)}>{t('sftp.retry')}</Button>
    </div>
  {/if}

  <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
  <ul class="list" role="listbox" tabindex="0" aria-label={path} onkeydown={onKey} class:busy={loading}>
    {#each entries as e (e.name)}
      <!-- 키보드는 목록(ul)이 받는다. -->
      <!-- svelte-ignore a11y_click_events_have_key_events -->
      <li
        role="option"
        aria-selected={selected === e.name}
        class:sel={selected === e.name}
        class:drop={dropRow === e.name}
        data-dir={e.isDir ? e.name : undefined}
        draggable="true"
        onpointerdown={(ev) => ev.button === 0 && rowDown(e)}
        ondragstart={(ev) => rowDrag(ev, e)}
        onclick={() => (selected = e.name)}
        ondblclick={() => activate(e)}
        title={e.name}
      >
        <span class="ico" class:dir={e.isDir}>{e.isDir ? '▸' : ''}</span>
        <span class="name">{e.name}</span>
        <span class="size muted">{e.isDir ? '' : fmtSize(e.size)}</span>
      </li>
    {:else}
      {#if path && !loading && !error}<li class="empty muted">{t('sftp.empty')}</li>{/if}
    {/each}
  </ul>

  <div class="foot">
    {#if transfer}
      <div class="xfer">
        <span class="small">{transfer.label}{pct !== null ? ` ${pct}%` : ''}</span>
        <div class="bar"><div class="fill" style:width="{pct ?? 0}%"></div></div>
      </div>
    {:else}
      <div class="actions">
        <Button size="s" disabled={!current} onclick={() => current && download(current)}>{t('sftp.download')}</Button>
        {#if lastDownload}<Button size="s" variant="ghost" onclick={() => lastDownload && api.fsReveal(lastDownload)}>{t('sftp.reveal')}</Button>{/if}
      </div>
      <p class="small muted hint">{t('sftp.dropHint')}</p>
    {/if}
  </div>
</div>

<style>
  .sftp { display: flex; flex-direction: column; height: 100%; min-width: 0; background: var(--surface); border-right: 1px solid var(--border); font-size: var(--fs-12); }
  .sftp.over { outline: 2px dashed var(--accent, #4c8dff); outline-offset: -4px; }
  .head { display: flex; align-items: center; gap: 2px; padding: 4px; border-bottom: 1px solid var(--border); }
  .ib { display: inline-flex; align-items: center; justify-content: center; width: 24px; height: 24px; border: 0; border-radius: var(--radius-s, 4px); background: transparent; color: inherit; cursor: pointer; font-weight: 700; }
  .ib:hover:not(:disabled) { background: var(--hover, rgba(127, 127, 127, 0.15)); }
  .ib:disabled { opacity: 0.4; cursor: default; }
  .path span { unicode-bidi: isolate; }
  .path { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; direction: rtl; text-align: left; padding-left: 4px; }
  .msg { padding: var(--sp-2); display: flex; flex-direction: column; gap: var(--sp-1); align-items: flex-start; }
  .msg.err { color: var(--danger, #d33); word-break: break-word; }
  .list { flex: 1; overflow: auto; margin: 0; padding: 2px 0; list-style: none; outline: none; }
  .list.busy { opacity: 0.6; }
  .list li { display: flex; align-items: center; gap: 6px; padding: 3px 8px; cursor: default; user-select: none; white-space: nowrap; }
  .list li:hover { background: var(--hover, rgba(127, 127, 127, 0.1)); }
  .list li.sel { background: var(--selected, rgba(76, 141, 255, 0.2)); }
  .list li.drop { outline: 2px dashed var(--accent, #4c8dff); outline-offset: -2px; background: var(--selected, rgba(76, 141, 255, 0.2)); }
  .list:focus-visible li.sel { outline: 1px solid var(--accent, #4c8dff); outline-offset: -1px; }
  .list li.empty { justify-content: center; padding: var(--sp-3); }
  .ico { width: 10px; flex: none; color: var(--muted, #888); }
  .ico.dir { color: var(--accent, #4c8dff); }
  .name { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; }
  .size { flex: none; font-variant-numeric: tabular-nums; }
  .foot { border-top: 1px solid var(--border); padding: 6px 8px; display: flex; flex-direction: column; gap: 4px; }
  .actions { display: flex; gap: 4px; }
  .hint { margin: 0; line-height: 1.35; }
  .xfer { display: flex; flex-direction: column; gap: 4px; }
  .bar { height: 4px; border-radius: 2px; background: var(--border); overflow: hidden; }
  .fill { height: 100%; background: var(--accent, #4c8dff); transition: width 0.1s; }
</style>
