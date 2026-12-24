<script lang="ts">
  // 원격접속: 왼쪽 연결 트리(내 연결 + 회사 제공), 오른쪽 세션 탭(SSH 터미널, RDP 화면).
  import { Banner, Button, Dialog, EmptyState, Icon, Tree, t, toast, type TreeNode } from '@sumunjang/ui-shared';
  import { api, errText } from '../lib/api';
  import { app, layout, saveLayout } from '../lib/app.svelte';
  import { asksPcPassword, findNode, isManaged, needsAccount, openMode, splitManaged, toTreeNodes } from '../lib/logic';
  import type { ConnCreds, Node, ProtocolInfo, TreeView } from '../lib/types';
  import ConnDialog from '../components/ConnDialog.svelte';
  import CredDialog from '../components/CredDialog.svelte';
  import RdpView from '../components/RdpView.svelte';
  import TerminalView from '../components/TerminalView.svelte';

  interface Tab {
    key: number;
    nodeId: string;
    title: string;
    mode: 'terminal' | 'rdp' | 'sumunjang';
    creds: ConnCreds;
    closed: boolean;
  }

  let tree = $state<TreeView | null>(null);
  let schema = $state<ProtocolInfo[]>([]);
  let loadError = $state('');
  let personalNodes = $state<TreeNode[]>([]);
  let ownNodes = $state<TreeNode[]>([]);
  let managedNodes = $state<TreeNode[]>([]);
  let selected = $state<string | null>(null);
  let tabs = $state<Tab[]>([]);
  let activeTab = $state<number | null>(null);
  let tabSeq = 0;

  let editOpen = $state(false);
  let editNode = $state<Node | null>(null);
  let editFolder = $state(false);
  let credOpen = $state(false);
  let credNode = $state<Node | null>(null);
  let confirmDelete = $state(false);
  let credNotice = $state<string | null>(null);
  /** 비밀번호 창이 내 PC에 처음 접속하는 것인가. */
  let credOwn = $state(false);
  /** 비밀번호가 저장된 연결 id(지금 계정). */
  let saved = $state<Set<string>>(new Set());

  const selNode = $derived(selected ? (findNode(tree?.personal, selected) ?? findNode(tree?.managed, selected)) : null);
  const selTarget = $derived(selected ? tree?.targets?.[selected] : undefined);
  const selManaged = $derived(!!selected && isManaged(selected));
  const fontSize = $derived(app.info?.settings.terminal_font_size ?? 13);

  function setTree(v: TreeView) {
    tree = v;
    personalNodes = toTreeNodes(v.personal.children);
    const { own, company } = splitManaged(v);
    ownNodes = toTreeNodes(own).map((n) => ({ ...n, meta: v.targets?.[n.id]?.online ? n.meta : t('remote.offline') }));
    managedNodes = toTreeNodes(company);
  }

  async function load() {
    loadError = '';
    try {
      const [v, s] = await Promise.all([api.termTree(), api.termSchema()]);
      schema = s;
      setTree(v);
      await loadSaved();
    } catch (e) {
      loadError = errText(e);
    }
  }
  load();

  // 로그인·로그아웃으로 계정이 바뀌면 앱은 그 계정의 목록으로 바꾼다. 이 화면은 세션을 살리려고 내려가지 않으므로
  // 여기서 다시 읽는다(안 그러면 예전 계정 목록을 보이고, 거기서 고르거나 추가한 것이 다른 목록으로 간다).
  let seenAccount: string | null = null;
  $effect(() => {
    const info = app.info;
    if (!info) return;
    const now = `${app.accountGen}:${info.signed_in ? info.user : ''}`;
    if (seenAccount !== null && seenAccount !== now) {
      selected = null;
      void load();
    }
    seenAccount = now;
  });

  // 접속할 수 있는 대상은 서버가 정한다. 이 기기가 연결될 때와 이 화면으로 돌아올 때 다시 받는다.
  const online = $derived(app.status?.data?.phase === 'connected');
  $effect(() => {
    if (!online || app.view !== 'remote') return;
    void api.refreshCatalog().then(setTree).catch(() => undefined);
  });

  // 개인 연결을 서버와 맞춘다(같은 계정의 다른 기기). 이 기기가 바뀌면 목록을 다시 읽는다.
  async function syncConns() {
    try {
      const r = await api.prefsSync(['term_connections']);
      if (r.changed.includes('term_connections')) setTree(await api.termTree());
    } catch {
      // 로그인 전·서버가 없을 때는 이 기기 목록만 쓴다.
    }
  }
  void syncConns();
  $effect(() => {
    let off: (() => void) | undefined;
    void api.onPrefsSynced(async (r) => {
      if (r.changed.includes('term_connections')) setTree(await api.termTree());
    }).then((f) => (off = f));
    return () => off?.();
  });

  async function loadSaved() {
    saved = new Set(await api.termSaved().catch(() => []));
  }

  async function forgetSaved() {
    if (!selNode) return;
    try {
      await api.termForget(selNode.id);
      await loadSaved();
      toast(t('remote.forgot'), { kind: 'ok' });
    } catch (e) {
      toast(errText(e), { kind: 'danger' });
    }
  }

  async function refreshCatalog() {
    try {
      await syncConns();
      setTree(await api.refreshCatalog());
    } catch (e) {
      toast(errText(e), { kind: 'danger' });
    }
  }

  /** 새 항목을 넣을 폴더: 고른 것이 개인 폴더면 그 안, 아니면 맨 위. */
  function parentFor(): string {
    if (selNode && !selManaged) {
      if (selNode.kind === 'folder') return selNode.id;
    }
    return tree!.personal.id;
  }

  function newConn(folder: boolean) {
    editNode = null;
    editFolder = folder;
    editOpen = true;
  }

  function edit() {
    if (!selNode || selManaged) return;
    editNode = selNode;
    editFolder = false;
    editOpen = true;
  }

  async function save(n: Node) {
    if (editNode) await api.termUpdate(n);
    else selected = (await api.termAdd(parentFor(), n)).id;
    setTree(await api.termTree());
  }

  async function remove() {
    if (!selNode) return;
    try {
      await api.termRemove(selNode.id);
      selected = null;
      setTree(await api.termTree());
    } catch (e) {
      toast(errText(e), { kind: 'danger' });
    } finally {
      confirmDelete = false;
    }
  }

  async function copyManaged() {
    if (!selNode) return;
    try {
      const n = await api.termCopy(selNode.id);
      setTree(await api.termTree());
      selected = n.id;
      toast(t('remote.copied'), { kind: 'ok' });
    } catch (e) {
      toast(errText(e), { kind: 'danger' });
    }
  }

  /** 접속할 계정이 없는 관리 연결: 내 연결로 복사하고 계정을 넣는 창을 연다. */
  async function copyForAccount() {
    await copyManaged();
    if (selNode && !selManaged) edit();
  }

  function connect(n: Node | null = selNode) {
    if (!n || n.kind !== 'session') return;
    const mode = openMode(n, !!app.info?.rdp_builtin);
    if (mode === 'unsupported') {
      toast(t('remote.unsupported', { protocol: n.conn?.protocol ?? '' }), { kind: 'warn' });
      return;
    }
    if (mode === 'external') {
      openExternal(n);
      return;
    }
    if (tree?.targets?.[n.id]?.sso) {
      openTab(n, { own: true });
      return;
    }
    if (needsAccount(n, mode)) {
      void copyForAccount();
      return;
    }
    credNode = n;
    credOwn = false;
    if (saved.has(n.id)) {
      openTab(n, { useSaved: true });
      return;
    }
    credNotice = null;
    credOpen = true;
  }

  async function openExternal(n: Node) {
    try {
      // 외부 뷰어(mstsc·VNC 뷰어)는 term_open이 띄운다. 출력·크기는 쓰지 않는다.
      await api.termOpen(n.id, {}, 80, 24, () => {}, () => {});
      toast(t('remote.external', { name: n.name }), { kind: 'info' });
    } catch (e) {
      toast(errText(e), { kind: 'danger' });
    }
  }

  function startSession(c: { password: string; passphrase: string; save: boolean }) {
    if (credNode) openTab(credNode, credOwn ? { own: true, password: c.password } : c);
  }

  function openTab(n: Node, creds: ConnCreds) {
    const mode = openMode(n, !!app.info?.rdp_builtin);
    const tab: Tab = { key: ++tabSeq, nodeId: n.id, title: n.name, mode: mode === 'rdp' || mode === 'sumunjang' ? mode : 'terminal', creds, closed: false };
    tabs.push(tab);
    activeTab = tab.key;
  }

  /** 접속에 성공했다. 저장 여부가 바뀌었을 수 있으니 목록을 다시 받는다. */
  function onOpened(tab: Tab) {
    if (!tab.creds.useSaved && !tab.creds.own) void loadSaved();
  }

  /** 저장된 비밀번호로 열지 못했거나 내 PC에 처음 접속하면 탭을 닫고 비밀번호를 묻는다. */
  function onFailed(tab: Tab, message: string) {
    const own = !!tab.creds.own;
    if (own ? !asksPcPassword(message) : !tab.creds.useSaved) return;
    closeTab(tab.key);
    const n = findNode(tree?.personal, tab.nodeId) ?? findNode(tree?.managed, tab.nodeId);
    if (!n) return;
    credNode = n;
    credOwn = own;
    credNotice = own ? message : t('cred.savedFailed', { error: message });
    credOpen = true;
  }

  function closeTab(key: number) {
    const i = tabs.findIndex((x) => x.key === key);
    if (i < 0) return;
    tabs.splice(i, 1);
    if (activeTab === key) activeTab = tabs[Math.min(i, tabs.length - 1)]?.key ?? null;
  }

  function markClosed(key: number) {
    const tab = tabs.find((x) => x.key === key);
    if (tab) tab.closed = true;
  }

  // 끌어다 놓아 순서를 바꾸거나 폴더로 옮긴다. 화면을 먼저 바꾸지 않고 저장된 트리를 다시 받는다.
  async function moveNode(id: string, parentId: string | null, index: number | null) {
    if (!tree) return;
    try {
      await api.termMove(id, parentId ?? tree.personal.id, index);
      setTree(await api.termTree());
    } catch (e) {
      toast(errText(e), { kind: 'danger' });
    }
  }

  function onSelect(n: TreeNode) {
    selected = n.id;
  }

  function onTreeKey(e: KeyboardEvent) {
    if (e.key === 'Enter' && selNode?.kind === 'session') connect();
  }

  function onTabsKey(e: KeyboardEvent) {
    const i = tabs.findIndex((x) => x.key === activeTab);
    if (e.key === 'ArrowRight' && tabs.length) activeTab = tabs[(i + 1) % tabs.length].key;
    else if (e.key === 'ArrowLeft' && tabs.length) activeTab = tabs[(i - 1 + tabs.length) % tabs.length].key;
    else return;
    e.preventDefault();
  }

  function toggleConns() {
    layout.connsHidden = !layout.connsHidden;
    saveLayout();
  }
</script>

<div class="remote" class:wide={layout.connsHidden}>
  <aside class="left" aria-label={t('remote.connections')} hidden={layout.connsHidden}>
    <div class="tools">
      <Button size="s" icon="plus" onclick={() => newConn(false)}>{t('remote.new')}</Button>
      <Button size="s" variant="ghost" icon="menu" label={t('conn.newFolder')} onclick={() => newConn(true)} />
      <span class="grow"></span>
      <Button size="s" variant="ghost" icon="refresh" label={t('remote.refresh')} onclick={refreshCatalog} />
    </div>
    {#if loadError}
      <Banner kind="danger">{loadError}</Banner>
    {:else if tree}
      <!-- svelte-ignore a11y_no_static_element_interactions -->
      <div class="trees" onkeydown={onTreeKey} ondblclick={() => connect()}>
        <h2 class="sec">{t('remote.personal')}</h2>
        {#if personalNodes.length}
          <Tree label={t('remote.personal')} bind:nodes={personalNodes} bind:selected onselect={onSelect} onmove={moveNode} />
        {:else}
          <p class="small muted pad">{t('remote.personalEmpty')}</p>
        {/if}
        {#if ownNodes.length}
          <h2 class="sec">{t('remote.own')}</h2>
          <Tree label={t('remote.own')} bind:nodes={ownNodes} bind:selected onselect={onSelect} />
        {/if}
        <h2 class="sec">{t('remote.managed')}</h2>
        {#if managedNodes.length}
          <Tree label={t('remote.managed')} bind:nodes={managedNodes} bind:selected onselect={onSelect} />
        {:else}
          <p class="small muted pad">{tree.managed_note ?? t('remote.managedEmpty')}</p>
        {/if}
      </div>
    {/if}
    {#if selNode}
      <div class="sel">
        <div class="small"><strong>{selNode.name}</strong></div>
        {#if selNode.conn}<div class="small muted mono">{selNode.conn.protocol} · {selNode.conn.user ? selNode.conn.user + '@' : ''}{selNode.conn.host}</div>{/if}
        {#if selTarget?.own}
          <div class="row small"><Icon name="key" size={12} /> <span class="muted grow">{t(selTarget.sso ? 'remote.ownSso' : 'remote.ownPw')}</span></div>
        {/if}
        {#if saved.has(selNode.id)}
          <div class="row small"><Icon name="key" size={12} /> <span class="muted grow">{t('remote.savedPw')}</span><Button size="s" variant="ghost" onclick={forgetSaved}>{t('remote.forget')}</Button></div>
        {/if}
        <div class="row">
          {#if selNode.kind === 'session'}<Button size="s" variant="primary" onclick={() => connect()}>{t('remote.connect')}</Button>{/if}
          {#if selManaged}
            {#if selNode.kind === 'session'}<Button size="s" onclick={copyManaged}>{t('remote.copy')}</Button>{/if}
          {:else}
            {#if selNode.kind === 'session'}<Button size="s" onclick={edit}>{t('remote.edit')}</Button>{/if}
            <Button size="s" variant="ghost" icon="trash" label={t('remote.delete')} onclick={() => (confirmDelete = true)} />
          {/if}
        </div>
      </div>
    {/if}
  </aside>

  <section class="right" aria-label={t('remote.sessions')}>
    <!-- 탭 줄의 빈 곳도 제목 막대처럼: 끌면 창이 옮겨지고 두 번 누르면 창이 화면을 채운다. -->
    <div class="head" data-tauri-drag-region>
      <button class="fold" aria-label={t(layout.connsHidden ? 'remote.showConns' : 'remote.hideConns')} title={t(layout.connsHidden ? 'remote.showConns' : 'remote.hideConns')} aria-expanded={!layout.connsHidden} onclick={toggleConns}>
        <Icon name="sidebar" size={16} />
      </button>
      <div class="tabbar" role="tablist" aria-label={t('remote.sessions')} tabindex="-1" onkeydown={onTabsKey} data-tauri-drag-region>
      {#each tabs as tab (tab.key)}
        <div class="tab" class:on={tab.key === activeTab}>
          <button role="tab" aria-selected={tab.key === activeTab} tabindex={tab.key === activeTab ? 0 : -1} onclick={() => (activeTab = tab.key)}>
            <span class="dot" class:off={tab.closed} aria-hidden="true"></span>{tab.title}
          </button>
          <button class="x" aria-label={t('remote.closeTab', { name: tab.title })} onclick={() => closeTab(tab.key)}><Icon name="close" size={12} /></button>
        </div>
      {/each}
      </div>
    </div>
    {#if tabs.length === 0}
      <div class="empty">
        <EmptyState icon="desktop" title={t('remote.noSessions')}>{t('remote.noSessionsHint')}</EmptyState>
      </div>
    {:else}
      <div class="panels">
        {#each tabs as tab (tab.key)}
          <div class="panel" role="tabpanel" hidden={tab.key !== activeTab}>
            {#if tab.mode === 'rdp' || tab.mode === 'sumunjang'}
              <RdpView proto={tab.mode} nodeId={tab.nodeId} creds={tab.creds} active={tab.key === activeTab && app.view === 'remote'} onclosed={() => markClosed(tab.key)} onopened={() => onOpened(tab)} onfailed={(m) => onFailed(tab, m)} />
            {:else}
              <TerminalView nodeId={tab.nodeId} creds={tab.creds} {fontSize} active={tab.key === activeTab && app.view === 'remote'} onclosed={() => markClosed(tab.key)} onopened={() => onOpened(tab)} onfailed={(m) => onFailed(tab, m)} />
            {/if}
          </div>
        {/each}
      </div>
    {/if}
  </section>
</div>

<ConnDialog bind:open={editOpen} {schema} node={editNode} folder={editFolder} onsave={save} />
<CredDialog bind:open={credOpen} node={credNode} notice={credNotice} once={credOwn} onsubmit={startSession} />
<Dialog bind:open={confirmDelete} title={t('remote.delete')} description={t('remote.deleteBody', { name: selNode?.name ?? '' })} size="s">
  <p class="small muted">{t('remote.deleteHint')}</p>
  {#snippet footer()}
    <Button onclick={() => (confirmDelete = false)}>{t('common.cancel')}</Button>
    <Button variant="danger" onclick={remove}>{t('remote.delete')}</Button>
  {/snippet}
</Dialog>

<style>
  .remote { display: grid; grid-template-columns: 280px 1fr; height: 100%; }
  .remote.wide { grid-template-columns: 1fr; }
  .left[hidden] { display: none; }
  .fold { display: grid; place-items: center; align-self: center; width: 26px; height: 26px; margin-right: var(--sp-1); border: 0; border-radius: var(--radius-s); background: none; color: var(--text-muted); flex: none; }
  .fold:hover { background: var(--surface-2); color: var(--text); }
  .fold:focus-visible { outline: 2px solid var(--accent); outline-offset: -2px; }
  .left { display: flex; flex-direction: column; border-right: 1px solid var(--border); min-height: 0; background: var(--surface); }
  .tools { display: flex; align-items: center; gap: var(--sp-1); padding: var(--sp-2); border-bottom: 1px solid var(--border); }
  :global(.mac) .tools { padding-top: 34px; }
  .trees { flex: 1; overflow: auto; padding: 0 var(--sp-1); }
  .sec { font-size: var(--fs-12); text-transform: none; color: var(--text-muted); font-weight: 600; margin: var(--sp-3) var(--sp-2) var(--sp-1); }
  .pad { padding: 0 var(--sp-2); margin: 0; }
  .sel { border-top: 1px solid var(--border); padding: var(--sp-2) var(--sp-3); display: flex; flex-direction: column; gap: var(--sp-1); }
  .right { min-width: 0; min-height: 0; display: flex; flex-direction: column; }
  :global(.mac) .right { padding-top: 28px; }
  .empty { flex: 1; display: grid; place-items: center; }
  .head { display: flex; align-items: flex-end; min-height: 34px; padding: var(--sp-1) 0 0 var(--sp-2); border-bottom: 1px solid var(--border); }
  .head .fold { align-self: center; margin-bottom: 2px; }
  .tabbar { flex: 1; min-width: 0; display: flex; gap: 2px; padding-right: var(--sp-2); overflow-x: auto; }
  .tab { display: flex; align-items: center; border: 1px solid transparent; border-bottom: 0; border-radius: var(--radius-s) var(--radius-s) 0 0; }
  .tab.on { background: var(--surface); border-color: var(--border); }
  .tab button { font: inherit; font-size: var(--fs-13); background: none; border: 0; color: var(--text); padding: 6px var(--sp-2); display: flex; align-items: center; gap: 6px; white-space: nowrap; }
  .tab .x { padding: 4px; color: var(--text-muted); border-radius: var(--radius-s); }
  .tab .x:hover { background: var(--surface-2); }
  .tab button:focus-visible { outline: 2px solid var(--accent); outline-offset: -2px; }
  .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--ok); }
  .dot.off { background: var(--text-muted); }
  .panels { flex: 1; min-height: 0; position: relative; }
  .panel { position: absolute; inset: 0; }
  .panel[hidden] { display: none; }
</style>
