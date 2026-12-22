<script lang="ts">
  // 네트워크: 사내 SSL VPN(FortiGate·AnyConnect·AXGate), WireGuard, Tailscale 프로필, 합친 규칙표, "이 주소는 어디로" 확인.
  // 경로·DNS는 agent만 바꾸고 화면은 요청만 보낸다(docs/client-agent.md 8~13장).
  import { Banner, Button, CidrInput, Dialog, Select, StatusBadge, TextInput, Toggle, t, toast } from '@sumunjang/ui-shared';
  import type { BadgeKind } from '@sumunjang/ui-shared';
  import { api, errText } from '../lib/api';
  import { app, reloadInfo } from '../lib/app.svelte';
  import { isNeedLogin } from '../lib/logic';
  import {
    ADD_ENGINES, ENGINE_LABEL, VIA_DIRECT, actionRequest, addVpnRequest, addVpnValid, autoRequest, canAuto, canEdit, tsConnectRequest, validControlUrl, editInput, emptyAddInput, probeTarget, validHost, validHttpsUrl, validOptPort, validRouteList, engineLabel, isMissingSecret, listRequest, pendingHost, secretFields, sortItems, takesOtp, takesSecret, toItems, toRules,
    toUserRoutes, userPrefixOk, userRouteClaim, userRouteRemove, userRoutePut, userRoutesList, validProfileName, viaOptions,
    type AddEngine, type ProbedCert,
    type PendingVpn, type RuleRow, type UserRoute, type VpnAction, type VpnEngine, type VpnItem, type VpnState,
  } from '../lib/vpn';

  const ENGINES: VpnEngine[] = ['forti', 'ac', 'axgate', 'wg', 'ts'];
  const running = $derived(!!app.status?.ok);

  // ---- 프로필 목록 ----
  let items = $state<VpnItem[] | null>(null);
  let listErr = $state<string | null>(null);
  let busy = $state<string | null>(null);

  async function load() {
    try {
      const all = await Promise.all(ENGINES.map(async (e) => toItems(e, await api.vpnCall(listRequest[e]))));
      items = sortItems(all.flat());
      listErr = null;
      // Tailscale을 연결했는데 로그인이 필요하면, 링크가 나오는 대로 한 번 브라우저로 연다.
      const waiting = autoLogin && items.find((i) => key(i) === autoLogin);
      if (waiting && waiting.state !== 'login' && waiting.state !== 'connecting') autoLogin = null;
      else if (waiting && waiting.loginReady) {
        autoLogin = null;
        void openLogin(waiting);
      }
    } catch (e) {
      listErr = errText(e);
    }
    void loadRules();
    void loadUserRoutes();
  }
  $effect(() => {
    if (!running) return;
    void load();
    const h = setInterval(() => void load(), 4000);
    return () => clearInterval(h);
  });

  // ---- 서버와 맞추기(다른 기기의 프로필·규칙) ----
  let pending = $state<PendingVpn[]>([]);
  let syncErr = $state<string | null>(null);
  function takeReport(r: { errors: Record<string, string>; pending_vpn: PendingVpn[] }) {
    pending = r.pending_vpn ?? [];
    syncErr = r.errors?.vpn_profiles ?? r.errors?.routes ?? null;
  }
  // 로그인이 풀려 맞추지 못했으면 여기서 다시 로그인한다(로그인이 끝나면 앱이 모든 설정을 맞춘다).
  let loggingIn = $state(false);
  async function loginAndSync() {
    loggingIn = true;
    try {
      await api.ssoLogin();
      await reloadInfo();
      await syncNow();
    } catch (e) {
      toast(errText(e), { kind: 'danger' });
    } finally {
      loggingIn = false;
    }
  }

  async function syncNow() {
    try {
      takeReport(await api.prefsSync(['vpn_profiles', 'routes']));
    } catch (e) {
      syncErr = errText(e);
    }
    if (running) await load();
  }
  $effect(() => {
    if (!running) return;
    void syncNow();
    let off: (() => void) | undefined;
    void api.onPrefsSynced((r) => {
      takeReport(r);
      void load();
    }).then((f) => (off = f));
    return () => off?.();
  });

  let importFor = $state<PendingVpn | null>(null);
  let importOpen = $state(false);
  let importPw = $state('');
  let importKey = $state('');
  let importBusy = $state(false);
  function askImport(p: PendingVpn) {
    importFor = p;
    importPw = '';
    importKey = '';
    importOpen = true;
  }
  async function importPending(e: SubmitEvent) {
    e.preventDefault();
    if (!importFor || !importPw) return;
    importBusy = true;
    try {
      const secrets: { password: string; vpn_key?: string } = { password: importPw };
      if (importKey) secrets.vpn_key = importKey;
      await api.vpnImportSynced(importFor.key, secrets);
      toast(t('net.done.import', { name: importFor.name }), { kind: 'ok' });
      pending = pending.filter((p) => p.key !== importFor?.key);
      importOpen = false;
      await load();
    } catch (err) {
      toast(errText(err), { kind: 'danger' });
    } finally {
      importPw = '';
      importKey = '';
      importBusy = false;
    }
  }
  async function dismissPending(p: PendingVpn) {
    try {
      takeReport(await api.vpnDismissSynced(p.key));
    } catch (e) {
      toast(errText(e), { kind: 'danger' });
    }
  }

  // ---- 내 라우팅 규칙 ----
  let userRoutes = $state<UserRoute[] | null>(null);
  let userRoutesErr = $state<string | null>(null);
  async function loadUserRoutes() {
    try {
      userRoutes = toUserRoutes(await api.vpnCall(userRoutesList));
      userRoutesErr = null;
    } catch (e) {
      userRoutesErr = errText(e);
    }
  }

  let ruleOpen = $state(false);
  let ruleEditing = $state<UserRoute | null>(null);
  let rulePrefix = $state('');
  let ruleVia = $state<string>(VIA_DIRECT);
  let rulePrefixValid = $state(false);
  let ruleBusy = $state(false);
  const ruleVias = $derived([{ value: VIA_DIRECT, label: t('net.direct') }, ...viaOptions(items ?? [], ruleEditing?.via)]);
  const ruleDup = $derived(
    !!userRoutes?.some((r) => r.prefix === rulePrefix.trim() && r.prefix !== ruleEditing?.prefix),
  );
  function openRule(r: UserRoute | null) {
    ruleEditing = r;
    rulePrefix = r?.prefix ?? '';
    ruleVia = r?.via ?? (items?.[0] ? `${items[0].engine}:${items[0].name}` : VIA_DIRECT);
    ruleOpen = true;
  }
  async function saveRule(e: SubmitEvent) {
    e.preventDefault();
    if (!rulePrefixValid || ruleDup) return;
    ruleBusy = true;
    try {
      userRoutes = toUserRoutes(await api.vpnCall(userRoutePut(rulePrefix.trim(), ruleVia, ruleEditing?.prefix)));
      toast(t(ruleEditing ? 'net.done.ruleEdit' : 'net.done.ruleAdd', { prefix: rulePrefix.trim() }), { kind: 'ok' });
      ruleOpen = false;
      void loadRules();
    } catch (err) {
      toast(errText(err), { kind: 'danger' });
    } finally {
      ruleBusy = false;
    }
  }
  // 규칙표 줄 켜기·끄기. 내 규칙은 그 규칙을, VPN이 낸 대역은 그 대역(원래 대역)을 끈다. 서버 규칙은 잠겨 있어 끌 수 없다.
  async function toggleRow(r: RuleRow, on: boolean) {
    try {
      if (r.custom) userRoutes = toUserRoutes(await api.vpnCall(userRoutePut(r.prefix, r.direct ? VIA_DIRECT : r.engine, undefined, on)));
      else await api.vpnCall(userRouteClaim(r.claim ?? r.prefix, on));
      toast(t(on ? 'net.done.ruleOn' : 'net.done.ruleOff', { prefix: r.claim ?? r.prefix }), { kind: 'ok' });
    } catch (err) {
      toast(errText(err), { kind: 'danger' });
    } finally {
      void loadRules();
      void loadUserRoutes();
    }
  }
  // 규칙 켜기·끄기: 환경에 따라 이 기기에서만 바꾼다(서버와 맞추지 않는다).
  async function toggleRule(r: UserRoute, on: boolean) {
    try {
      userRoutes = toUserRoutes(await api.vpnCall(userRoutePut(r.prefix, r.via, undefined, on)));
      toast(t(on ? 'net.done.ruleOn' : 'net.done.ruleOff', { prefix: r.prefix }), { kind: 'ok' });
    } catch (err) {
      toast(errText(err), { kind: 'danger' });
    } finally {
      void loadRules();
      void loadUserRoutes();
    }
  }
  let ruleRemoving = $state<UserRoute | null>(null);
  let ruleRemoveOpen = $state(false);
  async function removeRule() {
    if (!ruleRemoving) return;
    try {
      userRoutes = toUserRoutes(await api.vpnCall(userRouteRemove(ruleRemoving.prefix)));
      toast(t('net.done.ruleRemove', { prefix: ruleRemoving.prefix }), { kind: 'ok' });
      void loadRules();
    } catch (e) {
      toast(errText(e), { kind: 'danger' });
    } finally {
      ruleRemoveOpen = false;
    }
  }
  const viaLabel = (via: string) => (via === VIA_DIRECT ? t('net.direct') : engineLabel(via));

  const key = (i: VpnItem) => `${i.engine}:${i.name}`;
  const badge: Record<VpnState, BadgeKind> = { on: 'ok', connecting: 'warn', login: 'warn', failed: 'danger', off: 'offline' };

  // ---- Tailscale 로그인 ----
  let autoLogin = $state<string | null>(null);
  async function openLogin(i: VpnItem) {
    try {
      await api.tsOpenLogin(i.name);
    } catch (e) {
      toast(errText(e), { kind: 'danger' });
    }
  }

  // 사전 인증 키로 등록(Headscale·Tailscale). 키는 한 번 넘기고 화면에 남기지 않는다.
  let tsKeyFor = $state<VpnItem | null>(null);
  let tsKeyOpen = $state(false);
  let tsKey = $state('');
  async function registerWithKey(e: SubmitEvent) {
    e.preventDefault();
    if (!tsKeyFor || !tsKey.trim()) return;
    const k = tsKey;
    tsKey = '';
    if (await act(tsKeyFor, 'connect', undefined, k)) tsKeyOpen = false;
  }

  // 서비스가 시작될 때 자동 연결(SSL VPN).
  async function setAuto(i: VpnItem, on: boolean) {
    try {
      await api.vpnCall(autoRequest(i.engine, i.name, on));
      toast(t(on ? 'net.done.autoOn' : 'net.done.autoOff', { name: i.name }), { kind: 'ok' });
    } catch (e) {
      toast(errText(e), { kind: 'danger' });
    } finally {
      await load();
    }
  }

  let addOpen = $state(false);
  let add = $state(emptyAddInput());
  // 편집 중이면 바꿀 프로필(이름·종류는 고정, 대화창에 없는 설정은 그대로 둔다).
  let editing = $state(false);
  let editBase = $state<Record<string, any> | undefined>(undefined);
  let addBusy = $state(false);
  const addOk = $derived(addVpnValid(add, editing));
  // 게이트웨이에서 인증서 가져오기: 읽어 보여 주고, 사용자가 확인해 신뢰하면 지문 칸을 채운다.
  let probed = $state<ProbedCert | null>(null);
  let probing = $state(false);
  const probeAt = $derived(probeTarget(add));
  async function probeCert() {
    if (!probeAt) return;
    probing = true;
    probed = null;
    try {
      probed = await api.probeServerCert(probeAt.host, probeAt.port);
    } catch (err) {
      toast(errText(err), { kind: 'danger' });
    } finally {
      probing = false;
    }
  }
  function trustProbed() {
    if (probed) add.certSha256 = probed.fingerprint;
    probed = null;
  }
  const hasPort = $derived(add.engine === 'forti' || add.engine === 'axgate');
  function openEdit(i: VpnItem) {
    editing = true;
    probed = null;
    editBase = $state.snapshot(i.raw);
    add = editInput(i);
    addOpen = true;
  }
  function openAdd(engine: AddEngine = 'forti') {
    editing = false;
    probed = null;
    editBase = undefined;
    add = emptyAddInput(engine);
    suggestName();
    addOpen = true;
  }
  /** 이름 칸 기본값: 같은 엔진 이름이 이미 있으면 비운다. */
  function suggestName() {
    const base = add.engine === 'ts' ? 'tailscale' : add.engine === 'wg' ? 'wg0' : 'office';
    add.name = items?.some((x) => x.engine === add.engine && x.name === base) ? '' : base;
  }
  function onEngineChange() {
    probed = null;
    const keep = { name: add.name };
    add = { ...emptyAddInput(add.engine), ...keep };
    suggestName();
  }
  async function pickConf(e: Event) {
    const f = (e.currentTarget as HTMLInputElement).files?.[0];
    if (!f) return;
    add.conf = await f.text();
    if (!add.name || add.name === 'wg0') add.name = f.name.replace(/\.conf$/i, '').toLowerCase().replace(/[^a-z0-9_-]/g, '-').slice(0, 32) || 'wg0';
  }
  async function addVpn(e: SubmitEvent) {
    e.preventDefault();
    if (!addOk) return;
    const { engine, authKey } = add;
    const name = add.name.trim();
    addBusy = true;
    try {
      await api.vpnCall(addVpnRequest(add, editing ? editBase : undefined));
      toast(t(editing ? 'net.done.edit' : 'net.done.add', { name }), { kind: 'ok' });
      addOpen = false;
      await load();
      if (engine === 'ts') {
        const it = items?.find((x) => x.engine === 'ts' && x.name === name);
        if (it) await act(it, 'connect', undefined, authKey);
      }
    } catch (err) {
      toast(errText(err), { kind: 'danger' });
    } finally {
      add.password = '';
      add.vpnKey = '';
      add.authKey = '';
      add.conf = '';
      addBusy = false;
    }
  }

  async function act(i: VpnItem, action: VpnAction, otp?: string, authKey?: string) {
    busy = `${key(i)}:${action}`;
    try {
      const r = await api.vpnCall<{ phase?: string }>(authKey?.trim() ? tsConnectRequest(i.name, authKey) : actionRequest(i.engine, i.name, action, otp));
      if (i.engine === 'ts' && action === 'connect' && r?.phase !== 'running') {
        // 인증 키로 등록하면 로그인 창을 열지 않는다. 결과는 목록에 보인다.
        if (authKey?.trim()) {
          autoLogin = null;
          return true;
        }
        // 로그인이 필요하면 링크를 열고, 이미 로그인돼 있으면 곧 연결된다.
        autoLogin = key(i);
        return true;
      }
      toast(t(`net.done.${action}`, { name: i.name }), { kind: 'ok' });
      return true;
    } catch (e) {
      const msg = errText(e);
      // 저장된 비밀번호가 없으면(OS 비밀 저장소에서 사라짐) 오류만 띄우지 않고 다시 넣을 창을 연다.
      if (action === 'connect' && takesSecret(i.engine) && isMissingSecret(msg)) {
        askSecret(i, true);
      } else {
        toast(msg, { kind: 'danger' });
      }
      return false;
    } finally {
      busy = null;
      await load();
    }
  }

  // 비밀번호 다시 넣기: 설정은 그대로 두고 비밀(비밀번호, AXGate는 VPN Key)만 바꾼다.
  let secretFor = $state<VpnItem | null>(null);
  let secretOpen = $state(false);
  let secretMissing = $state(false);
  let secretPw = $state('');
  let secretKey = $state('');
  let secretBusy = $state(false);
  function askSecret(i: VpnItem, missing = false) {
    secretFor = i;
    secretMissing = missing;
    secretPw = '';
    secretKey = '';
    otpOpen = false;
    secretOpen = true;
  }
  async function saveSecret(e: SubmitEvent) {
    e.preventDefault();
    const i = secretFor;
    if (!i || !secretPw) return;
    secretBusy = true;
    try {
      const secrets: { password: string; vpn_key?: string } = { password: secretPw };
      if (secretKey) secrets.vpn_key = secretKey;
      await api.vpnSetSecrets(key(i), secrets);
      secretOpen = false;
      if (secretMissing) {
        await act(i, 'connect');
      } else {
        toast(t('net.done.setPw', { name: i.name }), { kind: 'ok' });
        await load();
      }
    } catch (err) {
      toast(errText(err), { kind: 'danger' });
    } finally {
      secretPw = '';
      secretKey = '';
      secretBusy = false;
    }
  }

  // 2단계 인증 코드로 연결(FortiGate·AnyConnect). 코드는 저장하지 않는다.
  let otpFor = $state<VpnItem | null>(null);
  let otpOpen = $state(false);
  let otp = $state('');
  function askOtp(i: VpnItem) {
    otpFor = i;
    otp = '';
    otpOpen = true;
  }
  async function connectWithOtp(e: SubmitEvent) {
    e.preventDefault();
    if (!otpFor || !otp.trim()) return;
    const ok = await act(otpFor, 'connect', otp.trim());
    otp = '';
    if (ok) otpOpen = false;
  }

  let removing = $state<VpnItem | null>(null);
  let removeOpen = $state(false);
  async function confirmRemove() {
    if (!removing) return;
    await act(removing, 'remove');
    removeOpen = false;
  }

  // ---- 규칙표와 경로 확인 ----
  let rules = $state<RuleRow[]>([]);
  let rulesErr = $state<string | null>(null);
  async function loadRules() {
    try {
      rules = toRules(await api.vpnCall({ cmd: 'routes' }));
      rulesErr = null;
    } catch (e) {
      rules = [];
      rulesErr = errText(e);
    }
  }

  let ip = $state('');
  let where = $state<{ text: string; rule: RuleRow | null } | null>(null);
  let whereErr = $state<string | null>(null);
  async function whereis(e: SubmitEvent) {
    e.preventDefault();
    const q = ip.trim();
    if (!q) return;
    try {
      const r = await api.vpnCall<{ destination?: { kind: string; engine?: string; egress_name?: string }; rule?: RuleRow | null }>({ cmd: 'whereis', ip: q });
      const d = r.destination ?? { kind: 'direct' };
      const text = d.kind === 'engine' ? engineLabel(d.engine ?? '') : t(`net.dest.${d.kind}`, { name: d.egress_name ?? '' });
      where = { text, rule: r.rule ?? null };
      whereErr = null;
    } catch (err) {
      where = null;
      whereErr = errText(err);
    }
  }

</script>

<div class="page">
  <div class="page-head">
    <div>
      <h1>{t('nav.network')}</h1>
      <p class="lead">{t('net.lead')}</p>
    </div>
  </div>

  {#if !running}
    <Banner kind="warn">{t('net.noAgent')}</Banner>
  {/if}

  <section class="card stack" aria-labelledby="h-vpn">
    <h2 id="h-vpn">{t('net.vpn')}</h2>
    {#if listErr}
      <Banner kind="danger">{listErr}</Banner>
    {:else if items && !items.length}
      <p class="muted">{t('net.vpnEmpty')}</p>
    {:else if items}
      <ul class="vpns">
        {#each items as i (key(i))}
          <li class="vpn">
            <div class="head">
              <div class="grow">
                <div class="title"><strong>{i.name}</strong> <span class="kind small">{ENGINE_LABEL[i.engine]}</span></div>
                <div class="small muted mono">{i.host || '—'}</div>
              </div>
              <StatusBadge kind={badge[i.state]}>{t(`net.state.${i.state}`)}</StatusBadge>
            </div>
            <div class="small">
              <span class="muted">{t('net.routes')}:</span>
              {#if i.routes.length}<span class="mono">{i.routes.join(', ')}</span>{:else}<span class="muted">—</span>{/if}
              {#if i.gatewayRoutes}<span class="muted">· {t(i.engine === 'ts' ? 'net.gatewayRoutesTs' : 'net.gatewayRoutes')}</span>{/if}
            </div>
            {#if i.engine === 'ts' && i.state === 'on' && i.peers.length}
              <div class="small">
                <span class="muted">{t('net.peers')}:</span>
                {#each i.peers as p, n (n)}<span class:muted={!p.online}>{p.name}{n < i.peers.length - 1 ? ', ' : ''}</span>{/each}
              </div>
            {/if}
            {#if i.state === 'login'}
              <div class="login row">
                <span class="grow small">{i.loginReady ? t(i.raw.control_url ? 'net.hsLogin' : 'net.tsLogin') : t('net.tsLoginWait')}</span>
                <Button size="s" onclick={() => { tsKeyFor = i; tsKey = ''; tsKeyOpen = true; }}>{t('net.useAuthKey')}</Button>
                <Button size="s" variant="primary" disabled={!i.loginReady} onclick={() => openLogin(i)}>{t('net.openLogin')}</Button>
              </div>
            {/if}
            {#if i.error}<p class="small danger-t">{i.error}</p>{/if}
            {#each i.warnings as w (w)}<p class="small warn-t">{w}</p>{/each}
            {#if canAuto(i.engine)}
              <Toggle label={t('net.auto')} checked={i.autoConnect} onchange={(on) => setAuto(i, on)} />
            {/if}
            <div class="row actions">
              {#if i.state === 'off' || i.state === 'failed'}
                <Button size="s" variant="primary" loading={busy === `${key(i)}:connect`} onclick={() => act(i, 'connect')}>{t('net.connect')}</Button>
                {#if takesOtp(i.engine)}<Button size="s" onclick={() => askOtp(i)}>{t('net.connectOtp')}</Button>{/if}
              {:else}
                <Button size="s" loading={busy === `${key(i)}:disconnect`} onclick={() => act(i, 'disconnect')}>{t('net.disconnect')}</Button>
              {/if}
              <span class="grow"></span>
              {#if canEdit(i.engine)}<Button size="s" variant="ghost" onclick={() => openEdit(i)}>{t('net.edit')}</Button>{/if}
              {#if takesSecret(i.engine)}<Button size="s" variant="ghost" onclick={() => askSecret(i)}>{t('net.setPw')}</Button>{/if}
              <Button size="s" variant="ghost" onclick={() => { removing = i; removeOpen = true; }}>{t('net.remove')}</Button>
            </div>
          </li>
        {/each}
      </ul>
    {:else if running}
      <p class="muted">{t('common.loading')}</p>
    {/if}
    {#if pending.length}
      <div class="stack pending" aria-labelledby="h-pending">
        <h3 id="h-pending" class="small">{t('net.pending')}</h3>
        <p class="small muted">{t('net.pendingLead')}</p>
        <ul class="vpns">
          {#each pending as p (p.key)}
            <li class="vpn row">
              <div class="grow">
                <div class="title"><strong>{p.name}</strong> <span class="kind small">{ENGINE_LABEL[p.engine] ?? p.engine}</span></div>
                <div class="small muted mono">{pendingHost(p) || '—'}</div>
              </div>
              <Button size="s" variant="primary" disabled={!running} onclick={() => askImport(p)}>{t('net.import')}</Button>
              <Button size="s" variant="ghost" onclick={() => dismissPending(p)}>{t('net.dismiss')}</Button>
            </li>
          {/each}
        </ul>
      </div>
    {/if}
    {#if syncErr}
      <div class="row sync-err">
        <p class="small muted">{t('net.syncFailed', { reason: syncErr })}</p>
        {#if isNeedLogin(syncErr)}<Button size="s" loading={loggingIn} onclick={loginAndSync}>{t('onb.login.button')}</Button>{/if}
      </div>
    {/if}
    <div class="row">
      <p class="small muted grow">{t('net.vpnHint')}</p>
      <Button size="s" disabled={!running} onclick={() => openAdd()}>{t('net.addVpn')}</Button>
    </div>
  </section>

  <section class="card stack" aria-labelledby="h-myrules">
    <h2 id="h-myrules">{t('net.myRules')}</h2>
    <p class="small muted">{t('net.myRulesLead')}</p>
    {#if userRoutesErr}
      <p class="muted">{userRoutesErr}</p>
    {:else if userRoutes && !userRoutes.length}
      <p class="muted">{t('net.myRulesEmpty')}</p>
    {:else if userRoutes}
      <div class="tbl-wrap">
        <table class="tbl">
          <thead><tr><th>{t('net.col.on')}</th><th>{t('net.col.prefix')}</th><th>{t('net.col.via')}</th><th>{t('net.col.state')}</th><th class="sr-only">{t('net.col.actions')}</th></tr></thead>
          <tbody>
            {#each userRoutes as r (r.prefix)}
              <tr>
                <td><Toggle label={t('net.ruleToggle', { prefix: r.prefix })} hideLabel checked={r.enabled} onchange={(on) => toggleRule(r, on)} /></td>
                <td class="mono" class:muted={!r.enabled}>{r.prefix}</td>
                <td>{viaLabel(r.via)}</td>
                <td class="small" class:muted={!r.active}>{!r.enabled ? t('net.ruleOff') : r.active ? t('net.ruleActive') : t('net.ruleInactive')}</td>
                <td class="acts">
                  <Button size="s" variant="ghost" onclick={() => openRule(r)}>{t('net.edit')}</Button>
                  <Button size="s" variant="ghost" onclick={() => { ruleRemoving = r; ruleRemoveOpen = true; }}>{t('net.remove')}</Button>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {:else if running}
      <p class="muted">{t('common.loading')}</p>
    {/if}
    <div class="row">
      <span class="grow"></span>
      <Button size="s" disabled={!running} onclick={() => openRule(null)}>{t('net.addRule')}</Button>
    </div>
  </section>

  <section class="card stack" aria-labelledby="h-rules">
    <h2 id="h-rules">{t('net.rules')}</h2>
    <p class="small muted">{t('net.rulesLead')}</p>
    {#if rulesErr}
      <p class="muted">{rulesErr}</p>
    {:else if !rules.length}
      <p class="muted">{running ? t('net.rulesEmpty') : '—'}</p>
    {:else}
      <div class="tbl-wrap">
        <table class="tbl">
          <thead><tr><th>{t('net.col.on')}</th><th>{t('net.col.prefix')}</th><th>{t('net.col.via')}</th><th>{t('net.col.kind')}</th></tr></thead>
          <tbody>
            {#each rules as r, n (n)}
              <tr class:off={!r.enabled}>
                <td>
                  {#if r.locked}
                    <span class="small muted" title={t('net.lockedHint')}>{t('net.locked')}</span>
                  {:else}
                    <Toggle label={t('net.ruleToggle', { prefix: r.claim ?? r.prefix })} hideLabel checked={r.enabled} onchange={(on) => toggleRow(r, on)} />
                  {/if}
                </td>
                <td class="mono">{r.prefix}</td>
                <td>{r.direct ? t('net.direct') : engineLabel(r.engine)}</td>
                <td class="small muted">{!r.enabled ? t('net.ruleOff') : r.locked ? t('net.locked') : r.custom ? t('net.custom') : t('net.user')}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
    <form class="row where" onsubmit={whereis}>
      <div class="grow"><TextInput label={t('net.whereis')} bind:value={ip} placeholder="10.20.1.5" mono spellcheck={false} /></div>
      <Button type="submit" disabled={!running || !ip.trim()}>{t('net.check')}</Button>
    </form>
    {#if whereErr}<p class="small danger-t">{whereErr}</p>{/if}
    {#if where}
      <p class="small" role="status">
        <span class="mono">{ip}</span> → <strong>{where.text}</strong>
        {#if where.rule}<span class="muted">({t('net.byRule')} <span class="mono">{where.rule.prefix}</span>)</span>{/if}
      </p>
    {/if}
  </section>
</div>

<Dialog bind:open={otpOpen} title={t('net.otpTitle', { name: otpFor?.name ?? '' })} size="s">
  <form id="otp-form" class="stack" onsubmit={connectWithOtp}>
    <TextInput label={t('net.otp')} bind:value={otp} inputmode="numeric" autocomplete="one-time-code" mono required hint={t('net.otpHint')} />
  </form>
  {#snippet footer()}
    <Button onclick={() => (otpOpen = false)}>{t('common.cancel')}</Button>
    <Button variant="primary" type="submit" form="otp-form" loading={!!otpFor && busy === `${key(otpFor)}:connect`}>{t('net.connect')}</Button>
  {/snippet}
</Dialog>

<Dialog bind:open={tsKeyOpen} title={t('net.authKeyTitle', { name: tsKeyFor?.name ?? '' })} size="s">
  <form id="ts-key-form" class="stack" onsubmit={registerWithKey}>
    <TextInput label={t('net.tsAuthKey')} type="password" bind:value={tsKey} autocomplete="off" required hint={t('net.tsAuthKeyHint')} />
  </form>
  {#snippet footer()}
    <Button onclick={() => (tsKeyOpen = false)}>{t('common.cancel')}</Button>
    <Button variant="primary" type="submit" form="ts-key-form" disabled={!tsKey.trim()} loading={!!tsKeyFor && busy === `${key(tsKeyFor)}:connect`}>{t('net.connect')}</Button>
  {/snippet}
</Dialog>

<Dialog bind:open={addOpen} title={t(editing ? 'net.editVpnTitle' : 'net.addVpnTitle')} description={t(`net.addBody.${add.engine}`)} size="s">
  <form id="vpn-add-form" class="stack" onsubmit={addVpn}>
    <Select label={t('net.addKind')} options={ADD_ENGINES.map((e) => ({ value: e, label: ENGINE_LABEL[e] }))} bind:value={add.engine} onchange={onEngineChange} disabled={editing} />
    <TextInput label={t('net.profileName')} bind:value={add.name} mono required readonly={editing} spellcheck={false} hint={t('net.profileNameHint')}
      error={add.name.trim() && !validProfileName(add.name.trim()) ? t('net.profileNameBad') : undefined} />
    {#if add.engine === 'ts'}
      <TextInput label={t('net.tsHostname')} bind:value={add.hostname} mono spellcheck={false} />
      <TextInput label={t('net.tsControl')} bind:value={add.controlUrl} mono spellcheck={false} placeholder="https://headscale.example.com" hint={t('net.tsControlHint')}
        error={validControlUrl(add.controlUrl) ? undefined : t('net.tsControlBad')} />
      <TextInput label={t('net.tsAuthKey')} type="password" bind:value={add.authKey} autocomplete="off" hint={t('net.tsAuthKeyHint')} />
    {:else if add.engine === 'wg'}
      <label class="conf">
        <span class="small">{t('net.wgConf')}</span>
        <textarea class="mono" rows="8" bind:value={add.conf} spellcheck="false" autocomplete="off" placeholder="[Interface]"></textarea>
      </label>
      <input type="file" accept=".conf,text/plain" onchange={pickConf} aria-label={t('net.wgFile')} />
      <p class="small muted">{t('net.wgSecretHint')}</p>
      <Toggle label={t('net.wgDefault')} bind:checked={add.allowDefaultRoute} />
    {:else}
      {#if add.engine === 'ac'}
        <TextInput label={t('net.acServer')} bind:value={add.server} mono required spellcheck={false} placeholder="https://vpn.example.com"
          error={add.server && !validHttpsUrl(add.server) ? t('net.acServerBad') : undefined} />
        <TextInput label={t('net.acGroup')} bind:value={add.group} spellcheck={false} />
      {:else}
        <TextInput label={t('net.fortiHost')} bind:value={add.host} mono required spellcheck={false} hint={t('net.fortiHostHint')}
          error={add.host && !validHost(add.host) ? t('net.fortiHostBad') : undefined} />
        {#if hasPort}
          <TextInput label={t('net.fortiPort')} bind:value={add.port} mono spellcheck={false} required={add.engine === 'axgate'}
            hint={t(add.engine === 'axgate' ? 'net.axPortHint' : 'net.fortiPortHint')}
            error={add.port && !validOptPort(add.port) ? t('net.portBad') : undefined} />
        {/if}
      {/if}
      <TextInput label={t('net.fortiUser')} bind:value={add.username} required spellcheck={false} autocomplete="username" />
      <TextInput label={t('net.password')} type="password" bind:value={add.password} autocomplete="current-password" required={!editing} hint={editing ? t('net.editSecretHint') : undefined} />
      {#if add.engine === 'axgate'}
        <TextInput label={t('net.vpnKey')} type="password" bind:value={add.vpnKey} autocomplete="off" required={!editing} hint={editing ? t('net.editSecretHint') : t('net.vpnKeyHint')} />
        <TextInput label={t('net.axSetup')} bind:value={add.setupUrl} mono spellcheck={false} hint={t('net.axSetupHint')}
          error={add.setupUrl && !validHttpsUrl(add.setupUrl) ? t('net.acServerBad') : undefined} />
      {/if}
      {#if add.engine === 'forti'}
        <TextInput label={t('net.fortiRealm')} bind:value={add.realm} spellcheck={false} />
      {/if}
      <TextInput label={t('net.fortiCert')} bind:value={add.certSha256} mono spellcheck={false} hint={t('net.fortiCertHint')} />
      <div class="probe stack">
        <div class="row">
          <Button size="s" type="button" disabled={!probeAt || probing} loading={probing} onclick={probeCert}>{t('net.probeCert')}</Button>
        </div>
        {#if probed}
          <div class="probe-box stack small" role="group" aria-label={t('net.probeCert')}>
            {#if probed.trusted}
              <p>{t('net.probeTrusted')}</p>
              <div class="row"><Button size="s" type="button" onclick={() => (probed = null)}>{t('common.close')}</Button></div>
            {:else}
              <dl class="probe-dl">
                <dt>{t('net.probeSubject')}</dt><dd class="mono">{probed.subject}</dd>
                <dt>{t('net.probeIssuer')}</dt><dd class="mono">{probed.issuer}</dd>
                <dt>{t('net.probeExpires')}</dt><dd class="mono">{probed.not_after}</dd>
                <dt>{t('net.probeFp')}</dt><dd class="mono">{probed.fingerprint}</dd>
              </dl>
              <p class="muted">{t('net.probeAsk')}</p>
              <div class="row">
                <Button size="s" variant="primary" type="button" onclick={trustProbed}>{t('net.probeTrust')}</Button>
                <Button size="s" type="button" onclick={() => (probed = null)}>{t('common.cancel')}</Button>
              </div>
            {/if}
          </div>
        {/if}
      </div>
      <TextInput label={t('net.addDns')} bind:value={add.dnsDomains} mono spellcheck={false} hint={t('net.addDnsHint')} />
    {/if}
    {#if add.engine !== 'ts'}
      <TextInput label={t('net.addRoutes')} bind:value={add.routes} mono spellcheck={false} hint={t(add.engine === 'forti' ? 'net.addRoutesForti' : 'net.addRoutesHint')}
        error={!validRouteList(add.routes) ? t('net.addRoutesBad') : undefined} />
    {/if}
  </form>
  {#snippet footer()}
    <Button onclick={() => (addOpen = false)}>{t('common.cancel')}</Button>
    <Button variant="primary" type="submit" form="vpn-add-form" disabled={!addOk} loading={addBusy}>{t(editing ? 'common.save' : 'net.add')}</Button>
  {/snippet}
</Dialog>

<Dialog bind:open={ruleOpen} title={t(ruleEditing ? 'net.editRuleTitle' : 'net.addRuleTitle')} description={t('net.ruleBody')} size="s">
  <form id="rule-form" class="stack" onsubmit={saveRule}>
    <CidrInput label={t('net.col.prefix')} bind:value={rulePrefix} bind:valid={rulePrefixValid}
      validate={(n) => (!userPrefixOk(n) ? t('net.ruleTooWide') : ruleDup ? t('net.ruleDup') : null)} />
    <Select label={t('net.col.via')} options={ruleVias} bind:value={ruleVia} />
    {#if ruleVia !== VIA_DIRECT && !items?.some((i) => `${i.engine}:${i.name}` === ruleVia)}
      <p class="small warn-t">{t('net.ruleViaMissing')}</p>
    {/if}
  </form>
  {#snippet footer()}
    <Button onclick={() => (ruleOpen = false)}>{t('common.cancel')}</Button>
    <Button variant="primary" type="submit" form="rule-form" disabled={!rulePrefixValid || ruleDup} loading={ruleBusy}>{t('common.save')}</Button>
  {/snippet}
</Dialog>

<Dialog bind:open={ruleRemoveOpen} title={t('net.removeRuleTitle', { prefix: ruleRemoving?.prefix ?? '' })} description={t('net.removeRuleBody')} size="s">
  {#snippet children()}{/snippet}
  {#snippet footer()}
    <Button onclick={() => (ruleRemoveOpen = false)}>{t('common.cancel')}</Button>
    <Button variant="danger" onclick={removeRule}>{t('net.remove')}</Button>
  {/snippet}
</Dialog>

<Dialog bind:open={secretOpen} title={t('net.setPwTitle', { name: secretFor?.name ?? '' })} description={t(secretMissing ? 'net.setPwMissing' : 'net.setPwBody')} size="s">
  <form id="secret-form" class="stack" onsubmit={saveSecret}>
    <TextInput label={t('net.password')} type="password" bind:value={secretPw} autocomplete="current-password" required />
    {#if secretFor && secretFields(secretFor.engine).includes('vpn_key')}
      <TextInput label={t('net.vpnKey')} type="password" bind:value={secretKey} autocomplete="off" hint={t('net.vpnKeyHint')} />
    {/if}
  </form>
  {#snippet footer()}
    <Button onclick={() => (secretOpen = false)}>{t('common.cancel')}</Button>
    <Button variant="primary" type="submit" form="secret-form" disabled={!secretPw} loading={secretBusy}>{t(secretMissing ? 'net.setPwSaveConnect' : 'net.setPwSave')}</Button>
  {/snippet}
</Dialog>

<Dialog bind:open={importOpen} title={t('net.importTitle', { name: importFor?.name ?? '' })} description={t('net.importBody')} size="s">
  <form id="import-form" class="stack" onsubmit={importPending}>
    <TextInput label={t('net.password')} type="password" bind:value={importPw} autocomplete="current-password" required />
    {#if importFor && secretFields(importFor.engine).includes('vpn_key')}
      <TextInput label={t('net.vpnKey')} type="password" bind:value={importKey} autocomplete="off" hint={t('net.vpnKeyHint')} />
    {/if}
  </form>
  {#snippet footer()}
    <Button onclick={() => (importOpen = false)}>{t('common.cancel')}</Button>
    <Button variant="primary" type="submit" form="import-form" disabled={!importPw} loading={importBusy}>{t('net.import')}</Button>
  {/snippet}
</Dialog>

<Dialog bind:open={removeOpen} title={t('net.removeTitle', { name: removing?.name ?? '' })} description={t(removing?.engine === 'ts' ? 'net.removeBodyTs' : 'net.removeBody')} size="s">
  {#snippet children()}{/snippet}
  {#snippet footer()}
    <Button onclick={() => (removeOpen = false)}>{t('common.cancel')}</Button>
    <Button variant="danger" onclick={confirmRemove}>{t('net.remove')}</Button>
  {/snippet}
</Dialog>


<style>
  .sync-err { align-items: center; gap: var(--sp-2); }
  .card { max-width: 860px; }
  .small { font-size: var(--fs-12); }
  .vpns { list-style: none; margin: 0; padding: 0; display: grid; gap: var(--sp-2); }
  .login { gap: var(--sp-2); align-items: center; padding: var(--sp-2); border-radius: var(--radius-s); background: var(--warn-soft); }
  .vpn { border: 1px solid var(--border); border-radius: var(--radius-m); padding: var(--sp-3); display: grid; gap: 6px; background: var(--surface); }
  .head { display: flex; align-items: flex-start; gap: var(--sp-3); }
  .title { display: flex; align-items: baseline; gap: var(--sp-2); }
  .kind { padding: 0 6px; border-radius: var(--radius-s); background: var(--surface-2); color: var(--text-muted); }
  .actions { gap: var(--sp-2); }
  .grow { flex: 1; }
  .warn-t { color: var(--warn-text); }
  .danger-t { color: var(--danger-text); }
  .where { align-items: flex-end; gap: var(--sp-2); }
  .tbl-wrap { border: 1px solid var(--border); border-radius: var(--radius-m); overflow: auto; background: var(--surface); }
  .tbl { width: 100%; border-collapse: collapse; font-size: var(--fs-13); }
  .tbl th, .tbl td { text-align: left; padding: 8px var(--sp-3); border-bottom: 1px solid var(--border); }
  .tbl th { background: var(--surface-2); color: var(--text-muted); font-weight: 600; }
  .tbl tr:last-child td { border-bottom: 0; }
  .tbl .acts { text-align: right; white-space: nowrap; padding: 2px var(--sp-2); }
  .probe-box { padding: var(--sp-2); border: 1px solid var(--border); border-radius: var(--r-2, 6px); }
  .probe-dl { display: grid; grid-template-columns: max-content 1fr; gap: var(--sp-1) var(--sp-2); margin: 0; }
  .probe-dl dt { color: var(--text-muted, inherit); }
  .probe-dl dd { margin: 0; word-break: break-all; }
  .conf { display: flex; flex-direction: column; gap: var(--sp-1); }
  .conf textarea { width: 100%; box-sizing: border-box; resize: vertical; padding: var(--sp-2); border: 1px solid var(--border); border-radius: var(--r-2, 6px); background: var(--surface, transparent); color: var(--text); font-size: var(--fs-13); }
  .pending { padding-top: var(--sp-2); border-top: 1px solid var(--border); }
  .pending h3 { margin: 0; font-weight: 600; }
  .pending .vpn { display: flex; align-items: center; gap: var(--sp-2); }
</style>
