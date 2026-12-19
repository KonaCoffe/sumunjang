<script lang="ts">
  // 사용자(계정 테이블 하나). 관리자는 역할(최고 관리자·관리자)이 있는 사용자다.
  // 추가·삭제·역할 변경은 최고 관리자만 한다. 비밀번호 만료·2단계 인증 초기화도 최고 관리자, 기기 만료는 관리자.
  // 외부 사용자 DB를 쓰면 계정은 그 DB가 관리하므로 추가·삭제·역할 변경을 숨긴다.
  import { Banner, Button, DataTable, ErrorState, Loading, Select, StatusBadge, TextInput, t, toast, type Column } from '@sumunjang/ui-shared';
  import { api } from '../lib/api';
  import type { Account, AdminRole, ConsoleDevice } from '../lib/api/types';
  import { requestChange } from '../lib/change.svelte';
  import { errText } from '../lib/format';
  import { navigate } from '../lib/router.svelte';
  import { session } from '../lib/session.svelte';
  import { isSuper } from '../lib/sso';
  import SsoUserDialog from '../components/tools/SsoUserDialog.svelte';

  type Role = AdminRole | 'USER';

  let { params }: { params: Record<string, string> } = $props();
  let rows = $state.raw<Account[]>([]);
  let external = $state(false);
  let loading = $state(true);
  let err = $state<unknown>(null);
  let q = $state('');
  let selected = $state<string | null>(null);
  let devices = $state.raw<ConsoleDevice[] | null>(null);
  let adding = $state(false);
  // 권한 바꾸기를 취소하거나 실패하면 선택 상자를 실제 권한으로 되돌린다(다시 그린다).
  let roleKey = $state(0);

  const sup = $derived(isSuper(session.admin));
  const me = $derived(session.admin?.admin_id ?? '');

  async function load() {
    loading = true; err = null;
    try { const r = await api.accounts(); rows = r.users; external = r.external_db; } catch (e) { err = e; } finally { loading = false; }
  }
  $effect(() => { load(); });

  const detail = $derived(params.id ? rows.find((u) => u.username === params.id) ?? null : null);
  $effect(() => { selected = detail?.username ?? null; });

  // 기기는 SSO sub로 묶인다.
  $effect(() => {
    const u = detail;
    devices = null;
    if (!u) return;
    let cancelled = false;
    api.devices({ q: u.sub, limit: 5000 }).then(
      (d) => { if (!cancelled) devices = d.items.filter((x) => x.user_sub === u.sub); },
      () => { if (!cancelled) devices = []; },
    );
    return () => { cancelled = true; };
  });

  const roleOf = (u: Account): Role => u.admin_role ?? 'USER';
  const roleLabel = (r: Role) => t(`users.role.${r}`);
  const columns: Column<Account>[] = [
    { key: 'username', label: t('users.col.login'), width: 'minmax(110px,1fr)', sortable: true, mono: true },
    { key: 'name', label: t('users.col.name'), width: 'minmax(110px,1fr)', sortable: true },
    { key: 'department', label: t('users.col.dept'), width: 'minmax(100px,1fr)', sortable: true },
    { key: 'email', label: t('users.col.email'), width: 'minmax(150px,1.3fr)', sortable: true },
    { key: 'role', label: t('users.col.role'), width: '110px', sortable: true, value: (u) => roleLabel(roleOf(u)) },
  ];

  async function setRole(u: Account, role: Role) {
    if (role === roleOf(u)) return;
    const r = await requestChange({
      type: 'action',
      title: t('users.roleTitle', { name: u.username }),
      lines: [`± ${roleLabel(roleOf(u))} → ${roleLabel(role)}`, ...(u.username === me ? [`  ${t('users.roleSelf')}`] : [])],
      button: t('users.roleButton'),
      danger: role === 'USER' && !!u.admin_role,
      run: async () => { await api.setRole(u.username, role); return t('users.roleDone', { name: u.username, role: roleLabel(role) }); },
    });
    if (r) await load();
    roleKey++;
  }

  async function remove(u: Account) {
    const r = await requestChange({
      type: 'action',
      title: t('tools.delUser.title', { username: u.username }),
      lines: [`- ${u.username} (${u.name})`, `  ${t('tools.delUser.note')}`],
      confirm_name: u.username,
      button: t('tools.delUser.button'), danger: true,
      run: async () => t('tools.delUser.done', { username: (await api.deleteSsoUser(u.username)).username }),
    });
    if (r) { navigate('/users', { replace: true }); await load(); }
  }

  async function simple(fn: () => Promise<void>, done: string) {
    try { await fn(); toast(done, { kind: 'ok' }); await load(); } catch (e) { toast(errText(e), { kind: 'danger' }); }
  }

  async function expireDevices(u: Account) {
    const n = devices?.length ?? 0;
    const r = await requestChange({
      type: 'action',
      title: t('users.expireTitle', { name: u.username }),
      lines: [`− ${t('users.expireLine1', { count: n })}`, `  ${t('users.expireLine2')}`],
      confirm_name: u.username,
      button: t('users.expireButton'),
      danger: true,
      run: async () => { const x = await api.expireUser(u.sub); return t('users.expired', { count: x.expired }); },
    });
    if (r) devices = null;
  }
</script>

<div class="page">
  <div class="page-head">
    <div><h1>{t('nav.users')}</h1><p class="lead">{t('users.lead')}</p></div>
    {#if sup && !external}<Button variant="primary" icon="plus" onclick={() => (adding = true)}>{t('tools.newUser.add')}</Button>{/if}
  </div>
  {#if external}<Banner kind="info"><p>{t('users.external')}</p></Banner>{/if}
  <div class="filters" role="search"><div class="grow"><TextInput label={t('users.search')} hideLabel type="search" placeholder={t('users.searchPh')} bind:value={q} /></div></div>
  {#if err}
    <ErrorState title={t('users.loadFailed')} details={String(err)} onretry={load} />
  {:else if loading && !rows.length}
    <Loading />
  {:else}
    <div class="split" class:one={!params.id}>
      <DataTable label={t('nav.users')} {columns} {rows} rowKey={(u) => u.username} filter={q} bind:selected height={520} onactivate={(u) => navigate(`/users/${encodeURIComponent(u.username)}`, { replace: true })}>
        {#snippet cell(u, c)}
          {#if c.key === 'role'}
            <StatusBadge kind={u.admin_role ? 'accent' : 'offline'} subtle>{c.value?.(u)}</StatusBadge>
          {:else}
            {String(u[c.key as keyof Account] ?? '')}
          {/if}
        {/snippet}
      </DataTable>
      {#if params.id}
        <aside class="card aside stack" aria-label={t('users.detail')}>
          {#if !detail}
            <p class="muted">{t('users.notFound', { name: params.id })}</p>
          {:else}
            <h2>{detail.username}</h2>
            <p class="muted">{detail.name}{detail.email ? ` · ${detail.email}` : ''}</p>
            <dl class="kv">
              <dt>{t('users.col.dept')}</dt><dd>{detail.department || '—'}</dd>
              <dt>{t('users.col.role')}</dt>
              <dd>
                {#if sup && !external}
                  {#key roleKey}
                    <Select label={t('users.col.role')} hideLabel value={roleOf(detail)} onchange={(v) => setRole(detail!, v)}
                      options={(['USER', 'ADMIN', 'SUPER_ADMIN'] as Role[]).map((r) => ({ value: r, label: roleLabel(r) }))} />
                  {/key}
                {:else}{roleLabel(roleOf(detail))}{/if}
              </dd>
              <dt>{t('users.roles')}</dt><dd class="mono">{detail.roles.length ? detail.roles.join(', ') : '—'}</dd>
              <dt>{t('users.password')}</dt><dd>{detail.require_password_change ? t('users.pwChangeNeeded') : t('users.pwOk')}</dd>
              <dt>{t('users.col.devices')}</dt>
              <dd>
                {#if devices === null}…{:else if !devices.length}{t('common.none')}{:else}
                  <ul class="devs">{#each devices as d (d.device_id)}<li><a class="mono" href="/devices/{encodeURIComponent(d.device_id)}">{d.name}</a> <span class="muted">{d.online ? t('conn.online') : t('conn.offline')}</span></li>{/each}</ul>
                {/if}
              </dd>
            </dl>
            <div class="actions wrap">
              {#if sup && !external}
                <Button onclick={() => simple(() => api.expireUserPassword(detail!.username), t('users.pwExpired', { name: detail!.username }))}>{t('users.expirePw')}</Button>
                <Button onclick={() => simple(() => api.resetUserMfa(detail!.username), t('users.mfaReset', { name: detail!.username }))}>{t('users.resetMfa')}</Button>
              {/if}
              {#if devices?.length}<Button variant="danger" onclick={() => expireDevices(detail!)}>{t('users.expire')}</Button>{/if}
              {#if sup && !external && detail.username !== me}<Button variant="danger" onclick={() => remove(detail!)}>{t('tools.delUser.button')}</Button>{/if}
            </div>
          {/if}
        </aside>
      {/if}
    </div>
  {/if}
</div>

<SsoUserDialog bind:open={adding} oncreated={(u) => { toast(t('tools.newUser.created', { username: u.username }), { kind: 'ok' }); load(); }} />

<style>
  .split.one { grid-template-columns: minmax(0, 1fr); }
  .devs { margin: 0; padding-left: var(--sp-4); }
  .actions.wrap { flex-wrap: wrap; }
</style>
