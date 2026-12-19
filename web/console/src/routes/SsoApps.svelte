<script lang="ts">
  // SSO 앱(등록 클라이언트) 관리: mesh-identity /api/admin/apps. 비밀값은 목록에 그리지 않고,
  // 새로 만들거나 교체한 직후 한 번만 보여 준다. 삭제·비밀값 교체는 확인을 거친다.
  import { Button, DataTable, EmptyState, ErrorState, Loading, StatusBadge, TextInput, t, toast, type Column } from '@sumunjang/ui-shared';
  import { api } from '../lib/api';
  import type { SsoApp } from '../lib/api/types';
  import { requestChange } from '../lib/change.svelte';
  import { session } from '../lib/session.svelte';
  import { isSuper } from '../lib/sso';
  import AppDialog from '../components/AppDialog.svelte';
  import SecretOnce from '../components/SecretOnce.svelte';

  let rows = $state.raw<SsoApp[]>([]);
  let loading = $state(true);
  let err = $state<unknown>(null);
  let q = $state('');
  let open = $state<SsoApp | null>(null);
  let editing = $state<SsoApp | null>(null);
  let dialog = $state(false);
  let secretOpen = $state(false);
  let secrets = $state<{ label: string; value: string }[]>([]);
  const sup = $derived(isSuper(session.admin));

  async function load() {
    loading = true; err = null;
    try {
      rows = await api.apps();
      if (open) open = rows.find((a) => a.client_id === open!.client_id) ?? null;
    } catch (e) { err = e; } finally { loading = false; }
  }
  $effect(() => { load(); });
  $effect(() => {
    const h = () => { editing = null; dialog = true; };
    window.addEventListener('sumunjang:new', h);
    return () => window.removeEventListener('sumunjang:new', h);
  });

  const typeLabel = (a: SsoApp) => t(`sso.type.${a.app_type}`);
  const columns: Column<SsoApp>[] = [
    { key: 'app_name', label: t('sso.col.name'), width: 'minmax(140px,1.2fr)', sortable: true },
    { key: 'client_id', label: 'client_id', width: 'minmax(150px,1.2fr)', sortable: true, mono: true },
    { key: 'app_type', label: t('sso.col.type'), width: '100px', sortable: true, value: typeLabel },
    { key: 'flow', label: t('sso.col.flow'), width: 'minmax(140px,1fr)', noFilter: true, value: (a) => flags(a).join(' · ') },
    { key: 'redirects', label: t('sso.col.redirects'), width: '90px', align: 'end', value: (a) => a.redirect_uris.length },
    { key: 'enabled', label: t('sso.col.status'), width: '90px', sortable: true, value: (a) => (a.enabled ? t('sso.enabled') : t('sso.disabled')) },
  ];
  function flags(a: SsoApp): string[] {
    const f: string[] = [];
    if (a.require_pkce) f.push('PKCE');
    if (a.require_client_secret) f.push('secret');
    if (a.require_par) f.push('PAR');
    if (a.allow_device_grant) f.push('device');
    if (a.allow_client_credentials) f.push('client_credentials');
    return f;
  }

  async function save(a: SsoApp, isNew: boolean) {
    if (isNew) {
      // 비운 client_id·client_secret은 보내지 않아 서버가 만들게 한다.
      const body: Partial<SsoApp> = { ...a };
      delete body.client_secret;
      if (!a.client_id) delete body.client_id;
      const saved = await api.createApp(body);
      secrets = [{ label: 'client_id', value: saved.client_id }, { label: 'client_secret', value: saved.client_secret }];
      secretOpen = true;
      toast(t('sso.created', { name: saved.app_name }), { kind: 'ok' });
      await load();
      open = rows.find((x) => x.client_id === saved.client_id) ?? null;
    } else {
      await api.updateApp(a.client_id, a);
      toast(t('sso.saved', { name: a.app_name }), { kind: 'ok' });
      await load();
    }
  }

  async function rotate(a: SsoApp) {
    const out: { app?: SsoApp } = {};
    const r = await requestChange({
      type: 'action',
      title: t('sso.rotateTitle', { name: a.app_name }),
      lines: [`− ${t('sso.rotateLine1')}`, `+ ${t('sso.rotateLine2')}`],
      button: t('sso.rotateButton'),
      danger: true,
      run: async () => { out.app = await api.rotateAppSecret(a.client_id); return t('sso.rotated'); },
    });
    if (r && out.app) {
      secrets = [{ label: 'client_secret', value: out.app.client_secret }];
      secretOpen = true;
      await load();
    }
  }

  async function remove(a: SsoApp) {
    const r = await requestChange({
      type: 'action',
      title: t('sso.deleteTitle', { name: a.app_name }),
      lines: [`− ${t('sso.deleteLine1', { id: a.client_id })}`, `  ${t('sso.deleteLine2')}`],
      confirm_name: a.client_id,
      button: t('sso.deleteButton'),
      danger: true,
      run: async () => { await api.deleteApp(a.client_id); return t('sso.deleted'); },
    });
    if (r) { open = null; await load(); }
  }

  async function setEnabled(a: SsoApp, on: boolean) {
    const r = await requestChange({
      type: 'action',
      title: on ? t('sso.enableTitle', { name: a.app_name }) : t('sso.disableTitle', { name: a.app_name }),
      lines: on ? [`+ ${t('sso.enableLine')}`] : [`− ${t('sso.disableLine')}`],
      button: on ? t('sso.enableButton') : t('sso.disableButton'),
      danger: !on,
      run: async () => { await api.updateApp(a.client_id, { ...a, enabled: on }); return on ? t('sso.enabledDone') : t('sso.disabledDone'); },
    });
    if (r) await load();
  }
</script>

<div class="page">
  <div class="page-head">
    <div><h1>{t('nav.ssoApps')}</h1><p class="lead">{t('sso.lead')}</p></div>
    <Button variant="primary" icon="plus" onclick={() => { editing = null; dialog = true; }}>{t('sso.add')}</Button>
  </div>
  <div class="filters" role="search"><div class="grow"><TextInput label={t('sso.search')} hideLabel type="search" placeholder={t('sso.searchPh')} bind:value={q} /></div></div>
  {#if err}
    <ErrorState title={t('sso.loadFailed')} details={String(err)} onretry={load} />
  {:else if loading && !rows.length}
    <Loading />
  {:else if !rows.length}
    <EmptyState icon="key" title={t('sso.empty')}>{#snippet action()}<Button variant="primary" icon="plus" onclick={() => { editing = null; dialog = true; }}>{t('sso.add')}</Button>{/snippet}</EmptyState>
  {:else}
    <div class="split" class:one={!open}>
      <DataTable label={t('nav.ssoApps')} {columns} {rows} rowKey={(r) => r.client_id} filter={q} sort={{ key: 'app_name', dir: 'asc' }} height={480} onactivate={(r) => (open = r)}>
        {#snippet cell(r, c)}
          {#if c.key === 'enabled'}
            <StatusBadge kind={r.enabled ? 'ok' : 'offline'} subtle>{r.enabled ? t('sso.enabled') : t('sso.disabled')}</StatusBadge>
          {:else if c.value}{c.value(r)}
          {:else}{String((r as unknown as Record<string, unknown>)[c.key] ?? '')}{/if}
        {/snippet}
      </DataTable>
      {#if open}
        <aside class="card aside stack" aria-label={t('sso.detail')}>
          <h2>{open.app_name}</h2>
          <dl class="kv">
            <dt>client_id</dt><dd class="mono">{open.client_id}</dd>
            <dt>{t('sso.col.type')}</dt><dd>{typeLabel(open)}</dd>
            <dt>{t('sso.col.status')}</dt><dd>{open.enabled ? t('sso.enabled') : t('sso.disabled')}</dd>
            <dt>{t('sso.f.redirects')}</dt><dd class="mono">{#each open.redirect_uris as u (u)}<div>{u}</div>{:else}—{/each}</dd>
            <dt>{t('sso.f.origins')}</dt><dd class="mono">{open.allowed_origins.join(', ') || '—'}</dd>
            <dt>{t('sso.col.flow')}</dt><dd>{flags(open).join(' · ') || '—'}</dd>
            <dt>{t('sso.f.scopes')}</dt><dd class="mono">{open.allowed_scopes.join(' ')}</dd>
            <dt>{t('sso.f.backchannel')}</dt><dd class="mono">{open.backchannel_logout_uri || '—'}</dd>
            <dt>{t('sso.createdAt')}</dt><dd>{open.created_at || '—'}</dd>
          </dl>
          {#if open.description}<p class="muted">{open.description}</p>{/if}
          <div class="actions">
            <Button onclick={() => { editing = open; dialog = true; }}>{t('sso.edit')}</Button>
            <Button onclick={() => setEnabled(open!, !open!.enabled)}>{open.enabled ? t('sso.disableButton') : t('sso.enableButton')}</Button>
            <Button icon="key" onclick={() => rotate(open!)}>{t('sso.rotateButton')}</Button>
            <Button variant="danger" icon="trash" onclick={() => remove(open!)}>{t('sso.deleteButton')}</Button>
          </div>
          <div class="actions"><button class="linkbtn" onclick={() => (open = null)}>{t('common.close')}</button></div>
        </aside>
      {/if}
    </div>
  {/if}
</div>

<AppDialog bind:open={dialog} app={editing} existingIds={rows.map((r) => r.client_id)} canBackchannel={sup} onsave={save} />
<SecretOnce bind:open={secretOpen} title={t('sso.secretTitle')} bind:items={secrets} />

<style>
  .split.one { grid-template-columns: minmax(0, 1fr); }
  .linkbtn { background: none; border: 0; color: var(--accent); cursor: pointer; font: inherit; }
</style>
