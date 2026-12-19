<script lang="ts">
  // SSO 보안 조치: 로그인 잠금, 활성 세션, 사용자 조치, 서명 키, SCIM 토큰(mesh-identity /api/admin/*).
  // 되돌리기 어려운 동작은 모두 확인(requestChange)을 거친다. SUPER_ADMIN 전용 동작은 서버 규칙대로 버튼을 끈다.
  import { Banner, Button, EmptyState, ErrorState, Loading, StatusBadge, Tabs, TextInput, absTime, t, toast } from '@sumunjang/ui-shared';
  import { api } from '../lib/api';
  import type { ActiveSession, LoginLock, ScimTokens, SigningKeys } from '../lib/api/types';
  import { requestChange } from '../lib/change.svelte';
  import { navigate } from '../lib/router.svelte';
  import { session } from '../lib/session.svelte';
  import { durationParts, isSuper } from '../lib/sso';
  import SecretOnce from '../components/SecretOnce.svelte';

  let { params }: { params: Record<string, string> } = $props();
  const TABS = ['locks', 'sessions', 'users', 'keys', 'scim'];
  const tab = $derived(TABS.includes(params.tab) ? params.tab : 'locks');
  const sup = $derived(isSuper(session.admin));

  let locks = $state.raw<LoginLock[] | null>(null);
  let sessions = $state.raw<ActiveSession[] | null>(null);
  let keys = $state.raw<SigningKeys | null>(null);
  let scim = $state.raw<ScimTokens | null>(null);
  let err = $state<unknown>(null);

  async function load(which: string) {
    err = null;
    try {
      if (which === 'locks') locks = await api.loginLocks();
      else if (which === 'sessions') sessions = await api.activeSessions();
      else if (which === 'keys') keys = await api.signingKeys();
      else if (which === 'scim') scim = await api.scimTokens();
    } catch (e) { err = e; }
  }
  $effect(() => { load(tab); });

  const dur = (s: number) => { const p = durationParts(s); return t(`dur.${p.unit}`, { n: p.n }); };
  const epoch = (s: number) => absTime(s);

  // ── 잠금 ──
  async function unlock(l: LoginLock) {
    const r = await requestChange({
      type: 'action', title: t('sec.unlockTitle', { key: l.key }),
      lines: [`+ ${t('sec.unlockLine', { scope: l.scope, key: l.key })}`],
      button: t('sec.unlock'),
      run: async () => { await api.unlock(l.scope, l.key); return t('sec.unlocked'); },
    });
    if (r) await load('locks');
  }

  // ── 세션 ──
  const byUser = $derived.by(() => {
    const m = new Map<string, { sub: string; name: string; apps: Map<string, number> }>();
    for (const s of sessions ?? []) {
      const u = m.get(s.user_sub) ?? { sub: s.user_sub, name: s.name || s.username || s.user_sub, apps: new Map() };
      u.apps.set(s.client_id, (u.apps.get(s.client_id) ?? 0) + 1);
      m.set(s.user_sub, u);
    }
    return [...m.values()].sort((a, b) => a.sub.localeCompare(b.sub));
  });
  async function revoke(what: { user_sub?: string; client_id?: string; revoke_all?: boolean }, title: string, line: string, confirm?: string) {
    const r = await requestChange({
      type: 'action', title, lines: [`− ${line}`, `  ${t('sec.revokeNote')}`], confirm_name: confirm, button: t('sec.revoke'), danger: true,
      run: async () => { const x = await api.revokeSessions(what); return t('sec.revoked', { count: x.revoked_sessions }); },
    });
    if (r) await load('sessions');
  }

  // ── 사용자 조치 ──
  let uname = $state('');
  async function userAction(kind: 'mfa' | 'pw') {
    const u = uname.trim();
    if (!u) return;
    const r = await requestChange({
      type: 'action',
      title: kind === 'mfa' ? t('sec.userMfaTitle', { user: u }) : t('sec.userPwTitle', { user: u }),
      lines: kind === 'mfa' ? [`− ${t('sec.userMfaLine1')}`, `  ${t('sec.userMfaLine2')}`] : [`− ${t('sec.userPwLine')}`],
      confirm_name: u, button: kind === 'mfa' ? t('sec.userMfa') : t('sec.userPw'), danger: true,
      run: async () => { if (kind === 'mfa') await api.resetUserMfa(u); else await api.expireUserPassword(u); return t('sec.userDone'); },
    });
    if (r) uname = '';
  }

  // ── 서명 키 ──
  async function rotateKey() {
    const r = await requestChange({
      type: 'action', title: t('sec.rotateTitle'),
      lines: [`+ ${t('sec.rotateLine1')}`, `  ${t('sec.rotateLine2', { kid: keys?.active.kid ?? '' })}`],
      button: t('sec.rotate'), danger: true,
      run: async () => { const x = await api.rotateSigningKey(); return t('sec.rotated', { kid: x.active_kid }); },
    });
    if (r) await load('keys');
  }
  async function purgeKey(kid: string) {
    const r = await requestChange({
      type: 'action', title: t('sec.purgeTitle', { kid }),
      lines: [`− ${t('sec.purgeLine1', { kid })}`, `  ${t('sec.purgeLine2')}`],
      confirm_name: kid, button: t('sec.purge'), danger: true,
      run: async () => { await api.purgeSigningKey(kid); return t('sec.purged'); },
    });
    if (r) await load('keys');
  }

  // ── SCIM ──
  let tokName = $state('');
  let secretOpen = $state(false);
  let secrets = $state<{ label: string; value: string }[]>([]);
  async function createToken() {
    const n = tokName.trim();
    if (!n) return;
    try {
      const x = await api.createScimToken(n);
      secrets = [{ label: t('sec.scimName'), value: x.name }, { label: 'Bearer', value: x.token }];
      secretOpen = true; tokName = '';
      await load('scim');
    } catch (e) { toast(e instanceof Error ? e.message : String(e), { kind: 'danger' }); }
  }
  async function deleteToken(name: string) {
    const r = await requestChange({
      type: 'action', title: t('sec.scimDeleteTitle', { name }),
      lines: [`− ${t('sec.scimDeleteLine', { name })}`], confirm_name: name, button: t('sec.scimDelete'), danger: true,
      run: async () => { await api.deleteScimToken(name); return t('sec.scimDeleted'); },
    });
    if (r) await load('scim');
  }
</script>

<div class="page">
  <div class="page-head"><div><h1>{t('nav.security')}</h1><p class="lead">{t('sec.lead')}</p></div></div>
  <Tabs label={t('nav.security')} selected={tab} onchange={(id) => navigate(`/security/${id}`, { replace: true })}
    tabs={[{ id: 'locks', label: t('sec.tab.locks') }, { id: 'sessions', label: t('sec.tab.sessions') }, { id: 'users', label: t('sec.tab.users') }, { id: 'keys', label: t('sec.tab.keys') }, { id: 'scim', label: t('sec.tab.scim') }]}>
    {#snippet children(sel)}
      {#if err}
        <ErrorState title={t('sec.loadFailed')} details={String(err)} onretry={() => load(sel)} />
      {:else if sel === 'locks'}
        {#if !locks}<Loading />
        {:else if !locks.length}<EmptyState icon="lock" title={t('sec.noLocks')} />
        {:else}
          <div class="tbl-wrap"><table class="tbl">
            <thead><tr><th>{t('sec.col.scope')}</th><th>{t('sec.col.key')}</th><th class="end">{t('sec.col.failures')}</th><th>{t('sec.col.state')}</th><th></th></tr></thead>
            <tbody>
              {#each locks as l (l.scope + l.key)}
                <tr>
                  <td class="mono">{l.scope}</td><td class="mono">{l.key}</td><td class="end">{l.failures}</td>
                  <td>{#if l.locked}<StatusBadge kind="danger" subtle>{t('sec.locked', { left: dur(l.retry_after_secs) })}</StatusBadge>{:else}<StatusBadge kind="warn" subtle>{t('sec.counting')}</StatusBadge>{/if}</td>
                  <td class="end"><Button size="s" onclick={() => unlock(l)}>{t('sec.unlock')}</Button></td>
                </tr>
              {/each}
            </tbody>
          </table></div>
        {/if}
        <div class="actions"><Button size="s" icon="refresh" onclick={() => load('locks')}>{t('sec.refresh')}</Button></div>
      {:else if sel === 'sessions'}
        {#if !sessions}<Loading />
        {:else}
          <div class="section-head">
            <p class="muted">{t('sec.sessionsCount', { count: sessions.length, users: byUser.length })}</p>
            <Button size="s" icon="refresh" onclick={() => load('sessions')}>{t('sec.refresh')}</Button>
            <Button size="s" variant="danger" disabled={!sessions.length} onclick={() => revoke({ revoke_all: true }, t('sec.revokeAllTitle'), t('sec.revokeAllLine', { count: sessions!.length }), 'ALL')}>{t('sec.revokeAll')}</Button>
          </div>
          {#if !sessions.length}<EmptyState icon="user" title={t('sec.noSessions')} />
          {:else}
            <div class="tbl-wrap"><table class="tbl">
              <thead><tr><th>{t('sec.col.user')}</th><th>{t('sec.col.apps')}</th><th></th></tr></thead>
              <tbody>
                {#each byUser as u (u.sub)}
                  <tr>
                    <td><span class="mono">{u.sub}</span>{#if u.name && u.name !== u.sub}<span class="muted"> · {u.name}</span>{/if}</td>
                    <td><div class="chips">{#each [...u.apps] as [app, n] (app)}
                      <button class="chip" title={t('sec.revokeApp', { app })} onclick={() => revoke({ user_sub: u.sub, client_id: app }, t('sec.revokeAppTitle', { user: u.sub, app }), t('sec.revokeAppLine', { user: u.sub, app, count: n }))}><span class="mono">{app}</span> ×{n} <span aria-hidden="true">✕</span></button>
                    {/each}</div></td>
                    <td class="end"><Button size="s" variant="danger" onclick={() => revoke({ user_sub: u.sub }, t('sec.revokeUserTitle', { user: u.sub }), t('sec.revokeUserLine', { user: u.sub }))}>{t('sec.revokeUser')}</Button></td>
                  </tr>
                {/each}
              </tbody>
            </table></div>
          {/if}
        {/if}
      {:else if sel === 'users'}
        <section class="card stack narrow">
          <p class="muted">{t('sec.usersLead')}</p>
          {#if !sup}<Banner kind="info"><p>{t('sso.superOnly')}</p></Banner>{/if}
          <TextInput label={t('sec.username')} bind:value={uname} mono autocomplete="off" />
          <div class="actions">
            <Button icon="lock" disabled={!sup || !uname.trim()} onclick={() => userAction('mfa')}>{t('sec.userMfa')}</Button>
            <Button icon="key" disabled={!sup || !uname.trim()} onclick={() => userAction('pw')}>{t('sec.userPw')}</Button>
          </div>
        </section>
      {:else if sel === 'keys'}
        {#if !keys}<Loading />
        {:else}
          {#if !keys.persistent}<Banner kind="warn"><p>{t('sec.keysVolatile')}</p></Banner>{/if}
          <div class="tbl-wrap"><table class="tbl">
            <thead><tr><th>kid</th><th>{t('sec.col.keyState')}</th><th>{t('sec.col.since')}</th><th>{t('sec.col.expires')}</th><th></th></tr></thead>
            <tbody>
              <tr><td class="mono">{keys.active.kid}</td><td><StatusBadge kind="ok" subtle>{t('sec.keyActive')}</StatusBadge></td><td>{epoch(keys.active.created_at)}</td><td>—</td>
                <td class="end"><Button size="s" disabled={!sup} title={sup ? undefined : t('sso.superOnly')} onclick={rotateKey}>{t('sec.rotate')}</Button></td></tr>
              {#each keys.retired as k (k.kid)}
                <tr><td class="mono">{k.kid}</td><td><StatusBadge kind="offline" subtle>{t('sec.keyRetired')}</StatusBadge></td><td>{epoch(k.retired_at)}</td><td>{k.expires_at ? epoch(k.expires_at) : t('sec.keepForever')}</td>
                  <td class="end"><Button size="s" variant="danger" disabled={!sup} onclick={() => purgeKey(k.kid)}>{t('sec.purge')}</Button></td></tr>
              {/each}
            </tbody>
          </table></div>
          <p class="muted small">{t('sec.keysNote', { keep: keys.retired_key_retention_secs ? dur(keys.retired_key_retention_secs) : t('sec.keepForever') })}</p>
        {/if}
      {:else}
        {#if !scim}<Loading />
        {:else}
          <dl class="kv">
            <dt>{t('sec.scimEnabled')}</dt><dd>{scim.enabled ? `● ${t('common.on')}` : `○ ${t('common.off')}`}</dd>
            <dt>{t('sec.scimBase')}</dt><dd class="mono">{scim.base_url}</dd>
          </dl>
          {#if !scim.enabled}<p class="warn-t small">▲ {t('sec.scimOff')}</p>{/if}
          {#if scim.tokens.length}
            <div class="tbl-wrap"><table class="tbl">
              <thead><tr><th>{t('sec.scimName')}</th><th></th></tr></thead>
              <tbody>{#each scim.tokens as tk (tk.name)}<tr><td class="mono">{tk.name}</td><td class="end"><Button size="s" variant="danger" disabled={!sup} onclick={() => deleteToken(tk.name)}>{t('sec.scimDelete')}</Button></td></tr>{/each}</tbody>
            </table></div>
          {:else}<p class="muted">{t('sec.scimNone')}</p>{/if}
          <form class="row" onsubmit={(e) => { e.preventDefault(); createToken(); }}>
            <TextInput label={t('sec.scimNew')} bind:value={tokName} mono maxlength={64} disabled={!sup} />
            <Button type="submit" variant="primary" icon="plus" disabled={!sup || !tokName.trim()}>{t('sec.scimCreate')}</Button>
          </form>
          {#if !sup}<p class="muted small">{t('sso.superOnly')}</p>{/if}
        {/if}
      {/if}
    {/snippet}
  </Tabs>
</div>

<SecretOnce bind:open={secretOpen} title={t('sec.scimSecretTitle')} bind:items={secrets} />

<style>
  .narrow { max-width: 520px; }
  .small { font-size: var(--fs-12); }
  .row { display: flex; gap: var(--sp-3); align-items: flex-end; max-width: 520px; }
  .row > :first-child { flex: 1; }
  button.chip { cursor: pointer; font: inherit; font-size: var(--fs-12); }
  button.chip:hover { border-color: var(--danger); }
</style>
