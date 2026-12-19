<script lang="ts">
  // 트레이 SSE 터널 목록(GET /api/admin/overview의 active_tunnels)과 강제 로그아웃(POST /oauth2/v1/tunnel/force-logout).
  // 강제 로그아웃은 그 사용자의 터널에 로그아웃을 보내고 웹 SSO 세션도 끝낸다. 되돌릴 수 없으므로 확인을 거친다.
  import { Button, EmptyState, ErrorState, Loading, TextInput, t } from '@sumunjang/ui-shared';
  import { api } from '../../lib/api';
  import type { SsoTunnel } from '../../lib/api/types';
  import { requestChange } from '../../lib/change.svelte';

  let tunnels = $state.raw<SsoTunnel[] | null>(null);
  let err = $state<unknown>(null);
  let uname = $state('');

  async function load() {
    err = null;
    try { tunnels = (await api.ssoOverview()).active_tunnels; } catch (e) { err = e; }
  }
  $effect(() => { load(); });

  async function logout(username: string | null) {
    const who = username ?? t('tools.tunnels.everyone');
    const r = await requestChange({
      type: 'action', title: t('tools.tunnels.logoutTitle', { user: who }),
      lines: [`− ${t('tools.tunnels.logoutLine1', { user: who })}`, `− ${t('tools.tunnels.logoutLine2')}`],
      confirm_name: username ?? 'ALL', button: t('tools.tunnels.logout'), danger: true,
      run: async () => { const x = await api.forceLogout(username); return t('tools.tunnels.done', { tunnels: x.pushed_tunnels, sessions: x.ended_sessions }); },
    });
    if (r) { uname = ''; await load(); }
  }
</script>

<section class="card stack" aria-labelledby="tun-h">
  <div class="section-head">
    <h2 id="tun-h">{t('tools.tunnels.title')}</h2>
    <Button size="s" icon="refresh" onclick={load}>{t('sec.refresh')}</Button>
  </div>
  <p class="muted small">{t('tools.tunnels.lead')}</p>
  {#if err}
    <ErrorState title={t('tools.loadFailed')} details={String(err)} onretry={load} />
  {:else if !tunnels}
    <Loading />
  {:else if !tunnels.length}
    <EmptyState icon="route" title={t('tools.tunnels.none')} />
  {:else}
    <div class="tbl-wrap"><table class="tbl">
      <thead><tr><th>{t('tools.users.name')}</th><th>username</th><th>{t('tools.users.dept')}</th><th>IP</th><th>tunnel</th><th></th></tr></thead>
      <tbody>
        {#each tunnels as x (x.tunnel_id)}
          <tr><td>{x.name}</td><td class="mono">{x.username}</td><td>{x.department}</td><td class="mono">{x.client_ip}</td><td class="mono">{x.tunnel_id}</td>
            <td class="end"><Button size="s" variant="danger" disabled={!x.username} onclick={() => logout(x.username)}>{t('tools.tunnels.logout')}</Button></td></tr>
        {/each}
      </tbody>
    </table></div>
  {/if}
  <form class="row" onsubmit={(e) => { e.preventDefault(); if (uname.trim()) logout(uname.trim()); }}>
    <TextInput label={t('tools.tunnels.byName')} bind:value={uname} autocomplete="off" />
    <Button type="submit" variant="danger" disabled={!uname.trim()}>{t('tools.tunnels.logout')}</Button>
    <Button variant="danger" onclick={() => logout(null)}>{t('tools.tunnels.logoutAll')}</Button>
  </form>
</section>

<style>
  .small { font-size: var(--fs-12); }
  .row { display: flex; gap: var(--sp-2); align-items: end; flex-wrap: wrap; }
</style>
