<script lang="ts">
  // SSO 실시간 이벤트(GET /api/admin/hub/sse)와 내 알림 설정(GET/PUT /api/admin/me/notification-prefs).
  // 서버가 내 설정으로 이벤트를 거른다. 화면을 떠나면 연결을 끊는다. 알림 설정은 나에게만 적용된다.
  import { Button, EmptyState, ErrorState, Loading, StatusBadge, Toggle, t, toast } from '@sumunjang/ui-shared';
  import type { BadgeKind } from '@sumunjang/ui-shared';
  import { api } from '../../lib/api';
  import type { LiveState, NotificationPrefs, SsoHubEvent } from '../../lib/api/types';

  const MAX = 200;
  let events = $state.raw<SsoHubEvent[]>([]);
  let conn = $state<LiveState>('connecting');
  let paused = $state(false);

  $effect(() => {
    const stop = api.subscribeSso((e) => {
      if (paused) return;
      events = [e, ...events].slice(0, MAX);
      if (prefs?.toast_enabled && (e.severity === 'error' || e.severity === 'warning')) toast(e.summary, { kind: e.severity === 'error' ? 'danger' : 'warn' });
    }, (s) => (conn = s));
    return stop;
  });

  const KIND: Record<string, BadgeKind> = { error: 'danger', warning: 'warn', success: 'ok', info: 'accent' };

  let prefs = $state<NotificationPrefs | null>(null);
  let perr = $state<unknown>(null);
  let saving = $state(false);
  async function loadPrefs() {
    perr = null;
    try { prefs = await api.notificationPrefs(); } catch (e) { perr = e; }
  }
  $effect(() => { loadPrefs(); });
  async function savePrefs() {
    if (!prefs) return;
    saving = true;
    try { prefs = await api.saveNotificationPrefs($state.snapshot(prefs)); toast(t('tools.events.saved'), { kind: 'ok' }); }
    catch (e) { toast(e instanceof Error ? e.message : String(e), { kind: 'danger' }); }
    finally { saving = false; }
  }
</script>

<section class="card stack" aria-labelledby="ev-h">
  <div class="section-head">
    <h2 id="ev-h">{t('tools.events.title')}</h2>
    <div class="row">
      <StatusBadge kind={conn === 'open' ? 'ok' : conn === 'down' ? 'danger' : 'offline'} subtle>{t(`tools.events.state.${conn}`)}</StatusBadge>
      <Button size="s" onclick={() => (paused = !paused)}>{paused ? t('tools.events.resume') : t('tools.events.pause')}</Button>
      <Button size="s" disabled={!events.length} onclick={() => (events = [])}>{t('tools.events.clear')}</Button>
    </div>
  </div>
  <p class="muted small">{t('tools.events.lead')}</p>
  {#if !events.length}
    <EmptyState icon="log" title={t('tools.events.none')} />
  {:else}
    <ol class="feed" aria-live="polite">
      {#each events as e (e.event_id)}
        <li><span class="mono small">{e.timestamp}</span> <StatusBadge kind={KIND[e.severity] ?? 'accent'} subtle>{e.category}</StatusBadge> <span class="mono small">{e.event_name}</span> <span>{e.summary}</span></li>
      {/each}
    </ol>
  {/if}
</section>

<section class="card stack" aria-labelledby="pref-h">
  <h2 id="pref-h">{t('tools.events.prefs')}</h2>
  <p class="muted small">{t('tools.events.prefsLead')}</p>
  {#if perr}
    <ErrorState title={t('tools.loadFailed')} details={String(perr)} onretry={loadPrefs} />
  {:else if !prefs}
    <Loading lines={3} />
  {:else}
    <div class="toggles">
      <Toggle label={t('tools.events.toast')} bind:checked={prefs.toast_enabled} />
      <Toggle label={t('tools.events.feed')} bind:checked={prefs.feed_enabled} />
    </div>
    <fieldset class="toggles"><legend>{t('tools.events.levels')}</legend>
      {#each Object.keys(prefs.levels) as k (k)}<Toggle label={k} bind:checked={prefs.levels[k]} />{/each}
    </fieldset>
    <fieldset class="toggles"><legend>{t('tools.events.categories')}</legend>
      {#each Object.keys(prefs.categories) as k (k)}<Toggle label={k} bind:checked={prefs.categories[k]} />{/each}
    </fieldset>
    <div class="actions"><Button variant="primary" loading={saving} onclick={savePrefs}>{t('tools.events.save')}</Button></div>
  {/if}
</section>

<style>
  .small { font-size: var(--fs-12); }
  .row { display: flex; gap: var(--sp-2); align-items: center; }
  .feed { list-style: none; margin: 0; padding: 0; display: grid; gap: var(--sp-1, 4px); max-height: 420px; overflow: auto; }
  .toggles { display: flex; gap: var(--sp-4); flex-wrap: wrap; border: 0; padding: 0; margin: 0; }
  .toggles legend { font-size: var(--fs-13); font-weight: 550; margin-bottom: var(--sp-2); padding: 0; }
</style>
