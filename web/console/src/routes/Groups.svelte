<script lang="ts">
  import { Button, EmptyState, ErrorState, Loading, t } from '@sumunjang/ui-shared';
  import { api, listAll } from '../lib/api';
  import type { GroupRule } from '../lib/api/types';
  import { navigate } from '../lib/router.svelte';

  let groups = $state.raw<GroupRule[] | null>(null);
  let err = $state<unknown>(null);
  async function load() {
    err = null;
    try { groups = await listAll(api, 'groups'); } catch (e) { err = e; }
  }
  $effect(() => { load(); });

  $effect(() => {
    const h = () => navigate('/groups/new');
    window.addEventListener('sumunjang:new', h);
    return () => window.removeEventListener('sumunjang:new', h);
  });
</script>

<div class="page">
  <div class="page-head">
    <div>
      <h1>{t('nav.groups')}</h1>
      <p class="lead">{t('groups.lead')}</p>
    </div>
    <Button variant="primary" icon="plus" onclick={() => navigate('/groups/new')}>{t('groups.add')}</Button>
  </div>
  {#if err}
    <ErrorState title={t('groups.loadFailed')} details={String(err)} onretry={load} />
  {:else if !groups}
    <Loading />
  {:else if !groups.length}
    <div class="card"><EmptyState icon="group" title={t('groups.empty')} /></div>
  {:else}
    <div class="tbl-wrap">
      <table class="tbl">
        <caption class="sr-only">{t('nav.groups')}</caption>
        <thead>
          <tr>
            <th scope="col">{t('groups.col.id')}</th>
            <th scope="col">{t('groups.col.match')}</th>
            <th scope="col">{t('groups.col.desc')}</th>
          </tr>
        </thead>
        <tbody>
          {#each groups as g (g.id)}
            <tr>
              <td><a class="mono" href="/groups/{encodeURIComponent(g.id)}">{g.id}</a></td>
              <td class="mono">{g.match}{#if g.expires_field}<span class="muted"> · {t('groups.expires', { field: g.expires_field })}</span>{/if}</td>
              <td>{g.description ?? ''}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</div>
