<script lang="ts">
  // SSO 도구: SSO 서버 진단, 스냅샷·동기화, SQL 콘솔, SAML 가져오기, 트레이 터널, 실시간 이벤트.
  // 진단, SSO 사용자(속성 매핑 결과)와 동기화, SQL 콘솔, SAML 메타데이터 가져오기, 트레이 터널, 실시간 이벤트.
  import { Tabs, t } from '@sumunjang/ui-shared';
  import { navigate } from '../lib/router.svelte';
  import DiagPanel from '../components/tools/DiagPanel.svelte';
  import SamlImport from '../components/tools/SamlImport.svelte';
  import SqlConsole from '../components/tools/SqlConsole.svelte';
  import SsoEvents from '../components/tools/SsoEvents.svelte';
  import SsoUsersPanel from '../components/tools/SsoUsersPanel.svelte';
  import TunnelsPanel from '../components/tools/TunnelsPanel.svelte';

  let { params }: { params: Record<string, string> } = $props();
  const TABS = ['diag', 'users', 'sql', 'saml', 'tunnels', 'events'];
  const tab = $derived(TABS.includes(params.tab) ? params.tab : 'diag');
</script>

<div class="page">
  <div class="page-head"><div><h1>{t('nav.ssoTools')}</h1><p class="lead">{t('tools.lead')}</p></div></div>
  <Tabs label={t('nav.ssoTools')} selected={tab} onchange={(id) => navigate(`/sso-tools/${id}`, { replace: true })}
    tabs={TABS.map((id) => ({ id, label: t(`tools.tab.${id}`) }))}>
    {#snippet children(sel)}
      <div class="stack">
        {#if sel === 'diag'}<DiagPanel />
        {:else if sel === 'users'}<SsoUsersPanel />
        {:else if sel === 'sql'}<SqlConsole />
        {:else if sel === 'saml'}<SamlImport />
        {:else if sel === 'tunnels'}<TunnelsPanel />
        {:else if sel === 'events'}<SsoEvents />
        {/if}
      </div>
    {/snippet}
  </Tabs>
</div>
