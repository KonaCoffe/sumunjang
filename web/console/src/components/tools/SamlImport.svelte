<script lang="ts">
  // SAML SP 메타데이터 가져오기: 서버가 XML을 읽어 SP 설정 한 항목을 만든다(POST /api/admin/saml/import-metadata, 상태는 안 바뀐다).
  // 설정에 넣는 것은 SSO 서버 설정 저장(PUT /api/admin/config, SUPER_ADMIN)과 같아서 차이 보기 → 확인을 거친다.
  import { Banner, Button, t } from '@sumunjang/ui-shared';
  import { api } from '../../lib/api';
  import type { SamlSp } from '../../lib/api/types';
  import { requestChange } from '../../lib/change.svelte';
  import { session } from '../../lib/session.svelte';
  import { configDiff, isSuper } from '../../lib/sso';
  import { mergeSamlSp } from '../../lib/ssoTools';
  import TextArea from '../TextArea.svelte';

  const sup = $derived(isSuper(session.admin));
  let xml = $state('');
  let sp = $state.raw<SamlSp | null>(null);
  let error = $state<string | null>(null);
  let busy = $state(false);

  async function parse() {
    busy = true; error = null; sp = null;
    try { sp = await api.importSamlMetadata(xml); } catch (e) { error = e instanceof Error ? e.message : String(e); } finally { busy = false; }
  }

  async function add() {
    if (!sp) return;
    try {
      const cfg = await api.ssoConfig();
      const { config, replaced } = mergeSamlSp(cfg, sp);
      const diff = configDiff({ saml_sps: cfg.saml_sps ?? [] }, { saml_sps: config.saml_sps });
      const r = await requestChange({
        type: 'action', title: t(replaced ? 'tools.saml.replaceTitle' : 'tools.saml.addTitle', { entity: sp.entity_id }),
        lines: [], diff, button: t('ssoCfg.apply'), danger: replaced,
        run: async () => { await api.saveSsoConfig(config); return t('ssoCfg.saved'); },
      });
      if (r) { sp = null; xml = ''; }
    } catch (e) { error = e instanceof Error ? e.message : String(e); }
  }
</script>

<section class="card stack" aria-labelledby="saml-h">
  <h2 id="saml-h">{t('tools.saml.title')}</h2>
  <p class="muted small">{t('tools.saml.lead')}</p>
  <TextArea label={t('tools.saml.xml')} bind:value={xml} mono rows={10} />
  <div class="actions"><Button loading={busy} disabled={busy || !xml.trim()} onclick={parse}>{t('tools.saml.parse')}</Button></div>
  {#if error}<Banner kind="danger"><p>{error}</p></Banner>{/if}
  {#if sp}
    <dl class="kv">
      <dt>entity_id</dt><dd class="mono">{sp.entity_id}</dd>
      <dt>acs_urls</dt><dd class="mono">{sp.acs_urls.join(', ') || '—'}</dd>
    </dl>
    <details><summary>{t('tools.diag.raw')}</summary><pre class="mono raw">{JSON.stringify(sp, null, 2)}</pre></details>
    {#if !sup}<Banner kind="info"><p>{t('tools.superOnly')}</p></Banner>{/if}
    <div class="actions"><Button variant="primary" disabled={!sup} onclick={add}>{t('tools.saml.add')}</Button></div>
  {/if}
</section>

<style>
  .small { font-size: var(--fs-12); }
  .raw { max-height: 280px; overflow: auto; font-size: var(--fs-12); white-space: pre-wrap; }
</style>
