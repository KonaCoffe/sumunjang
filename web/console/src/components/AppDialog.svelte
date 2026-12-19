<script lang="ts">
  // SSO 앱 추가·편집. 화면 검사(절대 URI, origin 꼴)는 서버 검사에 덧붙일 뿐이다.
  // 편집은 받은 앱 전체를 복사해 고치므로 화면에 없는 필드와 client_secret을 그대로 돌려보낸다
  // (client_secret을 비워 보내면 서버가 새로 만든다).
  import { Banner, Button, Dialog, Select, TextInput, Toggle, t } from '@sumunjang/ui-shared';
  import type { SsoApp } from '../lib/api/types';
  import { blankApp, checkOrigin, checkRedirectUri, firstError, splitLines } from '../lib/sso';
  import { errText } from '../lib/format';
  import TextArea from './TextArea.svelte';

  let {
    open = $bindable(false),
    app,
    existingIds,
    canBackchannel,
    onsave,
  }: { open?: boolean; app: SsoApp | null; existingIds: string[]; canBackchannel: boolean; onsave: (a: SsoApp, isNew: boolean) => Promise<void> } = $props();

  let d = $state<SsoApp>(blankApp());
  let redirects = $state(''), logouts = $state(''), origins = $state(''), scopes = $state(''), roles = $state('');
  let tokenTtl = $state(''), codeTtl = $state(''), consentDays = $state('365');
  let bc = $state(''), launch = $state(''), alg = $state('');
  let saving = $state(false);
  let error = $state<string | null>(null);

  $effect(() => {
    if (!open) return;
    d = structuredClone($state.snapshot(app) ?? blankApp()) as SsoApp;
    redirects = d.redirect_uris.join('\n');
    logouts = d.post_logout_redirect_uris.join('\n');
    origins = d.allowed_origins.join('\n');
    scopes = d.allowed_scopes.join(' ');
    roles = d.service_roles.join(' ');
    tokenTtl = d.access_token_ttl_secs ? String(d.access_token_ttl_secs) : '';
    codeTtl = d.sso_code_ttl_secs ? String(d.sso_code_ttl_secs) : '';
    consentDays = String(d.consent_ttl_days);
    bc = d.backchannel_logout_uri ?? ''; launch = d.launch_url_or_path ?? ''; alg = d.signing_algorithm ?? '';
    error = null; saving = false;
  });

  const isNew = $derived(!app);
  const words = (s: string) => [...new Set(s.split(/[\s,]+/).filter(Boolean))];
  const redirectErr = $derived(firstError(splitLines(redirects), (v) => checkRedirectUri(v).error));
  const redirectWarn = $derived(splitLines(redirects).map((v) => checkRedirectUri(v).warn).find(Boolean) ?? null);
  const logoutErr = $derived(firstError(splitLines(logouts), (v) => checkRedirectUri(v).error));
  const originErr = $derived(firstError(splitLines(origins), checkOrigin));
  const bcErr = $derived(bc.trim() ? checkRedirectUri(bc).error : null);
  const num = (s: string) => (s.trim() === '' ? null : /^\d+$/.test(s.trim()) ? Number(s.trim()) : NaN);
  const ttlErr = $derived([num(tokenTtl), num(codeTtl), num(consentDays)].some((n) => Number.isNaN(n)));
  const idTaken = $derived(isNew && !!d.client_id.trim() && existingIds.some((x) => x.toLowerCase() === d.client_id.trim().toLowerCase()));
  const pkceMissing = $derived(d.require_pkce && d.allowed_pkce_methods.length === 0);
  const ok = $derived(!!d.app_name.trim() && !redirectErr && !logoutErr && !originErr && !bcErr && !ttlErr && !idTaken && !pkceMissing);
  const bcChanged = $derived(bc.trim() !== (app?.backchannel_logout_uri ?? '').trim());

  const fmt = (e: { key: string; value: string } | null) => (e ? t(e.key, { value: e.value }) : null);

  function togglePkce(m: string, on: boolean) {
    d.allowed_pkce_methods = on ? [...new Set([...d.allowed_pkce_methods, m])] : d.allowed_pkce_methods.filter((x) => x !== m);
  }

  async function save() {
    if (!ok || saving) return;
    const out: SsoApp = {
      ...d,
      app_name: d.app_name.trim(),
      client_id: d.client_id.trim(),
      redirect_uris: splitLines(redirects),
      post_logout_redirect_uris: splitLines(logouts),
      allowed_origins: splitLines(origins).map((o) => o.replace(/\/$/, '')),
      allowed_scopes: words(scopes),
      service_roles: words(roles),
      access_token_ttl_secs: num(tokenTtl),
      sso_code_ttl_secs: num(codeTtl),
      consent_ttl_days: num(consentDays) ?? 365,
      backchannel_logout_uri: bc.trim() || null,
      launch_url_or_path: launch.trim() || null,
      signing_algorithm: alg || null,
    };
    saving = true; error = null;
    try { await onsave(out, isNew); open = false; } catch (e) { error = errText(e); } finally { saving = false; }
  }
</script>

<Dialog bind:open title={isNew ? t('sso.addTitle') : t('sso.editTitle', { name: app?.app_name ?? '' })} description={t('sso.dialogHint')} size="l">
  <form class="stack" id="app-form" onsubmit={(e) => { e.preventDefault(); save(); }}>
    {#if error}<Banner kind="danger"><p>{error}</p></Banner>{/if}
    <div class="g2">
      <TextInput label={t('sso.f.name')} bind:value={d.app_name} required error={d.app_name.trim() ? undefined : t('sso.f.nameRequired')} />
      <Select label={t('sso.f.type')} bind:value={d.app_type} options={['web', 'native', 'tray', 'service'].map((v) => ({ value: v, label: t(`sso.type.${v}`) }))} />
    </div>
    <div class="g2">
      {#if isNew}
        <TextInput label={t('sso.f.clientId')} bind:value={d.client_id} mono placeholder={t('sso.f.clientIdAuto')} error={idTaken ? t('sso.f.clientIdTaken') : undefined} />
      {:else}
        <TextInput label={t('sso.f.clientId')} value={d.client_id} mono readonly hint={t('sso.f.clientIdFixed')} />
      {/if}
      <TextInput label={t('sso.f.desc')} bind:value={d.description} />
    </div>
    <Toggle label={t('sso.f.enabled')} bind:checked={d.enabled} />

    <h3>{t('sso.sec.uris')}</h3>
    <TextArea label={t('sso.f.redirects')} bind:value={redirects} mono rows={3} placeholder="https://app.example.com/sso/callback" error={fmt(redirectErr)} warn={redirectWarn ? t(redirectWarn) : null} hint={t('sso.f.linesHint')} />
    <TextArea label={t('sso.f.logouts')} bind:value={logouts} mono rows={2} error={fmt(logoutErr)} hint={t('sso.f.linesHint')} />
    <TextArea label={t('sso.f.origins')} bind:value={origins} mono rows={2} placeholder="https://app.example.com" error={fmt(originErr)} hint={t('sso.f.originsHint')} />
    <TextInput label={t('sso.f.backchannel')} bind:value={bc} mono disabled={!canBackchannel}
      error={bcErr ? t(bcErr, { value: bc }) : undefined}
      hint={canBackchannel ? t('sso.f.backchannelHint') : t('sso.superOnly')} />
    {#if bcChanged && !canBackchannel}<p class="danger-t small">▲ {t('sso.superOnly')}</p>{/if}

    <h3>{t('sso.sec.security')}</h3>
    <div class="g2">
      <div class="stack-s">
        <Toggle label={t('sso.f.pkce')} bind:checked={d.require_pkce} />
        <fieldset class="checks">
          <legend>{t('sso.f.pkceMethods')}</legend>
          {#each ['S256', 'plain'] as m (m)}
            <label><input type="checkbox" checked={d.allowed_pkce_methods.includes(m)} onchange={(e) => togglePkce(m, e.currentTarget.checked)} /> <span class="mono">{m}</span></label>
          {/each}
        </fieldset>
        {#if pkceMissing}<p class="danger-t small" role="alert">▲ {t('sso.f.pkceNone')}</p>{/if}
        {#if d.allowed_pkce_methods.includes('plain')}<p class="warn-t small">▲ {t('sso.f.pkcePlainWarn')}</p>{/if}
        <Toggle label={t('sso.f.secret')} bind:checked={d.require_client_secret} />
        <Toggle label={t('sso.f.par')} bind:checked={d.require_par} />
      </div>
      <div class="stack-s">
        <Toggle label={t('sso.f.consent')} bind:checked={d.require_consent} />
        {#if d.require_consent}<TextInput label={t('sso.f.consentDays')} bind:value={consentDays} inputmode="numeric" hint={t('sso.f.consentDaysHint')} />{/if}
        <Toggle label={t('sso.f.device')} bind:checked={d.allow_device_grant} />
        <Toggle label={t('sso.f.cc')} bind:checked={d.allow_client_credentials} />
        {#if d.allow_client_credentials}<TextInput label={t('sso.f.serviceRoles')} bind:value={roles} mono />{/if}
      </div>
    </div>
    {#if !d.require_pkce && !d.require_client_secret && d.app_type !== 'service'}<p class="warn-t small">▲ {t('sso.f.noPkceNoSecret')}</p>{/if}

    <h3>{t('sso.sec.tokens')}</h3>
    <TextInput label={t('sso.f.scopes')} bind:value={scopes} mono hint={t('sso.f.scopesHint')} />
    <div class="g3">
      <Select label={t('sso.f.jwtMode')} bind:value={d.jwt_mode} options={['default', 'self', 'relay'].map((v) => ({ value: v, label: t(`sso.jwt.${v}`) }))} />
      <Select label={t('sso.f.alg')} bind:value={alg} options={[{ value: '', label: t('sso.f.algDefault') }, ...['ES256', 'HS256', 'HS384', 'HS512'].map((v) => ({ value: v, label: v }))]} />
      <TextInput label={t('sso.f.tokenTtl')} bind:value={tokenTtl} inputmode="numeric" placeholder={t('sso.f.ttlDefault')} />
    </div>
    <div class="g2">
      <TextInput label={t('sso.f.codeTtl')} bind:value={codeTtl} inputmode="numeric" placeholder={t('sso.f.ttlDefault')} />
      <TextInput label={t('sso.f.launch')} bind:value={launch} mono />
    </div>
    {#if ttlErr}<p class="danger-t small" role="alert">▲ {t('sso.f.numberOnly')}</p>{/if}
  </form>
  {#snippet footer()}
    <Button onclick={() => (open = false)}>{t('common.cancel')}</Button>
    <Button variant="primary" type="submit" form="app-form" disabled={!ok || (bcChanged && !canBackchannel)} loading={saving}>{isNew ? t('sso.create') : t('common.save')}</Button>
  {/snippet}
</Dialog>

<style>
  .g2 { display: grid; grid-template-columns: 1fr 1fr; gap: var(--sp-3); }
  .g3 { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: var(--sp-3); }
  .stack-s { display: flex; flex-direction: column; gap: var(--sp-2); }
  h3 { font-size: var(--fs-13); margin-top: var(--sp-2); color: var(--text-muted); }
  .checks { border: 0; margin: 0; padding: 0 0 0 var(--sp-6); display: flex; gap: var(--sp-4); font-size: var(--fs-13); }
  .checks legend { padding: 0; margin-bottom: 4px; color: var(--text-muted); font-size: var(--fs-12); }
  .checks label { display: inline-flex; align-items: center; gap: 6px; cursor: pointer; }
  .checks input { accent-color: var(--accent); }
  .small { font-size: var(--fs-12); }
  @media (max-width: 640px) { .g2, .g3 { grid-template-columns: 1fr; } }
</style>
