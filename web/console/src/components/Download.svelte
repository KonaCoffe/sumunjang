<script lang="ts">
  // 앱 설치 파일 내려받기. 일반 사용자는 로그인하면 이 화면만 본다(standalone). 관리자는 콘솔 안에서 같은 화면을 연다.
  // 새로고침하면 로그인 응답이 없어 이름을 모른다. 그래도 사용자용 안내를 보인다(관리자용 dl.lead는 콘솔 안에서만).
  // 목록은 서버 `<data_dir>/downloads`에 둔 파일(GET /api/v1/downloads). 이 컴퓨터의 OS 파일을 맨 위에 크게 보인다.
  import { Banner, Button, EmptyState, Icon, Loading, t } from '@sumunjang/ui-shared';
  import { api } from '../lib/api';
  import type { DownloadItem } from '../lib/api/types';
  import { errText } from '../lib/format';

  let { standalone = false, name = '', onsignout }: { standalone?: boolean; name?: string; onsignout?: () => void } = $props();

  let items = $state.raw<DownloadItem[] | null>(null);
  let err = $state<string | null>(null);

  $effect(() => {
    api.downloads().then((x) => (items = x), (e) => (err = errText(e)));
  });

  const myOs = (() => {
    const p = typeof navigator !== 'undefined' ? `${navigator.platform} ${navigator.userAgent}` : '';
    return /Mac/i.test(p) ? 'macos' : /Win/i.test(p) ? 'windows' : null;
  })();
  const mine = $derived(items?.find((i) => i.os === myOs) ?? null);
  const others = $derived(items?.filter((i) => i !== mine) ?? []);

  const size = (n: number) => (n >= 1 << 20 ? `${(n / (1 << 20)).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`);
  const when = (s: number) => (s ? new Date(s * 1000).toLocaleDateString() : '');
</script>

<div class={standalone ? 'wrap' : 'page'}>
  <div class={standalone ? 'card stack box' : 'stack'}>
    {#if standalone}
      <div class="head">
        <p class="brand"><Icon name="logo" size={22} /> sumunjang</p>
        {#if onsignout}<Button variant="ghost" size="s" onclick={onsignout}>{t('shell.signOut')}</Button>{/if}
      </div>
    {/if}
    <h1>{t('dl.title')}</h1>
    <p class="muted">{standalone ? (name ? t('dl.leadUser', { name }) : t('dl.leadAnon')) : t('dl.lead')}</p>

    {#if err}
      <Banner kind="danger"><p>{err}</p></Banner>
    {:else if !items}
      <Loading />
    {:else if !items.length}
      <EmptyState title={t('dl.empty')}>{t('dl.emptyHint')}</EmptyState>
    {:else}
      {#if mine}
        <a class="primary-dl" href={mine.url} download>
          <Icon name="arrow-down" size={20} />
          <span><strong>{t('dl.forMine', { os: t(`dl.os.${mine.os}`) })}</strong><span class="muted mono">{mine.name} · {size(mine.size)}</span></span>
        </a>
      {/if}
      {#if others.length}
        <ul class="list">
          {#each others as i (i.name)}
            <li>
              <span class="os">{t(`dl.os.${i.os}`)}</span>
              <a class="mono" href={i.url} download>{i.name}</a>
              <span class="muted">{size(i.size)}{when(i.modified) ? ` · ${when(i.modified)}` : ''}</span>
            </li>
          {/each}
        </ul>
      {/if}
      <ol class="steps muted">
        <li>{t('dl.step1')}</li>
        <li>{t('dl.step2')}</li>
        <li>{t('dl.step3')}</li>
      </ol>
    {/if}
  </div>
</div>

<style>
  .wrap { min-height: 100vh; display: grid; place-items: center; padding: var(--sp-6) var(--sp-4); background: var(--bg); }
  .box { width: min(520px, 100%); padding: var(--sp-6); }
  .head { display: flex; align-items: center; justify-content: space-between; }
  .brand { display: flex; align-items: center; gap: var(--sp-2); font-weight: 700; color: var(--text); margin: 0; }
  .brand :global(svg) { color: var(--accent); }
  h1 { font-size: var(--fs-20); }
  .primary-dl {
    display: flex; align-items: center; gap: var(--sp-3); padding: var(--sp-4); border-radius: var(--radius-m, 8px);
    background: var(--accent); color: var(--accent-contrast, #fff); text-decoration: none;
  }
  .primary-dl span { display: flex; flex-direction: column; gap: 2px; }
  .primary-dl .muted { color: inherit; opacity: 0.85; font-size: var(--fs-12); }
  .list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: var(--sp-2); }
  .list li { display: flex; gap: var(--sp-3); align-items: baseline; flex-wrap: wrap; }
  .os { min-width: 72px; font-weight: 600; }
  .steps { margin: 0; padding-left: var(--sp-6); display: flex; flex-direction: column; gap: 4px; font-size: var(--fs-13); }
</style>
