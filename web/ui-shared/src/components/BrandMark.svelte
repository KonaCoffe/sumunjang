<script lang="ts">
  // 브랜드 로고(호랑이 수문장). 그림은 tools/brand/brand.py apply가 assets/brand/source에서 만든다.
  // icon: 작은 자리(사이드 메뉴·로그인)용 앱 아이콘, mark: 큰 자리(첫 실행)용 심볼.
  import iconUrl from '../brand/icon-64.png';
  import markUrl from '../brand/mark-192.png';

  let { size = 20, variant = 'icon' }: { size?: number; variant?: 'icon' | 'mark' } = $props();
</script>

<img class="brand-mark" src={variant === 'mark' ? markUrl : iconUrl} width={size} height={size} alt="" aria-hidden="true" draggable="false" />

<style>
  .brand-mark { flex: none; display: inline-block; vertical-align: middle; object-fit: contain; user-select: none; }
</style>
