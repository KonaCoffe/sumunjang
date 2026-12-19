import { defineConfig } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';

// mode=mock(개발 기본): API 대신 메모리 mock을 쓴다. 실제 빌드(mode=production)에는 mock 코드가 들어가지 않는다.
export default defineConfig(({ mode }) => ({
  plugins: [svelte()],
  define: {
    __MOCK__: JSON.stringify(mode === 'mock'),
  },
  build: {
    target: 'es2022',
    cssCodeSplit: true,
    modulePreload: { polyfill: false },
    assetsInlineLimit: 0,
    reportCompressedSize: false,
  },
  server: {
    port: 5173,
    // 실제 서버와 붙여 볼 때: VITE_API_PROXY=https://100.64.0.1 npm run dev -- --mode development
    proxy: process.env.VITE_API_PROXY ? { '/api': { target: process.env.VITE_API_PROXY, changeOrigin: true, secure: false } } : undefined,
  },
}));
