import { defineConfig } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';

// Tauri 창(WebView2 / WKWebView)에서만 돈다. mode=mock(개발 기본)은 브라우저에서 화면을 볼 수 있게 가짜 백엔드를 쓴다.
// 실제 빌드(mode=production)에는 mock 코드가 들어가지 않는다.
export default defineConfig(({ mode }) => ({
  plugins: [svelte()],
  define: { __MOCK__: JSON.stringify(mode === 'mock') },
  clearScreen: false,
  build: {
    // WKWebView(macOS 11+)와 WebView2(Chromium) 공통으로 쓸 수 있는 문법까지.
    target: ['es2022', 'safari15', 'chrome105'],
    modulePreload: { polyfill: false },
    assetsInlineLimit: 0,
    reportCompressedSize: false,
  },
  server: { port: 5174, strictPort: true },
}));
