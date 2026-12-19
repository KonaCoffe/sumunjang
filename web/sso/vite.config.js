import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:14000',
        ws: true,
      },
      '/oauth2': 'http://127.0.0.1:14000',
      '/.well-known': 'http://127.0.0.1:14000',
      '/health': 'http://127.0.0.1:14000',
      '/mock-external-idp': 'http://127.0.0.1:14000',
      '/mock-remote-auth': 'http://127.0.0.1:14000',
    },
  },
  build: {
    outDir: 'dist',
    assetsInlineLimit: 100000000,
    cssCodeSplit: false,
  },
});
