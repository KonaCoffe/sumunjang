import { defineConfig } from 'vitest/config';
import { svelte } from '@sveltejs/vite-plugin-svelte';

// 단위 시험은 web/ 한 곳에서 돌린다(ui-shared, console, app).
export default defineConfig({
  plugins: [svelte({ hot: false })],
  resolve: { conditions: ['browser'] },
  test: {
    environment: 'jsdom',
    setupFiles: ['./vitest.setup.ts'],
    include: ['ui-shared/src/**/*.test.ts', 'console/src/**/*.test.ts', 'app/src/**/*.test.ts'],
  },
});
