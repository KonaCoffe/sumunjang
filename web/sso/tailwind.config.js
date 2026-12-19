/** Utilities only: the admin/SSO pages keep their hand-written styles.css, so Tailwind's preflight reset stays off. */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  corePlugins: { preflight: false },
  theme: { extend: {} },
  plugins: [],
};
