import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.resolve(__dirname, '../dist');
const assetsDir = path.join(distDir, 'assets');
const outHtmlPath = path.resolve(__dirname, '../../../crates/server/mesh-identity/src/sso_ui.html');

let html = fs.readFileSync(path.join(distDir, 'index.html'), 'utf8');

if (fs.existsSync(assetsDir)) {
  const files = fs.readdirSync(assetsDir);
  for (const file of files) {
    const fullPath = path.join(assetsDir, file);
    if (file.endsWith('.css')) {
      const css = fs.readFileSync(fullPath, 'utf8');
      html = html.replace(
        new RegExp(`<link[^>]+href="[^"]*${file.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"[^>]*>`, 'g'),
        () => `<style>\n${css}\n</style>`
      );
    } else if (file.endsWith('.js')) {
      const js = fs.readFileSync(fullPath, 'utf8');
      html = html.replace(
        new RegExp(`<script[^>]+src="[^"]*${file.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"[^>]*></script>`, 'g'),
        () => `<script type="module">\n${js}\n</script>`
      );
    }
  }
}

fs.writeFileSync(outHtmlPath, html, 'utf8');
console.log(`✅ Bundled SSO user UI into ${outHtmlPath} (${(html.length / 1024).toFixed(1)} KB)`);
