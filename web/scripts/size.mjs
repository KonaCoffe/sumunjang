// 첫 로딩 크기 측정: dist/index.html이 바로 불러오는 JS·CSS(+modulepreload)와 그 정적 import를 따라가
// gzip·brotli 크기를 더한다. 예산(frontend-design.md 9장): 첫 로딩 gzip 150KB 이하, 경로 하나 추가 30KB 이하.
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync, brotliCompressSync, constants } from 'node:zlib';

const dist = fileURLToPath(new URL('../console/dist/', import.meta.url));
if (!existsSync(join(dist, 'index.html'))) { console.error('console/dist가 없습니다. 먼저 npm run build'); process.exit(1); }
const html = readFileSync(join(dist, 'index.html'), 'utf8');
const gz = (b) => gzipSync(b, { level: 9 }).length;
const br = (b) => brotliCompressSync(b, { params: { [constants.BROTLI_PARAM_QUALITY]: 11 } }).length;
const kb = (n) => (n / 1024).toFixed(1).padStart(6) + 'KB';

const entry = [...html.matchAll(/<(?:script[^>]*src|link[^>]*href)="\/?([^"]+\.(?:js|css))"/g)].map((m) => m[1]);
// 정적 import를 따라간다(동적 import()는 지연 로딩이므로 빼고).
const first = new Set();
const visit = (f) => {
  if (first.has(f)) return;
  first.add(f);
  if (!f.endsWith('.js')) return;
  const src = readFileSync(join(dist, f), 'utf8');
  for (const m of src.matchAll(/(?:^|[;\n}])\s*import\s*(?:[\w${}\s,*]+from\s*)?["']\.\/([^"']+)["']/g)) visit('assets/' + m[1]);
};
entry.forEach(visit);

let tg = 0, tb = 0, raw = 0;
console.log('첫 로딩 (index.html이 직접 부르는 것과 그 정적 import)');
for (const f of [...first].sort()) {
  const b = readFileSync(join(dist, f));
  tg += gz(b); tb += br(b); raw += b.length;
  console.log(`  ${f.padEnd(44)} ${kb(b.length)} raw ${kb(gz(b))} gz ${kb(br(b))} br`);
}
const h = Buffer.from(html);
console.log(`  ${'index.html'.padEnd(44)} ${kb(h.length)} raw ${kb(gz(h))} gz`);
console.log(`합계 JS+CSS: ${kb(raw)} raw, ${kb(tg)} gzip, ${kb(tb)} brotli  → 예산 150KB gzip ${tg <= 150 * 1024 ? '이내 ✓' : '초과 ✗'}`);

console.log('\n지연 로딩 조각 (경로·언어별)');
let worst = 0;
for (const f of readdirSync(join(dist, 'assets')).sort()) {
  const p = 'assets/' + f;
  if (first.has(p) || !/\.(js|css)$/.test(f)) continue;
  const b = readFileSync(join(dist, p));
  worst = Math.max(worst, gz(b));
  console.log(`  ${p.padEnd(44)} ${kb(b.length)} raw ${kb(gz(b))} gz`);
}
console.log(`가장 큰 지연 조각: ${kb(worst)} gzip → 예산 30KB ${worst <= 30 * 1024 ? '이내 ✓' : '초과 ✗'}`);
if (readdirSync(join(dist, 'assets')).some((f) => /mock/i.test(f))) { console.error('✗ 실제 빌드에 mock 조각이 들어 있습니다'); process.exit(1); }
if (tg > 150 * 1024) process.exit(1);
