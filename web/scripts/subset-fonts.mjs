// 화면에 쓰는 글자만 담은 OFL 글꼴 woff2 서브셋과 fonts.css를 만든다.
// - ui-shared/src/fonts: 콘솔(console)과 앱(app)이 함께 쓴다.
// - sso/src/fonts: 사용자용 SSO 화면(sso_ui.html 안에 들어간다).
// 화면 글에 새 한글 글자를 더했으면 `npm run fonts`로 다시 만들고 결과를 커밋한다.
// 원본은 @fontsource 패키지(Google의 unicode-range 조각)다. 쓰는 글자가 든 조각마다 작은 파일 하나가 되고,
// 실행 중에는 CDN을 쓰지 않는다. 화면에 없는 글자(서버가 보낸 글 등)는 시스템 글꼴로 대체된다.

import { readFileSync, writeFileSync, readdirSync, statSync, mkdirSync, rmSync, copyFileSync, existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import subsetFont from "subset-font";

const web = join(dirname(fileURLToPath(import.meta.url)), "..");
const pkgs = join(web, "node_modules", "@fontsource");

const fonts = [
  { pkg: "gowun-batang", family: "Gowun Batang", weights: [400, 700] },
  { pkg: "ibm-plex-sans-kr", family: "IBM Plex Sans KR", weights: [400, 500, 600] },
  { pkg: "ibm-plex-mono", family: "IBM Plex Mono", weights: [400, 500] },
];

const targets = [
  {
    out: join(web, "ui-shared", "src", "fonts"),
    scan: ["ui-shared/src", "console/src", "app/src", "console/index.html", "app/index.html"],
  },
  { out: join(web, "sso", "src", "fonts"), scan: ["sso/src", "sso/index.html"] },
];

function walk(p) {
  if (!existsSync(p)) return [];
  if (!statSync(p).isDirectory()) return [p];
  return readdirSync(p).flatMap((name) => {
    if (name === "fonts" || name === "node_modules") return [];
    const q = join(p, name);
    if (statSync(q).isDirectory()) return walk(q);
    return /\.(svelte|ts|js|jsx|html|css|json)$/.test(name) ? [q] : [];
  });
}

function parseRanges(s) {
  return s.split(",").map((r) => {
    const [a, b] = r.trim().replace(/^U\+/i, "").split("-");
    return [parseInt(a, 16), parseInt(b ?? a, 16)];
  });
}
const inRanges = (cp, ranges) => ranges.some(([a, b]) => cp >= a && cp <= b);

for (const t of targets) {
  const used = new Set();
  for (let c = 0x20; c < 0x7f; c++) used.add(c);
  for (const c of "·…→←“”‘’–—✓") used.add(c.codePointAt(0));
  for (const file of t.scan.flatMap((s) => walk(join(web, s)))) {
    for (const ch of readFileSync(file, "utf8")) {
      const cp = ch.codePointAt(0);
      if (cp > 0x7f) used.add(cp);
    }
  }

  rmSync(t.out, { recursive: true, force: true });
  mkdirSync(t.out, { recursive: true });
  let css = "/* scripts/subset-fonts.mjs가 만든다. 글꼴: SIL Open Font License 1.1 (LICENSE-*.txt). */\n";
  let total = 0;
  for (const f of fonts) {
    copyFileSync(join(pkgs, f.pkg, "LICENSE"), join(t.out, `LICENSE-${f.pkg}.txt`));
    for (const w of f.weights) {
      const src = readFileSync(join(pkgs, f.pkg, `${w}.css`), "utf8");
      const faces = [...src.matchAll(/@font-face\s*{([^}]*)}/g)].map((m) => m[1]);
      let n = 0;
      for (const face of faces) {
        const file = face.match(/url\(\.\/files\/([^)]+\.woff2)\)/)?.[1];
        const range = face.match(/unicode-range:\s*([^;]+);/)?.[1];
        if (!file || !range) continue;
        const chars = [...used].filter((cp) => inRanges(cp, parseRanges(range)));
        if (chars.length === 0) continue;
        const data = await subsetFont(readFileSync(join(pkgs, f.pkg, "files", file)), String.fromCodePoint(...chars), {
          targetFormat: "woff2",
        });
        const name = `${f.pkg}-${w}-${n++}.woff2`;
        writeFileSync(join(t.out, name), data);
        total += data.length;
        const exact = chars.map((cp) => "U+" + cp.toString(16)).join(",");
        css += `@font-face { font-family: "${f.family}"; font-style: normal; font-weight: ${w}; font-display: swap; src: url(./${name}) format("woff2"); unicode-range: ${exact}; }\n`;
      }
    }
  }
  writeFileSync(join(t.out, "fonts.css"), css);
  console.log(`${t.out.slice(web.length + 1)}: ${used.size}자, woff2 ${(total / 1024).toFixed(0)} KB`);
}
