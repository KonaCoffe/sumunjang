#!/usr/bin/env python3
"""sumunjang 브랜드 에셋을 Nano Banana(Gemini 이미지 생성)로 만들고 앱 아이콘으로 바꾼다.

사용법은 tools/brand/README.md를 본다.

  gen    후보 이미지를 만든다       assets/brand/candidates/<이름>/
  pick   후보 하나를 원본으로 고른다 assets/brand/source/<이름>.png (배경 제거·여백 정리)
  apply  원본으로 앱 아이콘·트레이 아이콘을 만든다

생성 경로(--backend):
  agy  이 PC의 Antigravity CLI(`agy`)에 로그인된 계정으로 image-generator(Nano Banana)를 부른다. 기본값.
  api  GEMINI_API_KEY로 Gemini API를 직접 부른다.

Python 3.9 이상, Pillow, numpy가 필요하다.
"""

import argparse
import base64
import datetime as dt
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import List, Optional

try:
    import numpy as np
    from PIL import Image, ImageDraw
except ImportError:  # pragma: no cover
    sys.exit("Pillow와 numpy가 필요합니다: python3 -m pip install pillow numpy")

ROOT = Path(__file__).resolve().parents[2]
SPEC_PATH = Path(__file__).resolve().parent / "assets.json"
BRAND_DIR = ROOT / "assets" / "brand"
CANDIDATES = BRAND_DIR / "candidates"
SOURCE = BRAND_DIR / "source"
APP_ICONS = ROOT / "apps" / "sumunjang-app" / "icons"
WEB_BRAND = ROOT / "web" / "ui-shared" / "src" / "brand"  # 웹 화면의 로고(BrandMark.svelte)
CONSOLE_PUBLIC = ROOT / "web" / "console" / "public"

KEY = np.array([255, 0, 255], dtype=np.float32)
API_MODELS = {
    "flash": "gemini-2.5-flash-image",
    "pro": "gemini-3-pro-image-preview",
}


def load_spec() -> dict:
    return json.loads(SPEC_PATH.read_text(encoding="utf-8"))


def build_prompt(spec: dict, name: str, extra: Optional[str]) -> str:
    asset = spec["assets"][name]
    parts = [asset["prompt"], spec["style"]]
    if asset.get("keyout"):
        parts.append(spec["background_note"])
    parts.append("Aspect ratio %s." % asset["aspect"])
    if extra:
        parts.append(extra)
    return " ".join(parts)


# ---------------------------------------------------------------- 생성 경로


def gen_agy(prompt: str, aspect: str, out: Path, model: Optional[str], timeout: int) -> None:
    """agy 안의 image-generator 서브에이전트(Nano Banana)로 한 장 만들고 out에 복사시킨다."""
    agy = shutil.which("agy") or str(Path.home() / ".local" / "bin" / "agy")
    if not Path(agy).exists():
        raise RuntimeError("agy(Antigravity CLI)를 찾지 못했습니다. --backend api를 쓰세요.")
    work = Path(tempfile.mkdtemp(prefix="agy-", dir=out.parent))
    target = work / "result"
    instruction = (
        "Invoke the image-generator subagent (Nano Banana / generate_image) exactly once with the brief "
        "between the markers, aspect ratio %s. Do not rewrite or shorten the brief.\n"
        "<<<BRIEF\n%s\nBRIEF>>>\n"
        "When it returns the saved file path, copy that file with run_command to %s (keep the bytes, "
        "no conversion). Do nothing else. Reply with exactly DONE, or ERROR: <the tool's error message>."
    ) % (aspect, prompt, target)
    cmd = [agy, "-p", instruction, "--mode", "auto", "--print-timeout", "%ds" % timeout]
    if model:
        cmd += ["--model", model]
    try:
        proc = subprocess.run(cmd, cwd=work, capture_output=True, text=True, timeout=timeout + 30)
        if not target.exists():
            tail = (proc.stdout + proc.stderr).strip().splitlines()[-6:]
            raise RuntimeError("agy가 이미지를 만들지 못했습니다:\n  " + "\n  ".join(tail))
        Image.open(target).convert("RGBA").save(out)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def gen_api(prompt: str, aspect: str, out: Path, model: Optional[str], timeout: int) -> None:
    """Gemini API generateContent를 직접 부른다. 키는 GEMINI_API_KEY 또는 GOOGLE_API_KEY."""
    key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
    if not key:
        raise RuntimeError("GEMINI_API_KEY가 없습니다.")
    model_id = API_MODELS.get(model or "flash", model)
    url = "https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent" % model_id
    body = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"responseModalities": ["IMAGE"], "imageConfig": {"aspectRatio": aspect}},
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "x-goog-api-key": key},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.load(resp)
    except urllib.error.HTTPError as e:
        raise RuntimeError("Gemini API %d: %s" % (e.code, e.read().decode(errors="replace")[:500]))
    for cand in data.get("candidates", []):
        for part in cand.get("content", {}).get("parts", []):
            inline = part.get("inlineData") or part.get("inline_data")
            if inline and inline.get("data"):
                raw = out.with_suffix(".raw")
                raw.write_bytes(base64.b64decode(inline["data"]))
                Image.open(raw).convert("RGBA").save(out)
                raw.unlink()
                return
    raise RuntimeError("응답에 이미지가 없습니다: %s" % json.dumps(data)[:500])


BACKENDS = {"agy": gen_agy, "api": gen_api}


# ---------------------------------------------------------------- 후처리


def key_out(img: Image.Image, lo: float = 60.0, hi: float = 160.0) -> Image.Image:
    """단색 마젠타 배경을 투명하게 하고 가장자리에 남은 마젠타 기운을 걷어 낸다."""
    a = np.asarray(img.convert("RGB"), dtype=np.float32)
    dist = np.linalg.norm(a - KEY, axis=2)
    alpha = np.clip((dist - lo) / (hi - lo), 0.0, 1.0)
    safe = np.maximum(alpha, 1e-3)[..., None]
    rgb = np.clip((a - (1.0 - alpha[..., None]) * KEY) / safe, 0, 255)
    rgb[alpha == 0] = 0
    out = np.dstack([rgb, alpha * 255.0]).round().astype(np.uint8)
    return Image.fromarray(out)


def clear_watermark(img: Image.Image, frac: float = 0.12) -> Image.Image:
    """Gemini 앱이 오른쪽 아래에 넣는 표시(✦)를 바로 위 띠의 배경색으로 덮는다. 배경이 단색일 때만 맞다."""
    a = np.asarray(img.convert("RGBA")).copy()
    h, w = a.shape[:2]
    y0, x0 = int(h * (1 - frac)), int(w * (1 - frac))
    strip = a[max(0, y0 - max(4, h // 64)):y0, x0:].reshape(-1, 4)
    a[y0:, x0:] = np.median(strip, axis=0).astype(np.uint8)
    return Image.fromarray(a)


def fit(img: Image.Image, opts: dict) -> Image.Image:
    """투명한 가장자리를 잘라 내고 정해진 여백·크기로 맞춘다."""
    if "width" in opts:  # 배경이 있는 이미지: 비율 유지하며 채우고 가운데를 자른다
        w, h = opts["width"], opts["height"]
        scale = max(w / img.width, h / img.height)
        img = img.resize((round(img.width * scale), round(img.height * scale)), Image.LANCZOS)
        left, top = (img.width - w) // 2, (img.height - h) // 2
        return img.crop((left, top, left + w, top + h))
    bbox = img.getchannel("A").point(lambda v: 255 if v > 8 else 0).getbbox()
    if bbox:
        img = img.crop(bbox)
    margin = opts.get("margin", 0.0)
    size = opts.get("size")
    if size:  # 정사각형 캔버스
        inner = round(size * (1 - 2 * margin))
        scale = inner / max(img.width, img.height)
        img = img.resize((max(1, round(img.width * scale)), max(1, round(img.height * scale))), Image.LANCZOS)
        canvas = Image.new("RGBA", (size, size), (0, 0, 0, 0))
        canvas.paste(img, ((size - img.width) // 2, (size - img.height) // 2), img)
        return canvas
    pad = round(max(img.width, img.height) * margin)
    canvas = Image.new("RGBA", (img.width + 2 * pad, img.height + 2 * pad), (0, 0, 0, 0))
    canvas.paste(img, (pad, pad), img)
    return canvas


# ---------------------------------------------------------------- 명령


def cmd_list(args, spec):
    for name, asset in spec["assets"].items():
        src = SOURCE / ("%s.png" % name)
        n = len(list((CANDIDATES / name).glob("*.png"))) if (CANDIDATES / name).exists() else 0
        print("%-10s 후보 %2d장  원본 %s  %s" % (name, n, "있음" if src.exists() else "없음", asset["description"]))


def cmd_gen(args, spec):
    names = args.names or list(spec["assets"])
    for name in names:
        if name not in spec["assets"]:
            sys.exit("모르는 에셋: %s (assets.json을 보세요)" % name)
    gen = BACKENDS[args.backend]
    failed = 0
    for name in names:
        asset = spec["assets"][name]
        prompt = build_prompt(spec, name, args.extra)
        folder = CANDIDATES / name
        folder.mkdir(parents=True, exist_ok=True)
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        if args.dry_run:
            print("[%s] %s\n" % (name, prompt))
            continue
        for i in range(args.n):
            out = folder / ("%s-%d.png" % (stamp, i + 1))
            print("[%s] %d/%d 생성 중 (%s)..." % (name, i + 1, args.n, args.backend), flush=True)
            try:
                gen(prompt, asset["aspect"], out, args.model, args.timeout)
                print("  -> %s" % out.relative_to(ROOT))
            except Exception as e:  # noqa: BLE001 - 한 장 실패해도 나머지는 계속
                failed += 1
                print("  실패: %s" % e, file=sys.stderr)
    if failed:
        sys.exit(1)


def cmd_pick(args, spec):
    if args.name not in spec["assets"]:
        sys.exit("모르는 에셋: %s" % args.name)
    asset = spec["assets"][args.name]
    path = Path(args.candidate)
    if not path.is_absolute() and not path.exists():
        path = CANDIDATES / args.name / args.candidate
    img = Image.open(path).convert("RGBA")
    if not args.keep_corner:
        img = clear_watermark(img)
    if asset.get("keyout"):
        img = key_out(img)
    img = fit(img, asset.get("fit", {}))
    SOURCE.mkdir(parents=True, exist_ok=True)
    dest = SOURCE / ("%s.png" % args.name)
    img.save(dest, optimize=True)
    print("%s -> %s (%dx%d)" % (path.name, dest.relative_to(ROOT), img.width, img.height))


def silhouette(mark: Image.Image, size: int, margin: float = 0.06) -> Image.Image:
    """심볼의 모양만 검정으로 남긴다(macOS 템플릿 이미지). 흰 디테일은 구멍으로 뚫는다."""
    a = np.asarray(mark, dtype=np.float32)
    lum = a[..., 0] * 0.2126 + a[..., 1] * 0.7152 + a[..., 2] * 0.0722
    alpha = a[..., 3] * np.clip((230.0 - lum) / 60.0, 0.0, 1.0)
    icon = Image.new("RGBA", mark.size, (0, 0, 0, 0))
    icon.putalpha(Image.fromarray(alpha.round().astype(np.uint8)))
    return fit(icon, {"size": size, "margin": margin})


def tray_variants(mark: Image.Image, size: int = 44):
    base = silhouette(mark, size)
    connected = base
    # 끊김: 대각선으로 그은 틈과 옅은 몸체
    off = base.copy()
    a = off.getchannel("A").point(lambda v: int(v * 0.55))
    d = ImageDraw.Draw(a)
    w = max(2, size // 11)
    d.line([(size * 0.12, size * 0.88), (size * 0.88, size * 0.12)], fill=0, width=w * 2)
    off.putalpha(a)
    stroke = Image.new("L", (size, size), 0)
    ImageDraw.Draw(stroke).line([(size * 0.16, size * 0.84), (size * 0.84, size * 0.16)], fill=255, width=w)
    off = Image.composite(Image.new("RGBA", (size, size), (0, 0, 0, 255)), off, stroke)
    # 경고: 오른쪽 아래를 비우고 느낌표 배지
    warn = base.copy()
    a = warn.getchannel("A")
    r = size * 0.27
    cx, cy = size - r - 1, size - r - 1
    ImageDraw.Draw(a).ellipse([cx - r - 2, cy - r - 2, cx + r + 2, cy + r + 2], fill=0)
    d = ImageDraw.Draw(a)
    d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=255)
    bar = max(2, round(size / 14))
    d.rectangle([cx - bar / 2, cy - r * 0.6, cx + bar / 2, cy + r * 0.15], fill=0)
    d.rectangle([cx - bar / 2, cy + r * 0.35, cx + bar / 2, cy + r * 0.35 + bar], fill=0)
    warn.putalpha(a)
    return {"tray-connected": connected, "tray-disconnected": off, "tray-warn": warn}


def cmd_apply(args, spec):
    app = SOURCE / "app-icon.png"
    mark = SOURCE / "mark.png"
    if not app.exists() and not mark.exists():
        sys.exit("assets/brand/source에 app-icon.png나 mark.png가 없습니다. 먼저 pick 하세요.")
    out = Path(args.out) if args.out else APP_ICONS
    out.mkdir(parents=True, exist_ok=True)
    written: List[Path] = []
    if app.exists() and "app" in args.only:
        src = Image.open(app).convert("RGBA").resize((1024, 1024), Image.LANCZOS)
        for name, px in [("app-icon-1024.png", 1024), ("icon.png", 512), ("128x128@2x.png", 256),
                         ("128x128.png", 128), ("32x32.png", 32)]:
            p = out / name
            src.resize((px, px), Image.LANCZOS).save(p, optimize=True)
            written.append(p)
        ico = out / "icon.ico"
        src.save(ico, sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
        written.append(ico)
        if shutil.which("iconutil"):
            with tempfile.TemporaryDirectory() as tmp:
                iconset = Path(tmp) / "icon.iconset"
                iconset.mkdir()
                for pt in (16, 32, 128, 256, 512):
                    src.resize((pt, pt), Image.LANCZOS).save(iconset / ("icon_%dx%d.png" % (pt, pt)))
                    src.resize((pt * 2, pt * 2), Image.LANCZOS).save(iconset / ("icon_%dx%d@2x.png" % (pt, pt)))
                subprocess.run(["iconutil", "-c", "icns", str(iconset), "-o", str(out / "icon.icns")], check=True)
                written.append(out / "icon.icns")
        else:
            print("iconutil이 없어 icon.icns는 건너뜁니다(macOS에서 다시 실행).", file=sys.stderr)
    glyph = SOURCE / "tray-glyph.png"
    tray_src = glyph if glyph.exists() else mark  # 단색 글리프가 있으면 그것을, 없으면 심볼 실루엣을 쓴다
    if tray_src.exists() and "tray" in args.only:
        for name, img in tray_variants(Image.open(tray_src).convert("RGBA")).items():
            p = out / ("%s.png" % name)
            img.save(p, optimize=True)
            written.append(p)
    if "web" in args.only and not args.out:
        # 작은 자리(사이드 메뉴·로그인, 20~24px)는 32px에서도 읽히게 만든 앱 아이콘을, 큰 자리(첫 실행)는 심볼을 쓴다.
        WEB_BRAND.mkdir(parents=True, exist_ok=True)
        for src_path, name, px in [(app, "icon-64.png", 64), (mark, "mark-192.png", 192)]:
            if src_path.exists():
                p = WEB_BRAND / name
                Image.open(src_path).convert("RGBA").resize((px, px), Image.LANCZOS).save(p, optimize=True)
                written.append(p)
        if app.exists():
            p = CONSOLE_PUBLIC / "favicon.png"
            Image.open(app).convert("RGBA").resize((64, 64), Image.LANCZOS).save(p, optimize=True)
            written.append(p)
    for p in written:
        print("  %s" % (p.relative_to(ROOT) if p.is_relative_to(ROOT) else p))


# ---------------------------------------------------------------- 조판(글자는 AI가 아니라 실제 글꼴로)


def find_font(folder: Path, family: str, text: str, size: int):
    """서브셋 woff2 조각(<family>-<n>.woff2) 가운데 text의 글자를 모두 가진 것을 고른다."""
    from PIL import ImageFont

    need = {ch for ch in text if not ch.isspace()}
    best, best_missing = None, need
    for f in sorted(folder.glob("%s-*.woff2" % family)) + sorted(folder.glob("%s*.ttf" % family)):
        font = ImageFont.truetype(str(f), size)
        missing = {ch for ch in need if not font.getmask(ch).getbbox()}
        if not missing:
            return font
        if len(missing) < len(best_missing):
            best, best_missing = f, missing
    raise RuntimeError("%s 글꼴에 없는 글자: %s (%s)" % (family, "".join(sorted(best_missing)), folder))


def hex_rgba(h: str, a: int = 255):
    h = h.lstrip("#")
    return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16), a)


def draw_text(canvas: Image.Image, xy, text: str, font, color) -> int:
    """왼쪽 위 기준이 아니라 글자 윗선 기준으로 그리고, 그린 높이를 돌려준다."""
    d = ImageDraw.Draw(canvas)
    l, t, r, b = d.textbbox((0, 0), text, font=font)
    d.text((xy[0] - l, xy[1] - t), text, font=font, fill=color)
    return b - t


def lockup(mark: Image.Image, text: str, font_family: str, folder: Path, color, height: int = 640) -> Image.Image:
    """심볼 + 글자 가로형 로고(투명 배경)."""
    m = fit(mark, {"size": height, "margin": 0.0})
    font = find_font(folder, font_family, text, int(height * 0.46))
    probe = ImageDraw.Draw(Image.new("RGBA", (1, 1)))
    l, t, r, b = probe.textbbox((0, 0), text, font=font)
    gap = int(height * 0.12)
    w = m.width + gap + (r - l)
    out = Image.new("RGBA", (w, height), (0, 0, 0, 0))
    out.paste(m, (0, 0), m)
    draw_text(out, (m.width + gap, (height - (b - t)) // 2), text, font, color)
    return fit(out, {"margin": 0.04})


def cmd_compose(args, spec):
    comp = spec["compose"]
    folder = Path(args.fonts) if args.fonts else ROOT / comp["fonts"]
    c = {k: hex_rgba(v) for k, v in comp["colors"].items()}
    mark_p = SOURCE / "mark.png"
    if not mark_p.exists():
        sys.exit("assets/brand/source/mark.png가 없습니다. 먼저 pick mark 하세요.")
    mark = Image.open(mark_p).convert("RGBA")
    made = []
    for name in ("wordmark", "wordmark-ko"):
        cfg = comp[name]
        img = lockup(mark, cfg["text"], cfg["font"], folder, c["ink"])
        img.save(SOURCE / ("%s.png" % name), optimize=True)
        made.append(name)
    art_p = SOURCE / "banner-art.png"
    if art_p.exists():
        cfg = comp["banner"]
        w, h = cfg["size"]
        canvas = Image.new("RGBA", (w, h), c["plaster"])
        art = Image.open(art_p).convert("RGBA")
        art = fit(art, {"size": int(h * 0.94), "margin": 0.0})
        canvas.paste(art, (w - art.width - int(w * 0.04), h - art.height - int(h * 0.02)), art)
        x = int(w * 0.075)
        y = int(h * 0.29)
        y += draw_text(canvas, (x, y), cfg["eyebrow"], find_font(folder, "gowun-batang-400", cfg["eyebrow"], 30), c["seokganju"])
        y += 34
        y += draw_text(canvas, (x, y), cfg["title"], find_font(folder, "gowun-batang-700", cfg["title"], 104), c["ink"])
        y += 52
        y += draw_text(canvas, (x, y), cfg["subtitle"], find_font(folder, "ibm-plex-sans-kr-400", cfg["subtitle"], 28), c["ink"])
        y += 24
        draw_text(canvas, (x, y), cfg["note"], find_font(folder, "ibm-plex-sans-kr-400", cfg["note"], 20), c["ink_soft"])
        canvas.convert("RGB").save(SOURCE / "banner.png", optimize=True)
        made.append("banner")
    else:
        print("banner-art.png가 없어 banner는 건너뜁니다.", file=sys.stderr)
    for n in made:
        print("  assets/brand/source/%s.png" % n)


def cmd_prompts(args, spec):
    """Gemini 앱 등에 붙여 넣을 프롬프트를 마크다운으로 낸다."""
    lines = [
        "# sumunjang 브랜드 프롬프트 (복사해서 쓰기)",
        "",
        "`tools/brand/assets.json`에서 만든 생성물이다. 고칠 때는 assets.json을 고치고 "
        "`python3 tools/brand/brand.py prompts`로 다시 만든다.",
        "",
        "쓰는 법: Gemini 앱(또는 AI Studio)에서 이미지 생성(Nano Banana)을 켜고 아래 블록을 그대로 붙여 넣는다. "
        "받은 이미지는 `python3 tools/brand/brand.py pick <이름> <받은 파일 경로>`로 원본에 넣는다. "
        "배경이 마젠타(#FF00FF)인 것은 pick이 투명하게 바꾼다.",
        "",
    ]
    for name, asset in spec["assets"].items():
        lines += [
            "## %s" % name,
            "",
            "%s 비율 %s." % (asset["description"], asset["aspect"]),
            "",
            "```text",
            build_prompt(spec, name, args.extra),
            "```",
            "",
        ]
    text = "\n".join(lines)
    if args.stdout:
        print(text)
        return
    dest = Path(__file__).resolve().parent / "PROMPTS.md"
    dest.write_text(text, encoding="utf-8")
    print(dest.relative_to(ROOT))


def main(argv=None):
    ap = argparse.ArgumentParser(description="sumunjang 브랜드 에셋 생성(Nano Banana)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list", help="에셋 목록과 후보·원본 상태")

    pr = sub.add_parser("prompts", help="복붙용 프롬프트 문서(tools/brand/PROMPTS.md)를 만든다")
    pr.add_argument("--extra", help="모든 프롬프트 끝에 덧붙일 지시")
    pr.add_argument("--stdout", action="store_true", help="파일 대신 화면에 출력")

    g = sub.add_parser("gen", help="후보 이미지 생성")
    g.add_argument("names", nargs="*", help="에셋 이름(생략하면 전부)")
    g.add_argument("-n", type=int, default=2, help="에셋마다 만들 후보 수(기본 2)")
    g.add_argument("--backend", choices=sorted(BACKENDS), default=os.environ.get("BRAND_BACKEND", "agy"))
    g.add_argument("--model", help="agy: --model 값 / api: flash, pro 또는 모델 ID")
    g.add_argument("--extra", help="프롬프트 끝에 덧붙일 지시(예: 'more minimal')")
    g.add_argument("--timeout", type=int, default=300, help="한 장당 제한 시간(초)")
    g.add_argument("--dry-run", action="store_true", help="만들지 않고 프롬프트만 출력")

    p = sub.add_parser("pick", help="후보를 원본으로 고른다(배경 제거·여백 정리)")
    p.add_argument("name")
    p.add_argument("candidate", help="후보 파일 경로 또는 candidates/<이름>/ 안의 파일명")
    p.add_argument("--keep-corner", action="store_true",
                   help="오른쪽 아래 구석을 지우지 않는다(기본은 Gemini 앱 워터마크 자리를 배경색으로 덮음)")

    c = sub.add_parser("compose", help="mark·banner-art에 실제 글꼴로 글자를 얹어 wordmark·wordmark-ko·banner를 만든다")
    c.add_argument("--fonts", help="woff2 서브셋 폴더(기본: assets.json의 compose.fonts)")

    a = sub.add_parser("apply", help="원본으로 앱·트레이 아이콘과 웹 화면 로고·파비콘을 만든다")
    a.add_argument("--out", help="출력 폴더(기본 apps/sumunjang-app/icons)")
    a.add_argument("--only", nargs="+", choices=["app", "tray", "web"], default=["app", "tray", "web"])

    args = ap.parse_args(argv)
    spec = load_spec()
    {"list": cmd_list, "prompts": cmd_prompts, "compose": cmd_compose, "gen": cmd_gen, "pick": cmd_pick, "apply": cmd_apply}[args.cmd](args, spec)


if __name__ == "__main__":
    main()
