# sumunjang 브랜드 프롬프트 (복사해서 쓰기)

`tools/brand/assets.json`에서 만든 생성물이다. 고칠 때는 assets.json을 고치고 `python3 tools/brand/brand.py prompts`로 다시 만든다.

쓰는 법: Gemini 앱(또는 AI Studio)에서 이미지 생성(Nano Banana)을 켜고 아래 블록을 그대로 붙여 넣는다. 받은 이미지는 `python3 tools/brand/brand.py pick <이름> <받은 파일 경로>`로 원본에 넣는다. 배경이 마젠타(#FF00FF)인 것은 pick이 투명하게 바꾼다.

## mark

로고 심볼: 전립 쓴 호랑이 수문장 상반신(투명 배경). 조판 로고의 원본. 비율 1:1.

```text
The logo mark: the tiger gate guard, front view, head and shoulders, holding the upright spear at his side, centered, filling about 85% of the canvas. Same character and style as the reference tiger gate guard: a friendly cartoon tiger mascot as a Joseon palace gate guard (sumunjang, 수문장), modern 2D animation style with low detail: clean dark ink outlines (#1E2422) of even weight, flat colors with at most one simple cel-shadow tone, rounded shapes, big simple eyes, warm confident smile, few stripes. Costume: black wide-brimmed jeonrip hat with a red sangmo tassel and small ochre bead, deep blue #2B3F7E dongdari robe with seokganju #8A3A2B sleeves, simple ochre #C08F2A bead string, tall spear with red tassel. Palette shared with the sister product daemun: plaster #E8ECEA, paper #F6F8F7, ink #1E2422, seokganju #8A3A2B, noerok #3D7566, gunchung #2B3F7E, ochre #C08F2A, tiger orange #E8892E with cream #F6E7CF muzzle. Avoid Japanese anime or Chinese styling. No text, letters, numbers or signatures. Never use magenta or pink anywhere in the artwork. The background must be one perfectly flat solid #FF00FF magenta color filling every pixel outside the artwork, with no gradient, vignette, shadow, ground texture, border or frame. Aspect ratio 1:1.
```

## app-icon

macOS·Windows 앱 아이콘 원본(1024). apply가 apps/sumunjang-app/icons를 만든다. 비율 1:1.

```text
An app icon: a rounded-square tile (corner radius about 22% of its width) filled with plaster #E8ECEA with a thin ink outline, centered and taking about 84% of the canvas. On the tile, the tiger gate guard's head with the jeonrip hat, large, centered and cropped at the shoulders by the tile edge; leave out the spear. Even fewer details than the reference so it reads at 32 px. Everything outside the tile is background. Same character and style as the reference tiger gate guard: a friendly cartoon tiger mascot as a Joseon palace gate guard (sumunjang, 수문장), modern 2D animation style with low detail: clean dark ink outlines (#1E2422) of even weight, flat colors with at most one simple cel-shadow tone, rounded shapes, big simple eyes, warm confident smile, few stripes. Costume: black wide-brimmed jeonrip hat with a red sangmo tassel and small ochre bead, deep blue #2B3F7E dongdari robe with seokganju #8A3A2B sleeves, simple ochre #C08F2A bead string, tall spear with red tassel. Palette shared with the sister product daemun: plaster #E8ECEA, paper #F6F8F7, ink #1E2422, seokganju #8A3A2B, noerok #3D7566, gunchung #2B3F7E, ochre #C08F2A, tiger orange #E8892E with cream #F6E7CF muzzle. Avoid Japanese anime or Chinese styling. No text, letters, numbers or signatures. Never use magenta or pink anywhere in the artwork. The background must be one perfectly flat solid #FF00FF magenta color filling every pixel outside the artwork, with no gradient, vignette, shadow, ground texture, border or frame. Aspect ratio 1:1.
```

## tray-glyph

트레이 아이콘 원본: 단색 실루엣 글리프. apply가 22pt 템플릿 3종을 만든다. 비율 1:1.

```text
A tiny menu-bar glyph: the tiger gate guard's head wearing the wide-brimmed jeonrip hat, front view, drawn as one solid flat black #000000 silhouette with only the eyes, nose and two or three stripes cut out as negative space (they show the background). No outline color, no other colors, no spear, no shading. Extremely simple and bold so it reads at 16 px, centered, filling about 90% of the canvas. Same character and style as the reference tiger gate guard: a friendly cartoon tiger mascot as a Joseon palace gate guard (sumunjang, 수문장), modern 2D animation style with low detail: clean dark ink outlines (#1E2422) of even weight, flat colors with at most one simple cel-shadow tone, rounded shapes, big simple eyes, warm confident smile, few stripes. Costume: black wide-brimmed jeonrip hat with a red sangmo tassel and small ochre bead, deep blue #2B3F7E dongdari robe with seokganju #8A3A2B sleeves, simple ochre #C08F2A bead string, tall spear with red tassel. Palette shared with the sister product daemun: plaster #E8ECEA, paper #F6F8F7, ink #1E2422, seokganju #8A3A2B, noerok #3D7566, gunchung #2B3F7E, ochre #C08F2A, tiger orange #E8892E with cream #F6E7CF muzzle. Avoid Japanese anime or Chinese styling. No text, letters, numbers or signatures. Never use magenta or pink anywhere in the artwork. The background must be one perfectly flat solid #FF00FF magenta color filling every pixel outside the artwork, with no gradient, vignette, shadow, ground texture, border or frame. Aspect ratio 1:1.
```

## banner-art

배너 오른쪽 그림(투명 배경). compose가 글자와 합쳐 banner를 만든다. 비율 1:1.

```text
A scene: the tiger gate guard, full body, standing proudly with the spear upright beside an open traditional Korean gate (red wooden pillars and doors with brass fittings, curved giwa tiled roof in slate gray-green with cream tile ends, blank deep blue plaque, granite base, a soft pale teal-green light inside the gate). A low stone step and a thin ink ground line. Low detail, same cartoon style. The whole scene fits inside the canvas with a small margin. Same character and style as the reference tiger gate guard: a friendly cartoon tiger mascot as a Joseon palace gate guard (sumunjang, 수문장), modern 2D animation style with low detail: clean dark ink outlines (#1E2422) of even weight, flat colors with at most one simple cel-shadow tone, rounded shapes, big simple eyes, warm confident smile, few stripes. Costume: black wide-brimmed jeonrip hat with a red sangmo tassel and small ochre bead, deep blue #2B3F7E dongdari robe with seokganju #8A3A2B sleeves, simple ochre #C08F2A bead string, tall spear with red tassel. Palette shared with the sister product daemun: plaster #E8ECEA, paper #F6F8F7, ink #1E2422, seokganju #8A3A2B, noerok #3D7566, gunchung #2B3F7E, ochre #C08F2A, tiger orange #E8892E with cream #F6E7CF muzzle. Avoid Japanese anime or Chinese styling. No text, letters, numbers or signatures. Never use magenta or pink anywhere in the artwork. The background must be one perfectly flat solid #FF00FF magenta color filling every pixel outside the artwork, with no gradient, vignette, shadow, ground texture, border or frame. Aspect ratio 1:1.
```

## state-connected

앱 상태 그림: 연결됨(빈 화면·온보딩). 비율 1:1.

```text
A small spot illustration: the tiger gate guard, full body, cheerfully waving one paw while holding the spear in the other, with a small noerok green #3D7566 check-mark badge floating beside him. Low detail, centered, filling about 85% of the canvas. Same character and style as the reference tiger gate guard: a friendly cartoon tiger mascot as a Joseon palace gate guard (sumunjang, 수문장), modern 2D animation style with low detail: clean dark ink outlines (#1E2422) of even weight, flat colors with at most one simple cel-shadow tone, rounded shapes, big simple eyes, warm confident smile, few stripes. Costume: black wide-brimmed jeonrip hat with a red sangmo tassel and small ochre bead, deep blue #2B3F7E dongdari robe with seokganju #8A3A2B sleeves, simple ochre #C08F2A bead string, tall spear with red tassel. Palette shared with the sister product daemun: plaster #E8ECEA, paper #F6F8F7, ink #1E2422, seokganju #8A3A2B, noerok #3D7566, gunchung #2B3F7E, ochre #C08F2A, tiger orange #E8892E with cream #F6E7CF muzzle. Avoid Japanese anime or Chinese styling. No text, letters, numbers or signatures. Never use magenta or pink anywhere in the artwork. The background must be one perfectly flat solid #FF00FF magenta color filling every pixel outside the artwork, with no gradient, vignette, shadow, ground texture, border or frame. Aspect ratio 1:1.
```

## state-denied

앱 상태 그림: 접근 차단(기본 거부). 비율 1:1.

```text
A small spot illustration: the tiger gate guard, full body, standing firmly and holding the spear across his body horizontally to bar the way, with a polite but firm expression and one paw raised palm-out in a stop gesture. Low detail, centered, filling about 85% of the canvas. Same character and style as the reference tiger gate guard: a friendly cartoon tiger mascot as a Joseon palace gate guard (sumunjang, 수문장), modern 2D animation style with low detail: clean dark ink outlines (#1E2422) of even weight, flat colors with at most one simple cel-shadow tone, rounded shapes, big simple eyes, warm confident smile, few stripes. Costume: black wide-brimmed jeonrip hat with a red sangmo tassel and small ochre bead, deep blue #2B3F7E dongdari robe with seokganju #8A3A2B sleeves, simple ochre #C08F2A bead string, tall spear with red tassel. Palette shared with the sister product daemun: plaster #E8ECEA, paper #F6F8F7, ink #1E2422, seokganju #8A3A2B, noerok #3D7566, gunchung #2B3F7E, ochre #C08F2A, tiger orange #E8892E with cream #F6E7CF muzzle. Avoid Japanese anime or Chinese styling. No text, letters, numbers or signatures. Never use magenta or pink anywhere in the artwork. The background must be one perfectly flat solid #FF00FF magenta color filling every pixel outside the artwork, with no gradient, vignette, shadow, ground texture, border or frame. Aspect ratio 1:1.
```

## state-offline

앱 상태 그림: 연결 끊김·오프라인. 비율 1:1.

```text
A small spot illustration: the tiger gate guard dozing peacefully while sitting and leaning on his spear, hat tilted forward, with three small 'z' shapes drawn as simple ink curves floating above (not letters, just curvy marks). Low detail, centered, filling about 85% of the canvas. Same character and style as the reference tiger gate guard: a friendly cartoon tiger mascot as a Joseon palace gate guard (sumunjang, 수문장), modern 2D animation style with low detail: clean dark ink outlines (#1E2422) of even weight, flat colors with at most one simple cel-shadow tone, rounded shapes, big simple eyes, warm confident smile, few stripes. Costume: black wide-brimmed jeonrip hat with a red sangmo tassel and small ochre bead, deep blue #2B3F7E dongdari robe with seokganju #8A3A2B sleeves, simple ochre #C08F2A bead string, tall spear with red tassel. Palette shared with the sister product daemun: plaster #E8ECEA, paper #F6F8F7, ink #1E2422, seokganju #8A3A2B, noerok #3D7566, gunchung #2B3F7E, ochre #C08F2A, tiger orange #E8892E with cream #F6E7CF muzzle. Avoid Japanese anime or Chinese styling. No text, letters, numbers or signatures. Never use magenta or pink anywhere in the artwork. The background must be one perfectly flat solid #FF00FF magenta color filling every pixel outside the artwork, with no gradient, vignette, shadow, ground texture, border or frame. Aspect ratio 1:1.
```
