# 브랜드 에셋 만들기 (Nano Banana)

앱 아이콘, 로고, 트레이 아이콘, 배너, 상태 그림을 Gemini 이미지 생성(Nano Banana)으로 만들고 저장소에 맞는 형식으로 바꾼다.

## 준비

- Python 3.9 이상, `pillow`, `numpy` (`python3 -m pip install pillow numpy`)
- 생성 경로 중 하나
  - **agy (기본)**: 이 PC의 Antigravity CLI(`~/.local/bin/agy`)에 로그인돼 있으면 된다. 안에 있는 `image-generator` 서브에이전트가 Nano Banana를 부른다. 할당량은 `agy usage`로 본다.
  - **api**: `GEMINI_API_KEY`(또는 `GOOGLE_API_KEY`)를 환경 변수로 두고 `--backend api`. 모델은 `--model flash`(`gemini-2.5-flash-image`, 기본)나 `--model pro`(`gemini-3-pro-image-preview`), 또는 모델 ID.
  - `BRAND_BACKEND=api`로 기본값을 바꿀 수 있다.

## 흐름

```bash
python3 tools/brand/brand.py list                 # 에셋 목록과 상태
python3 tools/brand/brand.py gen mark -n 3        # 후보 3장 → assets/brand/candidates/mark/
python3 tools/brand/brand.py gen --dry-run        # 보낼 프롬프트만 보기
python3 tools/brand/brand.py pick mark 20261219-193000-2.png   # 원본으로 고르기
python3 tools/brand/brand.py apply                # apps/sumunjang-app/icons 갱신
```

1. `gen`: 에셋마다 후보를 만든다. `--extra "더 단순하게, 지붕 곡선 강조"`처럼 지시를 덧붙일 수 있다. 후보 폴더는 커밋하지 않는다(`.gitignore`).
2. `pick`: 고른 후보의 마젠타(`#FF00FF`) 배경을 투명하게 하고, 여백과 크기를 `assets.json`의 `fit`대로 맞춰 `assets/brand/source/<이름>.png`에 둔다. 이 원본은 커밋한다.
3. `compose`: `source/mark.png`와 실제 글꼴(Gowun Batang, IBM Plex Sans KR, `web/ui-shared/src/fonts`)로 `wordmark`, `wordmark-ko`, `banner`(`source/banner-art.png` 사용)를 조판한다. 글자는 AI로 그리지 않는다.
4. `apply`: `source/app-icon.png`로 `32x32.png`, `128x128.png`, `128x128@2x.png`, `icon.png`, `app-icon-1024.png`, `icon.ico`, `icon.icns`(macOS의 `iconutil`)를 만들고, `source/mark.png`로 `source/tray-glyph.png`(없으면 `mark.png`)로 트레이 템플릿 아이콘 3종(`tray-connected`, `tray-disconnected`, `tray-warn`, 44px 검정)을 만든다. `--only app`이나 `--only tray`로 한쪽만, `--out <폴더>`로 다른 곳에 만들 수 있다.

API나 agy 없이 Gemini 앱에서 직접 만들 때는 [PROMPTS.md](PROMPTS.md)의 블록을 그대로 붙여 넣고, 받은 파일을 `pick <이름> <파일 경로>`로 넣는다. PROMPTS.md는 `python3 tools/brand/brand.py prompts`로 assets.json에서 다시 만든다.

`apply`는 커밋된 아이콘을 덮어쓴다. 먼저 `--out`으로 따로 만들어 확인한 뒤 적용한다.

## 에셋과 스타일

`assets.json`에 정의한다.

| 이름 | 쓰임 |
|---|---|
| `mark` | 호랑이 수문장 캐릭터(상반신, 투명). 워드마크 심볼 |
| `app-icon` | 앱 아이콘(회벽색 둥근 사각 타일, 얼굴, 1024) |
| `tray-glyph` | 트레이용 단색 실루엣(전립 쓴 호랑이 머리) |
| `banner-art` | 배너 오른쪽 그림(전신 + 대문) |
| `state-connected` / `state-denied` / `state-offline` | 빈 화면·상태 안내용 그림(손 흔들기 / 창으로 막기 / 조는 모습) |
| `wordmark`, `wordmark-ko` | `compose`가 만드는 심볼 + `Sumunjang` / `수문장` 가로형 |
| `banner` | `compose`가 만드는 README·소셜 미리보기 1280x640 |

- `style`은 모든 에셋에 붙는 공통 지시다. 전립(붉은 술)·남색 철릭·창을 갖춘 호랑이 수문장 캐릭터를 디테일을 줄인 카툰 풍으로 그리고, 색은 자매 프로젝트 daemun과 같은 단청 팔레트(회벽 `#E8ECEA`, 먹 `#1E2422`, 석간주 `#8A3A2B`, 뇌록 `#3D7566`, 군청 `#2B3F7E`)에 호랑이 주황을 더한다. `reference`의 기준 그림(`candidates/mark/tiger-1.png`)을 함께 주면 캐릭터가 흔들리지 않는다.
- Gemini 앱에서 만들 때는 한 대화 안에서 기준 그림 다음에 "Keep exactly the same tiger gate guard character…"로 시작하는 프롬프트를 이어 보내면 같은 캐릭터가 유지된다.
- `keyout: true`인 에셋은 단색 마젠타 배경으로 그리게 하고 `pick`에서 지운다. 그래서 작품 안에 마젠타·분홍은 쓰지 않게 한다.
- 새 에셋은 `assets` 아래에 `description`, `aspect`, `keyout`, `fit`, `prompt`를 더하면 된다.

## 알려진 점

- `compose`는 다른 작업이 더한 `web/ui-shared/src/fonts`의 woff2 글꼴을 쓴다. 그 글꼴이 없으면 조판할 수 없다.
- 웹 콘솔 파비콘(`web/console/public/favicon.svg`)은 SVG라 `apply`가 바꾸지 않는다. 래스터 결과로 바꾸려면 따로 정한다.
- agy 경로에서 `HTTP 500 Internal error`가 나면 Google 쪽 이미지 생성 서비스 문제다. 잠시 뒤 다시 하거나 `--backend api`를 쓴다.
