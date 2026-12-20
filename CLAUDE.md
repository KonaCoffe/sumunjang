# sumunjang 작업 규칙

설계: `docs/design.md`(전체), `docs/frontend-design.md`(화면). 작업 전에 해당 장을 읽는다.

## 구조
- `crates/shared/*`: 서버와 클라이언트 공용(`mesh-proto`, `mesh-store`, `mesh-common`). **`mesh-proto`가 모듈 사이의 유일한 계약**이다.
- `crates/server/*`: 서버 모듈(`mesh-*`). 서버 모듈끼리는 직접 의존하지 않고 `mesh-proto`의 타입과 trait으로만 만난다. 조립은 `apps/sumunjang-server`가 한다.
- `crates/client/*`: 클라이언트(`mesh-agent`, `mesh-vault`, `mesh-update`, `mesh-tray-agent`, `platform`, `engine-*`).
- `crates/term/`: 원격접속 core(`term-*`, Sumunjang Remote `term-remote`, 가상 디스플레이 스크립트 `vdisplay/`). edition 2024의 **독립 워크스페이스**로 루트에서 제외돼 있고, 루트 crate는 path 의존으로 쓴다(design.md 5.1).
- `web/`: Svelte 5 SPA(`ui-shared`, `console`, `app`)와 사용자용 SSO 화면 `web/sso`(React).
- `apps/sumunjang-server`: 통합 서버 바이너리. 모듈 조립은 여기서만 한다.
- `apps/sumunjang-app`: Tauri 2 클라이언트 앱(화면은 `web/app`). 특권 작업은 하지 않고 `mesh-agent` IPC에 맡긴다.
- `installer/`: 클라이언트 설치 파일(macOS pkg, Windows Inno Setup 등, `docs/installer.md`). `deploy/{linux,macos,windows,docker}/`: 서버 설치 스크립트(systemd·launchd·Windows 서비스·Docker, `docs/server-install.md`)와 Linux 백업.

## 명령
- 검사: `cargo check --workspace --exclude mesh-tray-agent --all-targets`
- 시험: `cargo test --workspace --exclude mesh-tray-agent`
- 원격접속 core 시험(루트 시험에 들어가지 않는다, design.md 5.1): `cd crates/term && cargo test --workspace`
- 웹: `cd web && npm run build && npm run check && npx vitest run` (`npm run dev -w app`은 브라우저용 가짜 백엔드로 앱 화면을 띄운다)
- 사용자 SSO 화면 다시 만들기: `cd web/sso && npm ci && npm run build` (`sso_ui.html`을 새로 쓴다)
- `sumunjang-app` 번들(macOS): `cd apps/sumunjang-app && ../../web/node_modules/.bin/tauri build --debug`. 가짜 agent로 띄우기: `SUMUNJANG_FAKE_AGENT=1`
- Windows 코드 컴파일 확인: `cargo check -p <crate> --target x86_64-pc-windows-gnu` (설치된 타깃)
- clippy 경고를 새로 늘리지 않는다. 기준선은 `ci/clippy-baseline.json`, 세기: `cargo clippy --workspace --exclude mesh-tray-agent --all-targets --message-format=json | python3 ci/clippy_gate.py --key root --os macos`. 경고를 줄였으면 기준선 값도 낮춘다.
- CI: `.github/workflows/`의 `rust`(Linux·macOS 시험과 clippy, Windows 클라이언트 crate 시험, Linux arm64 빌드), `term`, `web`, `server-linux`, `windows-setup`. 지금은 수동 실행만 한다(시험은 `gh workflow run <이름> --ref develop`, 배포 묶음은 `--ref main`). 설명은 `docs/ci.md`. 툴체인은 워크플로의 `RUST_TOOLCHAIN`으로 고정한다.

## 브랜치
- `develop`(기본, 개발) → `release`(릴리스 준비) → `main`(배포). 기능은 `develop`에서 `feature/<이름>`을 만들어 `develop`으로 PR한다.
- 릴리스는 `develop` → `release` PR, `release`에서 버전(`workspace.package.version`)·노트를 마친 뒤 `release` → `main` PR 병합, `main` 커밋에 `vX.Y.Z` 태그. 끝나면 `main`을 `develop`·`release`로 back-merge한다.
- `main`·`release`에 직접 커밋·push하지 않는다(PR로만). `release`에서 고친 것은 `develop`으로도 PR한다. 흐름은 `CONTRIBUTING.md`.

## 계약(`mesh-proto`) 변경 규칙
- 필드를 지우거나 뜻을 바꾸지 않는다. 새 필드는 `#[serde(default)]`로 더한다.
- 호환이 깨지는 변경은 `PROTOCOL_VERSION`을 올린다.
- 여러 작업이 동시에 진행 중이므로 `mesh-proto` 변경은 최소로 하고, 커밋 메시지에 `proto:` 접두사를 붙인다.

## 보안
- `crates/server/mesh-identity/src/sso_ui.html`은 생성물이다(사용자용 SSO 화면, 소스 `web/sso`에서 `npm run build`). 직접 편집하거나 읽지 않는다.
- `.env`, `data/`, `keys/`, 실서비스 설정의 시크릿을 출력하거나 커밋하지 않는다.
- 인증·토큰 코드는 보안 핵심이다. PKCE 검증, `redirect_uri`/origin 검사, 토큰 만료, 세션 쿠키 속성을 약화하지 않는다.
- 기본 거부: 정책 결과가 없거나 계산에 실패하면 막는다.
- 설정 필드를 더하면 `Default`/`serde(default)`와 해당 문서를 함께 갱신한다.

## 플랫폼
- 대상은 macOS와 Windows 동시. OS별 코드는 `cfg(target_os = ...)`로 나누고 trait 하나 뒤에 숨긴다.
- `mesh-tray-agent`의 `cfg(windows)` 구분을 유지한다.

## 글
- 사용자에게 보이는 글과 주석, 커밋 메시지는 한국어. 코드·명령·식별자는 원래 표기.
