**한국어** | [English](CONTRIBUTING.en.md)

# 수문장에 기여하기

버그 신고, 문서 수정, 아이디어 모두 반가워요. 이슈와 PR은 한국어로 써 주세요.

## 시작하기 전에

- 작은 수정이 아니면 먼저 이슈를 열어 바꿀 모양을 맞춰요.
- 지금 동작은 [docs/design.md](docs/design.md)(전체)와 [docs/frontend-design.md](docs/frontend-design.md)(화면)에 적혀 있어요.
  동작을 일부러 바꾸면 그 문서도 함께 고쳐 주세요.
- 모든 참여는 [행동 강령](CODE_OF_CONDUCT.md)을 따라요.
- 보안 문제는 공개 이슈가 아니라 비공개로 알려 주세요([SECURITY.md](SECURITY.md)).
- 코딩 에이전트에게 맡길 때 읽힐 지침은 [CLAUDE.md](CLAUDE.md)에 있어요.

## 개발 환경

Rust 1.96(워크플로의 `RUST_TOOLCHAIN`)과 Node.js 22 이상이 필요해요. 서버는 Linux·macOS·Windows에서,
클라이언트는 macOS·Windows에서 개발해요.

PR을 열기 전에 CI가 하는 검사를 직접 돌려 보세요.

```bash
cargo check --workspace --exclude mesh-tray-agent --all-targets
cargo test --workspace --exclude mesh-tray-agent
cd crates/term && cargo test --workspace && cd ../..
cd web && npm ci && npm run build && npm run check && npx vitest run && cd ..
```

- clippy 경고를 새로 늘리지 않아요. 기준선은 [`ci/clippy-baseline.json`](ci/clippy-baseline.json)이고, 경고를 줄였으면 기준선도 낮춰요.

  ```bash
  cargo clippy --workspace --exclude mesh-tray-agent --all-targets --message-format=json | python3 ci/clippy_gate.py --key root --os macos
  ```

- `mesh-tray-agent`는 Windows 전용이라 macOS·Linux 검사에서 빼요. Windows 코드는 `cargo check -p <crate> --target x86_64-pc-windows-gnu`로 컴파일을 확인해요.
- 사용자용 SSO 화면 `crates/server/mesh-identity/src/sso_ui.html`은 생성물이에요. 직접 고치지 말고 `web/sso`를 고친 뒤
  `cd web/sso && npm ci && npm run build`로 다시 만들어요.
- `npm run dev -w app`은 브라우저용 가짜 백엔드로 앱 화면을 띄워요. 클라이언트 앱을 가짜 agent로 띄우려면 `SUMUNJANG_FAKE_AGENT=1`을 줘요.

CI 워크플로와 잡은 [docs/ci.md](docs/ci.md)에 있어요.

## 지켜 주세요

- 서버 모듈(`crates/server/*`)끼리는 직접 의존하지 않고 `mesh-proto`의 타입과 trait으로만 만나요. 조립은 `apps/sumunjang-server`에서만 해요.
- `mesh-proto`는 모듈 사이의 계약이에요. 필드를 지우거나 뜻을 바꾸지 않고, 새 필드는 `#[serde(default)]`로 더해요.
  호환이 깨지면 `PROTOCOL_VERSION`을 올리고, 커밋 메시지에 `proto:` 접두사를 붙여요.
- 기본은 거부예요. 정책 결과가 없거나 계산에 실패하면 막아요.
- 인증·토큰 코드(PKCE 검증, `redirect_uri`·origin 검사, 토큰 만료, 세션 쿠키 속성)를 약화하지 않아요.
- 설정 필드를 더하면 `Default`/`serde(default)`와 [docs/server-config.md](docs/server-config.md)를 함께 고쳐요.
- OS별 코드는 `cfg(target_os = ...)`로 나누고 trait 하나 뒤에 숨겨요. macOS를 고쳤다면 Windows 쪽 짝도 확인해 주세요.
- `.env`, `data/`, `keys/`, 실서비스 설정의 시크릿은 커밋하지 않아요.

## 브랜치

- `develop`: 진행 중인 개발이고 기본 브랜치예요. PR은 여기로 보내요.
- `feature/<이름>`: 기능 하나. `develop`에서 만들고 다시 `develop`으로 병합해요. 버그 수정은 `fix/<이름>`도 좋아요.
- `release`: 릴리스 준비. `develop`을 PR로 들여와 버전(`Cargo.toml`의 `workspace.package.version`)과 릴리스 노트를 마무리해요.
- `main`: 배포한 것. `release`를 PR로 병합한 뒤 `main` 커밋에 `vX.Y.Z` 태그를 붙여요.

```text
feature/* ──PR──▶ develop ──PR──▶ release ──PR──▶ main ──▶ tag vX.Y.Z
                     ▲               │              │
                     └──── PR ───────┘              │
                     └──────── back-merge ──────────┘
```

`release`에서 고친 것은 `develop`으로도 PR해요. 릴리스가 끝나면 `main`을 `develop`과 `release`로 되돌려 병합(back-merge)해
세 브랜치가 갈라지지 않게 해요. `main`과 `release`는 PR로만 바뀌어요.

## PR

- PR 하나에 주제 하나. 사용자에게 무엇이 바뀌는지 짧게 적어 주세요.
- 커밋 메시지는 한국어로, `feat(server):`, `fix(web):`, `docs:`, `ci:`, `build:`, `proto:` 같은 접두사를 붙여요.
- 위 검사가 모두 통과해야 해요. CI는 지금 수동 실행만 하니([docs/ci.md](docs/ci.md)), 관리자가 `release` PR에서 전체 워크플로를 돌려요.
- 기여한 코드는 [MIT 라이선스](LICENSE)로 공개되는 데 동의하는 것으로 봐요.
