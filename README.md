# sumunjang (수문장)

자체 호스팅하는 **메시 VPN·SSO·원격접속** 서버와 클라이언트입니다. Rust 서버 바이너리 하나와 macOS·Windows 클라이언트 앱 하나로 이루어집니다.

수문장(守門將)은 대문을 지키는 장수입니다. 누가 어떤 문으로 들어와 어디까지 갈 수 있는지를 한곳에서 정하고 지킵니다.

> 아직 공개 전 정리 중입니다. API와 설정 형식은 바뀔 수 있습니다.

## 하는 일

- **SSO**: OIDC·SAML·세션 기반 로그인, MFA, 관리자·사용자 화면.
- **기준정보와 정책**: 그룹은 사용자 속성으로 동적으로 계산합니다. 접근 권한과 출구 경로는 기준정보에서 기기별로 자동 계산하고, 결과가 없거나 계산에 실패하면 막습니다(기본 거부).
- **메시 VPN**: 자체 제어 서버와 중계(relay). 서버 설정으로 정한 서브넷만 지정한 출구 노드로 내보내며, 출구 노드가 여러 개면 장애 시 다른 노드로 넘깁니다.
- **원격접속**: SSH, SFTP, FTP, RDP, VNC, 그리고 SSH 위로 지나가는 자체 원격 데스크톱 프로토콜 **Sumunjang Remote**.
- **원격 데스크톱 카탈로그**: 사용자에게 허용된 원격 대상만 보여 줍니다.
- **(선택) Tailscale 호환**: 기본으로 꺼져 있습니다.
- **웹 콘솔**: 관리 화면은 SPA 하나(`web/console`)입니다.

## 구조

| 경로 | 내용 |
|---|---|
| `apps/sumunjang-server` | 통합 서버 바이너리. 모듈 조립은 여기서만 합니다. |
| `apps/sumunjang-app` | Tauri 2 클라이언트 앱(화면 `web/app`). 특권 작업은 `mesh-agent`에 맡깁니다. |
| `crates/shared/mesh-proto` | 서버·클라이언트·모듈 사이의 유일한 계약(타입과 trait). |
| `crates/shared/mesh-store`, `mesh-common` | 영구 저장소, 공용 설정·암호 유틸리티. |
| `crates/server/mesh-identity` | SSO(OIDC, SAML, 세션, MFA). |
| `crates/server/mesh-directory`, `mesh-policy` | 기준정보 저장·검증·감사, 기기별 정책 계산. |
| `crates/server/mesh-control`, `mesh-relay`, `mesh-gateway`, `mesh-edge` | 메시 제어, 중계, 출구 노드, 공개 리스너·인증서(ACME). |
| `crates/server/mesh-desk`, `mesh-console`, `mesh-prefs`, `mesh-ts-compat` | 원격 데스크톱 카탈로그, 콘솔 정적 파일, 사용자 설정, Tailscale 호환. |
| `crates/client/mesh-agent` | 클라이언트의 특권 서비스(macOS launchd, Windows 서비스). |
| `crates/client/engine-*` | VPN 엔진(mesh, Tailscale, AnyConnect, FortiGate, AXGate). |
| `crates/client/platform`, `mesh-vault`, `mesh-update`, `mesh-tray-agent` | OS 차이 층, 사용자 금고, 서명된 자체 업데이트, Windows 트레이. |
| `crates/term` | 원격접속 core(독립 Cargo 워크스페이스, edition 2024). |
| `web/` | Svelte 5 SPA(`console`, `app`, `ui-shared`)와 사용자용 SSO 화면(`sso`, React). |
| `deploy/linux` | Linux 서버 설치 스크립트, systemd unit, 예시 설정. |
| `installer/` | macOS·Windows·Linux 클라이언트 설치본. |
| `docs/` | 설계와 API 문서. 시작은 [docs/design.md](docs/design.md). |

## 빌드와 시험

필요한 것: Rust(워크플로의 `RUST_TOOLCHAIN`), Node.js 22 이상.

```bash
cargo test --workspace --exclude mesh-tray-agent
```

```bash
cd crates/term && cargo test --workspace
```

```bash
cd web && npm ci && npm run build && npm run check && npx vitest run
```

사용자용 SSO 화면(`crates/server/mesh-identity/src/sso_ui.html`)은 생성물입니다. 화면을 고쳤으면 다시 만듭니다.

```bash
cd web/sso && npm ci && npm run build
```

클라이언트 앱(macOS, 디버그 번들):

```bash
cd apps/sumunjang-app && ../../web/node_modules/.bin/tauri build --debug
```

`mesh-tray-agent`는 Windows 전용이라 macOS·Linux 검사에서 뺍니다. Windows 코드 컴파일 확인은 `cargo check -p <crate> --target x86_64-pc-windows-gnu`로 합니다.

## 서버 실행

설정 형식은 [docs/server-config.md](docs/server-config.md), 예시는 [deploy/linux/mesh-server.example.json](deploy/linux/mesh-server.example.json)에 있습니다. 예시의 자리표시자를 채우지 않으면 `--check-config`가 실패합니다.

## 라이선스

[MIT](LICENSE). 원격 데스크톱 가상 디스플레이 드라이버 스크립트(`crates/term/vdisplay`)는 빌드할 때 외부 저장소를 받아 오며, 그 드라이버는 해당 저장소의 라이선스를 따릅니다.
