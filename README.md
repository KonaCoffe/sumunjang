<p align="center">
  <img src="assets/brand/source/banner.png" alt="수문장 — 자체 호스팅 메시 VPN·SSO·원격접속" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
  <img alt="Rust 1.96" src="https://img.shields.io/badge/rust-1.96-orange.svg?logo=rust">
  <img alt="Server: Linux | macOS | Windows | Docker" src="https://img.shields.io/badge/server-linux%20%7C%20macos%20%7C%20windows%20%7C%20docker-lightgrey.svg">
  <img alt="Client: macOS | Windows" src="https://img.shields.io/badge/client-macos%20%7C%20windows-lightgrey.svg">
</p>

<p align="center">
  <a href="#빠르게-시작하기">빠르게 시작하기</a> ·
  <a href="#기능">기능</a> ·
  <a href="docs/design.md">설계 문서</a> ·
  <a href="CONTRIBUTING.md">기여하기</a>
</p>

<p align="center">
  <b>한국어</b> | <a href="README.en.md">English</a>
</p>

**수문장**(守門將)은 자체 호스팅하는 **메시 VPN·SSO·원격접속** 서버와 클라이언트예요.
Rust로 만든 서버 바이너리 하나가 로그인, 기기별 접근 정책, 메시 제어와 중계, 원격 데스크톱 카탈로그, 관리 콘솔을 모두 맡고,
macOS·Windows 클라이언트 앱 하나가 VPN과 원격접속을 맡아요.
수문장은 대문을 지키는 장수예요. 누가 어떤 문으로 들어와 어디까지 갈 수 있는지를 한곳에서 정하고 지켜요.

> [!NOTE]
> 첫 릴리스를 준비하고 있어요. API와 설정 형식은 바뀔 수 있어요. 지금은 소스에서 빌드하거나
> GitHub Actions가 만든 설치 묶음을 받아 설치해요([docs/server-install.md](docs/server-install.md)).

## 왜 수문장인가요?

- **서버 하나로 끝나요.** SSO, 정책, 메시 제어, 중계(relay), STUN, HTTPS·ACME 인증서, 웹 콘솔이 한 프로세스예요.
  설치 스크립트 한 줄로 Linux(systemd), macOS(launchd), Windows 서비스, Docker 어디에나 올라가요.
- **기본은 거부예요.** 그룹은 사용자 속성으로 동적으로 계산하고, 접근 권한과 출구 경로는 기준정보에서 기기마다
  자동으로 계산해요. 정책 결과가 없거나 계산에 실패하면 막아요.
- **로그인과 접근이 한 흐름이에요.** 같은 계정으로 웹 콘솔, VPN, 원격 데스크톱에 들어가고, 사용자는 허용된 대상만 봐요.
- **원격접속까지 들어 있어요.** SSH, SFTP, FTP, RDP, VNC에 더해, SSH 위로 지나가는 자체 원격 데스크톱 프로토콜
  **Sumunjang Remote**를 써요.
- **MIT 라이선스**, 자체 호스팅. 계정과 정책, 기록이 내 서버에 남아요.

## 기능

| | |
|---|---|
| **SSO** | OIDC·SAML·세션 로그인, MFA, 관리자 화면과 사용자 화면 |
| **기준정보** | 사용자·기기·그룹 저장과 검증, 감사 기록. 그룹은 사용자 속성으로 동적 계산 |
| **정책** | 기기별 접근 권한과 출구 경로 자동 계산. 결과가 없거나 실패하면 차단 |
| **메시 VPN** | 자체 제어 서버와 중계. 설치 때 메시 IPv4 대역을 직접 정하거나 임의로 고름 |
| **출구 노드** | 서버 설정으로 정한 서브넷만 지정한 출구 노드로 내보내고, 여러 대면 장애 때 다른 노드로 넘김 |
| **원격접속** | SSH, SFTP, FTP, RDP, VNC, Sumunjang Remote |
| **원격 데스크톱 카탈로그** | 사용자에게 허용된 원격 대상만 보여 줌 |
| **웹 콘솔** | 서버 바이너리에 들어 있는 관리 화면(Svelte 5 SPA) |
| **클라이언트 앱** | Tauri 2 앱(macOS·Windows). 특권 작업은 OS 서비스 `mesh-agent`가 맡고, 비밀은 사용자 금고에 저장 |
| **VPN 엔진** | 수문장 메시 외에 Tailscale, AnyConnect, FortiGate, AXGate 엔진 |
| **자체 업데이트** | 서명된 업데이트 정보로 클라이언트를 갱신 |
| **Tailscale 호환**(선택) | 기본으로 꺼져 있음 |

## 빠르게 시작하기

### 서버 설치

설치 묶음(바이너리, `.sha256`, 설치 스크립트)을 받은 폴더에서 실행해요. 도메인과 이메일을 주지 않으면 물어보고,
관리자가 아직 없으면 첫 관리자 아이디와 비밀번호를 물어요.

```bash
# Linux · macOS
cd sumunjang-server && sudo bash install.sh install --domain mesh.example.com --email ops@example.com
```

```powershell
# Windows (관리자 PowerShell)
powershell -ExecutionPolicy Bypass -File .\sumunjang-server\install.ps1 install -Domain mesh.example.com -Email ops@example.com
```

설치 묶음을 받는 법, 설치 인자, 업데이트·제거는 [docs/server-install.md](docs/server-install.md)에 있어요.
설정 필드는 [docs/server-config.md](docs/server-config.md)를 봐요.

### Docker

```bash
docker run -d --name sumunjang-server --restart unless-stopped \
  -p 443:443 -p 80:80 -p 3478:3478/udp -v sumunjang-data:/var/lib/sumunjang \
  -e SUMUNJANG_DOMAIN=mesh.example.com -e SUMUNJANG_EMAIL=ops@example.com \
  -e SUMUNJANG_ADMIN_USER=admin -e SUMUNJANG_ADMIN_PASSWORD='<비밀번호>' \
  sumunjang-server
```

첫 시작 뒤에는 `SUMUNJANG_ADMIN_PASSWORD`를 빼고 컨테이너를 다시 만들어요. Compose 파일은
[deploy/docker/compose.yaml](deploy/docker/compose.yaml), 환경 변수는 [docs/server-install.md §8](docs/server-install.md)에 있어요.

### 클라이언트

macOS `.pkg`와 Windows 설치 파일은 [installer/](installer)에서 만들어요([docs/installer.md](docs/installer.md)).
클라이언트 서비스 `mesh-agent`의 설정과 동작은 [docs/client-agent.md](docs/client-agent.md)에 있어요.

## 소스에서 빌드

Rust 1.96(워크플로의 `RUST_TOOLCHAIN`)과 Node.js 22 이상이 필요해요.

```bash
git clone https://github.com/KonnaCoffe/sumunjang.git
cd sumunjang
cd web && npm ci && npm run build && cd ..
cargo build -p sumunjang-server --release
```

클라이언트 앱(macOS, 디버그 번들):

```bash
cd apps/sumunjang-app && ../../web/node_modules/.bin/tauri build --debug
```

시험과 검사는 [CONTRIBUTING.md](CONTRIBUTING.md#개발-환경)에 모아 두었어요.

## 프로젝트 구조

| 경로 | 내용 |
|---|---|
| [`apps/sumunjang-server`](apps/sumunjang-server) | 통합 서버 바이너리. 모듈 조립은 여기서만 해요 |
| [`apps/sumunjang-app`](apps/sumunjang-app) | Tauri 2 클라이언트 앱(화면 `web/app`). 특권 작업은 `mesh-agent`에 맡겨요 |
| [`crates/shared/mesh-proto`](crates/shared/mesh-proto) | 서버·클라이언트·모듈 사이의 유일한 계약(타입과 trait) |
| `crates/shared/mesh-store`, `mesh-common` | 영구 저장소, 공용 설정·암호 유틸리티 |
| [`crates/server/mesh-identity`](crates/server/mesh-identity) | SSO(OIDC, SAML, 세션, MFA) |
| `crates/server/mesh-directory`, `mesh-policy` | 기준정보 저장·검증·감사, 기기별 정책 계산 |
| `crates/server/mesh-control`, `mesh-relay`, `mesh-gateway`, `mesh-edge` | 메시 제어, 중계, 출구 노드, 공개 리스너·인증서(ACME) |
| `crates/server/mesh-desk`, `mesh-console`, `mesh-prefs`, `mesh-ts-compat` | 원격 데스크톱 카탈로그, 콘솔 정적 파일, 사용자 설정, Tailscale 호환 |
| [`crates/client/mesh-agent`](crates/client/mesh-agent) | 클라이언트의 특권 서비스(macOS launchd, Windows 서비스) |
| `crates/client/engine-*` | VPN 엔진(mesh, Tailscale, AnyConnect, FortiGate, AXGate) |
| `crates/client/platform`, `mesh-vault`, `mesh-update`, `mesh-tray-agent` | OS 차이 층, 사용자 금고, 서명된 자체 업데이트, Windows 트레이 |
| [`crates/term`](crates/term) | 원격접속 core(독립 Cargo 워크스페이스, edition 2024) |
| [`web/`](web) | Svelte 5 SPA(`console`, `app`, `ui-shared`)와 사용자용 SSO 화면(`sso`, React) |
| [`deploy/`](deploy) | 서버 설치 스크립트(Linux·macOS·Windows·Docker)와 Linux 백업 |
| [`installer/`](installer) | macOS·Windows 클라이언트 설치 파일 |
| [`docs/`](docs) | 설계와 API 문서. 시작은 [docs/design.md](docs/design.md) |

## 기여하기

PR을 열기 전에 [CONTRIBUTING.md](CONTRIBUTING.md)를 읽어 주세요. 보안 문제는 [SECURITY.md](SECURITY.md)에 적힌 대로
비공개로 알려 주세요. 참여할 때는 [행동 강령](CODE_OF_CONDUCT.md)을 지켜 주세요.

브랜치는 `develop`(개발, 기본) → `release`(릴리스 준비) → `main`(배포)으로 흘러요. 기능 PR은 `develop`으로 보내요.

## 라이선스

[MIT](LICENSE). 원격 데스크톱 가상 디스플레이 드라이버 스크립트(`crates/term/vdisplay`)는 빌드할 때 외부 저장소를 받아 오며,
그 드라이버는 해당 저장소의 라이선스를 따라요.

<p align="center">
  <img src="assets/brand/source/mark.png" alt="" width="96"><br>
  <sub>대문을 지키는 장수.</sub>
</p>
