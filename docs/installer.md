# 설치 파일, 서명, 자체 업데이트

설계 4.7(설치와 업데이트)과 9장(코드 서명)의 구현 내용과, 인증서가 생기면 할 일을 적는다. 클라이언트 설치 파일 이야기다. 서버(`sumunjang-server`) 설치는 [server-install.md](server-install.md)를 본다.

| 파일 | 내용 |
|---|---|
| `installer/macos/build-pkg.sh` | macOS `.pkg` 빌드. 서명·공증 환경 변수가 없으면 건너뛴다 |
| `installer/macos/distribution.xml` | `productbuild` 배포 정의(구성 요소 두 개, macOS 11 이상) |
| `installer/macos/scripts/agent/{preinstall,postinstall}` | 데몬 내리기 / 권한 맞추고 `launchctl bootstrap` |
| `installer/macos/scripts/app/postinstall` | 예전 식별자 번들 때문에 `Sumunjang.localized/` 아래 깔린 새 앱을 `/Applications/Sumunjang.app`으로 옮긴다 |
| `installer/macos/uninstall.sh` | 제거(`/Library/Sumunjang/uninstall.sh`로 설치됨) |
| `installer/macos/com.konnacoffe.sumunjang.agent.plist` | launchd 데몬 정의 |
| `installer/windows/sumunjang.iss` | Inno Setup 6 스크립트 |
| `installer/windows/build-setup.ps1` | Windows 설치 파일 빌드. 서명 환경 변수가 없으면 건너뛴다 |
| `crates/client/mesh-update` | 업데이트 정보 확인(클라이언트)과 서명 도구 `mesh-update-sign` |
| `crates/shared/mesh-proto/src/update.rs` | 업데이트 정보 형식(계약) |
| `apps/sumunjang-server/src/updates.rs` | `GET /api/v1/updates/{os}/{channel}` |

이름(`sumunjang-app`, `mesh-agent`, 번들 ID `com.konnacoffe.sumunjang`, 패키지 ID `com.konnacoffe.sumunjang.mesh.*`, 서비스 `Sumunjang`)을 바꿀 때는 위 파일과 `tauri.conf.json`, `mesh-agent/src/service.rs`, `docs/client-agent.md`를 함께 고친다.

---

## 1. 공통 원칙

- **게이트웨이 주소는 빌드 때 넣거나(사내 배포판) 설치 때 정한다(공개 배포판).**
  - 사내 배포판: macOS는 `SUMUNJANG_SERVER_URL`, Windows는 `-ServerUrl`로 주면 스크립트가 앱 빌드에 `SUMUNJANG_PRESET_SERVER`로 넘기고 `agent.default.json`도 넣는다. 앱은 이 주소만 쓰고 묻지 않는다. 만든 설치 파일은 게이트웨이의 `<data_dir>/downloads/`에 두면 사용자가 로그인 뒤 내려받는다([server-config.md](server-config.md)).
  - 공개 배포판(주소 없이 빌드): 서버 주소와 업데이트 채널을 `agent.json`에 둔다. Windows 설치 프로그램은 마법사 페이지에서 묻는다(3.3). macOS `.pkg`는 설치 중에 입력 칸을 둘 수 없어서 앱을 처음 켤 때 묻는다(2.2.2). 둘 다 `mesh-agent configure`가 값을 검사하고 쓴다([client-agent.md](client-agent.md) 2장).
  - 어느 쪽이든 `agent.json`은 관리자만 쓸 수 있다. 일반 사용자는 서버 주소를 바꾸지 못한다.

- 인증서, 비밀번호, 서명 키는 저장소에 두지 않는다. 스크립트는 **키체인·인증서 저장소의 이름(또는 지문)과 환경 변수**만 받는다.
- 서명 환경 변수가 없으면 그 단계를 건너뛰고 서명 없는 설치 파일을 만든다. 일부만 있으면(예: 공증 자격 증명만 있고 서명 인증서가 없음) 멈춘다.
- 서비스와 앱은 설치 파일 하나로 함께 깔고 함께 업데이트한다(설계 4.7).

## 2. macOS `.pkg`

### 2.1 만들기

```bash
(cd web && npm ci)                       # Tauri CLI
installer/macos/build-pkg.sh             # release. 빠르게 볼 때는 SUMUNJANG_PROFILE=debug
```

결과: `target/installer/macos/sumunjang-<버전>-macos-<arch>-unsigned.pkg`(서명하면 `-unsigned`가 빠진다).

| 환경 변수 | 뜻 |
|---|---|
| `SUMUNJANG_PROFILE` | `release`(기본) / `debug` |
| `SUMUNJANG_VERSION` | 기본은 `Cargo.toml`의 `[workspace.package] version` |
| `SUMUNJANG_MAC_UNIVERSAL=1` | arm64 + x86_64. `rustup target add x86_64-apple-darwin` 필요. **아직 확인 안 함** |
| `SUMUNJANG_APP_BUNDLE`, `SUMUNJANG_AGENT_BIN` | 이미 만든 앱 번들·실행 파일을 쓴다(CI에서 빌드와 포장을 나눌 때) |
| `SUMUNJANG_SERVER_URL` | **게이트웨이 주소(https), 사내 배포판.** 앱 빌드에 넣고(`SUMUNJANG_PRESET_SERVER`, 앱에서 입력·변경하지 않음) 처음 설치할 때 `agent.json`의 `server_url`도 채운다(설계 4.6). 기존 agent 설정은 덮지 않는다. 없으면 공개 배포판이 된다: 앱을 처음 켤 때 서버 주소를 묻는다(2.2.2) |

### 2.2 내용

제품 패키지 하나에 구성 요소 두 개가 들어 있다.

| 구성 요소 | 설치 위치 | 스크립트 |
|---|---|---|
| `com.konnacoffe.sumunjang.agent` | `/Library/Sumunjang/mesh-agent`, `/Library/Sumunjang/uninstall.sh`, `/Library/LaunchDaemons/com.konnacoffe.sumunjang.agent.plist`, (사내 배포판) `/Library/Sumunjang/agent.default.json` | preinstall, postinstall |
| `com.konnacoffe.sumunjang` | `/Applications/Sumunjang.app` | 없음 |

앱 번들 이름은 `Sumunjang.app`이다(`tauri.conf.json`의 `productName`, Dock·메뉴 막대에도 이 이름이 보인다). 실행 파일과 프로세스 이름은 `sumunjang-app` 그대로다. 0.2.x까지는 `sumunjang-app.app`이었으므로 agent postinstall이 번들 ID가 `dev.sumunjang.app`인 예전 번들을 지운다.

식별자는 `com.konnacoffe.sumunjang`(앱 번들 ID·금고 서비스·앱 데이터 폴더)과 `com.konnacoffe.sumunjang.*`(서비스·패키지)이다. 0.1.0 첫 빌드까지는 `dev.sumunjang.*`이었다. agent preinstall이 예전 데몬(`dev.sumunjang.agent`)을 내리고 지우며, 앱은 예전 로그인 때 실행 항목(`~/Library/LaunchAgents/dev.sumunjang.app.plist`)을 지운다. 키체인 항목과 앱 데이터는 옮기지 않으므로 바뀐 뒤 한 번 다시 로그인한다.

- **preinstall**: 이미 있는 데몬을 `launchctl bootout`으로 내리고, 프로세스가 끝날 때까지 최대 15초 기다린다. 데몬은 SIGTERM에 경로·DNS·pf를 정리한다.
- **postinstall**: plist `root:wheel 0644`, `/Library/Sumunjang` `root:wheel`, `/Library/Logs/Sumunjang`와 `/Library/Application Support/Sumunjang`를 만들고, `launchctl enable` → `bootstrap`(이미 올라가 있으면 `kickstart -k`).
- 두 스크립트 모두 대상 볼륨이 `/`가 아니면 아무것도 하지 않는다.
- 앱 구성 요소는 `BundleIsRelocatable=false`: 사용자가 앱을 다른 곳으로 옮겨 두었어도 항상 `/Applications`에 깐다.
- 배포 정의: 사용자 지정 없음, 로컬 시스템에만, macOS 11 이상, 빌드한 아키텍처만.

### 2.2.1 앱이 서비스를 설치·시작 (관리자 승인 창)

앱 번들 안 `Contents/Resources/agent`에도 agent가 들어간다(`installer/macos/embed-agent.sh`, `build-pkg.sh`가 부른다).
그래서 `.pkg` 없이 앱만 받아 쓰거나 데몬이 꺼져 있어도 앱이 스스로 서비스를 올릴 수 있다.

| 파일 | 내용 |
|---|---|
| `mesh-agent` | agent 실행 파일(앱과 같은 판) |
| `com.konnacoffe.sumunjang.agent.plist` | launchd 정의 |
| `install.sh` | `installer/macos/app-install-agent.sh`. root로 `/Library/Sumunjang`에 복사하고 `bootstrap`/`kickstart` |
| `uninstall.sh` | 제거 스크립트 |

- 앱을 켰을 때 서비스에 닿지 못하면, 실행마다 한 번 macOS 관리자 승인 창(`osascript … with administrator privileges`)을 띄운다. 취소하면 홈의 **Sumunjang 서비스** 칸에서 다시 할 수 있다.
- 비밀번호는 앱이 보지 않는다(OS 창이 받는다). 앱은 계속 사용자 권한이다.
- 실행 파일은 root 소유 위치(`/Library/Sumunjang`)로 복사해서 돌린다. 앱 번들은 사용자가 고칠 수 있는 곳이라 거기서 직접 돌리지 않는다.
- 서버 주소는 agent 설정 파일이 없을 때만 앱의 서버 주소(빌드에 들어간 게이트웨이 주소)로 쓴다.
- 홈의 **Sumunjang 서비스** 칸은 agent 판·PID, 서버, 상태, 어댑터, 엔드포인트, 중계, 피어 수, 맵 판, 오류를 보여 준다.
- `embed-agent.sh`는 번들을 임시(ad-hoc) 서명으로 다시 봉인한다. 배포 서명은 `build-pkg.sh`가 안쪽 agent부터 서명한 뒤 앱을 서명한다.

### 2.2.2 첫 실행에서 정하는 것 (공개 배포판)

`.pkg`(`productbuild`)에는 텍스트 입력 페이지를 둘 수 없다(Installer 플러그인은 서명·공증과 맞지 않아 쓰지 않는다). 그래서 주소 없이 만든 `.pkg`는 앱을 처음 켤 때 묻는다.

| 항목 | 저장 |
|---|---|
| 서버 주소 | 관리자 승인 창(`osascript … with administrator privileges`) → 번들의 `service.sh configure <주소> <채널>` → `mesh-agent configure` → `agent.json`, 서비스가 올라가 있으면 `kickstart -k` |
| 업데이트 채널 | 위와 같이 `agent.json`의 `update_channel` |
| 로그인할 때 실행 | 사용자 LaunchAgent(`~/Library/LaunchAgents/com.konnacoffe.sumunjang.plist`). 관리자 승인 없이 정한다 |

- 서비스가 아직 없으면 `service.sh`는 번들 안 `mesh-agent`로 설정만 쓴다. 이어서 앱이 서비스를 설치할 때(2.2.1) 이 설정을 그대로 쓴다.
- 일괄 배포(MDM 등)는 `.pkg`를 설치하기 전에 `/Library/Application Support/Sumunjang/agent.json`을 두면 된다(postinstall은 있는 파일을 덮지 않는다). 그러면 앱은 묻지 않는다.

**서명 없는 빌드의 한계(키체인)**: System 키체인 항목은 그것을 만든 실행 파일만 믿는다. ad-hoc 서명은 실행 파일 해시가 곧 신원이라,
agent를 다시 빌드해 바꾸면 새 agent가 기기 토큰을 읽지 못한다(`Keychain: User interaction is not allowed`).
agent는 이 경우 상태의 `last_error`에 이유를 남기고 `logged_out`이 된다. 다시 로그인하면 옛 항목을 지우고 새로 쓴다.
Developer ID로 서명하면 신원이 서명 요구 조건(팀 ID·식별자)이라 판을 바꿔도 이어서 읽는다.

### 2.3 제거

```bash
sudo /Library/Sumunjang/uninstall.sh            # 앱·데몬 제거. 설정·로그·키체인 항목은 남김
sudo /Library/Sumunjang/uninstall.sh --purge    # 설정, 상태, 로그, System 키체인의 기기 키까지
```

데몬이 정리하지 못하고 끝났을 때를 대비해 `/etc/resolver/*` 중 첫 줄이 `# sumunjang`인 파일과 pf anchor `com.apple/250.Sumunjang`도 지운다. 사용자별 앱 데이터는 지우지 않는다.

### 2.4 내용 검사 (설치하지 않고)

```bash
PKG=target/installer/macos/sumunjang-0.2.0-macos-arm64-unsigned.pkg
pkgutil --check-signature "$PKG"                       # 서명 없음이면 "no signature"
pkgutil --expand "$PKG" /tmp/sumunjang-pkg                  # Distribution, 구성 요소별 Bom/PackageInfo/Scripts
pkgutil --payload-files /tmp/sumunjang-pkg/mesh-agent.pkg  # 설치될 파일 목록
lsbom /tmp/sumunjang-pkg/mesh-agent.pkg/Bom                # 소유자·권한
installer -pkginfo -pkg "$PKG"; installer -dominfo -pkg "$PKG"
```

`lsbom`에 `._*` 항목이 보이면 빌드 기기의 파일에 지울 수 없는 확장 속성(`com.apple.provenance`)이 붙은 것이다. 페이로드를 풀면(`gunzip -c Payload | cpio -id`) 확장 속성으로 합쳐지고 `._` 파일은 생기지 않는다(설치도 같음).

설치 시험은 **시험용 기기나 VM에서만** `sudo installer -pkg "$PKG" -target /`로 한다.

### 2.5 서명과 공증 (인증서가 생기면)

준비(한 번)
1. Apple Developer Program(조직) 가입. 팀 ID 확인.
2. 인증서 두 개를 만든다: **Developer ID Application**(앱·데몬 `codesign`), **Developer ID Installer**(`.pkg` `productsign`). 개인 키는 빌드 기기의 키체인에만 둔다.
3. 공증 자격 증명을 키체인에 저장한다(App Store Connect API 키 권장, 또는 Apple ID + 앱 암호).
   ```bash
   xcrun notarytool store-credentials sumunjang-notary --key AuthKey_XXXX.p8 --key-id <키 ID> --issuer <issuer ID>
   ```
4. CI라면 임시 키체인을 만들어 인증서(.p12)를 비밀 값에서 가져오고, 끝나면 지운다([ci.md](ci.md)).

빌드
```bash
SUMUNJANG_MAC_APP_IDENTITY="Developer ID Application: <회사> (<팀ID>)" \
SUMUNJANG_MAC_INSTALLER_IDENTITY="Developer ID Installer: <회사> (<팀ID>)" \
SUMUNJANG_NOTARY_PROFILE=sumunjang-notary \
installer/macos/build-pkg.sh
```

스크립트가 하는 일
- `codesign --force --timestamp --options runtime`(hardened runtime)으로 `mesh-agent`(식별자 `com.konnacoffe.sumunjang.agent`)와 앱 번들을 서명한다. `--deep`으로 서명하지 않고, 번들 안 `Frameworks`가 있으면 먼저 서명한다. 앱에 entitlements가 필요해지면 `SUMUNJANG_MAC_ENTITLEMENTS`.
- `productsign --timestamp`로 `.pkg`를 서명하고 `pkgutil --check-signature`로 확인한다.
- `notarytool submit --wait` → `stapler staple` → `spctl --assess --type install`.
- 다른 키체인을 쓰면 `SUMUNJANG_MAC_KEYCHAIN`.

인증서가 생긴 뒤 확인할 것
- hardened runtime에서 앱(WebView, 키체인 접근)과 데몬(utun, pf, System 키체인)이 정상 동작하는지. 막히면 필요한 entitlement만 더한다.
- Tauri 자체 서명(`bundle.macOS.signingIdentity`)은 쓰지 않는다. 서명은 이 스크립트 한 곳에서 한다.

## 3. Windows 설치 파일

### 3.1 Inno Setup을 고른 이유

| | Inno Setup | WiX(MSI) |
|---|---|---|
| 서비스는 기계 전체, 앱은 사용자 영역(설계 4.7) | 한 설치 파일에서 가능 | MSI 패키지 하나는 per-machine 또는 per-user 한 범위만 가진다. 두 MSI + 묶음(Burn)이 필요 |
| 서비스 등록 | `mesh-agent.exe install`(이미 있는 코드)을 그대로 부른다 | `ServiceInstall` 표로 다시 정의해야 한다(두 곳에서 관리) |
| 서명 | `SignTool` 지시어 하나로 설치 파일·제거 프로그램까지 | 각 MSI·번들·엔진을 따로 서명 |
| 자체 업데이트 | 설치 파일 하나를 `/VERYSILENT`로 실행 | `msiexec` + 번들 |
| 단점 | 그룹 정책(GPO) MSI 배포를 못 한다 | — |

사내 배포가 GPO/Intune MSI를 요구하게 되면 WiX로 per-machine MSI(서비스 + 앱 모두 Program Files)를 따로 만드는 것을 검토한다.

### 3.2 만들기 (Windows x64에서)

macOS에서는 만들 수 없다(Inno Setup은 Windows 프로그램이고, `sumunjang-app`은 WebView2·MSVC 빌드가 필요하다). Windows 11 Pro(x64)에서 Rust stable, VS Build Tools 2022(MSVC 14.44), Inno Setup 6.7, Node 24, wintun 0.14.1로 서명 없는 설치 파일을 만들어 확인했다. 수동 실행 워크플로 `windows-setup`도 같은 일을 한다([ci.md](ci.md)).

준비
1. Rust stable + `x86_64-pc-windows-msvc`(Visual Studio Build Tools의 C++ 도구)
2. Node.js LTS, `cd web && npm ci`
3. Inno Setup **6.3 이상**(한국어 메시지 `Korean.isl` 포함)
4. 서명된 `wintun.dll`(amd64, <https://www.wintun.net/>). 스크립트가 서명이 `Valid`인지 확인한다.
5. (선택) WebView2 부트스트래퍼 `MicrosoftEdgeWebview2Setup.exe`. 넣으면 런타임이 없는 기기에서 조용히 설치한다. 없으면 안내만 한다.

```powershell
.\installer\windows\build-setup.ps1 -WintunDll C:\wintun\bin\amd64\wintun.dll
.\installer\windows\build-setup.ps1 -WintunDll .\wintun.dll -ServerUrl https://mesh.example.com -WebView2Bootstrapper .\MicrosoftEdgeWebview2Setup.exe
```

Inno Setup을 Program Files 밖에 설치했으면 `$env:SUMUNJANG_ISCC`에 `ISCC.exe` 경로를 준다.

결과: `target\installer\windows\sumunjang-<버전>-windows-x64-setup.exe`

### 3.3 내용과 동작

| 항목 | 위치·동작 |
|---|---|
| 서비스 | `C:\Program Files\Sumunjang\mesh-agent.exe` + `wintun.dll`. `mesh-agent.exe install`로 SCM 서비스 `Sumunjang`(LocalSystem, 자동 시작) 등록, `sc failure`로 비정상 종료 때 다시 시작, `sc start` |
| 앱 | `%LOCALAPPDATA%\Programs\Sumunjang\sumunjang-app.exe`, 시작 메뉴, (선택) 로그인 때 실행 |
| Sumunjang Remote 호스트(선택 작업 `remotehost`, 기본 켬) | `C:\Program Files\Sumunjang\term-cli.exe`(원격접속 core의 CLI, 화면 없음). `term-cli.exe service install --owner <설치한 사용자>`로 SCM 서비스 `SumunjangTermSshd`(LocalSystem)를 등록하고 방화벽에 그 포트(기본 TCP 22, 포트 페이지에서 정함)를 연다. Windows OpenSSH 서버를 따로 켜 두었으면 다른 포트를 고르거나 끈다. 다시 설치(업데이트·포트 변경)할 때 `--password-file` 없이 등록하면 앞서 정한 Sumunjang Remote 전용 비밀번호를 그대로 둔다(Windows 계정에 비밀번호가 없는 PC는 전용 비밀번호로만 들어갈 수 있다). 로그인은 주인 계정의 Windows 비밀번호(또는 전용 비밀번호)로만 된다. 같은 이름의 서비스가 이미 등록돼 있으면 이 exe로 바꾼다. 제거 때 `service uninstall`. 작업은 처음 설치할 때만 묻는다. 그 뒤로는 앱 설정 화면의 "원격 접속 허용"이 agent IPC `remote_host`(관리자만)로 `service install`/`service uninstall`을 실행해 켜고 끄고, 포트·접속 계정·전용 비밀번호를 바꾼다. 업데이트는 서비스가 이미 등록돼 있을 때만 다시 등록하므로 앱에서 끈 것을 되살리지 않는다. 끄면 레지스트리 설정도 지우므로 전용 비밀번호를 정해 두었다면 다시 켤 때 새로 정해야 한다 |
| 설정 | `%ProgramData%\Sumunjang`. 상속을 끊고 SYSTEM·Administrators 전체, Users 읽기만(일반 사용자가 `agent.json`의 서버 주소를 바꾸지 못하게) |
| 사내 배포판 | `-ServerUrl`이면 `agent.json`이 없을 때만 깐다. 서버 설정 페이지는 나오지 않는다 |
| 서버 설정 페이지 | 공개 배포판에서 `agent.json`이 없으면 작업 선택 다음에 서버 주소와 업데이트 채널(`stable`·`beta`, 직접 입력 가능)을 묻는다. `https://`·`http://` 주소를 받고(스킴을 빼면 https), 영문·숫자와 `. - : / _ ~`만 받는다. http는 평문이라 사내망 전용이다([client-agent.md](client-agent.md) 2장). `[Run]`에서 서비스를 시작하기 전에 `mesh-agent.exe configure`로 쓴다. 비워 두면 앱을 처음 켤 때 묻는다(UAC 승인) |
| 원격 접속 포트 페이지 | 처음 설치에서 `remotehost` 작업을 고르면 포트를 묻는다(기본 22, Windows OpenSSH 서버와 겹치면 2222 등). 업데이트는 레지스트리(`HKLM\SOFTWARE\SumunjangTerm\Service`의 `Port`)에 있는 앞서 정한 포트와 계정(`Owner`)으로 다시 등록한다(앱에서 바꾼 값을 되돌리지 않는다) |
| 조용한 설치 인자 | `/SERVER=https://…`, `/CHANNEL=stable`, `/REMOTEPORT=22`. 페이지 대신 쓰고, 잘못된 값이면 설치를 멈춘다. `/SERVER=`는 있는 `agent.json`의 주소도 바꾼다. 예: `sumunjang-…-setup.exe /VERYSILENT /SERVER=https://mesh.example.com /TASKS="autostart,remotehost" /REMOTEPORT=2222` |
| 업데이트 설치 | 파일을 덮기 전에 `net stop Sumunjang`·`net stop SumunjangTermSshd`, 앱 종료. 서비스가 이미 있으면 새 폴더의 exe를 가리키게 고치고 다시 시작한다. 설치 폴더는 늘 `C:\Program Files\Sumunjang`이다(`UsePreviousAppDir=no`). AppId가 같은 KonnaMesh의 `C:\Program Files\Konna`에 깔렸던 PC는 새 폴더로 옮기고 옛 폴더의 Sumunjang 파일을 지운다 |
| 제거 | 앱 종료 → `net stop`(종료 때 경로·NRPT 정리) → `mesh-agent.exe uninstall` → 파일 삭제. 마지막에 `%ProgramData%\Sumunjang`(설정·기기 키)를 지울지 묻는다(기본 아니오, 조용한 제거면 남김) |

알려진 한계
- 설치는 관리자 권한이 필요하다. 표준 사용자가 **다른 관리자 계정**으로 권한을 올리면(over-the-shoulder) 앱은 그 관리자 계정의 사용자 영역에 깔린다. 지금은 문서로만 안내한다. 사내 배포가 이런 방식이면 앱도 Program Files에 두는 것을 다시 정한다.
- 앱 데이터(`%LOCALAPPDATA%\com.konnacoffe.sumunjang`, WebView2 데이터)는 제거하지 않는다.

### 3.4 Authenticode 서명 (인증서가 생기면)

1. 코드 서명 인증서를 산다. 2023년 6월부터 OV·EV 모두 개인 키가 하드웨어(토큰, HSM, 클라우드 HSM)에 있어야 한다. SmartScreen 평판은 EV가 빠르다.
2. 인증서를 빌드 기기 인증서 저장소(또는 토큰)에 두고 지문(SHA-1 thumbprint)을 확인한다.
3. 빌드:
   ```powershell
   $env:SUMUNJANG_WIN_SIGN_CERT_SHA1 = '<지문>'
   # 선택: $env:SUMUNJANG_WIN_TIMESTAMP_URL = 'http://timestamp.digicert.com'; $env:SUMUNJANG_SIGNTOOL = '<signtool.exe 경로>'
   .\installer\windows\build-setup.ps1 -WintunDll .\wintun.dll
   ```
   `mesh-agent.exe`, `sumunjang-app.exe`를 먼저 서명하고, 설치 파일과 제거 프로그램은 ISCC가 `SignTool=sumunjangsign`으로 서명한다(`/fd sha256 /tr <타임스탬프> /td sha256`). `wintun.dll`은 WireGuard LLC 서명을 그대로 둔다.
4. 확인: `Get-AuthenticodeSignature <파일>`이 `Valid`, `signtool verify /pa /v <파일>`.

클라우드 서명(Azure Trusted Signing 등)을 쓰면 `SUMUNJANG_SIGNTOOL`과 서명 인자만 바꾸면 되도록 서명 명령을 한 곳(`$signArgs`)에 모았다.

## 4. 자체 업데이트 (설계 4.7)

### 4.1 형식과 API

`GET /api/v1/updates/{os}/{channel}` (`os`: `macos` | `windows` | `linux`, `channel`: 소문자·숫자·하이픈 1~32자)

```json
{
  "format": 1,
  "payload": "<base64(UpdateManifest JSON)>",
  "signatures": [{ "key_id": "<공개키 앞 8바이트 hex>", "sig": "<base64(Ed25519 서명)>" }]
}
```

`UpdateManifest`(서명 안쪽): `product`(`sumunjang`), `os`, `channel`, `version`, `published_at`, `expires_at`(0이면 기한 없음), `min_version`(선택), `artifacts[]`(`kind`, `url`, `size`, `sha256`), `notes`. 정의는 `mesh_proto::update`.

- 서명 대상은 `b"sumunjang-update-v1\0"` + payload 바이트. JSON을 다시 직렬화하지 않고 받은 바이트 그대로 확인한다.
- `term-remote/src/update.rs`의 Ed25519 방식(서명 대상에 영역 구분 문자열, `verify_strict`, 버전 숫자 비교, 크기·SHA-256 확인)을 따랐다. 바뀐 점: 프로그램 하나가 아니라 **업데이트 정보**를 서명해 OS·채널·기한·설치 파일 주소를 함께 묶고, 키 교체를 위해 서명을 여럿 받는다. 키는 `term-remote` 업데이트 키와 따로 쓴다.
- 서버는 `<data_dir>/updates/<os>/<channel>.json`을 **그대로** 준다. 서명 키는 서버에 없다. 형식이 틀린 파일은 500으로 막는다(운영자가 잘못 둔 파일을 퍼뜨리지 않게). 공개 리스너에 걸고 인증하지 않는다(내용은 서명이 지킨다).

### 4.2 클라이언트 확인 흐름 (`mesh-update`)

1. `fetch`: 업데이트 정보를 받는다(404면 업데이트 없음).
2. `verify`: 내장 릴리스 공개키 중 하나로 서명이 맞는지 → 제품·OS·채널이 기대와 같은지 → 기한 → 버전·설치 파일 항목 형식. 서명이 맞기 전에는 payload를 해석하지 않는다.
3. `is_newer`: 실행 중인 버전보다 높을 때만 진행(되돌리기 방지).
4. `download`: 서명된 크기를 넘으면 멈추고, 끝나면 크기·SHA-256 확인. 틀리면 파일을 지운다.
5. 설치: `mesh-agent`가 중앙 배포 신호를 받았을 때만 한다(4.4).

**기본 거부**: 내장 공개키가 없으면 모든 업데이트 정보를 거절한다. 저장소 기본 빌드는 키가 없다. 릴리스 빌드는 `SUMUNJANG_UPDATE_PUBKEYS=<hex>[,<hex>]` 환경 변수를 주고 빌드해 키를 넣는다(`option_env!`).

### 4.3 키 관리

```bash
cargo run -p mesh-update --bin mesh-update-sign -- keygen /secure/mesh-update.key   # 공개키 hex 출력
SUMUNJANG_UPDATE_SIGNING_KEY_FILE=/secure/mesh-update.key \
  cargo run -p mesh-update --bin mesh-update-sign -- manifest --os macos --channel stable --version 0.2.0 \
  --artifact sumunjang-0.2.0-macos-arm64.pkg --kind pkg --url https://<배포 주소>/sumunjang-0.2.0-macos-arm64.pkg \
  -o stable.json
cargo run -p mesh-update --bin mesh-update-sign -- verify stable.json --pubkeys <hex> --os macos --channel stable
```

- 비밀키는 저장소 밖(오프라인 보관 또는 CI 비밀 값 `SUMUNJANG_UPDATE_SIGNING_KEY`)에 둔다. 시험은 시험 안에서 만든 임시 키만 쓴다.
- 키 교체: 새 공개키를 더한 클라이언트를 먼저 배포하고(`SUMUNJANG_UPDATE_PUBKEYS=<옛>,<새>`), 그동안 업데이트 정보에 두 키로 함께 서명한다(`SUMUNJANG_UPDATE_SIGNING_KEY_FILE=<옛>:<새>`). 모두 넘어간 뒤 옛 키를 뺀다.
- 기본 기한은 90일(`--expires-days`). 발행을 멈추면 기한이 지난 뒤 클라이언트는 업데이트를 확인하지 못한다는 것을 안다.
- 빌드 스크립트(`build-pkg.sh`, `build-setup.ps1`)는 서명 키와 `SUMUNJANG_UPDATE_URL_BASE`가 있으면 `<설치 파일>.update.json`을 함께 만든다. 서버에는 `updates/<os>/<channel>.json`으로 올린다.

### 4.4 중앙 배포

관리 콘솔(기기 → 업데이트 배포)에서 배포를 시작하면 그 OS·채널의 기기가 스스로 올라간다. 코드: 서버 `mesh-control/src/rollout.rs`, 클라이언트 `mesh-agent/src/updater.rs`·`user_app.rs`.

**운영 순서**

1. 릴리스 공개키를 넣어 빌드한 설치 파일(4.2)을 기기마다 **한 번은 직접** 설치한다. 그 전 판은 신호를 모르고, 키가 없는 판은 모든 업데이트를 거절한다. 원격 호스트가 켜진 Windows PC에는 원격으로 깔 수 있다(4.5).
2. 새 버전을 빌드해 서명하고, 설치 파일을 `--url`에 적은 주소에, `<설치 파일>.update.json`을 서버의 `<data_dir>/updates/<os>/<channel>.json`에 둔다.
3. 콘솔에서 업데이트, 대상(모든 기기 또는 고른 기기), 나눠서 시작(바로~하루)을 고르고 시작한다. 고른 기기 몇 대로 먼저 시험하고 전체로 넓힌다.

**신호**

- 배포(`UpdateOrder`: 번호, 버전, 분산 시간)는 맵(`NetMap.update`)에 실려 long-poll로 바로 간다. 메시를 끊어 둔 기기는 30분마다 하는 상태 보고(`POST /api/v1/mesh/update`)의 응답으로 받는다.
- 한 OS·채널에서 진행 중인 배포는 하나다. 새로 시작하면 앞의 것은 끝난다. 멈추면 아직 설치를 시작하지 않은 기기는 올리지 않고, 이미 올라간 기기는 되돌리지 않는다.
- **신호는 믿을 근거가 아니다.** 기기는 4.2의 확인을 모두 거치고, 서명된 버전이 신호의 버전과 같을 때만 설치한다. 서버가 뚫려도 릴리스 키로 서명하지 않은 것은 설치되지 않는다. 다만 이미 서명된 더 높은 버전을 올리게 하거나 업데이트를 막을 수는 있다.
- 기기에서 `agent.json`의 `auto_update`를 `false`로 두면 설치하지 않고 콘솔에 "기기에서 꺼짐"으로 보인다.

**설치 실행**

- 설치 파일은 agent 실행 파일 옆 `update/`(관리자만 쓸 수 있는 설치 폴더)에 받고, 실행 직전에 배포가 아직 유효한지와 크기·SHA-256을 다시 확인한다.
- macOS: `installer -pkg … -target /`를 한 번만 도는 launchd 작업(`com.konnacoffe.sumunjang.updater`)으로 띄운다. agent의 자식이면 pkg가 데몬을 내릴 때 함께 죽는다. 설치가 실패하면 이 작업이 예전 데몬을 다시 올린다.
- Windows: `<setup>.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SERVICEUPDATE`. SYSTEM으로 돌기 때문에 Program Files와 서비스만 바꾸고 사용자 영역·HKCU·원격 호스트의 주인은 건드리지 않는다. 설치가 실패해도 멈춘 서비스를 다시 띄운다.
- Windows 앱: 설치 파일이 새 앱의 사본을 `Program Files\Sumunjang\app`에 둔다. 서비스가 로그인한 사용자의 토큰으로 `mesh-agent apply-user-app`을 띄워 **사용자 권한으로** `%LOCALAPPDATA%\Programs\Sumunjang`에 복사한다. 켜져 있던 앱은 그대로 두고 다음에 켤 때 새 판이 뜬다.
- 설치하는 동안 VPN과 원격 접속이 잠깐 끊긴다.
- 받기 실패는 다섯 번까지 다시 해 보고, 서명·버전 문제나 설치 뒤에도 버전이 그대로인 경우는 바로 실패로 끝낸다. 실패한 기기는 같은 배포를 다시 시도하지 않는다. 새 배포를 시작하면 다시 시도한다. 설치 기록은 `<state_dir>/update.log`.
- Linux(출구 노드)는 설치 파일이 없어 지원하지 않는다. 신호를 받으면 실패로 보고한다.

### 4.5 구형 Windows 기기 전환 (`term-cli push-setup`)

중앙 배포를 모르는 구형 기기에 관리자 PC(macOS·Windows·Linux)에서 새 설치 파일을 올려 깐다. 대상 PC의 Sumunjang Remote 호스트에 내장 SSH·SFTP 모듈(`term-proto-ssh`, `term-proto-sftp`)로 접속하므로 어느 쪽에도 OpenSSH가 필요 없다. 코드: `crates/term/term-cli/src/push.rs`와 `push_*.ps1`.

```sh
cd crates/term && cargo build --release -p term-cli
target/release/term-cli push-setup sumunjang-0.3.0-windows-x64-setup.exe kim@10.0.0.5   # 한 대로 먼저 시험
target/release/term-cli push-setup --check kim@10.0.0.5                                 # 몇 분 뒤 버전 확인
target/release/term-cli push-setup --hosts pcs.txt sumunjang-0.3.0-windows-x64-setup.exe  # 한 줄에 사용자@호스트[:포트]
```

- 조건: 원격 호스트가 켜져 있고, 그 주인 계정이 관리자이며 Windows에 로그인돼 있어야 한다(잠금은 괜찮다). 꺼진 PC, 원격 호스트가 없는 PC, macOS는 직접 설치한다.
- 설치 파일은 0.2.0보다 높은 버전이고 **릴리스 공개키가 들어 있어야** 한다. 키가 없는 판을 깔면 그 뒤의 중앙 배포가 모두 거절되는데, 이 명령은 키가 들었는지 알지 못한다.
- 비밀번호는 PC마다 묻고 저장하지 않는다. 틀려도 다시 시도하지 않는다(쌓이면 대상 PC가 이 주소를 막는다).
- 처음 보는 PC의 호스트 키는 묻지 않고 `known_hosts`에 적고, 바뀐 키는 거절한다(원격접속 앱과 같은 규칙). 비밀번호를 보내므로 메시나 믿는 망에서만 쓴다.
- 동작: 주인의 홈에 올린 뒤 관리자만 쓸 수 있는 `Program Files\Sumunjang\update`로 옮겨 SHA-256을 확인하고, SYSTEM 예약 작업 `SumunjangPushSetup`으로 `/SERVICEUPDATE` 설치를 띄운다(4.4와 같은 방식). 설치가 원격 호스트를 멈춰 SSH가 끊겨도 이어진다. 작업은 하루 뒤 스스로 지워진다.
- "설치를 시작했습니다"는 끝났다는 뜻이 아니다. `--check`나 콘솔에서 버전을 확인한다. 설치 기록은 `%ProgramData%\Sumunjang\update.log`.

### 4.6 남은 일

- `push-setup`의 Windows 쪽(예약 작업 등록과 실제 설치) 확인. 접속·업로드·답 처리만 macOS의 루프백 서버와 가짜 `powershell.exe`로 시험했다.
- 실제 기기 확인: macOS·Windows에서 설치 파일로 끝까지 올려 보기, `/SERVICEUPDATE`를 넣은 설치 스크립트의 Windows 빌드. 지금까지의 시험은 설치기만 가짜로 바꾼 것이다.
- 실제 릴리스 키 발급과 보관 장소 결정(없으면 어떤 기기도 올라가지 않는다).
- 콘솔에서 업데이트 정보 올리기, 앱 화면의 "업데이트됨, 다시 시작" 알림.

## 5. 인증서가 생기면 할 일 (체크리스트)

- [ ] Apple: Developer ID Application·Installer 인증서 발급, 빌드 기기·CI 키체인에 넣기
- [ ] Apple: `notarytool store-credentials`로 공증 프로필 저장
- [ ] `SUMUNJANG_MAC_*`, `SUMUNJANG_NOTARY_PROFILE`로 `build-pkg.sh` 실행 → `spctl --assess --type install` 통과 확인
- [ ] hardened runtime에서 앱·데몬 동작 확인, 필요한 entitlement만 추가
- [ ] Windows: 하드웨어 키 코드 서명 인증서 발급, `SUMUNJANG_WIN_SIGN_CERT_SHA1`로 `build-setup.ps1` 실행 → `Get-AuthenticodeSignature` `Valid`
- [ ] 업데이트 릴리스 키 생성(`keygen`), 공개키를 릴리스 빌드의 `SUMUNJANG_UPDATE_PUBKEYS`에, 비밀키를 오프라인·CI 비밀에
- [ ] CI([ci.md](ci.md))에 서명 단계 연결: 비밀 값 → 임시 키체인/인증서 저장소 → 위 환경 변수
- [ ] [design.md](design.md) 9장 "코드 서명" 갱신
