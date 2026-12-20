# CI (GitHub Actions)

워크플로는 `.github/workflows/`에 있다. 시험용 `rust`·`term`·`web` 셋과, 빌드 산출물을 만드는 수동 워크플로 `server-linux`·`server-macos`·`server-windows`·`windows-setup`이다. 시크릿은 쓰지 않고, 서명·릴리스는 넣지 않는다([installer.md](installer.md)).

## 1. 워크플로와 잡

| 워크플로 | 잡 | 러너 | 하는 일 | 예상 시간(캐시 없음 / 있음) |
|---|---|---|---|---|
| `rust` | `test·clippy (linux)` | `ubuntu-24.04` | `cargo test --workspace --exclude mesh-tray-agent`, clippy 경고 수 확인 | 15~20분 / 5~8분 |
| `rust` | `test·clippy (macos)` | `macos-15`(arm64) | 위와 같음 | 12~18분 / 5~8분 |
| `rust` | `test (windows, …)` | `windows-2025` | 클라이언트·공용 crate 시험(`mesh-tray-agent` 포함) | 20~25분 / 8~12분 |
| `rust` | `build (linux arm64, …)` | `ubuntu-24.04-arm` | `cargo build -p sumunjang-server -p mesh-agent`(디버그) | 12~15분 / 4~6분 |
| `term` | `test·clippy (linux)` | `ubuntu-24.04` | `crates/term`에서 `cargo test --workspace`, clippy 경고 수 확인 | 5~8분 / 2~4분 |
| `web` | `build·check·vitest` | `ubuntu-24.04` | `npm ci && npm run build && npm run check && npx vitest run` | 2~4분 |
| `server-linux`(수동) | `build (linux x86_64, …)` | `ubuntu-24.04` | `deploy/linux/Dockerfile.build`로 배포용 `sumunjang-server`(콘솔 내장, 릴리스)를 만들고, `deploy/linux/install.sh`로 러너에 실제 설치·업데이트·제거해 본 뒤 설치 묶음을 아티팩트 `sumunjang-server-linux-x86_64`로 올린다. 이어 Docker 실행 이미지(`--target runtime`)를 만들어 환경 변수로 관리자를 만들고 다시 시작하는 시험을 한 뒤 `sumunjang-server-docker-image`(docker save)로 올리고, 입력 `push_image`가 켜져 있으면 GHCR에 올린다(`packages: write`). docker가 없는 개발 PC에서 쓴다 | 15~25분 |
| `server-macos`(수동) | `build (macos universal, …)` | `macos-15` | arm64·x86_64 릴리스를 `lipo`로 합치고, `deploy/macos/install.sh`로 launchd 데몬 설치·제거를 시험한 뒤 아티팩트 `sumunjang-server-macos-universal`로 올린다(분 10배) | — |
| `server-windows`(수동) | `build (windows x64, …)` | `windows-2025` | 릴리스(MSVC)를 만들고, Windows PowerShell 5.1로 `deploy/windows/install.ps1`을 돌려 서비스 등록·시작·재시작·제거를 시험한 뒤 아티팩트 `sumunjang-server-windows-x64`로 올린다 | — |
| `windows-setup`(수동) | `build (windows x64 setup)` | `windows-2025` | `installer/windows/build-setup.ps1`로 서명 없는 Windows 설치 파일을 만들어 아티팩트로 올린다. 입력 `server_url`을 주면 그 주소를 넣은 사내 배포판, 비우면 설치 마법사에서 주소를 묻는 공개 배포판([installer.md](installer.md) 3.3) | — |

시간은 저장소 크기와 의존성으로 어림한 값이다. 실제 값은 원격에서 처음 돌린 뒤 이 표를 고친다.

### Windows 범위
- 서버 crate(`mesh-*`, `sumunjang-server`)의 운영 대상은 Linux다([design.md](design.md) 1장). macOS·Windows에도 서비스로 설치할 수 있지만([server-install.md](server-install.md)) 그 OS에서는 `server-macos`·`server-windows`의 빌드와 설치 시험만 하고 `cargo test`는 돌리지 않는다. Windows에서는 `mesh-proto`, `mesh-common`, `mesh-store`, `platform`, `engine-mesh`, `mesh-vault`, `mesh-agent`, `mesh-tray-agent`, `sumunjang-app`만 `cargo test`한다. `mesh-tray-agent`는 Windows에서만 빌드되는 Win32 앱이라 여기서만 검사된다.
- clippy는 Windows에서 돌리지 않는다(분 배수 2배, 기준선을 OS마다 따로 둬야 함).

### Linux arm64 판단
- 게이트웨이 호스트가 arm64일 수 있어 서버와 agent가 arm64에서 빌드되는지만 본다. 시험은 x86_64 Linux 잡이 맡는다(코드가 같고, 아키텍처 차이로 깨지는 곳은 주로 C 의존성(`ring`, `aws-lc-sys`, `rusqlite` bundled, `zstd-sys`, `odpic-sys`)의 빌드다).
- `cross`나 `cargo zigbuild`로 x86_64에서 교차 빌드하지 않고 GitHub의 arm64 러너(`ubuntu-24.04-arm`)에서 바로 빌드한다. 교차 컴파일러·sysroot를 맞출 필요가 없고, 위 C 의존성이 그 기계의 기본 `cc`로 빌드되기 때문이다.
- 지금은 다른 워크플로와 같이 수동 실행(`workflow_dispatch`)에서만 돈다.
- private 저장소에서 `ubuntu-24.04-arm`을 못 쓰는 요금제라면 잡이 대기열에 머문다. 그때는 이 잡을 x86_64 러너에서 `cargo zigbuild --target aarch64-unknown-linux-gnu`로 바꾼다(`pip install ziglang cargo-zigbuild` 또는 `cargo install cargo-zigbuild`).
- 릴리스 프로필(`lto`, `opt-level = "z"`) 빌드는 설치 파일을 만들 때 한다([installer.md](installer.md)).

## 2. 분(minute) 아끼기
- **트리거**: 개발 초기라 **수동 실행(`workflow_dispatch`)만** 둔다. push·PR로는 돌지 않는다. GitHub Actions 탭이나 `gh workflow run rust --ref develop`(`web`, `term`도 같다)으로 돌린다. 배포 묶음(`server-*`, `windows-setup`)은 `--ref main`으로 만든다. 브랜치 흐름은 [CONTRIBUTING.md](../CONTRIBUTING.md#브랜치)를 본다. 다시 자동으로 돌리려면 아래 경로 필터로 `push`/`pull_request`를 되살린다.
- **경로 필터**(자동 실행을 되살릴 때 쓸 값): `rust`는 `Cargo.toml`, `Cargo.lock`, `apps/**`, `crates/**`, `ci/**`. `term`은 `crates/term/**`, `ci/**`. `web`은 `web/**`. 문서(`docs/**`), `installer/**`, `deploy/**`만 바꾸면 아무것도 돌지 않는다. `sumunjang-app`이 원격접속 core를 path로 쓰므로 `crates/term/**` 변경은 `rust`도 돌린다.
- **동시 실행 취소**: 같은 PR(또는 같은 브랜치)에 새로 밀면 앞 실행을 취소한다(`concurrency`, `cancel-in-progress`).
- **캐시**: Rust는 `Swatinem/rust-cache`(`~/.cargo`와 `target`), npm은 `actions/setup-node`의 `cache: npm`. Rust 캐시는 기본 브랜치 `develop`에서만 저장하고 다른 브랜치와 PR은 읽기만 한다(저장소당 캐시 10GB 한도). 배포 묶음 워크플로(`server-windows`, `server-macos`, `windows-setup`)는 릴리스 빌드라 시험 캐시와 따로 두고(`prefix-key: v1-release`, 워크플로마다 `key`), 수동 실행이라 어느 브랜치에서든 저장한다. 첫 실행은 그대로 오래 걸리고, 두 번째부터는 의존성을 캐시에서 받아 수문장 crate만 다시 컴파일한다. GitHub 캐시는 같은 브랜치와 기본 브랜치(`develop`)의 것만 읽으므로, `develop`에서 한 번 돌려 두면 `main` 실행도 그 캐시를 쓴다. `server-linux`는 Docker 안에서 빌드해 이 캐시를 쓰지 않는다.
- **빌드 설정**: `CARGO_INCREMENTAL=0`, 디버그 정보 끔(`CARGO_PROFILE_{DEV,TEST}_DEBUG=0`).
- **분 배수**: private 저장소의 포함 분은 Linux 1배, Windows 2배, macOS 10배로 깎인다. 한 번 전부 돌면(캐시 있음) 대략 Linux 15분 + Windows 10분×2 + macOS 7분×10 ≈ 100분이 넘는다. 분이 모자라면 macOS 잡을 `release`로 가는 PR과 수동 실행에서만 돌리는 것(`if: github.base_ref == 'release' || github.event_name == 'workflow_dispatch'`)이 가장 효과가 크다.

## 3. clippy 경고 기준선
- 경고를 0으로 만들기 전까지는 "늘지 않게"만 막는다. `ci/clippy_gate.py`가 `cargo clippy --message-format=json` 출력을 읽어 경고를 세고 `ci/clippy-baseline.json`의 값과 비교한다.
  - 많으면 실패하고 경고 전체를 출력한다.
  - 적으면 통과하고 기준선을 낮추라는 알림(`::notice`)을 남긴다. 줄인 사람이 같은 커밋에서 값을 낮춘다.
- 세는 법: `compiler-message` 중 level이 `warning`이고 위치가 있는 것. lib와 test 대상에서 같은 경고가 두 번 나오므로 (lint, 파일, 줄, 칸, 글)로 중복을 없앤다. build.rs의 `cargo:warning`(예: 콘솔 dist 없음 안내)과 요약 줄은 세지 않는다.
- 현재 기준선은 `ci/clippy-baseline.json`에 있다(Rust 1.96.1, macOS에서 측정한 루트(`root`)와 원격접속 core(`term`) 값).
- **Linux 값은 아직 macOS 값을 그대로 적어 두었다.** macOS에서는 Linux 대상 빌드가 막혀(4장) 직접 잴 수 없었다. 첫 원격 실행에서 Linux 수가 다르면 그 값으로 고친다(경고는 거의 전부 `mesh-identity`처럼 OS 구분이 없는 코드에 있어 같을 가능성이 높다).
- 경고 수는 clippy 판에 따라 바뀌므로 워크플로의 `RUST_TOOLCHAIN`을 고정했다. 올릴 때는 로컬에서 같은 판으로 다시 재서 기준선도 함께 고친다.

```bash
cargo clippy --workspace --exclude mesh-tray-agent --all-targets --message-format=json | python3 ci/clippy_gate.py --key root --os macos
```

```bash
cd crates/term && cargo clippy --workspace --all-targets --message-format=json | python3 ../../ci/clippy_gate.py --baseline ../../ci/clippy-baseline.json --key term --os macos
```

## 4. macOS에서 Linux 대상 빌드
- `cargo check --target x86_64-unknown-linux-gnu`는 `ring` 등의 build.rs가 C를 Linux용으로 컴파일하려다 교차 컴파일러가 없어 실패한다. 같은 처지의 C 의존성이 더 있다: `aws-lc-sys`, `libsqlite3-sys`(bundled), `zstd-sys`, `libz-sys`, `odpic-sys`. `sumunjang-app`(Tauri)은 Linux에서 `webkit2gtk-4.1`, `gtk-3`, `dbus`를 pkg-config로 찾으므로 교차로는 사실상 빌드할 수 없다.
- 교차 도구(`zig`, `cargo-zigbuild`, `cross`, Linux용 gcc)나 컨테이너 런타임 없이는 방법이 없다.
- `podman`(또는 docker)이 동작하면 이미지를 받아 Linux 안에서 그대로 빌드·시험할 수 있다. CI Linux 잡과 가장 가깝다: `podman run --rm -v "$PWD":/src -w /src -e CARGO_TARGET_DIR=/src/target/linux docker.io/library/rust:1.96.1 bash -c 'apt-get update && apt-get install -y libwebkit2gtk-4.1-dev libdbus-1-dev libayatana-appindicator3-dev librsvg2-dev libxdo-dev && cargo test --workspace --exclude mesh-tray-agent'`(이미지 내려받기 필요).
- 서버·agent만이라면 `cargo zigbuild`가 가장 가볍다: `brew install zig && cargo install cargo-zigbuild` 후 `cargo zigbuild -p sumunjang-server -p mesh-agent --target x86_64-unknown-linux-gnu`(arm64는 `aarch64-unknown-linux-gnu`). 앱까지 포함한 Linux 전체 확인은 CI의 Linux 잡에 맡긴다.

## 5. 원격에서만 확인할 수 있는 것
- 워크플로가 GitHub에서 해석되는지(로컬에서는 YAML 문법만 확인할 수 있다. `actionlint`를 권한다).
- Linux에서 `cargo test`가 통과하는지와 Tauri용 apt 패키지 목록이 충분한지.
- Windows(MSVC)에서 고른 crate의 시험이 통과하는지. 로컬에서는 `x86_64-pc-windows-gnu`로 컴파일만 확인했다.
- `ubuntu-24.04-arm` 러너를 쓸 수 있는지와 arm64 빌드 결과.
- Linux clippy 경고 수(3장).
- 실제 실행 시간과 캐시 적중, 분 사용량.
