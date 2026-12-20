# 서버 설치 (Linux · macOS · Windows)

`sumunjang-server`(SSO·제어·중계·콘솔·HTTPS를 한 프로세스로)를 OS 서비스로 설치·업데이트·제거하는 방법이다.
설정 필드는 [server-config.md](server-config.md), 클라이언트 설치 파일은 [installer.md](installer.md), 빌드 워크플로는 [ci.md](ci.md)를 본다.

| OS | 설치 스크립트 | 서비스 | 산출물(워크플로 → 아티팩트) |
|---|---|---|---|
| Linux x86_64 (systemd) | `deploy/linux/install.sh` | `sumunjang-server.service` | `server-linux` → `sumunjang-server-linux-x86_64` |
| macOS 12+ (arm64·x86_64) | `deploy/macos/install.sh` | launchd 데몬 `com.konnacoffe.sumunjang.server` | `server-macos` → `sumunjang-server-macos-universal` |
| Windows 10/Server 2019+ x64 | `deploy/windows/install.ps1` | Windows 서비스 `SumunjangServer` | `server-windows` → `sumunjang-server-windows-x64` |
| Docker (Linux x86_64) | `deploy/docker/entrypoint.sh`, `compose.yaml` | 컨테이너 | `server-linux` → `sumunjang-server-docker-image`, 선택 시 `ghcr.io/konnacoffe/sumunjang-server` |

아티팩트는 **설치 묶음**이다. 바이너리(웹 콘솔 내장), `.sha256`, 설치 스크립트(Linux는 unit·백업 파일도)가 한 폴더에 있어 스크립트가 옆의 바이너리를 쓰고 해시를 확인한다.

## 1. 설치 (명령 한두 줄)

저장소가 private이라 묶음은 `gh`로 받는다(서버에서 받거나, 받은 폴더를 `scp`로 옮긴다). `<run-id>`는 `gh run list -w server-linux`로 본다.

### Linux

```bash
gh run download <run-id> -R KonnaCoffe/sumunjang -n sumunjang-server-linux-x86_64 -D sumunjang-server
```

```bash
cd sumunjang-server && sudo bash install.sh install --domain mesh.example.com --email ops@example.com
```

### macOS

```bash
gh run download <run-id> -R KonnaCoffe/sumunjang -n sumunjang-server-macos-universal -D sumunjang-server
```

```bash
cd sumunjang-server && sudo bash install.sh install --domain mesh.example.com --email ops@example.com
```

### Windows (관리자 PowerShell)

```powershell
gh run download <run-id> -R KonnaCoffe/sumunjang -n sumunjang-server-windows-x64 -D sumunjang-server
powershell -ExecutionPolicy Bypass -File .\sumunjang-server\install.ps1 install -Domain mesh.example.com -Email ops@example.com
```

### 설치가 하는 일 (세 OS 같음)

1. 바이너리를 확인한다(`.sha256`, `--version`). `--url`/`-Url`로 받을 수도 있다(https만, `--sha256`/`-Sha256`으로 확인).
2. 설정 파일이 **없을 때만** 만든다. 도메인·이메일·메시 대역을 인자로 안 주면 묻는다(메시 대역은 추천값을 보여 주고 Enter면 그대로 쓴다). 있으면 건드리지 않는다.
3. `--check-config`로 설정을 검사한다. 실패하면 서비스를 등록하지 않고 멈춘다.
4. 서비스를 등록한다(Linux systemd unit, macOS LaunchDaemon plist와 로그 순환 `newsyslog`, Windows 서비스·복구 동작·방화벽 규칙).
5. **관리자가 아직 없으면 관리자 아이디(기본 `admin`)와 비밀번호를 묻는다**(두 번, 화면에 안 보임). `sumunjang-server --init-admin <아이디>`의 표준 입력으로만 넘겨 파일·명령줄·환경에 남지 않는다. 이 계정은 SUPER_ADMIN이고, 운영자가 고른 비밀번호라 첫 로그인 때 다시 바꾸라고 하지 않는다. 비밀번호 정책(10자 이상, 영문 대/소문자·숫자·특수문자 중 2가지 이상, 아이디와 다름)에 어긋나면 다시 묻는다.
6. 서비스를 시작하고 실행 중인지 확인한다.

`curl … | sudo bash`처럼 파이프로 실행해도 질문은 키보드(`/dev/tty`)에서 받는다. 화면이 없으면(자동화) 관리자 입력을 건너뛰고, 서버가 첫 시작 때 무작위 비밀번호를 로그에 한 번 찍는다(첫 로그인 때 바꿔야 함). 자동화에서는 환경 변수 `SUMUNJANG_ADMIN_USER`(아이디, 기본 `admin`)와 `SUMUNJANG_ADMIN_PASSWORD`(비밀번호)를 주면 묻지 않고 만든다(셸 기록·CI 로그에 남지 않게 시크릿으로). `sudo`는 환경 변수를 지우므로 `sudo --preserve-env=SUMUNJANG_ADMIN_USER,SUMUNJANG_ADMIN_PASSWORD bash install.sh install …`로 넘긴다.

### 설치 인자

| Linux·macOS | Windows | 기본 | 뜻 |
|---|---|---|---|
| `--binary FILE` | `-Binary` | 스크립트 옆 바이너리 | 설치할 바이너리 |
| `--url URL` `--sha256 HEX` | `-Url` `-Sha256` | — | 바이너리 내려받기와 해시 확인 |
| `--domain` | `-Domain` | 묻는다 | `public_url`(`https://도메인`)과 인증서 이름 |
| `--public-url URL` | `-PublicUrl` | `https://<도메인>` | 사용자·클라이언트가 접속할 주소. IP·http로 둘 때 준다(도메인을 안 주면 이 주소의 호스트를 쓴다). 아래 "IP·http로 설치" |
| `--email` | `-Email` | 묻는다(acme) | ACME 연락처 |
| `--cert acme\|self-signed\|none` | `-Cert` | `acme` | `acme`: 443·80을 직접 열고 Let's Encrypt. `self-signed`: `--https-bind`에 자체 서명(앞단 프록시가 그 인증서를 신뢰할 때). `none`: 평문 `--listen`만(앞단 프록시 뒤) |
| `--https-bind IP:PORT` | `-HttpsBind` | `0.0.0.0:443` | self-signed 공개 리스너 |
| `--listen IP:PORT` | `-Listen` | `127.0.0.1:4000` | 평문 리스너(edge를 쓰면 루프백만) |
| `--stun IP:PORT\|none` | `-Stun` | `0.0.0.0:3478` | STUN(UDP) |
| `--mesh-pool CIDR\|random` | `-MeshPool` | 묻는다(화면이 없으면 `random`). 환경 변수 `SUMUNJANG_MESH_POOL` | 기기에 줄 메시 IPv4 대역(/10~/24). 서버 자신은 첫 주소(예: `100.87.0.1`)를 쓴다. 아래 "메시 대역" |
| `--acme-staging` | `-AcmeStaging` | — | Let's Encrypt 스테이징으로 먼저 확인([server-config.md](server-config.md)) |
| `--admin ID` | `-Admin` | `SUMUNJANG_ADMIN_USER` 또는 묻는다(`admin`) | 첫 관리자 아이디 |
| `--no-start` | `-NoStart` | — | 등록만 하고 시작하지 않는다 |

### IP·http로 설치 (사내망 전용)

도메인·인증서 없이 사내망 IP와 평문 http로 둘 수 있다.

```bash
sudo ./install.sh install --cert none --listen 0.0.0.0:4000 --public-url http://192.168.0.10:4000
```

Windows는 `-Cert none -Listen 0.0.0.0:4000 -PublicUrl http://192.168.0.10:4000`, Docker는 `-e SUMUNJANG_CERT=none -e SUMUNJANG_PUBLIC_URL=http://192.168.0.10:4000 -p 4000:4000`.

- 콘솔·SSO 로그인(브라우저)과 클라이언트 agent·앱·설치 파일 모두 `http://` 주소를 받는다(클라이언트에는 `http://192.168.0.10:4000`처럼 스킴까지 넣는다. 스킴을 빼면 https로 본다).
- **로그인 비밀번호, 세션 쿠키, 기기 토큰·키, 제어 메시지가 평문으로 오간다.** 같은 망의 누구나 엿보거나 바꿀 수 있으니 신뢰하는 사내망에서만 쓰고, 망 밖에서 쓰려면 도메인과 `acme`(또는 앞단 TLS 프록시)로 바꾼다. 기기 사이 메시 트래픽은 WireGuard로 따로 암호화되지만, 중계(`ws://`)와 제어 채널은 그렇지 않다.
- 세션 쿠키 `Secure` 속성(`integration_spec.session_cookie_secure`)은 기본 꺼짐이라 http에서 그대로 동작한다. 켜면 http에서는 로그인이 유지되지 않는다.
- 나중에 도메인으로 바꾸면 설정의 `public_url`을 고치고, 클라이언트 주소도 새로 넣어야 한다.

### 메시 대역

기기에 줄 IPv4 대역은 설치 때 정한다(IPv6은 묻지 않고 `fd7a:115c:a1e1::/48` + IPv4 주소로 자동으로 정한다).

- **`random`(추천)**: `100.65.0.0/16` ~ `100.127.0.0/16` 중 하나를 임의로 고른다. Tailscale의 특수 대역(`100.100.100.0/24` MagicDNS, `100.115.92.0/23` ChromeOS)이 든 `100.100`·`100.115`와, Headscale·sumunjang 기본값이 첫 주소부터 쓰는 `100.64`는 뺀다. 서버를 여러 대 둘 때도 서로 다른 대역이 나올 가능성이 높다(61가지).
- **직접 지정**: `--mesh-pool 100.87.0.0/16`처럼 네트워크 주소로 준다. 길이는 `/10`~`/24`(기기 수: /16이면 약 6만 5천, /24면 253). Tailscale 특수 대역과 겹치면 경고한다.
- Tailscale은 기기 주소를 `100.64.0.0/10` 전체에서 무작위로 주므로 그 안의 어떤 대역도 Tailscale 기기 주소와 **완전히** 안 겹친다고 보장할 수는 없다. 다만 sumunjang은 대역 전체가 아니라 상대 기기 주소(/32)만 경로로 잡으므로, 같은 기기에 두 메시가 있어도 실제로 부딪히는 것은 **정확히 같은 주소**가 나왔을 때뿐이다. 완전히 피해야 하면 `100.64.0.0/10` 밖(예: 사내 LAN과 겹치지 않는 `10.x.0.0/16`)을 직접 준다.
- 대역은 **첫 설치 때 정한다.** 기기에 주소를 나눠 준 뒤 바꾸면 모든 기기 주소가 바뀐다. 이미 설정이 있으면 `--mesh-pool`은 무시된다(설정의 `control.ipv4_pool`을 직접 고친다, [server-config.md](server-config.md)).

Caddy 같은 앞단 프록시 뒤에 둘 때(예: 운영 게이트웨이)는 `--cert self-signed --https-bind 127.0.0.1:8443` 또는 `--cert none --listen 127.0.0.1:4000`으로 설치하고 프록시가 그 주소로 보내게 한다. 이때 tailnet 전용 리스너(`edge.tailnet_bind`)는 만들지 않으니 필요하면 설정에 더한다.

## 2. 위치

| | Linux | macOS | Windows |
|---|---|---|---|
| 바이너리 | `/usr/local/bin/sumunjang-server` | `/Library/SumunjangServer/bin/sumunjang-server` | `C:\Program Files\SumunjangServer\sumunjang-server.exe` |
| 설치 스크립트 사본 | (묶음 폴더) | `/Library/SumunjangServer/install.sh` | `C:\Program Files\SumunjangServer\install.ps1` |
| 설정 | `/etc/sumunjang/mesh-server.json`(root:sumunjang 0640), 비밀 값 `/etc/sumunjang/sumunjang.env`(0600) | `/Library/SumunjangServer/etc/mesh-server.json`(root 0600) | `C:\ProgramData\SumunjangServer\mesh-server.json` |
| 데이터(`data_dir`) | `/var/lib/sumunjang`(sumunjang 0700) | `/Library/SumunjangServer/data`(root 0700) | `C:\ProgramData\SumunjangServer\data` |
| 로그 | journal(`journalctl -u sumunjang-server`) | `/Library/Logs/SumunjangServer/sumunjang-server.log`(10MB마다 순환, 5개) | `C:\ProgramData\SumunjangServer\logs\sumunjang-server.log`(`--log-file`, 순환 없음) |
| 실행 계정 | `sumunjang`(시스템 계정, `CAP_NET_BIND_SERVICE`) | root | LocalSystem |
| 백업 | `sumunjang-backup.timer`(켜야 돎) → `/var/backups/sumunjang` | — | — |

Windows의 `C:\ProgramData\SumunjangServer`는 상속을 끊고 SYSTEM·Administrators만 접근하게 한다. 로그 파일은 순환하지 않으니 커지면 서비스를 멈추고 지운다.

데이터 폴더 안: `mesh.db`(제어·기준정보), `identity/`(SSO DB·키), `edge/`(ACME 계정·인증서), `downloads/`(앱 설치 파일), `updates/`(업데이트 정보).

## 3. 시작·중지·상태

| | Linux | macOS | Windows |
|---|---|---|---|
| 상태 | `sudo bash install.sh status` 또는 `systemctl status sumunjang-server` | `sudo launchctl print system/com.konnacoffe.sumunjang.server` | `Get-Service SumunjangServer` |
| 중지 | `sudo systemctl stop sumunjang-server` | `sudo launchctl bootout system/com.konnacoffe.sumunjang.server` | `Stop-Service SumunjangServer` |
| 시작 | `sudo systemctl start sumunjang-server` | `sudo launchctl bootstrap system /Library/LaunchDaemons/com.konnacoffe.sumunjang.server.plist` | `Start-Service SumunjangServer` |
| 다시 시작 | `sudo systemctl restart sumunjang-server` | `sudo launchctl kickstart -k system/com.konnacoffe.sumunjang.server` | `Restart-Service SumunjangServer` |

세 OS 모두 부팅 때 자동으로 시작하고(Windows는 지연된 자동 시작), 비정상 종료하면 다시 띄운다(systemd `Restart=on-failure`, launchd `KeepAlive.SuccessfulExit=false`, Windows 복구 동작 5초·5초·30초). 중지 요청(SIGTERM, SCM Stop)을 받으면 연결을 정리하고 DB를 checkpoint한 뒤 끝낸다.

설정을 바꾼 뒤에는 검사하고 다시 시작한다: `sumunjang-server --config <설정> --check-config`.

## 4. 업데이트 (바이너리 교체)

새 묶음을 받아 `update`를 실행한다. 새 바이너리로 지금 설정을 먼저 검사하고, 통과하면 바꾸고 다시 시작한다. 설정·데이터·관리자는 그대로다. **옛 바이너리는 남기지 않는다**(디스크 절약). 되돌리려면 예전 묶음으로 다시 `update`한다.

```bash
cd sumunjang-server && sudo bash install.sh update
```

```powershell
.\sumunjang-server\install.ps1 update
```

`install`을 다시 실행해도 업데이트와 같다(설정이 있으면 두고, 관리자가 있으면 묻지 않는다). `--url`/`-Url`로 받아 바꿀 수도 있다.

## 5. 제거

```bash
sudo bash install.sh uninstall                     # Linux: 서비스·바이너리만. 데이터·설정·백업은 남긴다
sudo /Library/SumunjangServer/install.sh uninstall # macOS: 데몬·바이너리만. 데이터·설정·로그는 남긴다
```

```powershell
& "$env:ProgramFiles\SumunjangServer\install.ps1" uninstall   # Windows: 서비스·바이너리·방화벽 규칙. 데이터·설정·로그는 남긴다
```

`--purge`(Windows `-Purge`)를 붙이면 데이터·설정·로그(Linux는 백업과 `sumunjang` 계정도)까지 지운다. 되돌릴 수 없다.

## 6. 관리자 계정을 나중에 만들기

설치 때 건너뛰었으면(화면 없음) 서버를 멈추고 같은 계정으로 실행한다. 관리자가 이미 있으면 아무것도 바꾸지 않는다.

```bash
sudo systemctl stop sumunjang-server
sudo runuser -u sumunjang -- /usr/local/bin/sumunjang-server --config /etc/sumunjang/mesh-server.json --has-admin   # 0: 있음, 3: 없음
```

`--init-admin <아이디>`는 비밀번호를 표준 입력 첫 줄에서 읽는다. 관리자가 이미 있을 때 비밀번호를 잊었으면 콘솔의 다른 SUPER_ADMIN이 재설정한다.

## 7. 클라이언트 agent와 같은 기기에서

macOS·Windows에서 서버와 클라이언트를 한 기기에 둘 수 있다. 레이블·서비스 이름·경로가 다르다: 클라이언트는 `com.konnacoffe.sumunjang.agent`·`/Library/Sumunjang`(macOS), `Sumunjang`·`C:\Program Files\Sumunjang`(Windows). 포트는 서버 설정의 리스너만 쓴다.

## 8. Docker

이미지는 `deploy/linux/Dockerfile.build`의 `runtime` 단계다(Debian bookworm slim, 바이너리 하나와 진입 스크립트 `deploy/docker/entrypoint.sh`). 비 root(uid 10001 `sumunjang`)로 돌고, 바이너리에 `cap_net_bind_service`가 있어 443·80을 연다. 데이터는 볼륨 `/var/lib/sumunjang` 하나에 모두 있다.

### 받기

```bash
gh run download <run-id> -R KonnaCoffe/sumunjang -n sumunjang-server-docker-image -D . && docker load -i sumunjang-server-image.tar.gz
```

`server-linux`를 `-f push_image=true`로 돌렸으면 `ghcr.io/konnacoffe/sumunjang-server:0.1.0`(`:latest`)을 받는다(private 패키지라 `docker login ghcr.io`가 필요하다). Docker가 있는 기기에서 직접 만들 수도 있다: `docker buildx build --platform linux/amd64 -f deploy/linux/Dockerfile.build --target runtime -t sumunjang-server .`

### 실행 (한 줄)

```bash
docker run -d --name sumunjang-server --restart unless-stopped -p 443:443 -p 80:80 -p 3478:3478/udp -v sumunjang-data:/var/lib/sumunjang -e SUMUNJANG_DOMAIN=mesh.example.com -e SUMUNJANG_EMAIL=ops@example.com -e SUMUNJANG_ADMIN_USER=admin -e SUMUNJANG_ADMIN_PASSWORD='<비밀번호>' sumunjang-server:ci
```

Compose는 `deploy/docker/compose.yaml`(값은 같은 폴더의 `.env`)을 쓴다.

### 환경 변수

| 변수 | 기본 | 뜻 |
|---|---|---|
| `SUMUNJANG_DOMAIN` | (필수. `SUMUNJANG_PUBLIC_URL`을 주면 그 호스트) | `public_url`과 인증서 이름 |
| `SUMUNJANG_PUBLIC_URL` | `https://<도메인>` | 사용자·클라이언트가 접속할 주소. IP·http로 둘 때(위 "IP·http로 설치") |
| `SUMUNJANG_CERT` | `acme` | `acme` / `self-signed` / `none`(평문만, 앞단 프록시 뒤. 이때 `-p 4000:4000`) |
| `SUMUNJANG_EMAIL` | (acme면 필수) | ACME 연락처 |
| `SUMUNJANG_ACME_STAGING` | — | `1`이면 Let's Encrypt 스테이징 |
| `SUMUNJANG_HTTPS_BIND` | `0.0.0.0:443` | self-signed 공개 리스너 |
| `SUMUNJANG_LISTEN` | `none`이면 `0.0.0.0:4000`, 아니면 `127.0.0.1:4000` | 평문 리스너 |
| `SUMUNJANG_STUN` | `0.0.0.0:3478` | STUN(UDP), `none`이면 끔 |
| `SUMUNJANG_MESH_POOL` | `random` | 메시 IPv4 대역(1장 "메시 대역"). `random`이면 처음 고른 값을 볼륨의 `mesh-pool`에 적어 두고 다시 시작해도 같은 값을 쓴다. 값을 직접 주면 그 값이 이긴다 |
| `SUMUNJANG_ADMIN_USER` | `admin` | 첫 관리자 아이디 |
| `SUMUNJANG_ADMIN_PASSWORD` | — | 첫 관리자 비밀번호 |
| `SUMUNJANG_ADMIN_PASSWORD_FILE` | — | 비밀번호 파일(Docker secrets). `SUMUNJANG_ADMIN_PASSWORD`보다 우선. 컨테이너 사용자(uid 10001)가 읽을 수 있어야 한다 |
| `SUMUNJANG_CONFIG` | `/etc/sumunjang/mesh-server.json` | 이 경로에 설정 파일을 마운트하면 위 설정 변수는 무시하고 그 파일을 쓴다 |
| `RUST_LOG`, `TZ` | 이미지 기본값 | 로그 수준, 시간대 |

- 설정 파일을 마운트하지 않으면 시작할 때마다 변수로 `/var/lib/sumunjang/mesh-server.generated.json`을 새로 만든다. 변수를 바꾸고 컨테이너를 다시 만들면 반영된다.
- **관리자는 볼륨에 관리자가 아직 없을 때 한 번만 만든다.** 그 뒤에는 관리자 변수를 무시하므로(비밀번호를 덮지 않는다) 첫 시작이 끝나면 `SUMUNJANG_ADMIN_PASSWORD`를 빼고 컨테이너를 다시 만든다(`docker inspect`에 남지 않게). 비밀번호는 서버 프로세스 환경에 넘기지 않는다. 비밀번호가 정책에 어긋나면 컨테이너가 오류를 찍고 멈춘다(`docker logs`).
- 비밀번호 변수가 없으면 서버가 무작위 초기 비밀번호를 로그에 한 번 찍는다(첫 로그인 때 바꿔야 함).

### 위치·운영

| | |
|---|---|
| 데이터·생성된 설정 | 볼륨 `/var/lib/sumunjang`. 바인드 마운트를 쓰면 그 폴더 소유자를 uid 10001로 맞춘다 |
| 로그 | `docker logs sumunjang-server` |
| 중지·시작 | `docker stop sumunjang-server`(SIGTERM, 연결 정리 뒤 종료) / `docker start sumunjang-server` |
| 업데이트 | 새 이미지를 받고 컨테이너를 같은 볼륨으로 다시 만든다(`docker compose pull && docker compose up -d`). 옛 이미지는 `docker image prune`으로 지운다 |
| 제거 | `docker rm -f sumunjang-server`. 데이터까지: `docker volume rm sumunjang-data` |

컨테이너는 `--read-only`(`--tmpfs /tmp`)로 돌려도 된다. 메모리는 1GB 게이트웨이라면 `--memory 300m`(systemd unit과 같은 상한)을 권한다. tailnet 전용 리스너(메시 대역의 첫 주소, 예: `100.87.0.1:443`)는 컨테이너 네트워크에서는 뜨지 않으니(5초마다 다시 시도만 한다) 필요하면 `--network host`로 돌린다.
