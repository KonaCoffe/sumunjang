# mesh-agent (클라이언트 서비스)

> 설계 4장([design.md](design.md#4-통합-클라이언트-sumunjang-앱))의 구현 메모
> 서버 계약: `crates/shared/mesh-proto` (control, policy, relay, keys)

## 1. 구성

| crate | 역할 |
|---|---|
| `crates/client/platform` | OS 차이를 숨기는 `Platform`/`Tun` trait. macOS(utun, `ifconfig`/`route`, `/etc/resolver`, pf anchor), Windows(Wintun, IP Helper, NRPT, WFP 골격), Linux(`/dev/net/tun`, `ip`, systemd-resolved, nftables — 출구 노드 호스트용), 시험용 `FakePlatform` |
| `crates/client/engine-anyconnect` | AnyConnect 호환 SSL VPN 엔진(순수 Rust): XML 로그인, CSTP 터널(TLS), DPD·keepalive, 지문 고정, 분할 경로 계획(12장) |
| `crates/client/engine-mesh` | boringtun WireGuard 피어 관리, 기본 거부 패킷 필터와 연결 추적, 목적지별 출구 경로표, 직접/중계 경로 선택, STUN, `mesh-relay` WebSocket 클라이언트 |
| `crates/client/mesh-agent` | 서비스 진입점. 등록(SSO 토큰), MAP long-poll, 엔진 여러 개(`engines`: trait·규칙표·어댑터 분배기), 표준 WireGuard 엔진(`wireguard`), OS 상태 반영, 비밀 저장소, 로컬 IPC, `ctl` CLI |
| `crates/client/engine-fortinet` | FortiGate SSL VPN 엔진: HTTPS 로그인·2단계 토큰, 터널 설정 XML, TLS 위 PPP(LCP/IPCP), 인증서 검증(OS 신뢰 저장소 또는 SHA-256 지문 고정). 순수 Rust, 외부 바이너리 없음. 11장 |
| `crates/client/engine-axgate` | AXGate SSL VPN 엔진: HTTPS 로그인, Dcube 터널(L2, TLS 또는 터널 암호), 터널 안 DHCP·ARP, 인증서 지문 고정, 가짜 서버(시험). 13장 |
| `crates/server/mesh-gateway` | 출구 노드 전달·SNAT 규칙(nftables/iptables). 순수 라이브러리라 `mesh-agent`가 Linux에서 쓴다 |
| `installer/macos/com.konnacoffe.sumunjang.agent.plist` | launchd 데몬 정의 |
| `installer/linux/mesh-agent.service` | systemd 유닛 예시(Linux 출구 노드) |
| `installer/macos/build-pkg.sh`, `installer/windows/` | 설치 파일(.pkg, Inno Setup)과 서명 단계. [installer.md](installer.md) |

OS 네트워크 설정을 바꾸는 곳은 `mesh_agent::agent::reconcile` 하나다. 엔진은 원하는 상태(`DesiredOs`: 주소, 경로, split DNS, 방화벽)만 계산하고,
에이전트가 지금까지 적용한 상태와의 차이만 `platform`으로 적용한다. 끊을 때는 이 프로그램이 넣은 경로·DNS·방화벽을 모두 지우고 어댑터를 닫는다.

## 2. 설정 파일

위치: macOS `/Library/Application Support/Sumunjang/agent.json`, Windows `%ProgramData%\Sumunjang\agent.json`, Linux `/var/lib/sumunjang/agent.json`. `SUMUNJANG_AGENT_CONFIG`로 바꿀 수 있다.
모든 필드는 생략할 수 있다.

| 필드 | 기본값 | 뜻 |
|---|---|---|
| `server_url` | `""` | 제어 서버 주소. `https://`와 `http://`를 받는다. `http://`는 IP나 사내 이름으로 TLS 없이 둔 게이트웨이용이고, 로그인 토큰·기기 키·제어 메시지가 평문으로 오가므로 신뢰하는 사내망에서만 쓴다(중계도 `ws://`가 된다). 스킴을 빼면 https로 본다. 비어 있으면 로그인할 수 없다 |
| `state_dir` | 설정 파일과 같은 폴더 | `state.json`(기기 ID·이름·주소·키 만료) 위치. 비밀은 두지 않는다 |
| `listen_port` | `41641` | WireGuard UDP 포트. 쓸 수 없으면 OS가 고른 포트로 바꾼다. `0`이면 처음부터 OS가 고른다 |
| `tun_name` | `"Sumunjang"` | Windows·Linux 어댑터 이름(macOS는 커널이 `utunN`을 고른다). Linux는 15자 이하, `sumunjang0` 권장 |
| `mtu` | `1280` | 어댑터 MTU |
| `long_poll_secs` | `60` | MAP long-poll 대기(서버가 5..=120으로 자른다) |
| `retry_base_ms` / `retry_max_ms` | `1000` / `60000` | MAP 실패 시 지수 백오프(동등 지터) |
| `requested_tags` | `[]` | 등록 때 요청할 태그 |
| `auto_connect` | `true` | 서비스 시작 때 등록돼 있으면 연결 |
| `gateway_wan` | 없음 | Linux 출구 노드에서 SNAT로 내보낼 바깥 인터페이스(예: `eth0`). 없으면 어댑터가 아닌 모든 인터페이스 |
| `tailscale_helper` | 없음 | Tailscale 보조 프로그램 경로. 없으면 agent 실행 파일 옆의 `sumunjang-tailscale`(15장) |
| `update_channel` | `"stable"` | 자체 업데이트 채널(영문 소문자·숫자·하이픈 1~32자). 설치 때 정한다 |
| `auto_update` | `true` | 중앙 배포 신호를 받으면 스스로 업데이트한다. `false`면 설치하지 않고 서버에 그렇게 알린다([installer.md](installer.md) 4.4) |

서버 주소와 업데이트 채널은 `mesh-agent configure`로 바꾼다(관리자 권한). 설치 프로그램과 앱의 첫 실행 화면이 이 명령을 부른다.
파일에 있던 다른 항목은 그대로 두고, 값을 검사한 뒤 원자적으로 쓴다. 실행 중인 서비스는 다시 시작해야 새 값을 쓴다.

```bash
sudo /Library/Sumunjang/mesh-agent configure --server-url https://mesh.example.com --update-channel stable
# --keep-server: 서버 주소가 이미 있으면 바꾸지 않는다(일괄 배포에서 사용자가 정한 주소를 덮지 않게)
```

로그 수준: 환경 변수 `SUMUNJANG_LOG`(예: `debug`, `engine_mesh=trace`).

## 3. 비밀 저장

노드 개인키(`node_private_key`, 32바이트)와 기기 토큰(`device_token`)은 OS 비밀 저장소에만 둔다. 평문 파일은 없다.

- macOS: Keychain, 서비스 이름 `com.konnacoffe.sumunjang.agent`. root(launchd)면 `/Library/Keychains/System.keychain`, 아니면 사용자 기본 키체인. 서명 없는 빌드는 실행 파일을 바꾸면 옛 항목을 읽지 못한다. 이때 상태에 이유를 남기고, 다시 등록하면 옛 항목을 지우고 새로 쓴다([installer.md](installer.md) 2.2.1).
- Windows: DPAPI(서비스 계정 = LocalSystem 범위 + 고정 엔트로피)로 암호화해 `%ProgramData%\Sumunjang\secrets\<이름>.dpapi`에 둔다.
- Linux: `systemd-creds encrypt --name=<이름>`으로 봉인해 `/var/lib/sumunjang/secrets/<이름>.cred`(디렉터리 0700, 파일 0600)에 둔다. 호스트 키(`/var/lib/systemd/credential.secret`)와, 있으면 TPM2로 봉인된다. 평문은 표준 입력·출력으로만 오간다. `systemd-creds`가 없으면 비밀을 쓰지 못한다(평문 대체 없음).
- 그 밖의 OS는 지원하지 않는다(에이전트가 시작하지 않는다).
- 가져온 표준 WireGuard의 비밀키·PresharedKey도 같은 저장소에 `wg.<이름>.private_key`, `wg.<이름>.psk.<피어 번호>`로 둔다(8장).
- FortiGate 비밀번호는 `forti.<이름>.password`로 둔다(11장). 2단계 토큰은 저장하지 않는다. `mesh-vault`는 사용자 범위(SSO 세션) 금고라 특권 서비스의 키에는 쓰지 않는다.
- AnyConnect 비밀번호는 `ac.<이름>.password`. 엔진 crate는 `mesh_vault::Vault` trait으로만 읽고 쓰며, 에이전트가 이 저장소를 그 trait으로 감싸 넘긴다(12.4). `mesh-vault`는 사용자 범위(SSO 세션) 금고라 특권 서비스의 키에는 쓰지 않는다.

## 4. 로컬 IPC

- macOS: Unix socket `/var/run/sumunjang.sock`, `root:admin 0660`
- Linux: 같은 경로, `root 0600`(CLI는 sudo로)
- Windows: named pipe `\\.\pipe\sumunjang` (원격 클라이언트 거부, SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)`: 대화형 사용자가 열 수 있다)
- 형식: 한 줄에 JSON 하나(요청 → 응답), 한 줄 최대 64KiB. 연결 하나로 여러 요청을 보낼 수 있다.

| 요청 | 필요 역할 | 응답 `data` |
|---|---|---|
| `{"cmd":"status"}` | viewer | `version`(agent 판), `pid`, `phase`(`logged_out`/`disconnected`/`connecting`/`connected`/`needs_login`), 기기 정보, `owner_sub`(이 기기를 등록한 사용자. 맵을 받기 전이거나 태그 기기면 `null`), `last_error`(자동 연결을 포함해 연결을 시작하지 못한 이유도 남는다), 엔진 상태(피어별 경로·핸드셰이크·바이트, 출구 경로표, 버린 패킷 수) |
| `{"cmd":"routes"}` | viewer | 설치할 OS 경로(`tun`/`blackhole`), 아직 적용 못 한 경로(`pending`), 출구 경로표 |
| `{"cmd":"whereis","ip":"203.0.113.7"}` | viewer | `destination`(`self_addr`/`mesh`/`egress`/`subnet`/`direct`, 출구면 규칙 ID·동작·장애 여부·출구 이름), 맞는 OS 경로 |
| `{"cmd":"connect"}` / `{"cmd":"disconnect"}` | operator | `{}` |
| `{"cmd":"login","token":"<SSO access token>","hostname":"<기기 이름, 선택>"}` | operator | 등록 후 연결한 상태(`status`와 같음). `hostname`이 없거나 비면 OS 호스트 이름을 쓴다(`sumunjang-app`의 첫 실행에서 사용자가 정한 이름을 넘긴다). 기기 키가 다른 사용자의 것이면 새 키로 등록하고 예전 등록을 푼다 |
| `{"cmd":"logout"}` | operator | `{}` (서버에 알리고 비밀·상태 파일을 지운다) |
| `{"cmd":"wg_list"}` | viewer | `items[]`: `profile`(이름, 순서, 주소, DNS, 피어 공개키·AllowedIPs·엔드포인트, 규칙표 접두사 `routes`, 경고. **비밀 없음**), `connected`, `status`(연결 중이면 피어별 핸드셰이크·바이트, 버린 패킷 수) |
| `{"cmd":"wg_import","name":"office","conf":"<.conf 텍스트>","options":{"allow_default_route":false,"routes":[]}}` | operator | `{profile, connected}`. `options`는 생략 가능. 같은 이름이면 바꾸고, 연결 중이었으면 다시 연결한다. 0/0 처리는 8.2 |
| `{"cmd":"wg_connect","name":"office"}` / `{"cmd":"wg_disconnect","name":"office"}` | operator | 연결 상태 / `{}` |
| `{"cmd":"wg_remove","name":"office"}` | operator | `{}` (연결 중이면 끊고, 설정 파일과 비밀을 지운다) |
| `{"cmd":"forti_list"}` 외 `forti_import`·`forti_connect`·`forti_disconnect`·`forti_remove`·`forti_set_auto` | viewer / operator | FortiGate 프로필(11.2) |
| `{"cmd":"ac_list"}` | viewer | `items[]`: `profile`(이름, 순서, 게이트웨이, 그룹, 아이디, 인증서 지문, `routes`, `dns_domains`, `has_password`. **비밀 없음**), `connected`, `status`(12.5) |
| `{"cmd":"ac_import","name":"office","profile":{"server":"https://vpn.example.com","group":"Staff","username":"alice","password":"…","server_cert_sha256":"…","routes":[],"dns_domains":[]}}` | operator | `{profile, connected, reconnect_needed}`. `password`를 빼면 저장된 비밀번호를 그대로 둔다. 연결 중이면 새 설정은 다음 연결부터 |
| `{"cmd":"ac_connect","name":"office","otp":"123456"}` | operator | 연결 상태(12.5). `otp`는 2단계 인증 때만, 저장하지 않는다. 로그인·터널이 끝날 때까지(최대 60초) 기다린다 |
| `{"cmd":"ac_disconnect","name":"office"}` / `{"cmd":"ac_remove","name":"office"}` | operator | `{}` (`ac_remove`는 연결 중이면 끊고 프로필과 비밀번호를 지운다) |
| `{"cmd":"ac_set_auto","name":"office","enabled":true}` | operator | `{}`. 서비스가 시작될 때 자동 연결(11.5) |
| `{"cmd":"axgate","op":"list"\|"status",…}` / `{"cmd":"axgate","op":"import"\|"connect"\|"disconnect"\|"remove"\|"set_auto",…}` | viewer / operator | AXGate SSL VPN(13장) |
| `{"cmd":"remote_host","op":"status"}` / `{"cmd":"remote_host","op":"enable","owner":"PC\\me","port":2222,"password":"…","windows_password":false}` / `{"cmd":"remote_host","op":"disable"}` | viewer / admin | 이 PC를 Sumunjang Remote로 원격 접속할 수 있게 하기(Windows만). agent 옆 `term-cli.exe service install --owner <owner> --port <port>`/`service uninstall`을 실행하고 `{state, port, owner, has_password}`를 준다. `state`는 `running`/`stopped`/`not_installed`, Windows가 아니면 `unsupported`(켜기·끄기는 오류). 꺼져 있을 때 `port`는 권하는 빈 포트(22, 2222, 2223, 2224 순)다. 켜져 있을 때 `enable`은 설정을 바꾼다(열린 원격 세션은 끊긴다). `owner`는 이 PC에 있는 Windows 사용자 계정 하나. `port`를 빼면 앞서 정한 값(처음이면 22), 다른 프로그램이 쓰는 포트면 아무것도 바꾸지 않고 오류. `password`는 원격 접속 전용 비밀번호(8자 이상)로 term-cli의 표준 입력으로만 넘기고 해시만 저장된다. 빼면 앞서 정한 것을 그대로 두고, `windows_password: true`면 지우고 Windows 비밀번호로 로그인한다. 전용 비밀번호가 있는데 계정을 바꾸면 새 비밀번호를 함께 정해야 한다 |
| `{"cmd":"remote_host","op":"set_sso","enabled":true}` / `{"cmd":"remote_host","op":"forget","node_key":"…"}` | admin | 내 다른 장비가 비밀번호 없이 이 PC 화면에 들어오는 것을 허용·금지, 확인한 장비 빼기([remote-sso-login.md](remote-sso-login.md)). 기본은 꺼짐이고, 끄면 확인한 장비 목록도 지운다. `status`의 `sso`는 `{enabled, trusted:[{node_key,name,added_at}], active:[{name,since}]}`이고 원격 호스트가 꺼져 있으면 `null` |
| `{"cmd":"remote_host","op":"sso_check" / "sso_trust" / "sso_alive", …}` | admin | 원격 호스트 서비스만 쓴다: 이 SSH 공개키와 출발 주소를 받아도 되는지, 비밀번호를 확인한 장비 기록, 열린 세션을 이어도 되는지 |
| `{"cmd":"desk"}` | viewer | 이 기기에서 접속할 수 있는 원격 대상(`GET /api/v1/me/desk`를 기기 토큰으로 받아 그대로 준다) |

응답: `{"ok":true,"data":…}` 또는 `{"ok":false,"error":"…"}`.

역할은 viewer < operator < admin이다. macOS는 소켓을 열 수 있는 쪽이 admin 그룹뿐이라 admin을 준다. Windows는 연결한 프로세스의 토큰(`GetNamedPipeClientProcessId` → 프로세스 토큰)을 보아 SYSTEM이나 Administrators 그룹 구성원이면 admin(UAC로 권한을 낮춘 앱도 그룹 구성원이므로 포함, macOS admin 그룹과 같은 경계), 그 밖은 viewer, 토큰을 읽지 못하면 아무것도 허락하지 않는다(기본 보안 설명자로는 권한을 낮춘 앱이 파이프를 열지 못하므로 파이프 보안 설명자를 따로 준다).

`routes`는 연결된 엔진이 하나라도 있으면 답한다. 응답에 합친 규칙표 `rules`(접두사, 엔진, 잠김, direct)와 분배기 계수 `mux`가 더 있다.
`whereis`의 `destination`은 사용자 엔진이 받는 주소면 `{"kind":"engine","engine":"wg:office"}`이고, 그 밖에는 sumunjang mesh의 답이다. `rule`에 맞은 규칙 줄이 있다.

CLI: `mesh-agent ctl status|connect|disconnect|logout|routes`, `mesh-agent ctl login <token|->`, `mesh-agent ctl whereis <ip>`,
`mesh-agent ctl wg list`, `mesh-agent ctl wg import <이름> <.conf 경로|-> [--allow-default-route] [--route <CIDR>]...`, `mesh-agent ctl wg connect|disconnect|remove <이름>`,
`mesh-agent ctl ac list|disconnect|remove`, `mesh-agent ctl ac import <이름> --server <URL> --user <아이디> [--group <그룹>] [--pin <SHA-256>] [--route <CIDR>]... [--dns-domain <도메인>]... [--keep-password]`(비밀번호는 표준 입력),
`mesh-agent ctl ac connect <이름> [--otp -]`(토큰은 표준 입력).
토큰을 명령줄에 남기지 않으려면 `-`를 주고 표준 입력으로 넘긴다.

## 5. 엔진 동작

### 5.1 패킷 경로 선택 (나가는 방향)
1. 자기 주소 → 2. 메시 피어 주소 → 3. 출구 규칙(첫 일치) → 4. 피어 서브넷(AllowedIPs 중 메시 주소·출구 범위가 아닌 것, 최장 일치) → 5. 그 외는 직접(어댑터로 오면 버림)

### 5.2 들어오는 패킷
1. 피어 식별(핸드셰이크 시작은 정적 키 복호화, 그 밖은 수신 인덱스, 중계는 보낸 노드 키)
2. 복호화된 패킷의 출발지가 그 피어의 AllowedIPs 또는 지금 그 피어로 내보내는 출구 접두사 안에 있어야 한다
3. 목적지가 자기 주소여야 한다(출구·서브넷 노드 역할은 아직 없음)
4. 이 기기가 먼저 보낸 흐름의 응답이면 통과(연결 추적, 120초), 아니면 `packet_filter` 규칙 중 하나에 맞아야 통과. **규칙이 없으면 모두 버린다**

### 5.3 출구 경로표 (`engine_mesh::egress`, 순수 함수)
- `egress_routes`를 접두사 단위로 펼쳐 `priority` 오름차순, 같으면 긴 접두사, 같으면 서버 순서로 줄 세운다.
- `0.0.0.0/0`, `::/0`은 버린다.
- 첫 일치가 이긴다. 앞줄에 완전히 덮이는 뒷줄은 없애고, 앞줄이 뒷줄 안에 있으면 뒷줄에서 그 부분을 CIDR 조각으로 뺀다.
  결과가 서로 겹치지 않으므로 OS 최장 일치 경로와 첫 일치가 같다(앞줄이 `direct`여도 새지 않는다).
- 출구 피어는 맵에 있고 살아 있을 때만 쓴다. `via`가 비어 있으면 차단.
- 첫 `via`가 죽었을 때: `block` = 블랙홀 경로 + pf 차단, `next` = 다음 살아 있는 `via`(모두 죽으면 차단), `direct` = 경로를 지운다(원래 인터넷).
- 서버(`mesh-policy`)는 출구 접두사를 `via[0]`의 AllowedIPs에만 붙인다. `next`로 넘기면 엔진이 그 접두사를 다음 피어로 옮기고 그 피어의 응답을 받아들인다.
- OS: `Via` → 어댑터 경로 + 방화벽 "어댑터로만", `Block` → 블랙홀 경로 + 방화벽 차단, `Direct` → 경로 없음.

### 5.4 출구 피어 생존 판정
- 서버가 `online: false`라 하면 죽음.
- 최근 180초 안에 핸드셰이크가 있으면 삶.
- 보내기(데이터나 탐침)를 시작한 지 15초가 지나도 핸드셰이크가 없으면 죽음. 출구 후보는 쓰지 않을 때도 10초마다 핸드셰이크 탐침을 보내 장애와 복구를 알아낸다.
- 상태가 바뀌면 경로표를 다시 계산하고, OS 상태가 달라지면 에이전트가 반영한다.

### 5.5 직접 / 중계
- 직접 후보(`endpoints`)가 있으면 후보 전부와 중계로 함께 보낸다(WireGuard가 중복을 거절하므로 안전).
- 직접 주소에서 인증된 패킷을 받으면 그 주소만 쓴다(NAT가 바꾼 포트도 따라간다).
- 5초 안에 직접 응답이 없으면 중계만 쓰고, 30초마다 직접을 다시 시도한다. 직접으로 60초 동안 받은 것이 없으면 다시 시도 상태.
- 중계는 맵의 첫 `relays` 항목(집 중계)에 붙는다. 끊기면 1초~30초 백오프로 다시 붙고, 25초마다 KeepAlive를 보낸다.
- STUN: 30초마다 `relays[].stun`에 Binding 요청을 WireGuard와 같은 UDP 소켓으로 보낸다. 공인 주소와 기본 경로 쪽 지역 주소를 `ENDPOINTS`로 보고한다.

## 6. 수동 확인 (root 필요, 자동 시험에서 뺀 부분)

자동 시험(`cargo test --workspace --exclude mesh-tray-agent`)은 `FakePlatform`과 루프백 UDP, 시험용 중계로 돈다.
실제 utun·경로·pf·Keychain(System)은 아래처럼 손으로 확인한다.

### 6.1 macOS

```bash
cargo build -p mesh-agent --release
sudo mkdir -p "/Library/Application Support/Sumunjang" /Library/Logs/Sumunjang
echo '{"server_url":"https://<서버>","listen_port":41641}' | sudo tee "/Library/Application Support/Sumunjang/agent.json"
sudo SUMUNJANG_LOG=debug ./target/release/mesh-agent run      # 포그라운드
```

다른 터미널에서(관리자 계정이면 sudo 없이 소켓에 붙는다):

```bash
./target/release/mesh-agent ctl status
pbpaste | ./target/release/mesh-agent ctl login -         # SSO access token을 클립보드에서
./target/release/mesh-agent ctl status                    # phase = connected, peers[].path
ifconfig | grep -A3 utun                                    # 메시 주소, mtu 1280
netstat -rn -f inet | grep utun                             # 피어 /32, 출구 접두사(0/0 없음)
netstat -rn -f inet | grep -i blackhole                     # 출구 장애(block) 시
scutil --dns | grep -B1 -A3 sumunjang                           # /etc/resolver 기반 split DNS
cat /etc/resolver/<suffix>                                  # 첫 줄 "# sumunjang"
sudo pfctl -a com.apple/250.Sumunjang -s rules              # 출구 규칙
ping <피어 메시 주소>
./target/release/mesh-agent ctl whereis 203.0.113.7
./target/release/mesh-agent ctl disconnect                 # 경로·resolver·pf 규칙이 모두 사라지는지
security find-generic-password -s com.konnacoffe.sumunjang.agent /Library/Keychains/System.keychain
```

확인할 것
- `disconnect` 또는 Ctrl-C 후 `netstat -rn`, `/etc/resolver`, `pfctl -a … -s rules`에 남는 것이 없다.
- 상태 파일(`state.json`)에 토큰이 없다.
- 출구 장애: 출구 노드를 끄면 15초 안에 `whereis`의 `action`이 바뀌고(block이면 `blackhole` 경로), 다시 켜면 돌아온다.

launchd로 돌릴 때:

```bash
sudo mkdir -p /Library/Sumunjang && sudo cp target/release/mesh-agent /Library/Sumunjang/
sudo cp installer/macos/com.konnacoffe.sumunjang.agent.plist /Library/LaunchDaemons/
sudo launchctl bootstrap system /Library/LaunchDaemons/com.konnacoffe.sumunjang.agent.plist
sudo launchctl bootout system/com.konnacoffe.sumunjang.agent           # 해제
```

### 6.2 Windows (관리자 PowerShell)

1. `cargo build -p mesh-agent --release --target x86_64-pc-windows-msvc`(또는 gnu)
2. 서명된 `wintun.dll`(amd64)을 `mesh-agent.exe`와 **같은 폴더**에 둔다(다른 경로는 읽지 않는다).
3. `mesh-agent.exe configure --server-url https://<서버>`로 `%ProgramData%\Sumunjang\agent.json`에 서버 주소를 쓴다.
4. 시험 실행: `mesh-agent.exe run` / 서비스: `mesh-agent.exe install` 후 `sc start Sumunjang`
5. `mesh-agent.exe ctl login <token>` → `ctl status`
6. 확인: `Get-NetAdapter Sumunjang`, `Get-NetIPAddress -InterfaceAlias Sumunjang`, `route print`, `Get-DnsClientNrptRule`(표시 이름 `sumunjang:<domain>`), `%ProgramData%\Sumunjang\secrets\*.dpapi`
7. `ctl disconnect` 후 NRPT 규칙과 경로가 사라지는지

## 7. 서버와 붙일 때 필요한 것

`mesh-control`/`mesh-relay`와 맞물리는 경로·상태 코드:

- 등록: `POST /api/v1/mesh/register`, `Authorization: Bearer <SSO access token>`. 에이전트는 이 토큰을 저장하지 않는다.
- MAP: `GET /api/v1/mesh/map?since=<v>&timeout_secs=<n>`, 바뀐 것이 없으면 204. `401` 또는 `code` = `unauthorized`/`node_key_expired`이면 에이전트는 재시도를 멈추고 `needs_login`이 된다. 그 밖의 오류는 백오프로 다시 시도한다.
- 엔드포인트: `POST /api/v1/mesh/endpoints`(2xx면 성공, 204 가능). 로그아웃: `POST /api/v1/mesh/logout`.
- `NetMap.self_node.addresses`가 어댑터 주소가 된다. 피어 메시 주소는 그 피어의 `allowed_ips` 안에 있어야 쓴다.
- 출구 피어의 `online`을 생존 판정에 쓴다. 서버가 `online_grace`(기본 60초) 뒤에 내리므로 클라이언트 핸드셰이크 판정(15초)이 보통 먼저다.
- 중계: `relays[0].url`(wss)로 HTTP/1.1 WebSocket 업그레이드(h2 WebSocket은 쓰지 않는다). ClientHello(노드 키 + 기기 토큰) → ServerHello. 서버 KeepAlive는 무시한다.
- STUN: `relays[].stun`이 `host:3478`. XOR-MAPPED-ADDRESS(없으면 MAPPED-ADDRESS)를 읽는다. 지금은 IPv4만.
- TLS: rustls + webpki 루트(reqwest와 같음). 사설 CA 서버는 아직 지원하지 않는다.

## 8. 엔진 여러 개와 표준 WireGuard

### 8.1 엔진, 규칙표, 어댑터 (설계 4.2)

- **엔진 trait** `mesh_agent::engines::VpnEngine`: `id`, `locked`(서버 규칙인가), `priority`, `claims`(가져갈 접두사), `desired_os`, `os_changes`, `status`, `stop`.
  구현은 `MeshEngine`(sumunjang mesh, `engine-mesh`를 그대로 감쌈, `id = "mesh"`, 잠김)과 `WgEngine`(가져온 `.conf` 하나, `id = "wg:<이름>"`, 사용자 규칙).
- **어댑터는 하나**: 에이전트가 TUN을 하나 열고 `TunMux`가 읽은 패킷을 규칙표대로 엔진에 나눈다. 엔진은 `TunMux::port`가 준 `Tun`을 자기 어댑터처럼 쓰고(쓰기는 실제 어댑터로 간다),
  그래서 `engine-mesh`는 바꾸지 않았다. 어댑터는 첫 엔진이 붙을 때 열리고 마지막 엔진이 떨어질 때 닫힌다(`disconnect`는 sumunjang mesh만 끊는다).
- **규칙표는 하나** (`RuleTable::build`, 순수 함수):
  1. 잠긴 엔진(서버) 먼저, 그다음 사용자 엔진을 `priority`(가져온 순서) 순으로. 엔진 안에서는 엔진이 준 순서.
  2. sumunjang mesh의 줄 = 설치할 경로 전부(피어 /32, 서브넷, 출구 Via/Block) + 출구 규칙의 `direct` 접두사(받는 엔진 없음, 사용자 규칙이 덮지 못하게).
  3. 먼저 맞는 규칙이 이긴다. 앞줄이 덮는 부분은 뒷줄에서 CIDR 조각으로 뺀다(`engine_mesh::egress::subtract`). 그래서 줄은 서로 겹치지 않고 OS 최장 일치와 첫 일치가 같다.
  4. 사용자 엔진의 `/0`·`/1`은 규칙표에 넣지 않는다.
  5. **내 라우팅 규칙**(`RuleTable::build_with`): 잠긴 엔진 다음, 사용자 엔진이 스스로 낸 줄 앞에 들어간다. `via`가 엔진 ID면 그 엔진이 붙어 있을 때만
     쓰고, `direct`면 VPN 대역에서 그 부분을 빼 원래 인터넷으로 둔다. 표의 줄에 `custom: true`가 붙는다.
- **OS 상태 합치기** (`merge_desired`): 주소는 합집합, 경로는 잠긴 엔진 것 그대로 + 사용자 엔진은 규칙표에서 받은 조각만 어댑터 경로로, DNS는 도메인 단위(같은 도메인은 서버가 이긴다),
  방화벽과 출구 노드 조합표는 잠긴 엔진 것만(사용자 엔진은 이 기기를 출구 노드로 만들 수 없다). OS에 쓰는 곳은 여전히 `reconcile` 하나다.

### 8.2 표준 WireGuard `.conf`

- 받는 키: `[Interface]` `PrivateKey`·`Address`(필수), `DNS`, `ListenPort`, `MTU` / `[Peer]` `PublicKey`·`AllowedIPs`(필수), `PresharedKey`, `Endpoint`(`host:port`, `[v6]:port`), `PersistentKeepalive`.
- `Table`, `FwMark`, `SaveConfig`는 경고 후 무시. **`PreUp`/`PostUp`/`PreDown`/`PostDown`은 실행하지 않는다**(특권 서비스가 가져온 파일의 셸 명령을 돌리지 않는다). 모르는 키·절은 오류.
- `MTU`는 어댑터를 함께 쓰므로 에이전트 설정(`mtu`)을 따른다(경고).
- `DNS`: 도메인 항목이 있으면 그 도메인만 그 서버로 보내는 split DNS. 주소만 있으면 **전역 DNS를 바꾸지 않는다**(경고). 다른 연결의 DNS를 가로채지 않기 위해서다.
- **0/0 판단** (설계 원칙: 0/0 기본 설치 금지)
  - `AllowedIPs`에 `/0` 또는 `/1`(0.0.0.0/1 + 128.0.0.0/1처럼 0/0을 둘로 쪼갠 흔한 우회)이 있으면 **기본은 가져오기 거부**. 비밀도 남기지 않는다.
  - `options.allow_default_route: true`를 명시하면 받아들이되 그 접두사는 **OS 경로·규칙표에 넣지 않는다**. 피어 AllowedIPs(출발지 검사)에는 남겨 둔다.
    그래서 0/0이 든 `.conf`는 사용자가 `options.routes`로 고른 접두사만 보내는 터널이 된다. 고른 접두사가 없으면 거부. `routes`에도 `/0`·`/1`은 넣을 수 없다.
  - 이유: 원칙 4(기본 거부)와 3.5(0/0을 보내지 않는다)를 사용자 엔진에도 같게 적용한다. 받아들이고 경고만 하면 사용자 터널 하나가 모든 트래픽을 가져가고, 서버 출구 규칙의 `direct`·장애 동작과도 섞인다.
    거부만 하면 흔한 "전체 터널" `.conf`를 못 쓰므로, 명시 선택으로 접두사를 고르게 했다.
- **서버 규칙이 먼저**: 사용자 접두사가 서버 출구·피어·서브넷과 겹치면 그 부분은 서버 쪽으로 간다(8.1). 서버 규칙이 빠지면(예: sumunjang mesh 끊김) 사용자 규칙이 그 부분을 받는다.
- 데이터 경로(`wireguard::engine`, boringtun): 목적지 AllowedIPs 최장 일치로 피어를 고르고 그 엔드포인트로 보낸다. 들어오는 패킷은 출발지가 그 피어 AllowedIPs 안, 목적지가 터널 주소,
  그리고 **이 기기가 먼저 연 흐름의 응답**일 때만 들인다(연결 추적 120초). 상대가 이 기기로 새 연결을 열 수는 없다. 인증된 패킷을 받은 주소로 엔드포인트를 옮긴다(로밍).
  엔드포인트 이름은 연결할 때 한 번 푼다(IPv4 우선). IPv6 엔드포인트가 있으면 IPv6 소켓을 따로 연다.
- 보관: 비밀이 아닌 것은 `state_dir/wireguard/<이름>.json`, 비밀키·PSK는 3장의 비밀 저장소. `.conf` 원문은 저장하지 않는다. 이름은 `[a-z0-9][a-z0-9_-]{0,31}`.
- 앱 `네트워크` 화면(14장)에서도 프로필을 만들고 연결한다. `.conf` 가져오기 양식은 아직 없다.

## 9. Linux 출구 노드

목표: 게이트웨이 같은 Linux 호스트가 `mesh-agent`로 메시에 붙어 태그 기기(예: `tag:exit`)로 등록되고, 출구 노드 정의의 `device`가 되어 목적지별 출구를 내보낸다(설계 3.5).
데스크톱 Linux 클라이언트는 범위 밖이다.

- `platform::linux::LinuxPlatform`: TUN(`/dev/net/tun`, `IFF_TUN|IFF_NO_PI`), 주소·경로(`ip addr replace|del`, `ip route replace|del`, 블랙홀은 `ip route replace blackhole`),
  split DNS(`resolvectl dns|domain|revert`; resolved는 링크마다 서버 묶음이 하나라 도메인별 서버는 합집합이 된다. resolved가 없으면 경고만),
  기기 쪽 방화벽(nftables `inet sumunjang_client` 테이블의 output 체인: 차단, "어댑터로만"). 명령 인자와 규칙 텍스트는 순수 함수로 시험한다(`Runner` 뒤에서 실행).
- 출구 노드 전달·SNAT: 서버가 이 기기에 준 `egress_grants`를 `mesh-gateway`의 `ExitNodeRole`이 적용한다. `nft`가 있으면 `NftBackend`(`inet sumunjang_gateway` 테이블),
  없고 `iptables-restore`가 있으면 `IptablesBackend`(`SUMUNJANG-GW`/`SUMUNJANG-GW-NAT` 체인 + FORWARD·POSTROUTING 점프 한 줄씩, IPv4·IPv6). 둘 다 계획에 있는 주소 계열의 IP 전달(sysctl)을 켠다.
  조합표가 비면 규칙을 지운다. 끊을 때(마지막 엔진이 떨어질 때) 지운다. 엔진도 조합표 밖 패킷을 어댑터로 넘기지 않는다(두 겹).
- 등록: `agent.json`에 `"requested_tags":["tag:exit"]`(서버가 허용한 태그만 붙는다), `"tun_name":"sumunjang0"`, 필요하면 `"gateway_wan":"eth0"`.
- 비밀: systemd-creds(3장). systemd 유닛 예시: `installer/linux/mesh-agent.service`.
- 다른 OS(macOS·Windows)는 조합표를 받아도 OS 전달 규칙을 적용하지 않는다(경고 한 번, 엔진 거르기만 동작).

수동 확인(root, 자동 시험에서 뺀 부분)

```bash
cargo build -p mesh-agent --release --target x86_64-unknown-linux-gnu   # 또는 aarch64-unknown-linux-gnu (Linux에서 빌드)
sudo systemctl enable --now mesh-agent
sudo mesh-agent ctl login -
ip addr show sumunjang0; ip route show dev sumunjang0
sudo nft list table inet sumunjang_gateway      # 조합표대로 accept, 나머지 drop, masquerade
sudo nft list table inet sumunjang_client
resolvectl status sumunjang0
cat /proc/sys/net/ipv4/ip_forward           # 1
sudo mesh-agent ctl disconnect             # 테이블·경로·DNS가 사라지는지
```

## 10. 남은 일

- 실제 utun/Wintun 수동 확인(6장).
- Windows WFP 방화벽(`set_firewall`은 `Unsupported`, 엔진 차단만 동작), Windows 블랙홀 경로(어댑터로 보내고 엔진이 버림).
- Windows IPC: 비관리자에게 operator를 줄지(지금은 viewer). 정한다면 콘솔 정책으로.
- 실기 확인 못 한 것: 실제 WireGuard 서버와의 연결, 실제 Linux 출구 노드(TUN·`ip`·nftables/iptables·systemd-creds·resolved). 자동 시험은 루프백 UDP의 두 WireGuard 엔진, 가짜 플랫폼·가짜 출구 노드 백엔드, 명령 생성 순수 함수까지다.
- Linux 교차 `cargo check`는 C 교차 컴파일러가 없어 `ring` 빌드 스크립트만 macOS SDK 헤더로 넘겼다(`CC_<타깃>=clang CFLAGS_<타깃>="-isystem $(xcrun --show-sdk-path)/usr/include"`, aarch64는 `-D__arm64__` 추가). Rust 코드 검사는 Linux 타깃으로 했지만 실제 Linux 빌드는 Linux에서 해야 한다.
- 표준 WireGuard: 앱의 `.conf` 가져오기 양식, 엔드포인트 이름 다시 풀기(지금은 연결할 때 한 번), 피어별 상태의 앱 표시, 규칙표 우선순위 바꾸기 IPC.
- 도메인 출구 조건(설계 3.5의 5).
- IPv6 UDP 소켓(지금은 IPv4 하나), 지역 엔드포인트는 기본 경로 쪽 주소 하나만.
- 재로그인이 필요할 때(`needs_login`) 마지막 맵으로 엔진이 계속 돈다. 자동으로 끊을지 정책이 필요하다.
- 등록 토큰(5분 1회용) 흐름, 서버 서명 메시지 검증, HTTP/2 스트림(서버도 아직 long-poll).
- macOS `os_version`.
- 설치 파일([installer.md](installer.md)): 인증서가 없어 서명·공증은 자리만 있고, Windows 설치 파일은 Windows에서 빌드 확인이 남았다. 중앙 배포는 실제 기기에서 끝까지 올려 보는 확인이 남았다(installer.md 4.6).

## 11. FortiGate SSL VPN 엔진

`crates/client/engine-fortinet`. 외부 바이너리(openfortivpn, pppd)를 쓰지 않고 순수 Rust로 붙는다. 근거는 실제 장비에서 확인한 로그인 흐름과
공개 프로토콜 설명이다. GPL 코드(openfortivpn)는 쓰지 않았다.

### 11.1 동작

1. 로그인: `POST /remote/logincheck`(`ajax=1`, `username`, `realm`, `credential`) → `SVPNCOOKIE`. 거절된 로그인은 **다시 시도하지 않는다**(계정 잠김 방지).
   게이트웨이가 2단계 인증을 요구하면(`ret=2` 또는 `tokeninfo`) 받은 `reqid`·`polid`·`grp`·`portal`·`magic`과 토큰(`code`)으로 한 번 더 보낸다.
   토큰이 없으면 `2단계 인증 토큰이 필요합니다: <게이트웨이 문구>` 오류로 끝나고, 다시 `forti_connect`에 `otp`를 넣어 연결한다.
2. 설정: `GET /remote/fortisslvpn`(세션 등록) → `GET /remote/fortisslvpn_xml?dual_stack=1`. 받은 주소(`assigned-addr`), DNS(`dns ip`, `dns-suffix`), split 경로(`split-tunnel-info/addr`)를 읽는다.
   터널 방식에 `ppp`가 없으면 연결하지 않는다.
3. 터널: 새 TLS 연결에 `GET /remote/sslvpn-tunnel`(쿠키) 뒤 바로 PPP 프레임(6바이트 머리 `길이, 0x50 0x50, PPP 길이` + `ff 03` + 프로토콜). LCP(MRU, 매직 번호. 그 밖의 선택은 Reject) → IPCP(XML 주소를 요청, Nak면 따름).
   모르는 프로토콜(IPv6CP 등)에는 LCP Protocol-Reject. RFC 1662 바이트 채우기·FCS는 쓰지 않는다(TLS가 경계를 지킨다). 받는 쪽은 `ff 03` 생략(ACFC)과 1바이트 프로토콜(PFC)도 읽는다.
4. 데이터: 어댑터 → 출발지가 받은 주소인 IPv4만 터널로. 터널 → 목적지가 받은 주소이고 **이 기기가 먼저 연 흐름의 응답**일 때만 어댑터로(연결 추적 120초, 기본 거부).
5. 생존: LCP Echo(기본 30초, `keepalive_secs`). 응답이 3번 간격 동안 없으면 끊긴 것으로 본다.
6. 다시 연결: 같은 쿠키로 터널만 다시 열고(로그인 없음), 세션이 끝났으면(401·403) 다시 로그인한다. 2단계 토큰을 쓴 연결은 다시 로그인할 수 없어 `failed`로 멈춘다.
   다시 시도해도 안 되는 오류(로그인 거절, 토큰 거절, 지문 불일치, PPP 없음, 보낼 경로 없음)도 `failed`. 백오프 2초~5분(±20%).
   끊긴 동안·`failed`에서도 규칙표 몫은 이 엔진에 남는다. 그 패킷은 버린다(원래 인터넷으로 새지 않는다). 다시 연결해서 주소·경로가 바뀌면 OS 상태를 다시 맞춘다.
7. 끊기: LCP Terminate-Request, `GET /remote/logout`, 어댑터 몫 닫기.

**규칙표(8.1과 같다)**: 엔진 ID `forti:<이름>`, 사용자 엔진(잠기지 않음). 받는 접두사 = 게이트웨이 split 경로 + 프로필 `routes`(+ split DNS를 쓸 때 경로 밖 DNS 서버 `/32`).
- **0/0은 설치하지 않는다.** 게이트웨이 경로의 `/0`·`/1`은 버린다. 경로가 없는 전체 터널이나 제외 목록(`negate`) 방식은 게이트웨이 경로를 쓰지 않고 프로필 `routes`만 보낸다(경고).
  보낼 접두사가 하나도 없으면 연결하지 않는다(로그아웃까지 한다).
- DNS: 도메인(게이트웨이 `dns-suffix` + 프로필 `dns_domains`)이 있으면 그 도메인만 게이트웨이 DNS로. 도메인 없이 서버만 있으면 전역 DNS를 바꾸지 않는다(경고). 게이트웨이가 DNS 서버를 안 주면 프로필 `dns_servers`.
- 사용자 엔진끼리는 `priority`(가져온 순서, 엔진 종류마다 따로 센다) 순. 같으면 먼저 연결한 엔진이 앞이다. 서버 규칙(sumunjang mesh)은 언제나 앞이다.

**인증서 검증**
- 기본: OS 신뢰 저장소(`rustls-native-certs`: macOS Keychain, Windows 인증서 저장소)로 체인과 이름을 검증한다. TLS 1.2 이상.
- 사내 자체 서명: 프로필 `server_cert_sha256`에 **서버(leaf) 인증서 DER의 SHA-256 지문**을 적을 때만 받는다. 그때는 체인 대신 지문을 비교하고 핸드셰이크 서명은 그 인증서 키로 검증한다.
  `pin-sha256:BASE64`(leaf 공개키 SPKI의 SHA-256)도 받는다. 이때는 인증서를 갱신해도 키가 같으면 받는다.
  체인 속 CA가 아니라 leaf만 비교한다. SHA-1 지문은 받지 않는다. **검증을 끄는 선택은 없다.** 지문이 다르면 비밀번호를 보내기 전에 끊고 다시 시도하지 않는다.
- 지문 구하기(관리자가 게이트웨이를 직접 확인한 뒤): `openssl s_client -connect <host>:443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256`

### 11.2 IPC와 CLI

| 요청 | 역할 | 응답 `data` |
|---|---|---|
| `{"cmd":"forti_list"}` | viewer | `items[]`: `profile`(이름, 순서, host, port, username, realm, 지문, `options`. **비밀번호 없음**), `connected`, `status`(연결 중이면 `phase`(`connected`/`reconnecting`/`failed`/`stopped`), `plan`(주소, 경로, DNS, 경고), 바이트·패킷, 버린 패킷 수, `reconnects`, `last_error`) |
| `{"cmd":"forti_import","name":"office","settings":{"host":"vpn.example.com","port":443,"username":"alice","realm":"","server_cert_sha256":null,"options":{"use_gateway_routes":true,"routes":[],"dns_domains":[],"dns_servers":[]},"keepalive_secs":null},"password":"…"}` | operator | `{profile, connected, reconnect_needed}`. 같은 이름이면 바꾸고 순서는 지킨다. `password`는 처음에만 필수(다시 가져올 때 생략하면 저장된 것을 쓴다). 연결 중이면 다음 연결부터 적용 |
| `{"cmd":"forti_connect","name":"office","otp":"123456"}` | operator | 연결 상태(`forti_list`의 `status`). `otp`는 게이트웨이가 요구할 때만, 저장하지 않는다. 로그인·PPP가 끝나야 답한다(최대 수십 초) |
| `{"cmd":"forti_disconnect","name":"office"}` / `{"cmd":"forti_remove","name":"office"}` | operator | `{}` (`remove`는 연결 중이면 끊고 프로필·비밀번호를 지운다) |
| `{"cmd":"forti_set_auto","name":"office","enabled":true}` | operator | `{}`. 서비스가 시작될 때 자동 연결(11.5) |

- `settings.host`는 이름이나 IP만(스킴·경로·포트 없이), 이름은 8.2와 같은 규칙(`[a-z0-9][a-z0-9_-]{0,31}`). `options.routes`에 `/0`·`/1`은 넣을 수 없다.
- 보관: `state_dir/fortinet/<이름>.json`(비밀 없음) + 비밀번호는 3장의 비밀 저장소 `forti.<이름>.password`.
  `mesh-vault`는 사용자 로그인 범위 금고(SSO 세션)라 root/SYSTEM 서비스가 연결할 때 읽을 수 없다. 그래서 같은 OS 금고의 시스템 범위인 에이전트 저장소(WireGuard 키와 같은 곳)에 둔다. 평문 저장은 없다.
- `Request`의 `Debug`에 비밀번호·토큰이 나오지 않는다(`Secret`).

```bash
printf '%s\n' "$PW" | sudo mesh-agent ctl forti import office --host vpn.example.com --user alice --dns-domain corp.example --password-stdin
sudo mesh-agent ctl forti import lab --host 192.0.2.10 --port 10443 --user alice --cert-sha256 AB:CD:...:EF --route 10.20.0.0/16   # 비밀번호 유지
sudo mesh-agent ctl forti connect office                 # 2단계: --otp 123456 또는 --otp - (표준 입력)
sudo mesh-agent ctl forti list
sudo mesh-agent ctl whereis 10.10.1.1                    # destination = {"kind":"engine","engine":"forti:office"}
sudo mesh-agent ctl forti disconnect office
```

비밀번호는 명령줄 인자로 받지 않는다(`--password`는 오류). 앱 `네트워크` 화면(14장)에서도 프로필을 만들고 연결한다.

### 11.3 시험

- 단위: 프레임 머리·분할 읽기, HDLC 주소·제어 필드와 PFC, LCP·IPCP 인코딩·디코딩과 협상(Nak/Reject/Terminate/Echo/Protocol-Reject), 터널 설정 XML, 넷마스크, 로그인 응답·HTTP(chunked) 해석, 지문 형식, 경로·DNS 계획, 프로필 보관(파일에 비밀 없음), CLI·IPC 모양.
- 통합(`engine-fortinet/tests/fake_gateway.rs`): `engine_fortinet::fake`(로컬 TLS 가짜 FortiGate)를 상대로 로그인 → XML → 터널 → LCP/IPCP → UDP 왕복, 기본 거부(먼저 열린 연결·다른 주소·다른 출발지·IPv6),
  터널 끊김 뒤 쿠키로 다시 열기와 세션 만료 뒤 다시 로그인, Terminate·로그아웃, 지문 불일치·OS 신뢰 저장소 거절·루트 검증, 로그인 거절(한 번만 시도), 2단계 토큰(없음·틀림·맞음, 세션 만료 시 `failed`), 경로 없는 전체 터널 거절.
- 에이전트(`mesh-agent/tests/forti_flow.rs`): IPC로 가져오기 → 연결 → 어댑터·경로·DNS 반영 → `whereis` → 분배기를 거친 패킷 왕복 → 끊기(모두 지움, 어댑터 닫힘) → 지우기(비밀번호 삭제).
- **실제 FortiGate에는 접속하지 않았다.** 실제 계정도 쓰지 않았다.

### 11.4 지원하지 않는 것과 실제 장비 확인이 남은 것

- **SAML 로그인 없음**: FortiGate SAML은 `/remote/saml/start` → IdP → 돌아온 `id`를 `SVPNCOOKIE`로 바꾸는 브라우저 흐름이라 앱(Tauri) 쪽 브라우저·로컬 콜백과 함께 설계해야 한다.
- 2단계 인증: 게이트웨이가 토큰 입력을 요구하는 흐름(FortiToken 앱 코드, 메일·SMS로 받은 코드)만. **FortiToken Mobile 푸시 승인(`ftm_push`)**, 클라이언트 인증서 로그인, 호스트 검사(hostcheck), 비밀번호 만료·변경 화면은 없다.
  2단계 응답 필드 이름은 공개 문서를 따랐고 실제 장비로는 확인하지 못했다.
- DTLS(UDP) 터널, 비-PPP "v2" 터널 방식(`tunnel-method value='tun'`), IPv6(IPv6CP), LCP 압축·ACCM 협상 없음. TLS 위 IPv4 PPP만.
- 제외 목록(split-exclude)과 전체 터널은 0/0 원칙 때문에 게이트웨이 경로를 쓰지 않는다(프로필 `routes`로 고른 접두사만).
- 출발지 주소: 어댑터 하나에 주소가 여럿이면(sumunjang mesh 주소 + 게이트웨이 주소) macOS는 메시 주소를 출발지로 고른다(실제 FortiGate로 확인).
  그래서 AnyConnect와 같은 작은 SNAT(`engine_mesh::snat`)로 출발지를 게이트웨이 주소로 바꿔 보내고 응답의 목적지를 되돌린다. 상태의 `snat_rewritten`에 센다. `wrong_source`는 SNAT 표가 가득 찼을 때만 는다.
- 실제 장비 확인이 남은 항목: 로그인(realm 포함)과 쿠키, 2단계 토큰, `fortisslvpn_xml`의 DNS·split 경로 형식(`dns-suffix`, `negate`), LCP·IPCP 협상과 MRU, LCP Echo 간격과 유휴 시간 초과, 쿠키로 터널만 다시 열기,
  로그아웃, OS 신뢰 저장소 검증(사내 CA)과 지문 고정, macOS utun·Windows Wintun에서의 실제 패킷 경로와 split DNS.
- AnyConnect 호환 엔진의 남은 일은 12.7.

### 11.5 자동 연결 (FortiGate·AnyConnect·AXGate)

프로필의 `auto_connect`(기본 꺼짐)를 켜면 서비스가 시작될 때 저장된 비밀번호로 연결한다(`agent/vpn_auto.rs`). CLI: `forti auto office on`, `ac auto …`, `axgate auto …`.
- 게이트웨이에 닿지 않으면 닿을 때까지 `retry_base_ms`~`retry_max_ms`로 늘려 가며 다시 시도한다. 닿은 뒤의 일시 오류는 로그인을 5번까지만 시도한다.
- 로그인 거절·2단계 인증 요구·인증서 불일치·저장된 비밀번호 없음은 **다시 시도하지 않는다**(계정 잠김 방지). 2단계 인증이 필요한 게이트웨이는 자동으로 연결할 수 없다.
- 붙기 전에는 목록의 `connected`가 `false`이고 `status`가 `{phase: "connecting"|"failed", last_error}`다. 사용자가 연결·끊기·지우기·끄기를 하면 시도를 멈춘다. 끊어도 `auto_connect`는 남아 다음 서비스 시작 때 다시 연결한다.
- AXGate는 엔진이 스스로 다시 붙으므로 켜져 있고 `reconnect_count`가 0이면 30초마다 계속 다시 붙는다(거절된 로그인은 멈춘다).
- 다시 가져와도(비밀번호 바꾸기·설정 편집) 값이 남는다. 기기마다 다른 값이라 서버와 맞추지 않는다(17장).

시험: `cargo test -p mesh-agent --test vpn_auto_flow`.

## 12. AnyConnect 호환 엔진

Cisco ASA/FTD와 ocserv 같은 AnyConnect 호환 게이트웨이에 붙는 사용자 엔진이다(`crates/client/engine-anyconnect`, 엔진 ID `ac:<이름>`).
공개 문서(IETF 개인 초안 draft-mavrogiannopoulos-openconnect, openconnect 프로토콜 설명)를 보고 Rust로 새로 썼다.
openconnect(LGPL)·sing-openconnect(GPL) 코드는 쓰지 않았고, 외부 바이너리(openconnect, vpnc-script)도 부르지 않는다.
이름은 호환 표기로만 쓴다("AnyConnect 호환").

### 12.1 쓰는 법

```bash
# 가져오기: 비밀번호는 표준 입력으로만 받는다(명령줄·셸 기록에 남지 않게).
printf '%s' "$PASS" | mesh-agent ctl ac import office --server https://vpn.example.com --user alice --group Staff
# 사내 자체 서명 인증서면 관리자에게 받은 서버 인증서 SHA-256 지문을 고정한다.
#   openssl x509 -in server.pem -noout -fingerprint -sha256  →  --pin "AB:CD:…"(64자리, ':' 허용)
printf '%s' "$PASS" | mesh-agent ctl ac import office --server vpn.corp.example:8443 --user alice --pin "AB:CD:…"
# 게이트웨이가 전체 터널(분할 경로 없음)이면 보낼 접두사를 고른다(12.3).
mesh-agent ctl ac import office --server … --user alice --route 10.0.0.0/8 --route 172.16.0.0/12 --keep-password
mesh-agent ctl ac connect office                    # 아이디·비밀번호만
printf '%s' 123456 | mesh-agent ctl ac connect office --otp -   # 2단계 토큰
mesh-agent ctl ac list
mesh-agent ctl ac disconnect office
mesh-agent ctl ac remove office                     # 프로필·비밀번호 삭제
```

프로필 필드(`state_dir/anyconnect/<이름>.json`, 비밀 없음)

| 필드 | 뜻 |
|---|---|
| `server` | `https://host[:port][/path]`(https만, 기본 포트 443). 경로는 그룹 URL(`/staff` 등) |
| `group` | 로그인 그룹. 게이트웨이 양식의 `group_list`에서 값이나 표시 이름으로 고른다(대소문자 무시). 없고 선택지가 여럿이면 연결 거절(선택지 이름을 오류에 보여 준다) |
| `username` | 아이디 |
| `server_cert_sha256` | 서버(끝) 인증서 DER의 SHA-256. 없으면 시스템 신뢰 저장소로 검증 |
| `routes` | 게이트웨이가 전체 터널일 때만 쓰는 접두사(IPv4, `/0`·`/1` 금지) |
| `dns_domains` | 게이트웨이가 DNS 도메인을 주지 않을 때 쓸 도메인 |
| `has_password` | 금고에 비밀번호가 있는가 |

### 12.2 동작

1. **로그인**(XML `config-auth`): `init`(+`group-select`, `group-access`) → `auth-request` 양식을 채운 `auth-reply` → `complete`.
   - 칸: `hidden`은 받은 값 그대로, `username`·`user`, 첫 `password` 칸은 비밀번호, 비밀번호를 보낸 뒤의 비밀번호 칸이나 `secondary_password`·`answer`·`otp` 등은 2단계 토큰, `group_list` 선택. `<opaque>`는 그대로 돌려보낸다.
   - 채울 수 없는 칸(그 밖의 글 칸, 다른 선택 칸)은 짐작하지 않고 멈춘다(틀린 값을 보내면 계정이 잠길 수 있다).
   - 비밀번호를 보낸 뒤 같은 양식이 오류와 함께(또는 같은 `auth id`로) 다시 오면 **거절로 보고 다시 시도하지 않는다.** 토큰을 보낸 뒤 또 물어도 거절.
   - 토큰이 필요한데 없으면 게이트웨이 안내문과 함께 `2단계 토큰이 필요합니다`로 멈춘다. 토큰은 한 번만 쓴다.
   - 세션: `<session-token>`, 없으면 `webvpn` 쿠키. 로그인 단계는 8번까지. 양식 `action`이 다른 호스트를 가리키면 거절.
2. **터널**: 새 TLS 연결에 `CONNECT /CSCOSSLC/tunnel`(`Cookie: webvpn=…`, `X-CSTP-MTU`=에이전트 `mtu`, `X-CSTP-Address-Type: IPv4`). 받는 머리말:
   `X-CSTP-Address`(필수, IPv4), `Netmask`, `DNS`, `Split-Include`, `Split-Exclude`(`a.b.c.d/마스크`·`/길이`), `Split-DNS`, `Default-Domain`, `Tunnel-All-DNS`, `MTU`, `DPD`, `Keepalive`.
   읽을 수 없는 값은 버리고 `warnings`에 남긴다. `X-CSTP-Content-Encoding`(압축)을 쓰자는 게이트웨이는 거절한다(압축을 청하지 않는다).
3. **프레임**: `STF\x01` + 길이(16비트) + 종류 + `0`. DATA(0), DPD 요청(3)·응답(4), 끊기(5), keepalive(7), 압축(8, 거절), 종료(9).
4. **DPD·keepalive**: 게이트웨이가 준 DPD 간격(없으면 30초) 동안 받은 것이 없으면 DPD 요청을 보내고, 2.5배 동안 없으면 끊고 다시 연결한다.
   게이트웨이의 DPD 요청에는 같은 내용으로 답한다. keepalive 간격 동안 보낸 것이 없으면 keepalive를 보낸다.
5. **다시 연결**: 처음 연결 실패는 이유와 관계없이 멈추고 `ac_connect`가 오류를 돌려준다(OS는 그대로). 한 번 열린 뒤 TCP가 끊기거나 DPD가 죽으면
   2초~60초 지수 백오프(±20%)로, **세션 쿠키로 터널만 다시 연다**(다시 로그인·토큰 없음). 쿠키가 거절되거나(401/403) 게이트웨이가 끊기(5)·종료(9)를 보내면 다시 로그인한다.
   다시 로그인이 거절되거나 2단계 토큰을 물으면 `failed`로 멈춘다. 이때도 엔진의 대역은 규칙표에 남고 패킷은 버린다(**새지 않는다**). `ac_disconnect`로 푼다.
6. **들어오는 패킷**: 목적지가 터널 주소이고 이 기기가 먼저 연 흐름의 응답일 때만 어댑터에 쓴다(연결 추적 120초, 표준 WireGuard와 같음). 게이트웨이 쪽이 새 연결을 열 수는 없다.
7. **출발지 주소**: 어댑터 하나에 엔진 주소가 여럿 붙으므로 OS가 다른 엔진 주소(예: 메시 주소)를 출발지로 고를 수 있다. 엔진이 IPv4 출발지를 터널 주소로 바꾸고
   응답의 목적지를 되돌린다(작은 SNAT, RFC 1624 체크섬 고침). 상태의 `counters.snat_rewritten`에 센다.
8. **끊기**: 게이트웨이에 끊기(5) 프레임을 보내고 TLS를 닫는다. 마지막 엔진이면 에이전트가 경로·DNS를 지우고 어댑터를 닫는다.

### 12.3 경로·DNS와 0/0

- 분할 경로(`Split-Include`)가 있으면 그것만 규칙표에 낸다. `/0`·`/1`은 분할 경로로 치지 않는다.
- `Split-Exclude`와 **게이트웨이 자신의 주소(/32)**는 뺀다. 게이트웨이로 가는 TLS가 터널 안으로 들어가는 고리를 막는다(사용자 접두사 안에 있어도 뺀다).
- **분할 경로가 없으면(게이트웨이가 모든 트래픽을 원함) 0/0을 설치하지 않는다.**
  - 프로필 `routes`가 있으면 그 접두사만 보낸다(`tunnel_all: true`, 경고). 없으면 **연결을 거절**하고 게이트웨이에 끊기를 보낸다.
  - 이유: 원칙 4(기본 거부)와 3.5(0/0을 보내지 않는다)를 사용자 엔진에도 같게 적용한다(표준 WireGuard 8.2와 같은 판단). 받아들이고 경고만 하면 사내 VPN 하나가
    모든 트래픽을 가져가 sumunjang mesh 출구 규칙의 `direct`·장애 동작과 섞이고, 사내 게이트웨이가 개인 트래픽을 보게 된다. 거부만 하면 전체 터널 게이트웨이를 못 쓰므로
    사용자가 보낼 대역을 명시해 고르게 했다. 분할 경로를 주는 게이트웨이에는 `routes`를 쓰지 않는다(넓힐 수 없다).
- 서버 규칙(sumunjang mesh, 잠김)이 먼저다. 사용자 엔진끼리는 `priority`(가져온 순서, WireGuard와 같은 수 공간), 같으면 붙은 순서. 앞줄이 덮은 부분은 뒷줄에서 뺀다(8.1).
- DNS는 도메인 단위 split DNS만: `Split-DNS` → `Default-Domain` → 프로필 `dns_domains` 순으로 도메인을 고르고 `X-CSTP-DNS` 서버로 보낸다.
  도메인이나 서버가 없으면 DNS를 바꾸지 않는다. `Tunnel-All-DNS: true`도 전역 DNS를 바꾸지 않는다(경고).
- 받은 주소는 /32로 어댑터에 붙인다(넷마스크의 대역은 경로로 쓰지 않는다).

### 12.4 서버 인증서와 비밀

- **기본**: 시스템 신뢰 저장소(`rustls-native-certs`: macOS Keychain, Windows 인증서 저장소, Linux CA 묶음)로 사슬·이름·만료를 검증한다.
- **사내 자체 서명**: 프로필에 끝 인증서 SHA-256 지문을 고정할 때만 허용한다. 고정하면 그 지문인 인증서만 받는다(사슬·이름·만료는 보지 않고 TLS 서명 검증은 한다).
  고정한 지문과 다르면 시스템이 믿는 인증서여도 거절한다. 검증을 끄는 선택은 없다. 인증서 오류는 다시 시도하지 않는다. SHA-1 지문은 받지 않는다.
- TLS: rustls(ring), TLS 1.2/1.3, ALPN `http/1.1`. 로그인 POST마다 새 연결을 열고 닫는다. 응답 본문은 1MiB로 자른다. XML은 DTD를 받지 않는다(외부 엔티티 없음).
- **비밀번호**: 엔진 crate는 `mesh_vault::Vault` trait으로만 다룬다(키 `ac.<이름>.password`). 에이전트는 자기 비밀 저장소(3장: Keychain System / DPAPI LocalSystem / systemd-creds)를
  이 trait으로 감싼 `SecretVault`를 넘긴다. `mesh_vault::native()`(사용자 Keychain·DPAPI CurrentUser)는 root/SYSTEM 서비스의 범위와 맞지 않아 쓰지 않았다. 평문 저장은 없다.
- 2단계 토큰은 저장하지 않는다. 비밀번호·토큰·세션 쿠키는 `Debug`·로그·오류 문구에 나오지 않는다.

### 12.5 상태(`ac_list`의 `status`, `ac_connect` 응답)

`state`(`connecting`/`connected`/`reconnecting`/`failed`/`stopped`), `gateway`(연결한 주소), `address`, `routes`(규칙표에 낸 것), `excluded`, `dns`, `tunnel_all`, `mtu`·`dpd_secs`·`keepalive_secs`(게이트웨이 값),
`connected_secs`, `reconnects`, `last_error`, `warnings`, `counters`(보낸·받은 패킷·바이트, DPD 보냄·답함, keepalive, SNAT), `drops`(터널 내려감, 대기열 가득, 깨진 패킷, 다른 목적지, 먼저 열지 않은 흐름).

### 12.6 시험

- 단위: XML 양식 해석·답(그룹, 비밀번호, 토큰, 거절, SAML 감지, XXE 거절), `X-CSTP-*` 해석, 프레임 자르기, 경로 계획(제외·게이트웨이·0/0), SNAT 체크섬, 지문 형식, 프로필 보관(디스크에 비밀번호 없음).
- 통합(`engine-anyconnect/tests/fake_gateway.rs`): `fake-gateway` 기능의 가짜 게이트웨이(로컬 TLS, rcgen 자체 서명, 지문 고정)를 상대로
  로그인(그룹+비밀번호+토큰) → 터널 → 패킷 왕복(SNAT 포함) → 게이트웨이 DPD에 답 → 엔진 keepalive·DPD → TCP 끊김 뒤 쿠키로 다시 연결 → DPD 무응답 뒤 다시 연결 → 정지(끊기 프레임).
  게이트웨이가 세션을 끝내면 토큰이 없어 `failed`로 막히는 것, 틀린 비밀번호를 한 번만 보내는 것, 지문 불일치·시스템 저장소 거절, 토큰 없음, 전체 터널 거절과 `routes` 대체.
- 에이전트(`mesh-agent/tests/anyconnect_flow.rs`): IPC 가져오기 → 토큰 없는 연결 실패(OS 그대로) → 연결 → 어댑터 주소·경로·split DNS·`whereis` → 패킷 → 끊기(OS 정리) → 지우기(비밀 삭제).
- **실제 게이트웨이에는 접속하지 않았다.**

### 12.7 지원하지 않는 것과 남은 일

- **DTLS**: 없다. TLS 위 CSTP만 한다(`X-DTLS-*` 머리말을 보내지 않으므로 게이트웨이도 DTLS를 제안하지 않는다). UDP 경로가 없어 지연·처리량이 TCP-over-TCP 수준이다. DTLS 1.2(PSK)/Cisco 옛 DTLS는 남은 일.
- **SAML/SSO**(`sso-v2-login`, 외부 브라우저·웹뷰): 없다. 감지해서 `SAML(SSO) 로그인은 아직 지원하지 않습니다`로 멈춘다. 앱(웹뷰 또는 외부 브라우저 + `acSamlv2Token` 쿠키)과 함께 해야 한다.
- 인증서 로그인(클라이언트 인증서, MCA), CSD/호스트 검사(`csd` 스크립트), 압축(LZS/LZ4/deflate), IPv6 터널 주소·IPv6 분할 경로, 프록시.
- 토큰 칸 이름은 흔한 것만 안다(`secondary_password`, `answer`, `otp`, `token`, `passcode`, `verification_code`, 또는 비밀번호를 보낸 뒤의 비밀번호 칸). 그 밖의 글 칸은 멈춘다.
- 다시 로그인에 2단계 토큰이 필요하면 `failed`로 멈춘다(앱이 토큰을 다시 물어 `ac_connect`를 부르는 흐름이 필요하다).
- 엔진이 멈추지 않고 `failed`인 동안은 그 대역이 막힌다(의도: 새지 않게). 앱에서 보여 주고 끊게 하는 화면이 필요하다.
- 게이트웨이 주소는 이 엔진의 규칙에서만 뺀다. sumunjang mesh 출구 규칙이나 다른 사용자 엔진이 그 주소를 덮으면 고리가 생길 수 있다(경로 바인딩 기반 조정은 남은 일).
- TCP 쓰기 중에는 읽지 않는다(한 연결에서 읽기·쓰기를 번갈아 한다). 게이트웨이가 오래 읽지 않으면 DPD로 끊긴다.
- 앱 `네트워크` 화면(14장)에서도 프로필을 만들고 연결한다. 인증 코드(OTP)는 연결할 때 대화상자로 받는다.
- **실제 장비 확인이 남은 항목**: Cisco ASA/FTD와 ocserv에 대한 로그인 양식(그룹 선택, 2단계 RADIUS/OTP 양식 이름, 오류 문구), `session-token`/`webvpn` 쿠키 동작,
  분할 경로·DNS 머리말 실제 값, DPD·keepalive 간격과 세션 재사용(쿠키로 터널 다시 열기) 허용 여부, 끊기 프레임 형식, 실제 utun/Wintun에서의 출발지 주소 선택과 SNAT.
## 13. AXGate SSL VPN 엔진

`crates/client/engine-axgate`. Rust로 새로 구현했고 외부 바이너리나 벤더 클라이언트를 쓰지 않는다.
근거는 공식 클라이언트 1.6.12의 **정적 분석**이다(로그인 형식만 실제 서버 응답으로 확인).
정적 분석으로만 얻은 부분은 미검증이다(13.6). **실제 사내 게이트웨이에 붙여 본 적은 없다.**

### 13.1 흐름

1. 로그인(HTTPS, Setup URL, 기본 `https://<host>:8882/`): `GET /key.cgi` → 비밀번호를 PBKDF2-HMAC-SHA256(서버 키, 앞 8글자 솔트, 1000회) 키로 AES-256-CBC(IV 0, 0 채움) 후 base64 →
   `POST /user_v3.cgi`(`username`, `password`, `authtype=2`, `purpose=3`). 200 + `sid` 쿠키가 성공. **거절(400과 `login_failcnt`·`blockremain`·`failreason` 쿠키)은 다시 시도하지 않는다**(잠금을 늘리지 않게).
2. 터널 TCP(`host:port`) + TLS(`tls_tunnel`, 기본). TLS가 아니면 헤더 4..20을 encryption·transport 두 겹으로, 본문을 transport로 "Evp" 변환한다.
3. 등록(20바이트 헤더, type 0, subtype 3=TLS / 1=버전 4 / 5=버전 5, h2 = 가상 MAC 뒤 4바이트, h3 = `convertKey(VPN Key)`). 응답 h2 앞 4바이트로 서버 MAC(`CA:FE:…`)을 만든다.
4. 하트비트(type 2) 주기 전송, 응답이 `heartbeat_timeout_secs` 동안 없으면 끊긴 것으로 본다.
5. 터널 안 DHCP(레이어 2 터널): DISCOVER/REQUEST는 브로드캐스트, T1(임대 절반)에 갱신, 끊을 때 RELEASE. `static_address`가 있으면 건너뛴다.
6. 데이터(type 4, subtype 8): 이더넷(서버 MAC ← 가상 MAC, `08 00`, IP, FCS 4바이트). 받으면 IPv4를 꺼내고, 내 주소를 묻는 ARP에는 답한다.
7. 끊기: DHCP RELEASE → 탈퇴(type 1) → 터널 닫기.

### 13.2 기본 원칙 적용

- **기본 거부**: 들어오는 패킷은 목적지가 내 주소이고 **이 기기가 먼저 연 흐름의 응답**일 때만 어댑터에 쓴다(연결 추적 120초, WireGuard 엔진과 같음).
  나가는 패킷의 출발지가 받은 주소가 아니면(OS가 메시 주소를 고른 경우) 작은 SNAT(`engine_mesh::snat`)로 바꿔 보내고 응답을 되돌린다(`counters.snat_rewritten`). IPv6는 나르지 않는다(이더타입 0800만 확인됨).
- **0/0 설치 금지**: 규칙표에는 프로필 `routes` + DHCP 옵션 121 경로 + 같은 서브넷만 낸다(`use_dhcp_routes`, 기본 true). 0/0과 /1은 프로필에서 거부하고 DHCP에서 오면 버린다. DHCP 라우터(옵션 3)는 기본 경로로 쓰지 않는다.
- **전역 DNS를 바꾸지 않는다**: 도메인(프로필 `dns_domains` + DHCP 옵션 15)이 있을 때만 그 도메인을 터널 DNS(프로필 `dns_servers` 또는 DHCP 옵션 6)로 보내는 split DNS.
- **서버 규칙이 먼저**: 사용자 엔진이다(`axgate:<이름>`, 잠기지 않음). 서버 규칙(sumunjang mesh)과 겹치는 부분은 서버 쪽으로 간다(8.1과 같음).
- 연결되기 전·끊긴 뒤에는 규칙을 내지 않는다(주소도 내려놓는다). `reconnect_count`만큼 다시 시도하고, 그래도 안 되면 `failed`로 남는다(`connect`를 다시 부르면 새로 띄운다).

### 13.3 서버 인증서 검증

- 기본은 **OS 신뢰 저장소**(rustls + `rustls-native-certs`)로 체인과 이름을 검증한다. 로그인 HTTPS와 TLS 터널이 같은 정책을 쓴다.
- 자체 서명 서버는 프로필 `server_cert_sha256`에 **끝 인증서 DER의 SHA-256 지문**을 고정한다(`AB:CD:…`, `sha256:` 접두사·구분자 없는 64자도 받음).
  `pin-sha256:BASE64`(끝 인증서 공개키 SPKI의 SHA-256)도 받는다.
  고정하면 그 인증서(SPKI면 그 키)만 받는다(시스템이 신뢰하는 다른 인증서도 거절). 핸드셰이크 서명은 그대로 검증한다.
- **검증을 끄는 옵션은 없다.** Setup URL도 `https://`만 받는다(평문 http 로그인은 서버 키를 엿본 쪽이 비밀번호를 풀 수 있어 막았다).
- 지문 확인: `openssl s_client -connect <서버>:8882 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256`(서버 관리자에게 받은 값과 대조할 것).

### 13.4 프로필과 비밀

프로필(비밀 없음)은 `state_dir/axgate/<이름>.json`. 이름 규칙은 WireGuard와 같다(`[a-z0-9][a-z0-9_-]{0,31}`).

| 필드 | 기본값 | 뜻 |
|---|---|---|
| `host`, `port` | 필수 | VPN 서버와 터널 포트(공식 `vpnServerPort`, 기본값을 몰라 필수) |
| `username` | 필수 | |
| `tls_tunnel` | `true` | 터널 TLS. `false`면 `tunnel_key` 비밀이 필요하다 |
| `setup_url` | `https://<host>:8882/` | 로그인 주소(https만) |
| `server_cert_sha256` | 없음 | 인증서 지문 고정(13.3) |
| `virtual_mac` | 가져올 때 `CA:FE`+난수 | 터널 안 MAC. 다시 가져와도 유지 |
| `tunnel_version` | `4` | 서버 `TunnelVer`. 5는 미검증 |
| `encryption`, `transport` | `{"type":"aes","key_size":128}` | 비 TLS 터널 암호. AES만 구현(3DES·SEED·ARIA·LEA는 거부) |
| `routes` | `[]` | 규칙표에 더할 접두사(`/0`·`/1` 거부) |
| `use_dhcp_routes` | `true` | DHCP 경로·서브넷을 규칙표에 더함 |
| `dns_domains`, `dns_servers` | `[]` | split DNS |
| `static_address` | 없음 | 고정 주소(DHCP 생략) |
| `heartbeat_secs`, `heartbeat_timeout_secs` | `10`, `30` | |
| `reconnect_count`, `reconnect_secs` | `0`, `1` | 터널 끊김만 다시 시도(로그인 거절은 안 함) |

비밀은 **`mesh_vault::Vault`** 로 저장한다. 에이전트는 이 금고를 3장의 System 범위 비밀 저장소(macOS System Keychain, Windows DPAPI LocalSystem, Linux systemd-creds) 위에 얹는다
(`mesh-vault`의 기본 구현은 사용자 범위라 특권 서비스에는 쓰지 않는다). 이름은 `axgate.<이름>.password`, `.vpn_key`, `.tunnel_key`. **평문 파일은 없다.**
다시 가져올 때 `secrets`를 비우면 저장된 값을 그대로 쓴다. 첫 가져오기에는 `password`와 `vpn_key`가 필요하다.

### 13.5 IPC와 CLI

요청 갈래는 하나(`{"cmd":"axgate","op":…}`)다.

| `op` | 역할 | 인자 | 응답 `data` |
|---|---|---|---|
| `list` | viewer | | `items[]`: `profile`(비밀 없음), `connected`, `status` |
| `status` | viewer | `name` | `{connected, status}` — `phase`(`signing_in`/`tunneling`/`dhcp`/`connected`/`reconnecting`/`failed`/`stopped`), `last_error`, 주소, 서버 MAC, 경로, DNS, 임대 남은 시간, 계수(보낸·받은 패킷, 하트비트, 버린 이유별) |
| `import` | operator | `name`, `profile`, `secrets`(`password`, `vpn_key`, `tunnel_key`, 모두 선택) | `{profile, connected}`. 연결 중이면 다시 연결 |
| `connect` / `disconnect` | operator | `name` | 상태 / `{}`. 연결은 뒤에서 진행된다(`status`로 본다) |
| `remove` | operator | `name` | `{}` (끊고 프로필·비밀을 지운다) |

```bash
cat > office.json <<'JSON'
{"profile": {"host": "vpn.example.com", "port": 10443, "username": "me",
             "server_cert_sha256": "AB:CD:…", "dns_domains": ["corp.example"]},
 "secrets": {"password": "…", "vpn_key": "…"}}
JSON
mesh-agent ctl axgate import office office.json   # 또는 '-'로 표준 입력(비밀번호를 명령줄에 남기지 않는다)
rm office.json
mesh-agent ctl axgate connect office
mesh-agent ctl axgate status office
mesh-agent ctl whereis 10.88.3.3                   # {"kind":"engine","engine":"axgate:office"}
mesh-agent ctl axgate disconnect office
```

앱 `네트워크` 화면(14장)에서도 프로필을 만들고 연결한다.

### 13.6 미검증 프로토콜 부분

| 부분 | 지금 구현 | 근거 |
|---|---|---|
| 로그인 성공 | 형식은 실제 서버가 알아들음(없는 계정 → `Failed to login`) | 올바른 계정으로 성공한 적 없음 |
| `real_mac`, `dev_info`, OTP·GOTP, `login_method.cgi` | 보내지 않음 | 형식 모름 |
| `sid`와 터널의 관계 | 로그인 성공 확인에만 씀 | 등록 헤더에 `sid` 자리가 보이지 않음 |
| 로그인 → 터널 순서 | 로그인 먼저(Setup URL 분석) | 분석 일부는 "터널 안에서 인증 서버 로그인"이라고도 적음. 터널 안 인증 서버(`authServerAddress`)는 쓰지 않음 |
| 프레임 경계 | 데이터만 본문(헤더 크기 필드), 나머지는 헤더만 | 추정 |
| 등록 외 메시지의 h2/h3/h4/h5 | 등록과 같이 채움 | 추정 |
| 사전 연결(type 8, subtype 2) | 보내지 않음 | 언제 쓰는지 모름 |
| 서버 MAC | 등록 응답 h2 앞 4바이트(TLS면 평문, 아니면 두 겹 복호 후) | 비 TLS만 분석됨 |
| 비 TLS 터널 키 | 관리자가 준 `tunnel_key`(공식 클라이언트는 바이너리 고정 값 `__szKey`) | 값이 문서에 없음 |
| "Evp" 변환 | 디컴파일대로(16의 배수면 마지막 블록 두 번) | AES만 읽음 |
| 버전 5 키 재료 | 응답 2..4 ‖ 12..16의 SHA-256 | 바이트 위치 불확실 |
| GCM/CCM, 3DES·SEED·ARIA·LEA | 미구현(설정에서 거부) | 세부 모름 |
| 이더넷 FCS | 표준(반사 CRC32, 작은 끝) | "비트 순서를 뒤집어"만 확인 |
| DHCP | 표준 클라이언트, 브로드캐스트 플래그, 옵션 1·3·6·15·51·54·121 | "DHCP로 받는다"만 확인 |
| 하트비트 응답 | 서버가 type 2로 답한다고 봄(아무 프레임이나 받으면 살아 있음) | 추정 |
| `convertKey` 문자 집합 | 1..=8자 16진수면 수, 아니면 워드 합 | 판정 추정 |

### 13.7 시험

- 단위: 비밀번호 암호화(Go·openssl·Python 값), PBKDF2, Evp 왕복과 모양, `convertKey`, 헤더 배치, 코덱(평문·두 겹), 이더넷·ARP·UDP, DHCP 메시지·옵션 121, 지문 문법, 프로필 검사, 금고 저장.
- 통합(`engine-axgate/tests/fake_gateway.rs`): 로컬 TLS 가짜 AXGate 서버(`fake-server` 기능)를 상대로 로그인 → 등록 → DHCP → 경로·DNS → 패킷 왕복 → 기본 거부 → ARP → 끊기(RELEASE·탈퇴).
  TLS 터널(지문 고정)과 비 TLS 터널(터널 키), OS 신뢰 저장소 기본(자체 서명 거부), 틀린 지문, 로그인 거절(한 번만 시도), 하트비트 시간 초과와 다시 붙기.
- 에이전트(`mesh-agent/tests/axgate_flow.rs`): IPC로 가져오기(0/0·비밀 없음 거부) → 목록(비밀 없음) → 연결 → OS 경로·DNS·`whereis` → 어댑터 패킷 왕복 → 끊기(어댑터 닫힘) → 지우기(비밀 삭제).
- 가짜 서버는 **이 구현이 이해한 프로토콜**을 흉내 낸다. 실제 장비와 맞는지는 확인하지 못한다.

### 13.8 실제 장비로 확인할 것

1. 공식 클라이언트 접속 중 패킷 캡처(TLS 터널이면 TLS 키 로그 또는 비 TLS 설정)로 11.6 표를 한 번에 대조.
2. 올바른 계정으로 로그인 성공(`sid`), 그 뒤 터널 등록이 `sid` 없이 되는지.
3. 서버의 `TunnelVer`·`TunnelMode`·암호 설정(사내 서버는 AES-256로 알려짐)과 터널 포트.
4. 등록 응답·하트비트 응답·탈퇴의 실제 바이트, DHCP가 주는 옵션(경로 121, DNS, 도메인).
5. macOS utun / Windows Wintun에서 실제 경로·split DNS(6장 수동 확인과 같은 방법).

## 14. 앱 네트워크 화면

화면: `web/app/src/routes/Network.svelte`.
- **VPN 연결**: 다섯 엔진(`forti_list`·`ac_list`·`axgate list`·`wg_list`·`tailscale list`)의 목록을 규칙표 순서(priority)로 합쳐 보인다. 연결·인증 코드로 연결(FortiGate·AnyConnect)·끊기·지우기(확인 대화상자). agent가 돌 때 4초마다 다시 읽는다.
- **규칙표**: agent `routes`의 `rules`. 회사 규칙(잠김)이 앞에 온다. 어댑터가 없으면 비어 있다.
- **이 주소는 어디로 가나요?**: agent `whereis`.
- 앱은 Tauri 명령 `vpn_call`로 IPC 요청을 그대로 넘긴다. 단 `status`·`connect`·`disconnect`·`login`·`logout`(메시 자체 제어)은 거절한다(`commands.rs`의 `vpn_request_allowed`).
- **자동 연결**: FortiGate·AnyConnect·AXGate 항목의 스위치(11.5).
- **Tailscale·Headscale 추가**: 이름(기본 `tailscale`), tailnet 기기 이름(비우면 이 기기 이름), 선택으로 제어 서버 주소(Headscale)와 사전 인증 키를 받아
  `tailscale add` 후 바로 연결한다. 키를 넣으면 로그인 창을 열지 않는다. 로그인을 기다리는 항목에서도 **인증 키로 등록**할 수 있다.
  로그인이 필요하면 항목에 "로그인 필요"와 **로그인 열기**를 보이고, 링크가 나오는 대로 한 번 브라우저로 연다. 링크는 화면이 넘기지 않고
  앱 명령 `ts_open_login`이 agent 상태에서 직접 읽어 https 주소와, 프로필의 제어 서버와 같은 곳의 http 주소만 연다.
- **내 라우팅 규칙**: 대역(CIDR)과 보낼 곳(직접 또는 이 기기의 VPN 프로필)을 추가·수정·삭제한다. 보낼 VPN이 연결돼 있지 않으면 "쓰지 않음"으로 보인다.
  agent `user_routes`(16장). 같은 계정의 다른 기기와 맞춘다(17장).
- **다른 기기에서 쓰는 프로필**: 서버에는 있고 이 기기에는 없는 FortiGate·AnyConnect·AXGate 프로필. **가져오기**는 비밀번호(AXGate는 VPN Key도)를
  받아 이 기기 agent에 가져온다. **목록에서 빼기**는 서버 목록에서 지운다.
- **원격접속 저장 비밀번호 목록**: 어느 연결에 비밀번호가 저장됐는지는 앱 폴더 파일(`term-saved-<계정>.json`, 비밀 아님)에 둔다. 팀 ID 없는
  서명(자체 서명·임시 서명)의 앱은 키체인 파티션이 빌드마다 바뀌어 키체인을 읽을 때마다 macOS가 비밀번호를 묻는다. 그래서 화면을 열 때는
  키체인을 읽지 않고, 저장된 비밀번호로 접속할 때만 읽는다(Developer ID로 서명하면 빌드가 바뀌어도 묻지 않는다).

## 15. Tailscale 엔진

이미 있는 Tailscale tailnet(SaaS 또는 자체 호스팅 제어 서버)에 이 기기를 노드로 붙인다. 원격 기기(서브넷 라우터 등)는 아무것도 바꾸지 않는다.
- 엔진: `crates/client/engine-tailscale`(Rust). tsnet 보조 프로그램 `sumunjang-tailscale`(Go, `crates/client/engine-tailscale/helper/`)을 띄워 표준 입출력 틀(`[종류][길이 4바이트][내용]`, 1=IP 패킷, 2=JSON 상태·명령)로 패킷과 상태를 주고받는다.
  보조 프로그램은 OS 어댑터·경로·DNS를 건드리지 않는다. 어댑터와 규칙표는 다른 사용자 엔진처럼 agent가 맡는다(엔진 ID `ts:<이름>`).
- 받을 대역: 연결(`running`)일 때 피어의 tailnet 주소(/32)와, `accept_routes`면 피어가 알린 서브넷 경로(IPv4, /0·/1 제외).
- 기본 거부: tailnet 쪽이 먼저 여는 연결은 버리고 이 기기가 연 흐름의 응답만 들인다. OS가 다른 어댑터 주소를 출발지로 고르면 tailnet 주소로
  바꾼다(SNAT, `engine_mesh::snat`).
- 로그인: 처음에는 상태에 `auth_url`이 나온다(앱이 연다). 노드 키는 `<state_dir>/tailscale/<이름>.node/`(0700, root/SYSTEM)에 남아 그 뒤로는
  로그인 없이 붙는다. 대신 `connect`에 사전 인증 키(`auth_key`)를 넘기면 로그인 창 없이 등록한다.
  키는 보조 프로그램의 표준 입력 첫 틀(`--auth-key-stdin`)로 한 번만 가고, 저장·기록하지 않으며 명령줄·환경 변수에도 남지 않는다.
- Headscale: `control_url`에 제어 서버 주소를 넣는다. 관리자가 만든 키(`headscale preauthkeys create`)로 등록하거나, OIDC를 쓰는 서버면 로그인 링크로 등록한다.
  OIDC가 없으면 링크는 관리자가 서버에서 실행할 등록 명령을 보여 준다. 노드 키는 등록한 서버의 것이라 `control_url`을 바꾸면 노드 상태를 지우고 새로 등록한다.
- 자동 연결: 연결하면 프로필의 `auto_connect`가 켜져 서비스가 다시 시작될 때 다시 연결한다. 사용자가 끊으면 꺼진다.
- 보조 프로그램이 끝나면 대역을 빼고 1초부터 30초까지 늘려 가며 다시 띄운다(`restarts`).
- 위치: agent 실행 파일 옆(`/Library/Sumunjang/sumunjang-tailscale`, `C:\Program Files\Sumunjang\sumunjang-tailscale.exe`). 설정 `tailscale_helper`로 바꿀 수 있다.
  설치 파일(pkg, 앱 번들 안 agent, Windows 설치 파일)이 함께 넣는다. 빌드: `crates/client/engine-tailscale/helper/build.sh <출력> [GOOS] [GOARCH]`(Go 필요).

IPC(`{"cmd":"tailscale","op":…}`)와 CLI(`mesh-agent ctl tailscale …`):

| op | 역할 | 설명 |
|---|---|---|
| `list` | viewer | 프로필과 상태(`phase`: starting·needs_login·connecting·running·restarting·stopped, `auth_url`, `self_name`, `addresses`, `routes`, `peers`, 카운터) |
| `add` | operator | `name`, 선택 `hostname`·`control_url`·`accept_routes`. 같은 이름이면 바꾸고, 연결 중이면 다시 연결 |
| `connect`·`disconnect` | operator | 연결·끊기. `connect`는 선택 `auth_key`(CLI: `connect <이름> --auth-key-stdin`). 이미 등록돼 있으면 키를 쓰지 않는다 |
| `login`·`logout` | operator | 로그인 링크 새로 받기, tailnet에서 로그아웃 |
| `remove` | operator | 끊고 프로필과 노드 상태 폴더를 지운다 |

시험: `cargo test -p engine-tailscale`(가짜 보조 프로그램), 보조 프로그램 폴더에서 `go test .`(시험용 제어 서버에 키로 등록), `cargo test -p mesh-agent --test tailscale_flow`.
실제 Tailscale SaaS tailnet으로 확인했다: 로그인 링크 → 연결 → 서브넷 라우터 뒤 여러 대역으로 TCP 연결.

## 16. 내 라우팅 규칙 (`user_routes`)

사용자가 앱에서 정한 규칙. `<state_dir>/user-routes.json`에 두고 서비스를 다시 시작해도 남는다. 같은 접두사는 하나다.
규칙표 자리는 8.1의 5번. `/0`·`/1`과 sumunjang mesh(`mesh`)로 보내는 규칙은 받지 않는다. 256개까지.

| op | 역할 | 설명 |
|---|---|---|
| `list` | viewer | `items: [{prefix, via, active}]`. `active`는 그 엔진이 붙어 있는가(`direct`는 늘 true) |
| `put` | operator | `prefix`, `via`(`direct` 또는 `forti:이름`·`ac:이름`·`axgate:이름`·`wg:이름`·`ts:이름`), 선택 `old_prefix`(접두사를 바꿀 때 원래 규칙). 주소만 쓰면 /32 |
| `remove` | operator | `prefix` |
| `replace` | operator | `items`: 목록 전체를 바꾼다(앱이 서버와 맞춘 결과) |

바뀌면 바로 OS 경로와 분배기에 반영한다. 시험: `cargo test -p mesh-agent --test tailscale_flow user_routes_add_edit_remove_and_apply`.

## 17. 개인 설정 서버 맞추기 (앱)

앱(`apps/sumunjang-app/src/prefs_sync.rs`)이 개인 원격접속 연결, VPN 프로필, 내 라우팅 규칙을 서버(`/api/v1/me/prefs/{kind}`, 설계 3.10)와 맞춘다.
- **언제**: 앱 시작, 로그인 직후, 원격접속·네트워크 화면을 열 때, 이 기기에서 바꾼 직후(연결 추가·수정·삭제, VPN 프로필 추가·지우기, 규칙 바꾸기).
  뒤에서 맞춰 이 기기가 바뀌면 `prefs-synced` 이벤트로 화면이 다시 읽는다.
- **합치기**: 항목은 키(연결 = 노드 id, VPN = `엔진:이름`, 규칙 = 접두사)로 구분한다. 지난번 맞춘 상태(`<앱 폴더>/prefs-sync-<계정>.json`)와 이 기기,
  서버를 견주어 한쪽만 바꿨으면 그쪽, 둘 다 바꿨으면 이 기기 쪽을 쓴다. 한쪽이 지웠고 다른 쪽이 그대로면 지운다. 서버가 409를 주면 다시 읽어 합친다.
- **연결 트리**는 항목마다 부모 id와 순서를 붙여 편다. 부모 폴더가 지워졌거나 고리가 생기면 맨 위로 옮긴다.
- **비밀은 올리지 않는다**: VPN은 설정만(순서·비밀 유무·자동 연결·Tailscale 기기 이름은 기기마다 달라 뺀다). 다른 기기에서 온 Tailscale 프로필은 바로 만들고,
  FortiGate·AnyConnect·AXGate는 비밀번호가 있어야 해서 "다른 기기에서 쓰는 프로필"로 보인다. 이미 있는 프로필의 설정이 바뀌면 저장된 비밀을 그대로 두고
  다시 가져온다. 다른 기기에서 지운 프로필은 지우되, 연결 중이면 남긴다. 표준 WireGuard(`.conf`에 비밀키가 있다)는 맞추지 않는다.
- 서버도 비밀처럼 보이는 키에 값이 있으면 거절한다(`mesh_prefs::find_secret`).
