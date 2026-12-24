# 통합 서버 설정 (`mesh-server.json`)

`sumunjang-server --config /etc/sumunjang/mesh-server.json`이 읽는 JSON 파일이다.
구현: `apps/sumunjang-server/src/config.rs`(`ServerConfig`), `crates/server/mesh-edge/src/config.rs`(`EdgeConfig`).
모든 항목에 기본값이 있고, 모르는 필드는 오류로 막는다(오타 방지). SSO 세부 설정(앱, 관리자, MFA, 로그인 보호 등)은
이 파일이 아니라 `data_dir/identity/sso-config.json`에 있고 콘솔의 **설정 → SSO 서버 설정**에서 바꾼다
([identity/config-reference.md](identity/config-reference.md)).

배포 예시: [deploy/linux/mesh-server.example.json](../deploy/linux/mesh-server.example.json). 설치 스크립트(Linux·macOS·Windows)는 설정이 없을 때 도메인·이메일을 받아 이 파일을 만든다([server-install.md](server-install.md)).

## 검사

`sumunjang-server --config FILE --check-config`는 파일을 읽어 검사만 하고 끝낸다(systemd `ExecStartPre`, 설치 스크립트의 설치·업데이트 전 검사). 서버도 시작할 때 같은 검사를 한다.

그 밖의 명령줄: `--log-file FILE`(표준 출력 대신 파일에 이어 쓴다. Windows 서비스가 쓴다), `--service`(Windows 서비스 진입점), `--init-admin ID`·`--has-admin`(설치 스크립트가 첫 관리자를 만들 때). 자세히는 `sumunjang-server --help`와 [server-install.md](server-install.md).

| 규칙 | 이유 |
|---|---|
| `edge`가 있으면 `listen`은 루프백 | 평문 리스너에는 콘솔·관리 API를 포함한 **모든 경로**가 걸린다. 공인 주소에 열면 리스너 분리(설계 3.9)가 무너진다 |
| `edge.tailnet_bind` ≠ `edge.public_bind` | 같으면 관리 경로가 공개된다 |
| ACME 도메인은 올바른 호스트 이름, 연락처는 `mailto:…@…` | 배포 예시의 자리표시자(`MESH_DOMAIN`, `OPS_EMAIL`)를 채우지 않으면 시작하지 않는다 |
| (경고) `public_url` 호스트가 ACME 도메인에 없음 | 클라이언트가 인증서 이름 오류를 본다 |
| (경고) 와일드카드 `public_bind`와 tailnet이 같은 포트 | OS가 두 번째 바인드를 막을 수 있다 |

## `ServerConfig`

| 필드 | 기본 | 설명 |
|---|---|---|
| `listen` | `127.0.0.1:4000` | 평문 HTTP. 모든 경로. `edge`를 쓰면 루프백만(SSH 터널·비상 접속용) |
| `public_url` | 없음 | 외부에 보이는 기준 URL. SSO issuer, 기본 중계 주소(`wss://호스트/api/v1/mesh/relay`) |
| `data_dir` | `data` | 상태 파일: `mesh.db`, `identity/`, `edge/`. 앱 설치 파일은 `downloads/`에 둔다(아래) |
| `stun_listen` | 없음 | STUN(UDP). 예: `0.0.0.0:3478` |
| `control` | `ControlConfig::default()` | 주소 풀(`ipv4_pool`, `ipv6_prefix`, `reserved_ipv4`), 키 수명, DNS, 중계 목록 등. `auto_remote`(기본 `true`)는 같은 사용자의 장비끼리 원격 포트를 규칙 없이 연다. 끄면 접근 규칙이 연 곳만 닿는다. `super_admin_remote`(기본 `true`)는 최고 관리자의 장비에서 모든 활성 기기의 원격 접속 포트(TCP 22·3389·5900과 PC가 보고한 원격 포트)를 규칙 없이 연다. 역할 변경은 5초 안에 반영된다 |
| `remote_login_clients` | `["sumunjang-app"]` | 비밀번호 없는 원격 접속을 요청할 수 있는 OAuth 클라이언트 ID. 앱의 `client_id`를 바꾸면 함께 바꾸고, 비우면 이 기능을 끈다([remote-sso-login.md](remote-sso-login.md)) |
| `edge` | 없음 | 내장 HTTPS. 없으면 `listen`만 연다(앞단 프록시 뒤) |

## `edge` (`mesh-edge`)

| 필드 | 기본 | 설명 |
|---|---|---|
| `public_bind` | `0.0.0.0:443` | 공개 HTTPS. 로그인 화면·콘솔·관리 API를 포함해 모두 통과하고, 기계용 경로 `TAILNET_ONLY_PREFIXES`(`/scim`, `/metrics`, `/mock-external-idp`)만 404. 관리 API는 관리자 역할의 콘솔 토큰이 필요하다 |
| `tailnet_bind` | 없음 | tailnet 전용 HTTPS. 모든 경로(SCIM, `/metrics` 포함). 주소가 아직 없으면 5초마다 다시 바인드 |
| `http_redirect_bind` | 없음 | HTTP → HTTPS 308(예: `0.0.0.0:80`) |
| `https_port` | `public_bind` 포트 | 리다이렉트 대상 포트 |
| `cert.mode` | `self_signed` | `acme` / `files` / `self_signed` |
| `cert.acme.domains` | `[]` | 인증서 이름. 와일드카드 불가(TLS-ALPN-01) |
| `cert.acme.contact` | `[]` | `mailto:` 연락처 |
| `cert.acme.directory` | `lets_encrypt` | `lets_encrypt`, `lets_encrypt_staging`, `{ "custom": "https://…" }` |
| `cert.acme.accept_tos` | `false` | `true`가 아니면 계정을 만들지 않는다 |
| `cert.acme.renew_before_days` | `30` | 만료 며칠 전 갱신 |
| `cert.acme.retry_initial_secs` / `retry_max_secs` | `60` / `21600` | 실패 뒤 지수 백오프 |
| `cert.acme.directory_ca_pem` | 없음 | ACME 디렉터리 서버를 신뢰할 루트 CA PEM. 사설 ACME(step-ca, Pebble)·시험용. Let's Encrypt에는 필요 없다 |
| `cert.files.cert_path` / `key_path` / `reload_interval_secs` | `cert.pem` / `key.pem` / `30` | 외부에서 갱신하는 PEM |
| `cert.self_signed.names` | `localhost`, `127.0.0.1`, `::1` | 개발용 자체 서명 SAN |
| `hsts.enabled` | `false` | 실제 도메인·신뢰 인증서가 자리 잡은 뒤 켠다 |
| `security_headers` | `true` | `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy` |
| `content_security_policy` | 없음 | 기본 CSP(핸들러 값이 우선). 콘솔 HTML은 자체 CSP를 붙인다 |
| `http2` | `true` | ALPN h2. WebSocket은 HTTP/1.1로 연다 |
| `handshake_timeout_secs` / `header_read_timeout_secs` | `10` / `30` | 느린 연결 정리 |

### 앱 설치 파일 (`data_dir/downloads/`)

로그인한 일반 사용자가 보는 앱 내려받기 화면(`/download`)의 목록이다. 운영자가 OS별 설치 파일을 이 폴더에 둔다.

- 보이는 파일: macOS `.pkg`·`.dmg`, Windows `.exe`·`.msi`. 이름은 영문·숫자와 `. _ -`만, `.`으로 시작하지 않는다. 다른 파일은 목록에도, 내려받기에도 나오지 않는다.
- API: `GET /api/v1/downloads`(목록), `GET /api/v1/downloads/{file}`(첨부로 내려받기). 인증 없이 연다(설치 파일에는 게이트웨이 주소만 들어 있다).
- 설치 파일은 이 게이트웨이 주소를 넣어 빌드한 사내 배포판이면 사용자가 주소를 넣지 않아도 된다(`SUMUNJANG_PRESET_SERVER`, [installer.md](installer.md)). 주소 없는 공개 배포판을 두면 설치 중(Windows)이나 앱을 처음 켤 때 주소를 묻는다.
- 폴더가 없으면 빈 목록이다.

### ACME 상태 파일 (`data_dir/edge/`, 0600)

`acme-account.json`(계정), `acme-cert.pem`, `acme-key.pem`, `acme-domains.txt`(디렉터리 URL + 도메인).
시작할 때 저장된 인증서의 디렉터리·도메인이 설정과 같으면 바로 쓰고, 다르면(스테이징 → 운영 전환 포함) 새로 받는다.

### 스테이징으로 먼저 확인하기

```json
"cert": { "mode": "acme", "acme": { "domains": ["mesh.example.com"], "contact": ["mailto:ops@example.com"],
          "directory": "lets_encrypt_staging", "accept_tos": true } }
```

발급이 되면 로그에 `ACME 인증서를 받았다`가 찍히고, `openssl s_client`로 본 발급자 이름에 `(STAGING)`이 들어 있다.
확인한 뒤 `"directory": "lets_encrypt"`로 바꿔 다시 시작하면 운영 인증서를 새로 받는다(Let's Encrypt 발급 한도: 같은 이름 주당 5장).

## 메시 주소 풀과 기존 Tailscale

Tailscale과 Tailscale 호환 제어 서버도 기본으로 `100.64.0.0/10`, `fd7a:115c:a1e0::/48`에서 주소를 준다. 한 기기(관리자 PC, 게이트웨이)에
다른 tailnet과 sumunjang 메시가 함께 있으면 경로가 겹치므로, 배포 예시는 sumunjang 메시를 `100.100.0.0/16`, `fd7a:115c:a1e1::/48`로 나누고
서버 자신의 메시 주소를 `100.100.0.1`(`reserved_ipv4`)로 둔다. tailnet 리스너는 이 주소에 건다.

설치 스크립트([server-install.md](server-install.md))는 IPv4 대역을 설치 인자 `--mesh-pool`로 받거나 `random`으로 정한다. `random`은
`100.65`~`100.127` 중 /16 하나를 고르되 Tailscale 특수 대역(`100.100.100.0/24` MagicDNS, `100.115.92.0/23` ChromeOS)이 든 `100.100`·`100.115`와
`100.64`를 피한다. 위 배포 예시의 `100.100.0.0/16`은 MagicDNS 주소 `100.100.100.100`을 품고 있어 새로 설치할 때는 권하지 않는다(주소를 아래부터
주므로 실제로 그 주소에 이르려면 기기가 2만 5천 대를 넘어야 한다). IPv6 접두사는 설치 스크립트가 늘 `fd7a:115c:a1e1::/48`로 둔다
(설정에서 빼면 Tailscale과 같은 기본값 `fd7a:115c:a1e0::/48`이 된다).
