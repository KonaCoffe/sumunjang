# sumunjang 설계

> 화면 설계는 [frontend-design.md](frontend-design.md)에 따로 있습니다.

## 0. 결정 사항 요약

| 항목 | 결정 |
|---|---|
| 결과물 | 서버 **`sumunjang-server`** 1개, 클라이언트 **`sumunjang-app`** 1개 |
| 언어 | **백엔드는 모두 Rust**. 화면만 웹 기술(Tauri 2, SPA)로 만든다 |
| 클라이언트 UI | **Tauri 2** |
| 서버 웹 콘솔 | **SPA**, 최소 자원. 정적 파일은 바이너리에 내장하고 서버는 JSON API만 제공 |
| 대상 OS | **macOS와 Windows 동시** |
| VPN 프로토콜 | **자체 프로토콜**(WireGuard 기반)이 기본. Tailscale 호환은 `sumunjang-server` 안에서 켜고 끄는 **선택 모듈**로 둔다(3.8). 이 모듈을 켜면 공식 Tailscale 앱도 접속할 수 있다 |
| 출구 라우팅 | **목적지 조건에 따라 여러 출구 노드로 나눠 보냄**. 서버 설정으로 정하며, 모든 트래픽(0/0)을 보내지 않는다 |
| 원격 데스크톱 | Sumunjang Remote(`term-remote`), RDP, VNC를 메시 위에서 쓴다. **RustDesk는 서버·클라이언트 모두 범위에서 뺀다** (3.7) |
| 기준정보 | 서버 안의 `mesh-directory`가 맡는다 |
| 저장소 | **monorepo** (sumunjang) |
| 웹 프레임워크 | **Svelte 5** (콘솔과 앱이 함께 씀) |
| macOS 데이터 경로 | **launchd 데몬 + utun**. Network Extension은 App Store 배포가 필요해지면 검토 |
| WireGuard 구현 | **boringtun**(사용자 공간 Rust)을 두 OS에서 함께 씀 |
| RDP 화면 표시 | Tauri channel + canvas. 1080p 30fps가 안 나오면 WebGL 그리기로 보강한다 |
| 출구 규칙 | 장애 시 기본 동작은 **차단**(규칙마다 바꿀 수 있음). 도메인 조건은 후속 과제 |

---

## 1. 목표, 범위, 원칙

**목표**: 서버 하나와 클라이언트 하나를 설치하면 다음을 모두 쓸 수 있게 한다.
- **로그인**: SSO, MFA
- **망 연결**: 사용자 그룹별 mesh VPN, 사이트 LAN 연결, 목적지별 출구
- **원격접속**: SSH, SFTP, RDP, VNC, 원격 데스크톱
- **관리**: 기준정보, 웹 콘솔

| 포함 | 제외 |
|---|---|
| 통합 서버의 모듈 구조, 프로토콜, 데이터 모델 | 다중 서버 HA, 다중 리전 중계 |
| 통합 클라이언트 구조 (macOS, Windows) | Linux 데스크톱과 모바일 클라이언트 (나중 과제) |
| 기준정보와 정책, 목적지별 출구 라우팅 | 과금 |
| 원격접속 통합 | 대역이 겹치는 LAN 처리 (8.3 참고) |

서버 crate는 Linux에서 돈다. 클라이언트는 macOS와 Windows이고, Linux는 출구 노드 역할의 `mesh-agent`만 둔다([client-agent.md](client-agent.md) 9장).

**원칙**
1. **백엔드는 Rust 하나로 만든다**: 서버, 클라이언트 서비스, 클라이언트 앱 코어가 모두 Rust다. 화면만 웹 기술(Tauri 2, SPA)로 만든다.
2. **기준정보가 유일한 원천이다**: 정책, 경로, 연결 목록은 모두 기준정보에서 계산한다. 손으로 고치는 설정 파일을 두지 않는다.
3. **그룹은 계산된다**: 사람을 그룹에 직접 넣지 않는다. 사용자 속성과 조건식으로 소속이 정해진다.
4. **기본은 거부다**: 정책이 허용한 흐름만 연다. 출구 노드도 허용된 조합만 내보낸다.
5. **작은 게이트웨이에서 가볍게 돈다**: 메모리 1GB급 VM 한 대를 기준으로 한다. 서버는 프로세스 하나로, 콘솔은 정적 파일로 운영한다.

---

## 2. 전체 구조

```mermaid
flowchart TB
  subgraph SRV["sumunjang-server (Rust 바이너리 1개, 게이트웨이 호스트)"]
    EDGE["mesh-edge<br/>HTTPS·ACME·리스너 분리"]
    ID["mesh-identity<br/>SSO·OIDC·MFA·SCIM"]
    DIR["mesh-directory<br/>기준정보"]
    POL["mesh-policy<br/>허용 목록·출구 경로표"]
    CTL["mesh-control<br/>자체 VPN 제어"]
    REL["mesh-relay<br/>중계·STUN"]
    GW["mesh-gateway<br/>서버 자체 출구·subnet"]
    DESK["mesh-desk<br/>원격 데스크톱 카탈로그"]
    TSC["mesh-ts-compat<br/>(선택) Tailscale 호환"]
    CON["mesh-console<br/>SPA 정적 파일 + API"]
    ST[("mesh-store<br/>SQLite")]
    EDGE --> ID & CON & CTL & TSC & DESK
    POL --> DESK
    DIR --> POL --> CTL
    POL --> TSC
    ID --> DIR
    ID & DIR & CTL --> ST
  end

  subgraph CLI["sumunjang-app (macOS / Windows)"]
    APP["sumunjang-app<br/>Tauri 2 (사용자 권한)<br/>트레이·창·터미널·RDP"]
    AG["mesh-agent<br/>Rust 특권 서비스<br/>WireGuard·경로·DNS·방화벽·규칙"]
    APP <-- "IPC (pipe / socket)" --> AG
  end

  OTS["공식 Tailscale 앱<br/>(폰 등)"]

  APP -- "SSO·API (HTTPS)" --> EDGE
  AG -- "제어 (HTTPS 스트림)" --> CTL
  AG <-. "WireGuard P2P" .-> AG2["다른 기기의 mesh-agent"]
  AG <-. "중계 (P2P 실패 시)" .-> REL
  AG <-. "목적지별 출구" .-> GW
  OTS -. "ts2021" .-> TSC
```

| 구성 요소 | 위치 | 역할 |
|---|---|---|
| `sumunjang-server` | 게이트웨이 호스트(Linux) | 모든 서버 기능을 한 프로세스에서 실행 |
| `mesh-agent` | 사용자 기기, 특권 서비스 | VPN 데이터 경로, 경로·DNS·방화벽, 규칙 엔진 |
| `sumunjang-app` | 사용자 기기, 사용자 권한 | 트레이, 창, SSO, 원격접속 화면 |
| 공식 Tailscale 앱 | 선택 | 호환 모듈을 통해 접속 (기능 제한) |

---

## 3. 통합 서버 `sumunjang-server`

Rust 바이너리 1개를 systemd 서비스 1개로 돌린다. 안쪽은 crate 단위 모듈로 나눈다. 서버 모듈끼리는 직접 의존하지 않고 `mesh-proto`의 타입과 trait으로만 만나며, 조립은 `apps/sumunjang-server`가 한다.

| 모듈 (crate) | 기능 |
|---|---|
| `mesh-identity` | OIDC/SSO, 사용자, 역할, MFA, SCIM, 감사 로그 (3.1) |
| `mesh-directory` | 기준정보: 그룹 규칙, 사이트, 기기, 서비스, 접근 규칙, 출구 노드와 출구 규칙 (3.2) |
| `mesh-policy` | 기준정보로 기기별 허용 목록과 출구 경로표를 계산 (3.3) |
| `mesh-control` | 자체 VPN 제어: 기기 등록, 키, 주소 할당, 피어·경로·정책 배포, 만료 처리 (3.4) |
| `mesh-relay` | 중계(DERP에 해당) + STUN (3.4) |
| `mesh-gateway` | 서버 자신을 피어로 운영: 출구 노드, subnet 경로, (선택) 표준 WireGuard·OpenVPN 서버 (3.5) |
| `mesh-desk` | 원격 데스크톱 카탈로그(Sumunjang Remote, RDP, VNC 대상 목록) (3.7) |
| `mesh-prefs` | 사용자별 개인 설정(개인 원격접속 연결, VPN 프로필 설정, 내 라우팅 규칙). 앱이 여러 기기에서 맞춘다. 비밀은 두지 않는다 (3.10) |
| `mesh-ts-compat` | (선택) Tailscale 호환 제어. 기능 플래그로 켜고 끈다 (3.8) |
| `mesh-edge` | HTTPS(rustls + ACME), 공개 리스너와 tailnet 전용 리스너 분리 (3.9) |
| `mesh-console` | 웹 콘솔: SPA 정적 파일 내장 + `/api/v1` (3.6) |
| `mesh-store` | SQLite(선택적으로 Redis), 스키마 마이그레이션, 백업 |

공용 crate는 `crates/shared/`의 `mesh-proto`(모듈 사이의 계약), `mesh-store`, `mesh-common`(설정·암호 도우미)이다.

### 3.1 `mesh-identity`

**기능**
- OIDC discovery, authorization_code + PKCE, device grant
- ES256 서명과 키 교체, MFA(TOTP), 위험 기반 접근
- SCIM 2.0, LDAP와 외부 OIDC 연동
- 감사 로그, 동적 SQL 속성 매핑(`attributes`)
- **클레임**: 토큰에 `preferred_username`, `email_verified`, `groups`(역할과, 3.2에서 계산한 그룹을 포함)를 넣는다(`crates/server/mesh-identity/src/token.rs`).
- **기본값**
  - PKCE는 기본으로 S256만 허용한다. `plain`·`MD5`·`S512`가 필요한 연동은 설정에 명시한다.
  - password grant는 기본으로 끈다. 필요한 연동은 `integration_spec.allowed_grant_types`에 명시한다.
- **기기 등록 토큰**: 기기를 등록할 때 쓰는 짧은 수명의 토큰을 발급한다(3.4).
- **사용자용 SSO 화면**(`/sso/*`): `web/sso`를 빌드한 묶음 `sso_ui.html`을 바이너리에 넣는다. 관리 화면은 웹 콘솔(3.6) 하나다.

**계정 테이블 하나**
- 관리자와 사용자를 같은 사용자 테이블(`password_reset.user_table`, 기본 `TB_EMP_MASTER`)에 둔다. 관리자는 역할 열(`column_mapping.roles_column`, 기본 `ROLES_CSV`)에 콘솔 전용 역할 `SUMUNJANG_SUPER_ADMIN`이나 `SUMUNJANG_ADMIN`이 있는 사용자다. 화면·API·콘솔 토큰에서는 `SUPER_ADMIN`/`ADMIN`으로 부른다. 코드: `crates/server/mesh-identity/src/dynamic_db/accounts.rs`.
- 사내 앱이 쓰는 흔한 `ADMIN`·`SUPER_ADMIN` 역할(ERP 동기화, SCIM, 외부 사용자 DB로 들어온 것)은 콘솔 관리자가 아니다. 외부 사용자 DB를 쓰면 그 DB의 역할 열에 전용 역할을 넣어야 관리자가 된다(콘솔에서는 바꾸지 않는다).
- 별도 관리자 표 `SSO_ADMIN_ACCOUNTS`가 있으면 시작할 때 한 번 사용자 테이블로 옮기고 `SSO_ADMIN_ACCOUNTS_MIGRATED`로 이름을 바꾼다. 같은 아이디의 사용자가 이미 있으면 그 사용자에게 권한을 주지 않고, 관리자를 `mesh-<아이디>`로 옮긴 뒤 서버 로그와 감사 로그(`ADMIN_ACCOUNT_RENAMED`)에 남긴다. 관리자별 알림 설정은 `SSO_ADMIN_PREFS`로 옮긴다.
- 관리자가 한 명도 없으면 `admin`(SUPER_ADMIN)을 만들고 처음 비밀번호를 서버 로그에 한 번 찍는다. 첫 로그인에서 바꾸게 한다(만료 상태). 관리자가 아닌 사용자가 `admin`을 쓰고 있으면 그 계정은 건드리지 않고 `mesh-admin`으로 만든다.
- 역할 열이 없으면 관리자를 둘 곳이 없으므로 관리자 표 옮기기·첫 관리자 만들기가 설정 오류로 멈춘다. `database.query_mode = "direct_sql"`(스냅샷 없음)이면 관리자 확인을 DB 질의로 한다.
- 관리자 로그인 API(`/api/admin/login`)는 사용자 로그인과 같은 잠금 범위(`user:<아이디>`)를 쓴다.
- 콘솔 토큰은 쓸 때마다 계정 테이블의 역할을 다시 확인한다. 역할을 빼거나 계정을 지우면 그 자리에서 막힌다. 마지막 SUPER_ADMIN은 강등·삭제할 수 없다.
- 외부 사용자 DB(`user_pool`)를 쓰면 역할을 콘솔에서 바꾸지 않는다(그 DB가 관리한다).

**인증 상태를 어디에 두나**: 서버를 다시 띄우거나 배포해도 앱 로그인이 풀리지 않게 한다.
- **refresh token**과 **디렉터리 사용자 프로필**(LDAP·원격 API로 로그인해 사용자 DB에 없는 사용자. refresh 때 이 기록으로 사용자를 찾는다)은 `mesh.db`의 `identity_refresh_tokens`, `identity_external_users` 표에 둔다(마이그레이션 모듈 `identity_auth`). 통합 서버가 `IdentityOptions.auth_state_db`로 경로를 넘기고, 세션 저장소가 메모리(`session_store.backend`가 비었거나 `memory`)일 때 이것이 기본이다. 코드: `crates/server/mesh-identity/src/durable_store.rs`.
- refresh token 원문은 저장하지 않는다. 키는 SHA-256 해시다(토큰은 무작위 244비트라 솔트가 필요 없다). DB 파일이 새어도 토큰을 쓸 수 없다. 관리 화면 목록도 해시만 다루고 원문을 보여 주지 않는다.
- 갱신할 때 `DELETE … RETURNING` 한 문장으로 지우며 읽으므로 같은 토큰은 한 번만 쓰인다(회전). 행마다 `expires_at`(발급 시각 + `refresh_token_ttl_secs`)을 두어 지난 행은 읽지 않고, 새 토큰을 넣을 때 지운다. 토큰 엔드포인트의 나이 검사(`refresh_token_ttl_secs`)도 그대로 한다.
- **웹 세션(마스터 SSO 세션), 인증 코드, 세션 티켓, 로그인 잠금 카운터는 메모리에 둔다.** 인증 코드·티켓은 수십 초~수 분 안에 쓰고 버리며, 웹 세션이 사라지면 브라우저에서 한 번 다시 로그인하면 된다. 앱 로그인을 이어 주는 것은 refresh token이므로 그것만 영속화한다. 여러 인스턴스가 상태를 나눠야 하면 `session_store.backend = "redis"`를 쓴다(그때는 SQLite를 쓰지 않는다).
- 단독 실행 파일(`mesh-identity`의 bin)과 멀티 테넌트 인스턴스는 경로를 넘기지 않으므로 메모리를 쓴다.
- **데스크톱 앱은 코드 교환 때 refresh token을 받는다.** 등록 앱의 `app_type`이 `native`·`tray`이고, PKCE로 교환했고, `integration_spec.allowed_grant_types`에 `refresh_token`이 있을 때만 함께 준다(`token.rs` `issues_refresh_on_code`). 웹 앱은 브라우저 세션으로 다시 받으므로 주지 않는다. 회전·만료(`refresh_token_ttl_secs`, 기본 14일)·사용자 단위 폐기(비밀번호 재설정, 계정 비활성, 관리 화면)는 다른 refresh token과 같다.

**로그인 화면 하나**: 게이트웨이 주소(`/login`)의 Svelte 화면 하나로 관리자·사용자가 로그인한다. 사용자 로그인(`/oauth2/v1/session/login`, HttpOnly 세션 쿠키) 뒤 `POST /api/admin/session`이 세션을 콘솔 토큰으로 바꾼다. 관리자는 콘솔로, 관리자가 아니면(403 `not_admin`) 앱 내려받기 화면으로, 앱 SSO(`/sso/login?client_id=…`)에서 왔으면 앱으로 돌아간다. `/sso/login`은 `/login`으로 307 이동한다.

### 3.2 `mesh-directory` (기준정보)

```mermaid
erDiagram
  USER ||--o{ DEVICE : owns
  USER }o--o{ GROUP : "조건식으로 계산"
  SITE ||--o{ SUBNET : has
  DEVICE ||--o| EGRESS_NODE : "출구 역할"
  EGRESS_RULE }o--|{ EGRESS_NODE : "via (순서 = 장애 시 넘길 순서)"
  EGRESS_RULE }o--o{ GROUP : apply_to
  SERVICE }o--|| DEVICE : "호스트"
  ACCESS }o--|| GROUP : from
  ACCESS }o--o{ SERVICE : to
```

| 엔티티 | 설명 | 주요 속성 |
|---|---|---|
| **User** | `mesh-identity` 사용자 | `id`, `email`, `roles`, **`attributes`**(부서, 역할, 소속 사이트, 상태 등 자유 키) |
| **GroupRule** | 그룹을 정의하는 조건식 | `id`, `match`, `description` |
| **Site** | 물리 네트워크 | `id`, `subnets[]`, `router`(기기) |
| **Device** | 기기 | `id`, `owner`(사용자) 또는 `kind: shared`, `os`, `tags[]`, 공개키, 주소, 만료 |
| **Service** | 원격접속 대상 | `id`, `type`(ssh/sftp/rdp/vnc/term-remote/http/custom), `target`, `port` |
| **Access** | 접근 규칙 | `from`(그룹), `to`(서비스, 사이트, 태그) |
| **EgressNode** | 출구 노드 | `id`, `device`, `nat`, `allowed_prefixes` |
| **EgressRule** | 목적지별 출구 규칙 | `id`, `priority`, `match`, `via[]`, `apply_to`, `on_failure`, `enabled` |

**동적 그룹** (조건식)

```yaml
admin:             { match: 'role == "admin"' }
dev:               { match: 'dept == "dev" and status == "active"' }
site-home-members: { match: '"home" in sites' }
guest:             { match: 'role == "guest"', expires_field: guest_until }
```

- 조건식에 쓸 수 있는 것은 `==`, `!=`, `in`, `and`, `or`, `not`, 날짜 비교로 제한한다.
- 사용자 속성이 바뀌면(SCIM, LDAP 동기화, 콘솔 수정) 그룹 소속을 바로 다시 계산한다.
- 비활성 사용자는 모든 그룹에서 빠지고, 그 사용자의 기기 키는 만료된다.
- 기준정보는 YAML로 **가져오기와 내보내기**를 지원한다. 백업과 일괄 편집 용도다.

### 3.3 `mesh-policy` (정책 계산)

입력은 기준정보이고, 출력은 **기기별 묶음** 네 가지다.
1. **허용 목록**: 이 기기를 오가도 되는 (상대 주소, 프로토콜, 포트) 목록. `Access`에서 계산한다.
2. **피어 목록**: 이 기기가 알아야 할 피어. 허용 목록에 나오는 피어만 넣어 노출을 줄인다.
3. **출구 경로표**: 목적지 접두사 → 출구 피어, 우선순위, 장애 시 동작(3.5).
4. **DNS**: 내부 이름(`<기기>.<도메인>`)과 분할 DNS.

- 기준정보가 바뀌면 영향을 받는 기기만 다시 계산한다. 결과에는 버전을 붙인다.
- 콘솔에서 저장하기 전에 **차이 미리보기**를 보여 준다. 누가 무엇을 새로 얻고 무엇을 잃는지 나온다.
- 적용 결과는 감사 로그에 남긴다.

### 3.4 자체 VPN 프로토콜 (`mesh-control`, `mesh-relay`)

| 층 | 설계 |
|---|---|
| 데이터 | **WireGuard** (Noise IK). 구현은 **boringtun**(사용자 공간 Rust)을 macOS와 Windows에서 함께 쓴다. 패킷 필터와 출구 규칙을 같은 코드로 강제하기 쉽기 때문이다. 성능이 모자라면 OS 드라이버를 나중에 검토한다 |
| 제어 | HTTPS 위의 오래 유지되는 스트림(HTTP/2). 서버 메시지에는 서버 키로 서명한다 |
| 기기 신원 | 기기마다 WireGuard 키쌍과 기기 키를 둔다. 등록할 때 SSO 등록 토큰으로 사용자와 묶는다. 공용 기기는 관리자가 발급한 태그 등록 토큰을 쓴다 |
| 주소 | 100.64.0.0/10에서 할당한다. IPv6 ULA는 선택이다 |
| NAT 통과 | STUN으로 외부 주소를 알아낸다. 서버가 양쪽에 후보 주소를 알려 주고, 양쪽이 동시에 연결을 시도한다. 실패하면 `mesh-relay`로 중계한다 |
| 중계 | TLS 위의 중계(443)와 UDP 중계. WireGuard 패킷은 끝에서 끝까지 암호화된 채로 지나가므로 서버는 내용을 볼 수 없다 |
| 정책 적용 | 서버가 기기별 묶음(3.3)을 내려보낸다. `mesh-agent`는 허용 목록에 없는 패킷을 버린다. 받는 쪽에서도 다시 검사한다 |
| 키 수명 | 개인 기기는 180일, 공용 기기는 정책에 따른다. 사용자를 비활성화하면 그 기기들은 즉시 만료된다 |

**기기 등록 흐름**

```mermaid
sequenceDiagram
  actor U as 사용자
  participant A as sumunjang-app
  participant G as mesh-agent
  participant S as sumunjang-server
  U->>A: 첫 실행, 로그인 (게이트웨이 주소는 빌드에 들어 있음)
  A->>S: SSO 로그인 (브라우저, PKCE)
  S-->>A: 사용자 토큰 + 등록 토큰 (5분)
  A->>G: 등록 요청 (등록 토큰)
  G->>G: 기기 키, WireGuard 키 생성 (OS 금고에 보관)
  G->>S: 등록 (공개키, 기기 정보, 등록 토큰)
  S-->>G: 주소, 기기별 묶음 (허용 목록, 피어, 출구 경로표, DNS)
  G->>G: 어댑터, 경로, 규칙 적용
  S--)G: 이후 변경은 스트림으로 바로 전달
```

### 3.5 목적지별 출구 라우팅 (핵심 차별점)

**Tailscale과의 차이**

| | Tailscale exit node | sumunjang 출구 |
|---|---|---|
| 보내는 범위 | 노드 하나를 골라 **모든 인터넷 트래픽(0/0)** 을 보낸다 | **규칙에 맞는 목적지만** 보낸다. 나머지는 원래 인터넷으로 나간다 |
| 출구 수 | 기기당 하나 | **여러 개를 동시에** 쓴다 (목적지마다 다름) |
| 누가 정하나 | 사용자가 기기에서 고른다 | **서버 설정**(EgressRule)으로 정하고, 클라이언트에서는 잠겨 있다 |
| 장애 시 | 끊긴다 | 다음 노드로 넘기기, 차단, 직접 보내기 중 하나를 고른다 |

**규칙 예시**

| 우선순위 | 목적지 | 출구 (넘김 순서) | 대상 | 장애 시 |
|---|---|---|---|---|
| 10 | `203.0.113.0/24` (IP 화이트리스트가 걸린 고객사 서버) | exit-gw (고정 공인 IP) | dev | `block` |
| 20 | `10.20.0.0/16` (사무실 LAN) | office-router → office-router2 | 전체 | `next` |
| 30 | `198.51.100.10/32` | home-nas | admin | `block` |
| — | 그 외 | 직접 | — | — |

**동작**
1. **서버 계산** (`mesh-policy`)
   - 기기마다 `apply_to`에 해당하는 규칙만 모아 경로표를 만든다.
   - 규칙이 겹치면 `priority`가 우선한다. 우선순위가 같으면 더 긴 접두사가 이긴다.
   - 출구 노드의 `allowed_prefixes`를 벗어나는 규칙은 저장할 때 거부한다.
2. **클라이언트 적용** (`mesh-agent`)
   - 0/0은 설치하지 않는다. 규칙에 있는 접두사만 출구 피어로 보낸다. 방법은 출구 피어의 WireGuard AllowedIPs에 그 접두사를 넣는 것이다.
   - 서버 규칙은 **잠긴 규칙**으로 로컬 규칙표 맨 앞에 들어간다. 사용자는 덮어쓸 수 없다.
   - 로컬 규칙표는 "먼저 맞는 규칙이 이긴다" 모델이다.
3. **출구 노드 쪽 강제**
   - 출구 노드도 같은 경로표를 받는다.
   - **허용된 (출발 기기, 목적지) 조합만** 전달하고, `nat: true`이면 SNAT한다.
   - 그래서 출구 노드가 범용 프록시가 되지 않는다.
4. **장애 처리**
   - 장애는 두 곳에서 감지한다. 서버는 제어 스트림이 끊기는 것을 보고, 클라이언트는 피어 핸드셰이크가 실패하는 것을 본다.
   - 감지하면 `on_failure`에 따라 다음 노드로 넘기거나(`next`), 차단하거나(`block`), 직접 보낸다(`direct`).
   - **기본값은 `block`(실패하면 차단)** 이다. IP 화이트리스트 대상으로 가는 트래픽이 원래 공인 IP로 새어 나가면 안 되기 때문이다.
5. **도메인 조건 (후속 과제)**
   - `match`에 도메인을 쓸 수 있게 한다.
   - `mesh-agent`의 DNS 처리기가 DNS 응답에 담긴 주소를 TTL 동안 규칙에 넣는다.
6. **확인 도구**
   - 콘솔과 클라이언트에 "이 기기에서 이 주소는 어디로 가나?" 경로 시뮬레이터를 둔다.

**구현 메모**
- 서버 감지: `mesh-control`은 long-poll이 끝난 뒤 `online_grace_secs`(기본 60초)가 지나면 기기를 오프라인으로 보고 맵을 다시 만든다. `mesh-policy`는 출구 노드 기기가 오프라인이면 `next`는 그 노드를 `via`에서 빼고, `block`은 `via`를 비우고(기기는 블랙홀 경로·방화벽 차단), `direct`는 경로를 빼서 내려보낸다.
- 클라이언트 감지: `engine-mesh`는 출구 후보 피어에 10초마다 핸드셰이크를 보내 살아 있는지 보고, 실패하면 서버 응답을 기다리지 않고 같은 규칙으로 경로표를 바꾼다. 출구 노드 쪽 조합표는 장애와 무관하게 `via` 전체에 미리 주므로 기기가 스스로 넘겨도 바로 받아 준다.
- 출구 노드 쪽 강제는 두 겹이다. `engine-mesh`가 조합표 밖 패킷을 어댑터로 넘기지 않고, `mesh-gateway`가 OS 전달 규칙(nftables `inet sumunjang_gateway` 테이블, 또는 iptables `SUMUNJANG-GW` 체인)으로 조합표 밖 전달과 밖에서 메시로 오는 새 연결을 버리며 `nat: true`면 masquerade 한다.
- 서버 자신을 출구 노드로 쓰려면 같은 호스트에서 `mesh-agent`를 태그 기기(예: `exit`)로 등록하고 출구 노드 정의의 `device`에 그 기기를 둔다. 서버 프로세스 안에는 데이터 경로가 없으므로 따로 두는 것이 설계다. Linux용 `platform`(TUN, `ip`, resolved, nftables)과 `mesh-agent`의 출구 노드 역할(`mesh-gateway` `ExitNodeRole`, nftables 없으면 iptables)은 [client-agent.md](client-agent.md) 9장에 있다(systemd 유닛 예시 `installer/linux/mesh-agent.service`). **실제 Linux 호스트에서의 적용은 아직 확인하지 못했다**(명령 생성과 가짜 백엔드 시험까지).
- Windows 기기의 `block`은 블랙홀 경로 대신 어댑터로 보내고 엔진이 버린다. WFP 방화벽 규칙은 아직 없다(`set_firewall`은 `Unsupported`).

**Tailscale 호환 모듈의 한계**
- 공식 Tailscale 앱은 목적지별 출구를 지원하지 않는다.
- 그래서 규칙의 접두사를 출구 노드의 **subnet route**(`PrimaryRoutes`)로 광고하는 방식으로 흉내 낸다. 그룹별 적용은 정책 계산이 기기마다 하므로 그대로 된다.
- 이 방식에서는 접두사 하나에 노드를 하나만 둘 수 있다. `mesh-policy`가 첫 번째 살아 있는 노드에만 접두사를 붙이므로 그 노드를 광고한다.
- 장애 시 넘기기는 서버 감지(`online_grace_secs`) 뒤 맵을 다시 보낼 때만 일어난다. Tailscale 앱은 스스로 감지하지 않는다.
- `block`은 강제할 수 없다. 노드가 모두 죽으면 경로가 빠지고 Tailscale 기기는 **원래 인터넷으로 직접 나간다**(원래 공인 IP가 드러난다). `direct`는 경로를 빼는 것과 같다.
- Linux·macOS CLI는 `--accept-routes`가 필요하다. Tailscale 기기를 출구 노드로 쓰는 것은 지원하지 않는다.

### 3.6 웹 콘솔 `mesh-console` (SPA, 최소 자원)

| 항목 | 설계 |
|---|---|
| 방식 | SPA. 빌드한 정적 파일을 서버 바이너리에 넣고, 서버는 `/api/v1/*` JSON API만 제공한다. Node 런타임이나 별도 프로세스는 없다 |
| 프레임워크 | **Svelte 5**. **클라이언트(Tauri 2) 화면과 컴포넌트를 함께 쓴다**(`ui-shared`) |
| 서버 부담 | 미리 압축(brotli, gzip)하고 지문을 붙인 파일 이름으로 내장해 캐시를 길게 둔다. 서버는 화면을 그리지 않는다. 목록은 서버에서 50개씩 나눈다. 실시간 정보는 SSE 하나로만 보낸다 |
| 목표치 (설계 목표, 측정 전) | 첫 로딩 gzip 150KB 이하, 콘솔로 늘어나는 서버 메모리 5MB 이하, 바이너리 증가 1MB 이하 |
| API | 콘솔과 클라이언트가 같은 `/api/v1`을 쓴다. OpenAPI 스키마에서 TypeScript 타입을 생성한다 |
| 접근 | 게이트웨이 공개 주소에서 연다. 로그인 화면은 사용자와 같고(3.1), 관리자 역할이 있어야 콘솔에 들어간다. 관리자 2단계 인증(TOTP)은 아직 강제하지 않고 아이디·비밀번호와 로그인 잠금만 쓴다(9장). 콘솔 토큰은 메모리에만 둔다 |
| 화면 | [frontend-design.md](frontend-design.md) |

### 3.7 원격 데스크톱 `mesh-desk` (카탈로그)

- **범위**: RustDesk는 **서버(hbbs/hbbr)와 클라이언트 연동 모두** 범위 밖이다. RustDesk 프로토콜 구현, `mesh-agent`의 RustDesk 설정, 21118 포트 정책, 외부 RustDesk 실행을 하지 않는다.
- **내 장비끼리는 자동**: 같은 사용자의 장비는 원격 접속을 켠 PC의 원격 포트에 규칙 없이 닿는다(설정 `control.auto_remote`로 끔). PC에서 따로 켜면 비밀번호 없이 화면이 열린다([remote-sso-login.md](remote-sso-login.md)).
- **최고 관리자는 모든 기기에**: 최고 관리자의 장비는 규칙 없이 모든 활성 기기의 원격 접속 포트(SSH·RDP·VNC·수문장 원격)에 닿는다(설정 `control.super_admin_remote`로 끔). 여는 것은 포트뿐이다. 남의 PC에는 그 PC의 비밀번호가 있어야 들어간다. 역할을 읽지 못하면 최고 관리자로 보지 않는다.
- **원격 데스크톱 수단**: Sumunjang Remote(`term-remote`), RDP(IronRDP), VNC를 메시 위에서 쓴다 (4.4).
- **`mesh-desk`**는 서버 쪽 작은 모듈이다.
  - 사용자가 접속할 수 있는 원격 데스크톱 대상 목록(카탈로그)과 기기별 연결 정보(메시 IP, 수단, 포트)를 계산해 `GET /api/v1/me/desk`로 준다.
  - 근거는 `mesh-policy`의 접근 결과다. 접근 규칙에서 허용한 그룹에만 해당 포트가 열린다. 기본은 거부다.
  - `sumunjang-app`은 목록에서 기기를 누르면 내장 Sumunjang Remote·RDP·VNC 화면으로 연결한다.
- **한계**: 메시에 가입하지 않은 기기(외부 협력사 PC 등)에는 접속할 수 없다. 해당 기기에 `sumunjang-app`을 깔아야 한다.

### 3.8 Tailscale 호환 서브 앱 `mesh-ts-compat` (선택)

- **목적**: sumunjang 클라이언트가 없는 기기도 tailnet에 넣는다. 예를 들어 폰에 깔린 공식 Tailscale 앱이다.
- **범위**: **로그인 + 피어 + DERP 호환 중계**. 출구는 subnet route 흉내까지 넣었다(한계는 3.5).
  - ts2021(Noise IK) 제어: `/key`, `POST /ts2021` 업그레이드 → HTTP/2 → `/machine/register`, `/machine/map`
  - 로그인: 대화형 로그인 URL → `mesh-identity` OIDC(인가 코드 + PKCE, 공개 클라이언트 `sumunjang-ts-compat`)
  - MapResponse: 스트리밍(zstd), 피어, 패킷 필터, DNS(MagicDNS), DERP 맵, subnet route
  - DERP 호환 중계: `mesh-relay`의 `/derp`가 WebSocket 중계와 **같은 연결 표**를 쓴다
- **기기 모델**: Tailscale 기기도 `mesh-control`에 sumunjang 기기와 똑같이 등록한다(노드 키 = WireGuard 키). 같은 100.64.0.0/10 풀, 같은 정책 계산이므로 두 종류 기기가 서로를 피어로 본다. 이 모듈은 Tailscale에만 있는 값(기기 키, 디스코 키, capver, hostinfo)만 `mesh.db`의 자기 표에 둔다.
- **정책**: `mesh-policy` 결과(`NetMap`)를 Tailscale 형식으로 바꿔서 내려보낸다. 필터가 비면 `{"*": null}`로 모두 거부한다(기본 거부). 출구 기능의 한계는 3.5에 적었다.
- **인증**: 맵과 등록은 Noise로 증명된 기기 키가 등록 때 묶은 기기 키와 같을 때만 받는다. DERP는 NaCl box로 노드 개인키 소유를 확인하고 `mesh-control`에서 유효한 기기인지 본다. auth key(`tskey-`)는 받지 않는다.
- **모듈 경계**: `mesh-ts-compat`는 다른 서버 모듈에 의존하지 않는다. `MeshBackend`·`OidcClient` trait을 두고 `apps/sumunjang-server/src/ts_compat.rs`가 `mesh-control`로 구현해 조립한다. `mesh-relay`에는 `RelayAuth::authenticate_key`(기본 거부)가 있다.
- **지원 버전: capability version 113 ~ 139**(Tailscale 1.80 ~ 1.104.4)
  - 하한 113: `HomeDERP`(111)와 "nil AllowedIPs = Addresses"(112)를 전제로 맵을 만든다.
  - 상한 139: 이 버전 소스(`control/controlbase`, `controlhttp`, `controlclient`, `derp`, `tailcfg`)로 맞췄다.
  - 더 새 클라이언트는 경고 로그를 남기고 받는다(`allow_newer`, 폰 앱 자동 업데이트 때문). 낮은 버전은 등록을 거부한다.
- **설정**: `ts_compat`(기본 꺼짐), `public_url` 필수. 경로, 설정, 미지원 목록, 확인 상태는 [api/ts-compat.md](api/ts-compat.md).
- **확인 상태**: Rust로 Tailscale 클라이언트를 흉내 낸 서버 통합 시험이 있다(`apps/sumunjang-server/tests/ts_compat.rs`, `crates/server/mesh-relay/tests/derp.rs`). 실제 `tailscale` CLI·폰 앱 접속, Tailscale ↔ mesh-agent 실제 패킷, MagicDNS, subnet route 적용은 실기 확인이 남았다.
- **위험**
  - 비공개 프로토콜이라 자주 바뀐다. 지원 범위를 고정하고, 올릴 때 `tailcfg.CurrentCapabilityVersion` 변경 기록을 본다.
  - mesh-agent는 disco를 말하지 않으므로 Tailscale ↔ sumunjang 기기 사이는 주로 중계(DERP ↔ WebSocket)로 이어질 것으로 예상한다.
  - 우선순위는 낮고, 기본값은 꺼짐이다.

### 3.9 배치와 자원 (`mesh-edge`)

| 리스너 | 주소 | 용도 |
|---|---|---|
| 공개 HTTPS | `0.0.0.0:443` | SSO 로그인과 OIDC, 제어 스트림, TLS 중계, 웹 콘솔과 관리 API, (선택) ts2021 |
| 공개 UDP | `3478` | STUN |
| 공개 UDP | WireGuard 포트 1개 | 서버 자체 피어(출구, subnet), UDP 중계 |
| tailnet 전용 | `100.64.0.1:443` | 위 경로 전부 + 기계용 경로(SCIM, `/metrics`) |

- 인증서는 `mesh-edge`가 ACME로 직접 받는다. 앞에 리버스 프록시를 두지 않아도 된다.
- 콘솔과 관리 API는 공개 리스너에도 건다. 공개 리스너는 `public_filter()`(`apps/sumunjang-server/src/lib.rs`)로 모두 통과시키되 기계용 경로 `TAILNET_ONLY_PREFIXES`(`/scim`, `/metrics`, `/mock-external-idp`)만 404로 막는다. 관리 API는 콘솔 토큰(관리자 역할)이 없으면 401이다. 앱 설치 파일은 `GET /api/v1/downloads`(`<data_dir>/downloads`)로 준다. `/admin`은 모든 리스너에서 404다. 실제 TLS로 두 리스너를 띄워 확인하는 시험: `apps/sumunjang-server/tests/edge.rs`.
- 평문 `listen`에는 모든 경로가 걸리므로, `edge`를 쓰면 루프백만 허용한다(SSH 터널·비상 접속). 설정 검사: `sumunjang-server --check-config`.
- ACME는 TLS-ALPN-01. 네트워크 없이 가짜 ACME CA로 발급·저장·재사용을 확인한다(`crates/server/mesh-edge/tests/acme_fake.rs`). 스테이징에서 운영으로 디렉터리를 바꾸면 저장된 인증서를 버리고 새로 받는다.
- 메시 주소 풀과 서버 메시 주소(tailnet 리스너)는 설정으로 바꿀 수 있다([server-config.md](server-config.md)). 위 표의 `100.64.0.1`은 기본값 기준이다.
- 배포 예시(systemd 유닛, 설치·백업 스크립트, 설정 예시)는 `deploy/linux/`에 있다. macOS(launchd)·Windows(서비스) 설치 스크립트는 `deploy/macos/`, `deploy/windows/`에 있다([server-install.md](server-install.md)).

**메모리 예산**: `sumunjang-server` 하나로 80MB 이하(설계 목표). macOS arm64 release 빌드에서 모든 모듈을 붙인 유휴 RSS는 약 34MB, 바이너리는 9.2MB(콘솔 미포함 빌드)였다. 기기를 붙인 부하 측정과 Linux 측정은 아직이다.

### 3.10 클라이언트용 API

| API | 내용 |
|---|---|
| `GET /api/v1/me/profile` | 사용자, 그룹, 내 기기, 서버 설정 |
| `GET /api/v1/me/desk` | 내가 접속할 수 있는 원격 데스크톱 대상(기기, 메시 IP, 수단: Sumunjang Remote/RDP/VNC). 앱의 관리 연결 목록이며, 원격 접속을 켠 내 장비도 자동으로 들어간다. 기기 토큰이 필요해 `mesh-agent`가 받아 앱에 준다(IPC `desk`) |
| `POST /api/v1/me/remote/grants` | 내 PC에 비밀번호 없이 들어갈 60초 일회용 허가. SSO access token([remote-sso-login.md](remote-sso-login.md)) |
| `GET`·`PUT /api/v1/me/prefs/{kind}` | 사용자별 개인 설정(`mesh-prefs`). `kind`: `term_connections`(개인 원격접속 연결), `vpn_profiles`(VPN 프로필 설정), `routes`(내 라우팅 규칙). SSO access token으로 부르고, 비활성 사용자는 403. 쓰기는 `base_revision`이 지금 판과 같을 때만(다르면 409와 지금 문서). 비밀처럼 보이는 키(password, secret, private_key, token 등)에 값이 있으면 400. 문서 하나 256 KiB까지 |
| `GET /api/v1/updates/{os}/{channel}` | 서명된 업데이트 정보 |
| `POST /api/v1/mesh/remote-host`, `…/remote-host/redeem` | 대상 PC의 agent가 원격 호스트 상태를 보고하고, 받은 허가를 쓴다. 기기 토큰 |
| `POST /api/v1/mesh/update` | 기기의 버전·업데이트 상태 보고 → 지금 따라야 할 배포 |
| `GET /api/v1/events` (SSE) | 카탈로그와 정책 변경 알림 |

---

## 4. 통합 클라이언트 (`sumunjang-app`)

### 4.1 프로세스 구조

| 프로세스 | 권한 | 역할 |
|---|---|---|
| `mesh-agent` | Windows: SYSTEM 서비스 / macOS: launchd 데몬(root) | WireGuard 데이터 경로, 가상 어댑터, 경로·DNS·방화벽, 규칙 엔진, 기기 키 보관 |
| `sumunjang-app` | 사용자 | Tauri 2 창과 트레이(메뉴 막대), SSO, 원격접속 세션 |

- **IPC**
  - Windows는 named pipe, macOS는 Unix socket(관리자 그룹 0660)을 쓰고, 형식은 JSON이다.
  - 역할 모델은 viewer < operator < admin이다. 요청마다 필요한 역할이 정해져 있다([client-agent.md](client-agent.md) 4장).
- **OS 차이**는 `platform` crate의 trait 뒤에 숨긴다.

| 항목 | Windows | macOS |
|---|---|---|
| 서비스 | SYSTEM 서비스 | **launchd 데몬**. Network Extension은 App Store 배포가 필요해지면 검토 |
| 가상 어댑터 | Wintun | utun |
| 경로·DNS | IP Helper API, NRPT | PF_ROUTE, `/etc/resolver/*` 또는 SystemConfiguration |
| 방화벽 | WFP | pf anchor |
| 비밀 저장 | DPAPI, Credential Manager | Keychain |
| RDP | IronRDP 내장 (대안: `mstsc`) | IronRDP 내장 (대안: Windows App) |
| VNC | Rust 내장 뷰어 또는 외부 뷰어 | 내장 뷰어 또는 화면 공유(`vnc://`) |
| 설치·서명 | 설치 파일(Inno Setup), Authenticode | `.pkg`, Developer ID 서명 + 공증 |

### 4.2 VPN 엔진과 규칙

- **규칙표는 하나다**: 서버가 내려준 출구 규칙(잠김)과 사용자 로컬 규칙을 합친 것이다. 먼저 맞는 규칙이 이긴다.
- **원칙**
  - 가상 어댑터는 하나만 쓰고, 0/0은 설치하지 않는다.
  - 경로, DNS, 방화벽은 `mesh-agent`만 바꾼다.
- **엔진**

| 엔진 | crate | 비고 |
|---|---|---|
| sumunjang mesh (자체 프로토콜) | `engine-mesh` | 기본 |
| 표준 WireGuard (`.conf` 가져오기) | `mesh-agent` `wireguard` | [client-agent.md](client-agent.md) 8장 |
| 사내 SSL VPN: FortiGate, AnyConnect, AXGate | `engine-fortinet`, `engine-anyconnect`, `engine-axgate` | [client-agent.md](client-agent.md) 11~13장 |
| Tailscale | `engine-tailscale` | tsnet 보조 프로그램(Go). [client-agent.md](client-agent.md) 15장 |
| OpenVPN | — | 후속 과제. Rust 구현이 얼마나 성숙했는지 조사 필요 |

- **구현**: 엔진은 `mesh_agent::engines::VpnEngine` trait 하나 뒤에 있다. 에이전트가 TUN 하나를 열고 분배기(`TunMux`)가 규칙표대로 패킷을 엔진에 나눈다.
  규칙표는 서버 규칙(sumunjang mesh, 잠김)을 맨 앞에, 사용자 엔진을 가져온 순서대로 뒤에 두고, 앞줄이 덮는 부분은 뒷줄에서 뺀다(먼저 맞는 규칙이 이긴다).
  표준 WireGuard는 `.conf` 가져오기·연결·끊기·지우기를 IPC로 제공한다. **0/0이 든 `.conf`는 기본 거부**하고, 명시 선택(`allow_default_route`) 때도 0/0은 설치하지 않고 사용자가 고른 접두사만 보낸다.
  비밀키는 에이전트 비밀 저장소(Keychain/DPAPI/systemd-creds)에만 둔다. 판단과 이유는 [client-agent.md](client-agent.md) 8장.

### 4.3 SSO

- 금고, 토큰 갱신, 일회용 code, PKCE는 `sumunjang-app`이 한다.
- **금고 trait**(`crates/client/mesh-vault`): macOS는 Keychain(일반 암호 항목), Windows는 DPAPI(CurrentUser + 엔트로피)로 봉인한 파일, 그 밖의 OS는 `Unsupported`(평문 대체 없음). `mesh-tray-agent`도 이 crate를 쓴다.
- 다른 사내 앱의 무인 로그인은 SSE 터널, 로컬 브리지 19876, 런처 `--sso-code`로 한다(`mesh-tray-agent`, Windows).

### 4.4 원격접속

- 원격접속 core(`crates/term`)를 **라이브러리로 링크**한다. 자식 프로세스를 띄우지 않는다.
  - 대상 crate: `term-model`, `term-store`, `term-session`, `term-proto-*`, `term-fsops`, `term-remote`
  - 구조: [term/ARCHITECTURE.md](term/ARCHITECTURE.md)
- **연결 트리**
  - **관리 연결** 폴더: 서버 카탈로그(3.10)에서 받아오며 읽기 전용이다.
  - **개인 연결**: 로컬 `connections.json`. 계정마다 따로 둔다(`term/accounts/<계정 키>/connections.json`, 계정 키는 서버 주소와 사용자 `sub`의 sha256 앞 12자). 로그인 전 것은 `_signed_out`에 둔다. 계정 폴더가 없는 `term/connections.json`이 있으면 처음 로그인한 계정으로 옮긴다.
  - **저장된 비밀번호**: 접속 창에서 "비밀번호 저장"을 켜면 인증에 성공한 뒤 OS 비밀 저장소(macOS Keychain, Windows DPAPI 금고)에 계정별로 둔다(`apps/sumunjang-app/src/term_creds.rs`). `connections.json`에는 비밀을 넣지 않는다. 저장된 비밀번호로 실패하면 지우지 않고 다시 묻는다.

| 방식 | 구현 | 비고 |
|---|---|---|
| SSH, SFTP, FTP | `term-proto-ssh`, `term-proto-sftp`, `term-proto-ftp` (russh, suppaftp) | 터미널 화면은 xterm.js |
| RDP | **IronRDP**로 화면을 직접 그림 | macOS와 Windows가 같은 방식을 쓴다 |
| VNC | Rust 내장 뷰어 또는 외부 뷰어 | |
| Sumunjang Remote | `term-remote` | macOS 에이전트는 없음 (4.8) |

**원격접속 포트** (모두 tailnet 안에서만)

| 방식 | 포트 | 비고 |
|---|---|---|
| SSH, SFTP | 22 | |
| RDP | 3389 | Windows 방화벽에서 100.64.0.0/10만 허용 |
| VNC | 5900 | 자체 암호화가 약하므로 tailnet 안에서만 |
| 사이트 LAN 장비 | 서비스별 | 사용자 → subnet router 또는 출구 노드 → LAN |

### 4.5 Tauri 2 화면 구조

- **구성**
  - Tauri core(Rust, `sumunjang-app`) + 웹 화면(`ui-shared`, 콘솔과 같은 프레임워크)
  - 창 엔진: Windows는 WebView2, macOS는 WKWebView
- **트레이·메뉴 막대**
  - Tauri 2 tray API를 쓴다. 창을 닫으면 트레이에 남는다.
  - 트레이만 떠 있을 때는 WebView를 해제해 메모리를 줄인다.
- **데이터 통로**
  - 터미널 바이트와 RDP·VNC 화면 조각은 Tauri channel로 보낸다.
  - 일반 명령은 Tauri command로 보낸다.
- **RDP·VNC 화면 표시**: 바뀐 영역만 channel로 보내 canvas에 그린다. Rust가 네이티브 자식 창(wgpu)에 직접 그리는 방식은 성능이 모자랄 때의 대안으로 둔다.
- **보안**
  - Tauri capability로 필요한 명령만 허용한다.
  - 특권 작업은 `mesh-agent`만 한다.
  - 외부 원격 콘텐츠는 불러오지 않는다.
- **실기로 잴 것**
  - RDP 1080p에서 30fps
  - xterm.js 입력 지연
  - 트레이만 떠 있을 때의 메모리
  - macOS 공증까지 포함한 번들

#### 4.5.1 구현 (`apps/sumunjang-app`, `web/app`)

- **프로세스와 권한**: 앱은 사용자 권한으로만 돈다. agent와는 IPC(Unix 소켓 `/var/run/sumunjang.sock`, named pipe `\\.\pipe\sumunjang`, 줄 단위 JSON)를 `AgentLink` trait 뒤에서 쓴다. 등록은 `login` 요청에 `hostname`(선택, `serde(default)`)을 더해 기기 이름을 넘긴다.
- **SSO**: 브라우저 + PKCE(S256), 리디렉트는 루프백 고정 포트 `http://127.0.0.1:19877/callback`(mesh-identity가 `redirect_uri`를 정확히 비교하므로 동적 포트는 쓰지 않는다). 서버에 공개 클라이언트 `sumunjang-app`(PKCE 필수, 위 리디렉트)을 관리자가 등록해야 한다. 토큰은 금고(`com.konnacoffe.sumunjang`/`sso_session`)에 둔다.
- **트레이**: 상태·연결 전환·출구 요약(읽기 전용)·창 열기·종료. 창을 닫으면 열린 세션이 있을 때만 숨기고, 없으면 창(WebView)을 닫아 해제한다. 트레이 메뉴에서 다시 만든다.
- **capability**: 앱 명령 + `core:event:allow-listen/unlisten` + `core:window:allow-start-dragging`·`allow-set-fullscreen`·`allow-is-fullscreen`만 허용. `tauri.conf.json`의 `freezePrototype`은 끈다(켜면 xterm이 초기화 중에 죽는다). 파일·셸·HTTP 플러그인은 없다. CSP는 `'self'`와 IPC만 허용해 외부 콘텐츠를 불러오지 않는다.
- **SSH**: `term-session`의 Terminal 세션을 앱 안에서 연다. 출력은 Tauri channel(날 바이트) → xterm.js. VNC와 `embedded: false`인 RDP는 외부 뷰어.
- **RDP**: IronRDP(`ironrdp-tokio`/`connector` 0.12, `session` 0.13)로 직접 접속한다. 갱신 사각형을 PDU마다 합쳐 `[x, y, w, h, 전체 폭, 전체 높이]`(u16 LE) + RGBA로 channel에 보내고, 화면은 canvas `putImageData`로 그린다. 입력은 DOM `code` → 스캔 코드(set 1) → `ironrdp-input`.
  - TLS: RDP 서버 인증서는 대개 자체 서명이라 웹 PKI 검증 대신 **처음 본 인증서를 고정**(TOFU, `host:port`별 SHA-256, 앱 데이터의 `term/rdp_pins`)한다. 바뀌면 접속을 거절한다. 3389는 tailnet 안에서만 열려 있다는 전제(4.4)에 기댄다.
  - 인증: CredSSP(NLA) + NTLM. Kerberos(KDC 접속)는 아직 없다.
  - **창 크기**: 화면 영역 크기로 접속하고, 크기가 바뀌면 Display Control 가상 채널(MS-RDPEDISP, `ironrdp-displaycontrol` 0.10)로 원격 해상도를 바꾼다. 서버의 Deactivate All 뒤 재활성화 절차도 처리한다. 서버가 이 채널을 지원하지 않으면 해상도는 그대로 두고 화면에서 비율을 지켜 늘이거나 줄인다.
  - **전체화면**: 막대의 버튼이나 Ctrl+Alt+Enter(mstsc와 같음)로 앱 창을 OS 전체화면으로 바꾸고 원격 화면이 창 전체를 덮는다. 막대는 화면 위쪽에 마우스를 올리면 나온다.
  - **아직 없는 것**: 클립보드, 소리, 드라이브·프린터 전달, 서버 재지정(연결 브로커), 여러 모니터, 하드웨어 가속 그리기(WebGL).
  - **확인하지 못한 것**: 실제 Windows RDP 서버에서의 1080p 30fps, 입력 지연.
- **범위**: 앱에 RustDesk 실행·화면 자리·문구를 두지 않는다. 원격 데스크톱 수단은 Sumunjang Remote, RDP(IronRDP), VNC이고 목록은 `GET /api/v1/me/desk`에서 받는다. 원격접속 화면은 SSH, SFTP/FTP, RDP, VNC, Sumunjang Remote만 다룬다. 앱 안에서 열리는 것은 SSH 터미널, RDP, Sumunjang Remote이고, VNC와 `embedded: false`인 RDP는 외부 뷰어, SFTP/FTP 파일 화면은 아직 없다.
- **Sumunjang Remote 보기**(`src/sumunjang.rs`): `term-proto-remote`로 SSH에 붙어 에이전트(`term-cli agent` exec 또는 `agentPort`)와 이야기하고, `term_remote::view::View`로 푼 BGRA 화면의 바뀐 부분을 RDP와 같은 프레임으로 보낸다(화면 컴포넌트도 같다). 크기는 화면 영역의 장치 픽셀을 `View` 메시지로 알려 에이전트가 줄여 보내게 하고, 원격 모니터 해상도(`Resolution`)는 바꾸지 않는다. 클립보드는 양쪽으로 맞춘다(글자, 파일·폴더. 규칙은 에이전트와 같은 `ClipSync`, macOS는 `NSPasteboard`, Windows는 `WinClipboard`, `src/clipboard.rs`). 화면에 끌어다 놓은 파일도 원격 클립보드로 보낸다. 바깥 제어: `sumunjang-app remote type|key|clip|files ...`가 떠 있는 앱의 마지막 세션에 보낸다(`src/remote_cli.rs`, 결과는 임시 폴더의 `sumunjang-remote-last.txt`). 아직 없는 것: 원격 커서 모양(이 컴퓨터의 커서를 쓴다), 에이전트 업데이트, 에이전트 알림(`Notice`)의 화면 표시.
- **배치**: 왼쪽 메뉴는 아이콘만 남기고 접을 수 있고, 원격접속의 연결 목록은 숨길 수 있다. 이 기기의 화면 설정이라 `localStorage`(`sumunjang.layout`)에 둔다.
- **자리만 둔 것**: 출구 경로표 화면, 홈의 출구 요약(agent 상태의 `engine.egress.entries`로 규칙 수만 보인다).

### 4.6 첫 실행 흐름

1. 설치하면 `mesh-agent` 서비스가 등록된다.
2. `sumunjang-app`을 처음 실행하면 로그인 버튼만 보인다. 게이트웨이 주소는 둘 중 하나로 정한다.
   - **사내 배포판**: 빌드 때 넣는다(`SUMUNJANG_PRESET_SERVER`). 앱은 이 주소만 쓰고 바꾸지 않는다. 디버그 빌드만 실행 때의 같은 환경 변수로 덮을 수 있다(개발용).
   - **공개 배포판**(빌드에 주소 없음): agent 설정 파일(`agent.json`)의 주소를 쓴다. Windows 설치 프로그램이 마법사 페이지에서 묻고, 비워 두었거나 macOS `.pkg`(설치 중 입력 칸을 둘 수 없다)면 앱의 첫 실행 화면이 서버 주소·업데이트 채널·로그인 때 실행을 묻는다. 저장은 OS 관리자 승인을 받아 `mesh-agent configure`가 한다. 그 뒤로는 관리자만 바꿀 수 있다(일반 사용자는 `agent.json`을 쓸 수 없다).
3. 브라우저에서 SSO 로그인을 한다(PKCE). 로그인 화면은 게이트웨이의 `/login` 하나다(3.1).
4. 컴퓨터 이름으로 만든 기기 이름으로 바로 등록한다(3.4). 그 이름을 쓸 수 없을 때만 기기 이름을 묻는다.
5. 기기별 묶음을 받아 연결한다.
6. 관리 연결 카탈로그를 동기화한다.
7. 트레이로 내려간다.

### 4.7 설치와 업데이트

자세한 내용은 [installer.md](installer.md).

- **OS마다 설치 파일 1개**
  - Windows: **Inno Setup**. 서비스는 `C:\Program Files\Sumunjang`, 앱은 사용자 영역에 설치한다(MSI는 패키지 하나가 per-machine·per-user 한 범위만 가져 이 배치를 한 파일로 못 만든다). `installer/windows/sumunjang.iss`, `build-setup.ps1`. Authenticode는 지문 환경 변수가 있을 때만 한다.
  - macOS: `.pkg`. 앱은 `/Applications`, 데몬은 `/Library/LaunchDaemons`에 설치한다. `installer/macos/build-pkg.sh`가 만든다(구성 요소: 데몬 + 앱, preinstall/postinstall로 launchd 등록·해제, `/Library/Sumunjang/uninstall.sh`). `codesign`·`productsign`·`notarytool` 단계는 환경 변수가 있을 때만 돈다.
- **자체 업데이트**
  - 서명을 확인한 뒤 업데이트한다. Ed25519 서명(`term-remote/src/update.rs`와 같은 방식)이다.
  - 형식 `mesh_proto::update`, 서버 `GET /api/v1/updates/{os}/{channel}`(서명된 파일을 그대로 줌, 서버에 키 없음), 클라이언트 확인 `mesh-update`(내장 키 없으면 거부), 서명 도구 `mesh-update-sign`.
  - 서비스와 앱을 함께 업데이트한다. 관리자가 콘솔에서 배포를 시작하면 `NetMap.update`로 신호가 가고 `mesh-agent`가 확인·설치한다([installer.md](installer.md) 4.4). 신호는 방아쇠일 뿐이고 믿는 근거는 서명이다.

### 4.8 macOS 공백

`term-sshd`, `term-cli service`, 화면 에이전트는 Windows 전용이다(`cfg(windows)`). macOS 기기를 원격접속 **대상**으로 쓰려면 다음 중 하나를 쓴다.
- macOS 기본 기능: 원격 로그인(SSH), 화면 공유(VNC)
- Sumunjang Remote의 macOS 에이전트 (새로 만들어야 함)

---

## 5. monorepo 구조

```
sumunjang/
├── Cargo.toml                 루트 워크스페이스 (crates/term 제외)
├── crates/
│   ├── shared/                mesh-proto(모듈 사이의 계약), mesh-store, mesh-common
│   ├── server/                mesh-identity, mesh-directory, mesh-policy, mesh-control,
│   │                          mesh-relay, mesh-gateway, mesh-desk, mesh-prefs, mesh-ts-compat,
│   │                          mesh-edge, mesh-console
│   ├── client/                mesh-agent, mesh-vault, mesh-update, mesh-tray-agent, platform,
│   │                          engine-mesh, engine-tailscale, engine-fortinet, engine-anyconnect, engine-axgate
│   └── term/                  원격접속 core (독립 워크스페이스: term-model, term-store, term-session,
│                              term-proto-*, term-fsops, term-remote, term-sshd, term-serve, term-cli, vdisplay)
├── apps/
│   ├── sumunjang-server/      서버 실행 파일 (모듈 조립)
│   └── sumunjang-app/         Tauri 2 앱 (화면은 web/app)
├── web/
│   ├── ui-shared/             토큰, 컴포넌트, i18n (콘솔과 앱이 공용)
│   ├── console/               서버 콘솔 SPA
│   ├── app/                   클라이언트 화면
│   └── sso/                   사용자용 SSO 화면 (빌드하면 mesh-identity의 sso_ui.html)
├── installer/                 Windows 설치 파일, macOS pkg, Linux mesh-agent 유닛
├── deploy/{linux,macos,windows,docker}/  서버 설치 스크립트(systemd·launchd·Windows 서비스·Docker)
├── ci/                        clippy 기준선
└── docs/
```

### 5.1 원격접속 core 워크스페이스: 합치지 않고 path 의존

**결정**: `crates/term`는 edition 2024와 자체 `Cargo.lock`을 쓰는 독립 워크스페이스로 두고 루트에서 `exclude`한다. 루트 워크스페이스의 crate(`apps/sumunjang-app`)는 term crate를 **path 의존**으로 링크한다(`term-model = { path = "../../crates/term/term-model" }` 등).

**합치지 않는 이유**
- `[workspace.dependencies]` 이름이 겹치는데 판이 다르다. `thiserror`(루트 1, term 2), `serde_json`(term은 `raw_value` 기능), `tokio`(기능 목록). 합치려면 term의 manifest를 모두 고치고 어느 한쪽 코드를 바꿔야 한다.
- term에는 Windows 전용 바이너리(`term-sshd`, `term-cli` 서비스·화면 에이전트)가 있다. 루트 `cargo check --workspace`에 들어오면 macOS에서 대상을 따로 빼야 한다.
- edition 2024는 문제가 아니다. edition은 crate마다 정해지므로 루트(2021)에서 path 의존으로 써도 그대로 2024로 빌드된다.
- term은 자체 릴리스(VERSION, 설치 파일)와 lock을 유지한다. 원격접속 core만 따로 시험·배포할 수 있다.

**path 의존의 대가**
- 같은 crate가 두 lock에서 서로 다른 패치 판으로 풀릴 수 있다(예: `russh`, `ssh-key`, `tokio`). semver 안의 차이다.
- 루트 `cargo test --workspace`는 term crate의 **자체 시험을 돌리지 않는다**(의존으로만 빌드). term 시험은 따로 `cd crates/term && cargo test --workspace`로 돌린다. 두 명령 모두 CLAUDE.md에 둔다.
- term에 새 의존이 생기면 두 lock이 다르게 풀릴 수 있다. 충돌이 나면 루트 쪽에서 판을 맞춘다(예: IronRDP는 `ironrdp-client` 0.1이 `ecdsa` rc 판을 고정해 russh와 충돌하므로, 루트는 `ironrdp-tokio`/`connector` 0.12 조합을 쓴다).
- 다시 따질 때: term이 Windows 전용 바이너리를 떼어 내고 `thiserror` 2로 루트와 판을 맞추면, 그때 합치는 비용이 작아진다.

---

## 6. 운영과 보안

- **기본 거부**: 정책에 없는 흐름은 막는다. 출구 노드도 허용된 조합만 내보낸다.
- **관리자 보호**
  - 콘솔과 관리 API는 게이트웨이 공개 주소에서 연다(3.9). 관리자 역할이 있는 계정만 콘솔 토큰을 받는다.
  - 관리자 2단계 인증(TOTP)은 아직 강제하지 않는다. 지금은 로그인 잠금·비밀번호 정책으로 막는다(9장).
  - 상태를 바꾸는 API 호출은 모두 감사 로그에 남긴다.
- **키**
  - 등록 토큰은 5분짜리 1회용이다.
  - 기기 키는 OS 금고에 둔다.
  - 서버 서명 키는 교체할 수 있다.
- **비상 접속**
  - 게이트웨이 호스트의 SSH(키 인증만)를 남겨 둔다. 평문 `listen`은 루프백에만 걸어 SSH 터널로 쓴다(3.9).
  - 가능하면 클라우드 방화벽에서 관리자 IP만 SSH를 허용한다.
- **백업**
  - 매일 SQLite DB, 키 디렉터리, 설정을 압축한다(`deploy/linux/backup.sh`, `sumunjang-backup.timer`). 복원은 `deploy/linux/restore.sh`.
  - 백업 파일은 서버 밖(관리자 PC, 객체 저장소 등)에 둔다.
- **비밀 정보**: 개인키, 토큰, DB는 저장소에 커밋하지 않는다.

---

## 7. 확인 상태

코드와 자동 시험(통합 시험 포함)은 있으나 실기 확인이 남은 것.

| 영역 | 자동 시험 | 실기 확인이 남은 것 |
|---|---|---|
| 자체 mesh (`mesh-control`, `mesh-relay`, `mesh-agent`) | 통합 시험 | 실제 utun/Wintun, 서로 다른 NAT 뒤 Mac·Windows 사이 연결([client-agent.md](client-agent.md) 10장) |
| 기준정보·정책 (`mesh-directory`, `mesh-policy`), 콘솔 | 서버 통합 시험. 콘솔 mock은 개발 모드(`vite --mode mock`)에만 있고 실시간 변화는 SSE `/api/v1/console/events` | — |
| 앱 (`sumunjang-app`) | 첫 실행·트레이·SSH·RDP·금고 | 실제 RDP 서버에서의 성능, 공증 (4.5.1) |
| 원격 데스크톱 카탈로그 (`mesh-desk`) | `apps/sumunjang-server/tests/desk.rs` | 실제 기기 사이 허용·차단 |
| 목적지별 출구 (`mesh-policy`, `mesh-gateway`) | `apps/sumunjang-server/tests/egress.rs` | 실제 Linux 출구 노드의 nftables 적용, 기기의 실제 경로 설치 |
| 리스너 분리·ACME (`mesh-edge`) | `apps/sumunjang-server/tests/edge.rs`, 가짜 ACME CA | 실제 ACME 발급 |
| Tailscale 호환 (`mesh-ts-compat`) | 3.8 | 실제 Tailscale 앱·CLI 접속과 데이터 경로 |
| 표준 WireGuard, 사내 SSL VPN 엔진 | 가짜 게이트웨이 시험 | 실제 서버·장비 연결([client-agent.md](client-agent.md)) |
| 설치 파일·업데이트 | macOS `.pkg` 생성·내용 확인 | Windows 빌드, 서명·공증, 중앙 배포의 실제 기기 확인([installer.md](installer.md)) |
| CI | `rust`·`term`·`web` 워크플로([ci.md](ci.md)) | — |

**후속 과제: 사용자용 SSO 화면을 Svelte로 옮기기.** `/sso/login`·`/sso/portal`·`/sso/consent`·`/sso/device`·`/sso/forgot`·`/sso/reset`은 React 묶음(`web/sso` → `sso_ui.html`)이 그린다.
- 범위: 로그인(비밀번호·TOTP·비밀번호 변경·외부 IdP·기존 세션으로 계속), 포털(세션·기기·동의·활동·앱 바로가기), OAuth 동의, 기기 코드 승인, 비밀번호 재설정. 옮긴 뒤 `web/sso`와 `sso_ui.html`을 지운다.
- 위험: 로그인·MFA·IdP·트레이 터널 승인 흐름은 보안 핵심이다. `redirect_uri`·origin 검사, PKCE, 세션 쿠키, CSRF·state 처리를 서버가 그대로 지키는지 화면별로 대조 시험을 먼저 만든다.

---

## 8. 제약과 위험

### 8.1 개발 위험
| 위험 | 내용 | 대응 |
|---|---|---|
| 직접 만들 양이 많다 | 제어, NAT 통과, 중계, 두 OS의 데이터 경로, RDP 화면 표시를 모두 직접 만든다 | 데이터 경로부터 검증한다. 기능은 단계적으로 연다 |
| NAT 통과 품질 | 대칭 NAT 같은 환경에서는 직접 연결이 어렵다 | 중계를 항상 준비해 둔다. 직접 연결 비율을 지표로 잰다 |
| macOS 데이터 경로 | launchd + utun은 배포가 쉽지만 Apple이 권하는 방식은 아니다 | App Store 배포가 필요해지면 Network Extension을 검토한다 |
| 비공개 프로토콜 호환 | Tailscale | 선택 기능으로 두고, 지원 버전 범위를 고정한다 |

### 8.2 운영 위험
| 위험 | 내용 | 대응 |
|---|---|---|
| 단일 장애점 | 서버가 멈추면 새 로그인, 기기 등록, 정책 변경이 안 된다. 이미 맺어진 P2P 연결은 유지된다 | 백업과 복원 리허설. 나중에 HA |
| 작은 메모리 | 모든 기능이 한 프로세스에 있다 | 목표 80MB 이하. 기능을 더할 때마다 측정한다 |
| 로그인 경로 공개 | SSO와 관리 콘솔이 인터넷에 열려 있다 | 로그인 보호(잠금, IP 제한), 관리자 역할 재확인, 관리자 TOTP(9장) |
| 도메인 | IP 기반 임시 도메인으로도 돌지만 ACME·쿠키·앱 빌드 주소가 도메인에 묶인다 | 기기가 늘기 전에 실제 도메인을 정한다 |

### 8.3 사이트 대역 겹침
- 두 사이트가 같은 대역을 쓰면(예: 192.168.0.0/24) 라우팅이 충돌한다.
- 대역을 확정할 때 겹치지 않게 조정한다. 바꿀 수 없으면 주소 변환(NAT64와 비슷한 방식)을 검토한다.

---

## 9. 미정 사항

| 질문 | 선택지 | 영향 |
|---|---|---|
| 코드 서명 | Apple Developer ID, Windows 인증서. 서명·공증 절차와 스크립트는 준비돼 있고 인증서가 생기면 채운다(할 일은 [installer.md](installer.md) 5장) | 4.7 |
| 사이트와 대역 | 이름, 대역, 라우터 기기. 운영 데이터라 배포할 때 정한다 | 3.2, 3.5 |
| 그룹을 나누는 기준 속성 | 부서, 역할, 사이트, 프로젝트. 운영 데이터라 배포할 때 정한다(코드는 어떤 속성이든 조건식으로 받음) | 3.2 |
| 관리자 2단계 인증(TOTP) | 지금은 단순 로그인이다. 넣을 때는 하나뿐인 로그인 화면의 `mfa` 단계(사용자 MFA)를 관리자 역할에 강제하는 방식이 가장 작다 | 3.1, 3.6, 6 |
| 출구 규칙의 도메인 조건 | DNS 응답 주소를 TTL 동안 규칙에 넣는 방식(3.5) | 3.5 |
| OpenVPN 엔진 | Rust 구현 성숙도 조사 뒤 결정 | 4.2 |
