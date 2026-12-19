# 세션·연결 ID 기반 SSO

`mesh-identity`가 브라우저·데스크톱 앱에 SSO를 주는 세 가지 방법과, 인가 요청이 어느 세션으로 이어지는지 정하는 규칙을 적는다.

## 1. 개요

1. **웹 세션(트레이 없음)**: 사용자용 SSO 화면(`/sso/login`)에서 로그인하면 중앙 마스터 세션(`sumunjang_sso_sid` 쿠키, `ksess_...`)이 생긴다. 이후 다른 도메인의 앱이 `/oauth2/v1/authorize`로 오면 이 세션으로 바로 코드를 준다. 통합 서버에서는 `/sso/login`이 하나뿐인 로그인 화면 `/login`으로 307 이동한다([design.md](../design.md) 3.1).
2. **트레이 에이전트 연결 ID**: Windows 트레이 에이전트(`mesh-tray-agent`)가 SSE 터널(`/oauth2/v1/tunnel/events`)을 열면 서버가 고유 연결 ID(`connection_id` = `tun_...`)를 준다. 웹·Native 앱은 IP가 아니라 이 ID로 자기 트레이 터널을 1:1로 지목한다. 같은 공인 IP(NAT), 리버스 프록시, 다중 사용자 서버(RDS/VDI)에서도 다른 사용자의 트레이와 섞이지 않는다.
3. **세션 티켓**: 도메인 A에서 도메인 B(또는 웹에서 Native 앱)로 넘어갈 때 특정 `session_id`나 `connection_id`를 묶은 일회용 티켓(`kst_...`)으로 세션을 넘긴다. 서드파티 쿠키 차단과 도메인 쿠키 격리를 피한다.

## 2. 전체 구조

```mermaid
flowchart TD
    subgraph Client["클라이언트 환경 (동일 IP / 다중 도메인 / VDI / Agentless)"]
        WebApp["업무 웹 시스템 A/B\n(서로 다른 도메인)"]
        NativeApp["Native 데스크톱 앱"]
        Tray["(선택) Sumunjang Tray Agent\n고유 connection_id (tun_xxx) 보유"]
    end

    subgraph AuthServer["mesh-identity (IdP & 사용자용 SSO 화면)"]
        subgraph BuiltInSPA["사용자용 SSO 화면 (web/sso → sso_ui.html)"]
            SsoLoginView["사용자 SSO 통합 로그인 뷰\n(/sso/login)"]
            SsoPortalView["내 세션 & 앱 런처 뷰\n(/sso/portal)"]
        end
        AuthRouter["인가 결정 라우터\n(/oauth2/v1/authorize, /tunnel/authorize, /session/authorize)"]
        SessionStore[("Central Web Session Store\nkey: session_id (ksess_xxx)")]
        TunnelStore[("Active Tray Tunnel Store\nkey: connection_id (tun_xxx)")]
        TicketStore[("One-Time Session Ticket Store\nkey: ticket (kst_xxx) -> sid / conn_id")]
    end

    Tray <-->|"SSE 스트림 연결 유지\n고유 connection_id = tun_xxx 발급·보관"| TunnelStore
    WebApp -->|"SSO 요청 (connection_id 또는 session_id 또는 ticket 포함)"| AuthRouter
    NativeApp -->|"SSO 요청 (connection_id 또는 session_ticket 포함)"| AuthRouter

    AuthRouter -->|"1순위: Ticket 조회"| TicketStore
    AuthRouter -->|"2순위 (에이전트): connection_id로 특정 터널 1:1 타겟팅"| TunnelStore
    AuthRouter -->|"3순위 (Agentless): session_id로 중앙 웹 세션 타겟팅"| SessionStore
    AuthRouter -->|"4순위 (미인증): 로그인 화면으로 이동"| SsoLoginView
```

## 3. 웹 세션 SSO (`/sso/login`, `/sso/portal`)

### 3.1 흐름

```mermaid
sequenceDiagram
    autonumber
    actor User as 사용자 브라우저 (트레이 없음)
    participant AppA as 도메인 A (portal.corp.com)
    participant AppB as 도메인 B (erp.other-domain.kr)
    participant IdP as mesh-identity & SSO 화면

    Note over User,IdP: [최초 1회 로그인 - 도메인 A 접속 시]
    User->>AppA: 1. 접속 시도 (세션 없음)
    AppA->>User: 2. 302 Redirect -> IdP /oauth2/v1/authorize?client_id=app_a&redirect_uri=...&code_challenge=...
    User->>IdP: 3. GET /oauth2/v1/authorize (활성 세션/연결ID 없음)
    IdP->>User: 4. 302 Redirect -> /sso/login?client_id=app_a&redirect_uri=...
    User->>IdP: 5. 로그인 폼에서 ID/PW 제출 (POST /oauth2/v1/session/login)
    IdP->>IdP: 6. Master SSO Session 생성 (session_id = "ksess_9f8a...") + OIDC code 발급
    IdP->>User: 7. Set-Cookie: sumunjang_sso_sid=ksess_9f8a... (HttpOnly, SameSite=Lax)<br/>+ 원래 앱(AppA/callback?code=koc_111)으로 리다이렉트
    User->>AppA: 8. code=koc_111 교환 -> 도메인 A 로그인 완료

    Note over User,IdP: [도메인 B 접속 시 - 특정 마스터 세션(ksess_9f8a...)으로 무자각 자동 SSO]
    User->>AppB: 9. 다른 도메인 B 접속
    AppB->>User: 10. 302 Redirect -> IdP /oauth2/v1/authorize?client_id=app_b&redirect_uri=...
    User->>IdP: 11. GET /oauth2/v1/authorize (Cookie: sumunjang_sso_sid=ksess_9f8a... 자동 전송)
    IdP->>IdP: 12. IP가 아닌 session_id("ksess_9f8a...")로 특정 세션 즉시 식별!
    IdP->>User: 13. 로그인 화면 없이 즉시 302 Redirect -> AppB/callback?code=koc_222
    User->>AppB: 14. code=koc_222 교환 -> 도메인 B 자동 로그인 완료!
```

### 3.2 SSO 화면
1. **`/sso/login` (통합 SSO 로그인 화면)**
   - OIDC 인가 요청 파라미터(`client_id`, `redirect_uri`, `state`, `code_challenge`, `code_challenge_method`, `nonce`)를 파싱하여 요청한 애플리케이션 정보 배지 표시.
   - 이미 활성 세션(`sumunjang_sso_sid`)이나 활성 에이전트 연결(`connection_id`)이 감지되면 **"[홍길동] 계정으로 즉시 계속하기"** 원클릭 버튼과 **"다른 계정으로 로그인"** 버튼 제공.
2. **`/sso/portal` (사용자 세션 대시보드 & 웹 앱 런처)**
   - 트레이 아이콘이 없는 환경에서도 브라우저에서 현재 내 SSO 세션(`session_id`), 부서/직급/권한 클레임을 확인하고, 등록된 앱(`registered_apps`)을 클릭하여 **특정 세션 티켓(`kst_...`) 기반으로 즉시 SSO 실행**하거나 통합 로그아웃(Single Logout) 수행.

## 4. 트레이 에이전트 연결 ID (`connection_id`)

### 4.1 흐름

```mermaid
sequenceDiagram
    autonumber
    participant Tray as Sumunjang Tray Agent (사용자 PC 세션)
    participant Client as 웹 브라우저 / Native 앱
    participant IdP as mesh-identity

    Note over Tray,IdP: [1: SSE 터널 연결 및 고유 연결 ID(connection_id) 수립]
    Tray->>IdP: 1. GET /oauth2/v1/tunnel/events (Bearer Token + X-Device-Id)
    IdP->>IdP: 2. 고유 연결 ID 생성 (connection_id = "tun_7c91e2...")<br/>sse_tunnels.insert("tun_7c91e2...", ActiveSseTunnel)
    IdP-->>Tray: 3. SSE event: connected<br/>data: { "tunnel_id": "tun_7c91e2...", "connection_bind_token": "cbt_..." }
    Tray->>Tray: 4. connection_id("tun_7c91e2...")를 메모리에 저장 &<br/>현재 Windows 사용자 세션(DPAPI/로컬 브릿지 /sso/status)에 노출

    Note over Tray,IdP: [2: 클라이언트(Web/Native)의 connection_id 바인딩 및 획득]
    alt 경로 A: 로컬 브릿지(/sso/status) 또는 DPAPI 공유 파일에서 connection_id 조회
        Client->>Tray: 5A. GET http://127.0.0.1:19876/sso/status (또는 Native는 DPAPI 파일 읽기)
        Tray-->>Client: 6A. { authenticated: true, connection_id: "tun_7c91e2..." }
    else 경로 B: Tray 로그인/런처 실행 시 SSO 서버 도메인 쿠키에 connection_id 바인딩
        Tray->>IdP: 5B. 브라우저 오픈 시 /oauth2/v1/tunnel/bind?connection_id=tun_7c91e2... 호출
        IdP-->>Client: 6B. Set-Cookie: sumunjang_conn_id=tun_7c91e2... (HttpOnly, SameSite=Lax)
    end

    Note over Client,IdP: [3: IP가 아닌 연결 ID(connection_id)로 특정 터널 1:1 인가 요청]
    Client->>IdP: 7. POST /oauth2/v1/tunnel/authorize<br/>{ client_id: "web-portal", connection_id: "tun_7c91e2...", code_challenge: "..." }<br/>(또는 Cookie: sumunjang_conn_id=tun_7c91e2... 자동 포함)
    IdP->>IdP: 8. IP 비교 없이 sse_tunnels.get("tun_7c91e2...")로 O(1) 즉시 조회!
    IdP-->>Tray: 9. 해당 연결(tun_7c91e2...)로만 SSE event: sso_request 푸시
    Tray->>IdP: 10. POST /oauth2/v1/tunnel/approve { request_id, connection_id: "tun_7c91e2...", approved: true }
    IdP-->>Client: 11. 일회용 OIDC code("koc_...") 발급 완료!
```

### 4.2 연결 ID를 전달하고 찾는 경로

1. **Tray Agent의 `event: connected` 수신 및 `connection_id` 보관**
   - `crates/client/mesh-tray-agent/src/bridge.rs`의 SSE 루프가 `event: connected`의 `tunnel_id`를 `active_connection_id`에 저장하고, 로컬 브리지 `/sso/status` 응답에 `connection_id`로 내보냅니다.
2. **웹 브라우저에서의 `connection_id` 전달 (2가지 자동 방식)**
   - **방식 2-1 (SSO 서버 쿠키 바인딩 - 로컬 포트 호출조차 불필요)**:
     - Tray에서 웹을 열거나 최초 1회 연결 바인딩(`GET /oauth2/v1/tunnel/bind?connection_id=tun_xxx&bind_token=...`)을 거치면 SSO 서버 도메인에 `sumunjang_conn_id=tun_xxx` 쿠키가 설정됩니다.
     - 이후 어떤 도메인의 웹 앱이든 `/oauth2/v1/authorize` 또는 `/oauth2/v1/tunnel/authorize`를 호출하면 쿠키의 `sumunjang_conn_id`로 자신의 Tray 터널을 1:1로 찾습니다.
   - **방식 2-2 (로컬 `/sso/status` 힌트 + `connection_id` 파라미터 전달)**:
     - 브라우저가 `GET http://127.0.0.1:19876/sso/status`를 통해 `connection_id`를 얻어 `POST /oauth2/v1/tunnel/authorize`의 JSON 바디(`"connection_id": "tun_..."`) 또는 헤더(`X-SSO-Connection-Id: tun_...`)로 명시 전달합니다.
3. **Native 데스크톱 앱에서의 `connection_id` 전달 (RDS / 다중 세션 Windows 서버 완벽 대응)**
   - Windows Server RDS(원격 데스크톱) 환경에서는 한 서버(동일 IP, 동일 로컬호스트)에 여러 사용자가 동시 접속합니다.
   - 각 사용자의 Tray Agent는 그 Windows 계정의 세션 안에서만 자신의 `connection_id`(`tun_...`)를 알려 주므로, Native 앱은 이를 받아 `POST /oauth2/v1/tunnel/authorize` 호출 시 `connection_id`를 넘기면 **동일 서버 내 다른 사용자의 세션과 절대 섞이지 않고 본인의 Tray 터널과만 1:1 매칭**됩니다.
4. **서버 측 조회와 IP 폴백**
   - `sse_tunnels.get(connection_id)`로 바로 찾는다. IP로 터널을 추정하지 않으므로 같은 IP의 다른 사용자 터널과 섞이지 않는다.
   - IP 폴백(기본 꺼짐): 요청에 `connection_id`와 `session_id`가 모두 없는 클라이언트에 한해서만 `allow_ip_fallback_matching: true`일 때 단일 IP 터널 폴백을 수행하되, **동일 IP에 2개 이상의 터널이 연결되어 있으면 IP 폴백을 즉시 거부(`ambiguous_ip_tunnels`)**하고 명시적 `connection_id` 또는 웹 로그인(`/sso/login`)을 요구합니다.

## 5. 세션·연결 결정 우선순위

`mesh-identity`의 `/oauth2/v1/authorize` 및 `/oauth2/v1/tunnel/authorize`는 다음 우선순위로 대상 세션을 결정합니다:

```mermaid
flowchart TD
    Req["SSO 인가 요청 수신\n(/oauth2/v1/authorize 또는 /tunnel/authorize)"] --> P1{"1순위: 일회용 session_ticket\n(kst_...)이 전달되었는가?"}
    P1 -- Yes --> UseTicket["티켓에 바인딩된 특정 session_id 또는\nconnection_id로 즉시 1:1 매칭 (1회용 소모)"]

    P1 -- No --> P2{"2순위: 명시적 connection_id (tun_...)\n(파라미터 / X-SSO-Connection-Id 헤더 / sumunjang_conn_id 쿠키)"}
    P2 -- Yes --> LookupTunnel["sse_tunnels.get(connection_id) O(1) 조회\n-> 해당 Tray 터널로 sso_request 발송 및 승인"]

    P2 -- No --> P3{"3순위: 중앙 웹 세션 session_id (ksess_...)\n(sumunjang_sso_sid 쿠키 / X-SSO-Session-Id 헤더)"}
    P3 -- Yes --> LookupWebSession["sso_sessions.get(session_id) 조회\n-> 트레이 없이 즉시 OIDC code 발급!"]

    P3 -- No --> P4{"4순위: allow_ip_fallback=true 이고\n해당 IP의 활성 터널이 '정확히 1개'인가?"}
    P4 -- "예 (단일 PC 하위호환)" --> LookupSingleIp["해당 단일 터널로 승인 요청"]
    P4 -- "아니오 (터널 없음 or 동일 IP 다중 터널)" --> P5["5순위: 로그인 화면\n(/sso/login)으로 리다이렉트 또는 login_required 반환"]
```

구현: `crates/server/mesh-identity/src/authorize.rs`(4순위 IP 폴백은 `integration_spec.allow_ip_fallback_matching`, 기본 `false`).

## 6. 데이터 모델 (`mesh-common`)

아래는 필드의 뜻을 보이는 요약이다. 정확한 정의는 `crates/shared/mesh-common/src/oidc.rs`(`TrayStatusResponse`)와 `crates/shared/mesh-common/src/tunnel_session.rs`(나머지)에 있다.

### 6.1 트레이 에이전트 연동

```rust
/// Local Tray Bridge Status (`GET http://127.0.0.1:19876/sso/status`)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrayStatusResponse {
    pub authenticated: bool,
    pub user: Option<UserInfo>,
    pub auth_server_url: String,
    pub tray_version: String,
    /// SSO 서버 SSE 터널과 수립된 고유 연결 ID ("tun_...")
    #[serde(default)]
    pub connection_id: Option<String>,
    /// 중앙 마스터 세션 ID ("ksess_...")
    #[serde(default)]
    pub session_id: Option<String>,
}

/// Web or Native client calls SSO 서버 (`POST /oauth2/v1/tunnel/authorize`)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelAuthorizeRequest {
    pub client_id: String,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub nonce: Option<String>,
    pub state: Option<String>,
    /// IP가 아닌 특정 Tray SSE 터널을 1:1 지정하는 연결 ID ("tun_...")
    #[serde(default)]
    pub connection_id: Option<String>,
    /// 트레이 없이 특정 웹/마스터 세션을 지정하는 세션 ID ("ksess_...")
    #[serde(default)]
    pub session_id: Option<String>,
    /// 도메인 간 이동 시 특정 세션/연결을 위임하는 일회용 티켓 ("kst_...")
    #[serde(default)]
    pub session_ticket: Option<String>,
    pub device_id: Option<String>,
}

/// SSE Event payload pushed from SSO 서버 -> Tray Agent (`event: sso_request`)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelSseAuthChallenge {
    pub request_id: String,
    /// 어떤 연결 ID를 통해 들어온 요청인지 명시
    pub connection_id: String,
    pub client_id: String,
    pub client_ip: String,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub nonce: Option<String>,
}
```

### 6.2 중앙 웹 세션과 세션 티켓

```rust
/// 중앙 SSO 마스터 세션 레코드 (웹 로그인 & 에이전트 세션 통합 관리)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsoSessionRecord {
    pub session_id: String,                    // "ksess_..."
    pub user_sub: String,
    pub user: UserInfo,
    pub auth_channel: String,                  // "spa_web_login" | "tray_agent"
    pub bound_connection_id: Option<String>,   // Tray 사용 시 연결된 "tun_..." ID
    pub client_ip: String,
    pub user_agent: String,
    pub participating_clients: Vec<String>,
    pub created_at_epoch: u64,
    pub last_accessed_epoch: u64,
    pub expires_at_epoch: u64,
}

/// 특정 세션(session_id) 또는 에이전트 연결(connection_id)을 타 도메인/앱으로 전달하는 일회용 티켓 발급 요청
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CreateSessionTicketRequest {
    pub target_client_id: Option<String>,
    pub connection_id: Option<String>,
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSessionTicketResponse {
    pub session_ticket: String,                // "kst_..." (1회용, 기본 30초)
    pub session_id: Option<String>,
    pub connection_id: Option<String>,
    pub expires_in: u64,
}
```
