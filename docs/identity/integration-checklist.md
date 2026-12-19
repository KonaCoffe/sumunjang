# 외부 시스템 연동 점검 체크리스트

개발 환경에서는 모의 서버(fakeredis, ldaptor, 자체 OIDC 제공자, `signxml`)로 검증했습니다. 아래는 **실제 환경에서 한 번씩 확인해야 하는 항목**과 확인 방법입니다. 각 항목은 문제가 있을 때 서버가 어떻게 반응하는지(실패 방식)도 함께 적었습니다.

## 1. Redis / Valkey (`session_store`)
- 설정: `session_store.backend="redis"`, URL은 `SSO_REDIS_URL`(비밀번호 포함 시 설정 파일에 두지 않음). TLS는 `rediss://`.
- 확인:
  1. 서버 로그에 `Session store: Redis connected (PING=PONG …)` — 연결 실패 시 **기동이 중단**됩니다.
  2. 로그인 후 `redis-cli --scan --pattern '<prefix>*'`에서 `sess:`, `rt:` 키와 TTL(`TTL <key>`)이 보여야 합니다.
  3. 서버 2대(같은 설정·`--key-dir`·`--issuer`)를 띄워 A에서 로그인한 세션 쿠키로 B의 `/oauth2/v1/session/status`가 `authenticated=true`인지 확인합니다.
  4. Tray 터널: A에 연결하고 B에서 `POST /oauth2/v1/tunnel/authorize` → A의 SSE에 `sso_request`가 도착하는지.
  5. Redis를 잠시 내리면 로그인/세션 API는 503, `/health`는 200이어야 합니다(fail-closed).
- `rediss://`: 개발에서 TLS 핸드셰이크를 확인했습니다(신뢰된 CA는 통과, 다른 CA는 거부, `session_store.ca_cert_pem`으로 사설 CA 지정). 실제 Redis와의 명령 교환은 검증하지 못했습니다.
- 미검증 항목: Redis Cluster/Sentinel, ACL 사용자(`redis://user:pw@`) — 해당 토폴로지를 쓰면 위 1~5를 그대로 반복하세요.

## 2. LDAP / Active Directory (`ldap`)
- 그룹→역할(`memberOf`)·실제 AD·중첩 그룹은 아래 수동 점검이 필요합니다.
- `POST /api/admin/test/ldap`(웹 콘솔 **SSO 도구 › 진단**의 LDAP 점검)을 순서대로: 사용자 없이(연결+서비스 계정 바인드) → 사용자 ID만(검색+역할 매핑) → 비밀번호까지(전체 로그인).
- LDAPS는 개발에서 자체 CA + ldaptor로 검증했습니다(신뢰되지 않은 CA/다른 CA는 거부, `ca_cert_pem`으로 신뢰). 실제 AD에서는 **서버 인증서의 SAN에 접속 호스트명이 있어야** 합니다(IP로 접속하면 IP SAN 필요).
- AD 전형값: `user_filter=(&(objectClass=user)(sAMAccountName={username}))`, `attr_username=sAMAccountName`, `attr_groups=memberOf`. 중첩 그룹은 `memberOf`에 나타나지 않으므로 필요하면 필터를 `(memberOf:1.2.840.113556.1.4.1941:=<그룹DN>)`로 바꾸세요.
- 실패 모양: 사용자에게는 항상 같은 "아이디 또는 비밀번호가 일치하지 않습니다"이고 원인은 서버 로그(`LDAP lookup failed` / `LDAP bind rejected`)에만 남습니다.

## 3. 외부 OIDC (Google, Microsoft Entra …) (`external_idps`)
- 제공자 콘솔의 **리디렉션 URI** = `<issuer>/oauth2/v1/idp/<id>/callback` (정확히 일치, https).
- Google: issuer `https://accounts.google.com`, Entra: `https://login.microsoftonline.com/<tenant-id>/v2.0` (v2.0 토큰의 `iss`와 같아야 함).
- 확인: 웹 콘솔 **SSO 도구 › 진단**의 외부 IdP 점검(디스커버리 + JWKS) → 로그인 화면 버튼 → 로그인 후 `/sso/portal`. `allowed_email_domains`가 비어 있으면 아무도 로그인하지 못합니다.
- 실패 모양: 로그인 화면으로 돌아오며 `?idp_error=login_failed` 배너. 상세 사유는 감사 로그 `IDP_LOGIN_FAIL`에 있습니다. Entra에서 `email` 클레임이 없으면(조직 계정 설정) `username_claim`을 `preferred_username`으로 바꾸되, 내부 사용자와 로그인 이름이 겹치면 거부됩니다.

## 4. SAML SP (Salesforce, Confluence, AWS 등) (`saml`, `saml_sps`)
- SP에 `GET /saml/metadata`(또는 SSO URL `<issuer>/saml/sso` + 인증서)를 등록하고, SP의 메타데이터를 웹 콘솔 **SSO 도구 › SAML 가져오기**에서 가져옵니다.
- SP가 요구하는 NameID 형식·속성 이름을 `attribute_mappings`로 맞춥니다(대소문자 구분). SP 시계와 서버 시계 차이는 ±30초 이내여야 합니다(`NotBefore`가 30초 앞섬).
- 서명 검증은 `signxml`로 확인했습니다. 실제 SP가 서명을 거부하면 ① Response 서명을 요구하는지(`sign_response`), ② SP가 인증서를 갱신해서 가져왔는지, ③ 시계를 확인하세요.
- SP 시작 Single Logout: SP에 IdP 메타데이터의 `SingleLogoutService`(`<issuer>/saml/slo`, Redirect)를 등록하고, 이쪽 SP 항목에 `slo_url` + SP 인증서를 넣으세요(LogoutRequest 서명 필수). 
- Assertion 암호화: SP 항목에서 `encrypt_assertions`를 켜고 SP의 **암호화 인증서**(메타데이터의 `KeyDescriptor use="encryption"`, 없으면 서명 인증서)를 넣으세요. 키 전달은 `rsa-oaep-mgf1p`(SHA-1), 본문은 기본 AES-256-GCM이며 SP가 GCM을 지원하지 않으면 `aes256-cbc`/`aes128-cbc`로 바꾸세요. 실패 모양: 인증서가 없거나 잘못되면 로그인이 400으로 거부됩니다(평문 전송 없음). SP가 복호화를 못 하면 SP 로그에 알고리즘 오류가 남으므로 알고리즘을 먼저 바꿔 보세요.
- IdP 시작 SLO: SP가 **SOAP 바인딩**을 지원하면 `slo_soap_url`을 넣으세요. 세션이 끝날 때 서명된 LogoutRequest가 도착해야 하고(SP는 IdP 인증서로 서명 검증), 실패는 감사 로그 `SAML_SLO_PUSH_FAIL`로 확인합니다. SP가 서버 주소로 직접 접근할 수 없는 네트워크(방화벽)에서는 동작하지 않습니다.
- SIEM: `audit.siem_url` 수신기에서 JSON POST가 도착하는지(`Authorization` 헤더 포함) 확인하고, `retention_days`는 내장 DB 기준입니다.

## 5. SCIM 클라이언트 (Okta, Entra)
- Groups: 그룹 이름을 `assignable_roles`의 역할 이름과 같게 만들면 멤버십이 역할로 반영됩니다(Okta push groups / Entra 그룹 프로비저닝).
- Base URL `<issuer>/scim/v2`, 인증은 웹 콘솔 **설정 › 보안**의 SCIM 토큰에서 발급한 Bearer 토큰.
- Okta: 연결 테스트가 `GET /Users?filter=userName eq "…"`와 `ServiceProviderConfig`를 호출합니다. Entra: "Test connection" 후 프로비저닝 주기(40분)를 기다립니다.
- 기존(HR) 사용자는 기본적으로 SCIM이 수정하지 못하며(`403 mutability`), 필요하면 `manage_existing_users`를 켜세요. 관리자 역할 사용자는 항상 제외됩니다.

## 5-1. 비밀번호 재설정 웹훅 (`password_reset`)
- 수신 측은 본문 원문에 대해 `HMAC-SHA256(webhook_secret)`을 계산해 `X-Sumunjang-Signature: sha256=<hex>`와 **상수시간으로 비교**한 뒤 처리하세요.
- 확인: `/sso/forgot`에서 요청 → 웹훅 수신 로그. 웹훅이 실패하면 감사 로그에 `PASSWORD_RESET_DELIVERY_FAIL`(사유는 HTTP 코드 수준)만 남고 사용자 응답은 항상 같습니다.

## 6. 리버스 프록시 / 접근 정책
- 프록시 뒤에서는 `login_protection.trust_forwarded_for=true`와 `forwarded_hops`(앞단 신뢰 프록시 수)를 맞추세요. 프록시는 `X-Forwarded-For`에 **자신이 본 클라이언트 IP를 덧붙여야** 합니다. 확인: 웹 콘솔의 접근 정책 시뮬레이터가 아닌 **실제 로그인**의 감사 로그 IP(`ACCESS_POLICY_DENIED` 상세의 `ip=`)가 클라이언트 IP인지 보세요.
- 멀티 테넌트: 프록시가 `Host` 헤더를 그대로 전달해야 합니다.

## 7. 최초 관리자 비밀번호 (운영 배포)
- 신규 DB 첫 기동 로그의 `INITIAL ADMIN PASSWORD (shown once)` 배너에서 비밀번호 확인 → 로그인 시 변경 강제.
- 사전 지정: `SUMUNJANG_SSO_BOOTSTRAP_ADMIN_PASSWORD` (배너 미출력). 통합 서버는 `/etc/sumunjang/sumunjang.env`(systemd `EnvironmentFile`)로 전달합니다.
- `SUMUNJANG_SSO_INSECURE_DEFAULT_ADMIN=1`은 개발/데모 전용(`admin`/`admin`). 운영에서 설정 금지.
- SAML 서명 키는 `SSO_KEY_DIR`(`keys/`)에 생성되므로 볼륨을 영속화하세요.

## 8. 검증하지 못한 항목

자동화 테스트로 확인한 기능과 달리, 아래는 **개발 환경에서 실행·검증하지 못했습니다.** 운영 투입 전에 해당 환경에서 직접 확인하세요.

| 항목 | 상태 | 이유 / 확인 방법 |
|---|---|---|
| Kerberos/SPNEGO(IWA) 무입력 로그인 | **MIT KDC로만 검증** | 컨테이너 안 KDC + `curl --negotiate`로 티켓→세션, 계정 없는 주체·위조 토큰·허용 외 realm 거부를 확인. **Active Directory(RC4/AES·PAC·그룹), 실제 브라우저(Chrome/Edge/Firefox 신뢰 사이트 설정), 다중 라운드 NTLM 폴백은 미검증** |
| Windows 트레이 에이전트: 자동 업데이트, 코드 서명, 인증서 핀닝 | **미구현** | 서명 인증서와 Windows 실기기가 필요. macOS에서는 컴파일 검사까지만 가능(`cfg` 유지) |
| Windows 트레이 에이전트 실기기 동작 | **미검증** | 컴파일(Win32/DPAPI 경로)과 `cargo test`는 CI Windows 잡에서 돈다([../ci.md](../ci.md)). 실제 트레이 아이콘·DPAPI 금고 동작·로컬 브릿지(19876) E2E는 미검증 |
| 실제 Active Directory(LDAPS, 중첩 그룹), Entra ID, Google, Salesforce 등 SP/IdP | **미검증** | OpenLDAP 컨테이너, 모의 IdP, 자체 서명 SP 시뮬레이션으로만 확인. 위 §2~§4 점검표를 실환경에서 수행 |
| OpenTelemetry: 실제 컬렉터/백엔드 수신 | **Jaeger로 검증** | Jaeger all-in-one(OTLP/HTTP)에서 trace id로 조회되고 서비스명·operation·parent·태그가 맞음. Tempo/Grafana Cloud 등 인증 헤더가 필요한 백엔드는 미확인 |
| 대규모 부하·장시간 안정성 | **미검증** | [performance-baseline.md](performance-baseline.md)는 단일 개발 머신 기준선일 뿐 용량 계획이 아님 |
