# API 엔드포인트 맵

> `mesh-identity`의 라우트 표. `crates/server/mesh-identity/src/lib.rs`의 `.route(...)` 등록부 기준(파일 이름은 이 crate의 `src/` 기준). 라우트를 추가/변경하면 이 표도 함께 갱신하세요.

> **인증 규칙**: `/api/admin/*`(단, `init-status`·`login`·`hub/*` 제외), `/api/sync/*`, `/api/crypto/hash`, `/oauth2/v1/tunnel/force-logout` 는 `lib.rs`의 `admin_routes`에 묶여 있으며 `require_admin_mw`가 관리자 토큰(`token_use=admin`, `aud=sumunjang-admin-console`)을 요구합니다 (미인증 401, 일반 사용자 토큰 403). `hub/*`는 핸들러에서 자체 검증합니다.

> **초기 비밀번호**: 신규 DB의 첫 기동 시 `admin` 계정에 랜덤 초기 비밀번호가 생성되어 서버 로그에 1회만 출력됩니다(`SUMUNJANG_SSO_BOOTSTRAP_ADMIN_PASSWORD`로 지정 가능, 개발/데모는 `SUMUNJANG_SSO_INSECURE_DEFAULT_ADMIN=1`로 `admin`/`admin` 유지 — `GET /api/admin/init-status`의 `legacy_default`가 true). 초기 비밀번호로 로그인하면 `require_password_change=true`와 함께 10분짜리 제한 토큰(`token_use=admin_pwchange`)만 발급되며, 이 토큰은 `POST /api/admin/password`(`current_password`, `new_password` 8자 이상, 현재/초기 비밀번호·계정 ID 불가)에서만 유효합니다. 변경에 성공하면 정상 관리자 토큰이 반환됩니다.

> **로그인 보호**: `/oauth2/v1/token`, `/oauth2/v1/session/login`, `/api/admin/login`, `/api/admin/password`는 `login_protection` 설정에 따라 계정 잠금(기본 5회 실패 → 15분, HTTP 429 + `Retry-After`)과 IP 제한(실패 응답 50회)이 적용됩니다. 잠금 현황 조회/해제는 `security/locks`, `security/unlock`(`{"scope":"account","key":"user:홍길동"}` 또는 `{"scope":"ip","key":"1.2.3.4"}`), 상태 변경 관리자 API 호출은 감사 로그(`ADMIN_API`)에 자동 기록되며 `GET /api/admin/audit`(`event_type`, `username`, `q`, `from`, `to`, `limit`, `offset`)로 조회합니다.

> **Token Introspection(RFC 7662)**: `POST /oauth2/v1/introspect`(form 또는 JSON `token`, 선택 `token_type_hint`). 호출자는 **`client_secret`으로 인증한 등록 앱**(Basic 또는 본문)이어야 하며 비밀이 없는 앱은 호출할 수 없습니다(401 + `WWW-Authenticate`). 잘못된 비밀을 반복하면 client_credentials와 같은 `client` 범위로 잠깁니다(429). 응답은 유효하지 않은 모든 경우(미지·만료·서명 불일치·삭제된 사용자·폐기/사용된 리프레시 토큰·관리자 토큰)에 똑같이 `{"active":false}`이고, 유효하면 `active, token_type(Bearer/id_token/refresh_token), client_id, sub, aud, iss, exp, iat, jti, roles, scope, username, token_use`만 돌려줍니다(속성·이메일 등 프로필은 제외). 액세스 토큰은 서명·`iss`·만료 검증 외에 **사용자가 아직 존재하는지** 확인하고, `krt_` 리프레시 토큰은 소비하지 않고 조회합니다.
>
> **Device Authorization Grant(RFC 8628)**: 앱에 `allow_device_grant=true`이고 `integration_spec.allowed_grant_types`에 `urn:ietf:params:oauth:grant-type:device_code`가 있어야 합니다(기본 꺼짐). 기기는 `POST /oauth2/v1/device_authorization`(`client_id`[+`client_secret`], `scope`)으로 `device_code`(비밀, 서버에는 해시만 저장)·`user_code`(`ABCD-EFGH`, 모음 없는 20자 알파벳 8자)·`verification_uri`(`/sso/device`)·`verification_uri_complete`·`expires_in`(600)·`interval`(5)을 받고, 사용자는 어느 브라우저에서든 `/sso/device`에서 **로그인(MFA·위험 점수 포함)한 뒤** 앱·범위를 확인하고 승인/거부합니다(`GET /oauth2/v1/device/info`, `POST /oauth2/v1/device/decision`, 세션 쿠키 + Origin 검사). 기기는 `POST /oauth2/v1/token`(`grant_type=urn:ietf:params:oauth:grant-type:device_code`, `device_code`, `client_id`)을 폴링하며 `authorization_pending` → (너무 빠르면 `slow_down`, 간격 +5초) → 승인 시 `access/id/refresh` 토큰(단 한 번), 거부 시 `access_denied`, 만료·미지는 `expired_token`을 받습니다. `device_code`는 요청한 client에만 쓸 수 있고, 결정된 `user_code`는 재사용할 수 없으며, 알 수 없는 사용자 코드를 반복 입력하면 IP 기준으로 잠깁니다(`device-code` 범위). 감사 로그: `DEVICE_AUTH_STARTED/GRANT_APPROVED/GRANT_DENIED/TOKEN_ISSUED`.
>
> **Pushed Authorization Requests(RFC 9126)**: `POST /oauth2/v1/par`에 인가 요청 파라미터(`client_id`, `redirect_uri`, `state`, `code_challenge`(+`_method`), `nonce`)를 보내면 `201 {request_uri, expires_in:60}`을 돌려주고(`/authorize`와 같은 redirect_uri·PKCE 검증), 브라우저는 `/oauth2/v1/authorize?client_id=…&request_uri=…`만 들고 갑니다. `request_uri`는 **1회용·60초**이며 다른 client가 쓸 수 없고, 푸시된 값이 쿼리 파라미터를 대체합니다(로그인 리다이렉트에는 풀린 값이 이어집니다). 앱에 `require_par=true`이면 클라이언트 인증(`client_secret`)이 필수이고 일반 `/authorize` 요청은 거부됩니다. 감사 로그: `PAR_STORED`. DPoP은 검토 결과 보류했습니다(`docs/dpop-evaluation.md`).
>
> **사용자 셀프서비스**(포털 "내 보안", 세션 쿠키 필요): `GET /oauth2/v1/me/sessions`는 본인의 활성 세션(기기 UA·IP·로그인/마지막 사용/만료 시각·참여 앱, 현재 세션 표시)을 돌려주되 세션 ID(쿠키 값)는 절대 노출하지 않고 파생된 불투명 `handle`만 줍니다. `POST …/me/sessions/:handle/revoke`는 본인 세션만 종료할 수 있고(남의 handle은 404), 참여 앱에는 일반 세션 종료와 같은 백채널 로그아웃·SAML SLO가 나가며, `POST …/me/sessions/revoke-others`는 현재 세션을 제외한 모두(와 비밀번호 grant 리프레시 토큰)를 종료합니다. `GET …/me/devices`는 위험 기반 접근이 기억하는 기기(브라우저 `sumunjang_did`/UA 클라이언트)를, `DELETE …/me/devices/:device`는 그 기기를 잊게 합니다(다음 로그인은 새 기기). `GET …/me/activity`는 본인 계정의 최근 보안 이벤트 30건을 **종류와 시각만**(내부 상세 없이) 돌려줍니다. 상태를 바꾸는 호출은 `Origin`이 issuer와 같아야 합니다(CSRF). 감사 로그: `SESSION_REVOKED_BY_USER`, `DEVICE_FORGOTTEN`; 세션 로그인 실패도 이제 `USER_LOGIN_FAIL`로 기록됩니다.

> **관측성**: `GET /metrics`(Prometheus, `metrics.enabled` + Bearer 토큰), 모든 응답의 `X-Request-Id`(요청 로그·감사 `rid=`와 동일), `SUMUNJANG_LOG_FORMAT=json` — 지표 목록과 알림 예시는 `config-reference.md`의 "관측성" 절을 보세요.

> **위험 기반 접근**(`risk`): 비밀번호 로그인에서 신규 기기·신규 위치·불가능한 이동을 점수화해 허용/추가 인증(TOTP)/차단합니다(설정과 신호는 `config-reference.md`). 추가 인증이 필요하면 기존 MFA와 같은 `401 mfa_required`(코드 없이)·`401 invalid_mfa_code`로, 차단이면 `403 access_denied`로 응답하며 성공한 브라우저 로그인 응답에는 `sumunjang_did` 기기 쿠키가 함께 내려갑니다. 관리: `POST /api/admin/test/risk`, `GET /api/admin/risk/history?username=`, `POST /api/admin/risk/reset`(SUPER_ADMIN). 감사 로그: `RISK_ASSESSED`, `RISK_DENIED`, `RISK_STEP_UP_SKIPPED`, `RISK_HISTORY_RESET`.

> **제3자 앱 동의 / `sid`**: `registered_apps[].require_consent=true`인 앱은 코드 발급 전에 사용자 동의가 필요합니다. `GET /oauth2/v1/authorize`는 동의가 없으면 `/sso/consent?client_id=…&redirect_uri=…&state=…`로 리다이렉트(`prompt=none`이면 `403 consent_required`)하고, JSON 엔드포인트(`/session/authorize`, `/sso-code`, 터널)는 `403 {"error":"consent_required","consent_url":…}`, `POST /oauth2/v1/session/login`은 로그인은 성공시키되 코드 대신 응답의 `consent_url`을 줍니다. 동의 화면은 세션 쿠키로 `GET /oauth2/v1/consent/info`(앱·범위 설명)를 읽고 `POST /oauth2/v1/consent/decision {client_id,redirect_uri,state,code_challenge,…,approve}`로 결정합니다(`Origin`이 issuer와 다르면 403). 승인하면 응답의 `redirect`(원래 `/authorize` 요청)로 이어지고, 거부하면 `redirect_uri?error=access_denied&state=`로 보냅니다. 사용자는 `GET /oauth2/v1/consents`로 승인 목록을 보고 `DELETE /oauth2/v1/consents/:client_id`로 철회합니다(리프레시 토큰도 폐기). `id_token`/`logout_token`의 `sid`는 앱별 불투명 값입니다(자세한 내용은 `config-reference.md`). 감사 로그: `CONSENT_REQUIRED/GRANTED/DENIED/REVOKED`.

> **서명 키 로테이션**: ES256 서명 키는 활성 키 1개 + 교체된(retired) 키 N개로 관리됩니다. `POST /api/admin/keys/rotate`(`SUPER_ADMIN`)가 새 활성 키를 만들고 이전 키를 retired로 옮기며, retired 키는 `/.well-known/jwks.json`에 계속 게시되어 **교체 전에 발급된 토큰이 만료될 때까지 검증됩니다**(토큰은 `kid` 헤더가 가리키는 키로 검증하고 모르는 `kid`는 거부). retired 키는 `jwt_issuer.retired_key_retention_secs`(기본 7일, 0=수동 폐기 전까지 유지) 후 자동 삭제되며, 키 유출 시에는 `DELETE /api/admin/keys/:kid`로 즉시 폐기해 그 키로 서명된 토큰을 모두 무효화합니다(활성 키는 폐기 불가, 404). `GET /api/admin/keys`는 활성/retired 목록과 만료 시각을 보여 줍니다. `--key-dir`을 쓰면 개인키는 `<prefix>.pem`, retired 키는 **공개키만** `retired/<prefix>/<kid>.json`에 저장되고, 같은 key-dir을 공유하는 다른 인스턴스는 30초 안에 교체를 감지합니다(그동안은 이전 키로 서명하되 모든 인스턴스가 양쪽 키를 검증하므로 끊김 없음). `--key-dir` 없이는 교체가 메모리에만 있어 재시작하면 사라집니다. 감사 로그: `KEY_ROTATED`, `KEY_PURGED`.

> **관리자 MFA(TOTP)**: `mfa.enabled=true`이면 비밀번호 단계 다음에 2단계가 붙습니다. `POST /api/admin/login`(또는 `/api/admin/password`) 응답이 `mfa_required=true`이면 5분짜리 `admin_mfa` 토큰으로 `POST /api/admin/login/mfa`(`{"code":"123456"}` 또는 복구 코드)를, `mfa_setup_required=true`(미등록 관리자)이면 15분짜리 `admin_mfa_setup` 토큰으로 `POST /api/admin/mfa/setup`(→ `secret`, `otpauth_uri`) 후 `POST /api/admin/mfa/enable`(첫 코드 확인 → 복구 코드 8개 1회 표시 + 정식 토큰)을 호출합니다. 같은 TOTP 스텝은 재사용할 수 없고(재전송 방지), 코드 시도는 `admin-mfa` 범위로 잠금 대상입니다. 이미 활성화된 계정은 `setup`이 409이며, `SUPER_ADMIN`이 `POST /api/admin/mfa/reset {"admin_id":"…"}`로 초기화합니다(기기 분실 시).

> **비밀번호 수명 주기**(`password_policy`, 임베디드 사용자 DB 한정): `max_age_days`가 지났거나 관리자가 `POST /api/admin/users/password-expire {"username":"…"}`로 만료시킨 사용자는 비밀번호가 맞아도 `POST /oauth2/v1/session/login`·비밀번호 grant에서 `401 password_expired`를 받고(세션·토큰 미발급), `POST /oauth2/v1/password/change`(`{username,current_password,new_password,mfa_code?}`)로 새 비밀번호를 정한 뒤 다시 로그인합니다. 변경 시 복잡도 규칙(`password_reset.min_length` 포함), **현재 비밀번호 재사용 금지**, `history_count`개 이력 재사용 금지(argon2 해시만 보관), `breached_check`(`builtin` 내장 흔한 비밀번호 / `hibp` + Pwned Passwords k-익명성 조회: SHA-1 앞 5자리만 전송, `Add-Padding`, 조회 실패 시 기본 허용·`breached_check_fail_closed`로 거부 가능)가 적용되며 오류 코드는 `weak_password`/`password_reused`/`breached_password`입니다. MFA가 등록된 사용자는 변경에도 `mfa_code`가 필요합니다. 변경·재설정 성공 시 기존 세션·리프레시 토큰·터널이 모두 종료됩니다. 변경 이력은 `SSO_USER_PASSWORD`(변경 시각 + 해시 이력)에 있고, 기록이 없는 사용자는 정책 활성화 후 첫 로그인부터 기간을 셉니다. LDAP/외부 DB 사용자는 대상이 아닙니다. 감사 로그: `PASSWORD_EXPIRED`, `PASSWORD_EXPIRED_BY_ADMIN`, `PASSWORD_CHANGED`.

> **일반 사용자 MFA(TOTP)**: `mfa.user_mode`가 `optional`/`required`이면 비밀번호 로그인(`POST /oauth2/v1/session/login`, 비밀번호 grant `POST /oauth2/v1/token`)에 2단계가 붙습니다. 비밀번호를 먼저 검증한 뒤 같은 요청의 `mfa_code`(6자리 TOTP 또는 복구 코드)를 확인하는 무상태 방식이며, 등록된 사용자가 코드를 안 보내면 `401 mfa_required`, `required` 모드에서 미등록 사용자는 `401 mfa_setup_required`, 코드가 틀리면 `401 invalid_mfa_code`(반복 시 `user-mfa` 범위 잠금 429)입니다. 등록은 `POST /oauth2/v1/mfa/setup`(`{username,password}` → `secret`, `otpauth_uri`, `qr_svg`) 후 `POST /oauth2/v1/mfa/enable`(`{username,password,code}` → 복구 코드 8개, 1회 표시)이고, `optional` 모드에서는 본인의 포털 세션 쿠키가 추가로 필요합니다(비밀번호만 아는 제3자가 인증 앱을 선점하는 것을 막기 위함). `POST /oauth2/v1/mfa/disable`로 본인이 해제할 수 있으나 `required`에서는 403입니다. 같은 TOTP 스텝·복구 코드는 재사용할 수 없고, 분실 시 `SUPER_ADMIN`이 `POST /api/admin/user-mfa/reset {"username":"…"}`로 초기화합니다. 등록 정보는 내장 SQLite의 `SSO_USER_MFA` 테이블(로그인 이름 소문자 키)에 저장됩니다. 외부 IdP·SAML로 들어오는 로그인에는 적용되지 않습니다(해당 IdP 책임). 감사 로그: `USER_MFA_OK/FAIL/SETUP_REQUIRED/ENABLED/DISABLED/RESET`.

> **관리자 역할**: 역할은 `SUPER_ADMIN`, `ADMIN` 두 가지입니다(그 외 값은 400). 계정 생성·수정·삭제, `PUT /api/admin/config`, `/api/admin/sql`, `/api/sync/users`, `/api/admin/test/db-connection`, `/api/admin/test/smtp`, `mfa/reset`은 `SUPER_ADMIN`만 호출할 수 있고(`ADMIN`은 403), 마지막 `SUPER_ADMIN`은 삭제·강등·비활성화할 수 없습니다. 관리자 토큰은 사용할 때마다 계정이 활성 상태이고 역할이 같은지 다시 확인하므로(비활성화·삭제·강등 즉시 반영), 허브 WebSocket/SSE는 토큰 만료 시 종료됩니다.
>
> **시뮬레이터 인증**: `/mock-remote-auth/verify`는 `remote_auth.api_key_header`로 `remote_auth.api_key`를 보내야 하고(내장 원격 인증 클라이언트는 자동으로 보냄), 키가 없으면 401입니다. 공개된 옛 기본 API 키(`remote-auth-secret-2026`, `ext-idp-secret-key-2026`)가 설정에 있으면 기동 시 랜덤 값으로 교체됩니다.
>
> **로그인·인가 검증**: `/oauth2/v1/session/login`도 `client_id`/`redirect_uri`(등록된 URI와 정확히 일치, 등록된 URI가 없는 앱은 redirect 불가, `*`는 명시적 허용)/PKCE를 검증하고, 세션 티켓은 발급 시 지정한 `target_client_id`로만 교환됩니다. `/oauth2/v1/tunnel/bind`는 `tun_<32hex>` 형식의 `connection_id`와 같은 사이트 상대 경로 `return_to`만 받습니다. `GET /oauth2/v1/session/status`의 앱 목록에서는 `client_secret`을 제거합니다.

> **로그아웃 CSRF 방어**: `GET /oauth2/v1/logout`은 이 서버가 서명한 유효한 `id_token_hint`가 있을 때만 세션을 종료하고, 없으면 확인 버튼이 있는 HTML 폼(`POST`)만 보여 줍니다. `POST`(폼 본문 또는 빈 본문)는 바로 로그아웃합니다. `backchannel_logout_uri`(서버가 POST를 보내는 주소)는 `SUPER_ADMIN`만 바꿀 수 있습니다. 비밀번호 재설정은 웹 세션·리프레시 토큰뿐 아니라 사용자의 Tray 터널도 종료합니다(`connection_id` 자체가 로그인 자격이므로).

> **설정 화면**: 웹 콘솔(`web/console`)의 **설정 → SSO 서버 설정**(JSON 편집 + 저장 전 차이), **보안**(잠금 해제·세션·서명 키·SCIM 토큰), **SSO 도구**(진단: 접근 정책 시뮬레이터, LDAP·외부 IdP 연결 점검, SAML 메타데이터 가져오기)와 SSO 앱 편집 창(client_credentials·백채널 로그아웃)에서 로그인 보호·MFA·동시 세션·비밀번호 재설정·조건부 접근·LDAP·외부 OIDC·SAML IdP·SCIM 설정을 바꿀 수 있습니다. SCIM 토큰은 설정 저장(`PUT /api/admin/config`)으로 바꿀 수 없고 전용 API로만 발급·폐기됩니다.

> **CORS**: 등록된 앱(`enabled`)의 `allowed_origins`에 있는 Origin에만 CORS 헤더를 내려줍니다 (요청 시점의 설정을 읽으므로 즉시 반영). 웹 콘솔은 same-origin이라 영향이 없습니다.
>
> **화면**: `index_handler`는 사용자 SSO 화면 `/sso/login`·`/sso/portal`·`/sso/consent`·`/sso/device`·`/sso/forgot`·`/sso/reset`만 준다(`sso_ui.html`, 소스 `web/sso`). `/admin`은 404다. 관리 화면은 통합 서버의 웹 콘솔(`mesh-console`)이고 단독 실행 파일에는 없다.

> **설정 시크릿 마스킹**: `GET /api/admin/config`는 `hmac_secret`, `token_secret`, `client_secret`, `api_key`, `password_hash`, `custom_headers` 값, 자격증명이 포함된 `connection_string`을 `********`로 반환합니다. `PUT /api/admin/config`에서 `********`를 그대로 보내면 기존 값을 유지하고(앱은 `client_id`, 관리자는 `admin_id`로 매칭), 복원할 기존 값이 없으면 400을 반환합니다. 앱의 실제 `client_secret`은 `GET /api/admin/apps`(관리자 토큰 필요)와 `issue-key`/`rotate-secret` 응답으로 확인합니다.

| 경로 | 메서드 | 핸들러 | 파일 |
|---|---|---|---|
| `/sso/login` | GET | `index_handler` | `lib.rs` |
| `/sso/portal` | GET | `index_handler` | `lib.rs` |
| `/platform/v1/tenants` (+ `/:id`, `/:id/hosts`) | GET, POST, PUT, DELETE | `tenants::Registry::platform` (플랫폼 토큰, 멀티 테넌트 전용) | `tenants.rs` |
| `/health` | GET | `health_handler` | `config_api.rs` |
| `/metrics` | GET | `metrics_handler` (Bearer `metrics.bearer_token`) | `metrics.rs` |
| `/.well-known/openid-configuration` | GET | `oidc_discovery_handler` | `config_api.rs` |
| `/.well-known/jwks.json` | GET | `jwks_handler` | `config_api.rs` |
| `/oauth2/v1/authorize` | GET | `standard_authorize_handler` | `authorize.rs` |
| `/oauth2/v1/token` | POST | `token_handler` | `token.rs` |
| `/oauth2/v1/sso-code` | POST | `create_sso_code_handler` | `token.rs` |
| `/oauth2/v1/userinfo` | GET | `userinfo_handler` | `token.rs` |
| `/oauth2/v1/introspect` | POST | `introspect_handler` | `introspect.rs` |
| `/oauth2/v1/device_authorization` | POST | `device_authorization_handler` | `device.rs` |
| `/oauth2/v1/device/info` | GET | `device_info_handler` | `device.rs` |
| `/oauth2/v1/device/decision` | POST | `device_decision_handler` | `device.rs` |
| `/sso/device` | GET | `index_handler` (SPA 기기 승인 화면) | `lib.rs` |
| `/oauth2/v1/par` | POST | `par_handler` | `par.rs` |
| `/oauth2/v1/revoke` | POST | `revoke_handler` | `token.rs` |
| `/oauth2/v1/client-policy` | GET | `client_policy_handler` | `auth_engine.rs` |
| `/oauth2/v1/branding` | GET | `get_branding_handler` | `session.rs` |
| `/sso/consent` | GET | `index_handler` (SPA 동의 화면) | `lib.rs` |
| `/oauth2/v1/consent/info` | GET | `consent_info_handler` | `consent.rs` |
| `/oauth2/v1/consent/decision` | POST | `consent_decision_handler` | `consent.rs` |
| `/oauth2/v1/me/sessions` | GET | `my_sessions_handler` | `self_service.rs` |
| `/oauth2/v1/me/sessions/:handle/revoke` | POST | `revoke_my_session_handler` | `self_service.rs` |
| `/oauth2/v1/me/sessions/revoke-others` | POST | `revoke_other_sessions_handler` | `self_service.rs` |
| `/oauth2/v1/me/devices` | GET | `my_devices_handler` | `self_service.rs` |
| `/oauth2/v1/me/devices/:device` | DELETE | `forget_my_device_handler` | `self_service.rs` |
| `/oauth2/v1/me/activity` | GET | `my_activity_handler` | `self_service.rs` |
| `/oauth2/v1/consents` | GET | `list_consents_handler` | `consent.rs` |
| `/oauth2/v1/consents/:client_id` | DELETE | `revoke_consent_handler` | `consent.rs` |
| `/oauth2/v1/session/login` | POST | `session_login_handler` | `session.rs` |
| `/oauth2/v1/session/negotiate` | GET, POST | `negotiate_handler` (Kerberos/SPNEGO, `kerberos` 기능 + `kerberos.enabled`) | `kerberos.rs` |
| `/oauth2/v1/session/status` | GET | `session_status_handler` | `session.rs` |
| `/oauth2/v1/session/ticket` | POST | `session_create_ticket_handler` | `session.rs` |
| `/oauth2/v1/session/authorize` | POST | `session_authorize_handler` | `session.rs` |
| `/oauth2/v1/logout` | GET, POST | `rp_logout_get_handler` / `rp_logout_post_handler` | `sessions.rs` |
| `/api/admin/test/smtp` | POST (SUPER_ADMIN) | `test_smtp_handler` | `mailer.rs` |
| `/oauth2/v1/password/forgot` | POST | `password_forgot_handler` | `password_reset.rs` |
| `/oauth2/v1/password/reset` | POST | `password_reset_handler` | `password_reset.rs` |
| `/oauth2/v1/password/change` | POST | `password_change_handler` | `password_policy.rs` |
| `/api/admin/users` | POST (SUPER_ADMIN) | `admin_create_user_handler` — 내장 사용자 DB에 SSO 사용자 생성(`{username,password,name,email?,department?,roles[]}` → 201 `{sub,username}`, 409 `user_exists`, 400 `weak_password`·`external_user_db`). 비밀번호는 정책 확인 후 argon2id로 저장, 감사 `SSO_USER_CREATED_BY_ADMIN` | `user_admin.rs` |
| `/api/admin/users/:username` | DELETE (SUPER_ADMIN) | `admin_delete_user_handler` — 내장 사용자 DB에서 사용자 삭제(아이디 대소문자 무시, 사용 중지 행 포함) 후 그 사용자의 세션·리프레시 토큰·터널 종료. 200 `{sub,username,sessions_ended}`, 404 `user_not_found`, 400 `external_user_db`. 감사 `SSO_USER_DELETED_BY_ADMIN`. 등록 기기는 지우지 않는다(콘솔 기기 화면에서 삭제) | `user_admin.rs` |
| `/api/admin/users/password-expire` | POST (SUPER_ADMIN) | `admin_expire_password_handler` | `password_policy.rs` |
| `/saml/metadata` | GET | `saml_metadata_handler` | `saml.rs` |
| `/saml/sso` | GET, POST | `saml_sso_get_handler` / `saml_sso_post_handler` | `saml.rs` |
| `/saml/resume` | GET | `saml_resume_handler` | `saml.rs` |
| `/saml/slo` | GET | `saml_slo_handler` | `saml.rs` |
| *(내부 push)* SOAP `LogoutRequest` → 각 SP의 `slo_soap_url` | — | `push_logout_to_sps` (`terminate_session` 경유) | `saml.rs` |
| `/saml/idp-init` | GET | `saml_idp_init_handler` | `saml.rs` |
| `/api/admin/saml/import-metadata` | POST | `saml_import_metadata_handler` | `saml.rs` |
| `/scim/v2/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas` | GET | `scim_service_provider_config` … | `scim.rs` |
| `/scim/v2/Bulk` | POST | `scim_bulk` | `scim.rs` |
| `/scim/v2/Users` | GET, POST | `scim_list_users` / `scim_create_user` | `scim.rs` |
| `/scim/v2/Users/:id` | GET, PUT, PATCH, DELETE | `scim_get_user` / `scim_replace_user` / `scim_patch_user` / `scim_delete_user` | `scim.rs` |
| `/scim/v2/Groups` | GET, POST | `scim_list_groups` / `scim_create_group` | `scim.rs` |
| `/scim/v2/Groups/:id` | GET, PUT, PATCH, DELETE | `scim_get_group` / `scim_replace_group` / `scim_patch_group` / `scim_delete_group` | `scim.rs` |
| `/api/admin/scim/tokens` | GET, POST | `scim_tokens_list_handler` / `scim_token_create_handler` | `scim.rs` |
| `/api/admin/scim/tokens/:name` | DELETE | `scim_token_delete_handler` | `scim.rs` |
| `/oauth2/v1/idps` | GET | `list_idps_handler` | `idp.rs` |
| `/oauth2/v1/idp/:id/start` | GET | `idp_start_handler` | `idp.rs` |
| `/oauth2/v1/idp/:id/callback` | GET | `idp_callback_handler` | `idp.rs` |
| `/api/admin/test/idp` | POST | `test_idp_handler` | `idp.rs` |
| `/oauth2/v1/session/logout` | POST | `session_logout_handler` | `session.rs` |
| `/oauth2/v1/tunnel/bind` | GET | `tunnel_bind_cookie_handler` | `session.rs` |
| `/oauth2/v1/tunnel/events` | GET | `tunnel_sse_events_handler` | `authorize.rs` |
| `/oauth2/v1/tunnel/authorize` | POST | `tunnel_authorize_handler` | `authorize.rs` |
| `/oauth2/v1/approve` | POST | `tunnel_approve_handler` | `session.rs` |
| `/oauth2/v1/tunnel/approve` | POST | `tunnel_approve_handler` | `session.rs` |
| `/oauth2/v1/tunnel/force-logout` | POST | `tunnel_force_logout_handler` | `session.rs` |
| `/api/admin/hub/ws` | GET | `admin_hub_ws_handler` | `hub.rs` |
| `/api/admin/hub/sse` | GET | `admin_hub_sse_handler` | `hub.rs` |
| `/api/admin/init-status` | GET | `admin_init_status_handler` | `admin.rs` |
| `/api/admin/login` | POST | `admin_login_handler` | `admin.rs` |
| `/api/admin/password` | POST | `admin_change_password_handler` | `admin.rs` |
| `/api/admin/login/mfa` | POST | `admin_mfa_login_handler` | `mfa.rs` |
| `/api/admin/mfa/setup` | POST | `admin_mfa_setup_handler` | `mfa.rs` |
| `/api/admin/mfa/enable` | POST | `admin_mfa_enable_handler` | `mfa.rs` |
| `/api/admin/mfa/status` | GET | `admin_mfa_status_handler` | `mfa.rs` |
| `/api/admin/mfa/reset` | POST | `admin_mfa_reset_handler` | `mfa.rs` |
| `/api/admin/user-mfa/reset` | POST (SUPER_ADMIN) | `admin_user_mfa_reset_handler` | `user_mfa.rs` |
| `/oauth2/v1/mfa/setup` | POST | `user_mfa_setup_handler` | `user_mfa.rs` |
| `/oauth2/v1/mfa/enable` | POST | `user_mfa_enable_handler` | `user_mfa.rs` |
| `/oauth2/v1/mfa/disable` | POST | `user_mfa_disable_handler` | `user_mfa.rs` |
| `/api/admin/me` | GET | `admin_me_handler` | `admin.rs` |
| `/api/admin/me/notification-prefs` | GET | `get_my_notification_prefs_handler` | `admin.rs` |
| `/api/admin/me/notification-prefs` | PUT | `update_my_notification_prefs_handler` | `admin.rs` |
| `/api/admin/overview` | GET | `admin_overview_handler` | `admin.rs` |
| `/api/admin/sessions/revoke` | POST | `admin_revoke_session_handler` | `admin.rs` |
| `/api/admin/accounts` | GET | `list_admin_accounts_handler` | `admin.rs` |
| `/api/admin/accounts` | POST | `create_admin_account_handler` | `admin.rs` |
| `/api/admin/accounts/:admin_id` | PUT | `update_admin_account_handler` | `admin.rs` |
| `/api/admin/accounts/:admin_id` | DELETE | `delete_admin_account_handler` | `admin.rs` |
| `/api/admin/apps` | GET | `list_apps_handler` | `admin.rs` |
| `/api/admin/apps` | POST | `upsert_app_handler` | `admin.rs` |
| `/api/admin/apps/issue-key` | POST | `issue_app_key_handler` | `admin.rs` |
| `/api/admin/apps/:client_id` | PUT | `update_app_by_id_handler` | `admin.rs` |
| `/api/admin/apps/:client_id` | DELETE | `delete_app_handler` | `admin.rs` |
| `/api/admin/apps/:client_id/rotate-secret` | POST | `rotate_app_secret_handler` | `admin.rs` |
| `/api/admin/config` | GET | `get_config_handler` | `config_api.rs` |
| `/api/admin/config` | PUT | `update_config_handler` | `config_api.rs` |
| `/api/admin/sql` | POST | `execute_sql_handler`(쓰기 SQL은 미리보기의 `digest`를 `confirm`으로 보내야 실행, 없으면 428) | `config_api.rs` |
| `/api/admin/sql/preview` | POST | `preview_sql_handler`(SUPER_ADMIN, 트랜잭션에서 돌린 뒤 되돌림) | `config_api.rs` |
| `/api/admin/audit` | GET | `search_audit_logs_handler` | `admin.rs` |
| `/api/admin/keys` | GET | `list_keys_handler` | `keys.rs` |
| `/api/admin/keys/rotate` | POST (SUPER_ADMIN) | `rotate_key_handler` | `keys.rs` |
| `/api/admin/keys/:kid` | DELETE (SUPER_ADMIN) | `purge_key_handler` | `keys.rs` |
| `/api/admin/security/locks` | GET | `list_locks_handler` | `login_guard.rs` |
| `/api/admin/security/unlock` | POST | `unlock_handler` | `login_guard.rs` |
| `/api/admin/test/ldap` | POST | `test_ldap_handler` | `ldap_auth.rs` |
| `/api/admin/test/risk` | POST | `test_risk_handler` | `risk.rs` |
| `/api/admin/risk/history` | GET | `risk_history_handler` | `risk.rs` |
| `/api/admin/risk/reset` | POST (SUPER_ADMIN) | `risk_reset_handler` | `risk.rs` |
| `/api/admin/test/access` | POST | `test_access_handler` | `access_policy.rs` |
| `/api/admin/test/auth` | POST | `test_auth_handler` | `diagnostics.rs` |
| `/api/admin/test/sso-flow` | POST | `test_sso_flow_handler` | `diagnostics.rs` |
| `/api/admin/test/db-connection` | POST | `test_db_connection_handler` | `diagnostics.rs` |
| `/api/sync/users` | POST | `sync_users_handler` | `config_api.rs` |
| `/api/sync/status` | GET | `sync_status_handler` | `config_api.rs` |
| `/api/crypto/hash` | POST | `crypto_hash_handler` | `config_api.rs` |
| `/mock-external-idp/issue-jwt` | POST | `mock_external_idp_issue_handler` | `config_api.rs` |
| `/mock-external-idp/jwks.json` | GET | `mock_external_idp_jwks_handler` | `config_api.rs` |
| `/mock-remote-auth/verify` | POST | `mock_remote_auth_verify_handler` | `auth_engine.rs` |

## 그룹별 모듈

| 경로 접두사 | 모듈 |
|---|---|
| `/health`, `/.well-known/*`, `/api/admin/config`, `/api/admin/sql`, `/api/sync/*`, `/api/crypto/*`, `/mock-external-idp/*` | `config_api.rs` |
| `/oauth2/v1/authorize`, `/oauth2/v1/tunnel/events`, `/oauth2/v1/tunnel/authorize` | `authorize.rs` |
| `/oauth2/v1/session/*`, `/oauth2/v1/tunnel/{bind,approve,force-logout}`, `/oauth2/v1/branding` | `session.rs` |
| `/oauth2/v1/{token,sso-code,userinfo,revoke}` | `token.rs` |
| `/api/admin/{login,me,accounts,apps,overview,sessions}` | `admin.rs` |
| `/api/admin/hub/*` | `hub.rs` |
| `/api/admin/test/*` | `diagnostics.rs` |
| `/oauth2/v1/client-policy`, `/mock-remote-auth/*` | `auth_engine.rs` |
