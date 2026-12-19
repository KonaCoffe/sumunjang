# `sso-config.json` 레퍼런스

> 소스 오브 트루스: [`crates/shared/mesh-common/src/config.rs`](../../crates/shared/mesh-common/src/config.rs)의 `SsoServerConfig`.
> 필드를 추가/변경하면 이 문서도 함께 갱신하세요. 상세 의미는 해당 구조체의 `///` 주석을 참고합니다.
> 런타임 변경은 웹 콘솔의 **설정 → SSO 서버 설정**(`PUT /api/admin/config`)으로 재시작 없이 반영되며, 파일(`SSO_CONFIG_PATH`)에 영속화됩니다.

## 최상위 키

| 키 | 구조체 | 설명 |
|---|---|---|
| `admin_auth` | `AdminAuthConfig` | 관리자 세션 TTL, 관리자/감사 로그 저장소(`storage_mode`: `embedded_sqlite` / `share_user_db` / `dedicated_db`), `seed_accounts` |
| `remote_auth` | `RemoteAuthConfig` | 인증 소스(`auth_source`: `internal_db` / `remote_api` / `hybrid_remote_first` / `hybrid_db_first`), 원격 API 요청/응답 매핑 |
| `integration_spec` | `IntegrationSpecConfig` | 프로토콜 규격: TTL, PKCE/grant 허용 목록, 세션 쿠키, Agentless 로그인, 티켓 핸드오프, `sso_execution_mode`(`hybrid`/`session_only`/`tray_only`) |
| `registered_apps` | `Vec<RegisteredSsoApp>` | 등록된 RP(웹/네이티브/트레이/서비스): `client_id`, `client_secret`, `redirect_uris`, `allowed_origins`, PKCE/서명/TTL 앱별 오버라이드 |
| `jwt_issuer` | `JwtIssuerConfig` | 발급 모드 `self`/`relay`, 서명 알고리즘(`ES256` 기본, `HS256/384/512`), `external_idp`, `client_mode_overrides`, `retired_key_retention_secs`(교체된 ES256 키의 JWKS 유지·검증 기간, 기본 604800=7일, 0=수동 폐기) |
| `database` | `DynamicUserDbConfig` | 사용자 DB: `driver`, `connection_string`, `query_mode`, 조회 SQL, `column_mapping`, `password_crypto`, `init_sql` |
| `login_branding` | `LoginBrandingConfig` | SSO 로그인/포털 화면 브랜딩(로고, 문구, 색상, 공지 등) |

## `database` 하위

- `query_mode`: `snapshot_rcu`(기본, 인메모리 스냅샷) / `direct_sql` / `hybrid_cache`
- `column_mapping`: DB 컬럼 → `sub`, `username`, 비밀번호, `name`, 이메일, 부서, 역할, 부가정보(`attributes`)
- `password_crypto`: `algorithm`(`auto`/`argon2id`/`sha512`/`sha256`/`md5`/`plain`), `encoding`, `salt_column`, `static_salt`, `salt_position`

## 환경변수 오버라이드

통합 서버는 systemd `EnvironmentFile`([`deploy/linux/sumunjang.env.example`](../../deploy/linux/sumunjang.env.example))로 넣는다. 주요 항목:

| 변수 | 용도 |
|---|---|
| `SUMUNJANG_SSO_HOST` / `SUMUNJANG_SSO_PORT` / `SUMUNJANG_SSO_ISSUER_URL` | 바인드 주소, 포트(기본 4000), OIDC issuer |
| `SSO_CONFIG_PATH` / `SSO_DB_PATH` / `SSO_KEY_DIR` | 설정 파일, SQLite DB, ES256 키 경로 |
| `SSO_DB_DRIVER` / `SSO_DB_URL` / `SSO_DB_QUERY_MODE` | 사용자 DB 오버라이드 |
| `SSO_ADMIN_DB_STORAGE_MODE` / `SSO_ADMIN_DB_DRIVER` / `SSO_ADMIN_DB_URL` / `SSO_ADMIN_DB_CUSTOM_QUERY` | 관리자/감사 DB 오버라이드 |
| `SUMUNJANG_SSO_DEMO_USERS` | `1`이면 데모 SSO 사용자(`gildong`, `admin`, `dev`, 비밀번호가 저장소에 적혀 있음)를 사용자 DB에 넣는다. 로컬 개발·시연 전용이며 기본은 넣지 않는다. 켜지 않으면 예전 판이 저장한 데모 시드 문을 설정에서 지우고, 비밀번호가 공개된 기본값 그대로인 데모 행은 시작할 때 사용 중지(`USE_YN='N'`)한다 |
| `RUST_LOG` | 로그 레벨 |

## 주의

- `sso-config.json`과 `.env`에는 시크릿(`client_secret`, `hmac_secret`, 시드 비밀번호 해시, DB 접속 문자열)이 포함될 수 있습니다. 운영 값은 커밋하지 마세요.

### PKCE·grant 기본값

설정에 값이 **없을 때** 쓰는 기본값은 좁게 잡혀 있습니다. 설정 파일이나 DB에 값을 명시하면 그 값을 씁니다.

| 항목 | 기본값 | 넓힐 수 있는 값 |
|---|---|---|
| `integration_spec.allowed_pkce_methods`, 앱별 `allowed_pkce_methods` | `S256` | `S512`, `MD5`, `plain` |
| `integration_spec.allowed_grant_types` | `authorization_code`, `refresh_token` | `password` 등 |

- Windows 트레이 에이전트(`mesh-tray-agent`)는 `password` grant로 로그인합니다. 이 에이전트를 쓰면 `allowed_grant_types`에 `"password"`를 명시하세요.
- `plain`·`MD5`·`S512` PKCE가 필요한 앱은 해당 앱의 `allowed_pkce_methods`에 명시하세요.

### 사용자 토큰 클레임

`access_token`, `id_token`, `/oauth2/v1/userinfo`에 OIDC 표준 클레임 3개를 넣습니다. discovery 문서에는 `claims_supported`가 있습니다.

| 클레임 | 값 | 없을 때 |
|---|---|---|
| `preferred_username` | 로그인 ID(`username_column`) | 로그인 ID가 비면 생략 |
| `email_verified` | 사용자 속성 `email_verified`(bool, 0/1, `true`/`false`, `Y`/`N`) | 이메일이나 속성이 없으면 생략. 확인됐다고 가정하지 않습니다 |
| `groups` | 역할 + 사용자 속성 `groups`(문자열 배열 또는 쉼표 구분), 정렬·중복 제거 | 둘 다 비면 생략 |

`column_mapping`으로 DB 열을 `email_verified`, `groups` 속성에 연결하면 클레임에 반영됩니다. 클라이언트 토큰(`client_credentials`)과 관리자 토큰에는 넣지 않습니다.

### Client Credentials (M2M) — 앱 설정 `allow_client_credentials`

서버 간(사용자 없는) 인증용 `grant_type=client_credentials`입니다. **두 곳에서 모두 허용**해야 동작합니다: `integration_spec.allowed_grant_types`에 `"client_credentials"`를 추가하고, 해당 앱에 `allow_client_credentials: true`를 설정하세요(기본 둘 다 꺼짐).

- 인증: `client_id`/`client_secret`을 본문 또는 HTTP Basic으로 전달(상수시간 비교, 실패는 사유와 무관하게 동일한 `401 invalid_client`, 반복 실패 시 `client:<id>` 범위로 잠금 + IP 제한).
- 발급: ES256 액세스 토큰 하나만(`id_token`·`refresh_token` 없음), `sub = "client:<client_id>"`, `aud = <client_id>`, `token_use = "client"`, `roles = service_roles`(기본 `["SERVICE"]`), TTL은 앱/서버 설정값을 60~3600초로 제한.
- `scope`: 요청 값이 앱의 `allowed_scopes`의 부분집합이어야 하며(아니면 `invalid_scope`), 생략하면 `openid`를 뺀 허용 scope 전체.
- 이 서버의 사용자용 엔드포인트(`userinfo`, `sso-code`, 터널, 관리자 API)는 `token_use`가 `access`/`id`가 아닌 토큰을 거부하므로 서비스 토큰으로 사용자 흐름을 쓸 수 없습니다. 리소스 서버는 JWKS(`/.well-known/jwks.json`)로 서명을 검증하고 `token_use == "client"`, `aud`, `scope`를 확인하세요.

### 멀티 테넌시 (`--tenants`)

한 프로세스·한 포트에서 **서로 완전히 분리된 SSO 인스턴스 여러 개**를 `Host` 헤더로 구분해 서비스합니다. `--tenants tenants.json`(또는 `SUMUNJANG_SSO_TENANTS`)을 주면 켜지고, 없으면 지금처럼 단일 인스턴스로 동작합니다.

```json
{"tenants":[
  {"id":"acme","hosts":["sso.acme.com"],"issuer":"https://sso.acme.com",
   "config_path":"data/acme/sso-config.json","db_path":"data/acme/sso.db","key_dir":"data/acme/keys"},
  {"id":"globex","hosts":["sso.globex.com"],"issuer":"https://sso.globex.com",
   "config_path":"data/globex/sso-config.json","db_path":"data/globex/sso.db","key_dir":"data/globex/keys"}
]}
```

테넌트마다 **별도의 설정 파일, 사용자/관리자 DB, 서명 키(JWKS·issuer), 세션 저장소 네임스페이스, 관리자 계정, SAML/SCIM/OIDC/LDAP 설정, 잠금 카운터, 이벤트 허브**를 가집니다. 한 테넌트의 토큰은 다른 테넌트에서 검증되지 않고(키와 `iss`가 다름), 관리자 토큰도 마찬가지입니다. 시작 시 검증: `id`는 `[a-z0-9-]`(32자 이하)·중복 불가, `hosts`는 포트 없는 호스트명이며 테넌트 간 중복 불가, **`config_path`·`key_dir`·`db_path`가 다른 테넌트와 겹치면 시작을 거부**합니다(공유하면 두 테넌트가 섞임). `session_store`가 Redis이면 키 접두사에 테넌트 id가 자동으로 붙습니다(`<key_prefix><id>:`). 모르는 `Host`는 404이고, `GET /healthz`는 프로세스 상태와 테넌트 수만 돌려줍니다.

**플랫폼 관리자 API — 재시작 없이 테넌트 추가·호스트 변경·제거**: 테넌트 파일에 `"data_root": "/var/lib/sumunjang/tenants"`와 `"platform_admin_token"`(또는 환경변수 `SUMUNJANG_SSO_PLATFORM_TOKEN`, 24자 이상)을 두면 `/platform/v1/*`가 열립니다(토큰이 없으면 **기능 자체가 꺼져** 404). 선택 항목 `"platform_hosts": ["platform.corp"]`를 주면 그 호스트에서만 접근할 수 있고 테넌트 호스트에서는 보이지 않습니다. 모든 호출은 `Authorization: Bearer <platform token>`(상수시간 비교)이며, 잘못된 토큰이 소스 IP당 분당 10번을 넘으면 `429`입니다.

| 호출 | 설명 |
|---|---|
| `GET /platform/v1/tenants` | 실행 중인 테넌트 목록 |
| `POST /platform/v1/tenants` `{"id","hosts":[…],"issuer","admin_password"?}` | 테넌트를 **즉시** 시작(다른 테넌트의 요청은 끊기지 않음). 저장소는 항상 `data_root/<id>/{sso-config.json,sso.db,keys/}`로 정해지며 호출자가 경로를 고를 수 없습니다(경로 조작 불가, id는 `[a-z0-9-]` 32자). `admin_password`(12자 이상)를 주면 그 값을, 안 주면 20자 랜덤 값을 만들어 **이 응답에 한 번만** `initial_admin_password`로 돌려줍니다(첫 로그인 시 변경 강제, 공개 기본 비밀번호 `admin`은 쓰이지 않음). id/호스트 중복·이미 있는 데이터 디렉터리는 `409`, 잘못된 id·약한 비밀번호는 `400`이며 실패 시 아무것도 남기지 않습니다. |
| `PUT /platform/v1/tenants/:id/hosts` `{"hosts":[…]}` | 호스트 목록을 즉시 교체(다른 테넌트의 호스트와 겹치면 `409`) |
| `DELETE /platform/v1/tenants/:id` | 서비스에서 즉시 제외(호스트는 404, 백그라운드 작업 종료, 감사 큐 flush). **디스크의 데이터는 지우지 않습니다** — 같은 id로 다시 만들려면 디렉터리를 직접 정리해야 합니다(실수로 데이터가 섞이는 것을 막는 안전장치). |

API로 바꾼 내용은 테넌트 파일에 **원자적으로 다시 기록**되어(다른 키는 보존) 재시작 후에도 유지됩니다. 한계: 테넌트의 `issuer`·경로는 API로 바꿀 수 없고(발급자가 바뀌면 기존 토큰이 모두 무효), 테넌트별 설정은 각 테넌트의 Admin UI/설정 파일로 관리하며, 단일 프로세스 안의 격리이므로 한 테넌트의 부하가 다른 테넌트에 영향을 줄 수 있습니다(리소스 제한 없음). `scripts/e2e-tenants.py`가 추가·제거 중에도 다른 테넌트의 요청이 하나도 실패하지 않음을 검증합니다.

운영 메모: ① 리버스 프록시가 원래 `Host` 헤더를 그대로 전달해야 합니다. ② 테넌트 추가·삭제는 `tenants.json` 수정 후 **재시작**이 필요합니다. ③ 테넌트의 `issuer`는 사용자가 접속하는 공개 URL이며, 내장 모의 엔드포인트(`/mock-*`)도 이 URL을 거쳐 호출됩니다. ④ 프로세스(메모리·CPU·로그)는 공유하므로 **자원 격리가 필요하면 테넌트별로 프로세스를 따로 띄우세요**. ⑤ 테넌트 목록 관리용 플랫폼 관리자 API/콘솔은 없습니다. 각 테넌트는 자기 `/admin` 콘솔을 가집니다.

### 조건부 접근 제어 (`access_policies[]`)

접속 환경(네트워크, 요일/시간)과 대상(앱, 역할, 사용자)에 따라 로그인을 제한합니다. **범위(scope)에 해당하는 요청이 정책의 조건을 하나라도 어기면 거부**하고, 해당하는 정책이 없으면 허용합니다. 비밀번호가 검증된 **뒤**에 평가하므로 정책 거부는 로그인 실패(잠금) 횟수에 포함되지 않습니다. 단, 거부 응답으로 비밀번호가 맞았다는 사실을 알 수 있습니다.

| 필드 | 설명 |
|---|---|
| `name`, `enabled` | 이름(감사 로그 `ACCESS_POLICY_DENIED`에 기록), 사용 여부 |
| `apps` | 적용할 `client_id`/SAML entityID (비우면 모든 앱, `"*"` 가능). 앱 정보가 없는 로그인(외부 IdP 등)은 `apps`가 비어 있는 정책만 적용됩니다. |
| `roles`, `usernames` | 적용 대상(둘 다 비우면 모든 사용자, 둘 다 있으면 합집합) |
| `exempt_roles` | 이 역할을 가진 사용자는 제외(비상용 관리자 계정 등) |
| `ip_allow` | 클라이언트 IP가 이 주소/CIDR(`10.0.0.0/8`, `fd00::/8`, `203.0.113.7`) 중 하나여야 함. IP를 알 수 없으면 거부(fail-closed) |
| `ip_deny` | 이 주소/CIDR에 속하면 거부 |
| `allowed_days` | 허용 요일 `1`(월)~`7`(일) (비우면 매일) |
| `allowed_start`, `allowed_end` | 허용 시간 `HH:MM` (둘 다 필요, `start > end`이면 자정을 넘김), `utc_offset_minutes`(KST = 540) 기준 |

적용 지점: 비밀번호 로그인(`/session/login`, 패스워드 그랜트), 리프레시 토큰 사용, 인가 코드 발급(`/oauth2/v1/authorize`, `/session/authorize`, `/sso-code`, 터널 승인), 외부 OIDC 로그인, SAML 응답. 클라이언트 IP는 접속 소켓의 IP이며 `X-Forwarded-For`/`X-Real-IP`는 `login_protection.trust_forwarded_for`가 켜졌을 때만 사용합니다(프록시 뒤에서는 반드시 설정하세요 — 아니면 모든 요청이 프록시 IP로 보입니다). 설정 저장 시 IP/CIDR·시간 형식을 검증하며, `POST /api/admin/test/access {"username","roles","app","ip","at"}`로 정책을 시뮬레이션할 수 있습니다. 이미 발급된 액세스 토큰과 마스터 세션은 소급해서 끊지 않습니다(리프레시 시점에 재평가).

### SCIM 2.0 프로비저닝 (`scim`)

Okta, Microsoft Entra ID 등 IdP/HR 시스템이 사용자를 자동으로 만들고 수정·퇴사 처리하는 엔드포인트(`/scim/v2`)입니다. 기본은 꺼짐이며 **임베디드 사용자 DB**에만 쓸 수 있습니다.

| 필드 | 기본값 | 설명 |
|---|---|---|
| `enabled` | `false` | 스위치(꺼져 있으면 `/scim/v2/*`는 404) |
| `tokens[]` | `[]` | `Authorization: Bearer <토큰>`. **`POST /api/admin/scim/tokens {"name":"okta"}`**(SUPER_ADMIN)로 만들면 `kscim_…` 값이 한 번만 표시되고, `GET`은 이름만, `DELETE /api/admin/scim/tokens/<이름>`로 폐기합니다. 설정 API에서는 `secret`이 마스킹되고, **`PUT /api/admin/config`로는 토큰을 추가·삭제·변경할 수 없습니다**(전용 API만 사용). |
| `user_table`, `active_column` | `TB_EMP_MASTER`, `USE_YN` | 대상 테이블/활성 플래그(`Y`/`N`). 나머지 컬럼은 `database.column_mapping`을 따릅니다. `externalId`는 별도 테이블 `SCIM_EXTERNAL_ID_MAP`에 저장되어 사용자 테이블의 스키마는 바뀌지 않습니다. |
| `manage_existing_users` | `false` | `false`이면 SCIM이 **직접 만든 사용자**(id가 `sub_prefix`로 시작)만 수정·삭제할 수 있고 HR 등에서 들어온 기존 행은 `403 mutability`입니다. `ADMIN`/`SUPER_ADMIN`/`USER_DB_ADMIN` 역할을 가진 사용자는 이 값과 무관하게 SCIM으로 절대 수정·삭제·비밀번호 변경할 수 없습니다. |
| `sub_prefix` | `SCIM-` | 새 사용자 id(`sub`) 접두사 |
| `default_roles` | `["USER"]` | 모든 SCIM 사용자가 받는 역할 |
| `assignable_roles` | `[]` | SCIM 클라이언트가 지정할 수 있는 역할(그 외는 무시). **`ADMIN`/`SUPER_ADMIN`/`USER_DB_ADMIN`은 목록에 넣어도 절대 부여할 수 없습니다**(SCIM 토큰으로 관리자 콘솔 권한을 얻는 것을 차단). PUT/PATCH는 다른 경로로 부여된 역할은 그대로 두고 `assignable_roles`만 요청 값을 따릅니다. |
| `delete_mode` | `deactivate` | `DELETE /Users/{id}`: 비활성화(행 유지) 또는 `delete`(삭제) |

`userName`과 이메일은 **대소문자 구분 없이** 유일해야 합니다(`409 uniqueness`) — 로그인 스냅샷이 소문자 키라 대소문자만 다른 계정이 기존 계정을 가릴 수 있기 때문입니다. `PUT`에서 `active`를 생략하면 현재 값을 유지합니다.

지원: `ServiceProviderConfig`/`ResourceTypes`/`Schemas`, `Users`의 목록(`filter`는 `userName`/`externalId`/`id`/`emails.value`에 대한 `eq`, `startIndex`/`count` ≤ 200)·조회·생성(201 + `Location`)·`PUT`·`PATCH`(Okta식 경로 없는 객체 값, Entra식 문자열 `"False"` 모두 처리)·삭제. 속성: `userName`, `externalId`, `displayName`, `name`, `emails`, `roles`, `active`, `password`(쓰기 전용, Argon2id로 저장), 엔터프라이즈 확장의 `department`. 비밀번호 없이 만든 사용자는 임의의 알 수 없는 해시가 들어가 로그인에 쓸 수 없습니다(LDAP/외부 로그인/비밀번호 재설정 사용). 비활성화·삭제·이름 변경·비밀번호 변경 시 해당 사용자의 웹 세션, 리프레시 토큰, 터널이 즉시 종료됩니다. 감사 로그: `SCIM_USER_CREATED/UPDATED/DEACTIVATED/DELETED`, `SCIM_TOKEN_CREATED/REVOKED`. 실패한 인증은 IP별로 제한됩니다.

**Groups** (`/scim/v2/Groups`): 목록(`filter=displayName eq "…"`)·조회·생성·`PUT`·`PATCH`(`members` add/replace/remove, `members[value eq "id"]`)·삭제. 그룹 이름이 `assignable_roles`에 있는 역할과 같으면(대소문자 무시) **멤버에게 그 역할이 부여되고, 탈퇴/그룹 삭제/이름 변경 시 회수**됩니다(회수 시 해당 사용자 세션·토큰 종료). `ADMIN`/`SUPER_ADMIN`/`USER_DB_ADMIN` 이름의 그룹은 저장만 되고 아무 권한도 주지 않습니다. 멤버는 존재하고 SCIM이 관리할 수 있는 사용자여야 합니다(관리자 역할 보유자 등은 400). 그룹/멤버십은 부가 테이블(`SCIM_GROUPS`, `SCIM_GROUP_MEMBERS`)에 저장됩니다.

**Bulk(RFC 7644 §3.7)**: `POST /scim/v2/Bulk`(`BulkRequest`, 요청당 최대 100개 작업·1MB — 초과는 `413`, `failOnErrors`로 오류 N개에서 중단)로 Users/Groups의 `POST`/`PUT`/`PATCH`/`DELETE`를 한 번에 보냅니다. 작업은 **순서대로** 실행되며 원자적이지 않습니다(앞선 작업의 성공은 뒤 작업의 실패로 되돌려지지 않음). 각 작업은 단건 엔드포인트와 **같은 핸들러**(검증, 역할 상승 차단, HR 행 보호 `403`, 감사 로그)를 거치고, 결과는 작업별 `status`/`location`(생성 시)/`response`(실패 시 SCIM 오류)로 돌려줍니다. 경로·데이터 안의 `bulkId:<id>`는 **앞서 성공한 POST**가 만든 리소스 id로 치환되고(예: 그룹 `members`가 같은 요청의 새 사용자를 참조), 알 수 없거나 앞으로 나오는(forward) 참조는 그 작업만 `409`입니다. POST에는 `bulkId`가 필수이고 중복 `bulkId`는 요청 전체가 `400`입니다. `ServiceProviderConfig.bulk`에 한도가 공개됩니다.

제한: ETag, 정렬, 복합 필터(`and`/`or`/`co` 등), 중첩 그룹, Bulk의 forward `bulkId` 참조(다중 패스 해결)는 지원하지 않습니다.

### 감사 로그 보관 / SIEM 전송 (`audit`)

| 필드 | 기본값 | 설명 |
|---|---|---|
| `retention_days` | `0` | 내장 DB의 `SSO_AUDIT_LOGS`에서 이 일수보다 오래된 행을 매시간 삭제(0 = 영구 보관). 외부 Admin DBMS 쪽은 정리하지 않습니다. |
| `siem_url` | `""` | 비어 있지 않으면(http/https) 모든 감사 이벤트를 JSON `POST`(`{source,timestamp,event_type,username,sub_id,detail}`)로 전송. 전송은 비동기·최선 노력(실패는 경고 로그만, 재시도 없음). |
| `siem_auth_header` | `""` | `Authorization` 헤더 값(예: `Splunk <token>`, `Bearer <token>`). 설정 API에서는 마스킹됩니다. |
| `siem_event_filter` | `[]` | 이벤트 유형에 이 문자열 중 하나가 포함될 때만 전송(비우면 전체) |

### SAML 2.0 IdP (`saml`, `saml_sps[]`)

이 서버가 SAML 2.0 **IdP**가 되어 SAML만 지원하는 SaaS/그룹웨어(Salesforce, Confluence 등)에 로그인을 제공합니다(Web Browser SSO: AuthnRequest는 Redirect 또는 POST 바인딩, 응답은 서명된 Assertion을 **등록된 ACS**로 HTTP-POST).

`saml`: `enabled`(기본 `false`), `entity_id`(기본 `<issuer>/saml/metadata`), `assertion_ttl_secs`(기본 300). 켜면 첫 사용 시 **RSA-2048 서명 키와 자체 서명 인증서**가 키 디렉터리(`--key-dir`/`SSO_KEY_DIR`, 없으면 `./keys`)의 `saml-idp-key.pem`/`saml-idp-cert.pem`으로 만들어져 재시작해도 유지됩니다(비공개 키는 0600). SP에는 `GET /saml/metadata`를 등록하세요(인증서, SSO 엔드포인트 포함).

`saml_sps[]`(SP 하나당 한 항목):

| 필드 | 기본값 | 설명 |
|---|---|---|
| `entity_id` | (필수) | SP entityID — AuthnRequest의 `Issuer`와 정확히 일치해야 함 |
| `acs_urls` | (필수) | 허용 ACS(POST) URL 목록, 첫 항목이 기본. 요청의 `AssertionConsumerServiceURL`은 이 중 하나와 **정확히 일치**해야 하며 응답은 항상 등록된 ACS로만 전송됩니다. |
| `nameid_format` / `nameid_source` | `emailAddress` / `email` | `emailAddress`·`persistent`·`transient`·`unspecified` / 값의 출처 `email`·`username`·`sub` |
| `attribute_mappings` | `{}` | SAML 속성 이름 → 사용자 필드(`email`,`name`,`username`,`department`,`sub`,`roles`,`attributes.<키>`). 비우면 `email`,`displayName`,`uid`,`department`,`roles` |
| `sign_response` | `false` | Assertion(항상 서명)에 더해 Response 전체도 서명 |
| `assertion_ttl_secs` | 서버값 | 이 SP의 Assertion 유효 시간(30~3600초) |
| `sp_certificate_pem`, `require_signed_requests` | `""`, `false` | SP 인증서로 **Redirect 바인딩** 서명(RSA-SHA256)을 검증. `require_signed_requests`면 서명 없는 요청 거부(POST 바인딩의 XML 서명은 검증하지 않음 → 서명을 요구하는 SP는 Redirect 바인딩 사용) |
| `allow_idp_initiated` | `false` | `GET /saml/idp-init?sp=<entityID>&relay_state=…` 허용(요청에 묶이지 않는 응답이라 기본 꺼짐) |
| `allowed_roles` | `[]` | 비어 있지 않으면 해당 역할을 가진 사용자만 이용 가능(SP별 접근 제어) |
| `enabled`, `display_name` | `true`, `""` | |

보안 처리: AuthnRequest는 DTD/ENTITY 선언 거부, 압축 해제 크기 제한(256KB), `IssueInstant` ±5분, `Destination` 검증, 요청 ID 재사용 거부(SP별 10분), 로그인 후 재개용 보류 요청은 1회용. Assertion에는 `Audience`(SP entityID), `Recipient`, `InResponseTo`, `NotBefore/NotOnOrAfter`, `SessionIndex`가 들어갑니다. 서명은 정규화(Exclusive C14N) 결과를 직접 생성하는 방식이며 독립 구현(`signxml`)으로 검증했습니다. `POST /api/admin/saml/import-metadata {"xml":"<EntityDescriptor …>"}`는 SP 메타데이터를 `saml_sps[]` 초안으로 변환해 줍니다(저장은 설정 저장으로).

| `slo_url` | `""` | SP의 SingleLogoutService(Redirect) URL. **Single Logout(SP 시작)**: SP가 보낸 *서명된* `LogoutRequest`(Redirect 바인딩, `GET /saml/slo`)를 SP 인증서로 검증하고, `NameID`가 현재 세션 사용자와 일치하면 이 서버의 SSO 세션을 종료(백채널 로그아웃 포함)한 뒤 서명된 `LogoutResponse`를 등록된 `slo_url`로 돌려보냅니다. `slo_url`과 `sp_certificate_pem`이 모두 있어야 하며, 서명 없는/잘못된 요청은 거부(강제 로그아웃 CSRF 방지), 요청 ID 재사용·`IssueInstant` ±5분·`Destination` 검증을 합니다. NameID 불일치는 `Requester` 상태로 응답하고 세션을 유지합니다. |

| `encrypt_assertions` | `false` | `saml:EncryptedAssertion`으로 전송. 서명된 Assertion 전체를 AES로 암호화하고(sign-then-encrypt) 그 키를 SP 암호화 인증서의 RSA 공개키로 RSA-OAEP(`rsa-oaep-mgf1p`, SHA-1)로 감쌉니다. **암호화 인증서가 없거나 암호화에 실패하면 로그인을 거부**하며 평문으로 보내지 않습니다. 설정 저장 시 알고리즘·인증서(RSA 2048비트 이상)를 검증합니다. |
| `sp_encryption_certificate_pem` | `""` | 암호화용 SP 인증서(PEM). 비우면 `sp_certificate_pem` 사용. SP 메타데이터 가져오기는 `KeyDescriptor use="encryption"`을 자동으로 채웁니다. |
| `encryption_algorithm` | `aes256-gcm` | `aes256-gcm`·`aes128-gcm`·`aes256-cbc`·`aes128-cbc`. GCM을 지원하지 않는 구형 SP만 CBC를 쓰세요. |
| `slo_soap_url` | `""` | **IdP 시작 SLO**: SP의 SingleLogoutService(**SOAP** 바인딩) URL. 이 SP에 Assertion을 발급한 SSO 세션이 어떤 이유로든 끝나면(RP/SAML 로그아웃, 관리자 강제 로그아웃, 비밀번호 변경·재설정, 동시 세션 초과로 밀려남) 서버가 서명된(Enveloped XML-DSig) `LogoutRequest`(NameID·SessionIndex 포함)를 SOAP으로 직접 POST합니다. 응답 `StatusCode`가 Success가 아니면 감사 로그 `SAML_SLO_PUSH_FAIL`, 성공은 `SAML_SLO_PUSH_OK`. 세션 종료를 막지 않는 fire-and-forget이며 재시도하지 않습니다. SP 시작 SLO로 로그아웃한 경우 요청한 SP에는 다시 보내지 않습니다. |

제한: **브라우저 리다이렉트(Front-channel) 방식의 IdP 시작 SLO 체인, NameID 암호화, Artifact 바인딩, ECP, IsPassive/ForceAuthn 처리는 지원하지 않습니다.** 세션이 만료로 자연 소멸할 때는 SLO를 보내지 않습니다. SOAP SLO를 지원하지 않는 SP(예: Salesforce)는 `slo_soap_url`을 비워 두세요. 참여 SP 목록(`samlpart`)은 세션 저장소에 두며, 같은 세션에서 두 SP로 동시에 로그인하면 드물게 한쪽 기록이 빠질 수 있습니다.

### 외부 OIDC 로그인 (`external_idps[]`)

Google, Microsoft Entra ID, Keycloak 등 OpenID Connect 제공자로 로그인합니다(인가 코드 + PKCE). 로그인 화면에 제공자별 버튼이 표시됩니다.

| 필드 | 기본값 | 설명 |
|---|---|---|
| `id` | (필수) | URL 슬러그 `[a-z0-9-]` — `/oauth2/v1/idp/<id>/start` |
| `display_name`, `enabled` | `""`, `true` | 버튼 이름, 사용 여부 |
| `issuer` | (필수) | 제공자 `iss`(예: `https://accounts.google.com`, `https://login.microsoftonline.com/<tenant>/v2.0`). 디스커버리 문서의 `issuer`와 일치해야 합니다. |
| `discovery_url`, `authorization_endpoint`, `token_endpoint`, `jwks_uri` | `""` | 디스커버리 URL(기본 `<issuer>/.well-known/openid-configuration`) 또는 세 엔드포인트 직접 지정 |
| `client_id`, `client_secret` | (필수) | 제공자에 등록한 앱 정보. 제공자 콘솔의 **리디렉션 URI**는 `<이 서버 issuer>/oauth2/v1/idp/<id>/callback` 입니다. `client_secret`은 설정 API에서 마스킹됩니다. |
| `scopes` | `openid profile email` | 요청 scope |
| `username_claim` | `email` | 로그인 이름으로 쓸 클레임 |
| `allowed_email_domains` | `[]` | 로그인을 허용할 이메일 도메인(대소문자 무시, 정확히 일치). **비어 있으면 아무도 로그인할 수 없습니다.** |
| `allow_any_account` | `false` | 도메인 제한 없이 제공자의 모든 계정 허용(공개 제공자에서는 위험) |
| `require_verified_email` | `true` | `email_verified == true` 필요 |
| `default_roles` | `["USER"]` | 부여할 역할 |

검증: 로그인 시작 시 만든 `state`를 **브라우저 쿠키와 서버 저장소에 함께** 묶어 로그인 CSRF를 막고(재사용 불가), ID 토큰은 제공자 JWKS로 서명(RS256/384/512·ES256/384·PS256만 — HS* 거부), `iss`, `aud`, `exp`, `nonce`를 검증합니다. 제공자 URL은 `https://`만 허용(루프백 `http://`는 테스트용, URL을 파싱해 호스트를 검사하며 `user:pass@` 형태는 거부, 직접 지정한 엔드포인트도 동일). 로그인 이름이 내부 DB 사용자와 같으면 로그인을 거부합니다(앱에서 신원이 합쳐지는 것을 방지). 로그인 후에는 마스터 SSO 세션 쿠키가 발급되고 같은 사이트 상대 경로 `return_to`로 이동합니다(그 외는 `/sso/portal`). 외부 사용자는 `sub = idp:<id>:<제공자 sub>` 별도 네임스페이스이며 **내부 DB 사용자와 이메일로 합치지 않습니다**. `POST /api/admin/test/idp {"id":"…"}`로 디스커버리·JWKS 조회와 접근 정책 설정을 점검할 수 있습니다.

### 비밀번호 셀프 재설정 (`password_reset`)

기본값은 꺼짐입니다(`enabled: false`). 전달 방식(`delivery`)은 두 가지입니다: `"webhook"`(기본) — **서명된 웹훅**으로 사내 메일/SMS 게이트웨이에 재설정 링크를 넘김, `"smtp"` — 서버가 SMTP 릴레이로 **직접 메일 발송**(아래 `smtp`).

| 필드 | 기본값 | 설명 |
|---|---|---|
| `enabled` | `false` | 기능 스위치(`webhook_url`도 필요) |
| `webhook_url` | `""` | `POST` JSON: `event`(`password_reset`), `username`, `name`, `email`, `reset_url`, `expires_in_secs`. 헤더 `X-Sumunjang-Signature: sha256=<본문 HMAC-SHA256 hex>` |
| `webhook_secret` | `""` | 서명 키(설정 API에서 마스킹). 수신 측에서 서명을 검증하세요. |
| `public_base_url` | `""` | 링크에 쓰는 공개 주소(비우면 issuer) — 링크는 `…/sso/reset#token=…` 형태로 토큰이 **URL 프래그먼트**에 들어가 서버·프록시 로그에 남지 않습니다. |
| `token_ttl_secs` | `900` | 링크 유효 시간(60~86400초로 제한) |
| `min_length` | `10` | 최소 길이. 추가로 아이디와 같을 수 없고, 한 글자 반복 불가, 대/소문자·숫자·특수문자 중 2종 이상 |
| `user_table` | `TB_EMP_MASTER` | 비밀번호를 갱신할 임베디드 사용자 테이블(컬럼은 `database.column_mapping`) |

**SMTP 직접 발송(`delivery: "smtp"`, `password_reset.smtp`)**

| 필드 | 기본값 | 설명 |
|---|---|---|
| `host`, `port` | `""`, `0` | 릴레이 주소. 포트 0 = 보안 방식의 기본값(starttls 587, tls 465, none 25) |
| `security` | `starttls` | `starttls`(서버가 STARTTLS를 지원하지 않으면 **실패** — 평문으로 내려가지 않음) / `tls`(암묵적 TLS) / `none`(평문 — 신뢰할 수 있는 내부 릴레이 전용) |
| `username`, `password` | `""` | SMTP AUTH(설정 API에서 비밀번호 마스킹). `security=none`에서 쓰려면 `allow_insecure_plaintext=true`를 명시해야 저장됩니다. |
| `ca_cert_pem` | `""` | 사설 메일 CA(PEM). 공개 CA 루트에 추가로 신뢰합니다. **서버 인증서는 CA 인증서가 아닌 정상 서버(leaf) 인증서여야 하며 SAN에 접속 호스트가 있어야 합니다.** |
| `from`, `from_name` | `""` | 발신 주소(필수)·이름 |
| `subject`, `body_template` | 기본 문구 | 제목/평문 본문. 본문 치환: `{name}` `{username}` `{reset_url}` `{minutes}` |
| `timeout_secs` | `10` | 연결·전송 제한(2~60) |

수신자 이름/주소·제목의 제어문자(CR/LF)는 제거되고 주소는 엄격히 파싱되어 **헤더 주입이 불가능**합니다. 전송 실패는 사용자 응답을 바꾸지 않고(항상 `202`) 감사 로그 `PASSWORD_RESET_DELIVERY_FAIL`에 **분류된 사유만**(`SMTP authentication failed` / `TLS failed` / `connection failed` / `timeout` / `send failed`) 남기며 자격 증명이나 서버 응답은 기록하지 않습니다. 성공은 `PASSWORD_RESET_MAIL_SENT`. 설정 후 `POST /api/admin/test/smtp {"to":"ops@corp.example"}`(SUPER_ADMIN)로 테스트 메일을 보내 확인하세요(`SMTP_TEST_OK/FAIL`). 한계: 평문 본문만 지원(HTML 템플릿 없음), 발송 재시도·큐 없음(실패하면 사용자가 다시 요청), DKIM 서명은 릴레이 책임입니다.

흐름: `POST /oauth2/v1/password/forgot {"identifier":"아이디 또는 이메일"}`는 계정 유무와 관계없이 항상 `202`입니다(계정 열거 방지). 이메일이 등록된 임베디드 DB 사용자에게만 토큰을 만들고, 새 요청은 이전 토큰을 무효화하며, 대상별 3회/시간·IP별 20회/시간으로 제한합니다. `POST /oauth2/v1/password/reset {"token","new_password"}`는 정책을 먼저 검사(오타로 토큰이 소모되지 않음)한 뒤 토큰을 원자적으로 1회 소비하고 Argon2id 해시를 저장하며, 해당 사용자의 웹 세션·리프레시 토큰을 모두 종료하고 로그인 잠금을 해제합니다. 감사 로그: `PASSWORD_RESET_REQUESTED/DONE/DELIVERY_FAIL/UNKNOWN`. 화면은 `/sso/forgot`, `/sso/reset`이며 로그인 화면에 "비밀번호를 잊으셨나요?" 링크가 있습니다.

제한: **임베디드 사용자 DB의 사용자만** 가능합니다. LDAP/원격 API 사용자나 외부 DBMS 사용자는 원본 시스템에서 변경해야 하며, 이런 계정은 요청이 와도 아무 안내도 나가지 않습니다(응답은 동일).

### 동시 로그인 제어 (`session_policy`)

| 필드 | 기본값 | 설명 |
|---|---|---|
| `max_sessions_per_user` | `0` | 사용자당 동시 마스터 SSO 세션 수 상한(`0` = 무제한) |
| `on_exceed` | `"kick_oldest"` | 상한에 도달했을 때: `"kick_oldest"` 가장 오래된 세션을 종료하고 새 로그인 허용 / `"deny_new"` 새 로그인을 `409 session_limit_reached`로 거부 |

대상은 `/oauth2/v1/session/login`으로 만드는 **웹 마스터 세션**입니다(패스워드 그랜트로 받은 토큰, Tray 터널은 제외). 세션 목록은 세션 저장소의 사용자별 인덱스를 쓰므로 Redis 모드에서는 인스턴스 전체에 걸쳐 적용됩니다. 종료된 세션에는 아래 백채널 로그아웃이 전송되고 감사 로그에 `SESSION_KICKED`/`SESSION_LIMIT_DENIED`가 남습니다. 동시에 로그인이 몰리면(다중 인스턴스) 일시적으로 상한을 1~2개 초과할 수 있습니다.

### 표준 로그아웃 (RP-Initiated + Back-Channel)

앱(`registered_apps[]`) 설정:

| 필드 | 설명 |
|---|---|
| `allow_device_grant` / `require_par` | Device Authorization Grant 허용(기본 꺼짐; 서버 허용 grant 목록에 `urn:ietf:params:oauth:grant-type:device_code`도 필요) / 이 앱은 PAR(`/oauth2/v1/par`)로만 인가 요청을 보낼 수 있고 `client_secret` 인증이 필수. 자세한 흐름은 `api-endpoints.md`. |
| `backchannel_logout_uri` | 마스터 세션이 끝날 때(로그아웃, 동시 로그인 제한, 관리자 강제 로그아웃) 이 세션에 참여한 앱으로 `logout_token`을 `POST`(form `logout_token=`)합니다. `http(s)://` 절대 URL만 허용, 리다이렉트 따라가지 않음, 5초 제한, 실패는 로그인/로그아웃을 막지 않고 감사 로그(`BACKCHANNEL_LOGOUT_OK/FAIL`)에만 기록. |
| `post_logout_redirect_uris` | `GET/POST /oauth2/v1/logout`에서 로그아웃 후 이동할 수 있는 URI(정확히 일치). |

`logout_token`은 ES256(JWKS로 검증)이며 `typ=logout+jwt`, 클레임 `iss`, `aud`(=client_id), `sub`, `sid`(앱별 불투명 세션 ID — id_token의 `sid`와 같은 값, 실제 세션 쿠키 값이 아님), `iat`, `exp`(+120초), `jti`, `events`(`http://schemas.openid.net/event/backchannel-logout`)이고 `nonce`는 없습니다. 앱은 `sub`(또는 `sid`)의 로컬 세션을 종료하고 2xx로 응답하세요. 참여 앱은 세션에서 `authorize`/`login`에 `client_id`를 쓴 앱입니다.

`id_token`에도 같은 `sid`가 들어갑니다(세션 로그인으로 받은 인가 코드·리프레시 토큰으로 발급한 토큰만; 비밀번호 grant·트레이 터널 발급분에는 세션이 없어 `sid`가 없음). `sid`는 `SHA-256(서버 비밀 | 세션 ID | client_id)`에서 파생한 32자리 hex이므로 **앱마다 값이 달라** 앱끼리 세션을 상관시킬 수 없고, 앱은 로그인 시 받은 `sid`와 로그아웃 토큰의 `sid`를 매칭해 자기 로컬 세션을 종료할 수 있습니다. (이전 릴리스는 `logout_token.sid`에 세션 ID 원문을 실었습니다 — 값이 바뀌었으니 앱이 이를 세션 ID로 해석하지 않는지 확인하세요.)

**제3자 앱 동의(Consent)** — `registered_apps[].require_consent`(기본 `false`), `consent_ttl_days`(기본 365, 0=철회 전까지). 켜면 그 앱으로 가는 **모든** 인가 코드 발급 경로(`/authorize`, `/session/login`, `/session/authorize`, `/sso-code`, 터널 승인)가 사용자의 승인을 먼저 요구합니다. 브라우저 흐름은 `/sso/consent` 화면(앱 이름·리다이렉트 호스트·받는 정보 목록, 승인/거부)으로 보내고, JSON 엔드포인트는 `403 consent_required` + `consent_url`을 돌려줍니다(`prompt=none`도 `consent_required`). 승인은 (사용자, 앱) 단위로 `SSO_CONSENT`에 저장되며, 앱의 `allowed_scopes`가 승인 당시보다 늘었거나 유효기간이 지나면 다시 묻습니다. 사용자는 포털의 "허용한 앱"에서 철회할 수 있고(`DELETE /oauth2/v1/consents/:client_id`), 철회하면 그 앱의 리프레시 토큰도 폐기됩니다. 승인/거부 요청은 세션 쿠키 + `Origin` 검사(CSRF)를 거치며 `redirect_uri`·PKCE는 `/authorize`와 같은 규칙으로 검증합니다. 1st-party 앱은 기본값(`false`)을 유지하세요.

RP-Initiated Logout: `GET|POST /oauth2/v1/logout?id_token_hint=…&post_logout_redirect_uri=…&state=…` — 세션 쿠키의 마스터 세션을 종료하고 쿠키를 지웁니다. `post_logout_redirect_uri`는 **유효한(이 서버가 서명한, 만료돼도 됨) `id_token_hint`의 대상 앱에 등록된 URI일 때만** 리다이렉트하고, 아니면 `200 {"status":"logged_out"}`를 돌려줍니다. 디스커버리 문서에 `end_session_endpoint`, `backchannel_logout_supported`가 포함됩니다.

### LDAP / Active Directory 인증 (`ldap`)

`remote_auth.auth_source`를 `"ldap"`(LDAP만) 또는 `"hybrid_ldap_first"`(LDAP 실패 시 내부 DB — 로컬 관리자·서비스 계정용)로 두면 사용합니다. 방식은 **검색 후 바인드**입니다: 서비스 계정(`bind_dn`)으로 `user_filter`에 맞는 사용자를 정확히 1명 찾고, 찾은 DN으로 **별도 연결**에서 입력한 비밀번호로 바인드해 검증합니다.

| 필드 | 기본값 | 설명 |
|---|---|---|
| `url` | `""` | `ldaps://dc.corp.local:636` 권장. `ldap://`는 `start_tls: true`가 필요합니다. |
| `start_tls` | `false` | `ldap://` 연결을 StartTLS로 승격 |
| `allow_insecure_plaintext` | `false` | 평문 `ldap://` 허용(비밀번호가 평문 전송 — 테스트 전용) |
| `ca_cert_pem` | `""` | 추가로 신뢰할 CA 인증서(PEM, 여러 개는 이어 붙임) — 사설 CA/AD CS 인증서용. 시스템 신뢰 저장소에 **더해서** 사용하며 호스트명(SAN) 검증은 그대로 수행됩니다. |
| `tls_insecure_skip_verify` | `false` | 서버 인증서 검증 생략(운영 금지) |
| `bind_dn` / `bind_password` | `""` | 검색용 서비스 계정(비우면 익명 검색). `bind_password`는 설정 API에서 마스킹됩니다. |
| `base_dn` | `""` | 검색 루트 (예: `dc=corp,dc=local`) |
| `user_filter` | `(&(objectClass=person)(sAMAccountName={username}))` | `{username}`은 LDAP 이스케이프되어 치환됩니다(필터 주입 불가). OpenLDAP 예: `(&(objectClass=inetOrgPerson)(uid={username}))` |
| `attr_username` / `attr_sub` | `sAMAccountName` | 로그인 ID / 주체(`sub = sub_prefix + 값(소문자)`) 속성 |
| `attr_name` / `attr_email` / `attr_department` / `attr_groups` | `displayName` / `mail` / `department` / `memberOf` | 프로필·그룹 속성 |
| `sub_prefix` | `LDAP-` | 내부 DB 사용자와 `sub` 충돌 방지 접두사 |
| `group_role_mappings` | `{}` | 그룹(전체 DN 또는 CN, 대소문자 무시) → 토큰에 추가할 역할 |
| `default_roles` | `["USER"]` | 모든 LDAP 사용자가 받는 역할 |
| `require_group` | `null` | 지정하면 해당 그룹 구성원만 로그인 가능 |
| `timeout_secs` | `8` | 연결·검색·바인드 제한 시간 |

동작 메모: 실패 시 사용자에게는 항상 같은 메시지(계정 존재 여부 비노출)를 돌려주고 상세 원인은 서버 로그에만 남습니다. 빈 비밀번호는 익명 바인드 우회를 막기 위해 거부합니다. LDAP 사용자는 내부 DB에 없으므로 로그인 시 프로필을 세션 저장소에 기억해(`xuser:` 키, 리프레시 토큰·세션 만료까지) 토큰 갱신·SSO 조회에 씁니다. **디렉터리에서 계정을 비활성화하면 이미 발급된 액세스 토큰·세션은 만료될 때까지 유효하지만, 리프레시 토큰을 쓸 때마다 디렉터리를 다시 조회**해 계정이 없거나 `require_group`을 벗어나면 거부하고 역할도 갱신합니다(디렉터리에 연결할 수 없으면 리프레시도 실패 — fail-closed). 연결 점검은 `POST /api/admin/test/ldap`(`{"username":"…","password":"…"}` 선택)으로 단계별 결과를 확인할 수 있습니다.

### 터널 IP 매칭 (`integration_spec.allow_ip_fallback_matching`)

기본값은 `false`입니다. `true`이면 `connection_id`나 세션이 없는 `GET /oauth2/v1/authorize` 요청이 **같은 IP의 유일한 Tray 터널**의 사용자로 승인 없이 코드를 발급받습니다. 같은 NAT/프록시 뒤의 다른 사용자가 이 경로로 타인의 코드를 받을 수 있으므로, 꼭 필요하고 `trust_forwarded_for`를 올바르게 설정한 폐쇄망에서만 켜세요.

### 세션 저장소 (`session_store`)

마스터 SSO 세션, 일회용 티켓·인가 코드, 리프레시 토큰을 어디에 두는지 정합니다. **기동 시 한 번만 읽으므로 변경하려면 재시작**이 필요합니다(`PUT /api/admin/config`로 바꿔도 실행 중인 저장소는 그대로).

| 필드 | 기본값 | 설명 |
|---|---|---|
| `backend` | `"memory"` | `"memory"`: 프로세스 메모리(단일 인스턴스, 재시작 시 초기화). `"redis"`: Redis/Valkey(여러 인스턴스 공유, 재시작해도 세션 유지) |
| `url` | `""` | `redis://[:비밀번호@]host:6379/0`, TLS는 `rediss://`. 환경변수 `SSO_REDIS_URL`이 있으면 우선하므로 비밀번호를 설정 파일에 두지 않아도 됩니다. `GET /api/admin/config`에서는 비밀번호가 있으면 마스킹됩니다. |
| `key_prefix` | `"sumunjang:"` | 모든 키 앞에 붙는 접두사(한 Redis를 여러 환경이 공유할 때) |
| `connect_timeout_ms` | `3000` | 기동 시 연결 제한 시간 |
| `ca_cert_pem` | `""` | `rediss://`(TLS)에서 추가로 신뢰할 사설 CA 인증서(PEM). 비우면 공개 웹 PKI 루트만 사용합니다. 인증서 검증을 끄는 옵션은 없습니다. |
| `share_user_state` | `false` | `backend: "redis"`일 때 인스턴스별 SQLite에 있던 **사용자 MFA 등록·복구 코드, 동의, 비밀번호 변경 시각·재사용 이력, 로그인 위험 이력**을 Redis에 둡니다(아래 참고). `memory` 백엔드와 함께 켜면 기동을 거부합니다. |

**사용자 상태 공유(`share_user_state`)** — 켜면 위 4가지 상태가 `<key_prefix>[<tenant>:]state:*` 키로 저장되어 여러 인스턴스가 같은 값을 봅니다(MFA 동일 TOTP 스텝 재사용 방지·복구 코드 1회 사용도 인스턴스 간에 지켜지도록 갱신은 Redis 락으로 직렬화). 이 상태들은 TTL이 없으므로 **Redis에 영속성(AOF/RDB)과 복제를 설정**하세요 — Redis가 비면 MFA 등록이 사라집니다(세션만 잃는 것과 다릅니다). 처음 켠 인스턴스가 자기 SQLite의 기존 행을 Redis로 복사하고(마커 키 `state:migrated:v1`), 이후 인스턴스는 공유본만 씁니다. 따라서 **데이터가 있는 인스턴스를 먼저 시작**하세요(다른 인스턴스의 로컬 행은 가져오지 않습니다). 끄면 SQLite 쪽 옛 값으로 돌아가므로 주의하세요. Redis 오류 시 보안 검사는 약해지지 않습니다: 읽을 수 없는 MFA 기록은 해당 사용자의 로그인을 거부하고, 비밀번호 이력은 읽기에 실패하면 쓰지 않습니다. 감사 로그, SCIM 매핑/그룹, **사용자 계정 자체(내장 DB)** 와 `sso-config.json`은 여전히 인스턴스별입니다 — active-active에서는 사용자를 외부 DB/LDAP로 두고 설정 파일을 같은 소스에서 배포하세요.

Redis 모드 동작: 키마다 TTL이 걸리고(`code`·`ticket`은 해당 TTL, `sess`는 세션 만료까지, `rt`는 `refresh_token_ttl_secs`), 일회용 항목은 `GETDEL`로 소비해 여러 인스턴스에서도 한 번만 사용됩니다. 기동 시 Redis에 연결하지 못하면 **메모리로 조용히 대체하지 않고 기동을 중단**하며, 운영 중 Redis가 끊기면 로그인·세션 요청은 `503`으로 실패합니다(fail-closed, `/health`는 200 유지).

**SSE 터널(Tray)**: 연결 객체 자체는 연결된 인스턴스에만 있지만, Redis 모드에서는 터널 메타데이터(`tun:` 키, TTL 60초를 20초마다 갱신 — 인스턴스가 죽으면 자동 소멸)와 승인 대기(`pend:`)를 공유하고, 인스턴스별 pub/sub 채널(`<prefix>node:<boot_id>`)로 `sso_request`·`force_logout` 이벤트와 Tray의 승인 응답을 소유 인스턴스에 전달합니다. 따라서 Tray 연결·웹 인가 요청·승인 요청이 서로 다른 인스턴스로 가도 동작하며 sticky 설정이 필요 없습니다. pub/sub 메시지는 연결이 끊긴 동안 유실될 수 있어(승인은 타임아웃으로 실패) 재시도하면 됩니다. 터널 목록(`/health`, 관리자 개요)은 클러스터 전체를 보여 줍니다.

로그인 잠금·IP 제한 카운터(`login_protection`)와 잠금 해제도 같은 저장소(`gf:`/`gl:` 키)를 쓰므로 인스턴스 간에 공유됩니다(저장소 장애 시 보호 기능은 fail-open, 로그인 자체는 503). 여러 인스턴스를 쓸 때는 **모든 인스턴스가 같은 설정을 공유**해야 합니다(특히 `jwt_issuer.hmac_secret`, `admin_auth.token_secret`, 같은 `--key-dir`의 서명 키, 같은 issuer).

### 관리자 2단계 인증 (`mfa`)

| 필드 | 기본값 | 설명 |
|---|---|---|
| `enabled` | `false` | `true`이면 모든 관리자가 비밀번호 후 TOTP(RFC 6238, SHA-1, 6자리, 30초, ±1스텝 허용)를 통과해야 하며, 미등록 관리자는 첫 로그인에서 등록을 강제받습니다. 소규모 환경은 꺼 두어도 됩니다. |
| `issuer_label` | `"Sumunjang SSO"` | 인증 앱에 표시되는 발급자 이름 |

관리자별 등록 정보(`admin_auth.mfa_enrollments`: TOTP 시크릿, 복구 코드 해시, 마지막 사용 스텝)는 설정 파일에 저장되며 `GET /api/admin/config`에는 노출되지 않고 `PUT`으로도 덮어쓰이지 않습니다. `mfa.enabled`는 **관리자 로그인에만** 적용됩니다. `mfa.enabled`를 켜기 전에 SUPER_ADMIN 한 명이 먼저 등록을 마쳐 두면 안전합니다. 복구 코드와 인증 앱을 모두 잃으면 다른 SUPER_ADMIN이 초기화하거나, 설정 파일에서 `mfa.enabled`를 `false`로 되돌려 복구하세요.

**일반 사용자 MFA** — `mfa.user_mode`: `"off"`(기본) / `"optional"`(포털 세션에서 스스로 등록, 등록한 사용자는 항상 코드 필요) / `"required"`(미등록 사용자는 로그인 중 QR로 등록해야 세션·토큰 발급). 로컬 DB·LDAP 비밀번호 로그인에 적용되고 외부 IdP/SAML 경유 로그인은 제외입니다. 등록 정보(TOTP 시크릿은 **평문**, 복구 코드는 해시)는 내장 SQLite `SSO_USER_MFA`에 있으므로 DB 파일을 시크릿처럼 보호·백업하세요. 내장 SQLite는 인스턴스별이므로 여러 인스턴스를 쓸 때는 같은 DB 파일을 공유하거나(공유 볼륨) 후속 공유 저장소 지원 전까지 단일 인스턴스에서 사용하세요. `required`로 켜기 전에 안내/초기화 절차(`/api/admin/user-mfa/reset`)를 준비하세요.

### 로그인 보호 (`login_protection`)

| 필드 | 기본값 | 설명 |
|---|---|---|
| `enabled` | `true` | 계정 잠금·IP 제한 전체 스위치 |
| `max_failures` | `5` | 윈도우 내 계정당 실패 허용 횟수 (초과 시 잠금) |
| `failure_window_secs` | `900` | 실패 횟수를 세는 구간(초) |
| `lockout_secs` | `900` | 잠금 유지 시간(초) |
| `ip_max_failures` | `50` | 윈도우 내 IP당 로그인 실패(401) 응답 허용 횟수 (공용 NAT 고려해 넉넉히) |
| `trust_forwarded_for` | `false` | 신뢰하는 리버스 프록시 뒤에서만 `true`. 로그인 제한뿐 아니라 터널 IP 매칭·조건부 접근 제어·감사 기록의 IP에도 적용되며, `false`이면 헤더를 무시하고 접속한 소켓 IP만 사용합니다. |
| `forwarded_hops` | `1` | 앞단의 신뢰 프록시 수. 클라이언트 IP는 `X-Forwarded-For`의 **오른쪽에서** N번째 값입니다(프록시가 덧붙인 값만 신뢰하고 클라이언트가 앞에 넣은 값은 무시). 항목이 N개보다 적으면 소켓 IP를 사용합니다. |

사용자(`user:<ID>`)와 관리자(`admin:<ID>`) 계정은 범위를 분리해 집계하며, 존재하지 않는 ID도 동일하게 집계해 잠금 응답으로 계정 존재 여부가 드러나지 않습니다. 잠금 상태는 메모리에만 있어 재시작하면 초기화됩니다(다중 인스턴스에서는 인스턴스별). 특정 ID를 의도적으로 실패시켜 잠글 수 있는 트레이드오프가 있으므로, 필요하면 `max_failures`를 늘리거나 관리자 잠금 해제 API를 사용하세요.

### 로그인 화면·사용자 동기화 보안 기본값

- `login_branding.show_demo_accounts`의 기본값은 `false`입니다. `true`로 켜면 공개 로그인 화면에 데모 계정(ID/비밀번호) 버튼이 노출되므로 운영 환경에서는 켜지 마세요. 시드 데모 사용자(`gildong`, `dev`, `admin` 등)는 운영 배포 전에 삭제하거나 비밀번호를 바꾸세요.
- `POST /api/sync/users`의 `table_name`은 `SSO_*`(관리자 계정·감사 로그)와 `sqlite_*` 테이블을 대상으로 지정할 수 없습니다.

### 데이터베이스 경로와 `--db-path`

서버는 처음 시작할 때 해석한 로컬 SQLite 경로를 설정 파일(`database.connection_string`)에 **기억**합니다. 이후 `--db-path` 또는 `SSO_DB_PATH`를 명시하면 기억된 로컬 경로보다 **명시한 값이 우선**합니다(다를 때 경고 로그). 이전에는 기억된 경로가 항상 이겼기 때문에, DB를 옮기거나 다른 위치로 복구하면 서버가 예전 경로에 빈 DB를 새로 만들어 쓰는 함정이 있었습니다. 외부 DBMS URL(`postgres://…` 등)과 세미콜론 연결 문자열은 덮어쓰지 않습니다. 백업/복구는 `docs/backup-restore.md`.

### 관측성: Prometheus `/metrics`, 상관 ID, JSON 로그 (`metrics`)

**`/metrics`** — 기본 꺼짐. `metrics.enabled=true` + `metrics.bearer_token`(16자 이상, 설정 조회 시 마스킹)이면 `GET /metrics`가 Prometheus 텍스트 형식으로 응답하며 `Authorization: Bearer <token>`이 필요합니다(없거나 틀리면 401, 꺼져 있으면 404). `metrics.allowed_cidrs`를 채우면 그 IP/CIDR에서 온 스크레이프만 허용합니다(프록시 뒤라면 `login_protection.trust_forwarded_for` 필요). 멀티 테넌트에서는 테넌트별 Host의 `/metrics`가 각자의 지표를 내며 `tenant` 라벨이 붙습니다.

```yaml
scrape_configs:
  - job_name: sumunjang
    metrics_path: /metrics
    authorization: { type: Bearer, credentials_file: /etc/prometheus/sumunjang.token }
    static_configs: [{ targets: ["sso.corp.local:4000"] }]
```

| 지표 | 종류 | 설명 |
|---|---|---|
| `sumunjang_http_requests_total{method,route,status}` | counter | `route`는 **라우트 템플릿**(`/oauth2/v1/consents/:client_id`), 없는 경로는 `unmatched` → 라벨 폭발·경로 노출 없음 |
| `sumunjang_http_request_duration_seconds{method,route}` | histogram | 응답 헤더가 나갈 때까지 시간(SSE 스트림은 연결 유지 시간 제외) |
| `sumunjang_http_requests_in_flight` | gauge | 처리 중인 요청 |
| `sumunjang_audit_events_total{event_type}` | counter | 감사 이벤트 종류별 횟수 — `SESSION_LOGIN`, `USER_LOGIN_FAIL`, `ACCOUNT_LOCKED`, `RISK_DENIED`, `CONSENT_GRANTED`, `SAML_SLO_PUSH_FAIL` … (로그인 성공/실패율·잠금 급증·정책 거부율 알림에 사용). 알 수 없는 문자열은 `OTHER`로 묶음 |
| `term_store_errors_total` | counter | 세션 저장소(Redis) 장애 횟수(프로세스 전체) |
| `sumunjang_sse_tunnels_active`, `sumunjang_user_snapshot_users` | gauge | 연결된 Tray 터널 수, 사용자 스냅샷 크기 |
| `sumunjang_signing_key_age_seconds`, `sumunjang_signing_keys_retired` | gauge | 활성 서명 키 나이(교체 주기 알림용), JWKS에 남은 이전 키 수 |
| `sumunjang_audit_mirror_pending` / `_mirrored_total` / `_failures_total` / `_dropped_total` | gauge / counter | 외부 Admin DBMS 감사 미러(아래 "감사 로그 저장")의 대기 행, 성공, 실패 시도, 버려진 행 |
| `sumunjang_build_info{version}` | gauge | 항상 1 |

알림 예: `rate(sumunjang_audit_events_total{event_type="ACCOUNT_LOCKED"}[5m]) > 0.5`(잠금 급증), `rate(sumunjang_http_requests_total{status=~"5.."}[5m]) / rate(sumunjang_http_requests_total[5m]) > 0.02`, `increase(term_store_errors_total[5m]) > 0`(Redis 장애), `sumunjang_signing_key_age_seconds > 86400*180`. 활성 세션 수 같은 저장소 전체 집계는 Redis `SCAN` 비용 때문에 노출하지 않습니다.

**상관 ID** — 모든 요청에 id가 붙습니다: 호출자가 보낸 `X-Request-Id`(64자 이하 `[A-Za-z0-9._-]`, 아니면 무시) → 없으면 W3C `traceparent`의 trace-id(32 hex) → 없으면 새 UUID. 응답 헤더 `X-Request-Id`로 돌려주고, 요청 처리 중의 **모든 로그 줄**(tracing span `req{request_id,method,path}`)과 **감사 로그 `detail`의 `rid=…`**(SIEM 전송 포함)에 같은 값이 남아 접근 로그·애플리케이션 로그·감사 추적을 한 id로 연결합니다. 리버스 프록시가 `X-Request-Id`를 만들어 주면 그대로 이어집니다. 접근 로그(`sumunjang_auth_server::access`, info; `/health`·`/metrics`는 debug)에는 경로만 기록하고 **쿼리스트링(인가 코드·티켓·state)은 기록하지 않습니다**. **서버발(outbound) 전파** — 요청 처리 중 서버가 보내는 호출(백채널 로그아웃, 비밀번호 재설정 웹훅, SAML SOAP SLO, 원격 인증 API, 토큰 relay)에 같은 `X-Request-Id`와 W3C `traceparent`(trace-id 유지, span-id는 해당 요청의 서버 span)를 붙입니다. 요청과 무관한 백그라운드 작업(감사 미러 큐, 키 유지보수, 터널 구독)에는 붙지 않습니다.

### Kerberos/SPNEGO 무입력 로그인 (`kerberos`)

도메인 PC의 브라우저가 Kerberos 티켓으로 비밀번호 없이 SSO 세션을 만듭니다(Integrated Windows Authentication). **`kerberos` cargo 기능으로 빌드된 서버**가 필요하며(`cargo build --features kerberos`, 빌드 시 `libkrb5-dev`·`libclang-dev`, 실행 시 `libgssapi-krb5-2`; 제공 Dockerfile은 이미 포함), 설정에서 켜기 전에는 엔드포인트가 404입니다. 기능 없이 빌드한 서버에서 `kerberos.enabled=true`를 저장하면 설정 API가 거부합니다.

```json
"kerberos": {
  "enabled": true,
  "keytab_path": "/etc/sumunjang/http.keytab",
  "service_principal": "HTTP@sso.corp.example",
  "allowed_realms": ["CORP.EXAMPLE"],
  "lowercase_username": true
}
```

- 준비: AD/KDC에서 서비스 계정에 SPN `HTTP/sso.corp.example`을 등록하고 keytab을 만들어 서버에 둡니다(파일 권한 600). 브라우저는 이 호스트명으로 접속해야 하고, Chrome/Edge는 신뢰 사이트(Intune 정책 `AuthServerAllowlist`), Firefox는 `network.negotiate-auth.trusted-uris`에 등록해야 티켓을 보냅니다. `service_principal`을 비우면 keytab의 어떤 키든 받습니다.
- `GET|POST /oauth2/v1/session/negotiate`: 헤더가 없으면 `401 WWW-Authenticate: Negotiate`, 있으면 GSSAPI로 검증 → 주체 `user@REALM`의 realm이 `allowed_realms`(필수, 비어 있으면 설정 거부)에 있어야 하고 서비스 주체(`HTTP/...`)는 사용자로 취급하지 않습니다 → 로그인 ID(`lowercase_username`이면 소문자)로 **내장 DB 사용자**를 찾습니다(없으면 `401 unknown_user`) → 비밀번호 로그인과 같은 계정 잠금·위험 평가·접근 정책을 거쳐 세션 쿠키를 발급합니다(응답은 `/session/login`과 같은 JSON, `code`는 없음). 상호 인증 토큰이 있으면 `WWW-Authenticate: Negotiate <token>`로 돌려줍니다.
- **사용자 MFA에 등록된 사용자**는 Kerberos가 단일 요소이므로 `mfa_required`를 받고 로그인 화면으로 넘어가야 합니다. 비밀번호 만료 정책은 적용되지 않습니다(비밀번호를 쓰지 않음). 감사: 성공은 `SESSION_LOGIN`(채널 `spnego`), 실패는 `SPNEGO_FAIL`.
- 한계: 다중 라운드 협상(NTLM 폴백·SPNEGO 재협상)은 지원하지 않습니다(Kerberos 단일 라운드만). 디렉터리(LDAP) 전용 사용자 매핑과 로그인 화면의 자동 시도 버튼은 아직 없습니다. 검증은 MIT KDC로 했고(`scripts/e2e-kerberos.sh`) **Active Directory·실제 브라우저 조합은 확인하지 못했습니다.**

### 분산 트레이싱: OpenTelemetry (`tracing`)

요청 1건당 SERVER span 1개를 OTLP/HTTP(JSON)로 컬렉터에 내보냅니다. 기본 꺼짐.

```json
"tracing": {
  "enabled": true,
  "otlp_endpoint": "http://otel-collector:4318",
  "headers": { "Authorization": "Bearer ..." },
  "service_name": "sumunjang-identity",
  "sample_ratio": 1.0
}
```

- 전송 대상은 `<otlp_endpoint>/v1/traces`. `headers` 값은 관리자 설정 API에서 `********`로 마스킹됩니다. 설정은 재시작 없이 반영됩니다.
- 들어온 `traceparent`가 있으면 그 trace에 **자식 span**으로 참여하고 호출자의 샘플링 플래그를 따릅니다(parent-based). 없으면 새 trace를 만들고 `sample_ratio`(0.0~1.0)로 샘플링합니다. 샘플링 결정은 outbound `traceparent` 플래그로도 전달됩니다.
- span: 이름 `METHOD /route-template`, kind SERVER, 속성 `http.request.method`, `http.route`, `url.path`(쿼리 제외), `http.response.status_code`, `sumunjang.request_id`; 5xx는 status ERROR. 리소스: `service.name`, `service.version`, `service.instance.id`, 멀티 테넌트면 `sumunjang.tenant`. `/health`·`/metrics`는 추적하지 않습니다.
- 내보내기는 best effort: 4096개 큐 + 백그라운드 배치(최대 256개, 5초 타임아웃). 컬렉터가 느리거나 죽으면 span을 버리고 요청에는 영향이 없습니다. `sumunjang_trace_spans_total{result="exported|failed|dropped"}`로 확인합니다. 재시도는 하지 않습니다.
- 한계: DB/Redis/LDAP 호출용 하위 span은 만들지 않습니다(서버 span과 outbound HTTP 전파만).

**JSON 로그** — 환경변수 `SUMUNJANG_LOG_FORMAT=json`이면 한 줄에 JSON 객체 하나(`timestamp`, `level`, `fields`, `target`, 그리고 `span.request_id`)로 출력합니다(Loki/ELK 수집용). 기본은 사람이 읽는 텍스트이고 레벨은 `RUST_LOG`로 조절합니다.

### 감사 로그 저장 (쓰기 경로)

감사 행은 **임베디드 SQLite에 동기로** 먼저 기록됩니다(출처의 기준, `journal_mode=WAL`/`synchronous=NORMAL` — 프로세스가 죽어도 이미 쓴 행은 남고, 정전·OS 장애에서는 마지막 체크포인트 이후 일부를 잃을 수 있는 기존과 같은 수준). 파일 DB를 쓰면 감사 INSERT는 **전용 두 번째 연결**(같은 파일, WAL)과 캐시된 prepared statement로 실행되어 사용자 조회·MFA·동의 등 다른 쿼리와 연결 락을 다투지 않습니다(`:memory:` DB는 연결을 나눌 수 없어 기존 연결을 씁니다).

`admin_auth.storage_mode`가 `dedicated_db`/`share_user_db`(PostgreSQL·MySQL·MSSQL·Oracle)이고 `audit.external_mirror`가 `true`(기본)이면 같은 행의 **외부 사본**이 만들어집니다. `audit.external_mirror=false`로 끄면(Admin UI "감사 로그 보관 / SIEM 전송"; 설정 저장 시 즉시 적용 — 설정 저장 경로와 설정 파일로 끈 뒤 재시작하는 경로를 모두 `scripts/e2e-audit-mirror.py`가 실제 PostgreSQL로 검증) 감사 로그는 내장 SQLite에만 남고 큐에 있던 사본은 버려지며, 다시 켜면 그 시점부터의 이벤트만 기록됩니다(꺼 둔 동안의 이벤트는 소급하지 않음). 사본이 켜져 있을 때 이전에는 요청 스레드가 외부 DBMS 왕복을 기다렸습니다. 이제는 크기 제한 큐(최대 10,000행)에 넣기만 하고 전용 스레드가 순서대로 기록합니다:
- 행은 한 번에 최대 100개씩 꺼내 순서대로 INSERT합니다(드라이버 추상화에 트랜잭션/다중 행 API가 없어 문장은 행마다 하나).
- DBMS에 닿지 않으면(연결 오류 + 핑 실패) 큐를 보존한 채 0.5초 → 최대 30초 백오프로 재시도하고, **죽은 연결(DBMS 재시작)은 스스로 재접속**한 뒤 같은 행을 다시 씁니다. INSERT 15초·핑 5초 타임아웃이 있어 멈춘(hung) DBMS가 요청에 영향을 주지 않습니다.
- DBMS는 응답하는데 특정 행만 거부하면 3번 재시도 후 그 행만 버립니다(큐가 막히지 않음).
- 큐가 가득 차면 새 사본을 버립니다(`sumunjang_audit_mirror_dropped_total`, 로컬 감사 로그에는 남아 있음).
- 정상 종료(SIGTERM/SIGINT) 시 남은 큐를 최대 5초 동안 비웁니다.

**손실 범위**: 로컬 SQLite 사본은 영향이 없습니다. 외부 사본은 비정상 종료(SIGKILL, `panic=abort`, 정전) 시 **아직 기록되지 않은 대기 행**을 잃을 수 있으며(정상일 때 보통 수 밀리초 분량, 외부 DBMS 장애 중에는 최대 큐 크기), 재시도는 적어도 한 번 전달이라 타임아웃 후 성공한 INSERT가 중복 행을 만들 수 있습니다. 외부 DBMS에서 감사를 조회하는 Admin UI는 최근 몇 초의 이벤트가 늦게 보일 수 있습니다. (참고 — 이전 릴리스의 결함, 수정됨: ① 외부 DBMS 쿼리의 `:이름` 형태 파라미터 키 39곳이 모두 빈 문자열로 바인딩되어 외부 감사 사본의 모든 컬럼이 비고 외부 Admin DBMS 관리자 로그인이 "비활성화된 관리자 계정 ()"으로 실패했습니다 — 이제 키의 `:` 접두사 유무와 무관하게 매칭합니다. 기존에 이 상태로 외부 DBMS에 쌓인 빈 `SSO_AUDIT_LOGS`/`SSO_ADMIN_ACCOUNTS` 행은 자동으로 정리되지 않으므로 필요하면 수동으로 지우세요(관리자 계정 행은 `ADMIN_ID=''`인 것). ② PostgreSQL 클라이언트는 DBMS가 재시작되면 연결이 죽은 채로 남았는데, 이제 다음 쿼리에서 자동으로 재접속합니다. MySQL은 커넥션 풀이 자체 복구하며 MSSQL·Oracle 클라이언트는 아직 자동 재접속이 없습니다.)

### 위험 기반 접근 (`risk`)

조건부 접근(`access_policies`)이 고정 규칙이라면, `risk`는 사용자 **본인의 최근 로그인 이력**과 비교해 점수를 매깁니다. 대상은 비밀번호 로그인(`/session/login`, 비밀번호 grant)이며, 비밀번호·만료 확인 뒤 MFA 이전에 평가하고 로그인이 끝까지 성공했을 때만 이력(`SSO_LOGIN_HISTORY`, 사용자당 최근 100건·`history_days`)에 기록합니다. 이력이 없는 사용자의 첫 로그인은 기준선이라 점수가 없습니다(`history_days`보다 오래 로그인하지 않으면 다시 기준선).

| 신호 | 기본 점수 | 조건 |
|---|---|---|
| `new_device` | 30 | 기기 식별자가 이력에 없음. 브라우저는 로그인 응답으로 내려주는 장기 쿠키 `sumunjang_did`(HttpOnly, 1년), 쿠키가 없는 네이티브/API 클라이언트는 User-Agent 해시 |
| `new_location` | 30 | 위치(구역 이름 또는 국가)가 이력에 없음 |
| `impossible_travel` | 60 | 직전 로그인 위치와 150km 이상 떨어져 있고 거리/시간이 `max_travel_kmh`(900)를 넘음 |

점수 ≥ `step_up_score`(50, 0=사용 안 함)이면 **TOTP/복구 코드를 요구**합니다 — `mfa.user_mode`가 `off`여도 이미 등록한 사용자에게는 적용됩니다(등록하려면 `optional`/`required`여야 함). 미등록 사용자는 `step_up_unenrolled`(`allow` 기본: 허용+감사 `RISK_STEP_UP_SKIPPED`, `deny`: 차단). 점수 ≥ `deny_score`(기본 0=사용 안 함)이면 코드를 줘도 `403 access_denied`입니다. 점수가 0보다 크면 감사 로그 `RISK_ASSESSED`(신호·IP·위치 포함), 차단은 `RISK_DENIED`.

위치는 ① `zones[]`(IP/CIDR → 이름, 선택적 위도/경도, `trusted`) 또는 ② 신뢰 프록시/CDN이 넣어 주는 헤더(`country_header`, `lat_header`, `lon_header`; 예 `CF-IPCountry`)에서 얻습니다. **헤더는 `login_protection.trust_forwarded_for`가 켜져 있을 때만 신뢰**합니다(아니면 누구나 위조 가능). `trusted` 구역(사내망·VPN)에서의 로그인은 새 기기/새 위치 점수를 받지 않지만 불가능한 이동 판정은 그대로입니다(NYC에서 로그인한 직후 사내망 로그인은 이상합니다). 클라이언트 IP 자체는 `login_protection`과 같은 규칙으로 구합니다. `exempt_roles`는 점수에서 제외(비상용 관리자).

운영 API: `POST /api/admin/test/risk {username, ip, device_id?, country?, lat?, lon?}`(점수 시뮬레이션, 기록 없음), `GET /api/admin/risk/history?username=`, `POST /api/admin/risk/reset {username}`(SUPER_ADMIN, 새 기기 일괄 배포·도난 후 기준선 재설정). 저장 시 `deny_score ≥ step_up_score`, CIDR·좌표 형식을 검증합니다. 한계: GeoIP 데이터베이스(.mmdb)를 직접 읽지는 않습니다(헤더 또는 구역으로 제공), 실패 횟수·접속 시간대 신호는 없고, 외부 IdP/SAML 경유 로그인은 대상이 아닙니다. 이력은 인스턴스별 내장 SQLite입니다.

### 비밀번호 수명 주기 (`password_policy`)

임베디드 사용자 DB의 사용자에게만 적용됩니다(Sumunjang가 비밀번호를 쓸 수 있는 곳이 여기뿐). 비밀번호 셀프 재설정(`password_reset`)과 사용자 직접 변경(`/oauth2/v1/password/change`) 모두 같은 규칙을 씁니다.

| 필드 | 기본값 | 설명 |
|---|---|---|
| `max_age_days` | `0` | 이 일수가 지난 비밀번호는 다음 로그인에서 변경 강제(0=만료 없음). 변경 기록이 없던 사용자는 활성화 후 첫 로그인부터 계산 |
| `history_count` | `0` | 재사용 금지할 이전 비밀번호 수(0=이력 없음). 현재 비밀번호는 항상 재사용 불가 |
| `breached_check` | `"off"` | `"off"` / `"builtin"`(내장 흔한 비밀번호 목록, 오프라인) / `"hibp"`(내장 + Pwned Passwords range API, SHA-1 앞 5자리만 전송) |
| `hibp_api_url` | `https://api.pwnedpasswords.com/range/` | 미러·테스트용 주소 |
| `breached_check_fail_closed` | `false` | `hibp` 조회 실패 시 `true`면 변경 거부(503), `false`면 허용 |

주의: 이력은 argon2id 해시로만 저장되고, `SSO_USER_PASSWORD`는 `/api/sync/users`로 건드릴 수 없는 `SSO_*` 테이블입니다. 인스턴스별 내장 SQLite이므로 다중 인스턴스에서는 사용자 DB와 같은 파일을 공유해야 합니다.

### 서명 시크릿 (`jwt_issuer.hmac_secret`, `admin_auth.token_secret`)

| 필드 | 용도 | 동작 |
|---|---|---|
| `jwt_issuer.hmac_secret` | 사용자 토큰 HS256/384/512 서명 (레거시 서비스와 공유) | 없으면 기동 시 랜덤 생성. 과거 기본값(공개됨)이거나 32바이트 미만이면: HS 서명을 쓰지 않는 경우 자동으로 랜덤 값으로 교체·저장, HS 서명을 쓰는 경우 **기동 거부**(`openssl rand -hex 32`로 직접 설정) |
| `admin_auth.token_secret` | 관리자 콘솔 세션 토큰(HS256) 전용 키. 사용자 토큰 키와 분리 | 기동 시 자동 생성·저장. 설정 저장(`PUT /api/admin/config`)으로 변경·초기화되지 않음. 교체하려면 설정 파일에서 지우고 재시작 (모든 관리자 재로그인 필요) |

사용자 토큰 검증 규칙: 설정에서 활성화된 HS 알고리즘만 허용, 자체 발급 토큰은 `iss`가 서버 issuer와 같아야 하며, `token_use`는 `access`/`id`만 허용(관리자 토큰은 사용자 API에서 거부). 관리자 토큰은 `aud=sumunjang-admin-console`, `token_use=admin`, `admin_auth.token_secret` 서명만 허용합니다. 내장 외부 IdP 시뮬레이터(`/mock-external-idp/issue-jwt`)는 `X-External-IdP-Key`(= `jwt_issuer.external_idp.api_key`)가 필요하며, 그 키로 서명된 토큰은 relay 모드를 쓰는 클라이언트가 있을 때만 신뢰합니다.
- 다중 DBMS 드라이버: `sqlite`, `postgres`, `mysql`, `mssql`, `oracle` (`crates/server/mesh-identity/src/db_drivers.rs`).
