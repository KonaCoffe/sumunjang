# `/api/v1/console` API

웹 콘솔 전용 관리 API다. 기준정보 API(`docs/api/directory.md`)에 없는 기기·요약·실시간만 둔다.
구현: `apps/sumunjang-server/src/admin_api.rs`. 시험: 같은 폴더의 `admin_api/tests.rs`.

## 인증

- 기준정보 API와 같다. `mesh-identity` 관리자 콘솔 토큰을 `Authorization: Bearer`로 보낸다.
- 토큰은 `POST /api/admin/login`으로 받는다(아래 "로그인 흐름").
- 응답 코드:
  - 토큰 없음·만료·관리자 토큰 아님: `401 {code:"unauthorized"}`.
  - 읽기 전용 관리자의 쓰기: `403 forbidden`.
- 오류 본문은 `{ code, message }`.

## 엔드포인트

| 메서드 | 경로 | 응답 |
|---|---|---|
| GET | `/api/v1/console/summary` | `Summary` |
| GET | `/api/v1/console/devices?offset=0&limit=500&q=` | `Page<ConsoleDevice>` (`limit` 최대 5000, 이름순) |
| GET | `/api/v1/console/devices/{id}` | `ConsoleDevice`, 없으면 404 |
| DELETE | `/api/v1/console/devices/{id}` | 204, 없으면 404. 주소를 반납하고 피어 맵에서 뺀다 |
| POST | `/api/v1/console/users/{sub}/expire` | `{ expired: number }`. 그 사용자의 모든 기기 키를 지금 만료 |
| GET | `/api/v1/console/updates` | `UpdatesOverview`(중앙 배포, 아래) |
| POST | `/api/v1/console/updates/rollouts` | `NewRollout` → 201 `Rollout`. 올려 둔 버전과 다르면 409(`no_update`, `version_changed`, `expired`) |
| DELETE | `/api/v1/console/updates/rollouts/{id}` | 배포 중지. 204, 진행 중이 아니면 404 |
| GET | `/api/v1/console/remote-audit?offset=0&limit=100` | `Page<RemoteAudit>`(`limit` 최대 500, 새것 먼저). 비밀번호 없는 원격 접속 기록 |
| GET | `/api/v1/console/events` | SSE(아래) |

```ts
interface ConsoleDevice {
  device_id: string; name: string;
  addresses: string[];          // "100.64.0.1/32", "fd7a:…/128"
  os: "windows" | "macos" | "linux" | "other";
  user_sub: string | null;
  user_name: string | null;     // 기준정보 사용자의 표시 이름
  user_active: boolean;         // 비활성이거나 기준정보에 없는 사용자의 기기면 false(정책 없음)
  tags: string[];
  online: boolean;
  egress_nodes: string[];       // 이 기기를 쓰는 출구 노드 ID
  router_of: string[];          // 이 기기가 라우터인 사이트 ID
}

interface Summary {
  version: string;              // 서버 버전
  generation: number;           // 기준정보 세대
  devices: { total: number; online: number };
  users: { total: number; active: number };
  counts: { groups: number; sites: number; subnets: number; services: number; access: number; egress_rules: number };
  egress_nodes: { id: string; device: string; device_name: string | null; registered: boolean; online: boolean;
                  allowed_prefixes: string[]; rules: number; description: string }[];
  warnings: Warning[];          // directory.md의 Warning
  recent: AuditEntry[];         // 기준정보 감사 기록 최근 8건
}
```

기기 목록은 `mesh-control`의 **활성 기기**만 담는다. 로그아웃했거나 키가 만료된 기기는 목록에서 빠진다.

## 중앙 배포

뜻과 운영 순서는 [installer.md](../installer.md) 4.4.

```ts
interface NewRollout { os: string; channel: string; version: string;
                       device_ids?: string[];      // 비우면 그 OS·채널의 모든 기기
                       spread_secs?: number }      // 0~86400
interface Rollout extends NewRollout { id: number; created_by: string; created_at: number;
                       stopped_by: string | null; stopped_at: number | null;
                       counts: { total; pending; in_progress; done; failed } | null }  // 진행 중일 때만
interface UpdatesOverview {
  available: { os; channel; version; published_at; expired; notes }[];  // data_dir/updates. 서명은 확인하지 않은 값
  rollouts: Rollout[];          // 진행 중인 것 먼저, 최근 것
  devices: { device_id; name; os; online; version;
             update: { agent_version; channel; state; rollout_id; detail; updated_at } | null;  // null: 신호를 모르는 옛 agent
             rollout_id: number | null; progress: "pending" | "in_progress" | "done" | "failed" | null }[];
}
```

```ts
interface RemoteAudit { id: number; at: number;
                        event: "issued" | "redeemed" | "refused";   // 허가 발급, 사용, 거절
                        reason: string;                             // 거절 이유 코드(mesh-desk/src/login.rs)
                        user_sub: string; user_name: string | null;
                        from_device: string; from_name: string; to_device: string; to_name: string }  // 이름은 기록한 때의 것
```

최근 20,000건만 남긴다. 토큰과 키는 담지 않는다.

## 실시간: `GET /api/v1/console/events`

`text/event-stream`. 브라우저 `EventSource`는 헤더를 못 보내므로 콘솔은 `fetch` 스트림으로 Bearer를 보낸다.

| event | data |
|---|---|
| `ready` | `{ generation, devices: { total, online } }` — 연결 직후 한 번 |
| `devices` | `{ total, online, changed: {device_id, name, online}[], removed: string[] }` — 기기 추가·삭제·온라인 변화 |
| `generation` | `{ generation }` — 기준정보가 바뀜(화면은 다시 읽는다) |
| `unauthorized` | `{}` — 연결 중 토큰이 만료됨. 서버가 곧 끊는다 |

- 서버는 1초마다 상태를 보고, 30초마다 토큰을 다시 확인한다.
- 15초마다 keep-alive 주석을 보낸다.

## 로그인 흐름(`mesh-identity`)

| 단계 | 요청 | 다음 |
|---|---|---|
| 1 | `POST /api/admin/login {username, password}` | 아래 응답 표를 따른다 |
| 2a | `POST /api/admin/password {current_password, new_password}` (Bearer 제한 토큰, 10분) | 새 토큰. 다시 단계를 본다 |
| 2b | `POST /api/admin/login/mfa {code}` (Bearer 제한 토큰, 5분) | 정식 토큰 |
| 2c | `POST /api/admin/mfa/setup` → `{secret, otpauth_uri}`, 이어서 `POST /api/admin/mfa/enable {code}` | 정식 토큰과 `recovery_codes`(한 번만 보임) |

1단계 응답: `{token, expires_in, admin: {admin_id, name, role, require_password_change, …}, mfa_required, mfa_setup_required}`.

| 응답 값 | 의미 | 다음 단계 |
|---|---|---|
| `admin.require_password_change` | 초기 비밀번호 | 2a |
| `mfa_required` | TOTP 입력 | 2b |
| `mfa_setup_required` | TOTP 등록 | 2c |
| 셋 다 아님 | 정식 관리자 토큰 | 끝 |

- 로그인 실패: `401 {error, error_description}`. 이 응답만 OAuth 오류 형식이다.
- 콘솔은 토큰을 메모리에만 둔다.
- `expires_in`이 지나거나 401을 받으면 로그인 화면으로 돌아간다.

## SSO 관리(`mesh-identity` `/api/admin/*`)

콘솔의 SSO 관리 화면은 `mesh-identity`의 `/api/admin/*`를 쓴다. 오류 본문은
OAuth 형식 `{error, error_description}`이다. 콘솔(`web/console/src/lib/api/http.ts`)은 이것도 `{code, message}`로 바꿔 다룬다.
쓰기 권한은 서버가 정한다(`SUPER_ADMIN` 전용은 아래 ★). 콘솔은 권한이 없으면 버튼을 끄고 이유를 보여 줄 뿐이다.

| 화면 | 요청 |
|---|---|
| SSO 앱 | `GET/POST /api/admin/apps`, `PUT/DELETE /api/admin/apps/{client_id}`, `POST /api/admin/apps/{client_id}/rotate-secret`, `POST /api/admin/apps/issue-key` |
| 관리자 | `GET /api/admin/accounts`, `POST`★, `PUT/DELETE /api/admin/accounts/{admin_id}`★, `POST /api/admin/mfa/reset {admin_id}`★, `GET /api/admin/mfa/status`, `POST /api/admin/password` |
| 보안 | `GET /api/admin/security/locks`, `POST /api/admin/security/unlock {scope,key}`, `GET /api/admin/overview`(활성 세션), `POST /api/admin/sessions/revoke`, `POST /api/admin/user-mfa/reset {username}`★, `POST /api/admin/users {username,password,name,…}`★(SSO 도구 › SSO 사용자 › 사용자 추가), `DELETE /api/admin/users/{username}`★(같은 표의 삭제), `POST /api/admin/users/password-expire {username}`★, `GET /api/admin/keys`, `POST /api/admin/keys/rotate`★, `DELETE /api/admin/keys/{kid}`★, `GET /api/admin/scim/tokens`, `POST`★, `DELETE /api/admin/scim/tokens/{name}`★ |
| 감사 로그(SSO 탭) | `GET /api/admin/audit?event_type&username&q&from&to&limit&offset` → `{total, offset, limit, items}` |
| 설정(SSO 서버 설정) | `GET /api/admin/config`(시크릿은 `********`), `PUT /api/admin/config`★(가린 값은 서버가 기존 값으로 되살린다). 저장 전 차이를 보여 준다 |

새 비밀값(앱 client_secret, SCIM 토큰)은 응답에서 한 번만 보여 주고 화면 상태에만 둔다.

### SSO 도구(`/sso-tools/:tab`)

진단, SSO 사용자 스냅샷과 동기화, SQL, SAML 가져오기, 트레이 터널, 실시간 이벤트를 다룬다.

| 탭 | 요청 |
|---|---|
| 진단 | `POST /api/admin/test/{auth,ldap,idp,access,risk,sso-flow}`, `/test/db-connection`★, `/test/smtp`★, `POST /api/crypto/hash` |
| SSO 사용자 | `GET /api/admin/overview`(스냅샷·서버 정보), `GET /api/sync/status`, `POST /api/sync/users`★(확인 창. `full_replace`는 이름을 입력해야 한다) |
| SQL | `POST /api/admin/sql/preview {sql}`★ → `{readonly, statements, total_changes, touches_admin_accounts, digest}`, `POST /api/admin/sql {sql, confirm}`★ |
| SAML 가져오기 | `POST /api/admin/saml/import-metadata`, 이어서 `PUT /api/admin/config`★(차이 확인) |
| 터널 | `GET /api/admin/overview`(`active_tunnels`), `POST /oauth2/v1/tunnel/force-logout`(사용자 이름을 입력해야 한다) |
| 실시간 이벤트 | `GET /api/admin/hub/sse`(`hub_event` 프레임), `GET/PUT /api/admin/me/notification-prefs` |

SQL은 미리보기 → 확인을 서버가 강제한다. 쓰기 SQL은 미리보기에서 트랜잭션으로 돌린 뒤 되돌리고 문장별 바뀐 행 수를 준다.
실행 요청의 `confirm`이 미리보기 `digest`(앞뒤 공백을 뗀 SQL의 SHA-256)와 다르면 `428 preview_required`다. 실행은 한 트랜잭션이고 감사 로그 `ADMIN_SQL`을 남긴다.
`BEGIN`·`COMMIT`·`ROLLBACK`·`SAVEPOINT`·`ATTACH`·`DETACH`·`VACUUM`과 쓰기 `PRAGMA`는 막는다. 조회는 한 문장, 최대 1000행이다.

DB 연결 시험은 `connection_string`을 비우거나 `********`로 보내면 저장된 연결을 시험한다(콘솔은 시크릿을 받지 못한다).

