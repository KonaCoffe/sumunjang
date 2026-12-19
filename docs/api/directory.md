# `/api/v1/directory` API

`mesh-directory`가 제공하는 기준정보 API다. 웹 콘솔(`web/console`)의 TypeScript 타입은 이 문서를 근거로 만든다.
구현: `crates/server/mesh-directory/src/api.rs`. 시험: `crates/server/mesh-directory/tests/api.rs`(요청·응답 예가 모두 들어 있다).

## 공통

- 모든 요청에 관리자 인증이 필요하다. 인증은 통합 바이너리가 `AdminAuth` trait으로 꽂는다(세션 쿠키 등).
  - 로그인 안 됨: `401 unauthorized`, 관리자 아님: `403 forbidden`.
  - 읽기 전용 관리자는 `GET`과 `POST .../preview`, `POST .../simulate`만 쓸 수 있다.
- 오류 본문은 `mesh_proto::control::ApiError`에 `details`를 더한 형태다.

```ts
interface ApiError {
  code: "unauthorized" | "forbidden" | "not_found" | "already_exists" | "bad_request"
      | "validation_failed" | "generation_mismatch" | "internal";
  message: string;          // 한국어, 그대로 보여 줘도 된다
  details?: { errors: ValidationError[] }            // validation_failed (422)
          | { expected: number; actual: number };    // generation_mismatch (409)
}
```

- **세대(generation)**: 기준정보가 바뀔 때마다 1씩 오른다. 쓰기 요청에 `?expected_generation=N`(CRUD) 또는
  본문의 `expected_generation`(changes/apply)을 주면, 현재 세대와 다를 때 `409 generation_mismatch`로 거절한다.
  바뀐 것이 없는 쓰기는 세대를 올리지 않는다.
- **페이지**: 목록은 `?offset=0&limit=50&q=검색어`. `limit` 기본 50, 최대 500. `q`는 항목 JSON 전체에서 대소문자 무시 부분 일치.

```ts
interface Page<T> { items: T[]; total: number; offset: number; limit: number }
```

- CIDR은 문자열(`"10.20.0.0/16"`, IPv6 가능). 호스트 비트가 남은 값(`203.0.113.7/24`)과 `0.0.0.0/0`·`::/0`(출구 규칙, 서브넷)은 거부한다.
- 기기 ID(`DeviceId`)는 `mesh-control`이 발급한 문자열이다. 기기 목록 자체는 이 API에 없다(`mesh-control` 쪽).

## 엔티티

| 경로 조각 | `kind` (변경 묶음에서) | ID 필드 |
|---|---|---|
| `users` | `user` | `sub` |
| `groups` | `group` | `id` |
| `sites` | `site` | `id` |
| `subnets` | `subnet` | `id` |
| `services` | `service` | `id` |
| `access` | `access` | `id` |
| `egress-nodes` | `egress_node` | `id` |
| `egress-rules` | `egress_rule` | `id` |

ID 규칙(사용자 `sub` 제외): 1~64자, 글자·숫자·`-` `_` `.` `:` `@`.

```ts
type DeviceId = string;
type Cidr = string;

interface User {               // mesh-identity 사용자 참조 + 속성 캐시
  sub: string;
  email?: string;              // 기본 ""
  display_name?: string;
  roles?: string[];
  groups?: string[];           // SSO groups 클레임
  attributes?: Record<string, string | number | boolean | string[] | null>;
  active?: boolean;            // 기본 true. false면 모든 그룹에서 빠지고 기기는 정책을 받지 못한다
}

interface GroupRule {
  id: string;
  match: string;               // 조건식(아래 "조건식")
  description?: string;
  expires_field?: string | null;  // 이 속성의 날짜가 지나면 소속에서 빠짐. 속성이 없으면 소속 아님
}

interface Site { id: string; name?: string; router?: DeviceId | null; description?: string }
interface Subnet { id: string; site_id: string; cidr: Cidr; description?: string }

type Proto = "any" | "tcp" | "udp" | "icmp";
interface PortRange { first: number; last: number }   // 양 끝 포함

type ServiceHost =
  | { kind: "device"; id: DeviceId }
  | { kind: "address"; addr: string };                 // 사이트 서브넷 안 주소(라우터 경유)

interface Service {
  id: string;
  name?: string;
  kind: "ssh" | "sftp" | "rdp" | "vnc" | "sumunjang-remote" | "http" | "https" | "custom";
  host: ServiceHost;
  proto: Proto;
  port: number;
  description?: string;
}

/** 규칙의 "누가" */
type Selector =
  | { kind: "all" }                         // 활성 사용자의 기기 + 태그 기기
  | { kind: "group"; id: string }
  | { kind: "tag"; tag: string }
  | { kind: "device"; id: DeviceId }
  | { kind: "user"; sub: string };

/** 접근 규칙의 "어디로" */
type AccessTarget =
  | { kind: "group"; id: string }
  | { kind: "tag"; tag: string }
  | { kind: "device"; id: DeviceId }
  | { kind: "user"; sub: string }
  | { kind: "service"; id: string }         // 서비스의 proto/port가 규칙의 것보다 우선
  | { kind: "subnet"; id: string }          // 사이트 라우터 경유
  | { kind: "site"; id: string };           // 사이트의 모든 서브넷

interface Access {
  id: string;
  from: Selector[];
  to: AccessTarget[];
  proto?: Proto;               // 기본 "any"
  ports?: PortRange[];         // 비면 모든 포트
  enabled?: boolean;           // 기본 true
  description?: string;
}

interface EgressNode {
  id: string;
  device: DeviceId;            // 출구 역할 기기(노드 하나당 기기 하나)
  nat?: boolean;               // 기본 true (SNAT)
  allowed_prefixes: Cidr[];    // 이 노드로 보낼 수 있는 목적지 상한
  description?: string;
}

type OnFailure = "block" | "next" | "direct";
interface EgressRule {
  id: string;
  priority: number;            // 0..=1000000, 작을수록 먼저
  match: Cidr[];               // 모든 via 노드의 allowed_prefixes 안이어야 저장됨
  via: string[];               // EgressNode.id 순서(앞이 우선, 뒤는 on_failure=next일 때 대체)
  apply_to: Selector[];
  on_failure?: OnFailure;      // 기본 "block"
  enabled?: boolean;           // 기본 true
  description?: string;
}

interface ValidationError {
  kind: Kind; id: string; field: string; message: string;
  expr_error?: ExprError;      // 그룹 조건식 오류일 때 위치
}
type Kind = "user" | "group" | "site" | "subnet" | "service" | "access" | "egress_node" | "egress_rule";

interface Warning {
  code: "egress_overlap"       // 같은 우선순위에서 match가 겹침(어느 규칙이 이기는지 message에)
      | "egress_shadowed"      // 우선순위가 더 높은 규칙의 접두사에 완전히 덮임
      | "subnet_overlap"       // 서로 다른 사이트의 대역이 겹침
      | "broad_egress_node"    // 출구 노드의 허용 범위가 0/0
      | "address_outside_subnets";
  kind: Kind;
  ids: string[];               // 첫째가 경고의 주인
  message: string;
}
```

## 종류별 CRUD

`{seg}`는 위 표의 경로 조각.

| 메서드 | 경로 | 본문 | 응답 |
|---|---|---|---|
| GET | `/api/v1/directory/{seg}` | — | `Page<T>` |
| POST | `/api/v1/directory/{seg}` | `T` | `201 Mutation<T>`, 있으면 `409 already_exists` |
| GET | `/api/v1/directory/{seg}/{id}` | — | `T` 또는 `404` |
| PUT | `/api/v1/directory/{seg}/{id}` | `T`(ID 생략 가능, 다르면 400) | `Mutation<T>`, 없으면 `404` |
| DELETE | `/api/v1/directory/{seg}/{id}` | — | `Mutation<T>`(item 없음). 참조 중이면 `422` |

```ts
interface Mutation<T> { item?: T; generation: number; warnings: Warning[] }
```

PUT은 전체 교체다(빠진 선택 필드는 기본값이 된다). 검증은 항상 **바뀐 뒤의 전체 기준정보**로 한다.
그래서 쓰는 그룹을 지우거나, 출구 노드의 `allowed_prefixes`를 줄여 기존 규칙이 넘치게 되면 `422`다.

## 변경 묶음: 미리보기와 적용

콘솔의 "차이 보기 후 저장"(frontend-design 4.5)은 이 두 개를 쓴다. 같은 `changes`를 미리보기한 뒤 그대로 적용한다.

```ts
type Change =
  | { op: "create"; kind: Kind; data: object }   // 없어야 함
  | { op: "update"; kind: Kind; data: object }   // 있어야 함(ID는 data 안)
  | { op: "upsert"; kind: Kind; data: object }
  | { op: "delete"; kind: Kind; id: string };

interface ChangesRequest { changes: Change[]; expected_generation?: number }
```

### `POST /api/v1/directory/changes/preview` → `Preview`

저장하지 않는다. 형식이 틀린 `data`나 없는 ID 삭제는 `400`/`404`, 검증 실패는 `200`에 `valid: false`.

```ts
interface Preview {
  valid: boolean;
  base_generation: number;     // 적용할 때 expected_generation으로 넘긴다
  errors: ValidationError[];
  warnings: Warning[];
  changed: Applied[];
  membership: { group: string; added: string[]; removed: string[] }[];  // sub 목록
  policy: PolicyDiff;
}
interface Applied { kind: Kind; id: string; action: "create" | "update" | "delete"; before: object | null; after: object | null }

interface PolicyDiff {
  affected: number;            // 영향받는 기기 수 → 버튼 문구 "12대에 적용"
  devices: DeviceDiff[];
  groups: { device_ids: DeviceId[]; lines: string[] }[];  // 같은 변화를 겪는 기기 묶음, 많은 순
}
interface DeviceDiff { device_id: DeviceId; name: string; user_sub?: string; added: DiffItem[]; removed: DiffItem[] }
type DiffItem =
  | { kind: "peer"; peer: DeviceId }
  | { kind: "inbound"; src: Cidr; dst: Cidr[]; proto: Proto; ports: string[] }
  | { kind: "route"; rule_id: string; priority: number; prefix: Cidr; via: DeviceId[]; on_failure: OnFailure }
  | { kind: "grant"; rule_id: string; src: Cidr; dst: Cidr[]; snat: boolean };
```

`lines` 예: `+ 203.0.113.0/24 → exit-gw 로 나감 (규칙 r10, 장애 시 block)`, `− 203.0.113.0/24 출구 경로 해제 (규칙 r10)`,
`+ 출구 허용: alice-laptop(100.64.0.10/32) → 203.0.113.0/24 대신 내보냄 (규칙 r10)`. 첫 글자가 `+`(얻음) 또는 `−`(U+2212, 잃음).

### `POST /api/v1/directory/changes/apply` → `ApplyResult`

```ts
interface ApplyResult { generation: number; changed: Applied[]; warnings: Warning[] }
```
검증 실패 `422`, 세대 불일치 `409`. 묶음 전체가 한 트랜잭션이다.

## 그룹 조건식

### `POST /api/v1/directory/groups/preview`

편집기가 입력 중 300ms 간격으로 부른다.

```ts
interface GroupPreviewRequest { match: string; expires_field?: string; id?: string /* 기존 그룹과 비교 */ }
interface GroupPreview {
  valid: boolean;
  error?: ExprError;
  identifiers: string[];             // 식에 쓰인 이름
  available_attributes: string[];    // 사용자 속성에 실제로 있는 키(자동 완성)
  member_count: number;
  members: string[];                 // sub, 최대 500
  added: string[]; removed: string[];// id를 준 경우 지금 소속과의 차이
  eval_errors: { sub: string; error: ExprError }[];  // 형 오류(소속 아님으로 처리)
}
interface ExprError { message: string; start: number; end: number }  // 문자 단위 [start, end)
```

`start`/`end`는 유니코드 문자(코드 포인트) 단위다. 한글은 JS 문자열 인덱스와 같고, 이모지 등 BMP 밖 문자에서만 다르다.

### `GET /api/v1/directory/groups/{id}/members` → `Page<User>`

### 문법

```
dept == "개발" and "vpn" in roles
role == "guest" and guest_until >= today()
not (status in ["leave", "retired"])
```

- 연산: `==` `!=` `<` `<=` `>` `>=` `in` `not in` `and` `or` `not`(`&&` `||` `!`도 됨), 괄호, 목록 `[...]`.
- 이름: `sub`, `email`, `roles`, `groups`(클레임), `active`는 내장. 나머지는 `attributes`의 키(`attributes.dept`도 됨). 없는 속성은 빈 값이며, 빈 값과의 `==`·`in`·크기 비교는 거짓, `!=`는 참.
- 목록 `==` 값은 포함 여부(`roles == "admin"` ≡ `"admin" in roles`). 문자열 `in` 문자열은 부분 문자열.
- 크기 비교는 숫자끼리 또는 날짜끼리(`YYYY-MM-DD`로 시작하는 문자열 포함).
- 함수: `today()`, `date("YYYY-MM-DD")`.

## 기타

| 메서드 | 경로 | 응답 |
|---|---|---|
| GET | `/api/v1/directory/generation` | `{ generation: number }` |
| GET | `/api/v1/directory/check` | `{ generation: number; warnings: Warning[] }` — 출구 규칙 목록 아래의 겹침 문장 |
| POST | `/api/v1/directory/simulate` | 본문 `{ device_id: DeviceId; dst: string }` → `RouteTrace`, 기기가 없으면 404 |
| GET | `/api/v1/directory/audit?offset&limit&kind&entity_id` | `Page<AuditEntry>`(최근 것부터) |

```ts
interface AuditEntry {
  seq: number; at: number /* Unix 초 */; actor: string; generation: number;
  kind: Kind | string; entity_id: string; action: "create" | "update" | "delete" | "recompute";
  before: object | null; after: object | null;
}

/** 경로 시뮬레이터(mesh_proto::directory::RouteTrace) */
interface RouteTrace {
  device_id: DeviceId;
  dst: string;
  generation: number;
  rules: {                         // 목적지가 맞은 출구 규칙, 평가 순서(우선순위 → 긴 접두사)
    rule_id: string; priority: number; matched_prefix: Cidr;
    outcome: "selected" | "disabled" | "not_applied" | "lost" | "no_usable_node";
    reason: string;
  }[];
  decision:
    | { kind: "direct"; reason: string }
    | { kind: "via"; rule_id: string; node_id: string; device_id: DeviceId; snat: boolean; reason: string }
    | { kind: "blocked"; rule_id: string; reason: string }
    | { kind: "mesh"; reason: string };
  fallback: { node_id: string; device_id?: DeviceId; online: boolean; on_down: string }[];  // "다음 노드 X(으)로 넘김", "차단" …
  mesh?: { peer: DeviceId; allowed: boolean; reason: string };   // 목적지가 메시 기기·서브넷일 때
}
```

## 정책 계산 규칙(참고)

`mesh-policy`가 스냅샷과 기기 목록으로 계산한다. 콘솔 문구를 정할 때 참고한다.

- 기본 거부. 접근 규칙에 맞는 흐름만 패킷 필터·피어 목록에 들어간다.
- 비활성 사용자와 **기준정보(`users`)에 없는 사용자**의 기기는 아무것도 받지 못하고 남의 규칙에도 나오지 않는다.
- 출구 경로: `apply_to`에 맞는 규칙만. `priority`가 먼저, 같으면 긴 접두사. 우선순위가 더 높은 규칙의 접두사에 완전히 덮이는 접두사는 내려보내지 않는다.
- 쓸 수 있는 출구 노드가 없으면(`allowed_prefixes` 밖, 정의 없음) `via`가 빈 경로를 내려보내 차단한다. 장애 시 `direct`인 규칙만 예외.
- 출구 노드는 자기를 경로에 둔 기기의 (출발 주소, 목적지) 조합만 `egress_grants`로 받는다.
