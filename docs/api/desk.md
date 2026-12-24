# `GET /api/v1/me/desk` (원격 데스크톱 카탈로그)

호출한 기기에서 접속할 수 있는 원격 데스크톱 대상 목록이다. 설계 3.7, 3.10.
구현: `crates/server/mesh-desk`. 타입: `mesh_proto::desk`. 시험: `crates/server/mesh-desk/src/tests.rs`, `apps/sumunjang-server/tests/desk.rs`.

수단은 Sumunjang Remote(`term-remote`), RDP, VNC다. Sumunjang 앱은 대상의 메시 IP(사이트 장비면 LAN 주소)로 바로 붙는다(설계 3.7).

## 인증

- 기기 토큰(`POST /api/v1/mesh/register`가 준 `device_token`)을 `Authorization: Bearer`로 보낸다. 제어 API와 같다.
- SSO access token, 관리자 토큰으로는 부를 수 없다(401).
- 토큰 없음·잘못됨·로그아웃한 기기: `401 {code:"unauthorized"}`. 키 만료: `401 {code:"node_key_expired"}`.
- 오류 본문은 제어 API와 같은 `{ code, message }`.
- 응답에 `Cache-Control: no-store`가 붙는다(정책이 바뀌면 내용이 달라진다).

## 공개 리스너

`/api/v1/me/`는 공개 리스너 접두사(`PUBLIC_PREFIXES`)에 들어 있다.
- 클라이언트는 제어 API와 같은 공개 서버 주소만 안다. 메시가 아직 안 붙은 상태에서도 목록을 받아 화면을 그릴 수 있어야 한다.
- 인증 강도는 `/api/v1/mesh/map`과 같다(기기 토큰). 내용도 그 기기의 맵에 이미 있는 피어 주소 범위를 넘지 않는다.
- 관리 경로(`/api/v1/directory`, `/api/v1/console`, `/admin`)는 계속 공개 리스너에 없다.

## 계산 규칙

1. 후보는 기준정보 서비스 중 `kind`가 `sumunjang-remote`, `rdp`, `vnc`인 것이다.
2. 판정은 `mesh-policy` 결과를 그대로 쓴다. 서비스 호스트 기기(사이트 장비면 그 서브넷의 사이트 라우터)의
   패킷 필터가 **호출 기기의 주소 → 서비스 주소:포트(프로토콜)** 를 허용할 때만 넣는다.
   그래서 목록에 있으면 실제로 통신이 되고, 없으면 막힌다.
3. 기본 거부: 규칙이 없거나, 사용자가 비활성이거나 기준정보에 없으면 빈 목록이다.
4. 서비스 대상 규칙이 아니어도(예: 그룹 → 그룹, 모든 포트) 정책이 그 포트를 열면 목록에 나온다.
5. 호출 기기 자신을 가리키는 서비스는 빠진다.
6. 같은 사용자가 등록한 PC는 원격 호스트를 켰다고 보고하면 서비스가 없어도 넣는다(`service_id`는 빈 문자열, `own: true`).
   이때도 2의 판정을 통과해야 한다. `control.auto_remote`가 켜져 있으면(기본) 그 원격 포트를 정책이 자동으로 연다. 태그 기기는 대상이 아니다.
   최고 관리자의 기기가 부르면 원격 호스트를 켠 다른 사용자의 기기와 태그 기기도 넣는다(`control.super_admin_remote`). 이때 `own`과 `sso`는 `false`다.

## 응답

```ts
interface DeskCatalog {
  generation: number;            // 계산에 쓴 기준정보 세대
  device_id: string;             // 호출 기기
  targets: DeskTarget[];         // 이름, 수단 순
}

interface DeskTarget {
  service_id: string;            // 근거가 된 기준정보 서비스
  name: string;                  // 서비스 이름, 없으면 기기 이름
  method: "sumunjang-remote" | "rdp" | "vnc";
  address: string;               // 메시 기기면 메시 IP(IPv4 우선), 사이트 장비면 LAN 주소
  port: number;                  // 서비스 포트(RDP 3389, VNC 5900, Sumunjang Remote 22)
  proto: "tcp" | "udp" | "any" | "icmp";
  device_id: string | null;      // 메시 기기 ID. 사이트 장비면 null
  device_name: string;           // 메시 기기 이름(사이트 장비면 라우터 이름)
  os: "windows" | "macos" | "linux" | "other" | null;
  online: boolean;               // 대상(또는 라우터)이 지금 온라인인지
  description: string;
  own: boolean;                  // 같은 사용자의 장비
  sso: boolean;                  // 비밀번호 없는 접속을 켰다(아래 허가를 받을 수 있다)
}
```

예:

```json
{
  "generation": 12,
  "device_id": "4f1c…",
  "targets": [
    { "service_id": "mom-rdp", "name": "엄마 PC", "method": "rdp", "address": "100.64.0.3", "port": 3389,
      "proto": "tcp", "device_id": "9a2e…", "device_name": "mom-pc", "os": "windows", "online": true, "description": "" }
  ]
}
```

## 기준정보 예시

```json
{"kind": "service", "data": {"id": "mom-rdp", "name": "엄마 PC", "kind": "rdp",
  "host": {"kind": "device", "id": "<기기 ID>"}, "proto": "tcp", "port": 3389}}
{"kind": "access", "data": {"id": "it-rdp", "from": [{"kind": "group", "id": "it"}],
  "to": [{"kind": "service", "id": "mom-rdp"}]}}
```

`sumunjang-remote`는 Sumunjang Remote(`term-remote`)다. SSH 위로 지나가므로 포트는 보통 22다.

## 비밀번호 없는 접속 (`crates/server/mesh-desk/src/login.rs`)

흐름과 이유는 [remote-sso-login.md](../remote-sso-login.md). 타입은 `mesh_proto::remote`.

| 메서드·경로 | 인증 | 내용 |
|---|---|---|
| `POST /api/v1/me/remote/grants` | SSO access token(`remote_login_clients`에 있는 앱이 받은 것만) | `{from_device, to_device, public_key}` → `{address, port, host_key, expires_in_secs}`. 허가는 60초, 한 번만. 조건이 하나라도 맞지 않으면 403, 1분에 20번을 넘으면 429 |
| `POST /api/v1/mesh/remote-host` | 기기 토큰 | 원격 호스트 상태 보고 `{enabled, port, host_key, sso}` |
| `POST /api/v1/mesh/remote-host/redeem` | 대상 PC의 기기 토큰 | `{from_device, public_key}`. 발급 때의 조건을 다시 확인하고 허가를 없앤다 |
