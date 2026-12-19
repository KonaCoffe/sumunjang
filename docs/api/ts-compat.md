# Tailscale 호환 서브 앱 (`mesh-ts-compat`)

공식 Tailscale 클라이언트(폰 앱, `tailscale` CLI)를 `--login-server`로 sumunjang 서버에 붙인다. 설계는 [design.md 3.8](../design.md#38-tailscale-호환-서브-앱-mesh-ts-compat-선택).

- 선택 모듈이고 **기본은 꺼짐**이다.
- 지원 범위: Tailscale **capability version 113 ~ 139**(클라이언트 1.80 ~ 1.104). 근거는 아래 "지원 버전".
- 출처: 프로토콜은 Tailscale v1.104.4 소스(BSD-3-Clause, Copyright (c) Tailscale Inc & AUTHORS)를 읽고 Rust로 다시 썼다. 코드를 옮기지 않았다.

## 켜는 방법

1. 서버 설정(`sumunjang-server` JSON):

   ```json
   {
     "public_url": "https://mesh.example.com",
     "stun_listen": "0.0.0.0:3478",
     "ts_compat": { "enabled": true }
   }
   ```

   `public_url`이 없으면 서버가 시작하지 않는다(로그인 URL과 DERP 주소를 만들 수 없다).

2. `mesh-identity`에 OIDC 공개 클라이언트를 등록한다.
   - client_id: `sumunjang-ts-compat`(`ts_compat.oidc_client_id`로 바꿀 수 있다)
   - redirect URI: `<public_url>/ts/oidc/callback`
   - PKCE(S256) 필수, 비밀 없음(공개 클라이언트). 이 모듈은 받은 access token을 `mesh-control`에 넘기고, 검증은 `mesh-control`(→ `mesh-identity`)이 한다.

3. 클라이언트:

   ```bash
   tailscale up --login-server https://mesh.example.com
   ```

   폰 앱은 설정에서 "Use an alternate server"(또는 "Change server")에 같은 주소를 넣는다. 앱이 보여 주는 로그인 URL을 열어 SSO로 로그인하면 기기가 등록된다.

## 설정 (`ts_compat`)

모든 필드에 기본값이 있다(`#[serde(default)]`). 모르는 필드는 거부한다.

| 필드 | 기본값 | 설명 |
|---|---|---|
| `enabled` | `false` | 켜면 `/key`, `/ts2021`, `/ts/*`, `/derp`를 연다 |
| `oidc_client_id` | `sumunjang-ts-compat` | `mesh-identity`에 등록한 클라이언트 ID |
| `min_capver` | `113` | 이보다 낮은 클라이언트는 등록을 거부한다(오류 문구를 앱이 보여 준다) |
| `max_capver` | `139` | 확인한 가장 높은 버전 |
| `allow_newer` | `true` | `max_capver`보다 새 클라이언트를 받을지. 받으면 경고 로그를 남긴다. 폰 앱은 자동 업데이트되므로 막으면 갑자기 끊긴다 |
| `login_ttl_secs` | `600` | 로그인 URL 유효 시간 |
| `login_wait_secs` | `60` | `Followup` 등록 요청 하나를 붙잡아 두는 시간. 지나면 같은 URL을 다시 돌려주고 클라이언트가 또 기다린다 |
| `keepalive_secs` | `50` | 맵 스트림 keep-alive 간격. 클라이언트는 2분 동안 아무것도 못 받으면 끊는다 |
| `base_domain` | `ts.sumunjang.internal` | `control.dns.suffix`가 비어 있을 때 쓰는 MagicDNS 도메인 |

## 경로

| 경로 | 리스너 | 내용 |
|---|---|---|
| `GET /key?v=<capver>` | 공개 | `{"legacyPublicKey":"mkey:00…","publicKey":"mkey:<hex>"}`. 옛 NaCl 제어는 지원하지 않는다 |
| `POST /ts2021` | 공개 | `Upgrade: tailscale-control-protocol`, `X-Tailscale-Handshake: <base64 101바이트>` → 101 + Noise 응답 → HTTP/2 |
| ↳ `POST /machine/register` | Noise 안 | 등록, 로그인 대기(`Followup`), 로그아웃(`Expiry`가 과거) |
| ↳ `POST /machine/map` | Noise 안 | 맵 스트림. 메시지는 `[길이 u32 LE][zstd(JSON)]` |
| `GET /ts/login/{id}` | 공개 | 로그인 URL. PKCE를 만들어 `mesh-identity` 인가 화면으로 보낸다 |
| `GET /ts/oidc/callback` | 공개 | 인가 코드 → access token → `mesh-control`에 기기 등록 |
| `GET /derp` | 공개 | DERP(`Upgrade: DERP`). `mesh-relay`가 맡는다 |
| `GET /derp/probe`, `/derp/latency-check` | 공개 | 지연 측정용 200 |

`apps/sumunjang-server`의 `PUBLIC_PREFIXES`에 `/key`, `/ts2021`, `/ts/`, `/derp`가 들어 있다. 모듈이 꺼져 있으면 경로 자체가 없어 404다.

## 동작

**기기 모델.** Tailscale 기기도 `mesh-control`에 sumunjang 기기와 똑같이 등록된다(`RegisterRequest`의 노드 키 = Tailscale 노드 키 = WireGuard 공개키). 그래서
- 주소는 같은 풀(100.64.0.0/10, IPv6 `fd7a:115c:a1e0::/48`)에서 받는다.
- 정책은 같은 `mesh-policy` 계산이다. 사용자·그룹·태그 규칙이 그대로 적용된다.
- sumunjang 기기의 맵에 Tailscale 기기가, Tailscale 기기의 맵에 sumunjang 기기가 피어로 나온다.

이 모듈이 따로 보관하는 것(`mesh.db`의 `ts_compat_node`): 기기 키(machine key), 디스코 키, capver, hostinfo, 표시용 사용자 이름. 기기 토큰은 두지 않는다.

**인증.**
- 등록: 로그인 URL을 연 사람이 SSO로 로그인하면 그 사용자의 기기가 된다(Tailscale과 같은 모델). URL은 무작위 144비트, `login_ttl_secs` 뒤 만료. OIDC `state`는 한 번만 쓴다.
- 맵: 노드 키는 공개값이므로, **Noise로 증명된 기기 키가 등록 때 묶은 기기 키와 같을 때만** 맵을 준다. 다른 기기 키로 같은 노드 키를 쓰면 등록도 맵도 거부한다.
- 만료·로그아웃: `mesh-control`의 키 수명(기본 180일)과 사용자 비활성화(`expire_user`)를 그대로 따른다. 만료되면 맵이 401이 되고 다시 로그인해야 한다.
- 사전 인증 키(auth key, `tskey-…`)는 지원하지 않는다. 태그 기기는 로그인한 사용자가 `control.tag_owners`에 있는 그룹이면 `--advertise-tags`로 받는다.
- 키 교체(`OldNodeKey`)는 다시 로그인해야 한다(제어 서버 등록에 SSO 토큰이 필요하다). 주소와 이름은 유지된다.

**맵.** 스트림 요청마다 `mesh-control` long-poll을 열어 두고, 맵 버전이 바뀌거나 Tailscale 기기의 디스코 키가 바뀌면 전체 맵을 보낸다. 바뀐 것이 없으면 `keepalive_secs`마다 `{"KeepAlive":true}`.

| sumunjang `NetMap` | Tailscale `MapResponse` |
|---|---|
| `self_node`, `peers` | `Node`, `Peers`(전체 교체). 피어가 모두 사라지면 `PeersRemoved` |
| 기기 ID(UUID) | `ID` = SHA-256 앞 53비트, `StableID` = UUID |
| 이름 | `Name` = `<이름>.<도메인>.` |
| `allowed_ips` 중 기기 주소가 아닌 것 | `PrimaryRoutes`(subnet route) |
| `home_relay` | `HomeDERP`, `DERP: "127.3.3.40:<n>"` |
| `packet_filter`(들어오는 방향) | `PacketFilters: {"*": null, "base": [...]}`. 비면 `{"*": null}` = **모두 거부** |
| `Proto::Any` | `IPProto` 생략(TCP·UDP·ICMP만. 다른 IP 프로토콜은 막혀 sumunjang보다 좁다) |
| `dns` | `DNSConfig`: MagicDNS 켬, `Domains=[도메인]`, split DNS는 `Routes` |
| `relays` | `DERPMap`: 중계 노드 ID = 지역 번호, `omitDefaultRegions: true`(Tailscale 공용 DERP를 쓰지 않음) |
| 사용자 | `UserProfiles`. 태그 기기는 가상 사용자 `tagged-devices` |

**DERP.** `mesh-relay`의 `/derp`가 WebSocket 중계와 **같은 연결 표**를 쓴다. 그래서 Tailscale 기기(DERP)와 sumunjang 기기(WebSocket)가 노드 키로 서로에게 패킷을 보낸다. 접속은 DERP 핸드셰이크(NaCl box)로 노드 개인키 소유를 확인하고, `mesh-control`에서 그 노드 키가 유효한 등록 기기인지 본다. 전달은 WebSocket 중계와 같은 `can_send`(정책상 피어인가)로 거른다. DERP 서버 키는 `mesh.db`의 `ts_compat_key`에 보관한다. WebSocket DERP, fast start, 메시 간 전달(`ForwardPacket`, `WatchConns`)은 지원하지 않는다.

## 지원 버전

- **최소 113**(1.80.0, 2025-01): 111에서 `Node.HomeDERP`, 112에서 "AllowedIPs가 nil이면 Addresses"를 클라이언트가 이해한다. 맵을 이 두 동작을 전제로 만든다. 81(`PacketFilters` 이름 붙은 필터)도 포함한다.
- **최대 139**(1.104.4, 2026-05): 이 버전 소스로 Noise(`control/controlbase`), 업그레이드(`control/controlhttp`), 등록·맵(`control/controlclient`), DERP(`derp`), 메시지(`tailcfg`)를 맞췄다.
- 더 새 클라이언트는 기본으로 받되 경고 로그를 남긴다(`allow_newer`). 버전을 올릴 때는 `tailcfg.CurrentCapabilityVersion` 변경 기록을 보고 `MAX_CAPVER`를 올린다.

## 한계

- **출구 흉내**: 출구 규칙의 접두사는 첫 번째 살아 있는 출구 노드의 `PrimaryRoutes`로 광고된다. 서버가 노드 장애를 감지하면(`online_grace_secs`) 다음 맵에서 다음 노드로 옮기므로 `next`는 서버 쪽에서 흉내 낸다. 그러나
  - Tailscale 클라이언트는 장애를 스스로 감지하지 않는다(서버 감지까지 끊긴다).
  - `block`: 노드가 모두 죽으면 경로가 빠지고 Tailscale 기기는 **원래 인터넷으로 직접 나간다**. 차단을 강제할 수 없다. IP 화이트리스트 대상이면 상대가 막겠지만 원래 공인 IP가 드러난다.
  - Linux·macOS CLI는 `--accept-routes`를 켜야 경로를 쓴다(폰 앱은 기본으로 쓴다).
  - Tailscale 기기를 출구 노드로 쓰는 것은 지원하지 않는다(조합표 강제, SNAT를 걸 수 없다).
- **데이터 경로(Tailscale ↔ sumunjang)**: 키와 주소, 정책은 같지만 NAT 통과 방식이 다르다. mesh-agent는 디스코(disco)를 말하지 않으므로 두 기기 사이는 주로 **DERP/중계로 이어질 것으로 예상**한다. 직접 연결 여부는 실기로 확인하지 못했다.
- **zstd**: 맵 메시지는 클라이언트가 항상 zstd를 요청하므로 zstd로 보낸다(C 라이브러리 `zstd` crate).
- 지원하지 않는 것: auth key, Tailnet Lock(TKA), Tailscale SSH 정책, Funnel/Serve, `set-dns`(ACME DNS-01), 웹 클라이언트(WebSocket 제어), 에피메럴 기기 자동 삭제.

## 확인 상태

| 항목 | 상태 |
|---|---|
| Noise IK 핸드셰이크·전송(big-endian nonce)·변조 거부 | 단위 시험 |
| tailcfg JSON 모양(Go 클라이언트가 보내는 RegisterRequest 예) | 단위 시험 |
| 등록 → 로그인 URL → OIDC 콜백 → Followup → 맵 스트림 | 통합 시험(`apps/sumunjang-server/tests/ts_compat.rs`, Rust로 클라이언트 흉내) |
| 정책 반영(규칙 추가 시 스트림으로 피어·필터 도착), 기본 거부, 다른 사용자 기기 비노출 | 통합 시험 |
| Tailscale 기기 ↔ sumunjang 기기 상호 피어, 같은 주소 공간, 엔드포인트 전달 | 통합 시험 |
| 다른 기기 키로 노드 키 도용 거부, 로그아웃 후 피어 제외·맵/DERP 거부 | 통합 시험 |
| DERP 핸드셰이크·DERP↔WebSocket 전달·정책 거부·PeerGone·Ping/Pong | 통합 시험(`crates/server/mesh-relay/tests/derp.rs`) |
| 실제 `tailscale` CLI(`--login-server`) | **확인 못 함**(실기 필요) |
| 공식 폰 앱(iOS/Android) 로그인·연결 | **확인 못 함**(실기 필요) |
| Tailscale ↔ mesh-agent 실제 패킷(WireGuard over DERP/직접) | **확인 못 함**(실기 필요) |
