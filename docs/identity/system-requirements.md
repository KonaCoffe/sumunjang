# 사양 · 크기 · 메모리

`mesh-identity`(SSO 서버)를 단독 실행 파일로 돌렸을 때의 값입니다. 표의 **측정**은 직접 잰 값이고, **추정**은 측정값을 바탕으로 한 권장입니다(해당 사양에서 별도로 장시간 검증한 것은 아닙니다).

## 크기·메모리 (측정)

| 항목 | 값 | 조건 |
|---|---|---|
| 릴리스 바이너리 `sumunjang-auth-server`(`mesh-identity`) | **7.7 MB** | macOS arm64, 기본 기능 (사용자 SSO 화면 포함) |
| 릴리스 바이너리 (Kerberos 포함) | **9.6 MB** | Linux aarch64 컨테이너, `--features kerberos` |
| 상주 메모리 (RSS) 유휴 | **31.8 MB** | macOS, 메모리 세션 저장소 |
| 상주 메모리 부하 후 | **41.6 MB** | 3,000요청×동시 32 (health/jwks/session/login) 뒤 |
| 컨테이너 메모리 (cgroup) | **약 10 MB** | Linux 컨테이너, 같은 부하 뒤 `podman stats` (캐시 제외 방식이 달라 macOS RSS와 직접 비교하지 말 것) |
| 소스 | 서버 약 22,300줄(48 파일) + 공용 약 3,200줄 | Rust |

처리량(macOS 루프백, 메모리 저장소, c=32): `/health` 41.1k, JWKS 55.8k, 세션 조회 46.5k, 로그인 21.4k req/s — 자세한 기준선과 Redis 비교는 [performance-baseline.md](performance-baseline.md).

## 리소스 제한 아래 동작 (측정, Linux 컨테이너)

같은 부하(health·JWKS·로그인 각 3,000건, 동시 32)를 제한을 걸고 돌린 결과. 모두 **실패 요청 0, OOM 없음**.

| 제한 | /health | JWKS | 로그인(req/s) |
|---|---|---|---|
| 0.5 vCPU / 96 MB | 8.8k | 7.7k | 3.1k |
| 1 vCPU / 128 MB | 11.2k | 11.5k | 5.5k |
| 2 vCPU / 256 MB | 11.9k | 12.6k | 7.6k |

(podman VM의 포트 포워딩을 거친 값이라 위 macOS 직결 수치보다 낮습니다. 상대 비교용입니다.)

## 최소 사양 (측정 기반)

서버 프로세스 하나, 내장 SQLite, 메모리 세션 저장소, 사용자 수백 명 규모(개발·소규모 팀):

- CPU **0.5 vCPU** (로그인 약 3k req/s까지 동작 확인), RAM **128 MB** (프로세스 약 40MB + 여유; 96MB 제한에서 OOM 없이 통과)
- 디스크 **1 GB** (바이너리 + DB·키·로그. 감사 로그는 `audit.retention_days`로 정리)
- 네트워크: 4000/tcp(HTTP). TLS는 앞단 프록시에서 종료(통합 서버는 `mesh-edge`가 HTTPS를 직접 연다)

## 권장 사양 (추정)

운영 단일 노드, 사용자 수천 명, 로그인 피크가 초당 수십~수백 건:

- CPU **2 vCPU**, RAM **512 MB ~ 1 GB**, SSD **10 GB 이상** (감사 로그·백업 보관분 포함, [백업](backup-restore.md) 결과는 별도 볼륨)
- 앞단 리버스 프록시/로드밸런서(TLS, `trust_forwarded_for` 설정 포함)
- 고가용·무중단이 필요하면 active-active 전제: Redis(`session_store` + `share_user_state`, 256 MB 이상, AOF/복제), 외부 사용자 DB/LDAP, 감사 외부 미러. 서버 인스턴스는 위 권장 사양 × 2대 이상

## 사양을 키워야 하는 경우 (추정)

| 요인 | 영향 |
|---|---|
| 느린 비밀번호 해시(argon2/bcrypt) | 로그인 처리량이 CPU에 비례해 급감 — vCPU를 늘리세요. 위 로그인 수치는 시드 계정의 빠른 SHA-256 기준이라 운영에서는 훨씬 낮습니다 |
| LDAP/AD, 원격 인증 API | 지연 대부분이 외부 시스템. 서버 자원보다 연결 풀·타임아웃이 병목 |
| 사용자 수 | 내장 DB 사용자는 스냅샷으로 메모리에 올라옵니다. 수만 명 이상이면 RAM을 여유 있게 |
| 멀티 테넌트 | 테넌트마다 인스턴스(DB 연결·키·루프)가 하나씩 생깁니다. 테넌트당 메모리는 **측정하지 않았고** 단일 인스턴스 정도(수십 MB)로 가정하세요 |
| 감사 로그·OpenTelemetry·SIEM | 디스크와 약간의 CPU. 컬렉터가 느려도 요청은 영향이 없고 span이 버려집니다 |
| Redis 세션 저장소 | 요청당 네트워크 왕복이 더해져 같은 머신 루프백에서도 세션·로그인 처리량이 약 55~60% 감소(performance-baseline 참고) — 같은 AZ의 Redis를 쓰세요 |

## 검증하지 못한 것

위 수치는 개발 머신(Apple Silicon)과 podman VM 기준입니다. x86 서버, 수만 사용자, 수 시간 이상의 장시간 부하·메모리 누수 관찰, 느린 해시 조합은 측정하지 않았습니다. 용량 계획에는 대상 환경에서 [performance-baseline.md](performance-baseline.md)의 측정을 다시 돌려 확인하세요.
