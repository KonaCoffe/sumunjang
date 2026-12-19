# 성능 기준선

`mesh-identity` 단독 실행 파일을 릴리스로 빌드해 ApacheBench(`ab`)로 측정합니다. 릴리스 빌드 + 로컬 루프백이므로 **절대 성능이 아니라 회귀 비교용 기준선**입니다. 변경 전후에 같은 머신에서 다시 돌려 비교하세요.

```bash
cargo build --release -p mesh-identity      # target/release/sumunjang-auth-server
# 서버를 띄운 뒤 엔드포인트마다 ab -n 3000 -c 32 로 잰다(세션 조회는 로그인 쿠키를 붙인다)
```

## 측정값 (Apple Silicon macOS, 메모리 저장소, n=3000 c=32)

| endpoint | req/s | p50 ms | p95 ms | p99 ms | errors |
|---|---|---|---|---|---|
| GET /health | 41846 | 1 | 2 | 2 | 0 |
| GET /.well-known/jwks.json | 58612 | 1 | 1 | 1 | 0 |
| GET /oauth2/v1/session/status (cookie) | 52860 | 1 | 1 | 1 | 0 |
| POST /oauth2/v1/session/login | 22392 | 1 | 2 | 10 | 0 |

RSS: 유휴 30.8 MB → 부하 후 40.6 MB.

주의: 시드 `gildong`(`SUMUNJANG_SSO_DEMO_USERS=1`로 띄워야 생긴다)은 SHA-256 해시라 로그인 수치가 빠릅니다. 운영의 느린 해시(bcrypt/argon2 등)나 LDAP 바인드를 쓰면 로그인 처리량은 크게 낮아집니다.

## Redis 저장소 (같은 머신, podman `redis:7-alpine` 루프백, n=3000 c=32)

| endpoint | req/s | p50 ms | p95 ms | p99 ms | errors |
|---|---|---|---|---|---|
| GET /health | 26128 | 1 | 2 | 2 | 0 |
| GET /.well-known/jwks.json | 53322 | 1 | 1 | 1 | 0 |
| GET /oauth2/v1/session/status (cookie) | 21753 | 1 | 2 | 2 | 0 |
| POST /oauth2/v1/session/login | 9637 | 3 | 4 | 11 | 0 |

RSS: 유휴 30.9 MB → 부하 후 35.1 MB.

메모리 대비 세션 조회는 약 59% 감소(52.9k→21.8k), 로그인은 약 57% 감소(22.4k→9.6k)입니다. 세션 저장소 왕복 때문이며, Redis가 같은 머신(루프백)이라 실제 네트워크에서는 RTT만큼 더 낮아집니다. 세션과 무관한 JWKS는 영향이 없고, `/health`는 터널 레지스트리 조회로 줄었습니다.

## 재측정: 관측·비밀번호 정책 기능을 넣은 뒤 (같은 머신·조건, 메모리 저장소)

| endpoint | req/s | p50 ms | p95 ms | p99 ms | errors |
|---|---|---|---|---|---|
| GET /health | 41766 | 1 | 2 | 2 | 0 |
| GET /.well-known/jwks.json | 58050 | 1 | 1 | 1 | 0 |
| GET /oauth2/v1/session/status (cookie) | 51539 | 1 | 1 | 1 | 0 |
| POST /oauth2/v1/session/login | 17106 | 2 | 3 | 10 | 0 |

RSS: 유휴 31.2 MB → 부하 후 40.9 MB. 관측 미들웨어(상관 ID·지표·access span)를 포함해도 읽기 경로 처리량은 사실상 변함이 없습니다(`/health` 41.8k → 41.8k). 로그인은 22.4k → 17.1k로 떨어졌는데, 아래에서 원인을 확인하고 고쳤습니다.

### 로그인 처리량 하락 원인과 수정

`sample`(macOS)로 심볼 포함 릴리스 빌드를 부하 중 프로파일링한 결과, 로그인 요청의 대기 시간 대부분이 **내장 SQLite 연결 `Mutex` 경합**(`__psynch_mutexwait`)이었고 락을 기다리는 곳은 두 군데였습니다: ① `log_audit`(감사 로그 INSERT — 원래부터 있던 쓰기) ② `get_password_meta`(`password_policy::enforce_expiry`가 로그인마다 호출하는 비밀번호 변경 시각 조회). ②가 매 로그인마다 연결 락을 잡아 ①의 쓰기 뒤에 줄을 서면서 락 대기 샘플이 약 12,000 → 4,300(전부 `log_audit`)으로 줄어든 것이 수정의 증거입니다.

수정: ② 사용자별 `changed_at`을 메모리 맵으로 캐시(`password_changed_at`, 한 번에 전체 테이블 조회, 쓰기 시 즉시 무효화, 다른 인스턴스의 변경은 최대 30초 내 반영 — 테스트용 `SUMUNJANG_PW_CACHE_TTL_SECS`), 읽기 경로의 매 호출 `CREATE TABLE IF NOT EXISTS` 제거(사용자 MFA·동의·위험 이력 조회). 같은 머신 재측정(3회): **로그인 22.2k / 21.9k / 16.5k req/s**(마지막은 p99 43ms 이상치 — 나머지 두 번이 처음 기준선 22.4k와 같은 수준). 남은 락 경합은 감사 로그 INSERT 자체이며(로그인마다 1건), 더 줄이려면 감사 쓰기를 배치/비동기화해야 합니다(내구성과의 트레이드오프라 별도 결정 사항).

교훈: 로그인 경로에 동기 SQLite 조회를 넣을 때는 연결 락 경합을 고려하세요. 사용자 MFA(`user_mode` 활성), 위험 이력(`risk.enabled`), 동의(`require_consent` 앱)는 켜진 경우에만 로그인마다 조회하며, 이 조회들은 아직 캐시하지 않았습니다(MFA 등록 상태는 다른 인스턴스에서 오래된 값을 쓰면 보안 공백이 생겨 캐시하지 않음).

### 감사 쓰기 경로 개선 후 (전용 연결 + prepared statement 캐시)

감사 INSERT를 요청 경로에서 **완전히 뺀** 임시 실험(커밋하지 않음)에서 로그인은 20.4k/21.1k → 22.2k/26.5k req/s로, 이론상 상한은 약 +10~25%였습니다. 감사 행을 SQLite에 동기로 쓰는 내구성을 유지한 채(전용 두 번째 연결 + `prepare_cached`) 4회 측정한 로그인 처리량은 **21.4k / 22.2k / 22.2k / 22.5k req/s**(p99 3~9ms)로 편차가 작아졌고 기준선(22.4k) 수준입니다. 나머지 차이(상한 대비)는 감사 INSERT 자체의 비용이며, 줄이려면 로컬 쓰기까지 비동기 배치로 바꿔야 하는데 프로세스 비정상 종료 시 대기 행 손실을 받아들여야 하므로 채택하지 않았습니다. 외부 Admin DBMS 미러를 쓰는 배포에서는 요청마다 있던 네트워크 왕복이 사라진 효과가 훨씬 큽니다: PostgreSQL 컨테이너를 일시정지(hung)해도 로그인 지연이 250ms 미만으로 유지되는 것을 확인했습니다.

## 최종 재측정 (메모리 저장소, n=3000 c=32)

| endpoint | req/s | p95 ms |
|---|---|---|
| GET /health | 41127 | 2 |
| GET /.well-known/jwks.json | 55839 | 1 |
| GET /oauth2/v1/session/status (cookie) | 46517 | 1 |
| POST /oauth2/v1/session/login | 21417 | 2 |

RSS: 유휴 31.8 MB → 부하 후 41.6 MB. 릴리스 바이너리 7.7 MB. 바이너리 크기·리소스 제한 실험·권장 사양은 [system-requirements.md](system-requirements.md).
