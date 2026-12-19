# 백업 / 복구

통합 서버(`sumunjang-server`)는 `deploy/linux/backup.sh`와 `restore.sh`로 백업하고 복구한다. 매일 도는 systemd 타이머 예시는 `deploy/linux/sumunjang-backup.{service,timer}`다.

## 무엇을 백업하나

| 대상 | 위치(기본 `/var/lib/sumunjang`) | 비고 |
|---|---|---|
| 제어·기준정보 DB | `mesh.db` | 기기, 기준정보, refresh token(해시), 디렉터리 사용자 프로필, 개인 설정 |
| SSO DB | `identity/sso.db` | 사용자(내장 DB 사용 시)·감사 로그·SCIM·**사용자 MFA 등록(`SSO_USER_MFA`)·동의(`SSO_CONSENT`)·비밀번호 이력(`SSO_USER_PASSWORD`)·위험 이력(`SSO_LOGIN_HISTORY`)** |
| SSO 설정 | `identity/sso-config.json` | 앱 등록, 정책, **시크릿(client_secret·hmac_secret·token_secret·SCIM 토큰)** |
| 키 디렉터리 | `identity/keys/` | ES256 서명 개인키, 교체된(retired) 공개키, SAML 서명 키/인증서 — **잃으면 발급된 모든 토큰이 무효**가 되고 SP/앱에 키를 다시 배포해야 합니다 |
| ACME | `edge/` | 계정·인증서·키. 다시 받을 수 있지만 발급 한도를 아끼려고 담는다(없으면 건너뜀) |
| 통합 서버 설정 | `--config`(기본 `/etc/sumunjang/mesh-server.json`) | |
| (제외) 세션 저장소 | — | 메모리·Redis의 단명 데이터입니다. 복구 후 웹 세션은 다시 로그인합니다 |
| (제외) 환경 파일 | `/etc/sumunjang/sumunjang.env` | 비밀 값은 따로 보관하세요 |
| (제외) 외부 DBMS | — | 외부 User/Admin DBMS는 그 DBMS의 백업 도구로 따로 백업하세요 |

## 백업

```bash
deploy/linux/backup.sh --data-dir /var/lib/sumunjang --config /etc/sumunjang/mesh-server.json \
                       --out /backup/sumunjang-$(date +%F).tar.gz
# 또는 폴더에 날짜별로 쌓고 최근 14개만 남긴다(타이머 예시와 같다)
deploy/linux/backup.sh --out-dir /var/backups/sumunjang --keep 14
```

- **서버를 멈추지 않아도 됩니다.** DB는 `sqlite3 .backup`(SQLite 온라인 백업 API)으로 복사하므로 쓰기 중에도 일관된 스냅샷이며, 스냅샷의 `PRAGMA integrity_check`까지 확인합니다. (파일 복사(`cp`)는 WAL 때문에 일관성이 깨질 수 있어 쓰지 마세요.)
- 변수 `SUMUNJANG_DATA_DIR`/`SUMUNJANG_CONFIG`가 있으면 인자를 생략할 수 있습니다.
- 아카이브에는 **개인키와 해시·시크릿**이 들어 있어 모드 600으로 만들어집니다. 암호화(age/gpg/KMS)해서 접근 통제된 곳에 보관하세요.
- 아카이브에는 파일별 SHA-256 `MANIFEST.sha256`이 들어 있습니다.
- 주기: 설정·키는 바뀔 때마다(키 교체, 앱 등록 후), DB는 RPO에 맞춰 매일~매시간.

## 복구

```bash
sudo systemctl stop sumunjang-server
sudo deploy/linux/restore.sh /backup/sumunjang-2026-10-17.tar.gz --data-dir /var/lib/sumunjang \
     --config /etc/sumunjang/mesh-server.json --owner sumunjang:sumunjang
sudo systemctl start sumunjang-server
```

- 서버가 돌고 있으면 복구하지 않습니다.
- 복구 전에 **체크섬을 검증**하고(변조·손상이면 아무것도 쓰지 않고 중단), DB 무결성을 확인합니다.
- 대상 파일이 이미 있으면 거부합니다(`--force`로만 덮어쓰기). 덮어쓸 때는 오래된 `-wal`/`-shm` 파일도 지워 복구한 DB가 손상되는 것을 막습니다.
- 복구된 파일은 모드 600(데이터·키 디렉터리 700)으로 만들어집니다. `--owner`로 서비스 계정 소유로 맞추세요.
- 복구 후 확인: ① `GET /.well-known/jwks.json`의 `kid`가 백업 때와 같은지 ② 관리자 로그인 ③ 복구 전에 발급된 토큰이 `userinfo`에서 통과하는지(키 복구 확인) ④ 감사 로그의 `SNAPSHOT_SWAP`/`ADMIN_LOGIN_OK` 이벤트.

## 단독 실행 파일

`mesh-identity`를 단독 실행 파일로 돌릴 때는 DB 경로를 `--db-path`(또는 `SSO_DB_PATH`)로 줍니다. **복구 위치가 원래와 달라도** 서버를 `--db-path`로 시작하면 그 경로를 씁니다(설정 파일에 기억된 이전 경로보다 명시한 값이 우선하며, 경고 로그가 남습니다). 플래그 없이 설정 파일만 믿고 시작하면 설정 파일에 적힌 옛 경로를 열어 빈 DB를 새로 만들 수 있으니 항상 `--db-path`를 주세요.

## 정기 훈련

운영 백업은 분기마다 별도 환경에 실제로 복구해 보세요: 백업 → 다른 위치로 복구 → 서명 키(활성+교체본), 이전 토큰, 관리자 비밀번호, 사용자 MFA 등록·복구 코드 소비 상태가 그대로인지 확인합니다.
