#!/usr/bin/env bash
# sumunjang-server 온라인 백업.
#
#   backup.sh [--data-dir DIR] [--config FILE] [--out FILE.tar.gz | --out-dir DIR [--keep N]]
#
# 담는 것(서버가 도는 중에도 일관된 사본):
#   mesh.db                 제어·기준정보(sqlite3 .backup)
#   identity/sso.db         SSO 사용자·감사 로그(sqlite3 .backup)
#   identity/sso-config.json SSO 설정(관리자 계정 해시, 앱 비밀값 포함)
#   identity/keys/          서명 키(ES256 등)
#   edge/                   ACME 계정·인증서·키(없으면 건너뜀. 다시 받을 수 있지만 발급 한도를 아낀다)
#   mesh-server.json        통합 서버 설정(--config)
# 담지 않는 것: 세션 저장소(메모리·Redis, 다시 로그인하면 된다), /etc/sumunjang/sumunjang.env(비밀 값은 따로 보관).
#
# 결과물에는 개인키·해시·비밀값이 들어 있다. 0600으로 만들고, 암호화된 곳에만 옮긴다.
# 기본값: SUMUNJANG_DATA_DIR(/var/lib/sumunjang), SUMUNJANG_CONFIG(/etc/sumunjang/mesh-server.json).
set -euo pipefail

DATA="${SUMUNJANG_DATA_DIR:-/var/lib/sumunjang}"
CONFIG="${SUMUNJANG_CONFIG:-/etc/sumunjang/mesh-server.json}"
OUT=""; OUT_DIR=""; KEEP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --data-dir) DATA="$2"; shift 2;;
    --config) CONFIG="$2"; shift 2;;
    --out) OUT="$2"; shift 2;;
    --out-dir) OUT_DIR="$2"; shift 2;;
    --keep) KEEP="$2"; shift 2;;
    -h|--help) sed -n 2,17p "$0"; exit 0;;
    *) echo "알 수 없는 인자: $1" >&2; exit 2;;
  esac
done
[ -d "$DATA" ] || { echo "데이터 디렉터리가 없습니다: $DATA" >&2; exit 1; }
[ -f "$DATA/mesh.db" ] || { echo "mesh.db가 없습니다: $DATA/mesh.db" >&2; exit 1; }
[ -f "$DATA/identity/sso.db" ] || { echo "sso.db가 없습니다: $DATA/identity/sso.db" >&2; exit 1; }
[ -f "$DATA/identity/sso-config.json" ] || { echo "sso-config.json이 없습니다" >&2; exit 1; }
[ -d "$DATA/identity/keys" ] || { echo "키 디렉터리가 없습니다: $DATA/identity/keys" >&2; exit 1; }
command -v sqlite3 >/dev/null || { echo "sqlite3 명령이 필요합니다(apt install sqlite3)" >&2; exit 1; }
case "$KEEP" in ''|*[!0-9]*) echo "--keep은 0 이상의 정수" >&2; exit 2;; esac

STAMP="$(date +%Y%m%d-%H%M%S)"
if [ -z "$OUT" ]; then
  if [ -n "$OUT_DIR" ]; then
    mkdir -p "$OUT_DIR"; chmod 700 "$OUT_DIR"
    OUT="$OUT_DIR/sumunjang-backup-$STAMP.tar.gz"
  else
    OUT="sumunjang-backup-$STAMP.tar.gz"
  fi
fi

if command -v sha256sum >/dev/null; then SHA="sha256sum"; else SHA="shasum -a 256"; fi
umask 077
STAGE="$(mktemp -d)"; trap 'rm -rf "$STAGE"' EXIT
B="$STAGE/sumunjang-backup"; mkdir -p "$B/identity"

snapshot() { # $1 원본 DB, $2 사본 — .backup은 SQLite 온라인 백업 API(WAL 중에도 일관된 사본)
  sqlite3 "$1" ".timeout 10000" ".backup '$2'"
  [ "$(sqlite3 "$2" 'PRAGMA integrity_check;')" = "ok" ] || { echo "사본 무결성 검사 실패: $1" >&2; exit 1; }
}
snapshot "$DATA/mesh.db" "$B/mesh.db"
snapshot "$DATA/identity/sso.db" "$B/identity/sso.db"
cp "$DATA/identity/sso-config.json" "$B/identity/sso-config.json"
cp -R "$DATA/identity/keys" "$B/identity/keys"
[ -d "$DATA/edge" ] && cp -R "$DATA/edge" "$B/edge"
[ -f "$CONFIG" ] && cp "$CONFIG" "$B/mesh-server.json"

( cd "$B" && find . -type f ! -name MANIFEST.sha256 -print0 | sort -z | xargs -0 $SHA > MANIFEST.sha256 )
{
  printf 'created=%s\nhost=%s\n' "$(date -u +%FT%TZ)" "$(hostname)"
  printf 'server=%s\n' "$(sumunjang-server --version 2>/dev/null || echo unknown)"
  printf 'mesh_tables=%s\n' "$(sqlite3 "$B/mesh.db" "select count(*) from sqlite_master where type='table'")"
  printf 'sso_tables=%s\n' "$(sqlite3 "$B/identity/sso.db" "select count(*) from sqlite_master where type='table'")"
} > "$B/INFO.txt"
tar -C "$STAGE" -czf "$OUT" sumunjang-backup
chmod 600 "$OUT"
echo "백업 완료: $OUT ($(wc -c < "$OUT") 바이트, 파일 $(wc -l < "$B/MANIFEST.sha256")개)"

if [ -n "$OUT_DIR" ] && [ "$KEEP" -gt 0 ]; then
  # 최신 N개만 남긴다(이름에 시각이 있어 이름순 = 시간순).
  ls -1 "$OUT_DIR"/sumunjang-backup-*.tar.gz 2>/dev/null | sort | awk -v k="$KEEP" '{a[NR]=$0} END{for(i=1;i<=NR-k;i++) print a[i]}' | while read -r old; do
    rm -f -- "$old" && echo "오래된 백업 삭제: $old"
  done
fi
