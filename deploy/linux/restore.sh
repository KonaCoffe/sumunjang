#!/usr/bin/env bash
# backup.sh로 만든 백업을 복원한다. 서버를 먼저 멈춘다(systemctl stop sumunjang-server).
# 기존 파일이 있으면 --force 없이는 덮어쓰지 않는다. 복원 뒤 소유자를 맞추고 서버를 시작한다.
#
#   restore.sh FILE.tar.gz [--data-dir DIR] [--config FILE] [--owner USER:GROUP] [--force]
#
# --config를 주면 백업 안의 mesh-server.json도 그 경로로 복원한다(없으면 건드리지 않는다).
set -euo pipefail

ARCHIVE="${1:-}"; shift || true
DATA="${SUMUNJANG_DATA_DIR:-/var/lib/sumunjang}"; CONFIG=""; OWNER=""; FORCE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --data-dir) DATA="$2"; shift 2;;
    --config) CONFIG="$2"; shift 2;;
    --owner) OWNER="$2"; shift 2;;
    --force) FORCE=1; shift;;
    -h|--help) sed -n 2,8p "$0"; exit 0;;
    *) echo "알 수 없는 인자: $1" >&2; exit 2;;
  esac
done
[ -f "$ARCHIVE" ] || { echo "사용법: restore.sh FILE.tar.gz [--data-dir DIR] [--config FILE] [--owner U:G] [--force]" >&2; exit 2; }
command -v sqlite3 >/dev/null || { echo "sqlite3 명령이 필요합니다" >&2; exit 1; }
if command -v systemctl >/dev/null && systemctl is-active --quiet sumunjang-server 2>/dev/null; then
  echo "sumunjang-server가 돌고 있습니다. 먼저 멈추세요: systemctl stop sumunjang-server" >&2; exit 1
fi
if [ "$FORCE" != 1 ]; then
  for p in "$DATA/mesh.db" "$DATA/identity"; do [ ! -e "$p" ] || { echo "기존 $p를 덮어쓰지 않습니다(--force)" >&2; exit 1; }; done
  [ -z "$CONFIG" ] || [ ! -e "$CONFIG" ] || { echo "기존 $CONFIG를 덮어쓰지 않습니다(--force)" >&2; exit 1; }
fi

if command -v sha256sum >/dev/null; then SHA="sha256sum"; else SHA="shasum -a 256"; fi
umask 077
STAGE="$(mktemp -d)"; trap 'rm -rf "$STAGE"' EXIT
tar -C "$STAGE" -xzf "$ARCHIVE"
B="$STAGE/sumunjang-backup"
[ -d "$B" ] || { echo "sumunjang 백업 파일이 아닙니다" >&2; exit 1; }
( cd "$B" && $SHA -c MANIFEST.sha256 >/dev/null ) || { echo "체크섬 검증 실패: 백업이 깨졌거나 바뀌었습니다" >&2; exit 1; }
for db in mesh.db identity/sso.db; do
  [ "$(sqlite3 "$B/$db" 'PRAGMA integrity_check;')" = "ok" ] || { echo "백업 안의 $db 무결성 검사 실패" >&2; exit 1; }
done

mkdir -p "$DATA"
# 옛 WAL이 남아 있으면 복원한 DB를 망가뜨린다.
rm -f "$DATA/mesh.db" "$DATA/mesh.db-wal" "$DATA/mesh.db-shm"
rm -rf "$DATA/identity"
mkdir -p "$DATA/identity"
cp "$B/mesh.db" "$DATA/mesh.db"
cp "$B/identity/sso.db" "$DATA/identity/sso.db"
cp "$B/identity/sso-config.json" "$DATA/identity/sso-config.json"
cp -R "$B/identity/keys" "$DATA/identity/keys"
if [ -d "$B/edge" ]; then rm -rf "$DATA/edge"; cp -R "$B/edge" "$DATA/edge"; fi
if [ -n "$CONFIG" ] && [ -f "$B/mesh-server.json" ]; then
  mkdir -p "$(dirname "$CONFIG")"; cp "$B/mesh-server.json" "$CONFIG"; chmod 640 "$CONFIG"
fi
chmod 700 "$DATA" "$DATA/identity" "$DATA/identity/keys"
find "$DATA" -type f \( -name '*.db' -o -name '*.json' -o -name '*.pem' -o -name '*.txt' \) -exec chmod 600 {} +
[ -z "$OWNER" ] || chown -R "$OWNER" "$DATA"
echo "복원 완료: $DATA (검증한 파일 $(grep -c . "$B/MANIFEST.sha256")개)"
cat "$B/INFO.txt"
