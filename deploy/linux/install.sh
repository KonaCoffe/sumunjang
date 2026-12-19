#!/usr/bin/env bash
# sumunjang-server를 systemd 서비스로 설치한다(Linux, root).
# 설치만 하고 시작하지 않는다. 설정(/etc/sumunjang/mesh-server.json)의 자리표시자를 채운 뒤 시작한다.
#
#   sudo deploy/linux/install.sh install BINARY
#   sudo deploy/linux/install.sh uninstall      # 서비스·바이너리만 지운다. /var/lib/sumunjang, /etc/sumunjang는 남긴다
#   deploy/linux/install.sh status
#
# BINARY: deploy/linux/Dockerfile.build로 만든 x86_64 Linux 바이너리(게이트웨이에서 빌드하지 않는다. 메모리 1GB).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ACTION="${1:-status}"; shift || true

SVC=sumunjang-server
USER_NAME=sumunjang
BIN=/usr/local/bin/sumunjang-server
LIBEXEC=/usr/local/lib/sumunjang
ETC=/etc/sumunjang
DATA=/var/lib/sumunjang
BACKUPS=/var/backups/sumunjang
UNIT_DIR=/etc/systemd/system

need_root() { [ "$(id -u)" -eq 0 ] || { echo "root로 실행하세요(sudo $0 $ACTION ...)" >&2; exit 1; }; }

install_all() {
  need_root
  local src="${1:-}"; shift || true
  [ $# -eq 0 ] || { echo "알 수 없는 인자: $1" >&2; exit 2; }
  [ -n "$src" ] && [ -x "$src" ] || { echo "실행 파일을 주세요: install.sh install ./sumunjang-server" >&2; exit 2; }
  file "$src" 2>/dev/null | grep -q 'ELF 64-bit.*x86-64' || echo "경고: $src가 x86-64 ELF로 보이지 않습니다(file 결과 확인)" >&2
  "$src" --version >/dev/null || { echo "$src --version 실행 실패(glibc 버전 확인: ldd --version)" >&2; exit 1; }
  command -v sqlite3 >/dev/null || echo "참고: 백업에 sqlite3가 필요합니다(apt install sqlite3)" >&2

  id -u "$USER_NAME" >/dev/null 2>&1 || useradd --system --no-create-home --home-dir "$DATA" --shell /usr/sbin/nologin "$USER_NAME"
  install -d -m 0750 -o root -g "$USER_NAME" "$ETC"
  install -d -m 0700 -o "$USER_NAME" -g "$USER_NAME" "$DATA" "$BACKUPS"
  install -d -m 0755 "$LIBEXEC"

  # 바이너리는 교체 전 것을 .prev로 남긴다(되돌리기).
  [ -f "$BIN" ] && cp -p "$BIN" "$BIN.prev"
  install -m 0755 "$src" "$BIN"
  install -m 0755 "$HERE/backup.sh" "$LIBEXEC/backup.sh"
  install -m 0755 "$HERE/restore.sh" "$LIBEXEC/restore.sh"
  install -m 0644 "$HERE/sumunjang-server.service" "$UNIT_DIR/sumunjang-server.service"
  install -m 0644 "$HERE/sumunjang-backup.service" "$UNIT_DIR/sumunjang-backup.service"
  install -m 0644 "$HERE/sumunjang-backup.timer" "$UNIT_DIR/sumunjang-backup.timer"

  # 설정은 없을 때만 예시를 놓는다. 자리표시자를 채우기 전에는 --check-config가 실패해 서비스가 뜨지 않는다.
  if [ ! -f "$ETC/mesh-server.json" ]; then
    install -m 0640 -o root -g "$USER_NAME" "$HERE/mesh-server.example.json" "$ETC/mesh-server.json"
    echo "설정 예시를 놓았습니다: $ETC/mesh-server.json (MESH_DOMAIN 등 자리표시자를 채우세요)"
  fi
  if [ ! -f "$ETC/sumunjang.env" ]; then
    install -m 0600 -o root -g root "$HERE/sumunjang.env.example" "$ETC/sumunjang.env"
  fi
  systemctl daemon-reload
  echo "설치 끝. 아직 시작하지 않았습니다."
  echo "  설정 확인: sudo -u $USER_NAME $BIN --config $ETC/mesh-server.json --check-config"
  echo "  시작:      systemctl enable --now $SVC"
  echo "  백업 켜기: systemctl enable --now sumunjang-backup.timer"
}

uninstall_all() {
  need_root
  systemctl disable --now sumunjang-backup.timer 2>/dev/null || true
  systemctl disable --now "$SVC" 2>/dev/null || true
  rm -f "$UNIT_DIR/sumunjang-server.service" "$UNIT_DIR/sumunjang-backup.service" "$UNIT_DIR/sumunjang-backup.timer"
  systemctl daemon-reload
  rm -f "$BIN" "$BIN.prev"; rm -rf "$LIBEXEC"
  echo "서비스와 바이너리를 지웠습니다. 데이터($DATA), 설정($ETC), 백업($BACKUPS)은 남겼습니다."
}

case "$ACTION" in
  install) install_all "$@";;
  uninstall) uninstall_all;;
  status) systemctl status "$SVC" --no-pager || true; systemctl list-timers sumunjang-backup.timer --no-pager || true;;
  -h|--help) sed -n 2,10p "$0";;
  *) echo "사용법: install.sh install BINARY | uninstall | status" >&2; exit 2;;
esac
