#!/usr/bin/env bash
# sumunjang-server를 systemd 서비스로 설치·업데이트·제거한다(Linux x86_64, root). 절차: docs/server-install.md
#
#   sudo ./install.sh install --domain mesh.example.com --email ops@example.com
#   sudo ./install.sh update [--binary FILE | --url URL]   # 바이너리만 바꾸고 다시 시작
#   sudo ./install.sh uninstall [--purge]                  # --purge: 데이터·설정·백업까지 지운다
#   ./install.sh status
#
# install 선택 인자
#   --binary FILE        설치할 바이너리(기본: 이 스크립트 옆 sumunjang-server, CI 산출물 묶음 그대로)
#   --url URL            바이너리를 내려받는다(--sha256 HEX로 확인, 없으면 옆의 .sha256 파일을 쓴다)
#   --domain NAME        게이트웨이 도메인(설정이 없을 때만 쓴다. 없으면 묻는다)
#   --email ADDR         ACME 연락 이메일(--cert acme일 때)
#   --cert MODE          acme(기본, 443·80 직접) | self-signed(--https-bind, 앞단 프록시가 자체 서명을 신뢰할 때) | none(평문 --listen만)
#   --https-bind IP:PORT self-signed 공개 리스너(기본 0.0.0.0:443)
#   --listen IP:PORT     평문 리스너(기본 127.0.0.1:4000. --cert none이면 앞단 프록시가 여기로 보낸다)
#   --stun IP:PORT|none  STUN(UDP) 리스너(기본 0.0.0.0:3478)
#   --acme-staging       Let's Encrypt 스테이징으로 먼저 확인한다
#   --admin ID           첫 관리자 아이디(기본: 묻는다, 그냥 Enter면 admin). 비밀번호는 화면에서 두 번 묻는다.
#                        자동화: 환경 변수 SUMUNJANG_ADMIN_USER(아이디), SUMUNJANG_ADMIN_PASSWORD(비밀번호)
#   --no-start           설치만 하고 시작하지 않는다
#
# 바이너리: GitHub Actions server-linux 산출물(웹 콘솔 내장). 게이트웨이(메모리 1GB)에서 빌드하지 않는다.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ACTION="${1:-status}"; shift || true

SVC=sumunjang-server
USER_NAME=sumunjang
BIN=/usr/local/bin/sumunjang-server
LIBEXEC=/usr/local/lib/sumunjang
ETC=/etc/sumunjang
CONF=$ETC/mesh-server.json
DATA=/var/lib/sumunjang
BACKUPS=/var/backups/sumunjang
UNIT_DIR=/etc/systemd/system

die() { echo "오류: $*" >&2; exit 1; }
need_root() { [ "$(id -u)" -eq 0 ] || die "root로 실행하세요(sudo $0 $ACTION ...)"; }
# 파이프(curl | sudo bash)로 실행해도 키보드에서 읽는다.
have_tty() { [ -r /dev/tty ] && [ -w /dev/tty ] && { : </dev/tty; } 2>/dev/null; }
ask() { local p="$1" v; printf '%s' "$p" >/dev/tty; IFS= read -r v </dev/tty; printf '%s' "$v"; }
ask_secret() { local p="$1" v; printf '%s' "$p" >/dev/tty; IFS= read -rs v </dev/tty; printf '\n' >/dev/tty; printf '%s' "$v"; }
as_svc_user() { runuser -u "$USER_NAME" -- "$@"; }

BINARY="" URL="" SHA="" DOMAIN="" EMAIL="" CERT=acme HTTPS_BIND=0.0.0.0:443 LISTEN=127.0.0.1:4000 STUN=0.0.0.0:3478
STAGING=0 ADMIN="${SUMUNJANG_ADMIN_USER:-}" START=1 PURGE=0
parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --binary) BINARY="${2:?}"; shift 2;;
      --url) URL="${2:?}"; shift 2;;
      --sha256) SHA="${2:?}"; shift 2;;
      --domain) DOMAIN="${2:?}"; shift 2;;
      --email) EMAIL="${2:?}"; shift 2;;
      --cert) CERT="${2:?}"; shift 2;;
      --https-bind) HTTPS_BIND="${2:?}"; shift 2;;
      --listen) LISTEN="${2:?}"; shift 2;;
      --stun) STUN="${2:?}"; shift 2;;
      --acme-staging) STAGING=1; shift;;
      --admin) ADMIN="${2:?}"; shift 2;;
      --no-start) START=0; shift;;
      --purge) PURGE=1; shift;;
      *) die "알 수 없는 인자: $1 (도움말: $0 --help)";;
    esac
  done
  case "$CERT" in acme|self-signed|none) ;; *) die "--cert는 acme, self-signed, none 중 하나입니다";; esac
}

TMPD=""
cleanup() { [ -n "$TMPD" ] && rm -rf "$TMPD"; return 0; }
trap cleanup EXIT

# 설치할 바이너리를 정하고 검사한다. 결과 경로를 SRC에 둔다.
fetch_binary() {
  if [ -n "$URL" ]; then
    TMPD="$(mktemp -d)"
    SRC="$TMPD/sumunjang-server"
    echo "내려받는 중: $URL"
    curl -fsSL --proto '=https' --tlsv1.2 -o "$SRC" "$URL" || die "내려받기 실패: $URL"
  else
    SRC="${BINARY:-$HERE/sumunjang-server}"
    [ -f "$SRC" ] || die "바이너리가 없습니다: $SRC (--binary 또는 --url로 주세요)"
    [ -z "$SHA" ] && [ -f "$SRC.sha256" ] && SHA="$(awk '{print $1}' "$SRC.sha256")"
  fi
  if [ -n "$SHA" ]; then
    echo "$SHA  $SRC" | sha256sum -c --quiet - || die "SHA-256이 맞지 않습니다: $SRC"
  fi
  chmod 0755 "$SRC"
  file "$SRC" 2>/dev/null | grep -q 'ELF 64-bit.*x86-64' || echo "경고: $SRC가 x86-64 ELF로 보이지 않습니다" >&2
  "$SRC" --version >/dev/null || die "$SRC --version 실행 실패(glibc 2.36 이상인지 확인: ldd --version)"
}

# 같은 파일 시스템 안에서 이름을 바꿔 교체한다(돌고 있는 프로세스는 옛 파일을 계속 쓴다). 옛 바이너리는 남기지 않는다.
put_binary() {
  install -m 0755 "$SRC" "$BIN.new"
  mv -f "$BIN.new" "$BIN"
}

write_config() {
  if [ -z "$DOMAIN" ]; then
    have_tty || die "--domain이 필요합니다"
    DOMAIN="$(ask '게이트웨이 도메인(예: mesh.example.com): ')"
  fi
  [[ "$DOMAIN" =~ ^[A-Za-z0-9.-]+$ ]] || die "도메인 형식이 올바르지 않습니다: $DOMAIN"
  local edge stun=""
  [ "$STUN" != none ] && stun="
  \"stun_listen\": \"$STUN\","
  case "$CERT" in
    acme)
      if [ -z "$EMAIL" ]; then
        have_tty || die "--email이 필요합니다(인증서 만료 안내를 받을 주소)"
        EMAIL="$(ask '인증서 연락 이메일: ')"
      fi
      [[ "$EMAIL" =~ ^[^@[:space:]\"]+@[^@[:space:]\"]+$ ]] || die "이메일 형식이 올바르지 않습니다: $EMAIL"
      local dir=lets_encrypt; [ "$STAGING" = 1 ] && dir=lets_encrypt_staging
      edge=$(cat <<EOF
,
  "edge": {
    "public_bind": "0.0.0.0:443",
    "tailnet_bind": "100.100.0.1:443",
    "http_redirect_bind": "0.0.0.0:80",
    "cert": {
      "mode": "acme",
      "acme": { "domains": ["$DOMAIN"], "contact": ["mailto:$EMAIL"], "directory": "$dir", "accept_tos": true }
    },
    "hsts": { "enabled": false }
  }
EOF
);;
    self-signed)
      edge=$(cat <<EOF
,
  "edge": {
    "public_bind": "$HTTPS_BIND",
    "cert": { "mode": "self_signed", "self_signed": { "names": ["$DOMAIN", "localhost", "127.0.0.1"] } },
    "hsts": { "enabled": false }
  }
EOF
);;
    none) edge="";;
  esac
  local tmp; tmp="$(mktemp "$ETC/.mesh-server.json.XXXXXX")"
  cat >"$tmp" <<EOF
{
  "listen": "$LISTEN",
  "public_url": "https://$DOMAIN",
  "data_dir": "$DATA",$stun
  "control": {
    "ipv4_pool": "100.100.0.0/16",
    "ipv6_prefix": "fd7a:115c:a1e1::/48",
    "reserved_ipv4": ["100.100.0.1"]
  }$edge
}
EOF
  chown root:"$USER_NAME" "$tmp"; chmod 0640 "$tmp"; mv -f "$tmp" "$CONF"
  echo "설정을 만들었습니다: $CONF"
}

# 관리자가 아직 없을 때만 만든다(업데이트·재설치에서는 묻지 않는다). 비밀번호는 표준 입력으로만 넘긴다.
init_admin() {
  as_svc_user "$BIN" --config "$CONF" --has-admin >/dev/null && return 0
  local pw="${SUMUNJANG_ADMIN_PASSWORD:-}" pw2
  if [ -z "$pw" ]; then
    if ! have_tty; then
      echo "참고: 관리자 비밀번호를 받을 화면이 없어 건너뜁니다. 첫 시작 때 서버가 무작위 비밀번호를 journal에 한 번 찍습니다." >&2
      return 0
    fi
    echo "첫 관리자 계정을 만듭니다(콘솔 로그인용). 비밀번호: 10자 이상, 영문 대/소문자·숫자·특수문자 중 2가지 이상." >/dev/tty
    [ -n "$ADMIN" ] || ADMIN="$(ask '관리자 아이디 [admin]: ')"
    while :; do
      pw="$(ask_secret '관리자 비밀번호: ')"
      pw2="$(ask_secret '비밀번호 확인: ')"
      [ "$pw" = "$pw2" ] && [ -n "$pw" ] && break
      echo "비밀번호가 비었거나 서로 다릅니다. 다시 입력하세요." >/dev/tty
    done
  fi
  ADMIN="${ADMIN:-admin}"
  local tries=0
  until printf '%s\n' "$pw" | as_svc_user "$BIN" --config "$CONF" --init-admin "$ADMIN"; do
    tries=$((tries + 1))
    [ -z "${SUMUNJANG_ADMIN_PASSWORD:-}" ] && have_tty && [ $tries -lt 3 ] || die "관리자를 만들지 못했습니다"
    pw="$(ask_secret '다른 비밀번호: ')"
  done
}

install_all() {
  need_root
  parse_args "$@"
  command -v systemctl >/dev/null || die "systemd가 필요합니다"
  fetch_binary
  local fresh=1; [ -f "$BIN" ] && fresh=0

  id -u "$USER_NAME" >/dev/null 2>&1 || useradd --system --no-create-home --home-dir "$DATA" --shell /usr/sbin/nologin "$USER_NAME"
  install -d -m 0750 -o root -g "$USER_NAME" "$ETC"
  install -d -m 0700 -o "$USER_NAME" -g "$USER_NAME" "$DATA" "$BACKUPS"
  install -d -m 0755 "$LIBEXEC"
  put_binary
  install -m 0755 "$HERE/backup.sh" "$LIBEXEC/backup.sh"
  install -m 0755 "$HERE/restore.sh" "$LIBEXEC/restore.sh"
  install -m 0644 "$HERE/sumunjang-server.service" "$UNIT_DIR/sumunjang-server.service"
  install -m 0644 "$HERE/sumunjang-backup.service" "$UNIT_DIR/sumunjang-backup.service"
  install -m 0644 "$HERE/sumunjang-backup.timer" "$UNIT_DIR/sumunjang-backup.timer"
  [ -f "$CONF" ] || write_config
  if [ ! -f "$ETC/sumunjang.env" ]; then
    install -m 0600 -o root -g root "$HERE/sumunjang.env.example" "$ETC/sumunjang.env"
  fi
  "$BIN" --config "$CONF" --check-config || die "설정 검사 실패: $CONF 를 고친 뒤 다시 실행하세요"
  command -v sqlite3 >/dev/null || echo "참고: 백업(sumunjang-backup.timer)에 sqlite3가 필요합니다(apt install sqlite3)" >&2
  systemctl daemon-reload

  if ! systemctl is-active --quiet "$SVC"; then
    init_admin
  fi
  if [ "$START" = 0 ]; then
    echo "설치했습니다. 시작: systemctl enable --now $SVC"
    return 0
  fi
  systemctl enable --quiet "$SVC"
  systemctl restart "$SVC"
  wait_active
  [ "$fresh" = 1 ] && echo "설치 끝. 콘솔: https://$(public_host)/  (백업 켜기: systemctl enable --now sumunjang-backup.timer)"
  return 0
}

public_host() { sed -n 's/.*"public_url": *"https\{0,1\}:\/\/\([^"/]*\).*/\1/p' "$CONF" | head -1; }

wait_active() {
  local i
  for i in $(seq 1 15); do
    sleep 1
    systemctl is-active --quiet "$SVC" && { echo "$SVC 실행 중($("$BIN" --version))"; return 0; }
  done
  journalctl -u "$SVC" -n 30 --no-pager >&2 || true
  die "$SVC가 시작하지 않았습니다(journalctl -u $SVC)"
}

update_all() {
  need_root
  parse_args "$@"
  [ -f "$BIN" ] && [ -f "$CONF" ] || die "설치돼 있지 않습니다. install을 쓰세요"
  fetch_binary
  # 새 바이너리로 지금 설정을 먼저 검사한다(설정 형식이 바뀌었으면 교체하지 않는다).
  "$SRC" --config "$CONF" --check-config || die "새 바이너리가 지금 설정을 받아들이지 않습니다. 바꾸지 않았습니다"
  put_binary
  install -m 0644 "$HERE/sumunjang-server.service" "$UNIT_DIR/sumunjang-server.service" 2>/dev/null || true
  systemctl daemon-reload
  systemctl restart "$SVC"
  wait_active
}

uninstall_all() {
  need_root
  parse_args "$@"
  systemctl disable --now sumunjang-backup.timer 2>/dev/null || true
  systemctl disable --now "$SVC" 2>/dev/null || true
  rm -f "$UNIT_DIR/sumunjang-server.service" "$UNIT_DIR/sumunjang-backup.service" "$UNIT_DIR/sumunjang-backup.timer"
  systemctl daemon-reload
  rm -f "$BIN" "$BIN.prev" "$BIN.new"; rm -rf "$LIBEXEC"
  if [ "$PURGE" = 1 ]; then
    rm -rf "$DATA" "$ETC" "$BACKUPS"
    userdel "$USER_NAME" 2>/dev/null || true
    echo "서비스, 바이너리, 데이터($DATA), 설정($ETC), 백업($BACKUPS)을 모두 지웠습니다."
  else
    echo "서비스와 바이너리를 지웠습니다. 데이터($DATA), 설정($ETC), 백업($BACKUPS)은 남겼습니다(모두 지우기: --purge)."
  fi
}

case "$ACTION" in
  install) install_all "$@";;
  update) update_all "$@";;
  uninstall) uninstall_all "$@";;
  status) systemctl status "$SVC" --no-pager || true; systemctl list-timers sumunjang-backup.timer --no-pager || true;;
  -h|--help) sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//';;
  *) echo "사용법: install.sh install|update|uninstall|status (도움말: --help)" >&2; exit 2;;
esac
