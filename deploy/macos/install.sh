#!/bin/bash
# sumunjang-server를 launchd 데몬(com.konnacoffe.sumunjang.server)으로 설치·업데이트·제거한다(macOS, root). 절차: docs/server-install.md
# 클라이언트 agent(com.konnacoffe.sumunjang.agent, /Library/Sumunjang)와 레이블·경로·포트가 겹치지 않는다.
#
#   sudo ./install.sh install --domain mesh.example.com --email ops@example.com
#   sudo ./install.sh update [--binary FILE | --url URL]   # 바이너리만 바꾸고 다시 시작
#   sudo ./install.sh uninstall [--purge]                  # --purge: 데이터·설정·로그까지 지운다
#   ./install.sh status
#
# install 선택 인자
#   --binary FILE        설치할 바이너리(기본: 이 스크립트 옆 sumunjang-server, CI 산출물 묶음 그대로)
#   --url URL            바이너리를 내려받는다(--sha256 HEX로 확인, 없으면 옆의 .sha256 파일을 쓴다)
#   --domain NAME        게이트웨이 도메인(설정이 없을 때만 쓴다. 없으면 묻는다)
#   --public-url URL     사용자·클라이언트가 접속할 주소(기본 https://<도메인>). IP·http로 둘 때 준다.
#                        예: --cert none --listen 0.0.0.0:4000 --public-url http://192.168.0.10:4000
#                        http는 토큰·기기 키가 평문으로 오가므로 신뢰하는 사내망에서만 쓴다
#   --email ADDR         ACME 연락 이메일(--cert acme일 때)
#   --cert MODE          acme(기본, 443·80 직접) | self-signed(--https-bind) | none(평문 --listen만, 앞단 프록시 뒤)
#   --https-bind IP:PORT self-signed 공개 리스너(기본 0.0.0.0:443)
#   --listen IP:PORT     평문 리스너(기본 127.0.0.1:4000)
#   --stun IP:PORT|none  STUN(UDP) 리스너(기본 0.0.0.0:3478)
#   --mesh-pool CIDR|random  기기에 줄 메시 IPv4 대역(기본: 묻는다. 화면이 없으면 random).
#                        random은 Tailscale 특수 대역을 피한 100.65~100.127 중 /16 하나. 서버 자신은 첫 주소(.0.1)
#   --acme-staging       Let's Encrypt 스테이징으로 먼저 확인한다
#   --admin ID           첫 관리자 아이디(기본: 묻는다, 그냥 Enter면 admin). 비밀번호는 화면에서 두 번 묻는다.
#                        자동화: 환경 변수 SUMUNJANG_ADMIN_USER(아이디), SUMUNJANG_ADMIN_PASSWORD(비밀번호)
#   --no-start           설치만 하고 시작하지 않는다
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ACTION="${1:-status}"; shift || true

LABEL=com.konnacoffe.sumunjang.server
ROOT=/Library/SumunjangServer
BIN=$ROOT/bin/sumunjang-server
ETC=$ROOT/etc
CONF=$ETC/mesh-server.json
DATA=$ROOT/data
LOGS=/Library/Logs/SumunjangServer
LOG=$LOGS/sumunjang-server.log
PLIST=/Library/LaunchDaemons/$LABEL.plist
NEWSYSLOG=/etc/newsyslog.d/$LABEL.conf

die() { echo "오류: $*" >&2; exit 1; }
need_root() { [ "$(id -u)" -eq 0 ] || die "root로 실행하세요(sudo $0 $ACTION ...)"; }
have_tty() { [ -r /dev/tty ] && [ -w /dev/tty ] && { : </dev/tty; } 2>/dev/null; }
ask() { local p="$1" v; printf '%s' "$p" >/dev/tty; IFS= read -r v </dev/tty; printf '%s' "$v"; }
ask_secret() { local p="$1" v; printf '%s' "$p" >/dev/tty; IFS= read -rs v </dev/tty; printf '\n' >/dev/tty; printf '%s' "$v"; }
loaded() { launchctl print "system/$LABEL" >/dev/null 2>&1; }

BINARY="" URL="" SHA="" DOMAIN="" PUBLIC_URL="" EMAIL="" CERT=acme HTTPS_BIND=0.0.0.0:443 LISTEN=127.0.0.1:4000 STUN=0.0.0.0:3478
MESH_POOL="${SUMUNJANG_MESH_POOL:-}" POOL="" POOL_HOST=""
STAGING=0 ADMIN="${SUMUNJANG_ADMIN_USER:-}" START=1 PURGE=0
parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --binary) BINARY="${2:?}"; shift 2;;
      --url) URL="${2:?}"; shift 2;;
      --sha256) SHA="${2:?}"; shift 2;;
      --domain) DOMAIN="${2:?}"; shift 2;;
      --public-url) PUBLIC_URL="${2:?}"; shift 2;;
      --email) EMAIL="${2:?}"; shift 2;;
      --cert) CERT="${2:?}"; shift 2;;
      --https-bind) HTTPS_BIND="${2:?}"; shift 2;;
      --listen) LISTEN="${2:?}"; shift 2;;
      --stun) STUN="${2:?}"; shift 2;;
      --mesh-pool) MESH_POOL="${2:?}"; shift 2;;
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

fetch_binary() {
  if [ -n "$URL" ]; then
    TMPD="$(mktemp -d)"
    SRC="$TMPD/sumunjang-server"
    echo "내려받는 중: $URL"
    curl -fsSL --proto '=https' --tlsv1.2 -o "$SRC" "$URL" || die "내려받기 실패: $URL"
    # 내려받은 파일의 격리 표시(Gatekeeper)를 지운다. 서명·공증 전 바이너리를 데몬으로 돌리려면 필요하다.
    xattr -d com.apple.quarantine "$SRC" 2>/dev/null || true
  else
    SRC="${BINARY:-$HERE/sumunjang-server}"
    [ -f "$SRC" ] || die "바이너리가 없습니다: $SRC (--binary 또는 --url로 주세요)"
    [ -z "$SHA" ] && [ -f "$SRC.sha256" ] && SHA="$(awk '{print $1}' "$SRC.sha256")"
  fi
  if [ -n "$SHA" ]; then
    echo "$SHA  $SRC" | shasum -a 256 -c --quiet - >/dev/null || die "SHA-256이 맞지 않습니다: $SRC"
  fi
  chmod 0755 "$SRC"
  "$SRC" --version >/dev/null || die "$SRC --version 실행 실패(아키텍처 확인: file $SRC)"
}

put_binary() {
  install -d -m 0755 -o root -g wheel "$ROOT" "$ROOT/bin"
  install -m 0755 -o root -g wheel "$SRC" "$BIN.new"
  xattr -d com.apple.quarantine "$BIN.new" 2>/dev/null || true
  mv -f "$BIN.new" "$BIN"
}

# 메시 IPv4 대역. random이면 100.65~100.127 중 /16 하나를 고른다. Tailscale의 특수 대역
# (100.100.100.0/24 MagicDNS, 100.115.92.0/23 ChromeOS)과 Headscale·sumunjang 기본 시작점(100.64.0.0/16)은 피한다.
random_pool() {
  local o
  while :; do
    o=$(( 65 + $(od -An -N2 -tu2 /dev/urandom | tr -d ' ') % 63 ))
    [ "$o" != 100 ] && [ "$o" != 115 ] && break
  done
  echo "100.$o.0.0/16"
}

# CIDR을 검사해 POOL(네트워크/길이)과 POOL_HOST(첫 주소, 서버 자신의 메시 주소)를 정한다.
parse_pool() {
  local c="$1" a b x d n ip mask net end
  [[ "$c" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})/([0-9]{1,2})$ ]] \
    || die "메시 대역 형식이 올바르지 않습니다: $c (예: 100.87.0.0/16 또는 random)"
  a=${BASH_REMATCH[1]} b=${BASH_REMATCH[2]} x=${BASH_REMATCH[3]} d=${BASH_REMATCH[4]} n=${BASH_REMATCH[5]}
  [ "$a" -le 255 ] && [ "$b" -le 255 ] && [ "$x" -le 255 ] && [ "$d" -le 255 ] || die "메시 대역 주소가 올바르지 않습니다: $c"
  [ "$n" -ge 10 ] && [ "$n" -le 24 ] || die "메시 대역 길이는 /10 ~ /24로 주세요: $c"
  ip=$(( (a << 24) | (b << 16) | (x << 8) | d ))
  mask=$(( (0xFFFFFFFF << (32 - n)) & 0xFFFFFFFF ))
  net=$(( ip & mask )); end=$(( net | (~mask & 0xFFFFFFFF) ))
  [ "$net" -eq "$ip" ] || die "메시 대역은 네트워크 주소로 주세요: $c (예: $(ip4 $net)/$n)"
  # 100.100.100.0/24(MagicDNS), 100.115.92.0/23(ChromeOS)
  if { [ "$net" -le $(( 0x64646400 + 255 )) ] && [ "$end" -ge $(( 0x64646400 )) ]; } \
    || { [ "$net" -le $(( 0x64735C00 + 511 )) ] && [ "$end" -ge $(( 0x64735C00 )) ]; }; then
    echo "경고: $c 는 Tailscale 특수 대역(100.100.100.0/24, 100.115.92.0/23)과 겹칩니다. 같은 기기에 Tailscale이 있으면 다른 대역을 쓰세요" >&2
  fi
  POOL="$(ip4 $net)/$n"; POOL_HOST="$(ip4 $(( net + 1 )))"
}
ip4() { echo "$(( ($1 >> 24) & 255 )).$(( ($1 >> 16) & 255 )).$(( ($1 >> 8) & 255 )).$(( $1 & 255 ))"; }

choose_pool() {
  if [ -z "$MESH_POOL" ] && have_tty; then
    local rec; rec="$(random_pool)"
    echo "메시 대역: 기기에 줄 IPv4 대역입니다. 추천값은 Tailscale 특수 대역과 겹치지 않게 임의로 고른 /16입니다." >/dev/tty
    MESH_POOL="$(ask "메시 대역 [$rec]: ")"
    [ -n "$MESH_POOL" ] || MESH_POOL="$rec"
  fi
  [ -z "$MESH_POOL" ] || [ "$MESH_POOL" = random ] && MESH_POOL="$(random_pool)"
  parse_pool "$MESH_POOL"
}

write_config() {
  if [ -n "$PUBLIC_URL" ]; then
    PUBLIC_URL="${PUBLIC_URL%/}"
    [[ "$PUBLIC_URL" =~ ^https?://([A-Za-z0-9.-]+)(:[0-9]+)?$ ]] || die "--public-url은 http(s)://호스트[:포트] 형식이어야 합니다: $PUBLIC_URL"
    [ -n "$DOMAIN" ] || DOMAIN="${BASH_REMATCH[1]}"
  fi
  if [ -z "$DOMAIN" ]; then
    have_tty || die "--domain이 필요합니다"
    DOMAIN="$(ask '게이트웨이 도메인(예: mesh.example.com): ')"
  fi
  [[ "$DOMAIN" =~ ^[A-Za-z0-9.-]+$ ]] || die "도메인 형식이 올바르지 않습니다: $DOMAIN"
  choose_pool
  local edge="" stun=""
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
      edge=",
  \"edge\": {
    \"public_bind\": \"0.0.0.0:443\",
    \"tailnet_bind\": \"$POOL_HOST:443\",
    \"http_redirect_bind\": \"0.0.0.0:80\",
    \"cert\": {
      \"mode\": \"acme\",
      \"acme\": { \"domains\": [\"$DOMAIN\"], \"contact\": [\"mailto:$EMAIL\"], \"directory\": \"$dir\", \"accept_tos\": true }
    },
    \"hsts\": { \"enabled\": false }
  }";;
    self-signed)
      edge=",
  \"edge\": {
    \"public_bind\": \"$HTTPS_BIND\",
    \"cert\": { \"mode\": \"self_signed\", \"self_signed\": { \"names\": [\"$DOMAIN\", \"localhost\", \"127.0.0.1\"] } },
    \"hsts\": { \"enabled\": false }
  }";;
    none) ;;
  esac
  install -d -m 0700 -o root -g wheel "$ETC"
  local tmp; tmp="$(mktemp "$ETC/.mesh-server.json.XXXXXX")"
  cat >"$tmp" <<EOF
{
  "listen": "$LISTEN",
  "public_url": "${PUBLIC_URL:-https://$DOMAIN}",
  "data_dir": "$DATA",$stun
  "control": {
    "ipv4_pool": "$POOL",
    "ipv6_prefix": "fd7a:115c:a1e1::/48",
    "reserved_ipv4": ["$POOL_HOST"]
  }$edge
}
EOF
  chmod 0600 "$tmp"; mv -f "$tmp" "$CONF"
  echo "설정을 만들었습니다: $CONF (메시 대역 $POOL, 서버 메시 주소 $POOL_HOST)"
}

# 관리자가 아직 없을 때만 만든다(업데이트·재설치에서는 묻지 않는다). 비밀번호는 표준 입력으로만 넘긴다.
init_admin() {
  "$BIN" --config "$CONF" --has-admin >/dev/null && return 0
  local pw="${SUMUNJANG_ADMIN_PASSWORD:-}" pw2
  if [ -z "$pw" ]; then
    if ! have_tty; then
      echo "참고: 관리자 비밀번호를 받을 화면이 없어 건너뜁니다. 첫 시작 때 서버가 무작위 비밀번호를 $LOG 에 한 번 찍습니다." >&2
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
  until printf '%s\n' "$pw" | "$BIN" --config "$CONF" --init-admin "$ADMIN"; do
    tries=$((tries + 1))
    if [ -n "${SUMUNJANG_ADMIN_PASSWORD:-}" ] || ! have_tty || [ $tries -ge 3 ]; then die "관리자를 만들지 못했습니다"; fi
    pw="$(ask_secret '다른 비밀번호: ')"
  done
}

write_plist() {
  local tmp; tmp="$(mktemp /tmp/sumunjang-server-plist.XXXXXX)"
  cat >"$tmp" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- sumunjang-server launchd 데몬. deploy/macos/install.sh가 만든다. 설정: $CONF -->
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>$LABEL</string>
    <key>ProgramArguments</key>
    <array>
        <string>$BIN</string>
        <string>--config</string>
        <string>$CONF</string>
    </array>
    <key>WorkingDirectory</key>
    <string>$DATA</string>
    <key>RunAtLoad</key>
    <true/>
    <!-- 비정상 종료 때만 다시 띄운다(설정 오류로 계속 죽으면 10초 간격). -->
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>ThrottleInterval</key>
    <integer>10</integer>
    <key>ExitTimeOut</key>
    <integer>20</integer>
    <key>SoftResourceLimits</key>
    <dict>
        <key>NumberOfFiles</key>
        <integer>65535</integer>
    </dict>
    <key>Umask</key>
    <integer>63</integer>
    <key>EnvironmentVariables</key>
    <dict>
        <key>RUST_LOG</key>
        <string>sumunjang_server=info,mesh_identity=info,mesh_edge=info,mesh_control=info,tower_http=warn</string>
    </dict>
    <key>StandardOutPath</key>
    <string>$LOG</string>
    <key>StandardErrorPath</key>
    <string>$LOG</string>
</dict>
</plist>
EOF
  plutil -lint -s "$tmp" || { rm -f "$tmp"; die "plist 형식 오류"; }
  install -m 0644 -o root -g wheel "$tmp" "$PLIST"
  rm -f "$tmp"
  # 로그 순환: 10MB가 넘으면 압축해 5개까지만 둔다(남는 디스크를 아끼려고).
  printf '# sumunjang-server 로그 순환(deploy/macos/install.sh)\n%s\t\t644  5\t10240\t*\tJ\n' "$LOG" >"$NEWSYSLOG"
}

start_service() {
  loaded && launchctl bootout "system/$LABEL" 2>/dev/null || true
  local i
  for i in 1 2 3 4 5; do loaded || break; sleep 1; done
  launchctl bootstrap system "$PLIST"
  launchctl enable "system/$LABEL"
  for i in $(seq 1 15); do
    sleep 1
    if launchctl print "system/$LABEL" 2>/dev/null | grep -q 'state = running'; then
      echo "$LABEL 실행 중($("$BIN" --version)). 로그: $LOG"
      return 0
    fi
  done
  tail -n 30 "$LOG" >&2 2>/dev/null || true
  die "$LABEL가 시작하지 않았습니다(로그: $LOG)"
}

install_all() {
  need_root
  parse_args "$@"
  fetch_binary
  local fresh=1; [ -f "$BIN" ] && fresh=0
  put_binary
  install -m 0755 -o root -g wheel "$0" "$ROOT/install.sh" 2>/dev/null || true
  install -d -m 0700 -o root -g wheel "$DATA" "$ETC"
  install -d -m 0755 -o root -g wheel "$LOGS"
  [ -f "$CONF" ] || write_config
  "$BIN" --config "$CONF" --check-config || die "설정 검사 실패: $CONF 를 고친 뒤 다시 실행하세요"
  write_plist
  loaded || init_admin
  if [ "$START" = 0 ]; then
    echo "설치했습니다. 시작: sudo launchctl bootstrap system $PLIST"
    return 0
  fi
  start_service
  [ "$fresh" = 1 ] && echo "설치 끝. 콘솔: $(public_url)/  (제거: sudo $ROOT/install.sh uninstall)"
  return 0
}

public_url() { sed -n 's/.*"public_url": *"\([^"]*\)".*/\1/p' "$CONF" | head -1; }

update_all() {
  need_root
  parse_args "$@"
  [ -f "$BIN" ] && [ -f "$CONF" ] || die "설치돼 있지 않습니다. install을 쓰세요"
  fetch_binary
  "$SRC" --config "$CONF" --check-config || die "새 바이너리가 지금 설정을 받아들이지 않습니다. 바꾸지 않았습니다"
  put_binary
  start_service
}

uninstall_all() {
  need_root
  parse_args "$@"
  launchctl bootout "system/$LABEL" 2>/dev/null || true
  rm -f "$PLIST" "$NEWSYSLOG"
  rm -rf "$ROOT/bin" "$ROOT/install.sh"
  if [ "$PURGE" = 1 ]; then
    rm -rf "$ROOT" "$LOGS"
    echo "데몬, 바이너리, 데이터, 설정, 로그를 모두 지웠습니다."
  else
    echo "데몬과 바이너리를 지웠습니다. 데이터($DATA), 설정($ETC), 로그($LOGS)는 남겼습니다(모두 지우기: --purge)."
  fi
}

case "$ACTION" in
  install) install_all "$@";;
  update) update_all "$@";;
  uninstall) uninstall_all "$@";;
  status) launchctl print "system/$LABEL" 2>/dev/null | grep -E 'state =|pid =|last exit' || echo "$LABEL 없음";;
  -h|--help) sed -n '2,26p' "$0" | sed 's/^# \{0,1\}//';;
  *) echo "사용법: install.sh install|update|uninstall|status (도움말: --help)" >&2; exit 2;;
esac
