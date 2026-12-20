#!/bin/sh
# sumunjang-server 컨테이너 시작. 설정을 환경 변수로 만들고, 관리자가 없으면 환경 변수의 아이디·비밀번호로 만든 뒤 서버를 띄운다.
# 절차·변수 표: docs/server-install.md 8장.
#
# 설정 파일을 직접 쓰려면 $SUMUNJANG_CONFIG(기본 /etc/sumunjang/mesh-server.json)에 마운트한다. 그때 설정 변수는 무시한다.
# 마운트하지 않으면 시작할 때마다 아래 변수로 새로 만든다(변수를 바꾸고 다시 시작하면 반영된다).
#   SUMUNJANG_DOMAIN        게이트웨이 도메인(필수. SUMUNJANG_PUBLIC_URL을 주면 그 호스트를 쓴다)
#   SUMUNJANG_PUBLIC_URL    사용자·클라이언트가 접속할 주소(기본 https://<도메인>). IP·http로 둘 때 준다.
#                           예: SUMUNJANG_CERT=none SUMUNJANG_PUBLIC_URL=http://192.168.0.10:4000
#                           http는 토큰·기기 키가 평문으로 오가므로 신뢰하는 사내망에서만 쓴다
#   SUMUNJANG_CERT          acme(기본) | self-signed | none
#   SUMUNJANG_EMAIL         ACME 연락 이메일(acme일 때 필수)
#   SUMUNJANG_ACME_STAGING  1이면 Let's Encrypt 스테이징
#   SUMUNJANG_HTTPS_BIND    self-signed 공개 리스너(기본 0.0.0.0:443)
#   SUMUNJANG_LISTEN        평문 리스너(기본: none이면 0.0.0.0:4000, 아니면 127.0.0.1:4000)
#   SUMUNJANG_STUN          STUN(UDP) 리스너(기본 0.0.0.0:3478, none이면 끔)
#   SUMUNJANG_MESH_POOL     기기에 줄 메시 IPv4 대역(CIDR) 또는 random(기본). random은 Tailscale 특수 대역을 피한
#                           100.65~100.127 중 /16 하나를 처음 한 번 고르고 데이터 볼륨(mesh-pool)에 적어 다시 쓴다.
# 첫 관리자(관리자가 아직 없을 때만, 있으면 무시):
#   SUMUNJANG_ADMIN_USER           아이디(기본 admin)
#   SUMUNJANG_ADMIN_PASSWORD       비밀번호
#   SUMUNJANG_ADMIN_PASSWORD_FILE  비밀번호 파일(Docker/Compose secrets. SUMUNJANG_ADMIN_PASSWORD보다 우선)
set -eu

BIN="${SUMUNJANG_BIN:-/usr/local/bin/sumunjang-server}"
CONF="${SUMUNJANG_CONFIG:-/etc/sumunjang/mesh-server.json}"
DATA="${SUMUNJANG_DATA_DIR:-/var/lib/sumunjang}"

die() { echo "sumunjang-entrypoint: $*" >&2; exit 1; }

# 100.65~100.127 중 /16 하나. 100.100(MagicDNS 100.100.100.0/24), 100.115(ChromeOS 100.115.92.0/23)는 뺀다.
random_pool() {
  while :; do
    o=$(( 65 + $(od -An -N2 -tu2 /dev/urandom | tr -d ' ') % 63 ))
    [ "$o" != 100 ] && [ "$o" != 115 ] && break
  done
  echo "100.$o.0.0/16"
}
ip4() { echo "$(( ($1 >> 24) & 255 )).$(( ($1 >> 16) & 255 )).$(( ($1 >> 8) & 255 )).$(( $1 & 255 ))"; }
# CIDR을 검사해 POOL과 POOL_HOST(첫 주소, 서버 자신의 메시 주소)를 정한다.
parse_pool() {
  c="$1"
  echo "$c" | grep -Eq '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}/[0-9]{1,2}$' \
    || die "SUMUNJANG_MESH_POOL 형식이 올바르지 않습니다: $c (예: 100.87.0.0/16 또는 random)"
  n="${c#*/}"
  old_ifs="$IFS"; IFS=.; set -- ${c%/*}; IFS="$old_ifs"
  for v in "$@"; do [ "$v" -le 255 ] || die "SUMUNJANG_MESH_POOL 주소가 올바르지 않습니다: $c"; done
  [ "$n" -ge 10 ] && [ "$n" -le 24 ] || die "SUMUNJANG_MESH_POOL 길이는 /10 ~ /24로 주세요: $c"
  ip=$(( ($1 << 24) | ($2 << 16) | ($3 << 8) | $4 ))
  mask=$(( (0xFFFFFFFF << (32 - n)) & 0xFFFFFFFF ))
  net=$(( ip & mask )); end=$(( net | (~mask & 0xFFFFFFFF) ))
  [ "$net" -eq "$ip" ] || die "SUMUNJANG_MESH_POOL은 네트워크 주소로 주세요: $c (예: $(ip4 $net)/$n)"
  if { [ "$net" -le $(( 0x64646400 + 255 )) ] && [ "$end" -ge $(( 0x64646400 )) ]; } \
    || { [ "$net" -le $(( 0x64735C00 + 511 )) ] && [ "$end" -ge $(( 0x64735C00 )) ]; }; then
    echo "sumunjang-entrypoint: 경고: $c 는 Tailscale 특수 대역(100.100.100.0/24, 100.115.92.0/23)과 겹칩니다" >&2
  fi
  POOL="$(ip4 $net)/$n"; POOL_HOST="$(ip4 $(( net + 1 )))"
}

# 인자가 있으면(예: --version, sh) 그대로 실행한다.
if [ $# -gt 0 ] && [ "${1#-}" = "$1" ]; then exec "$@"; fi

mkdir -p "$DATA"
if [ ! -f "$CONF" ]; then
  DOMAIN="${SUMUNJANG_DOMAIN:-}"
  CERT="${SUMUNJANG_CERT:-acme}"
  PUBLIC_URL="${SUMUNJANG_PUBLIC_URL:-}"
  PUBLIC_URL="${PUBLIC_URL%/}"
  if [ -n "$PUBLIC_URL" ]; then
    PU_HOST="$(printf '%s' "$PUBLIC_URL" | sed -n 's#^https\{0,1\}://\([A-Za-z0-9.-][A-Za-z0-9.-]*\)\(:[0-9][0-9]*\)\{0,1\}$#\1#p')"
    [ -n "$PU_HOST" ] || die "SUMUNJANG_PUBLIC_URL은 http(s)://호스트[:포트] 형식이어야 합니다: $PUBLIC_URL"
    [ -n "$DOMAIN" ] || DOMAIN="$PU_HOST"
  fi
  [ -n "$DOMAIN" ] || die "SUMUNJANG_DOMAIN을 주세요(또는 설정 파일을 $CONF 에 마운트)"
  case "$DOMAIN" in *[!A-Za-z0-9.-]*) die "SUMUNJANG_DOMAIN 형식이 올바르지 않습니다: $DOMAIN";; esac
  # 메시 대역: 값을 주면 그것을, random(기본)이면 처음 고른 값을 볼륨에 적어 두고 계속 쓴다(기기 주소가 바뀌지 않게).
  MESH_POOL="${SUMUNJANG_MESH_POOL:-random}"
  if [ "$MESH_POOL" = random ]; then
    if [ -s "$DATA/mesh-pool" ]; then MESH_POOL="$(head -n 1 "$DATA/mesh-pool")"; else MESH_POOL="$(random_pool)"; fi
  fi
  parse_pool "$MESH_POOL"
  echo "$POOL" >"$DATA/mesh-pool"
  case "$CERT" in
    none) LISTEN="${SUMUNJANG_LISTEN:-0.0.0.0:4000}"; EDGE="";;
    acme)
      LISTEN="${SUMUNJANG_LISTEN:-127.0.0.1:4000}"
      EMAIL="${SUMUNJANG_EMAIL:-}"
      case "$EMAIL" in ?*@?*) ;; *) die "SUMUNJANG_EMAIL을 주세요(인증서 만료 안내를 받을 주소)";; esac
      case "$EMAIL" in *[\"\\[:space:]]*) die "SUMUNJANG_EMAIL 형식이 올바르지 않습니다";; esac
      DIR=lets_encrypt; [ "${SUMUNJANG_ACME_STAGING:-0}" = 1 ] && DIR=lets_encrypt_staging
      EDGE=",
  \"edge\": {
    \"public_bind\": \"0.0.0.0:443\",
    \"tailnet_bind\": \"$POOL_HOST:443\",
    \"http_redirect_bind\": \"0.0.0.0:80\",
    \"cert\": { \"mode\": \"acme\", \"acme\": { \"domains\": [\"$DOMAIN\"], \"contact\": [\"mailto:$EMAIL\"], \"directory\": \"$DIR\", \"accept_tos\": true } },
    \"hsts\": { \"enabled\": false }
  }";;
    self-signed)
      LISTEN="${SUMUNJANG_LISTEN:-127.0.0.1:4000}"
      EDGE=",
  \"edge\": {
    \"public_bind\": \"${SUMUNJANG_HTTPS_BIND:-0.0.0.0:443}\",
    \"cert\": { \"mode\": \"self_signed\", \"self_signed\": { \"names\": [\"$DOMAIN\", \"localhost\", \"127.0.0.1\"] } },
    \"hsts\": { \"enabled\": false }
  }";;
    *) die "SUMUNJANG_CERT는 acme, self-signed, none 중 하나입니다";;
  esac
  STUN="${SUMUNJANG_STUN:-0.0.0.0:3478}"
  STUN_LINE=""; [ "$STUN" != none ] && STUN_LINE="
  \"stun_listen\": \"$STUN\","
  # 데이터 볼륨 안에 둔다(컨테이너 파일 시스템이 읽기 전용이어도 된다). 시작할 때마다 새로 쓴다.
  CONF="$DATA/mesh-server.generated.json"
  umask 077
  cat >"$CONF" <<EOF
{
  "listen": "$LISTEN",
  "public_url": "${PUBLIC_URL:-https://$DOMAIN}",
  "data_dir": "$DATA",$STUN_LINE
  "control": {
    "ipv4_pool": "$POOL",
    "ipv6_prefix": "fd7a:115c:a1e1::/48",
    "reserved_ipv4": ["$POOL_HOST"]
  }$EDGE
}
EOF
fi

"$BIN" --config "$CONF" --check-config >/dev/null || die "설정 검사 실패: $CONF"

# 첫 관리자. 비밀번호는 표준 입력으로만 넘기고, 서버 프로세스 환경에는 남기지 않는다.
PW=""
if [ -n "${SUMUNJANG_ADMIN_PASSWORD_FILE:-}" ]; then
  [ -r "$SUMUNJANG_ADMIN_PASSWORD_FILE" ] || die "SUMUNJANG_ADMIN_PASSWORD_FILE을 읽을 수 없습니다: $SUMUNJANG_ADMIN_PASSWORD_FILE"
  PW="$(head -n 1 "$SUMUNJANG_ADMIN_PASSWORD_FILE")"
elif [ -n "${SUMUNJANG_ADMIN_PASSWORD:-}" ]; then
  PW="$SUMUNJANG_ADMIN_PASSWORD"
fi
if ! "$BIN" --config "$CONF" --has-admin >/dev/null; then
  if [ -n "$PW" ]; then
    printf '%s\n' "$PW" | "$BIN" --config "$CONF" --init-admin "${SUMUNJANG_ADMIN_USER:-admin}" || die "관리자를 만들지 못했습니다(비밀번호 정책: 10자 이상, 영문 대/소문자·숫자·특수문자 중 2가지 이상)"
  else
    echo "sumunjang-entrypoint: SUMUNJANG_ADMIN_PASSWORD가 없어 서버가 무작위 초기 비밀번호를 로그에 한 번 찍습니다(docker logs)" >&2
  fi
fi
PW=""
unset SUMUNJANG_ADMIN_PASSWORD SUMUNJANG_ADMIN_PASSWORD_FILE

exec "$BIN" --config "$CONF" "$@"
