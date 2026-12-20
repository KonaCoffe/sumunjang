#!/bin/sh
# sumunjang-server 컨테이너 시작. 설정을 환경 변수로 만들고, 관리자가 없으면 환경 변수의 아이디·비밀번호로 만든 뒤 서버를 띄운다.
# 절차·변수 표: docs/server-install.md 8장.
#
# 설정 파일을 직접 쓰려면 $SUMUNJANG_CONFIG(기본 /etc/sumunjang/mesh-server.json)에 마운트한다. 그때 설정 변수는 무시한다.
# 마운트하지 않으면 시작할 때마다 아래 변수로 새로 만든다(변수를 바꾸고 다시 시작하면 반영된다).
#   SUMUNJANG_DOMAIN        게이트웨이 도메인(필수)
#   SUMUNJANG_CERT          acme(기본) | self-signed | none
#   SUMUNJANG_EMAIL         ACME 연락 이메일(acme일 때 필수)
#   SUMUNJANG_ACME_STAGING  1이면 Let's Encrypt 스테이징
#   SUMUNJANG_HTTPS_BIND    self-signed 공개 리스너(기본 0.0.0.0:443)
#   SUMUNJANG_LISTEN        평문 리스너(기본: none이면 0.0.0.0:4000, 아니면 127.0.0.1:4000)
#   SUMUNJANG_STUN          STUN(UDP) 리스너(기본 0.0.0.0:3478, none이면 끔)
# 첫 관리자(관리자가 아직 없을 때만, 있으면 무시):
#   SUMUNJANG_ADMIN_USER           아이디(기본 admin)
#   SUMUNJANG_ADMIN_PASSWORD       비밀번호
#   SUMUNJANG_ADMIN_PASSWORD_FILE  비밀번호 파일(Docker/Compose secrets. SUMUNJANG_ADMIN_PASSWORD보다 우선)
set -eu

BIN="${SUMUNJANG_BIN:-/usr/local/bin/sumunjang-server}"
CONF="${SUMUNJANG_CONFIG:-/etc/sumunjang/mesh-server.json}"
DATA="${SUMUNJANG_DATA_DIR:-/var/lib/sumunjang}"

die() { echo "sumunjang-entrypoint: $*" >&2; exit 1; }

# 인자가 있으면(예: --version, sh) 그대로 실행한다.
if [ $# -gt 0 ] && [ "${1#-}" = "$1" ]; then exec "$@"; fi

mkdir -p "$DATA"
if [ ! -f "$CONF" ]; then
  DOMAIN="${SUMUNJANG_DOMAIN:-}"
  CERT="${SUMUNJANG_CERT:-acme}"
  [ -n "$DOMAIN" ] || die "SUMUNJANG_DOMAIN을 주세요(또는 설정 파일을 $CONF 에 마운트)"
  case "$DOMAIN" in *[!A-Za-z0-9.-]*) die "SUMUNJANG_DOMAIN 형식이 올바르지 않습니다: $DOMAIN";; esac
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
    \"tailnet_bind\": \"100.100.0.1:443\",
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
  "public_url": "https://$DOMAIN",
  "data_dir": "$DATA",$STUN_LINE
  "control": {
    "ipv4_pool": "100.100.0.0/16",
    "ipv6_prefix": "fd7a:115c:a1e1::/48",
    "reserved_ipv4": ["100.100.0.1"]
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
