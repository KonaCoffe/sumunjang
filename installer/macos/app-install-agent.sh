#!/bin/bash
# sumunjang-app이 관리자 비밀번호를 받은 뒤 root로 부르는 agent 설치·시작 스크립트.
# 앱 번들 안 Contents/Resources/agent/install.sh로 들어간다(embed-agent.sh). .pkg의 postinstall과 같은 일을 한다.
#
# 인자: $1 번들 안 agent 폴더(mesh-agent, com.konnacoffe.sumunjang.agent.plist, 있으면 sumunjang-tailscale이 있는 곳)
#       $2 서버 주소(선택). http·https만 받고, 설정 파일이 없을 때만 쓴다(관리자가 둔 설정은 덮지 않는다).
#
# 실행 파일은 root 소유 위치(/Library/Sumunjang)로 복사해서 돌린다. 앱 번들은 사용자가 고칠 수 있는 곳이라 거기서 직접 돌리지 않는다.
set -euo pipefail

die() { echo "mesh-agent 설치 실패: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "root로 실행해야 합니다"
SRC="${1:-}"
URL="${2:-}"
LABEL=com.konnacoffe.sumunjang.agent
PLIST="/Library/LaunchDaemons/$LABEL.plist"
CONF_DIR="/Library/Application Support/Sumunjang"

[ -n "$SRC" ] && [ -x "$SRC/mesh-agent" ] || die "번들 안에 mesh-agent가 없습니다: $SRC"
[ -f "$SRC/$LABEL.plist" ] || die "번들 안에 $LABEL.plist가 없습니다"
plutil -lint "$SRC/$LABEL.plist" >/dev/null || die "$LABEL.plist 형식 오류"
if [ -n "$URL" ]; then
    [[ "$URL" =~ ^https?://[A-Za-z0-9.:-]+(/[A-Za-z0-9._~/-]*)?$ ]] || die "서버 주소는 http:// 또는 https:// 주소여야 합니다"
fi

install -d -m 0755 -o root -g wheel /Library/Sumunjang /Library/Logs/Sumunjang "$CONF_DIR"

# 이미 올라가 있으면 내리고 새 실행 파일로 바꾼다.
launchctl bootout "system/$LABEL" 2>/dev/null || true
install -m 0755 -o root -g wheel "$SRC/mesh-agent" /Library/Sumunjang/mesh-agent.new
mv -f /Library/Sumunjang/mesh-agent.new /Library/Sumunjang/mesh-agent
# Tailscale 보조 프로그램(agent가 띄운다). 같은 관리자 권한으로 함께 넣는다.
if [ -x "$SRC/sumunjang-tailscale" ]; then
    install -m 0755 -o root -g wheel "$SRC/sumunjang-tailscale" /Library/Sumunjang/sumunjang-tailscale.new
    mv -f /Library/Sumunjang/sumunjang-tailscale.new /Library/Sumunjang/sumunjang-tailscale
fi
if [ -f "$SRC/uninstall.sh" ]; then
    install -m 0755 -o root -g wheel "$SRC/uninstall.sh" /Library/Sumunjang/uninstall.sh
fi
install -m 0644 -o root -g wheel "$SRC/$LABEL.plist" "$PLIST"

if [ -n "$URL" ] && [ ! -f "$CONF_DIR/agent.json" ]; then
    printf '{"server_url":"%s"}\n' "$URL" > "$CONF_DIR/agent.json"
    chown root:wheel "$CONF_DIR/agent.json"
    chmod 0644 "$CONF_DIR/agent.json"
fi

launchctl enable "system/$LABEL" 2>/dev/null || true
# bootout은 비동기다. 내려가기 전에 bootstrap하면 실패하므로 잠깐 기다리며 다시 시도한다.
started=0
for _ in $(seq 1 20); do
    if launchctl bootstrap system "$PLIST" 2>/dev/null; then started=1; break; fi
    if launchctl print "system/$LABEL" >/dev/null 2>&1 && launchctl kickstart -k "system/$LABEL" 2>/dev/null; then started=1; break; fi
    sleep 0.5
done
[ "$started" = 1 ] || die "데몬을 시작하지 못했습니다"
echo "mesh-agent 데몬을 설치하고 시작했습니다"
