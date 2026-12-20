#!/bin/bash
# Sumunjang 제거. 설치 위치: /Library/Sumunjang/uninstall.sh
#
#   sudo /Library/Sumunjang/uninstall.sh           앱·데몬 제거(설정·로그·키체인 항목은 남김)
#   sudo /Library/Sumunjang/uninstall.sh --purge   설정, 상태, 로그, System 키체인의 기기 키까지 지움
#
# 사용자별 앱 데이터(~/Library/Application Support/com.konnacoffe.sumunjang 등)는 각 사용자가 지운다.
set -u

LABEL=com.konnacoffe.sumunjang.agent
APP=/Applications/Sumunjang.app
OLD_APP=/Applications/sumunjang-app.app   # 0.2.x까지의 번들 이름

if [ "$(id -u)" != 0 ]; then
    echo "관리자 권한이 필요합니다: sudo $0 $*" >&2
    exit 1
fi
PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1

echo "데몬을 내립니다"
launchctl bootout "system/$LABEL" 2>/dev/null || true
for _ in $(seq 1 30); do
    pgrep -f '^/Library/Sumunjang/mesh-agent' >/dev/null 2>&1 || break
    sleep 0.5
done
rm -f "/Library/LaunchDaemons/$LABEL.plist" /var/run/sumunjang.sock
# 0.1.0 이전 식별자(dev.sumunjang.agent)로 남은 데몬
launchctl bootout system/dev.sumunjang.agent 2>/dev/null || true
rm -f /Library/LaunchDaemons/dev.sumunjang.agent.plist

# 데몬이 정리하지 못하고 끝났을 때 남는 네트워크 설정을 지운다(docs/client-agent.md 6.1).
for f in /etc/resolver/*; do
    [ -f "$f" ] && [ "$(head -n 1 "$f")" = "# sumunjang" ] && rm -f "$f"
done
pfctl -a com.apple/250.Sumunjang -F all >/dev/null 2>&1 || true

echo "앱을 지웁니다"
pkill -x sumunjang-app 2>/dev/null || true
rm -rf "$APP" "$OLD_APP"

if [ "$PURGE" = 1 ]; then
    echo "설정·상태·로그·키체인 항목을 지웁니다"
    rm -rf "/Library/Application Support/Sumunjang" /Library/Logs/Sumunjang
    while security delete-generic-password -s "$LABEL" /Library/Keychains/System.keychain >/dev/null 2>&1; do :; done
fi

pkgutil --forget com.konnacoffe.sumunjang.agent >/dev/null 2>&1 || true
pkgutil --forget com.konnacoffe.sumunjang >/dev/null 2>&1 || true
# 이 스크립트도 여기 있다. bash는 이미 연 파일을 끝까지 읽는다.
rm -rf /Library/Sumunjang
echo "제거했습니다"
