#!/bin/bash
# sumunjang-app이 관리자 비밀번호를 받은 뒤 root로 부르는 agent 서비스 제어 스크립트.
# 앱 번들 안 Contents/Resources/agent/service.sh로 들어간다(embed-agent.sh).
#
# 인자: $1 동작
#   start      서비스를 올린다(내려가 있으면 bootstrap, 올라가 있으면 kickstart)
#   stop       서비스를 내린다(bootout). 다음 부팅 때는 자동 시작 설정을 따른다
#   restart    서비스를 다시 시작한다(kickstart -k)
#   enable     부팅할 때 자동으로 시작한다(launchctl enable)
#   disable    부팅할 때 시작하지 않는다(launchctl disable). 지금 도는 서비스는 그대로 둔다
#   uninstall  서비스를 내리고 데몬 정의와 실행 파일을 지운다. 설정·로그·키체인 항목과 앱은 남긴다
#   configure <서버 주소> <업데이트 채널>
#              agent 설정 파일(agent.json)의 서버 주소·채널을 바꾸고, 서비스가 올라가 있으면 다시 시작한다.
#              첫 실행 화면이 부른다. 값 검사는 mesh-agent configure가 한 번 더 한다
set -euo pipefail

die() { echo "mesh-agent 서비스 제어 실패: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "root로 실행해야 합니다"
LABEL=com.konnacoffe.sumunjang.agent
PLIST="/Library/LaunchDaemons/$LABEL.plist"

loaded() { launchctl print "system/$LABEL" >/dev/null 2>&1; }
need_plist() { [ -f "$PLIST" ] || die "서비스가 설치돼 있지 않습니다"; }

wait_gone() {
    for _ in $(seq 1 30); do
        pgrep -f '^/Library/Sumunjang/mesh-agent' >/dev/null 2>&1 || return 0
        sleep 0.5
    done
}

case "${1:-}" in
    start)
        need_plist
        if loaded; then
            launchctl kickstart "system/$LABEL" || die "서비스를 시작하지 못했습니다"
        else
            launchctl bootstrap system "$PLIST" || die "서비스를 시작하지 못했습니다"
        fi
        ;;
    stop)
        loaded && launchctl bootout "system/$LABEL" 2>/dev/null || true
        wait_gone
        ;;
    restart)
        need_plist
        if loaded; then
            launchctl kickstart -k "system/$LABEL" || die "서비스를 다시 시작하지 못했습니다"
        else
            launchctl bootstrap system "$PLIST" || die "서비스를 시작하지 못했습니다"
        fi
        ;;
    enable)
        launchctl enable "system/$LABEL"
        ;;
    disable)
        launchctl disable "system/$LABEL"
        ;;
    uninstall)
        loaded && launchctl bootout "system/$LABEL" 2>/dev/null || true
        wait_gone
        rm -f "$PLIST" /Library/Sumunjang/mesh-agent /var/run/sumunjang.sock
        # 데몬이 정리하지 못하고 끝났을 때 남는 네트워크 설정을 지운다(docs/client-agent.md 6.1).
        for f in /etc/resolver/*; do
            [ -f "$f" ] && [ "$(head -n 1 "$f")" = "# sumunjang" ] && rm -f "$f"
        done
        pfctl -a com.apple/250.Sumunjang -F all >/dev/null 2>&1 || true
        ;;
    configure)
        URL="${2:-}"
        CHANNEL="${3:-stable}"
        [[ "$URL" =~ ^https?://[A-Za-z0-9.:-]+(/[A-Za-z0-9._~/-]*)?$ ]] || die "서버 주소는 http:// 또는 https:// 주소여야 합니다"
        [[ "$CHANNEL" =~ ^[a-z0-9-]{1,32}$ ]] || die "업데이트 채널 이름이 올바르지 않습니다"
        # 설치된 실행 파일을 먼저 쓰고, 아직 설치하지 않았으면 이 스크립트 옆(앱 번들)의 것을 쓴다.
        AGENT=/Library/Sumunjang/mesh-agent
        [ -x "$AGENT" ] || AGENT="$(cd "$(dirname "$0")" && pwd)/mesh-agent"
        [ -x "$AGENT" ] || die "mesh-agent를 찾지 못했습니다"
        install -d -m 0755 -o root -g wheel "/Library/Application Support/Sumunjang"
        "$AGENT" configure --server-url "$URL" --update-channel "$CHANNEL" || die "설정 파일을 쓰지 못했습니다"
        if loaded; then
            launchctl kickstart -k "system/$LABEL" || die "서비스를 다시 시작하지 못했습니다"
        fi
        ;;
    *)
        die "알 수 없는 동작: ${1:-}"
        ;;
esac
echo "ok"
