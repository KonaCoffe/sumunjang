#!/bin/bash
# mesh-agent를 앱 번들 안(Contents/Resources/agent)에 넣는다. 앱은 서비스에 닿지 못하면
# 이 파일들로 관리자 비밀번호를 받아 데몬을 설치·시작하고, 서비스 화면에서 중지·재시작·자동 시작·제거를 한다
# (apps/sumunjang-app/src/agent_setup.rs).
#
#   installer/macos/embed-agent.sh <Sumunjang.app> <mesh-agent 실행 파일> [sumunjang-tailscale 실행 파일]
#
# 넣은 뒤 번들을 임시(ad-hoc) 서명으로 다시 봉인한다. 배포 서명은 build-pkg.sh가 이 뒤에 덮어쓴다.
set -euo pipefail
export COPYFILE_DISABLE=1

HERE="$(cd "$(dirname "$0")" && pwd)"
APP="${1:?앱 번들 경로가 필요합니다}"
AGENT_BIN="${2:?mesh-agent 실행 파일 경로가 필요합니다}"
TS_BIN="${3:-}"
[ -d "$APP/Contents" ] || { echo "앱 번들이 아닙니다: $APP" >&2; exit 1; }
[ -x "$AGENT_BIN" ] || { echo "mesh-agent 실행 파일이 없습니다: $AGENT_BIN" >&2; exit 1; }

DST="$APP/Contents/Resources/agent"
rm -rf "$DST"
install -d -m 0755 "$DST"
install -m 0755 "$AGENT_BIN" "$DST/mesh-agent"
if [ -n "$TS_BIN" ]; then
    [ -x "$TS_BIN" ] || { echo "sumunjang-tailscale 실행 파일이 없습니다: $TS_BIN" >&2; exit 1; }
    install -m 0755 "$TS_BIN" "$DST/sumunjang-tailscale"
fi
install -m 0644 "$HERE/com.konnacoffe.sumunjang.agent.plist" "$DST/com.konnacoffe.sumunjang.agent.plist"
install -m 0755 "$HERE/app-install-agent.sh" "$DST/install.sh"
install -m 0755 "$HERE/app-service.sh" "$DST/service.sh"
install -m 0755 "$HERE/uninstall.sh" "$DST/uninstall.sh"
xattr -cr "$DST" 2>/dev/null || true

codesign --force --sign - --identifier com.konnacoffe.sumunjang.agent "$DST/mesh-agent"
[ -f "$DST/sumunjang-tailscale" ] && codesign --force --sign - --identifier com.konnacoffe.sumunjang.mesh.tailscale "$DST/sumunjang-tailscale"
codesign --force --sign - "$APP"
echo "앱 번들에 mesh-agent를 넣었습니다: $DST"
