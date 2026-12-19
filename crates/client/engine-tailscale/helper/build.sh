#!/bin/bash
# sumunjang-tailscale(Tailscale 보조 프로그램)을 만든다. mesh-agent 옆에 설치된다.
#
#   crates/client/engine-tailscale/helper/build.sh <출력 경로> [GOOS] [GOARCH]
#
# GOOS=darwin이고 GOARCH를 비우면 arm64·amd64 유니버설 바이너리를 만든다. Go 툴체인이 필요하다(go.mod의 go 판 이상).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:?출력 경로가 필요합니다}"
GOOS_="${2:-$(go env GOOS)}"
GOARCH_="${3:-}"
command -v go >/dev/null || { echo "Go 툴체인이 없습니다(https://go.dev/dl)" >&2; exit 1; }
build() { (cd "$HERE" && CGO_ENABLED=0 GOOS="$1" GOARCH="$2" go build -trimpath -ldflags="-s -w" -o "$3" .); }
mkdir -p "$(dirname "$OUT")"
if [ "$GOOS_" = darwin ] && [ -z "$GOARCH_" ]; then
    T="$(mktemp -d)"
    trap 'rm -rf "$T"' EXIT
    build darwin arm64 "$T/arm64"
    build darwin amd64 "$T/amd64"
    lipo -create -output "$OUT" "$T/arm64" "$T/amd64"
else
    build "$GOOS_" "${GOARCH_:-$(go env GOARCH)}" "$OUT"
fi
echo "sumunjang-tailscale: $OUT"
