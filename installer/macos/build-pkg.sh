#!/bin/bash
# macOS 설치 파일(.pkg)을 만든다. 서명 환경 변수가 없으면 서명·공증을 건너뛰고 서명 없는 .pkg를 만든다.
#
#   installer/macos/build-pkg.sh
#
# 결과: target/installer/macos/sumunjang-<버전>-macos-<arch>[-unsigned].pkg
#   - 구성 요소 com.konnacoffe.sumunjang.agent: /Library/Sumunjang/mesh-agent, /Library/Sumunjang/sumunjang-tailscale, /Library/Sumunjang/uninstall.sh,
#     /Library/LaunchDaemons/com.konnacoffe.sumunjang.agent.plist (preinstall/postinstall이 데몬을 내리고 올린다)
#   - 구성 요소 com.konnacoffe.sumunjang:   /Applications/Sumunjang.app (번들 안 Contents/Resources/agent에도 agent가 들어간다:
#     앱이 서비스에 닿지 못하면 관리자 승인 창을 띄워 그것으로 설치·시작한다, embed-agent.sh)
#
# 빌드 선택(모두 생략 가능)
#   SUMUNJANG_PROFILE=release|debug     기본 release
#   SUMUNJANG_VERSION=x.y.z             기본은 Cargo.toml [workspace.package] version
#   SUMUNJANG_MAC_UNIVERSAL=1           arm64 + x86_64 유니버설(두 rustup 타깃 필요, 이 저장소에서 아직 확인 안 함)
#   SUMUNJANG_APP_BUNDLE=<경로.app>     이미 만든 앱 번들을 쓴다(Tauri 빌드를 건너뜀)
#   SUMUNJANG_AGENT_BIN=<경로>          이미 만든 mesh-agent를 쓴다(cargo 빌드를 건너뜀)
#   SUMUNJANG_TS_BIN=<경로>             이미 만든 sumunjang-tailscale을 쓴다(Go 빌드를 건너뜀. 없으면 Go 툴체인으로 유니버설 빌드)
#   SUMUNJANG_SERVER_URL=https://...    게이트웨이 주소: 앱 빌드에 넣고(SUMUNJANG_PRESET_SERVER) 처음 설치할 때 agent.json의 server_url도 채운다
#   SUMUNJANG_OUT_DIR=<경로>            결과 위치
#
# 서명·공증(인증서가 생기면, docs/installer.md 2장). 값은 키체인의 이름일 뿐이고 비밀은 키체인에 있다.
#   SUMUNJANG_MAC_APP_IDENTITY="Developer ID Application: <회사> (<팀ID>)"        codesign(앱, 데몬)
#   SUMUNJANG_MAC_INSTALLER_IDENTITY="Developer ID Installer: <회사> (<팀ID>)"    productsign(.pkg)
#   SUMUNJANG_MAC_KEYCHAIN=<키체인 경로>          기본 키체인이 아닐 때(CI 임시 키체인)
#   SUMUNJANG_MAC_ENTITLEMENTS=<plist 경로>       앱에 줄 entitlements(선택)
#   SUMUNJANG_NOTARY_PROFILE=<프로필 이름>        `xcrun notarytool store-credentials`로 키체인에 저장한 공증 자격 증명
#
# 업데이트 정보(설계 4.7, 선택): 서명 키와 내려받을 주소가 있으면 <pkg>.update.json을 만든다.
#   SUMUNJANG_UPDATE_SIGNING_KEY_FILE 또는 SUMUNJANG_UPDATE_SIGNING_KEY, SUMUNJANG_UPDATE_URL_BASE, SUMUNJANG_UPDATE_CHANNEL(기본 stable)
set -euo pipefail
# 복사 도구가 확장 속성을 AppleDouble(._*)로 따로 만들지 않게 한다. 지울 수 없는 속성(com.apple.provenance)은
# pkgbuild가 BOM에 ._* 항목으로 기록하지만, 설치할 때 확장 속성으로 합쳐지고 파일로 생기지 않는다.
export COPYFILE_DISABLE=1

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
PROFILE="${SUMUNJANG_PROFILE:-release}"
OUT="${SUMUNJANG_OUT_DIR:-$ROOT/target/installer/macos}"
VERSION="${SUMUNJANG_VERSION:-$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' "$ROOT/Cargo.toml")}"
KEYCHAIN_ARGS=()
[ -n "${SUMUNJANG_MAC_KEYCHAIN:-}" ] && KEYCHAIN_ARGS=(--keychain "$SUMUNJANG_MAC_KEYCHAIN")

log() { printf '==> %s\n' "$*"; }
die() { printf '오류: %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = Darwin ] || die "macOS에서만 만들 수 있습니다"
[[ "$VERSION" =~ ^[0-9]+(\.[0-9]+)*$ ]] || die "버전 형식이 올바르지 않습니다: $VERSION"
case "$PROFILE" in release|debug) ;; *) die "SUMUNJANG_PROFILE은 release 또는 debug";; esac

CARGO_PROFILE_ARGS=()
TAURI_PROFILE_ARGS=()
if [ "$PROFILE" = release ]; then CARGO_PROFILE_ARGS=(--release); else TAURI_PROFILE_ARGS=(--debug); fi

if [ "${SUMUNJANG_MAC_UNIVERSAL:-0}" = 1 ]; then
    ARCH=universal
    HOST_ARCHS=arm64,x86_64
else
    ARCH="$(uname -m)"
    HOST_ARCHS="$ARCH"
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/sumunjang-pkg.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

# 1. mesh-agent ------------------------------------------------------------
if [ -n "${SUMUNJANG_AGENT_BIN:-}" ]; then
    AGENT_BIN="$SUMUNJANG_AGENT_BIN"
elif [ "$ARCH" = universal ]; then
    log "mesh-agent 빌드(유니버설, $PROFILE)"
    for t in aarch64-apple-darwin x86_64-apple-darwin; do
        cargo build --manifest-path "$ROOT/Cargo.toml" -p mesh-agent --target "$t" ${CARGO_PROFILE_ARGS[@]+"${CARGO_PROFILE_ARGS[@]}"}
    done
    AGENT_BIN="$WORK/mesh-agent"
    lipo -create -output "$AGENT_BIN" \
        "$ROOT/target/aarch64-apple-darwin/$PROFILE/mesh-agent" "$ROOT/target/x86_64-apple-darwin/$PROFILE/mesh-agent"
else
    log "mesh-agent 빌드($PROFILE)"
    cargo build --manifest-path "$ROOT/Cargo.toml" -p mesh-agent ${CARGO_PROFILE_ARGS[@]+"${CARGO_PROFILE_ARGS[@]}"}
    AGENT_BIN="$ROOT/target/$PROFILE/mesh-agent"
fi
[ -x "$AGENT_BIN" ] || die "mesh-agent 실행 파일이 없습니다: $AGENT_BIN"

# 1-1. sumunjang-tailscale (Tailscale 보조 프로그램, Go) ----------------------------
if [ -n "${SUMUNJANG_TS_BIN:-}" ]; then
    TS_BIN="$SUMUNJANG_TS_BIN"
else
    log "sumunjang-tailscale 빌드(유니버설)"
    TS_BIN="$WORK/sumunjang-tailscale"
    "$ROOT/crates/client/engine-tailscale/helper/build.sh" "$TS_BIN" darwin >/dev/null
fi
[ -x "$TS_BIN" ] || die "sumunjang-tailscale 실행 파일이 없습니다: $TS_BIN"

# 2. sumunjang-app (Tauri 2) ----------------------------------------------
if [ -n "${SUMUNJANG_APP_BUNDLE:-}" ]; then
    APP_BUNDLE="$SUMUNJANG_APP_BUNDLE"
else
    TAURI="$ROOT/web/node_modules/.bin/tauri"
    [ -x "$TAURI" ] || die "Tauri CLI가 없습니다. 먼저 (cd web && npm ci)"
    # 앱의 게이트웨이 주소는 빌드 때 넣는다(앱에서 입력하지 않는다, 설계 4.6). 기본값은 없다.
    if [ -n "${SUMUNJANG_SERVER_URL:-}" ]; then
        [[ "$SUMUNJANG_SERVER_URL" =~ ^https?://[A-Za-z0-9.:-]+(/.*)?$ ]] || die "SUMUNJANG_SERVER_URL은 http:// 또는 https:// 주소여야 합니다"
        export SUMUNJANG_PRESET_SERVER="$SUMUNJANG_SERVER_URL"
    else
        log "경고: SUMUNJANG_SERVER_URL이 없어 게이트웨이 주소 없이 앱을 빌드합니다(이 앱으로는 로그인할 수 없습니다)"
    fi
    if [ "$ARCH" = universal ]; then
        log "sumunjang-app 빌드(유니버설, $PROFILE)"
        (cd "$ROOT/apps/sumunjang-app" && "$TAURI" build ${TAURI_PROFILE_ARGS[@]+"${TAURI_PROFILE_ARGS[@]}"} --bundles app --target universal-apple-darwin)
        APP_BUNDLE="$ROOT/target/universal-apple-darwin/$PROFILE/bundle/macos/Sumunjang.app"
    else
        log "sumunjang-app 빌드($PROFILE)"
        (cd "$ROOT/apps/sumunjang-app" && "$TAURI" build ${TAURI_PROFILE_ARGS[@]+"${TAURI_PROFILE_ARGS[@]}"} --bundles app)
        APP_BUNDLE="$ROOT/target/$PROFILE/bundle/macos/Sumunjang.app"
    fi
fi
[ -d "$APP_BUNDLE" ] || die "앱 번들이 없습니다: $APP_BUNDLE"

# 3. 내용 배치 ---------------------------------------------------------------
log "내용 배치"
AGENT_ROOT="$WORK/agent-root"
APP_ROOT="$WORK/app-root"
install -d -m 0755 "$AGENT_ROOT/Library/Sumunjang" "$AGENT_ROOT/Library/LaunchDaemons" "$APP_ROOT"
install -m 0755 "$AGENT_BIN" "$AGENT_ROOT/Library/Sumunjang/mesh-agent"
install -m 0755 "$TS_BIN" "$AGENT_ROOT/Library/Sumunjang/sumunjang-tailscale"
install -m 0755 "$HERE/uninstall.sh" "$AGENT_ROOT/Library/Sumunjang/uninstall.sh"
install -m 0644 "$HERE/com.konnacoffe.sumunjang.agent.plist" "$AGENT_ROOT/Library/LaunchDaemons/com.konnacoffe.sumunjang.agent.plist"
plutil -lint "$AGENT_ROOT/Library/LaunchDaemons/com.konnacoffe.sumunjang.agent.plist" >/dev/null
if [ -n "${SUMUNJANG_SERVER_URL:-}" ]; then
    [[ "$SUMUNJANG_SERVER_URL" =~ ^https?://[A-Za-z0-9.:-]+(/.*)?$ ]] || die "SUMUNJANG_SERVER_URL은 http:// 또는 https:// 주소여야 합니다"
    printf '{"server_url":"%s"}\n' "$SUMUNJANG_SERVER_URL" > "$AGENT_ROOT/Library/Sumunjang/agent.default.json"
    chmod 0644 "$AGENT_ROOT/Library/Sumunjang/agent.default.json"
fi
ditto --noextattr --noqtn "$APP_BUNDLE" "$APP_ROOT/Sumunjang.app"
# 앱만 따로 받아 쓰는 경우(.dmg 등)에도 앱이 서비스를 설치할 수 있게 agent를 번들 안에도 넣는다.
"$HERE/embed-agent.sh" "$APP_ROOT/Sumunjang.app" "$AGENT_BIN" "$TS_BIN" >/dev/null
# 빌드 과정에서 붙은 확장 속성(quarantine 등)이 설치본에 따라가지 않게 한다.
xattr -cr "$AGENT_ROOT" "$APP_ROOT" 2>/dev/null || true

# 4. codesign (인증서가 있을 때만) --------------------------------------------
SIGNED=0
if [ -n "${SUMUNJANG_MAC_APP_IDENTITY:-}" ]; then
    log "codesign: $SUMUNJANG_MAC_APP_IDENTITY"
    CS=(codesign --force --timestamp --options runtime --sign "$SUMUNJANG_MAC_APP_IDENTITY" ${KEYCHAIN_ARGS[@]+"${KEYCHAIN_ARGS[@]}"})
    "${CS[@]}" --identifier com.konnacoffe.sumunjang.agent "$AGENT_ROOT/Library/Sumunjang/mesh-agent"
    "${CS[@]}" --identifier com.konnacoffe.sumunjang.agent "$APP_ROOT/Sumunjang.app/Contents/Resources/agent/mesh-agent"
    "${CS[@]}" --identifier com.konnacoffe.sumunjang.mesh.tailscale "$AGENT_ROOT/Library/Sumunjang/sumunjang-tailscale"
    "${CS[@]}" --identifier com.konnacoffe.sumunjang.mesh.tailscale "$APP_ROOT/Sumunjang.app/Contents/Resources/agent/sumunjang-tailscale"
    APP_CS=("${CS[@]}")
    [ -n "${SUMUNJANG_MAC_ENTITLEMENTS:-}" ] && APP_CS+=(--entitlements "$SUMUNJANG_MAC_ENTITLEMENTS")
    # 번들 안쪽(Frameworks 등)이 있으면 먼저 서명한다. --deep은 쓰지 않는다(Apple 권고).
    if [ -d "$APP_ROOT/Sumunjang.app/Contents/Frameworks" ]; then
        find "$APP_ROOT/Sumunjang.app/Contents/Frameworks" -depth \( -name '*.dylib' -o -name '*.framework' \) \
            -exec "${CS[@]}" {} \;
    fi
    "${APP_CS[@]}" "$APP_ROOT/Sumunjang.app"
    codesign --verify --strict --verbose=2 "$AGENT_ROOT/Library/Sumunjang/mesh-agent"
    codesign --verify --strict --deep --verbose=2 "$APP_ROOT/Sumunjang.app"
    SIGNED=1
else
    log "codesign 건너뜀(SUMUNJANG_MAC_APP_IDENTITY 없음)"
fi

# 5. 구성 요소 패키지 ----------------------------------------------------------
log "pkgbuild"
pkgbuild --root "$AGENT_ROOT" --install-location / --scripts "$HERE/scripts/agent" \
    --identifier com.konnacoffe.sumunjang.agent --version "$VERSION" --ownership recommended \
    "$WORK/mesh-agent.pkg"

# 앱은 다른 곳으로 옮겨진 같은 번들 ID를 찾아가 덮어쓰지 않게(relocation) 한다. 항상 /Applications에 깐다.
pkgbuild --analyze --root "$APP_ROOT" "$WORK/app-component.plist"
plutil -replace 0.BundleIsRelocatable -bool NO "$WORK/app-component.plist"
plutil -replace 0.BundleIsVersionChecked -bool NO "$WORK/app-component.plist"
pkgbuild --root "$APP_ROOT" --install-location /Applications --component-plist "$WORK/app-component.plist" \
    --scripts "$HERE/scripts/app" \
    --identifier com.konnacoffe.sumunjang --version "$VERSION" --ownership recommended \
    "$WORK/sumunjang-app.pkg"

# 6. 제품 패키지 ---------------------------------------------------------------
log "productbuild"
sed -e "s/@VERSION@/$VERSION/g" -e "s/@HOST_ARCHS@/$HOST_ARCHS/g" "$HERE/distribution.xml" > "$WORK/distribution.xml"
mkdir -p "$OUT"
NAME="sumunjang-$VERSION-macos-$ARCH"
UNSIGNED="$WORK/$NAME-unsigned.pkg"
productbuild --distribution "$WORK/distribution.xml" --package-path "$WORK" "$UNSIGNED"

# 7. productsign (인증서가 있을 때만) ------------------------------------------
if [ -n "${SUMUNJANG_MAC_INSTALLER_IDENTITY:-}" ]; then
    log "productsign: $SUMUNJANG_MAC_INSTALLER_IDENTITY"
    PKG="$OUT/$NAME.pkg"
    productsign --timestamp --sign "$SUMUNJANG_MAC_INSTALLER_IDENTITY" ${KEYCHAIN_ARGS[@]+"${KEYCHAIN_ARGS[@]}"} "$UNSIGNED" "$PKG"
    pkgutil --check-signature "$PKG"
else
    log "productsign 건너뜀(SUMUNJANG_MAC_INSTALLER_IDENTITY 없음)"
    PKG="$OUT/$NAME-unsigned.pkg"
    cp "$UNSIGNED" "$PKG"
fi

# 8. 공증 (서명했고 자격 증명이 있을 때만) ----------------------------------------
if [ -n "${SUMUNJANG_NOTARY_PROFILE:-}" ]; then
    if [ "$SIGNED" = 1 ] && [ -n "${SUMUNJANG_MAC_INSTALLER_IDENTITY:-}" ]; then
        log "notarytool 제출(완료까지 기다림)"
        xcrun notarytool submit "$PKG" --keychain-profile "$SUMUNJANG_NOTARY_PROFILE" ${KEYCHAIN_ARGS[@]+"${KEYCHAIN_ARGS[@]}"} --wait
        xcrun stapler staple "$PKG"
        xcrun stapler validate "$PKG"
        spctl --assess --type install --verbose=2 "$PKG"
    else
        die "공증하려면 SUMUNJANG_MAC_APP_IDENTITY와 SUMUNJANG_MAC_INSTALLER_IDENTITY가 모두 필요합니다"
    fi
else
    log "공증 건너뜀(SUMUNJANG_NOTARY_PROFILE 없음)"
fi

# 9. 업데이트 정보 (서명 키가 있을 때만) ------------------------------------------
if [ -n "${SUMUNJANG_UPDATE_SIGNING_KEY_FILE:-}${SUMUNJANG_UPDATE_SIGNING_KEY:-}" ]; then
    [ -n "${SUMUNJANG_UPDATE_URL_BASE:-}" ] || die "업데이트 정보를 만들려면 SUMUNJANG_UPDATE_URL_BASE가 필요합니다"
    log "업데이트 정보 서명"
    cargo run --quiet --manifest-path "$ROOT/Cargo.toml" -p mesh-update --bin mesh-update-sign -- manifest \
        --os macos --channel "${SUMUNJANG_UPDATE_CHANNEL:-stable}" --version "$VERSION" \
        --artifact "$PKG" --kind pkg --url "${SUMUNJANG_UPDATE_URL_BASE%/}/$(basename "$PKG")" -o "$PKG.update.json"
else
    log "업데이트 정보 건너뜀(서명 키 없음)"
fi

log "완료: $PKG"
shasum -a 256 "$PKG"
