#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-1.0.0}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MACOS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${MACOS_DIR}/../.." && pwd)"
CORE_DIR="${MACOS_DIR}/core"
APP_DIR="${MACOS_DIR}/app"
BUILD_DIR="${MACOS_DIR}/build"
DIST_DIR="${MACOS_DIR}/dist"
APP_BUNDLE="${DIST_DIR}/SrunFusion.app"
DMG_NAME="SrunFusion_${VERSION}_macos_universal.dmg"
DMG_PATH="${DIST_DIR}/${DMG_NAME}"
TARGET_DIR="${BUILD_DIR}/cargo-target"

echo "==> Building SrunFusion macOS Universal2 v${VERSION}"
rm -rf "${BUILD_DIR}" "${DIST_DIR}"
mkdir -p "${BUILD_DIR}/icon.iconset" "${APP_BUNDLE}/Contents/MacOS" "${APP_BUNDLE}/Contents/Resources"

# 1. Generate AppIcon.icns from repository icon.ico (zero duplicated binary icon assets)
ICO_SRC="${REPO_ROOT}/windows-client/srunfusion/icon.ico"
if [[ -f "${ICO_SRC}" ]]; then
    echo "==> Converting icon.ico -> AppIcon.icns"
    BASE_PNG="${BUILD_DIR}/icon_base.png"
    python3 - "${ICO_SRC}" "${BASE_PNG}" <<'PYEOF' || true
import sys
ico_path, out_path = sys.argv[1], sys.argv[2]
try:
    from PIL import Image
    img = Image.open(ico_path)
    # Pick highest-res frame
    if getattr(img, "ico", None):
        sizes = img.ico.sizes()
        best = max(sizes, key=lambda s: s[0] * s[1])
        img.size = best
    img.convert("RGBA").resize((1024, 1024), Image.LANCZOS).save(out_path)
    print(f"Converted via Pillow: {out_path}")
except Exception as e:
    print(f"Pillow unavailable or fallback ({e}); trying sips...")
    sys.exit(1)
PYEOF
    if [[ ! -f "${BASE_PNG}" ]]; then
        sips -s format png "${ICO_SRC}" --out "${BASE_PNG}" >/dev/null
        sips -z 1024 1024 "${BASE_PNG}" >/dev/null
    fi
    for size in 16 32 128 256 512; do
        sips -z "${size}" "${size}" "${BASE_PNG}" --out "${BUILD_DIR}/icon.iconset/icon_${size}x${size}.png" >/dev/null
        dbl=$((size * 2))
        sips -z "${dbl}" "${dbl}" "${BASE_PNG}" --out "${BUILD_DIR}/icon.iconset/icon_${size}x${size}@2x.png" >/dev/null
    done
    iconutil -c icns "${BUILD_DIR}/icon.iconset" -o "${APP_BUNDLE}/Contents/Resources/AppIcon.icns"
fi

# 2. Build Rust staticlib for Apple Silicon & Intel
echo "==> Building Rust staticlib (aarch64-apple-darwin + x86_64-apple-darwin)"
cargo build --manifest-path "${CORE_DIR}/Cargo.toml" --target-dir "${TARGET_DIR}" --release --target aarch64-apple-darwin
cargo build --manifest-path "${CORE_DIR}/Cargo.toml" --target-dir "${TARGET_DIR}" --release --target x86_64-apple-darwin

ARM64_LIB="${TARGET_DIR}/aarch64-apple-darwin/release/libsrunfusion_core.a"
X64_LIB="${TARGET_DIR}/x86_64-apple-darwin/release/libsrunfusion_core.a"
ls -lh "${ARM64_LIB}" "${X64_LIB}"

# Build host CLI & run smoke checks
HOST_ARCH="$(uname -m)"
if [[ "${HOST_ARCH}" == "arm64" ]]; then
    HOST_TRIPLE="aarch64-apple-darwin"
else
    HOST_TRIPLE="x86_64-apple-darwin"
fi
cargo build --manifest-path "${CORE_DIR}/Cargo.toml" --target-dir "${TARGET_DIR}" --release --bin srunfusion-cli --target "${HOST_TRIPLE}"
CLI_BIN="${TARGET_DIR}/${HOST_TRIPLE}/release/srunfusion-cli"
"${CLI_BIN}" --version
"${CLI_BIN}" encode-s4 "100001@nchu" 3600
"${CLI_BIN}" self-test

# 3. Compile SwiftUI + AppKit sources for both architectures and lipo into Universal2 binary
SWIFT_SRCS=("${APP_DIR}"/Sources/*.swift)
HEADER="${CORE_DIR}/include/srunfusion_core.h"
COMMON_FLAGS=(
    -O
    -parse-as-library
    -import-objc-header "${HEADER}"
    -framework SwiftUI
    -framework AppKit
    -framework Security
    -framework SystemConfiguration
    -framework ServiceManagement
    -framework UniformTypeIdentifiers
    -Xlinker -dead_strip
    -liconv
    -lz
)

echo "==> Compiling SwiftUI app for arm64"
swiftc -target arm64-apple-macos13.0 "${COMMON_FLAGS[@]}" "${SWIFT_SRCS[@]}" "${ARM64_LIB}" -o "${BUILD_DIR}/SrunFusion_arm64"

echo "==> Compiling SwiftUI app for x86_64"
swiftc -target x86_64-apple-macos13.0 "${COMMON_FLAGS[@]}" "${SWIFT_SRCS[@]}" "${X64_LIB}" -o "${BUILD_DIR}/SrunFusion_x86_64"

echo "==> Creating Universal2 binary via lipo"
lipo -create -output "${APP_BUNDLE}/Contents/MacOS/SrunFusion" "${BUILD_DIR}/SrunFusion_arm64" "${BUILD_DIR}/SrunFusion_x86_64"
chmod +x "${APP_BUNDLE}/Contents/MacOS/SrunFusion"

# 4. Assemble Info.plist, ad-hoc codesign, and verify
cp "${APP_DIR}/Resources/Info.plist" "${APP_BUNDLE}/Contents/Info.plist"
printf "APPL????" > "${APP_BUNDLE}/Contents/PkgInfo"

codesign --force --deep --sign - "${APP_BUNDLE}"
codesign --verify --deep --strict "${APP_BUNDLE}"

echo "==> Mach-O architectures and linked frameworks:"
lipo -info "${APP_BUNDLE}/Contents/MacOS/SrunFusion"
otool -L "${APP_BUNDLE}/Contents/MacOS/SrunFusion"
du -sh "${APP_BUNDLE}"

# 5. Package Universal2 DMG
DMG_STAGE="${BUILD_DIR}/dmg-stage"
mkdir -p "${DMG_STAGE}"
cp -R "${APP_BUNDLE}" "${DMG_STAGE}/"
ln -s /Applications "${DMG_STAGE}/Applications"

hdiutil create \
    -volname "SrunFusion ${VERSION}" \
    -srcfolder "${DMG_STAGE}" \
    -ov \
    -format UDZO \
    "${DMG_PATH}"

ls -lh "${DMG_PATH}"
shasum -a 256 "${DMG_PATH}" | tee "${DMG_PATH}.sha256"
echo "==> Done: ${DMG_PATH}"
