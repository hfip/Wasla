#!/bin/bash
# Builds an unsigned Wasla IPA on macOS.
# Invoke via: bash scripts/build_ipa.sh
set -euo pipefail

cd "$(dirname "$0")/.."

if ! command -v xcodegen >/dev/null 2>&1; then
  echo "error: xcodegen is not installed (brew install xcodegen)" >&2
  exit 1
fi

# Icon is stored as base64 text in the repo; decode it before generating.
if [ -f Assets/icon-1024.b64 ]; then
  openssl base64 -d -in Assets/icon-1024.b64 \
    -out Assets.xcassets/AppIcon.appiconset/icon-1024.png
fi

xcodegen generate

rm -rf build
mkdir -p build

if ! xcodebuild \
  -project Wasla.xcodeproj \
  -scheme Wasla \
  -configuration Release \
  -destination "generic/platform=iOS" \
  -derivedDataPath build/DerivedData \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  build > build/xcodebuild.log 2>&1; then
  echo "xcodebuild failed. Errors:" >&2
  grep -E "error:" build/xcodebuild.log >&2 || tail -n 100 build/xcodebuild.log >&2
  exit 1
fi

APP_PATH="build/DerivedData/Build/Products/Release-iphoneos/Wasla.app"
if [ ! -d "$APP_PATH" ]; then
  echo "error: built app not found at $APP_PATH" >&2
  find build/DerivedData -name "*.app" -maxdepth 6 >&2 || true
  exit 1
fi

rm -rf build/Payload build/Wasla.ipa
mkdir -p build/Payload
cp -R "$APP_PATH" build/Payload/
(cd build && zip -qry Wasla.ipa Payload)

echo "Built build/Wasla.ipa"
ls -lh build/Wasla.ipa
