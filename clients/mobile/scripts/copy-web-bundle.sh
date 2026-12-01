#!/bin/sh
# Copy the built Rune web bundle into the iOS and Android asset directories.
# No credentials, tokens or secrets are read or written by this script.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
BUNDLE_DIR=${HANS_WEB_BUNDLE:-"$ROOT/clients/web-rune/target/web"}
IOS_DIR="$ROOT/clients/mobile/ios/HansMobile/RuneWeb"
ANDROID_DIR="$ROOT/clients/mobile/android/app/src/main/assets/RuneWeb"

DRY_RUN=0
for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY_RUN=1 ;;
        -h|--help)
            echo "usage: copy-web-bundle.sh [--dry-run]"
            echo "  copies clients/web-rune/target/web into both platform assets"
            echo "  HANS_WEB_BUNDLE=<dir> overrides the source bundle directory"
            exit 0
            ;;
        *)
            echo "error: unknown argument: $arg" >&2
            exit 2
            ;;
    esac
done

if [ ! -d "$BUNDLE_DIR" ]; then
    echo "error: Rune web bundle directory not found at $BUNDLE_DIR" >&2
    echo "hint: build it with clients/web-rune/scripts/build-web.sh" >&2
    exit 1
fi

required="index.html app.js app_bg.wasm"
for file in $required; do
    if [ ! -f "$BUNDLE_DIR/$file" ]; then
        echo "error: Rune web bundle incomplete: missing $file in $BUNDLE_DIR" >&2
        echo "hint: build it with clients/web-rune/scripts/build-web.sh" >&2
        exit 1
    fi
done

echo "source:  $BUNDLE_DIR"
echo "ios:     $IOS_DIR"
echo "android: $ANDROID_DIR"
if [ "$DRY_RUN" -eq 1 ]; then
    echo "dry-run: no files were copied"
    exit 0
fi

mkdir -p "$IOS_DIR" "$ANDROID_DIR"
for file in index.html app.js app_bg.wasm app.d.ts app_bg.wasm.d.ts \
            Inter-Regular.ttf Inter-Medium.ttf Inter-SemiBold.ttf; do
    if [ -f "$BUNDLE_DIR/$file" ]; then
        cp "$BUNDLE_DIR/$file" "$IOS_DIR/$file"
        cp "$BUNDLE_DIR/$file" "$ANDROID_DIR/$file"
    fi
done

if [ -d "$BUNDLE_DIR/snippets" ]; then
    rm -rf "$IOS_DIR/snippets" "$ANDROID_DIR/snippets"
    cp -R "$BUNDLE_DIR/snippets" "$IOS_DIR/snippets"
    cp -R "$BUNDLE_DIR/snippets" "$ANDROID_DIR/snippets"
fi

echo "copied Rune web bundle into iOS and Android assets"
