#!/bin/sh
# Static checks for clients/mobile. Runs on this host without an SDK.
# Never builds, signs, opens a simulator/emulator or touches the network.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
cd "$ROOT"
MOBILE=clients/mobile

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

for script in "$MOBILE"/scripts/*.sh; do
    sh -n "$script" || fail "shell syntax: $script"
done
ok "shell syntax (all scripts)"

for file in \
    clients/mobile/README.md \
    clients/mobile/ios/HansMobile/HansMobileApp.swift \
    clients/mobile/ios/HansMobile/ContentView.swift \
    clients/mobile/ios/HansMobile/AppSession.swift \
    clients/mobile/ios/HansMobile/RuneWebView.swift \
    clients/mobile/ios/HansMobile/Info.plist \
    clients/mobile/ios/HansMobile.xcodeproj/project.pbxproj \
    clients/mobile/android/settings.gradle \
    clients/mobile/android/build.gradle \
    clients/mobile/android/app/build.gradle \
    clients/mobile/android/app/src/main/AndroidManifest.xml \
    clients/mobile/android/app/src/main/res/xml/network_security_config.xml \
    clients/mobile/android/app/src/main/java/de/hans/mobile/MainActivity.kt \
    clients/mobile/scripts/copy-web-bundle.sh \
    clients/mobile/scripts/check.sh; do
    [ -f "$file" ] || fail "missing required file: $file"
done
ok "required files present"

# The bracket keeps this script from matching its own search pattern.
inline='pass[w]ord='
if grep -RInE --include='*.swift' --include='*.kt' --include='*.gradle' \
    --include='*.xml' --include='*.js' --include='*.sh' \
    "$inline" "$MOBILE" >/dev/null 2>&1; then
    fail "inline password literal found in source"
fi
ok "no inline password query literals in source"

# Also catch Swift/Kotlin assigned string literals. The bracket in the regex
# avoids matching this script itself; no example literal is written here.
assigned='(pass[w]ord|passwd)[[:space:]]*[:=][[:space:]]*['"'"'"\"][^'"'"'"\"]+['"'"'"\"]'
if grep -RInE --include='*.swift' --include='*.kt' --include='*.gradle' \
    --include='*.xml' --include='*.js' --include='*.sh' \
    "$assigned" "$MOBILE" >/dev/null 2>&1; then
    fail "assigned password literal found in source"
fi
ok "no assigned password literals in source"

secrets='BEGIN [A-Z ]*PRIVATE KEY|TS_AUTH[K]EY|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,}'
if grep -RInE "$secrets" "$MOBILE" >/dev/null 2>&1; then
    fail "possible secret found in clients/mobile"
fi
ok "no secret patterns"

missing="$ROOT/clients/mobile/__no_such_bundle__"
if out=$(HANS_WEB_BUNDLE="$missing" sh "$MOBILE/scripts/copy-web-bundle.sh" --dry-run 2>&1); then
    fail "copy script must fail when the bundle is missing"
fi
case "$out" in
    *"not found"*) ;;
    *) fail "unexpected copy-script error: $out" ;;
esac
ok "bundle-copy error path fails clearly"

if [ -f clients/web-rune/target/web/index.html ]; then
    sh "$MOBILE/scripts/copy-web-bundle.sh" --dry-run >/dev/null
    ok "bundle-copy dry-run succeeds with an existing bundle"
else
    echo "skip: no built web bundle at clients/web-rune/target/web (dry-run success path not checked)"
fi

echo "PASS: clients/mobile static checks (no iOS/Android build performed)"
