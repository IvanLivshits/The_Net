#!/usr/bin/env bash
# Checks that the app of a package says why it needs the microphone and holds
# the entitlement for sound input. It takes the app itself or the dmg that holds it.
# Usage: macos_package.sh <file .dmg or directory .app>
set -euo pipefail

package=$1
if [ -d "$package" ]; then
  app=$package
else
  mount=$(mktemp -d)
  hdiutil attach "$package" -nobrowse -readonly -mountpoint "$mount" >/dev/null
  trap 'hdiutil detach "$mount" >/dev/null' EXIT
  app=$(find "$mount" -maxdepth 1 -name '*.app' | head -n 1)
fi
if [ -z "$app" ]; then
  echo "no app in $package" >&2
  exit 1
fi

sentence=$(plutil -extract NSMicrophoneUsageDescription raw "$app/Contents/Info.plist")
if [ -z "$sentence" ]; then
  echo "the app has no sentence for the microphone" >&2
  exit 1
fi
echo "sentence for the microphone: $sentence"

entitlements=$(codesign -d --entitlements - --xml "$app" 2>/dev/null)
case "$entitlements" in
  *com.apple.security.device.audio-input*) echo "entitlement for sound input: present" ;;
  *)
    echo "the app has no entitlement for sound input" >&2
    exit 1
    ;;
esac

codesign --verify --deep --strict "$app"
echo "signature: valid"
lipo -archs "$app/Contents/MacOS/"* | sed 's/^/processors: /'
