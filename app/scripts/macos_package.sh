#!/usr/bin/env bash
# Checks that the app of a package says why it needs the microphone, holds
# the entitlement for sound input and holds the program with the engine of a model.
# It takes the app itself or the dmg that holds it.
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

engine="$app/Contents/MacOS/the-net-engine"
if [ ! -x "$engine" ]; then
  echo "the app has no program with the engine of a model" >&2
  exit 1
fi
echo "program with the engine: $(du -k "$engine" | cut -f1) kB"

codesign --verify --deep --strict "$app"
echo "signature: valid"
for program in "$app/Contents/MacOS/"*; do
  echo "processors of $(basename "$program"): $(lipo -archs "$program")"
done
