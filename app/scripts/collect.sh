#!/usr/bin/env bash
# Copies the packages of one system under plain names and writes a SHA-256 file
# for each.
# Usage: collect.sh <version> <bundle directory> <output directory>
set -euo pipefail

version=$1
bundle=$2
out=$3
mkdir -p "$out"

take() {
  local pattern=$1 name=$2 found=0 file
  for file in $pattern; do
    [ -f "$file" ] || continue
    if [ "$found" = 1 ]; then
      echo "more than one file for $name" >&2
      exit 1
    fi
    cp "$file" "$out/$name"
    found=1
  done
}

IFS=$'\n'
take "$bundle/appimage/*.AppImage" "the-net_${version}_linux_x86_64.AppImage"
take "$bundle/deb/*.deb" "the-net_${version}_linux_amd64.deb"
take "$bundle/dmg/*.dmg" "the-net_${version}_macos_universal.dmg"
take "$bundle/nsis/*-setup.exe" "the-net_${version}_windows_x64-setup.exe"
unset IFS

cd "$out"
count=0
for file in the-net_*; do
  [ -f "$file" ] || continue
  case "$file" in *.sha256) continue ;; esac
  if command -v sha256sum >/dev/null; then
    sum=$(sha256sum "$file")
  else
    sum=$(shasum -a 256 "$file")
  fi
  printf '%s  %s\n' "${sum%% *}" "$file" > "$file.sha256"
  cat "$file.sha256"
  count=$((count + 1))
done
if [ "$count" = 0 ]; then
  echo "no package in $bundle" >&2
  exit 1
fi
