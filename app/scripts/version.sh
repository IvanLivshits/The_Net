#!/usr/bin/env bash
# Prints the version of the app and the tag of its release.
# Usage: version.sh <branch or tag> <name of the ref>
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
version=$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' "$here/../Cargo.toml")
if [ -z "$version" ]; then
  echo "app/Cargo.toml has no version" >&2
  exit 1
fi

tag="app-v$version"
if [ "${1:-}" = tag ]; then
  case "$2" in
    "$tag" | "$tag"-*) tag=$2 ;;
    *)
      echo "the tag $2 is not app-v$version or app-v$version-<text>" >&2
      exit 1
      ;;
  esac
fi

echo "version=$version"
echo "tag=$tag"
