#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
manifest=crates/net-cli/Cargo.toml
found=$(cargo tree -p net-cli --edges normal,build,dev --depth 1 --prefix none --locked \
    | awk 'NR > 1 { print $1 }' | grep -E '^iroh' | sort -u || true)
if [ -z "$found" ]; then
    echo "ok: net-cli has no dependency on iroh"
    exit 0
fi
for name in $found; do
    line=$(grep -n -m 1 -E "^${name}\b|package *= *\"${name}\"" "$manifest" | cut -d: -f1 || true)
    echo "$manifest:${line:-1}: net-cli depends on $name. iroh does not leak out of net-core: CONTRIBUTING.md, \"Architecture\"."
done
exit 1
