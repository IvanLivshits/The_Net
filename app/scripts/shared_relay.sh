#!/usr/bin/env bash
# Gives the three values of the shared relay to the steps that follow, from the
# variables of the repository. It prints only the first characters of the key and
# never the address: the log of a run is public.
# Usage: shared_relay.sh required|optional
# With "optional", a run without the three variables goes on without a shared relay:
# a fork has no variables. With "required" it fails: a package must name the relay.
set -euo pipefail

names="NET_SHARED_RELAY_KEY NET_SHARED_RELAY_ADDRESS NET_SHARED_RELAY_RECORD"
given=0
for name in $names; do
  if [ -n "${!name:-}" ]; then
    given=$((given + 1))
  fi
done

if [ "$given" = 0 ] && [ "${1:-}" = optional ]; then
  echo "no shared relay: the repository has no variables for it"
  exit 0
fi
if [ "$given" != 3 ]; then
  echo "the shared relay needs the three variables: $names" >&2
  exit 1
fi
for name in $names; do
  echo "$name=${!name}" >> "$GITHUB_ENV"
done
echo "the build names the relay ${NET_SHARED_RELAY_KEY:0:12}..."
