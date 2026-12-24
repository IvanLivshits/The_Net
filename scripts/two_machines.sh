#!/usr/bin/env bash
set -Eeuo pipefail

usage() {
    cat <<'EOF'
Usage: scripts/two_machines.sh [--bin PATH] [--remote-bin PATH] USER@HOST IP:PORT

Sets up a relay on a machine without the root keys, from the machine that holds them.

  USER@HOST          the relay machine, for ssh and scp
  IP:PORT            the address that your devices reach the relay at, for example
                     203.0.113.7:7842 or [2001:db8::7]:7842
  --bin PATH         the `net` binary of this machine [default: target/release/net,
                     built first if it is not there]
  --remote-bin PATH  a `net` binary that is already on the relay machine. Without it
                     the script copies the binary of this machine to ~/thenet-net, and
                     that needs the same system and processor on both machines

`net` asks for the passphrase of the root keys in this terminal. The script does not
read it, does not pass it on and does not store it. Run the script here, on the machine
with the root keys. A second run is safe: it starts no second relay.
EOF
}

LOCAL_BIN=""
REMOTE_BIN=""
ARGS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --bin) LOCAL_BIN="${2:?--bin needs a path}"; shift 2 ;;
        --remote-bin) REMOTE_BIN="${2:?--remote-bin needs a path}"; shift 2 ;;
        -h | --help) usage; exit 0 ;;
        -*) usage >&2; exit 2 ;;
        *) ARGS+=("$1"); shift ;;
    esac
done
if [ "${#ARGS[@]}" -ne 2 ]; then
    usage >&2
    exit 2
fi
HOST="${ARGS[0]}"
ADDRESS="${ARGS[1]}"
PORT="${ADDRESS##*:}"
case "$PORT" in
    '' | *[!0-9]*) echo "The address needs a port: IP:PORT." >&2; exit 2 ;;
esac

STEP="start"
DONE=()
step() {
    STEP="$1"
    printf '\n== %s\n' "$STEP"
}
finished() {
    DONE+=("$STEP")
}
failed() {
    printf '\nFAILED at the step: %s\n' "$STEP" >&2
    if [ "${#DONE[@]}" -gt 0 ]; then
        printf 'Done before it:\n' >&2
        printf '  %s\n' "${DONE[@]}" >&2
    fi
    printf 'Nothing after this step was done. Fix the cause and run the script again.\n' >&2
}
trap failed ERR

remote() {
    ssh -o BatchMode=yes "$HOST" "$@"
}

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
REMOTE_LOG="thenet-relay.log"
REMOTE_PID="thenet-relay.pid"
RUNS_NOT="The relay of this machine does not run now."
REACHED="A device of yours reached this relay from outside your network."

step "find the binary of this machine and its device proof"
if [ -z "$LOCAL_BIN" ]; then
    LOCAL_BIN="target/release/net"
    if [ ! -x "$LOCAL_BIN" ]; then
        cargo build --release --locked -p net-cli
    fi
fi
[ -x "$LOCAL_BIN" ]
home() {
    "$LOCAL_BIN" "$@"
}
home --help >/dev/null
if ! home device show >/dev/null 2>&1; then
    echo "This machine has no device proof, so it cannot store the address record of the relay." >&2
    echo "Issue a proof for it and install it: net device issue --node \$(net id) --name NAME, then net device install PROOF." >&2
    false
fi
finished

step "reach the relay machine with ssh"
REMOTE_SYSTEM="$(remote uname -sm)"
finished

step "put the binary on the relay machine"
if [ -z "$REMOTE_BIN" ]; then
    if [ "$REMOTE_SYSTEM" != "$(uname -sm)" ]; then
        echo "This machine is $(uname -sm) and the relay machine is $REMOTE_SYSTEM." >&2
        echo "Put a binary for that system there and give its path with --remote-bin." >&2
        false
    fi
    REMOTE_BIN="./thenet-net"
    scp -q "$LOCAL_BIN" "$HOST:thenet-net.new"
    remote "chmod 700 thenet-net.new && mv thenet-net.new thenet-net"
fi
remote "$REMOTE_BIN --help >/dev/null"
finished

step "make the key of the relay on the relay machine"
KEY="$(remote "$REMOTE_BIN relay key" | tr -d '[:space:]')"
case "$KEY" in
    tnr_*) echo "relay key: $KEY" ;;
    *) echo "The relay machine printed no relay key." >&2; false ;;
esac
finished

step "add the relay to your relay list (net asks for your passphrase)"
if ADDED="$(home relay add "$KEY" 2>&1)"; then
    printf '%s\n' "$ADDED"
else
    case "$ADDED" in
        *"is already in the relay list."*) echo "The relay is already in your relay list. Not added again." ;;
        *) printf '%s\n' "$ADDED" >&2; false ;;
    esac
fi
finished

step "export the pack and copy it to the relay machine"
rm -f "$WORK/relay.pack"
home relay export "$WORK/relay.pack"
scp -q "$WORK/relay.pack" "$HOST:thenet-relay.pack"
finished

step "import the pack on the relay machine"
remote "$REMOTE_BIN relay import thenet-relay.pack"
finished

runs() {
    grep -q '^relay on : ' <<<"$1" && ! grep -qF "$RUNS_NOT" <<<"$1"
}

step "start the relay on the relay machine"
STATUS="$(remote "$REMOTE_BIN relay status" 2>/dev/null || true)"
if runs "$STATUS"; then
    if grep -qF "relay    : $KEY" <<<"$STATUS" && grep -qF "$ADDRESS" <<<"$STATUS"; then
        echo "A relay with this key already runs at $ADDRESS. No second relay was started."
    else
        printf '%s\n' "$STATUS" >&2
        echo "A relay already runs on that machine with another key or another address." >&2
        echo "Stop it there first, then run the script again." >&2
        false
    fi
else
    remote "nohup $REMOTE_BIN relay serve --port $PORT --address '$ADDRESS' >$REMOTE_LOG 2>&1 </dev/null & echo \$! >$REMOTE_PID"
    STARTED=""
    for _ in $(seq 1 30); do
        STATUS="$(remote "$REMOTE_BIN relay status" 2>/dev/null || true)"
        if runs "$STATUS" && grep -qF "$ADDRESS" <<<"$STATUS"; then
            STARTED="yes"
            break
        fi
        if ! remote "kill -0 \$(cat $REMOTE_PID) 2>/dev/null"; then
            break
        fi
        sleep 1
    done
    if [ -z "$STARTED" ]; then
        echo "The relay did not start. Its output on the relay machine, ~/$REMOTE_LOG:" >&2
        remote "tail -n 20 $REMOTE_LOG" >&2 || true
        false
    fi
    echo "The relay runs. Its output is in ~/$REMOTE_LOG on the relay machine."
fi
finished

step "write the address record on the relay machine and copy it here"
remote "rm -f thenet-relay.record && $REMOTE_BIN relay record thenet-relay.record"
scp -q "$HOST:thenet-relay.record" "$WORK/relay.record"
finished

step "import the address record on this machine"
if IMPORTED="$(home relay import "$WORK/relay.record" 2>&1)"; then
    printf '%s\n' "$IMPORTED"
else
    case "$IMPORTED" in
        *"this device took no record"*"already holds this record or a newer one"*)
            echo "This machine already holds this record or a newer one. Not imported again." ;;
        *) printf '%s\n' "$IMPORTED" >&2; false ;;
    esac
fi
finished

step "check that this machine reaches the relay from outside"
home devices || true
CONFIRMED=""
for _ in $(seq 1 30); do
    STATUS="$(remote "$REMOTE_BIN relay status" 2>/dev/null || true)"
    if grep -qF "$REACHED" <<<"$STATUS"; then
        CONFIRMED="yes"
        break
    fi
    sleep 1
done
printf '%s\n' "$STATUS"
if [ -z "$CONFIRMED" ]; then
    echo "The relay does not say that a device reached it from outside." >&2
    echo "If this machine is on the network of the relay, that is correct: test from another network." >&2
    echo "If not: open the port $PORT for TCP and for UDP on the relay machine and in front of it." >&2
    false
fi
finished

trap - ERR
cat <<EOF

All steps are done. The relay $KEY runs at $ADDRESS.

What you do by hand:
1. Stop the relay:   ssh $HOST 'kill \$(cat $REMOTE_PID)'
   Read its output:  ssh $HOST 'tail $REMOTE_LOG'
2. The relay does not start again after a restart of that machine. Run this script
   again, or make a service there.
3. Each device of yours gets the new relay list and the record when it connects to this
   machine. Keep \`net listen\` running here, and run a command on each device.
4. After you add or revoke a device, keep \`net listen\` running here until
   \`net relay status\` on the relay machine shows the new version. Or run this script
   again: it brings a new pack.
5. Write the result in docs/manual-tests.md.
EOF
