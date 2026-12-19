#!/usr/bin/env bash
# Standalone private NU8 rehearsal. No implicit pulls, VM startup, wallet
# access, funding, or resets. Use a fresh Docker engine for each new run.
# On Apple Silicon use a separate "argos-nu8" Colima instance with:
#   --mount none --activate=false --ssh-config=false --template=false --vm-type vz --vz-rosetta
# Run "images", then "start". Fund at genesis before using "prepare".
set -euo pipefail

readonly ZEBRA_IMAGE='zfnd/zebra:8.0.1@sha256:1b8419d93d1457eb21696d58d615ac1113ecab26c10208ce1768530408b609ad'
readonly PROXY_IMAGE='electriccoinco/lightwalletd:v0.7.0@sha256:7b85f1503cccbe3f20715f13252b540fe7e411f359c590f84ee93e7047edbbfe'
readonly NETWORK=argos-nu8
readonly NODE=argos-zebrad-nu8
readonly PROXY=argos-lightwalletd-nu8
readonly GENESIS=029f11d80ef9765602235e1bc9727e3eb6ba20839319f761fee920d63401e327
readonly RPC=http://127.0.0.1:18272
readonly GRPC=127.0.0.1:9097
CONFIG="$(cd "$(dirname "$0")" && pwd)/zebrad-nu8.toml"
readonly CONFIG
readonly ACTION="${1:-status}"

die() { printf '[nu8] %s\n' "$*" >&2; exit 1; }
engine() { docker --context colima-argos-nu8 "$@"; }

# Docker skips port publishing on an internal bridge. Forward just the two
# loopback ports over the running VM's existing local SSH control connection.
forward_port() {
    local ip
    ip=$(engine inspect "$1" --format '{{(index .NetworkSettings.Networks "argos-nu8").IPAddress}}')
    [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "missing private IP for $1"
    ssh -F "$HOME/.colima/_lima/colima-argos-nu8/ssh.config" -O forward \
        -L "127.0.0.1:$2:$ip:$3" lima-colima-argos-nu8
}

rpc() {
    local timeout=15
    if [[ "$1" == generate ]]; then timeout=420; fi
    curl --disable --noproxy '*' --fail --silent --show-error --max-time "$timeout" \
        -H 'Content-Type: application/json' \
        --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":${2:-[]}}" "$RPC" |
        jq -er 'if .error then error(.error | tostring) else .result end'
}

checked_height() {
    # Zebra can advertise Regtest as "test". Check genesis and the precise
    # private schedule before sending any mining command.
    [[ "$(rpc getblockhash '[0]')" == "$GENESIS" ]] || die 'wrong Regtest genesis'
    rpc getblockchaininfo | jq -er '
        select(.chain == "test" or .chain == "regtest")
        | select(.upgrades["e9ff75a6"].activationheight == 1)
        | select(.upgrades["37a5165b"].activationheight == 1)
        | select(.upgrades["77190ad9"].activationheight == 2)
        | select(.upgrades["42e13092"].activationheight == 32500)
        | .blocks | select(type == "number" and . >= 0 and floor == .)'
}

proxy_info() {
    NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 grpcurl -plaintext -max-time 5 \
        "$GRPC" cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLightdInfo |
        jq -e 'select(.version == "v0.7.0" and .chainName == "regtest")
            | select(.pqTransparentSupport == true and .pqCompactSupport == true)
            | select((.saplingActivationHeight | tonumber) == 1)
            | {chainName,blockHeight: (.blockHeight // "0"),consensusBranchId,pqTransparentSupport,pqCompactSupport}'
}

start() {
    engine image inspect "$ZEBRA_IMAGE" "$PROXY_IMAGE" >/dev/null ||
        die 'load the pinned images into the isolated VM first'
    # A pre-existing network, container or occupied port must fail startup.
    # Anonymous volumes give both services fresh state, preserved on stop.
    engine network create --internal "$NETWORK"
    engine create --pull never --name "$NODE" --network "$NETWORK" \
        -v /var/lib/zebrad \
        -e CONFIG_FILE_PATH=/tmp/zebrad-nu8.toml \
        -e ZEBRA_STATE__CACHE_DIR=/var/lib/zebrad "$ZEBRA_IMAGE" zebrad start
    engine cp "$CONFIG" "$NODE:/tmp/zebrad-nu8.toml"
    engine start "$NODE"
    forward_port "$NODE" 18272 18232
    for _ in {1..90}; do
        if rpc getblockchaininfo >/dev/null 2>&1; then break; fi
        sleep 1
    done
    [[ "$(checked_height)" == 0 ]] || die "expected genesis, check $NODE logs"
    engine run -d --pull never --platform linux/amd64 --name "$PROXY" --network "$NETWORK" \
        -v /var/lib/lightwalletd "$PROXY_IMAGE" \
        --no-tls-very-insecure --grpc-bind-addr=0.0.0.0:9067 \
        --rpchost="$NODE" --rpcport=18232 --rpcuser=argos-regtest --rpcpassword=argos-regtest \
        --data-dir=/var/lib/lightwalletd --log-file=/dev/stdout
    forward_port "$PROXY" 9097 9067
    for _ in {1..60}; do
        if proxy_info >/dev/null 2>&1; then return; fi
        sleep 1
    done
    die "proxy unavailable, check $PROXY logs"
}

usage() {
    cat <<'HELP'
Usage: nu8.sh [images|start|status|prepare|before|at|after|help]
  images   Pull both pinned images into the dedicated argos-nu8 Colima VM.
  start    Create new services with fresh state. No blocks are mined.
  status   Check Regtest genesis, heights and proxy capabilities (default).
  prepare  After funding and maturity, generate up to height 32490.
  before, at, after   Generate up to height 32499, 32500 or 32501.

If Zebra reports "failed to send mined block to gossip task: no available
capacity", the block may already have been committed. Pause any other
writers, check the height, and restart only the private node to clear its
queue. This preserves both volumes and the lightwalletd container.

  tests/regtest/nu8.sh status
  docker --context colima-argos-nu8 restart --timeout 60 argos-zebrad-nu8
  tests/regtest/nu8.sh status

Wait for both services to be ready. Rerun the same phase to resume from the
observed height. After a timeout, first wait for the existing generation
request to finish. Never run two miners on this chain at once.
HELP
}

target=
case "$ACTION" in
    help|-h|--help) usage; exit 0 ;;
    images|start|status) ;;
    prepare) target=32490 ;;
    before)  target=32499 ;;
    at)      target=32500 ;;
    after)   target=32501 ;;
    *) usage >&2; exit 2 ;;
esac
for tool in docker jq curl grpcurl ssh; do command -v "$tool" >/dev/null || die "missing $tool"; done
[[ "$(docker context inspect colima-argos-nu8 --format '{{.Endpoints.docker.Host}}')" \
    == "unix://$HOME/.colima/argos-nu8/docker.sock" ]] || die 'expected the dedicated local VM'
[[ "$(engine info --format '{{.Name}}')" == colima-argos-nu8 ]] || die 'unexpected Docker engine'
if [[ "$ACTION" == images ]]; then
    engine pull --platform linux/arm64 "$ZEBRA_IMAGE"
    engine pull --platform linux/amd64 "$PROXY_IMAGE"
    exit 0
fi
if [[ "$ACTION" == start ]]; then start; fi
[[ "$(engine network inspect "$NETWORK" --format '{{.Internal}}')" == true ]] || die 'expected private bridge'
current=$(checked_height) || die 'wrong activation schedule or RPC unavailable'
printf '[nu8] Zebra %s height %s, lightwalletd %s\n' "$RPC" "$current" "$GRPC"
proxy_info || die 'proxy unavailable or wrong network'
[[ -n "$target" ]] || exit 0
# A coinbase mined at height 1 is mature at 101.
((current >= 101)) || die 'fund the treasury near genesis and mine maturity blocks first'
((current <= target)) || die "past target $target, refusing to rewind"
while ((current < target)); do
    count=$((target - current))
    ((count <= 500)) || count=500
    if ! rpc generate "[$count]" >/dev/null; then
        die 'generate failed and the tip may have advanced. See nu8.sh help before resuming.'
    fi
    next=$(checked_height) || die 'could not verify tip after mining'
    ((next == current + count)) || die "unexpected progress $current -> $next"
    current=$next
    printf '[nu8] height %s / %s\n' "$current" "$target"
done
