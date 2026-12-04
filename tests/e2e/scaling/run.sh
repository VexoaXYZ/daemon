#!/usr/bin/env bash
# Opt-in real Docker test. No nested daemon or privileged container.
set -euo pipefail
if [[ ${SCALING_E2E:-0} != 1 ]]; then
    echo 'SKIP: set SCALING_E2E=1 to run real Docker scaling/load verification.'
    exit 77
fi
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
HERE="$ROOT/tests/e2e/scaling"
for tool in cargo docker python3; do
    command -v "$tool" >/dev/null || { echo "missing prerequisite: $tool" >&2; exit 1; }
done
docker info >/dev/null
[[ $(docker info --format '{{.OSType}}') == linux ]] || { echo 'Linux Docker is required' >&2; exit 1; }
endpoint=$(docker context inspect --format '{{.Endpoints.docker.Host}}')
[[ $endpoint == unix://* ]] || { echo 'A local Unix Docker socket is required' >&2; exit 1; }
socket=${endpoint#unix://}
[[ -S $socket ]] || { echo "Docker socket not found: $socket" >&2; exit 1; }
TOKEN="$(date +%s)-$$"
OUT="$ROOT/target-linux/e2e-scaling-$TOKEN"
NAME="serveros-scaling-test-$TOKEN"
SERVICE="scaling-e2e-$TOKEN"
PORT=${SCALING_PORT:-18088}
mkdir -p "$OUT"
cleanup() {
    status=$?
    trap - EXIT
    docker logs "$NAME" >"$OUT/controller.log" 2>&1 || true
    docker ps -aq --filter "label=com.serveros.app=$SERVICE" | xargs -r docker rm -f >/dev/null 2>&1 || true
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    docker image ls --format '{{.Repository}}:{{.Tag}}' | grep -E "^serveros-$SERVICE:" | xargs -r docker image rm >/dev/null 2>&1 || true
    echo "Scaling evidence: $OUT (exit $status)"
    exit "$status"
}
trap cleanup EXIT
# Reuse the repository's dependency resolution rather than upgrading dependencies.
cp "$ROOT/Cargo.lock" "$HERE/Cargo.lock"
cargo build --manifest-path "$HERE/Cargo.toml" --target-dir "$ROOT/target-linux/scaling-harness"
cp "$ROOT/target-linux/scaling-harness/debug/scaling-harness" "$OUT/"
cp "$HERE/fixture.py" "$HERE/load.py" "$HERE/verify.py" "$HERE/controller.sh" "$OUT/"
docker build -t serveros-scaling-controller:local "$HERE"
docker run --name "$NAME" --network host --security-opt no-new-privileges \
    -v "$socket:/var/run/docker.sock" -v "$OUT:$OUT" \
    -e SCALING_ROOT="$OUT" -e SCALING_PORT="$PORT" -e SCALING_SERVICE="$SERVICE" \
    serveros-scaling-controller:local sh "$OUT/controller.sh"
