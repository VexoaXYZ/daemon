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
# Production child processes deliberately ignore caller PATH/context overrides.
SYSTEM_PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
missing=0
if ! env -i PATH="$SYSTEM_PATH" sh -c 'command -v nginx' >/dev/null; then
    echo 'BLOCKED: nginx must be installed on the isolated runner in the daemon system PATH.' >&2
    missing=1
fi
if [[ ! -S /var/run/docker.sock ]]; then
    echo 'BLOCKED: real daemon jobs require /var/run/docker.sock; only alternate broker/context sockets are unsupported.' >&2
    missing=1
fi
[[ $missing == 0 ]] || exit 1
export DOCKER_HOST=unix:///var/run/docker.sock
docker info >/dev/null
[[ $(docker info --format '{{.OSType}}') == linux ]] || { echo 'Linux Docker is required' >&2; exit 1; }
TOKEN="$(date +%s)-$$"
OUT="$ROOT/target-linux/e2e-scaling-$TOKEN"
SERVICE="scaling-e2e-$TOKEN"
PORT=80
mkdir -p "$OUT"
cleanup() {
    status=$?
    trap - EXIT
    docker ps -aq --filter "label=com.serveros.app=$SERVICE" | xargs -r docker rm -f >/dev/null 2>&1 || true
    docker image ls --format '{{.Repository}}:{{.Tag}}' | grep -E "^serveros/$SERVICE:" | xargs -r docker image rm >/dev/null 2>&1 || true
    echo "Scaling evidence: $OUT (exit $status)"
    exit "$status"
}
trap cleanup EXIT
# Reuse the repository's dependency resolution rather than upgrading dependencies.
cp "$ROOT/Cargo.lock" "$HERE/Cargo.lock"
cargo build --manifest-path "$HERE/Cargo.toml" --target-dir "$ROOT/target-linux/scaling-harness"
cp "$ROOT/target-linux/scaling-harness/debug/scaling-harness" "$OUT/"
cp "$HERE/fixture.py" "$HERE/load.py" "$HERE/verify.py" "$HERE/host.sh" "$OUT/"
mkdir -p "$OUT/bin"
cp "$HERE/systemctl" "$OUT/bin/"
export SCALING_ROOT="$OUT" SCALING_PORT="$PORT" SCALING_SERVICE="$SERVICE"
export PATH="$OUT/bin:$SYSTEM_PATH"
nginx -v
bash "$OUT/host.sh"
