#!/bin/sh
set -eu
cd "$SCALING_ROOT"
python3 - <<'PY'
import os
import socket
for port in (2019, int(os.environ['SCALING_PORT'])):
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', port))
PY
mkdir -p /etc/caddy/serveros.d
: > /etc/caddy/serveros.d/.plain-http
cat > /etc/caddy/Caddyfile <<EOF
{
    auto_https off
    admin 127.0.0.1:2019
}
http://127.0.0.1:$SCALING_PORT {
    respond /__harness_ready "ready"
}
import /etc/caddy/serveros.d/*.caddy
EOF
caddy run --config /etc/caddy/Caddyfile --adapter caddyfile >caddy.log 2>&1 &
caddy_pid=$!
./scaling-harness serve --root "$SCALING_ROOT" --socket "$SCALING_ROOT/jobs.sock" >harness.log 2>&1 &
harness_pid=$!
trap 'kill "$harness_pid" "$caddy_pid" 2>/dev/null || true' EXIT
python3 verify.py
