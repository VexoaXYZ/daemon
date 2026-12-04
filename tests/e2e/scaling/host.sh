#!/usr/bin/env bash
set -euo pipefail
cd "$SCALING_ROOT"
python3 - <<'PY'
import glob
import socket
assert not glob.glob('/etc/nginx/serveros.d/*.conf'), 'use an isolated test host, not one with managed production nginx sites'
with socket.socket() as listener:
    listener.bind(('0.0.0.0', 80))
PY
mkdir -p "$SCALING_ROOT/nginx/sites"
: > "$SCALING_ROOT/nginx/sites/.plain-http"
cat > "$SCALING_ROOT/nginx/nginx.conf" <<EOF
worker_processes 2;
pid $SCALING_ROOT/proxy.pid;
error_log stderr notice;
events { worker_connections 1024; }
http {
    access_log off;
    client_body_temp_path $SCALING_ROOT/nginx/body;
    proxy_temp_path $SCALING_ROOT/nginx/proxy;
    fastcgi_temp_path $SCALING_ROOT/nginx/fastcgi;
    uwsgi_temp_path $SCALING_ROOT/nginx/uwsgi;
    scgi_temp_path $SCALING_ROOT/nginx/scgi;
    include /etc/nginx/serveros.d/*.conf;
    include $SCALING_ROOT/nginx/sites/*.conf;
    server {
        listen 127.0.0.1:80;
        server_name 127.0.0.1;
        location = /__harness_ready { return 200 "ready"; }
    }
}
EOF
nginx -c "$SCALING_ROOT/nginx/nginx.conf" -g 'daemon off;' >proxy.log 2>&1 &
proxy_pid=$!
./scaling-harness serve --root "$SCALING_ROOT" --socket "$SCALING_ROOT/jobs.sock" >harness.log 2>&1 &
harness_pid=$!
trap 'kill "$harness_pid" "$proxy_pid" 2>/dev/null || true; wait "$harness_pid" "$proxy_pid" 2>/dev/null || true' EXIT
python3 verify.py
