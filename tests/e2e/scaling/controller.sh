#!/bin/sh
set -eu
cd "$SCALING_ROOT"
python3 - <<'CHECK'
import socket
with socket.socket() as listener:
    listener.bind(('127.0.0.1', 80))
CHECK
mkdir -p /etc/nginx/serveros.d
: > /etc/nginx/serveros.d/.plain-http
cat > /etc/nginx/nginx.conf <<'EOF'
worker_processes 2;
pid /run/nginx.pid;
error_log stderr notice;
events { worker_connections 1024; }
http {
    access_log off;
    include /etc/nginx/serveros.d/*.conf;
    server {
        listen 127.0.0.1:80;
        server_name 127.0.0.1;
        location = /__harness_ready { return 200 "ready"; }
    }
}
EOF
nginx -c /etc/nginx/nginx.conf -g 'daemon off;' >proxy.log 2>&1 &
proxy_pid=$!
./scaling-harness serve --root "$SCALING_ROOT" --socket "$SCALING_ROOT/jobs.sock" >harness.log 2>&1 &
harness_pid=$!
trap 'kill "$harness_pid" "$proxy_pid" 2>/dev/null || true' EXIT
python3 verify.py
