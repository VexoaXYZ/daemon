#!/bin/sh
# As the deploy test's machine: dockerd whenever it's installed and not
# running, Caddy started as its unit would, and the deploy harness.
mkdir -p /etc/caddy
# Debian's own Caddyfile serves a page on :80; ServerOS adds its import.
systemctl start caddy
(
    while true; do
        if command -v dockerd >/dev/null 2>&1 && ! pgrep -x dockerd >/dev/null 2>&1; then
            dockerd --log-level=warn >>/var/log/dockerd.log 2>&1 &
        fi
        sleep 1
    done
) &
if [ -x /opt/deploy-harness ]; then
    /opt/deploy-harness serve --socket /run/sosdeploy.sock >/var/log/harness.out 2>&1 &
fi
touch /run/machine-ready
exec sleep infinity
