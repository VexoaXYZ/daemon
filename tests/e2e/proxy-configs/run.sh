#!/usr/bin/env bash
# Loads a scaled app's site, as the daemon writes it for each proxy, in the
# real proxy: nginx, Apache (Debian's, with the modules the install and an
# app's first copies turn on), Caddy and Traefik, each in Docker. Every mode
# is written (HTTPS with and without a certificate, behind a tunnel, plain
# HTTP, site switches, maintenance), with traffic logs on, and two edge
# sites: one over plain HTTP to the same copies, and one with the panel's
# certificate whose copies are on other machines. Each proxy's own check
# must pass, then the proxy is started and requests to both plain HTTP
# sites must reach all three copies.
#
#   make proxy-configs
#
# Needs: docker, cargo and openssl. Everything it starts is removed when it
# exits.
set -uo pipefail

cd "$(dirname "$0")/../../.."
ROOT=$PWD
OUT=$ROOT/target-linux/proxy-configs
B=proxy-configs-backends
NGINX_IMAGE=nginx:1.27
DEBIAN_IMAGE=debian:bookworm
CADDY_IMAGE=caddy:2
TRAEFIK_IMAGE=traefik:v3
PY_IMAGE=python:3-slim

cleanup() {
    docker rm -f $B pc-nginx pc-apache pc-caddy pc-traefik >/dev/null 2>&1
    return 0
}
trap cleanup EXIT INT TERM

say() { printf '%s\n' "$*"; }
failed=0
result() { # name status
    if [ "$2" = 0 ]; then say "  PASS  $1"; else say "  FAIL  $1"; failed=1; fi
}

rm -rf "$OUT" && mkdir -p "$OUT"
say "== writing the sites"
SERVEROS_SCALED_SITES=$OUT cargo test -q -p daemon-deploy --lib -- \
    --ignored --exact proxy::tests::scaled_sites_for_the_real_proxies >"$OUT/cargo.log" 2>&1 \
    || { cat "$OUT/cargo.log"; exit 1; }
for d in "$OUT"/*/live/*/; do
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=acme.test" \
        -keyout "$d/privkey.pem" -out "$d/fullchain.pem" >/dev/null 2>&1 || exit 1
done
# The panel's certificate for the edge site names it, as a Cloudflare
# Origin CA certificate does: Traefik picks one by name.
for d in "$OUT"/*/serveros.d/*.origin/; do
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=edgeorigin.acme.test" \
        -addext "subjectAltName=DNS:edgeorigin.acme.test,DNS:*.edgeorigin.acme.test" \
        -keyout "$d/privkey.pem" -out "$d/fullchain.pem" >/dev/null 2>&1 || exit 1
done
chmod -R a+rX "$OUT"
ls "$OUT"/*/serveros.d

# Three copies of an app on 127.0.0.1:4123 to 4125, each answering with its
# port. Each proxy shares their network, so 127.0.0.1 is theirs too.
cleanup
docker run -d -q --name $B $PY_IMAGE python3 -c '
import http.server, threading
def serve(port):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = str(port).encode()
            self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        def log_message(self, *a): pass
    http.server.ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
for p in (4123, 4124, 4125): threading.Thread(target=serve, args=(p,), daemon=True).start()
threading.Event().wait()
' >/dev/null || exit 1

# The copies that answered 9 requests to a plain HTTP site.
answered() { # host
    docker exec $B python3 -c '
import sys, urllib.request
seen = set()
for _ in range(9):
    r = urllib.request.Request("http://127.0.0.1/", headers={"Host": sys.argv[1]})
    seen.add(urllib.request.urlopen(r, timeout=5).read().decode())
print(" ".join(sorted(seen)))
' "$1"
}
all_answered() { # proxy
    local got host ok=0
    for host in plain.acme.test edgeplain.acme.test; do
        for _ in $(seq 20); do
            got=$(answered $host 2>&1) && [ "$got" = "4123 4124 4125" ] && break
            sleep 1
        done
        say "  $1 sent $host to: $got"
        [ "$got" = "4123 4124 4125" ] || ok=1
    done
    return $ok
}
# Whether the proxy answers HTTPS for the edge site with the panel's
# certificate, by its fingerprint, for each name given.
serves_origin() { # proxy-dir names...
    local dir=$1 want got name ok=0; shift
    want=$(openssl x509 -noout -fingerprint -sha256 -in "$OUT/$dir/serveros.d/edgeorigin.origin/fullchain.pem")
    for name in "$@"; do
        got=""
        for _ in $(seq 10); do
            got=$(docker exec $B python3 -c '
import socket, ssl, sys
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", 443), timeout=5), server_hostname=sys.argv[1])
print(ssl.DER_cert_to_PEM_cert(s.getpeercert(True)), end="")
' "$name" 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null)
            [ "$got" = "$want" ] && break
            sleep 1
        done
        if [ "$got" = "$want" ]; then say "  $name: the panel's certificate"; else say "  $name: another certificate (${got:-none})"; ok=1; fi
    done
    return $ok
}
run() { # name image args...
    local name=$1 image=$2; shift 2
    docker run -d -q --name "$name" --network container:$B -v "$OUT:$OUT" "$image" "$@" >/dev/null
}

say ""
say "== nginx ($NGINX_IMAGE)"
cat >"$OUT/nginx/load.conf" <<EOF
include $OUT/nginx/serveros.d/*.conf;
EOF
run pc-nginx $NGINX_IMAGE sh -c "mkdir -p /var/lib/serveros-acme && cp $OUT/nginx/load.conf /etc/nginx/conf.d/default.conf && exec nginx -g 'daemon off;'"
sleep 1
docker exec pc-nginx nginx -t 2>&1 | tee "$OUT/nginx.out"
result "nginx -t" "${PIPESTATUS[0]}"
all_answered nginx; result "nginx shares requests between the copies" $?
serves_origin nginx edgeorigin.acme.test; result "nginx serves the edge site with the panel's certificate" $?
docker logs pc-nginx 2>&1 | grep -iE "emerg|error" | head
docker rm -f pc-nginx >/dev/null

say ""
say "== Apache ($DEBIAN_IMAGE, apache2 from apt)"
run pc-apache $DEBIAN_IMAGE sleep infinity
docker exec pc-apache sh -c "
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq && apt-get install -y -qq apache2 >/dev/null 2>&1 || exit 1
    a2enmod -q proxy proxy_balancer lbmethod_byrequests slotmem_shm proxy_http proxy_wstunnel headers rewrite ssl
    mkdir -p /var/lib/serveros-acme
    echo 'ServerName localhost' >>/etc/apache2/apache2.conf
    echo 'IncludeOptional $OUT/apache/serveros.d/*.conf' >>/etc/apache2/apache2.conf
    apache2 -v | head -1
" || { say "Apache didn't install"; failed=1; }
docker exec pc-apache apache2ctl configtest 2>&1 | tee "$OUT/apache.out"
result "apache2ctl configtest" "${PIPESTATUS[0]}"
docker exec pc-apache apache2ctl start 2>&1
all_answered Apache; result "Apache shares requests between the copies" $?
serves_origin apache edgeorigin.acme.test; result "Apache serves the edge site with the panel's certificate" $?
docker exec pc-apache sh -c "grep -iE 'emerg|error' /var/log/apache2/error.log | head"
docker rm -f pc-apache >/dev/null

say ""
say "== Caddy ($CADDY_IMAGE)"
cat >"$OUT/caddy/Caddyfile" <<EOF
{
	local_certs
	skip_install_trust
}
import $OUT/caddy/serveros.d/*.caddy
EOF
run pc-caddy $CADDY_IMAGE caddy run --config "$OUT/caddy/Caddyfile" --adapter caddyfile
docker exec pc-caddy caddy validate --config "$OUT/caddy/Caddyfile" --adapter caddyfile 2>&1 | tail -3 | tee "$OUT/caddy.out"
result "caddy validate" "${PIPESTATUS[0]}"
all_answered Caddy; result "Caddy shares requests between the copies" $?
serves_origin caddy edgeorigin.acme.test a.edgeorigin.acme.test; result "Caddy serves the edge site with the panel's certificate" $?
docker rm -f pc-caddy >/dev/null

say ""
say "== Traefik ($TRAEFIK_IMAGE, file provider)"
run pc-traefik $TRAEFIK_IMAGE \
    --entryPoints.web.address=:80 --entryPoints.websecure.address=:443 \
    --certificatesResolvers.serveros.acme.storage=/tmp/acme.json \
    --certificatesResolvers.serveros.acme.httpChallenge.entryPoint=web \
    --certificatesResolvers.serveros.acme.caServer=https://127.0.0.1:1/directory \
    --providers.file.directory="$OUT/traefik/serveros.d" --providers.file.watch=true \
    --api.insecure=true --log.level=INFO
all_answered Traefik; result "Traefik shares requests between the copies" $?
serves_origin traefik edgeorigin.acme.test a.edgeorigin.acme.test; result "Traefik serves the edge site with the panel's certificate" $?
docker exec $B python3 -c '
import json, urllib.request
routers = json.load(urllib.request.urlopen("http://127.0.0.1:8080/api/http/routers"))
services = json.load(urllib.request.urlopen("http://127.0.0.1:8080/api/http/services"))
bad = [r["name"] + ": " + "; ".join(r.get("error", [])) for r in routers + services if r.get("status") != "enabled"]
ours = [s for s in services if s["name"].startswith("serveros-")]
print(len(routers), "routers and", len(services), "services loaded;", len(ours), "of ours, servers:",
      sorted({len(s["loadBalancer"]["servers"]) for s in ours if "loadBalancer" in s}))
for b in bad: print("  not enabled:", b)
raise SystemExit(1 if bad or not ours else 0)
' 2>&1 | tee "$OUT/traefik.out"
result "Traefik loads every router and service" "${PIPESTATUS[0]}"
# Certificate errors are expected: there's no ACME server here.
docker logs pc-traefik 2>&1 | grep -i "level=error\|ERR" | grep -viE "acme|certificate|resolver" | head
docker rm -f pc-traefik >/dev/null

say ""
if [ $failed = 0 ]; then say "every proxy loaded the scaled sites"; else say "a proxy failed"; fi
exit $failed
