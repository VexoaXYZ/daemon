#!/usr/bin/env bash
# End-to-end test for scaling: a machine in Docker with real Docker, real
# Caddy and the daemon's own Deployer (the deploy-harness example), an app
# deployed behind Caddy, and steady load on its domain the whole time it's
# scaled up, scaled down, deployed again and rolled back. Every request
# must be answered with 200: the test fails on a single one that isn't.
#
#   make e2e-scaling
#
# Needs: docker, jq, and network access from the machine (Docker's apt
# repository, Docker Hub). Everything it creates is removed when it exits.
set -uo pipefail

cd "$(dirname "$0")/../../.."
ROOT=$PWD
HERE=tests/e2e/scaling
OUT=$ROOT/target-linux/e2e-scaling
PREFIX=e2e-scaling
M=$PREFIX-machine
SOCK=/run/sosdeploy.sock
RESULTS=$OUT/results.txt
SCENARIO=""
DOMAIN=app.test

command -v jq >/dev/null || { echo "jq is needed" >&2; exit 2; }

cleanup() {
    docker rm -f -v $M >/dev/null 2>&1
    return 0
}
trap cleanup EXIT INT TERM

say() { printf '%s\n' "$*"; }
m() { docker exec $M "$@"; }
msh() { docker exec $M sh -c "$*"; }

scenario() {
    SCENARIO=$1
    say ""
    say "---- scenario $1: $2"
}

record() { echo "$SCENARIO|$1|$2" >>"$RESULTS"; }

check() {
    local name=$1; shift
    if "$@" >"$OUT/last.out" 2>&1; then
        say "  PASS  $name"
        record PASS "$name"
    else
        say "  FAIL  $name"
        sed 's/^/        | /' "$OUT/last.out" | tail -20
        record FAIL "$name"
    fi
}

job() {
    local answer
    answer=$(printf '%s\n' "$1" | docker exec -i $M socat -t 3600 -T 3600 - UNIX-CONNECT:$SOCK)
    printf '%s\n' "$answer" >>"$OUT/answers.jsonl"
    printf '%s\n' "$answer"
}

state_is() { [ "$(printf '%s' "$2" | jq -r .state)" = "$1" ] || { printf '%s\n' "$2" | jq -c '{state, error, log: (.log[-30:])}'; return 1; }; }
succeeded() { state_is succeeded "$1"; }
failed() { state_is failed "$1"; }
field_is() {
    local got
    got=$(printf '%s' "$1" | jq -r "$2")
    [ "$got" = "$3" ] || { echo "$2 is $got, wanted $3"; return 1; }
}
json_has() { printf '%s' "$1" | jq -r "$2" | grep -qF -- "$3" || { echo "$2 doesn't have $3"; printf '%s' "$1" | jq -r "$2"; return 1; }; }
log_has() { printf '%s' "$1" | jq -r '.log[]' | grep -F -- "$2" >/dev/null || { echo "the log never says: $2"; printf '%s' "$1" | jq -r '.log[-20:][]'; return 1; }; }
running_copies() { msh "docker ps --filter label=com.serveros.app=$1 --format '{{.Names}}' | grep -cE -- '-[0-9a-f]{12}-c[0-9]+\$'"; }
copies_are() { local got; got=$(running_copies "$1"); [ "$got" = "$2" ] || { echo "$got copies of $1 run, wanted $2"; m docker ps -a; return 1; }; }
site_has() { m grep -F -- "$1" /etc/caddy/serveros.d/web.caddy || { m cat /etc/caddy/serveros.d/web.caddy; return 1; }; }
serves() { # text
    local body
    body=$(m curl -fsS --max-time 5 -H "Host: $DOMAIN" http://127.0.0.1/ 2>&1) && printf '%s' "$body" | grep -qF -- "$1" || { echo "the site answered: $body"; return 1; }
}

health='{"path":"/up","expected_status":200,"timeout_secs":5,"retries":10,"interval_secs":1}'

deploy_json() { # service commit extra-json
    jq -cn --arg s "$1" --arg r "file:///srv/fixtures/web" --arg c "$2" --arg d "$DOMAIN" --argjson h "$health" --argjson x "${3:-{\}}" \
        '{type:"deploy",service:$s,repo:$r,commit:$c,port:8000,health:$h,domains:[$d],https:false,
          build:{method:"dockerfile"},snapshot_before:false} + $x'
}
scale_json() { jq -cn --arg s "$1" --argjson n "$2" '{type:"scale",service:$s,replicas:$n,drain_secs:5}'; }

# Load on the site from inside the machine until stop_load.
start_load() { # name
    LOAD=$1
    rm -f "$OUT/load-$LOAD.json"
    m rm -f /tmp/stop-load /tmp/load-$LOAD.json
    docker exec -d $M python3 /usr/local/bin/load.py $DOMAIN /tmp/load-$LOAD.json /tmp/stop-load 16
    sleep 3
}
stop_load() {
    m touch /tmp/stop-load
    for _ in $(seq 60); do m test -f /tmp/load-$LOAD.json && break; sleep 1; done
    docker cp $M:/tmp/load-$LOAD.json "$OUT/load-$LOAD.json" >/dev/null
    jq -c '{requests, ok, failed, retried, statuses, copies: (.copies | length), versions}' "$OUT/load-$LOAD.json"
}
no_failed_requests() { # name
    local f=$OUT/load-$1.json
    jq -e '.requests > 200 and .failed == 0' "$f" >/dev/null || { jq '{requests, failed, statuses, failures}' "$f"; return 1; }
}
answered_by_at_least() { # name n
    jq -e --argjson n "$2" '(.copies | length) >= $n' "$OUT/load-$1.json" >/dev/null || { jq .copies "$OUT/load-$1.json"; return 1; }
}

# ------------------------------------------------------------------ setup

mkdir -p "$OUT"
: >"$OUT/answers.jsonl"
: >"$RESULTS"

say "== building the machine image"
docker build -q -t serveros-e2e-scaling-machine $HERE >/dev/null || exit 1
ARCH=$(docker image inspect -f '{{.Architecture}}' serveros-e2e-scaling-machine)

say "== building deploy-harness for linux/$ARCH (cached in target-linux/e2e-$ARCH)"
docker run --rm --platform linux/$ARCH \
    -v "$ROOT":/src \
    -v "$HOME/.cargo/registry":/usr/local/cargo/registry \
    -w /src -e CARGO_TARGET_DIR=/src/target-linux/e2e-$ARCH \
    -e CARGO_INCREMENTAL=0 -e CARGO_PROFILE_DEV_DEBUG=0 \
    rust:1-bookworm cargo build -q -p daemon-deploy --example deploy-harness || exit 1
HARNESS=$ROOT/target-linux/e2e-$ARCH/debug/examples/deploy-harness

# The machine's memory as the daemon reads it, so scenario 8 can leave it
# short without starving the build box: written in place, never replaced,
# since it's bind-mounted over /proc/meminfo.
MEMINFO=$OUT/meminfo
memory() { # total-mb available-mb
    printf 'MemTotal:       %d kB\nMemFree:        %d kB\nMemAvailable:   %d kB\n' $(($1 * 1024)) $(($2 * 1024)) $(($2 * 1024)) >"$MEMINFO"
}
memory 16384 12288

say "== starting the machine"
cleanup
docker run -d --privileged --name $M --hostname machine \
    -v "$MEMINFO":/proc/meminfo:ro \
    -v /var/lib/docker -v /var/lib/containerd \
    -v "$HARNESS":/opt/deploy-harness:ro \
    serveros-e2e-scaling-machine >/dev/null || exit 1
for _ in $(seq 60); do m test -S $SOCK 2>/dev/null && break; sleep 1; done
m test -S $SOCK || { say "the harness didn't start"; docker logs $M; exit 1; }

say "== installing Docker with the docker_install job"
answer=$(job '{"type":"docker_install"}')
succeeded "$answer" >/dev/null || { say "Docker didn't install"; printf '%s\n' "$answer" | jq -c .; exit 1; }
for _ in $(seq 60); do m docker info >/dev/null 2>&1 && break; sleep 1; done

say "== making the fixture repository: two commits, version one and two"
docker cp $HERE/fixtures $M:/srv/fixtures >/dev/null || exit 1
msh "cd /srv/fixtures/web && git init -q -b main && git add -A \
    && git -c user.name=e2e -c user.email=e2e@example.com commit -qm one && git rev-parse HEAD" >"$OUT/commit-one" || exit 1
msh "cd /srv/fixtures/web && echo two >version && git -c user.name=e2e -c user.email=e2e@example.com commit -qam two && git rev-parse HEAD" >"$OUT/commit-two" || exit 1
ONE=$(cat "$OUT/commit-one"); TWO=$(cat "$OUT/commit-two")

# --------------------------------------------------------------- scenarios

scenario 1 "an app deployed behind Caddy runs as one copy"
answer=$(job "$(deploy_json web "$ONE")")
check "it deploys" succeeded "$answer"
check "as one copy" field_is "$answer" .result.replicas 1
check "Caddy serves it" serves "one "
check "its site has no copies" sh -c "! docker exec $M grep -q copies= /etc/caddy/serveros.d/web.caddy"

scenario 2 "scaling up under load: 1 to 4 copies"
start_load up
answer=$(job "$(scale_json web 4)")
check "it scales" succeeded "$answer"
check "to 4 copies" field_is "$answer" .result.replicas 4
check "starting 3" field_is "$answer" '.result.started | length' 3
check "each checked before the proxy sends it anything" log_has "$answer" "web runs as 4 copies now, and the proxy shares requests between them"
check "the memory it had is in the result" field_is "$answer" '.result.memory.available_mb > 0' true
check "Caddy's site sends requests to all 4" site_has "lb_policy round_robin"
check "3 copies run beside the release" copies_are web 3
sleep 8
stop_load up
check "no request failed while scaling up" no_failed_requests up
check "requests reached all 4 copies" answered_by_at_least up 4

scenario 3 "scaling down under load: 4 to 2, drained first"
start_load down
answer=$(job "$(scale_json web 2)")
check "it scales" succeeded "$answer"
check "to 2 copies" field_is "$answer" .result.replicas 2
check "stopping 2" field_is "$answer" '.result.stopped | length' 2
check "taken out of the proxy before they stop" log_has "$answer" "taking"
check "and given time to finish" log_has "$answer" "seconds to finish their requests before they stop"
check "1 copy runs beside the release" copies_are web 1
sleep 3
stop_load down
check "no request failed while scaling down" no_failed_requests down

scenario 4 "a deploy under load keeps the app's 2 copies"
start_load deploy
answer=$(job "$(deploy_json web "$TWO")")
check "it deploys" succeeded "$answer"
check "the new release runs as 2 copies" field_is "$answer" .result.replicas 2
check "and the old one's copy is gone" copies_are web 1
check "version two serves" serves "two "
sleep 3
stop_load deploy
check "no request failed while deploying" no_failed_requests deploy
check "both versions answered during the deploy" jq -e '.versions.one > 0 and .versions.two > 0' "$OUT/load-deploy.json"

scenario 5 "a rollback under load keeps the app's 2 copies"
start_load rollback
answer=$(job "$(jq -cn '{type:"rollback",service:"web"}')")
check "it rolls back" succeeded "$answer"
check "to 2 copies" field_is "$answer" .result.replicas 2
check "version one serves" serves "one "
check "1 copy runs beside the release" copies_are web 1
sleep 3
stop_load rollback
check "no request failed while rolling back" no_failed_requests rollback

scenario 6 "scaling is refused while a deploy runs, and the app is left as it is"
answer_file=$OUT/deploy-during.json
( job "$(deploy_json web "$TWO" '{"build":{"method":"dockerfile","no_cache":true}}')" >"$answer_file" ) &
DEPLOYING=$!
sleep 2
answer=$(job "$(scale_json web 3)")
check "the scale is refused" failed "$answer"
check "saying a deploy is running" json_has "$answer" .error.message "is running, so it wasn't scaled"
wait $DEPLOYING
check "the deploy went on" succeeded "$(cat "$answer_file")"
check "with the app's 2 copies" field_is "$(cat "$answer_file")" .result.replicas 2

scenario 6b "a copy that died is replaced by scaling to the same count"
dead=$(msh "docker ps --filter label=com.serveros.app=web --format '{{.Names}}' | grep -E -- '-[0-9a-f]{12}-c[0-9]+\$' | head -1")
m docker rm -f "$dead" >/dev/null
check "the copy is gone" copies_are web 0
start_load repair
answer=$(job "$(scale_json web 2)")
check "it scales" succeeded "$answer"
check "saying the dead copy is taken out of the proxy" log_has "$answer" "isn't running: taking it out of the proxy"
check "starting 1 in its place" field_is "$answer" '.result.started | length' 1
check "to 2 copies" field_is "$answer" .result.replicas 2
check "1 copy runs beside the release" copies_are web 1
sleep 3
stop_load repair
check "requests reached both copies" answered_by_at_least repair 2

scenario 6c "a proxy that disagrees with the ledger is pointed back at the copies on record"
# As a scale cut off between the proxy and the ledger leaves it: the site
# lists a copy the ledger doesn't have.
msh "sed -i '/ServerOS site:/s/ copies=\([0-9,]*\)/ copies=\1,29999/' /etc/caddy/serveros.d/web.caddy"
check "the site lists a copy that isn't there" site_has ",29999"
answer=$(job "$(scale_json web 2)")
check "it scales" succeeded "$answer"
check "saying the proxy is pointed at its copies" log_has "$answer" "pointing it at its copies"
check "the site no longer lists it" sh -c "! docker exec $M grep -q 29999 /etc/caddy/serveros.d/web.caddy"
check "Caddy serves it" serves "two "

scenario 7 "apps that aren't safe to copy are refused"
answer=$(job "$(deploy_json data "$ONE" '{"volumes":[{"name":"files","path":"/files"}],"domains":["data.test"]}')")
check "an app with a volume deploys" succeeded "$answer"
answer=$(job "$(scale_json data 2)")
check "its scale is refused" failed "$answer"
check "saying copies would share its data" json_has "$answer" .error.message "copies of it would share it"
check "it still runs as one" sh -c "[ \"\$(docker exec $M docker ps --filter label=com.serveros.app=data --format '{{.Names}}' | wc -l)\" = 1 ]"
answer=$(job "$(deploy_json nocheck "$ONE" '{"health":null,"domains":["nocheck.test"]}')")
check "an app with no health check deploys" succeeded "$answer"
answer=$(job "$(scale_json nocheck 2)")
check "its scale is refused" failed "$answer"
check "saying it has no health check" json_has "$answer" .error.message "has no health check"

scenario 8 "never more copies than the machine has memory for"
# It runs as 2. 4 GB, of which 600 MB is free and 409 MB is kept for
# everything else: copies of this small app count 64 MB each, so 2 more fit.
memory 4096 600
answer=$(job "$(scale_json web 6)")
check "it scales as far as memory goes" succeeded "$answer"
check "to 4 copies, not 6" field_is "$answer" .result.replicas 4
check "saying why" json_has "$answer" .result.note "so only 2 fit"
check "3 copies run beside the release" copies_are web 3
memory 4096 450
answer=$(job "$(scale_json web 5)")
check "with no room for one more, it's refused" failed "$answer"
check "for memory" field_is "$answer" .error.phase memory
check "saying none fit" json_has "$answer" .error.message "none fit"
check "and nothing changed" copies_are web 3

scenario 8a "a rollback without memory for all its copies runs as many as fit"
# 600 MB free leaves room for 2 of the 3 copies the live release runs.
# Before 8b: a failed deploy of a commit replaces the release kept for a
# rollback, so there would be nothing to roll back to.
memory 4096 600
start_load tight
answer=$(job "$(jq -cn '{type:"rollback",service:"web"}')")
check "it rolls back" succeeded "$answer"
check "as 3 copies, not 4" field_is "$answer" .result.replicas 3
check "saying why" json_has "$answer" .result.replicas_note "It was rolled back as 3 copies"
check "version one serves" serves "one "
check "2 copies run beside the release" copies_are web 2
sleep 3
stop_load tight
check "no request failed while rolling back" no_failed_requests tight
memory 4096 450

scenario 8b "a deploy without memory for all its copies fails and leaves the live release serving"
answer=$(job "$(deploy_json web "$TWO")")
check "the deploy fails" failed "$answer"
check "for memory" field_is "$answer" .error.phase memory
check "saying the live release was left serving" json_has "$answer" .error.message "left serving"
check "its 2 copies still run" copies_are web 2
check "version one still serves" serves "one "
memory 16384 12288

scenario 9 "back to one copy"
start_load one
answer=$(job "$(scale_json web 1)")
check "it scales down to one" field_is "$answer" .result.replicas 1
check "no copies run" copies_are web 0
check "Caddy's site has one upstream again" sh -c "! docker exec $M grep -q copies= /etc/caddy/serveros.d/web.caddy"
sleep 2
stop_load one
check "no request failed" no_failed_requests one

scenario 10 "a restarted daemon removes a copy nothing knows of and keeps the live ones"
answer=$(job "$(scale_json web 3)")
check "it scales to 3" field_is "$answer" .result.replicas 3
release=$(printf '%s' "$answer" | jq -r '.result.copies[0].container' | sed 's/-c[0-9]*$//')
stray=$release-c9
# As a daemon stopped partway through a scale leaves one: the app's label,
# named as a copy, on a port the proxy doesn't send to, not in the ledger.
image=$(m docker inspect -f '{{.Image}}' "$release")
check "a stray copy runs" m docker run -d --name "$stray" --label com.serveros.app=web -p 127.0.0.1:29990:8000 "$image"
start_load restart
m pkill -x deploy-harness
for _ in $(seq 30); do m pgrep -x deploy-harness >/dev/null || break; sleep 1; done
m rm -f $SOCK
docker exec -d $M sh -c "/opt/deploy-harness serve --socket $SOCK >>/var/log/harness.out 2>&1"
for _ in $(seq 60); do m test -S $SOCK 2>/dev/null && break; sleep 1; done
for _ in $(seq 60); do m docker inspect "$stray" >/dev/null 2>&1 || break; sleep 1; done
check "the daemon is back" m test -S $SOCK
check "the stray is removed" sh -c "! docker exec $M docker inspect $stray >/dev/null 2>&1"
check "saying so" m grep -F "$stray" /var/log/harness.out
check "the live copies are kept" copies_are web 2
check "and still serve" serves "one "
sleep 3
stop_load restart
check "no request failed while the daemon restarted" no_failed_requests restart
check "requests reached all 3 copies" answered_by_at_least restart 3

m cat /var/log/harness.out >"$OUT/harness.out" 2>&1
m cat /var/log/caddy.log >"$OUT/caddy.log" 2>&1
cleanup

# ----------------------------------------------------------------- results

say ""
say "======== results"
failed_any=0
for s in 1 2 3 4 5 6 6b 6c 7 8 8a 8b 9 10; do
    if grep -q "^$s|FAIL|" "$RESULTS"; then
        printf '  scenario %-3s FAIL\n' "$s"; failed_any=1
    elif grep -q "^$s|PASS|" "$RESULTS"; then
        printf '  scenario %-3s pass\n' "$s"
    fi
done
say ""
say "load: $(cat "$OUT"/load-*.json | jq -s '{requests: (map(.requests) | add), failed: (map(.failed) | add), retried: (map(.retried) | add)}' -c)"
say "$(grep -c '|PASS|' "$RESULTS") checks passed, $(grep -c '|FAIL|' "$RESULTS") failed; details in $RESULTS"
exit $failed_any
