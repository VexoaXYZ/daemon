#!/usr/bin/env bash
# End-to-end test for an app's copies on other machines: three machines in
# Docker (a, b and c), each with its own Docker and the daemon's own
# Deployer and Networks code (the deploy-harness and network-harness
# examples), joined over real WireGuard as a project's network. a serves
# the app's domain with real Caddy; b and c run copies for it, which a
# reaches over the network. Steady load goes through a's Caddy the whole
# time copies are added on other machines, taken away, moved to a new
# version, and one machine is switched off. Every request must be answered
# with 200: the test fails on a single one that isn't.
#
# Jobs are sent in the order the panel sends them (AppNodes): start copies
# on a machine, offer their ports on the network, add them to a's proxy;
# take them out of a's proxy before scaling down; start a new version
# beside the old, offer it, swap, retire the old. c also serves the domain
# itself for a while, as an edge proxy, and a new version staged on b is
# called off before a's proxy moves to it.
#
#   make e2e-multi
#
# Needs: docker with WireGuard in its kernel, jq, and network access from
# the machines (Docker's apt repository, Docker Hub, Debian for
# wireguard-tools). Everything it creates is removed when it exits.
set -uo pipefail

cd "$(dirname "$0")/../../.."
ROOT=$PWD
HERE=tests/e2e/multi
IMAGE_DIR=tests/e2e/scaling
OUT=$ROOT/target-linux/e2e-multi
PREFIX=e2e-multi
WAN=$PREFIX-wan
WAN_SUBNET=172.31.251.0/24
NET=t3stmulti01
DEPLOY_SOCK=/run/sosdeploy.sock
NET_SOCK=/run/sosnet.sock
RESULTS=$OUT/results.txt
SCENARIO=""
DOMAIN=app.test

declare -A WAN_IP=([a]=172.31.251.11 [b]=172.31.251.12 [c]=172.31.251.13)
declare -A ADDR=([a]=10.64.9.2 [b]=10.64.9.3 [c]=10.64.9.4)
declare -A KEY

command -v jq >/dev/null || { echo "jq is needed" >&2; exit 2; }

cleanup() {
    docker rm -f -v $PREFIX-a $PREFIX-b $PREFIX-c >/dev/null 2>&1
    docker network rm $WAN >/dev/null 2>&1
    return 0
}
trap cleanup EXIT INT TERM

say() { printf '%s\n' "$*"; }
m() { local who=$1; shift; docker exec $PREFIX-$who "$@"; }
msh() { local who=$1; shift; docker exec $PREFIX-$who sh -c "$*"; }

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

# job MACHINE JSON (deploy socket) / netjob MACHINE JSON (network socket)
job() {
    local answer
    answer=$(printf '%s\n' "$2" | docker exec -i $PREFIX-$1 socat -t 3600 -T 3600 - UNIX-CONNECT:$DEPLOY_SOCK)
    printf '%s %s\n' "$1" "$answer" >>"$OUT/answers.jsonl"
    printf '%s\n' "$answer"
}
netjob() {
    local answer
    answer=$(printf '%s\n' "$2" | docker exec -i $PREFIX-$1 socat -t 600 -T 600 - UNIX-CONNECT:$NET_SOCK)
    printf '%s net %s\n' "$1" "$answer" >>"$OUT/answers.jsonl"
    printf '%s\n' "$answer"
}

state_is() { [ "$(printf '%s' "$2" | jq -r .state)" = "$1" ] || { printf '%s\n' "$2" | jq -c '{state, error, log: (.log[-30:])}'; return 1; }; }
succeeded() { state_is succeeded "$1"; }
field_is() {
    local got
    got=$(printf '%s' "$1" | jq -r "$2")
    [ "$got" = "$3" ] || { echo "$2 is $got, wanted $3"; return 1; }
}
must() { # name answer: stop the run when a step the rest needs didn't work
    if ! succeeded "$2" >"$OUT/last.out" 2>&1; then
        say "  FAIL  $1 (stopping)"; sed 's/^/        | /' "$OUT/last.out"; record FAIL "$1"; finish
    fi
}
# The local ports a deploy or scale answered with: its own container's, then its copies'.
ports_of() { printf '%s' "$1" | jq -r '[.result.port] + [.result.copies[]?.port] | map(select(. != null)) | join(" ")'; }
running_on() { msh "$1" "docker ps --filter label=com.serveros.app=web --format '{{.Names}}' | wc -l"; }
running_is() { local got; got=$(running_on "$1"); [ "$got" = "$2" ] || { echo "$got containers of web run on $1, wanted $2"; m "$1" docker ps -a; return 1; }; }
site_has() { m a grep -F -- "$1" /etc/caddy/serveros.d/web.caddy || { m a cat /etc/caddy/serveros.d/web.caddy; return 1; }; }
site_lacks() { ! m a grep -F -- "$1" /etc/caddy/serveros.d/web.caddy; }
json_has() { printf '%s' "$1" | jq -r "$2" | grep -qF -- "$3" || { echo "$2 doesn't have $3"; printf '%s' "$1" | jq -r "$2"; return 1; }; }

health='{"path":"/up","expected_status":200,"timeout_secs":5,"retries":10,"interval_secs":1}'
entry_deploy() { # commit
    jq -cn --arg c "$1" --arg d "$DOMAIN" --argjson h "$health" \
        '{type:"deploy",service:"web",repo:"file:///srv/fixtures/web",commit:$c,port:8000,health:$h,domains:[$d],https:false,build:{method:"dockerfile"},snapshot_before:false}'
}
node_deploy() { # commit replicas keep_previous: as AppNodes sends it
    jq -cn --arg c "$1" --argjson n "$2" --argjson k "$3" --argjson h "$health" \
        '{type:"deploy",service:"web",repo:"file:///srv/fixtures/web",commit:$c,port:8000,health:$h,build:{method:"dockerfile"},snapshot_before:false,elsewhere:true,keep_previous:$k,replicas:$n}'
}
node_scale() { jq -cn --argjson n "$1" '{type:"scale",service:"web",replicas:$n,drain_secs:5,elsewhere:true}'; }
upstreams() { # address:port ...
    jq -cn --args '{type:"upstreams",service:"web",remote:$ARGS.positional}' "$@"
}

# The network on one machine, with every other one as a peer, offering
# `ports` (a space-separated list) on its address.
EXPOSE_b=""; EXPOSE_c=""; EXPOSE_a=""
network_up() { # machine
    local who=$1 var="EXPOSE_$1" peers="[]" other
    for other in a b c; do
        [ "$other" = "$who" ] && continue
        [ -n "${KEY[$other]:-}" ] || continue
        peers=$(jq -c --arg k "${KEY[$other]}" --arg a "${ADDR[$other]}/32" --arg e "${WAN_IP[$other]}:51820" \
            '. + [{public_key:$k, address:$a, endpoint:$e}]' <<<"$peers")
    done
    local expose
    expose=$(jq -cn --arg p "${!var}" '$p | split(" ") | map(select(. != "")) | map({port: tonumber, target: ("127.0.0.1:" + .)})')
    local answer
    answer=$(netjob "$who" "$(jq -cn --arg n "$NET" --arg a "${ADDR[$who]}/24" --argjson p "$peers" --argjson x "$expose" \
        '{type:"network",network:$n,action:"up",address:$a,listen_port:51820,peers:$p,expose:$x}')")
    if [ "$(printf '%s' "$answer" | jq -r .state)" = succeeded ]; then
        KEY[$who]=$(printf '%s' "$answer" | jq -r .result.public_key)
    fi
    printf '%s\n' "$answer"
}
addresses() { # machine ports... -> address:port ...
    local who=$1; shift
    local p
    for p in "$@"; do printf '%s:%s ' "${ADDR[$who]}" "$p"; done
}

# Load on the site through a's Caddy, from a itself.
start_load() {
    LOAD=$1
    rm -f "$OUT/load-$LOAD.json"
    m a rm -f /tmp/stop-load /tmp/load-$LOAD.json
    docker exec -d $PREFIX-a python3 /usr/local/bin/load.py $DOMAIN /tmp/load-$LOAD.json /tmp/stop-load 16
    sleep 3
}
stop_load() {
    m a touch /tmp/stop-load
    for _ in $(seq 60); do m a test -f /tmp/load-$LOAD.json && break; sleep 1; done
    docker cp $PREFIX-a:/tmp/load-$LOAD.json "$OUT/load-$LOAD.json" >/dev/null
    jq -c '{requests, ok, failed, retried, statuses, copies: (.copies | length), versions}' "$OUT/load-$LOAD.json"
}
no_failed_requests() {
    jq -e '.requests > 200 and .failed == 0' "$OUT/load-$1.json" >/dev/null || { jq '{requests, failed, statuses, failures}' "$OUT/load-$1.json"; return 1; }
}
# Hostnames of the containers of web running on a machine (what the page names).
hosts_on() { msh "$1" "docker ps --filter label=com.serveros.app=web --format '{{.ID}}'" | cut -c1-12; }
answered_from() { # load machine: some answers came from that machine's copies
    local h
    for h in $(hosts_on "$2"); do
        jq -e --arg h "$h" '.copies[$h] // 0 | . > 0' "$OUT/load-$1.json" >/dev/null && return 0
    done
    echo "no answers from $2's copies: $(hosts_on "$2" | tr '\n' ' ')"; jq .copies "$OUT/load-$1.json"
    return 1
}
only_version() { jq -e --arg v "$2" '.versions | keys == [$v]' "$OUT/load-$1.json" >/dev/null || { jq .versions "$OUT/load-$1.json"; return 1; }; }

finish() {
    for who in a b c; do m $who cat /var/log/harness.out >"$OUT/harness-$who.out" 2>&1; done
    m a cat /var/log/caddy.log >"$OUT/caddy.log" 2>&1
    cleanup
    say ""
    say "======== results"
    local failed_any=0 s
    for s in $(cut -d'|' -f1 "$RESULTS" | uniq); do
        if grep -q "^$s|FAIL|" "$RESULTS"; then printf '  scenario %-3s FAIL\n' "$s"; failed_any=1
        else printf '  scenario %-3s pass\n' "$s"; fi
    done
    say ""
    say "load: $(cat "$OUT"/load-*.json 2>/dev/null | jq -s '{requests: (map(.requests) | add), failed: (map(.failed) | add), retried: (map(.retried) | add)}' -c)"
    say "$(grep -c '|PASS|' "$RESULTS") checks passed, $(grep -c '|FAIL|' "$RESULTS") failed; details in $RESULTS"
    exit $failed_any
}

# ------------------------------------------------------------------ setup

mkdir -p "$OUT"
: >"$OUT/answers.jsonl"
: >"$RESULTS"
rm -f "$OUT"/load-*.json

say "== building the machine image"
docker build -q -t serveros-e2e-scaling-machine $IMAGE_DIR >/dev/null || exit 1
ARCH=$(docker image inspect -f '{{.Architecture}}' serveros-e2e-scaling-machine)

say "== building deploy-harness and network-harness for linux/$ARCH"
docker run --rm --platform linux/$ARCH \
    -v "$ROOT":/src \
    -v "$HOME/.cargo/registry":/usr/local/cargo/registry \
    -w /src -e CARGO_TARGET_DIR=/src/target-linux/e2e-$ARCH \
    -e CARGO_INCREMENTAL=0 -e CARGO_PROFILE_DEV_DEBUG=0 \
    rust:1-bookworm sh -c 'cargo build -q -p daemon-deploy --example deploy-harness && cargo build -q -p daemon-network --example network-harness' || exit 1
BIN=$ROOT/target-linux/e2e-$ARCH/debug/examples

# Each machine's memory as the daemon reads it, so scenario 6b can leave b
# short: written in place, never replaced, since it's bind-mounted over
# /proc/meminfo.
memory() { # machine total-mb available-mb
    printf 'MemTotal:       %d kB\nMemFree:        %d kB\nMemAvailable:   %d kB\n' $(($2 * 1024)) $(($3 * 1024)) $(($3 * 1024)) >"$OUT/meminfo-$1"
}

say "== starting machines a, b and c"
cleanup
docker network create --subnet $WAN_SUBNET $WAN >/dev/null || exit 1
for who in a b c; do
    memory $who 16384 12288
    docker run -d --privileged --name $PREFIX-$who --hostname machine-$who \
        --network $WAN --ip ${WAN_IP[$who]} \
        -v "$OUT/meminfo-$who":/proc/meminfo:ro \
        -v /var/lib/docker -v /var/lib/containerd \
        -v "$BIN/deploy-harness":/opt/deploy-harness:ro \
        -v "$BIN/network-harness":/opt/network-harness:ro \
        serveros-e2e-scaling-machine >/dev/null || exit 1
done
for who in a b c; do
    for _ in $(seq 60); do m $who test -S $DEPLOY_SOCK 2>/dev/null && break; sleep 1; done
    m $who test -S $DEPLOY_SOCK || { say "the deploy harness on $who didn't start"; exit 1; }
    msh $who "nohup /opt/network-harness serve --state /var/lib/serveros-net --firewall none --socket $NET_SOCK >>/var/log/harness.out 2>&1 &"
    for _ in $(seq 30); do m $who test -S $NET_SOCK && break; sleep 0.5; done
    m $who test -S $NET_SOCK || { say "the network harness on $who didn't start"; exit 1; }
done

say "== installing Docker on each machine with the docker_install job"
for who in a b c; do ( job $who '{"type":"docker_install"}' >"$OUT/docker-$who.json" ) & done
wait
for who in a b c; do
    succeeded "$(cat "$OUT/docker-$who.json")" >/dev/null || { say "Docker didn't install on $who"; cat "$OUT/docker-$who.json"; exit 1; }
    for _ in $(seq 60); do m $who docker info >/dev/null 2>&1 && break; sleep 1; done
done

say "== the same repository, two commits, on every machine"
docker cp $IMAGE_DIR/fixtures $PREFIX-a:/srv/fixtures >/dev/null || exit 1
msh a "cd /srv/fixtures/web && git init -q -b main && git add -A \
    && git -c user.name=e2e -c user.email=e2e@example.com commit -qm one && git rev-parse HEAD" >"$OUT/commit-one" || exit 1
msh a "cd /srv/fixtures/web && echo two >version && git -c user.name=e2e -c user.email=e2e@example.com commit -qam two && git rev-parse HEAD" >"$OUT/commit-two" || exit 1
ONE=$(cat "$OUT/commit-one"); TWO=$(cat "$OUT/commit-two")
msh a "tar -C /srv -cf /tmp/fixtures.tar fixtures" && docker cp $PREFIX-a:/tmp/fixtures.tar "$OUT/fixtures.tar" >/dev/null
for who in b c; do docker cp "$OUT/fixtures.tar" $PREFIX-$who:/tmp/fixtures.tar >/dev/null && msh $who "tar -C /srv -xf /tmp/fixtures.tar"; done

# --------------------------------------------------------------- scenarios

scenario 1 "a project network between the three machines"
for who in a b c; do network_up $who >/dev/null; done   # keys first
for who in a b c; do answer=$(network_up $who); check "$who is on the network with the others as peers" succeeded "$answer"; done
check "a reaches b over WireGuard" m a ping -c1 -W3 ${ADDR[b]}
check "a reaches c over WireGuard" m a ping -c1 -W3 ${ADDR[c]}

scenario 2 "the app on a, behind Caddy"
answer=$(job a "$(entry_deploy "$ONE")")
must "it deploys on a" "$answer"
check "as one copy" field_is "$answer" .result.replicas 1
check "Caddy on a serves it" sh -c "docker exec $PREFIX-a curl -fsS -H 'Host: $DOMAIN' http://127.0.0.1/ | grep -q '^one '"

scenario 3 "2 copies on b, under load"
start_load add-b
answer=$(job b "$(node_deploy "$ONE" 2 false)")
must "b starts 2 copies for a's proxy" "$answer"
check "with no domain or proxy of its own" sh -c "! docker exec $PREFIX-b test -e /etc/caddy/serveros.d/web.caddy"
B_PORTS=$(ports_of "$answer")
check "b answers with 2 ports" sh -c "[ \$(echo $B_PORTS | wc -w) = 2 ]"
EXPOSE_b=$B_PORTS
check "b offers them on the network" succeeded "$(network_up b)"
check "a reaches b's copy over the network" m a curl -fsS --max-time 5 http://${ADDR[b]}:${B_PORTS%% *}/up
# Private, but not on a network a is in (10.64.9.0/24), and a itself.
for off in 10.64.10.3:${B_PORTS%% *} 192.168.1.3:${B_PORTS%% *} ${ADDR[a]}:${B_PORTS%% *}; do
    answer=$(job a "$(upstreams "$off")")
    check "a refuses $off, not another machine on its network" state_is failed "$answer"
    check "saying so" json_has "$answer" .error.message "project network"
done
check "a's site still sends to nothing else" site_lacks "remote="
answer=$(job a "$(upstreams $(addresses b $B_PORTS))")
check "a's proxy sends to b's copies too" succeeded "$answer"
check "a's site lists b's copies" site_has "remote=${ADDR[b]}:"
sleep 8
stop_load add-b
check "no request failed while adding copies on b" no_failed_requests add-b
check "b's copies answered requests" answered_from add-b b

scenario 4 "1 copy on c too, and a scales itself to 2"
start_load add-c
answer=$(job c "$(node_deploy "$ONE" 1 false)")
must "c starts 1 copy" "$answer"
C_PORTS=$(ports_of "$answer")
EXPOSE_c=$C_PORTS
check "c offers it on the network" succeeded "$(network_up c)"
check "a's proxy sends to b and c" succeeded "$(job a "$(upstreams $(addresses b $B_PORTS) $(addresses c $C_PORTS))")"
answer=$(job a '{"type":"scale","service":"web","replicas":2,"drain_secs":5}')
check "a scales to 2 itself" field_is "$answer" .result.replicas 2
check "and keeps sending to the other machines" site_has "${ADDR[c]}:$C_PORTS"
sleep 8
stop_load add-c
check "no request failed" no_failed_requests add-c
check "c's copy answered requests" answered_from add-c c
check "so did b's" answered_from add-c b

scenario 5 "b down from 2 copies to 1: out of a's proxy first"
start_load shrink-b
KEEP=${B_PORTS%% *}
check "a's proxy stops sending to b's second copy" succeeded "$(job a "$(upstreams $(addresses b $KEEP) $(addresses c $C_PORTS))")"
answer=$(job b "$(node_scale 1)")
check "then b scales to 1" field_is "$answer" .result.replicas 1
check "keeping the copy a still sends to" field_is "$answer" .result.port "$KEEP"
B_PORTS=$KEEP; EXPOSE_b=$B_PORTS
check "b offers only that one" succeeded "$(network_up b)"
check "1 container of web runs on b" running_is b 1
sleep 3
stop_load shrink-b
check "no request failed while b scaled down" no_failed_requests shrink-b

scenario 6 "a new version, on a and then on the other machines"
start_load deploy
answer=$(job a "$(entry_deploy "$TWO")")
check "a deploys version two, keeping its 2 copies" field_is "$answer" .result.replicas 2
check "and keeping the other machines in its proxy" site_has "${ADDR[b]}:$B_PORTS"
for who in b c; do
    var=${who^^}_PORTS
    old=${!var}
    count=$(echo $old | wc -w)
    answer=$(job $who "$(node_deploy "$TWO" "$count" true)")
    check "$who starts version two beside the old one" succeeded "$answer"
    new=$(ports_of "$answer")
    eval "EXPOSE_$who=\"$old $new\""
    check "$who offers both" succeeded "$(network_up $who)"
    printf -v "${who^^}_PORTS" '%s' "$new"
    check "a's proxy swaps $who over to version two" succeeded "$(job a "$(upstreams $(addresses b $B_PORTS) $(addresses c $C_PORTS))")"
    answer=$(job $who '{"type":"retire","service":"web"}')
    check "then $who retires the old one" succeeded "$answer"
    check "stopping its container" field_is "$answer" '.result.stopped | length' 1
    eval "EXPOSE_$who=\"$new\""
    check "$who stops offering the old one" succeeded "$(network_up $who)"
done
check "b runs only version two" running_is b 1
sleep 5
stop_load deploy
check "no request failed during the deploy" no_failed_requests deploy
start_load after
sleep 6
stop_load after
check "afterwards every answer is version two" only_version after two
check "from b's copy too" answered_from after b
check "and c's" answered_from after c

scenario 6b "a rolls back, and the other machines follow with as many copies as fit"
# As AppNodes moves a machine over: start the release beside the old one,
# offer both, swap a's proxy over, retire the old one, offer only the new.
swap_over() { # machine deploy-answer
    local who=$1 var=${1^^}_PORTS new
    new=$(ports_of "$2")
    eval "EXPOSE_$who=\"${!var} $new\""
    check "$who offers both" succeeded "$(network_up $who)"
    printf -v "$var" '%s' "$new"
    check "a's proxy swaps $who over" succeeded "$(job a "$(upstreams $(addresses b $B_PORTS) $(addresses c $C_PORTS))")"
    check "then $who retires the old one" succeeded "$(job $who '{"type":"retire","service":"web"}')"
    eval "EXPOSE_$who=\"$new\""
    check "$who stops offering the old one" succeeded "$(network_up $who)"
}
start_load rollback
answer=$(job a '{"type":"rollback","service":"web"}')
check "a rolls back to version one" succeeded "$answer"
check "keeping its 2 copies" field_is "$answer" .result.replicas 2
# 4 GB, of which 500 MB is free and 409 MB is kept for everything else:
# copies of this small app count 64 MB each, so 1 more fits beside b's.
memory b 4096 500
answer=$(job b "$(node_deploy "$ONE" 3 true)")
check "a deploy of 3 on b fails without the memory" field_is "$answer" .error.phase memory
check "leaving b's copy of version two running" running_is b 1
answer=$(job b "$(node_deploy "$ONE" 3 true | jq -c '.rollback = true')")
check "following the rollback, b runs as many as fit" succeeded "$answer"
check "2, not 3" field_is "$answer" .result.replicas 2
check "saying why" json_has "$answer" .result.replicas_note "It was rolled back as 2 copies"
B_RELEASE=$(printf '%s' "$answer" | jq -r .result.container)
swap_over b "$answer"
memory b 16384 12288
answer=$(job c "$(node_deploy "$ONE" 1 true | jq -c '.rollback = true')")
check "c follows the rollback too" succeeded "$answer"
swap_over c "$answer"
check "b runs version one's 2 containers" running_is b 2
sleep 3
stop_load rollback
check "no request failed during the rollback" no_failed_requests rollback
start_load rolled-back
sleep 6
stop_load rolled-back
check "afterwards every answer is version one" only_version rolled-back one
check "from b's copies too" answered_from rolled-back b

scenario 6c "a restarted daemon on b removes a copy nothing knows of and keeps the ones a sends to"
# As a daemon stopped partway through a scale leaves one: the app's label,
# named as a copy, on a port a's proxy doesn't send to, not in b's ledger.
stray=$B_RELEASE-c9
image=$(m b docker inspect -f '{{.Image}}' "$B_RELEASE")
check "a stray copy runs on b" m b docker run -d --name "$stray" --label com.serveros.app=web -p 127.0.0.1:29990:8000 "$image"
start_load restart-b
m b pkill -x deploy-harness
for _ in $(seq 30); do m b pgrep -x deploy-harness >/dev/null || break; sleep 1; done
m b rm -f $DEPLOY_SOCK
docker exec -d $PREFIX-b sh -c "/opt/deploy-harness serve --socket $DEPLOY_SOCK >>/var/log/harness.out 2>&1"
for _ in $(seq 60); do m b test -S $DEPLOY_SOCK 2>/dev/null && break; sleep 1; done
for _ in $(seq 60); do m b docker inspect "$stray" >/dev/null 2>&1 || break; sleep 1; done
check "b's daemon is back" m b test -S $DEPLOY_SOCK
check "the stray is removed" sh -c "! docker exec $PREFIX-b docker inspect $stray >/dev/null 2>&1"
check "saying so" m b grep -F "$stray" /var/log/harness.out
check "b's live copies are kept" running_is b 2
for port in $B_PORTS; do
    check "a still reaches b's copy on $port" m a curl -fsS --max-time 5 http://${ADDR[b]}:$port/up
done
sleep 3
stop_load restart-b
check "no request failed while b's daemon restarted" no_failed_requests restart-b
check "b's copies answered requests" answered_from restart-b b

scenario 6d "c serves the domain itself, as an edge proxy"
# As AppLoadBalancing and EdgeProxyDriver send it: an edge's site for the
# app, sending to copies on other machines and, on a machine with copies of
# its own, to those over 127.0.0.1. "tunnel" keeps it on plain HTTP here.
edge() { # domain-or-empty upstream...
    local d=$1; shift
    jq -cn --arg d "$d" --args \
        '{type:"upstreams",service:"web",edge:true,domains:(if $d == "" then [] else [$d] end),remote:$ARGS.positional,tls_mode:"tunnel",health:{path:"/up"}}' "$@"
}
via_c() { msh c "for i in \$(seq 24); do curl -fsS --max-time 5 -H 'Host: $DOMAIN' http://127.0.0.1/; echo; done"; }
answers_from() { # output machine
    local h
    for h in $(hosts_on "$2"); do printf '%s\n' "$1" | grep -qF "$h" && return 0; done
    echo "no answer from $2's copies: $(hosts_on "$2" | tr '\n' ' ')"; printf '%s\n' "$1" | sort | uniq -c
    return 1
}
not_from() { # output machine
    if answers_from "$1" "$2" >/dev/null; then echo "$2's copies answered"; return 1; fi
}
answer=$(job a "$(edge $DOMAIN $(addresses b $B_PORTS))")
check "a won't be an edge over its own site" state_is failed "$answer"
check "saying so" json_has "$answer" .error.message "site of its own"
check "a's own site is as it was" site_lacks " edge"
answer=$(job c "$(edge $DOMAIN 127.0.0.1:22)")
check "c won't send to a port that isn't one of web's copies" state_is failed "$answer"
check "saying so" json_has "$answer" .error.message "isn't one of web's copies"
answer=$(job c "$(edge $DOMAIN $(addresses b $B_PORTS))")
check "c becomes an edge for b's copies" succeeded "$answer"
check "its site says it's an edge with no copy of its own" m c grep -F "port=0 remote=${ADDR[b]}:" /etc/caddy/serveros.d/web.caddy
out=$(via_c)
check "c's proxy answers the domain from b's copies" answers_from "$out" b
check "and not from c's own" not_from "$out" c
C_PORT=${C_PORTS%% *}
answer=$(job c "$(edge $DOMAIN 127.0.0.1:$C_PORT $(addresses b $B_PORTS))")
check "c sends to its own copy too" succeeded "$answer"
out=$(via_c)
check "c's proxy answers from b's copies" answers_from "$out" b
check "and c's own" answers_from "$out" c
answer=$(job c "$(edge "")")
check "the edge site is taken away" field_is "$answer" .result.removed true
check "c has no site for web" sh -c "! docker exec $PREFIX-c test -e /etc/caddy/serveros.d/web.caddy"
check "c's copy keeps running for a's proxy" running_is c 1
check "a still serves the domain" sh -c "docker exec $PREFIX-a curl -fsS -H 'Host: $DOMAIN' http://127.0.0.1/ >/dev/null"

scenario 6e "b stages a new version, and the rollout is called off before a's proxy moves"
# As AppNodes does when another machine didn't stage it: b's new release
# goes, and the release a still sends to is b's live one again.
start_load call-off
names_on() { msh "$1" "docker ps --filter label=com.serveros.app=web --format '{{.Names}}' | sort | tr '\n' ' '"; }
names_are() { local got; got=$(names_on "$1"); [ "$got" = "$2" ] || { echo "$1 runs $got, wanted $2"; return 1; }; }
old_names=$(names_on b)
answer=$(job b "$(node_deploy "$TWO" 2 true)")
must "b starts version two beside version one" "$answer"
STAGED=$(printf '%s' "$answer" | jq -r '[.result.container] + [.result.copies[]?.container] | join(" ")')
check "4 containers of web run on b" running_is b 4
answer=$(job b '{"type":"retire","service":"web","rollback":true}')
check "b calls version two off" succeeded "$answer"
check "version one is live again" field_is "$answer" .result.live "$ONE"
check "removing version two's 2 containers" field_is "$answer" '.result.removed | length' 2
check "and stopping nothing else" field_is "$answer" '.result.stopped | length' 0
for name in $STAGED; do
    check "$name is gone" sh -c "! docker exec $PREFIX-b docker inspect $name >/dev/null 2>&1"
done
check "version one's containers run on b as they did" names_are b "$old_names"
for port in $B_PORTS; do
    check "b's copy on $port still answers with version one" sh -c "docker exec $PREFIX-a curl -fsS --max-time 5 http://${ADDR[b]}:$port/ | grep -q '^one '"
done
answer=$(job b "$(node_scale 2)")
check "b's ledger has version one live with its copy" field_is "$answer" .result.commit "$ONE"
check "on the ports a sends to" field_is "$answer" '[.result.port] + [.result.copies[].port] | map(tostring) | join(" ")' "$B_PORTS"
answer=$(job b '{"type":"retire","service":"web","rollback":true}')
check "calling it off again finds nothing to go back to" state_is failed "$answer"
check "and changes nothing" running_is b 2
sleep 3
stop_load call-off
check "no request failed while b's new version was called off" no_failed_requests call-off
check "b's copies answered requests" answered_from call-off b
check "every answer is version one" only_version call-off one

scenario 7 "machine c goes away under load"
start_load lost-c
sleep 3
GONE=$(date +%s.%N)
docker kill $PREFIX-c >/dev/null
sleep 12
check "a's proxy stops sending to c (as the panel does once it stops reporting)" succeeded "$(job a "$(upstreams $(addresses b $B_PORTS))")"
sleep 5
stop_load lost-c
# Requests c was answering when its machine went away die with it: no
# proxy can finish a response from a machine that's gone. Every other
# request has to be answered: the ones sent to c after are retried. A
# failure counts as cut off only if it was sent before c went (allowing for
# the kill itself) and ended as it went.
only_cut_off() { # load gone-at
    local f=$OUT/load-$1.json
    jq -e --argjson g "$2" '
        .started as $s
        | .requests > 200
        and .failed == (.failures | length)
        and .failed <= 16
        and ([.failures[] | select(.status != 0 or (.sent + $s) > $g + 0.5 or (.at + $s) < $g - 0.5 or (.at + $s) > $g + 1.5)] | length) == 0' "$f" >/dev/null \
        || { jq --argjson g "$2" '.started as $s | {requests, failed, statuses, failures: [.failures[] | . + {after_gone: ((.at + $s) - $g)}]}' "$f"; return 1; }
}
check "no request failed but the ones c was answering as it went (at most one a worker)" only_cut_off lost-c "$GONE"
check "b kept answering" answered_from lost-c b

scenario 8 "b's copies taken away: out of a's proxy, then stopped"
start_load remove-b
check "a's proxy sends to its own copies only" succeeded "$(job a "$(upstreams)")"
check "a's site has no other machines" site_lacks "remote="
answer=$(job b "$(node_scale 0)")
check "b stops all its copies" field_is "$answer" .result.replicas 0
check "nothing of web runs on b" running_is b 0
sleep 3
stop_load remove-b
check "no request failed" no_failed_requests remove-b

finish
