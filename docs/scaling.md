# Safe single-machine app scaling

## Architecture decision: native Docker replicas, not Swarm

ServerOS manages replicas with the daemon's existing Docker release flow and
reverse proxy. It does not initialize a Swarm, create Docker services, or use a
routing mesh. This is **horizontal scaling on one machine**, not a multi-machine
scheduler or high-availability control plane.

The existing release model already owns image builds, named containers,
loopback-published application ports, health checks, proxy configuration,
release history, and rollback. Native replicas extend those same ownership and
per-app serialization boundaries. Each healthy replica has its own container
and loopback upstream; the managed proxy balances between them.

Swarm would introduce a second owner for placement, container replacement,
service identity, published ports, rolling updates, and desired state. Its task
and routing-mesh lifecycle does not match the daemon's current container and
release ledger. Adopting it safely would require a separate service-oriented
release/rollback model and explicit multi-node networking, storage, secrets,
and failure-domain design. Swarm also does not by itself make application
readiness or connection draining correct. None of those additional mechanisms
are needed for the current single-machine scope.

Relevant implementation: `crates/daemon-deploy/src/deployer.rs`,
`container.rs`, `releases.rs`, `proxy.rs`, and `scaling.rs`; daemon job dispatch
and the autoscaler worker live under `crates/serverosd/src/daemon/`.

## Eligibility is fail-closed

Scaling is opt-in. The default policy is disabled with minimum and maximum
replicas both one. A lack of detected state is **not** evidence of statelessness.
An operator must positively confirm that the app is stateless, and eligibility
must reject known blockers before starting another replica:

- Persistent volumes, including image-declared `VOLUME` paths and other local
  application data. Sessions, uploads, SQLite files, and writable local caches
  that are required for correctness must be moved to shared external services.
- Local databases, scheduled tasks, singleton processes, and background workers
  that cannot safely run concurrently. A cron job inside the web image remains
  a singleton concern even if the HTTP handler is stateless.
- Compose stacks and applications outside the daemon's supported managed
  single-container HTTP lifecycle. Scaling an arbitrary Compose service is not
  equivalent to duplicating a stateless web release.
- Missing or inconsistent live-release information, health information, or
  proxy ownership. A replica count alone must never authorize adoption of
  unrelated containers or replacement of someone else's site.

Safety assertions do not inspect application semantics: an operator can make
an incorrect assertion. Inventory checks and Docker inspection supplement,
not replace, that assertion. Do not opt in a stateful workload simply to bypass
a refusal. Application migrations and release hooks must still be safe while
old and new releases overlap.

## Safe transitions and their limits

Manual scaling, automatic scaling, and deployments use the same per-app
serialization boundary. New replicas are started without removing the currently
serving set, and readiness is checked before publishing their upstreams. The
proxy's multi-upstream switch validates and loads the replacement configuration;
failed changes must retain or restore the previous serving set. Deployment must
preserve the app's desired replica count, not silently collapse a scaled app to
one container.

Scale-down removes retiring upstreams from the routing set **before** stopping
their containers. Deployments likewise keep the old release available while the
new release is prepared and switched. Conservative draining gives outstanding
requests time to finish, and failed transitions must not delete the last healthy
serving set. nginx retires old worker generations after their connections finish; the runtime
uses worker PID/start-time evidence before reaping their backends. If that proof
is unavailable (including other proxy backends), retiring containers are retained
as draining rather than stopped on a guessed timer. Retained containers still
consume memory and need subsequent reconciliation. This is deliberately more
conservative than assuming a bounded wait proves every connection is idle. Operators must provision enough spare CPU,
memory, ports, and disk for old and new containers to coexist.

“Zero failed requests” is a verification criterion for the bounded HTTP workload
below, not a universal availability guarantee. It does not cover a host failure,
Docker/proxy crash, exhausted machine, application bugs, arbitrary request
durations, WebSockets, indefinite streaming, or every HTTP/2 connection behavior.
Long-running work requires an application-specific shutdown protocol and a drain
budget that actually covers it. Scale-down and deployment can remain unsafe for
such applications even when the short-request test passes.

The policy evaluator is deliberately conservative:

- CPU utilization is normalized to replica CPU limits, not averaged raw host CPU.
  Membership changes invalidate the observation window.
- Missing, stale, non-finite, gapped, or insufficient samples hold the current
  replica count rather than guessing.
- Scale-up and scale-down have separate sustained windows and cooldowns, with
  slower scale-down to avoid oscillation. Defaults are 75%/25% thresholds,
  15/300-second windows, and 30/300-second cooldowns.
- Bounds are explicit; the policy ceiling is 32 replicas. Automatic changes are
  incremental and require a fresh host-available-memory sample, a per-replica
  memory budget, and the configured machine reserve before growing.
- An evaluator decision is not permission to skip live eligibility/readiness
  checks. A manual request is not a bypass for those checks either.

The daemon periodically submits autoscale work through its normal job runner,
so read-only mode and audit/capability checks continue to apply. The E2E harness
below bypasses the panel transport, not the real job runner or deployment engine;
it does not claim to test panel authentication or capability enforcement.

## Real Docker load verification

`tests/e2e/scaling/run.sh` is an optional integration test using **ordinary Linux
Docker containers**. Unlike `tests/e2e/deploys/run.sh`, it does not start a nested
Docker daemon, use privileged mode, or install Docker onto the machine.

Requirements:

- A native Linux Docker daemon at `/var/run/docker.sock`, ordinary bridge
  containers, image builds, and published loopback ports reachable by the
  runner. No host-network container is needed. Remote Docker contexts, brokered
  alternate socket paths, and Docker Desktop are not supported by this harness.
- Rust/Cargo, Python 3, and the Docker CLI on the runner. nginx must already be
  installed in the daemon's fixed system PATH. The test does not install system
  packages or change the host's Docker configuration. The separate non-shipped
  Rust harness reuses the repository lockfile.
- Network access to the configured Rust registry and Docker Hub. The HTTP app
  fixture uses `python:3.12-alpine`.
- Free port 80 on the runner (the production nginx renderer listens there),
  with permission to bind it. Use a disposable Linux CI runner with that
  permission; do not run this test concurrently against the same host.

Production `run_child` deliberately clears inherited environment variables and
uses a fixed system PATH and daemon home. Merely setting `DOCKER_HOST`, changing
Docker's user context, or prepending a local nginx binary does not configure
those real child processes. The harness requires the native socket and installed
proxy instead of replacing the Docker CLI with a fake, changing that security
boundary, or creating a socket alias. A broker-only workspace can run the probe
self-tests and compile the harness, but cannot supply full integration proof.

Run from the repository root:

```sh
python3 -m unittest discover -s tests/e2e/scaling -p 'test_*.py'
SCALING_E2E=1 tests/e2e/scaling/run.sh
```

Without `SCALING_E2E=1`, the integration script exits **77 (skipped)**. A skip is
not a successful zero-failure scaling run. The Python self-tests exercise real
local HTTP and prove the probe counts rejected and malformed responses; they
are not evidence that Docker scaling works.

The runner uses its existing Docker access, which is root-equivalent: run only
trusted repository code on a disposable or explicitly approved test machine.
The Rust harness and a real nginx process run on the runner, with their state,
configuration, PID, and temporary files under the unique test workspace. No
host Docker socket is mounted into a container, and no host networking, nested
Docker, or privileged containers are used. This also works where a Docker
policy permits ordinary containers but rejects `--network host`.

A narrow `systemctl` adapter checks the actual nginx process through its PID
because the isolated test has no systemd unit. Validation, configuration reloads,
application traffic, Docker calls, and readiness checks are not mocked. The
production renderer's legacy include is kept in the isolated main config;
preflight refuses a host with existing `/etc/nginx/serveros.d/*.conf` sites to
avoid loading someone else's managed proxy configuration. Nothing is written to
that system directory. Port 80 must be available and bindable by the runner;
nginx's generated production sites bind it on all interfaces, so use an isolated
runner, not a production host.
The test sends actual daemon jobs through a Unix socket and the real
`daemon-jobs::Runner`/`Deployer`, using isolated state. It:

1. Deploys a real HTTP fixture with a readiness check and a managed nginx domain.
2. Explicitly configures stateless eligibility and a bounded replica policy.
3. Runs 16 concurrent HTTP/1.1 keep-alive clients continuously, including delayed
   requests, while scaling **1 → 3**, deploying a new release **at 3 replicas**,
   and scaling **3 → 1**.
4. Requires requests to overlap each actual operation, including an in-flight
   request at job start. Settled windows must serve exactly the active Docker
   replica hostnames and the expected release, not merely return any HTTP 200.
   Conservatively retained draining containers are allowed to remain running,
   but must be tracked and must not receive new settled-window requests.
5. Counts every logical request once with **no retry**. Connection failures,
   timeouts, non-200 statuses, malformed bodies, and incorrect fixture responses
   fail the run. Every job must succeed and the aggregate failure count must be
   zero.

Each run retains job responses, job updates, proxy/harness logs, and
`load-results.json` under a unique `target-linux/e2e-scaling-*` directory. The
summary records request counts, failures, observed instances, latency, and
per-transition overlap. The exit traps stop only the test proxy/harness and remove app
containers/images belonging to that run; shared Docker caches remain. Never
publish logs from a modified fixture containing real secrets.

A passing run establishes the tested manual transition path under concurrent
bounded HTTP traffic. It does not replace evaluator unit tests, restart
reconciliation tests, authorization tests, or application-specific load and
long-connection testing. Automated CPU threshold behavior needs its own measured
workload; this harness does not fake CPU samples to claim that proof.
