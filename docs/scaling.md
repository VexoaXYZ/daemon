# Scaling: an app as several copies

How the daemon runs an app's live release as more than one copy on its
machine, behind the machine's reverse proxy, and how copies are started and
stopped without a request going unanswered. Checked by `make test`, and end
to end, with real Docker and Caddy under steady load, by `make e2e-scaling`.

## The `scale` job

```json
{ "type": "scale", "service": "shop", "replicas": 4, "drain_secs": 10 }
```

`replicas` counts the release's own container, so 1 is the app as it always
ran, and 20 is the most. `drain_secs` is how long a copy taken out of the
proxy gets to finish its requests before it's stopped: 10 when missing, 3
at the least (Traefik applies a changed site about two seconds after it's
written), and 300 at the most.

```json
{
  "service": "shop", "commit": "4f2a9c…", "replicas": 4, "wanted": 4,
  "copies": [{ "container": "serveros-shop-4f2a9c1e0b7d-c2", "port": 23104 }, …],
  "started": ["serveros-shop-4f2a9c1e0b7d-c2", …], "stopped": [],
  "memory": { "available_mb": 2900, "reserve_mb": 400, "per_copy_mb": 160 },
  "note": null
}
```

It's gated as `deploy.scale`, and refused in read-only mode.

## What can be scaled

Scaling shares the app's lock with deploys and rollbacks, and never waits
for it: while one of them runs, a scale fails straight away ("a deploy,
rollback or scale of shop is running"), and the app is left as it was.

An app is refused, with the reason, when it:

- has no live release, or runs from a Compose file (set replicas there);
- has no health check, so a copy can't be told to be up before it's sent
  requests;
- isn't served by ServerOS's reverse proxy (no domain, or the external
  proxy), which is what shares requests between copies;
- keeps data on the machine, in a volume or a bind mount, which copies
  would share;
- isn't running.

## Copies

A copy is a container of the live release's own image, started the way the
release's container was: its settings, network and limits are read back
from Docker. It's named after the release with `-c2`, `-c3` and so on, and
published on a 127.0.0.1 port of its own. Copies join the shared network
under the app's name, so other apps reach all of them by that name.

Before a copy starts, the daemon checks the machine's memory, one app at a
time: it keeps a tenth of it (256 MB at least) free for everything else,
and counts each copy as needing its memory limit, or what the running copy
uses with a quarter on top (64 MB at least). The memory for the copies it
allows is promised to them until they've started or failed, so another
app's check counts it as taken; that app waits for the check itself only,
90 seconds at the most, and fails as `busy` after that. It starts as many as fit, says how many didn't in
`note`, and fails with phase `memory` when none do.

## Scaling up

Each new copy is started and health checked, with the release's own check,
before the next. Only once all of them pass is the app's site rewritten to
send requests to every copy, and the proxy reloaded. A copy that fails its
check fails the job: the copies it started are removed, and the proxy is
never changed.

## Scaling down

The newest copies go first, and the release's own container never does.
The site is rewritten without them and the proxy reloaded, so nothing new
reaches them; then they get `drain_secs` to finish what they were doing,
are stopped (`docker stop`, 30 seconds before they're killed) and removed.

## A copy that stopped

A copy that crashed, or that Docker or the machine restarted without, still
counts in the ledger. Every `scale` job reads each copy first: one that's
gone, exited or dead is taken out of the proxy, forgotten and removed, and
then the job starts as many as `replicas` asks for. One that's restarting
or paused is left as it is, and one Docker can't say anything about fails
the job, so nothing is removed on a guess. So a `scale` to the count the app
already has starts copies that stopped again; the panel sends one when its
list of the machine's services is missing a copy.

## The proxy

A site with copies lists each of them, and the proxy shares requests
between them in turn. With Caddy, nginx and Apache, a copy that can't be
reached is skipped for a while, and a request that couldn't reach it is sent
to another. Traefik only shares them: it has no retries without middleware
of its own, so a copy that stops answering on its own gets requests until
it's scaled away.

There's no sticky routing: each request can go to any copy. An app that
keeps sessions in memory, or files people upload on its own disk, breaks
at two copies, since the next request may reach a copy that doesn't have
them. Keep them in a database, Redis or object storage before scaling.

Every scale that changes the copies rewrites the app's site and reloads the
proxy, as a deploy does; so does one that finds a copy gone, or the proxy
and the ledger disagreeing.

Only a copy that can't be reached, or times out, is skipped. An answer the
app gives, a 502 or 503 included (a rate limit, its own maintenance page),
goes to the visitor as it is, and never benches the copy.

| Proxy | How |
| --- | --- |
| Caddy | `reverse_proxy` with every copy, `lb_policy round_robin`, `lb_try_duration 5s`, `fail_duration 10s` |
| nginx | an `upstream` named for the app, `max_fails=1 fail_timeout=10s`, and `proxy_next_upstream error timeout` |
| Apache | a `balancer://` named for the app, `lbmethod=byrequests`, `retry=10` (`proxy_balancer`, `lbmethod_byrequests` and `slotmem_shm` are turned on before an app first gets copies; an app that runs once never needs them) |
| Traefik | a server for each copy in the app's load balancer |

nginx gives a copy 300 seconds to answer, and with `max_fails=1` a single
request that runs out that time benches its copy for 10 seconds and is sent
again to another copy (a GET, say: nginx never sends a POST or PATCH twice).
So an app whose requests can take that long loses a copy for 10 seconds each
time one does, and that request runs twice.

`make proxy-configs` writes a scaled site in every mode (HTTPS with and
without a certificate, behind a tunnel, plain HTTP, site switches,
maintenance) for each proxy, loads it in the real one in Docker (`nginx -t`,
Debian's Apache with `apache2ctl configtest`, `caddy validate`, Traefik's
file provider), and checks requests reach every copy.

The site's first line keeps the copies (`copies=23104,23105`), so switching
proxy, turning HTTPS or site switches on and off, and the maintenance page
all keep them. A site with one copy is written as it always was.

## Deploys and rollbacks

A deploy runs the new release as `replicas` copies when the job says, else
as many as the live release runs, so leaving `replicas` out never asks for
fewer. Copies are started beside the live release's, so the machine needs
the memory for both sets at once. A deploy never runs fewer copies than it
was asked for: when they don't all fit it fails with phase `memory` before
the proxy moves, the new release is removed, and the live release keeps
serving with all its copies. Scale the app down first, or free memory, and
deploy again.

A rollback is what's needed when a release is broken, so it never fails
for memory: it starts as many copies as fit beside the live ones, none at
the least (the release's own container always runs), and says so in
`replicas_note`, with `replicas` counting what runs. Scale it up again once
the old copies are gone.

The copies are started and checked after the release's own container, the
proxy moves to all of them at once, and the old release's copies are
stopped and removed after the usual drain; only its own container is kept,
stopped, for a rollback. An app that can't run copies (no health check, no
proxy, volumes) runs once, and `replicas_note` says why.

A rollback starts the release, then as many copies as the live release ran,
from the release's container, before the proxy moves. The result has
`replicas` and `copies` for both.

The ledger keeps the live release's copies (`copies` on the release in
state.db). The proxy is changed first and the ledger after; when the
ledger can't be written, the proxy is pointed back at the copies on record
and any new ones are removed. Every `scale` job also compares the two, and
when the proxy sends the app anywhere but the copies on record, it's
pointed at them again. Copies the ledger doesn't know of, left by a daemon
stopped partway, are removed the next time the app is scaled.

When the daemon starts, it also removes every container that carries an
app's label and is named as a copy of one of its releases
(`serveros-<app>-<commit>-c2` and on), when it's neither a copy the ledger
keeps for the live release nor on a port the proxy sends the app to: left
by a daemon stopped, or a job cut off, partway through a scale, or by a
deploy killed before its release was recorded. An app with a job running
is left alone, and so is a copy whose ports can't be read.
