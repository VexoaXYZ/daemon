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

- has no live release, or runs from a Compose file without
  `compose_service` (see below; else set replicas in the file);
- has no health check, so a copy can't be told to be up before it's sent
  requests;
- isn't served by ServerOS's reverse proxy (no domain, or the external
  proxy), which is what shares requests between copies;
- writes data on the machine, to a volume or a bind mount, which copies
  would share, unless the job says `shared_storage` (below);
- isn't running.

### Volumes

A volume in the deploy's `volumes` can be read-only:

```json
"volumes": [{ "name": "assets", "path": "/assets", "read_only": true }]
```

It's mounted with `:ro` in the release, its release command and every copy.
Read-only volumes and bind mounts never stop an app being scaled, so an app
whose volumes are all read-only can run as copies; each copy mounts the same
ones, read-only too.

`shared_storage: true` on a `scale` job, or on a deploy, says the operator
confirmed the app's read-write volumes are on storage every copy can share
(a volume backed by NFS, say). Copies of such an app are then started, each
mounting the release's volumes and bind mounts as they are, and the log says
which it writes to. Once confirmed it's kept for the app, in state.db: its
later scales and rollbacks, and deploys that run copies, don't need it again.
The daemon can't tell whether the storage really is shared; without the
flag, an app that writes to a volume runs once, as before.

### One service of a Compose app

```json
{ "type": "scale", "service": "www", "replicas": 3, "compose_service": "web" }
```

For an app run from a Compose file, `compose_service` names the one
stateless service in it to scale, run as `docker compose up -d
--no-recreate --scale web=3 web` in the app's Compose folder, within the
job's time. What already runs is left as it is, and Compose names the
copies (`serveros-www-web-1`, `-2`, …). The name has to be one Compose
takes (`[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}`), and one that looks like a
database (`db`, `postgres`, `app-redis` and the like) is refused, since
each copy of one would keep data of its own. The result has `replicas` as
the service's running containers, and `started` and `stopped` by name; there
are no `copies`, since the proxy sends to the port the Compose file
publishes, and nothing here starts or stops them one at a time. A deploy
with `compose_service` runs that service as `replicas` copies, or, when
`replicas` is missing and more than one runs as it starts, that many, so a
deploy doesn't scale it back to its file's count.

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
| Caddy | `reverse_proxy` with every copy, `lb_policy round_robin`, `lb_try_duration 6s`, `fail_duration 30s`, `dial_timeout 2s` |
| nginx | an `upstream` named for the app with a shared `zone`, `max_fails=1 fail_timeout=30s`, `proxy_connect_timeout 2s` and `proxy_next_upstream error timeout` |
| Apache | a `balancer://` named for the app, `lbmethod=byrequests`, `retry=30`, `connectiontimeout=2` (`proxy_balancer`, `lbmethod_byrequests` and `slotmem_shm` are turned on before a site first gets copies, here or on other machines; an app that runs once never needs them) |
| Traefik | a server for each copy in the app's load balancer |

nginx gives a copy 300 seconds to answer, and with `max_fails=1` a single
request that runs out that time benches its copy for 30 seconds and is sent
again to another copy (a GET, say: nginx never sends a POST or PATCH twice).
So an app whose requests can take that long loses a copy for 30 seconds each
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
proxy, a volume it writes to without `shared_storage`) runs once, and
`replicas_note` says why.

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
is left alone, and so is an app whose ledger can't be read, and a copy whose
ports can't be read.

Neither removes the copies of a release a `keep_previous` deploy left
running for another machine's proxy (see below): an old release on record
whose own container still runs keeps its copies until `retire`.

## Copies on other machines

An app's copies can also run on other machines of its project, joined by
the project's WireGuard network (see [project networks](project-networks.md)).
The app's own machine keeps its domains and its proxy; the others run copies
for it, which its proxy reaches over the network. The panel moves an app
through these jobs in order, so nothing is sent requests before it answers
or stopped while it's still sent any. `make e2e-multi` runs every step on
three machines joined over real WireGuard, under steady load.

### On the machine that runs copies

A deploy with `elsewhere: true` runs the release without domains or a proxy
here: `replicas` copies on 127.0.0.1 ports, each health checked as usual.
`release_command` and `post_deploy_command` are left out by the panel: they
ran on the app's own machine. Its result has `port` and `copies` like any
deploy, and as on any machine it fails with phase `memory` when its copies
don't all fit. With `rollback: true`, sent when the app's own machine rolled
back, it runs as many as fit instead, as a rollback does, and says so in
`replicas_note`. The panel then offers those ports on the machine's network
address with the `network` job's `expose`.

`scale` with `elsewhere: true` starts or stops copies there without
touching a proxy, and `replicas: 0` stops them all (the release's own
container is kept stopped, like any old release, and nothing is live).
Memory is counted as for any scale. When the ledger can't be written the
copies are left as they were; there's no proxy here to point back.

`keep_previous: true` leaves the release that was live running, with its
copies, for a `retire` job to stop once the app's own proxy has moved to the
new one:

```json
{ "type": "retire", "service": "shop" }
```

It stops every running container of the app that isn't its live release's:
old releases' own containers are stopped and kept for a rollback, copies of
them are removed. It answers `{"service", "stopped", "removed"}`, and
fails if an old release's container won't stop. Until then, a
`keep_previous` deploy that would replace that container is refused.

When the rollout is called off instead (another machine didn't stage the new
version), the panel sends the machines that did:

```json
{ "type": "retire", "service": "shop", "rollback": true }
```

The release still running beside the staged one is the live one again, with
the copies of it that run, read back from Docker, and the staged release's
container and copies are stopped and removed, its record and image with
them. The release put back is the latest other one on record whose own
container runs; after a deploy of the same commit, it's that commit's other
container. The ledger is written before anything is stopped, and the
containers being sent requests are never touched. It answers with `live`,
the commit put back, and `removed`; with nothing running to go back to, or
when this machine's own proxy sends the app to the staged release, it fails
and changes nothing.

### On the app's own machine

```json
{ "type": "upstreams", "service": "shop", "remote": ["10.64.3.3:23104", "10.64.3.4:23200"] }
```

Sends the app's site to these copies too, beside its own. Each is another
machine's address on a project network this machine is in (in the subnet of
its own address there, like 10.64.3.0/24 for 10.64.3.2/24, and not its own
address or the subnet's first or last) and a port; anything else is refused,
so a mistake can't send a domain's visitors to anything else on the private
network. The list replaces the one before, and empty takes them all
out. The site's first line keeps it (`remote=…`), so a deploy, a scale or a
switch on this machine rewrites the site with it, and only `upstreams`
changes it. It waits for a deploy, rollback or scale of the app to finish.

### On an edge machine

```json
{ "type": "upstreams", "service": "shop", "edge": true,
  "domains": ["shop.example.com"],
  "remote": ["10.64.3.3:23104", "127.0.0.1:21000"],
  "options": { "maintenance": false },
  "tls_mode": "auto" }
```

With `edge`, this machine serves the app's domains though the app isn't
deployed here: as a dedicated edge proxy in front of the copies, or as a
machine with copies that answers visitors directly too (behind Cloudflare
or a cloud load balancer, say). It gets a site of its own for the app,
sending `domains` to `remote`. An address on a project network is checked
as above; `127.0.0.1:port` must be one of the app's copies here, from its
ledger. A machine with no copies of its own writes `port=0` on the site's
first line, which only an edge site may have.

- `options` are the site's switches, as `site_options` sends them; left
  out, it keeps the ones it has.
- `tls_mode`: `auto` gets a certificate the usual way. `origin_ca` serves
  HTTPS with the certificate and key the job carries in `env`
  (`SERVEROS_ORIGIN_CERT`, `SERVEROS_ORIGIN_KEY`), kept in the proxy's
  folder as `<app>.origin/`, readable only by root and the proxy's group,
  and covering the site's wildcards too. `tunnel` serves plain HTTP for a
  tunnel in front. `dns01` isn't done yet: no proxy here gets a
  certificate over a DNS challenge, so the site gets one the usual way and
  the job's log says so.
- Empty `domains` takes the edge site away, with its switches and
  certificate. The copies here keep running.
- It never replaces or removes an app's own site: a machine where the app
  is deployed refuses, and a deploy of the app here later writes its own
  site over the edge site.
- A proxy switch moves edge sites as they are, certificate included.

The panel sends `edge` only to daemons that have it; an older one would
ignore the field and treat the job as a plain `upstreams`.

### What isn't checked between machines

Nothing authenticates one machine to another. A copy on another machine
answers anyone who can reach its port: every peer on the project network,
and every container on that machine. A request sent to it directly skips
what the app's own proxy does for the site: its basic auth, redirects
and maintenance mode. Within one project that's the trade made for
now; an app that relies on the proxy for any of these should check them
itself too, or keep its copies on its own machine.

### The order

- **More copies on a machine**: `deploy` (`elsewhere`) or `scale`
  (`elsewhere`) there, `network` up there offering the new ports, then
  `upstreams` here with them.
- **Fewer**: `upstreams` here without them first, then `scale`
  (`elsewhere`) there, to 0 to stop them all.
- **A new version**: after the app's own machine deploys (or rolls back),
  each machine with copies gets a `deploy` with `keep_previous` (and
  `rollback` after a rollback) at the same commit, `network` up offering old and new ports, `upstreams` here swapped
  to the new ones, then `retire` there, and `network` up without the old
  ones. Until a machine is swapped its copies answer with the version
  before. Called off before `upstreams` moves: `retire` with `rollback` on
  each machine that staged it.
- **A machine that stops reporting**: the panel sends `upstreams` without
  it. Until then Caddy, nginx and Apache skip it after two seconds without
  an answer and try another copy, so only requests it was answering when it
  went away are lost. Traefik doesn't retry, so requests it sends there
  meanwhile fail too.

## Not yet

What copies on other machines don't do yet, in the order worth doing:

- **More than one machine serving the domain.** Edge sites (above) let
  other machines serve it too, each sending to every copy, but visitors
  still have to be sent to whichever is up, and that is the panel's part,
  by one of:
  - Cloudflare load balancing, where the workspace has Cloudflare connected
    (health checks, failover in seconds; a paid Cloudflare add-on);
  - a floating IP that moves between machines (Hetzner, DigitalOcean and
    others; free and fast, one provider at a time);
  - several DNS records, one per machine (simplest, but slow to fail over
    and awkward for certificates).

  Certificates over a DNS challenge would let every edge get its own
  without the domain pointing at it; until then an edge behind Cloudflare
  uses `origin_ca`.
- **All traffic goes through one machine.** Its bandwidth and its proxy set
  the ceiling, and copies elsewhere are one WireGuard hop further away. More
  than one machine serving the domain fixes this too.
- **Traefik doesn't retry a copy that's gone.** It shares requests between
  copies but has no retries without middleware of its own; adding its retry
  middleware would match Caddy, nginx and Apache.
- **A new version reaches other machines one at a time.** Until each is
  swapped over, its copies answer with the version before. Starting the new
  release on every machine before the app's own machine switches would make
  the change at once.
- **Copies left by a failed eviction.** When the proxy can't be told to stop
  sending to a machine's copies, they're left running rather than risk
  failing requests, until the next change there replaces them.
