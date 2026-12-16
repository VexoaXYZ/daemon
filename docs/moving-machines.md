# Moving a whole machine

Six jobs copy everything on one machine (the source) to a fresh one (the
destination), so the destination runs what the source ran: every
container, Compose project, Docker volume and image, databases on the
host, web server sites and their certificates, systemd units, cron jobs
and timers, users and their SSH keys, firewall rules, and the files in
/home, /var/www, /opt, /srv and the rest. The daemon's own state about the
apps comes along too, so the destination's daemon manages the source's
apps. The destination keeps its own kernel, network settings, hostname,
SSH host keys and daemon identity.

It works on files: rsync copies the source's root to a staging folder on
the destination, then the destination puts it in place over its own root.
Both machines need the same OS release (`ID` and `VERSION_ID` from
/etc/os-release) and architecture, and the destination should be fresh.
The code is in `crates/daemon-machine-clone`.

The usual order:

1. `clone_receiver` on the destination.
2. `clone_send` on the source, as often as wanted, while everything runs.
3. `clone_send` with `final: true`: stops what writes on the source, sends
   what changed, and marks the copy finished.
4. `clone_apply` on the destination, which restarts it.

To go back: `clone_start` on the source with the units the final copy
stopped, and `clone_stop` with `disable: true` on the destination. Before
`clone_apply`, `clone_cleanup` on the destination drops everything.

All six change the machine: each is refused in read-only mode and needs a
confirmed command (in actions.log: `clone.receive`,
`clone.send`, `clone.apply`, `clone.stop`, `clone.start`,
`clone.cleanup`). A copy can take hours: send a `timeout_secs` that allows
for it.

## clone_receiver (destination)

```json
{ "type": "clone_receiver", "public_key": "ssh-ed25519 AAAA..." }
```

Makes the staging folder `/var/lib/serveros/clone/root` (inside
/var/lib/serveros/clone, root only) and lets exactly this key write into
it, as root, and do nothing else:

- an account of its own, `serveros-clone` (a system account with
  `/bin/sh` for the forced command, no password, home
  `/var/lib/serveros-clone`, which root owns, as it does the keys file);
- one line per key in its authorized_keys:
  `restrict,command="sudo -n /usr/bin/rrsync -wo /var/lib/serveros/clone/root" <key> serveros-clone`;
- `/etc/sudoers.d/serveros-clone`, checked with `visudo -cf` before it
  goes in: that account may run exactly that rrsync command as root, with
  `SSH_ORIGINAL_COMMAND` kept for rrsync to check, and no pty.

It's not the backup receiver's `serveros-backups`: sshd locks that
account into SFTP in its own folder, and its keys are rewritten as
SFTP-only, so it could never run rsync.

rsync, sudo and python3 (rrsync is a Python script that ships with rsync
3.2.4 and later) are installed with apt if they're missing; without
`/usr/bin/rrsync` afterwards the job fails and says so. It also fails if
/etc/sudoers doesn't read /etc/sudoers.d, or if sshd's settings for the
account (`sshd -T`) force a command, a chroot, keep keys elsewhere, or
leave it out of AllowUsers or AllowGroups. Running it again with the same
key changes nothing.

Result:

```json
{ "user": "serveros-clone", "host_key": "ssh-ed25519 AAAA...",
  "staging": "/var/lib/serveros/clone/root", "free_bytes": 123,
  "os": { "id": "ubuntu", "version_id": "24.04" }, "arch": "x86_64" }
```

## clone_send (source)

```json
{ "type": "clone_send", "host": "104.204.64.198", "port": 22,
  "user": "serveros-clone", "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----...",
  "host_key": "ssh-ed25519 AAAA...", "final": false }
```

`port` defaults to 22 and `final` to false. `user` is accepted and not
used: the daemon always connects as `serveros-clone`, the only account a
receiver sets up. `host_key` is required and pinned
(`StrictHostKeyChecking=yes`, a known_hosts file holding only it); ssh
runs with no config files (`-F /dev/null`) and only this key. The key is
kept root-only inside /var/lib/serveros/clone while the job runs, never
copied, and scrubbed from the job's record and log.

It runs `rsync -aAXHS --numeric-ids --delete` of `/` to the staging
folder (not `--delete-excluded`, and not `-x`: every real filesystem under
`/` comes along, a data disk at /var/lib/postgresql say). Mounts are read
from /proc/self/mountinfo: `/` always, then each filesystem on a device
(or a ZFS dataset) that isn't a second view of one already copied, like a
bind mount. Kernel views, tmpfs, overlays (a container's merged layers),
squashfs, FUSE, network shares and removable media are left out. Progress
is the job's percentage as it goes.

With `final: true` it first waits for any package installation to finish,
then stops the services that write (below), sends what changed, and
writes the marker `/.serveros-clone-final` into the staging root last.
Only then does it disable them on the source, so a reboot of the old
machine doesn't bring them back; the copy has them enabled, so they start
on the destination. If the copy fails, or its job runs out of time, what
it stopped is started again and the job fails.

Result (`stopped` is empty but for the final copy; `bytes` and `files` are
what was sent this time, `total_*` the whole copy):

```json
{ "stopped": ["docker.socket", "docker.service", "postgresql@16-main.service"],
  "bytes": 123, "files": 456, "total_bytes": 789, "total_files": 1011, "seconds": 78 }
```

The marker holds the source's OS id, VERSION_ID, architecture, hostname,
the time, its machine id, its daemon.toml, and what its state.db holds
about the apps (`deploy.*`, `services.registry`, `import.*`,
`traffic.existing`, `traffic.manual`, `networks`, and the backups kept per
service).

## clone_apply (destination)

```json
{ "type": "clone_apply", "reboot": true }
```

Refuses unless the staging root has the marker and its OS release and
architecture match this machine's. It waits for package installations,
stops apt's own timers and this machine's services that write, then puts
the copy in place:

```
rsync -aAXHS --numeric-ids --delete --link-dest=/var/lib/serveros/clone/root \
  /var/lib/serveros/clone/root/ /
```

with everything below left alone. With `--link-dest`, a file that isn't on
the destination yet becomes a hard link to its staged copy, so the data
isn't copied twice and it takes about as long as walking the tree; one on
another filesystem than the staging folder is copied instead. A file the
destination has already that differs is replaced by a copy.

Then the daemon's own: `/etc/serveros/tunnel.env` (a Cloudflare Tunnel's
token) is taken from the copy, or removed if the copy has none; daemon.toml
takes the copy's settings but keeps this machine's `version`, `[panel]` and
`[machine]` (from a newer daemon's settings it can't read, only
`[integrations]` and `[files]`); state.db takes the copy's app state in
place of its own, the backups kept moving to this machine's id. The
staging folder, the receiver's account home and the sudoers rule go, and
systemd reloads its units. With `reboot`, the machine restarts about ten
seconds after the job answers (`systemd-run --on-active=10`).

If rsync fails part way, the copy stays staged: apply it again, or roll
back.

Result: `{ "files": 456, "copied": 12, "bytes": 789, "stopped": [...],
"rebooting": true, "from": "move-test-a", "notes": [] }`. `notes` says what
of the daemon's own couldn't be taken over.

## clone_stop and clone_start (either machine)

```json
{ "type": "clone_stop", "disable": false }
{ "type": "clone_start", "units": ["docker.service", "postgresql@16-main.service"] }
```

`clone_stop` stops the services that write, and with `disable` disables
them too. Result: `{ "stopped": [...] }`.

`clone_start` enables (when disabled) and starts exactly the units given,
containerd and Docker first, then sockets, services and timers. Only
service, socket and timer names are taken. Result:
`{ "started": [...], "failed": [{ "unit": "...", "error": "..." }] }`.

## clone_cleanup (destination)

```json
{ "type": "clone_cleanup", "public_key": "ssh-ed25519 AAAA..." }
```

Takes the key's line off. Once no key is left: the sudoers rule, the
staging folder with any copy in it, and the `serveros-clone` account and
its home. Result: `{ "removed": true }`. Running it again changes nothing.

## The services that write

Running services, active timers and active sockets that aren't the base
system. Sockets and timers are stopped first, so nothing starts a service
again; a socket counts when its service would (`docker.socket`). A
template instance's wrapper that's up goes with it (`postgresql.service`
for `postgresql@16-main.service`), as it would start the instances again
at the next boot.

Never stopped, whatever else: the daemon (`serverosd`), ssh and sshd
(their sockets and per-connection units too), systemd's own, dbus, the
network (networking, networkd-dispatcher, NetworkManager, wpa_supplicant,
dhcpcd, netplan), gettys and user sessions.

Also kept running: polkit, rsyslog and syslog-ng, accounts-daemon, snapd,
apparmor, auditd, udisks2, fwupd, irqbalance, thermald, chrony and ntp,
multipathd, iscsid, LVM, mdadm and ZFS daemons, NFS client daemons, sssd
and nscd, lxcfs, cloud-init, guest agents (qemu-guest-agent,
open-vm-tools, Hyper-V, Google, Azure, DigitalOcean, AWS SSM and the like)
and a desktop's own (display managers, bluetooth, avahi, cups).

Everything else running is stopped: Docker and containerd, databases, web
servers, cron, atd, unattended-upgrades, packagekit, cloudflared and the
daemon's own tunnel, tailscaled, wg-quick, pm2 and app units. Timers stay
when they're the distribution's own (apt-daily, logrotate, man-db, fstrim,
e2scrub, motd-news, update-notifier, systemd's, dpkg-db-backup, sysstat
and the like); the rest are stopped.

## Left out, and left alone

Each path is left out of the copy and left alone by the apply:

- The machine's own: /proc /sys /dev /run /tmp /var/tmp /lost+found
  /snap /boot /lib/modules /usr/lib/modules /etc/fstab /etc/crypttab
  /etc/mtab /etc/hostname /etc/hosts /etc/resolv.conf /etc/machine-id
  /var/lib/dbus/machine-id /etc/netplan /etc/network /etc/systemd/network
  /etc/NetworkManager /var/lib/NetworkManager /etc/cloud /var/lib/cloud
  /var/lib/dhcp /etc/ssh/ssh_host_* /etc/default/grub
  /etc/default/grub.d /var/lib/systemd/random-seed /swapfile /swap.img
  /var/log/journal /var/cache/apt /var/lib/docker/overlay2/*/merged.
- /mnt and /media, except real filesystems mounted right inside them (a
  data volume at /mnt/volume_x comes along).
- The daemon's own: /etc/serveros (but tunnel.env, and daemon.toml's
  settings through the marker), /usr/local/bin/serverosd and the copies an
  update keeps beside it, /etc/systemd/system/serverosd.service and its
  drop-ins, /var/log/serveros, /var/lib/serveros/state.db* (the app state
  goes through the marker), /var/lib/serveros/jobs, starts,
  inventory.json and update.json, /var/lib/serveros/clone,
  /etc/sudoers.d/serveros-clone and /var/lib/serveros-clone.
- Mounts that aren't real filesystems, on either machine.

The rest of /var/lib/serveros (apps, keys, networks, backups,
manifest.json, clones, firewall.nft) comes along.

## Worth knowing

- The destination takes the source's users, passwords, SSH keys and
  firewall rules, and keeps its own kernel, network settings and hostname.
  Packages come along as files: dpkg's records name the source's kernel
  packages, while /boot and the modules stay the destination's.
- A container runs again on the destination if Docker starts it (a
  restart policy, or Compose). One started by hand without one stays
  stopped.
- The source keeps its project networks' WireGuard interfaces until its
  daemon is told to take them down; the destination brings up the same
  ones with the same keys.
- Data on network shares, under /mnt or /media (other than volumes mounted
  right inside them) and on removable media isn't copied.
- rsync reads the whole file list before it sends (for a true
  percentage), which takes memory on large trees: about 100 bytes a file.
