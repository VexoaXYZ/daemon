//! The services that write: everything running that isn't the base
//! system. They're stopped for the last copy, so nothing changes while it
//! runs, and disabled once it's finished, so the old machine doesn't go on
//! doing the new one's work after a reboot (cron mailing twice, a VPN node
//! with the same key on two machines). Disabled only after the copy, which
//! keeps them enabled, so they start on the new machine. The daemon, SSH
//! and the network are never among them, whatever else is.

use daemon_jobs::{capture_child, Captured, Failure, Progress};
use serde::Serialize;
use tokio::sync::watch;

use crate::glob;

/// Services of the base system, left running (names without `.service`).
const KEEP_SERVICES: &[&str] = &[
    // The daemon and the way in.
    "serverosd",
    "ssh",
    "sshd",
    "ssh@*",
    "sshd@*",
    "sshd-*",
    // systemd and the base system.
    "systemd-*",
    "dbus",
    "dbus-broker",
    "getty@*",
    "serial-getty@*",
    "console-getty",
    "container-getty@*",
    "autovt@*",
    "user@*",
    "user-runtime-dir@*",
    "polkit",
    "polkitd",
    "rsyslog",
    "syslog-ng",
    "syslog",
    "accounts-daemon",
    "snapd",
    "snapd.*",
    "apparmor",
    "auditd",
    "upower",
    "udisks2",
    "fwupd",
    "irqbalance",
    "thermald",
    "acpid",
    "haveged",
    "rngd",
    "uuidd",
    "smartd",
    "smartmontools",
    "sysstat",
    "kerneloops",
    "whoopsie",
    "apport",
    "ubuntu-advantage",
    "ua-*",
    "landscape-client",
    "plymouth*",
    "lxcfs",
    "lxd-installer",
    "mdmonitor",
    "mdadm",
    "dm-event",
    "lvm2-*",
    "blk-availability",
    "multipathd",
    "iscsid",
    "open-iscsi",
    "zfs-*",
    "rpcbind",
    "rpc-*",
    "gssproxy",
    "nfs-idmapd",
    "nfs-blkmap",
    "sssd*",
    "nscd",
    "nslcd",
    "unscd",
    "chrony",
    "chronyd",
    "ntp",
    "ntpd",
    "ntpsec",
    "openntpd",
    // The network.
    "networking",
    "networkd-dispatcher",
    "NetworkManager*",
    "ModemManager",
    "wpa_supplicant*",
    "netplan-*",
    "ifup@*",
    "dhcpcd*",
    "iwd",
    "cloud-init*",
    "cloud-config",
    "cloud-final",
    // Guest agents.
    "qemu-guest-agent",
    "qemu-ga",
    "open-vm-tools",
    "vmtoolsd",
    "vgauth",
    "hv-*",
    "hyperv-*",
    "google-*",
    "gce-*",
    "waagent",
    "walinuxagent",
    "do-agent",
    "droplet-agent",
    "amazon-ssm-agent",
    "snap.amazon-ssm-agent.*",
    "ec2-instance-connect*",
    "oracle-cloud-agent*",
    "xe-daemon",
    "xe-linux-distribution",
    "vboxadd-service",
    "spice-vdagentd",
    // A desktop's own.
    "gdm",
    "gdm3",
    "lightdm",
    "sddm",
    "display-manager",
    "bluetooth",
    "avahi-daemon",
    "colord",
    "rtkit-daemon",
    "power-profiles-daemon",
    "switcheroo-control",
    "cups*",
];

/// Never stopped, whatever the lists say: the daemon, the way in and the
/// network.
const NEVER_STOP: &[&str] = &[
    "serverosd",
    "ssh",
    "sshd",
    "ssh@*",
    "sshd@*",
    "sshd-*",
    "systemd-*",
    "dbus*",
    "networking",
    "networkd-dispatcher",
    "NetworkManager*",
    "wpa_supplicant*",
    "dhcpcd*",
    "netplan-*",
    "ifup@*",
    "iwd",
    "getty@*",
    "serial-getty@*",
    "user@*",
];

/// The distribution's own timers, left running.
const KEEP_TIMERS: &[&str] = &[
    "apt-daily",
    "apt-daily-upgrade",
    "logrotate",
    "man-db",
    "fstrim",
    "e2scrub*",
    "motd-news",
    "update-notifier*",
    "systemd-*",
    "dpkg-db-backup",
    "sysstat*",
    "ua-*",
    "esm-cache",
    "fwupd-refresh",
    "snapd.*",
    "snap-repair",
    "apport-*",
    "plocate-updatedb",
    "mlocate",
    "updatedb",
    "lvm2-*",
    "zfs-*",
    "mdcheck*",
    "mdmonitor*",
    "btrfs-*",
];

fn any(patterns: &[&str], name: &str) -> bool {
    patterns.iter().any(|p| glob(p, name))
}

/// Whether a unit (`cron.service`, `docker.socket`, `certbot.timer`) is
/// one that writes. A socket writes when its service would.
pub fn is_writer(unit: &str) -> bool {
    let Some((name, kind)) = unit.rsplit_once('.') else {
        return false;
    };
    if name.is_empty() || any(NEVER_STOP, name) {
        return false;
    }
    match kind {
        "service" | "socket" => !any(KEEP_SERVICES, name) && !name.ends_with('@'),
        "timer" => !any(KEEP_TIMERS, name),
        _ => false,
    }
}

/// A unit name the panel may give: letters, digits and `:-_.@\`, with a
/// service, socket or timer suffix, never read as an option.
pub fn valid_unit(unit: &str) -> bool {
    !unit.is_empty()
        && unit.len() <= 256
        && !unit.starts_with('-')
        && unit
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ":-_.@\\".contains(c))
        && [".service", ".socket", ".timer"]
            .iter()
            .any(|s| unit.ends_with(s) && unit.len() > s.len())
}

/// The units to stop, from what systemd says is up: running services,
/// active timers and sockets. Sockets and timers come first, so nothing
/// starts a service again once it's stopped. A template instance's
/// wrapper that's up (`postgresql.service` for `postgresql@16-main`) goes
/// too, as it would start its instances again at the next boot.
pub fn writers(
    running: &[String],
    active: &[String],
    timers: &[String],
    sockets: &[String],
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut add = |unit: &str| {
        if is_writer(unit) && !out.iter().any(|u| u == unit) {
            out.push(unit.to_string());
        }
    };
    for unit in sockets.iter().chain(timers) {
        add(unit);
    }
    for unit in running {
        add(unit);
        if !is_writer(unit) {
            continue;
        }
        if let Some((template, _)) = unit.split_once('@') {
            let wrapper = format!("{template}.service");
            if active.contains(&wrapper) {
                add(&wrapper);
            }
        }
    }
    out
}

/// The order units start in: containerd and Docker first, then sockets,
/// services and timers.
pub fn start_order(units: &[String]) -> Vec<String> {
    let rank = |unit: &str| match unit {
        "containerd.service" => 0,
        "docker.socket" => 1,
        "docker.service" => 2,
        u if u.ends_with(".socket") => 3,
        u if u.ends_with(".service") => 4,
        _ => 5,
    };
    let mut ordered = units.to_vec();
    ordered.sort_by_key(|u| rank(u));
    ordered.dedup();
    ordered
}

/// The first word of each `systemctl list-units --plain --no-legend` line.
fn unit_names(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .filter_map(|line| {
            line.split_whitespace()
                .find(|w| !matches!(*w, "●" | "*" | "×"))
                .map(str::to_string)
        })
        .collect()
}

async fn systemctl(args: &[&str], cancel: &mut watch::Receiver<bool>) -> Captured {
    capture_child(
        "systemctl",
        args,
        &[],
        std::time::Duration::from_secs(300),
        cancel,
        10_000,
    )
    .await
}

async fn list(kind: &str, state: &str, cancel: &mut watch::Receiver<bool>) -> Vec<String> {
    let captured = systemctl(
        &[
            "list-units",
            &format!("--type={kind}"),
            &format!("--state={state}"),
            "--plain",
            "--no-legend",
            "--no-pager",
        ],
        cancel,
    )
    .await;
    unit_names(captured.stdout())
}

/// The writers up now.
pub async fn current(cancel: &mut watch::Receiver<bool>) -> Vec<String> {
    let running = list("service", "running", cancel).await;
    let active = list("service", "active", cancel).await;
    let timers = list("timer", "active", cancel).await;
    let sockets = list("socket", "active", cancel).await;
    writers(&running, &active, &timers, &sockets)
}

async fn is_active(unit: &str, cancel: &mut watch::Receiver<bool>) -> bool {
    let captured = systemctl(&["is-active", "--", unit], cancel).await;
    matches!(
        captured.stdout().first().map(|s| s.trim()),
        Some("active" | "activating" | "deactivating" | "reloading")
    )
}

/// Stops the writers up now and gives back what it stopped. If one is
/// still up afterwards, everything is started again and the stop fails.
pub async fn stop(
    cancel: &mut watch::Receiver<bool>,
    progress: &Progress,
) -> Result<Vec<String>, Failure> {
    let units = current(cancel).await;
    if units.is_empty() {
        progress.line("no services that write are running").await;
        return Ok(units);
    }
    progress
        .line(format!("stopping {}", units.join(", ")))
        .await;
    let mut args = vec!["stop", "--"];
    args.extend(units.iter().map(String::as_str));
    let stopped = systemctl(&args, cancel).await;
    let mut still = Vec::new();
    for unit in &units {
        if is_active(unit, cancel).await {
            still.push(unit.clone());
        }
    }
    if !still.is_empty() {
        let _ = start(&units, false, cancel, progress).await;
        return Err(
            Failure::new("stop", format!("{} wouldn't stop", still.join(", ")))
                .with_output(stopped.stderr().to_vec())
                .with_next_step(
                    "Everything stopped was started again. Check those services, then try again.",
                ),
        );
    }
    Ok(units)
}

/// Disables units, so a restart doesn't start them again. One that can't
/// be is said in the log.
pub async fn disable(units: &[String], cancel: &mut watch::Receiver<bool>, progress: &Progress) {
    if units.is_empty() {
        return;
    }
    let mut args = vec!["disable", "--"];
    args.extend(units.iter().map(String::as_str));
    match systemctl(&args, cancel).await {
        Captured::Exited { code: 0, .. } => {
            progress
                .line(format!(
                    "disabled {}, so a restart leaves them off",
                    units.join(", ")
                ))
                .await
        }
        other => {
            progress
                .line(format!(
                    "couldn't disable all of {}: {}",
                    units.join(", "),
                    other.stderr().last().cloned().unwrap_or_default()
                ))
                .await
        }
    }
}

/// Units to start again (not enable: they aren't disabled yet) if this is
/// dropped before it's disarmed: a final copy cut off by its job's time
/// limit still leaves the source running.
pub struct Restart {
    units: Vec<String>,
}

impl Restart {
    pub fn new(units: &[String]) -> Self {
        Self {
            units: units.to_vec(),
        }
    }

    pub fn disarm(mut self) {
        self.units.clear();
    }
}

impl Drop for Restart {
    fn drop(&mut self) {
        if self.units.is_empty() {
            return;
        }
        let units = start_order(&self.units);
        std::thread::spawn(move || {
            for unit in units.iter().filter(|u| valid_unit(u)) {
                let _ = std::process::Command::new("systemctl")
                    .args(["start", "--", unit])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
        });
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct StartFailure {
    pub unit: String,
    pub error: String,
}

/// Starts each unit, containerd and Docker first, enabling the ones that
/// are disabled when `enable`. What started, and what didn't with why.
pub async fn start(
    units: &[String],
    enable: bool,
    cancel: &mut watch::Receiver<bool>,
    progress: &Progress,
) -> (Vec<String>, Vec<StartFailure>) {
    let mut started = Vec::new();
    let mut failed = Vec::new();
    for unit in start_order(units) {
        if !valid_unit(&unit) {
            failed.push(StartFailure {
                unit: unit.clone(),
                error: "not a service, socket or timer name".into(),
            });
            continue;
        }
        if enable {
            let enabled = systemctl(&["is-enabled", "--", &unit], cancel).await;
            if enabled.stdout().first().map(|s| s.trim()) == Some("disabled") {
                let _ = systemctl(&["enable", "--", &unit], cancel).await;
            }
        }
        match systemctl(&["start", "--", &unit], cancel).await {
            Captured::Exited { code: 0, .. } => started.push(unit),
            Captured::Exited { stderr, .. } => failed.push(StartFailure {
                unit,
                error: stderr
                    .last()
                    .cloned()
                    .unwrap_or_else(|| "it wouldn't start".into()),
            }),
            Captured::TimedOut => failed.push(StartFailure {
                unit,
                error: "it didn't start within five minutes".into(),
            }),
            Captured::Cancelled => failed.push(StartFailure {
                unit,
                error: "cancelled".into(),
            }),
            Captured::Unstartable(e) => failed.push(StartFailure { unit, error: e }),
        }
    }
    if !started.is_empty() {
        progress
            .line(format!("started {}", started.join(", ")))
            .await;
    }
    for f in &failed {
        progress
            .line(format!("{} didn't start: {}", f.unit, f.error))
            .await;
    }
    (started, failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn what_writes_is_stopped_and_the_base_system_is_not() {
        let running = names(&[
            "accounts-daemon.service",
            "containerd.service",
            "cron.service",
            "dbus.service",
            "docker.service",
            "getty@tty1.service",
            "mysql.service",
            "nginx.service",
            "networkd-dispatcher.service",
            "polkit.service",
            "postgresql@16-main.service",
            "qemu-guest-agent.service",
            "rsyslog.service",
            "serial-getty@ttyS0.service",
            "serverosd.service",
            "serveros-tunnel.service",
            "ssh.service",
            "systemd-journald.service",
            "systemd-logind.service",
            "systemd-networkd.service",
            "systemd-resolved.service",
            "tailscaled.service",
            "unattended-upgrades.service",
            "user@0.service",
            "wg-quick@wg0.service",
            "pm2-deploy.service",
            "do-agent.service",
        ]);
        let active = names(&["postgresql.service", "ufw.service", "cron.service"]);
        let timers = names(&[
            "apt-daily.timer",
            "certbot.timer",
            "logrotate.timer",
            "backup-db.timer",
            "systemd-tmpfiles-clean.timer",
            "e2scrub_all.timer",
        ]);
        let sockets = names(&[
            "dbus.socket",
            "docker.socket",
            "ssh.socket",
            "systemd-journald.socket",
            "uuidd.socket",
            "snapd.socket",
            "cloud-init-hotplugd.socket",
        ]);
        assert_eq!(
            writers(&running, &active, &timers, &sockets),
            names(&[
                "docker.socket",
                "certbot.timer",
                "backup-db.timer",
                "containerd.service",
                "cron.service",
                "docker.service",
                "mysql.service",
                "nginx.service",
                "postgresql@16-main.service",
                "postgresql.service",
                "serveros-tunnel.service",
                "tailscaled.service",
                "unattended-upgrades.service",
                "wg-quick@wg0.service",
                "pm2-deploy.service",
            ])
        );
    }

    #[test]
    fn the_daemon_ssh_and_the_network_are_never_writers() {
        for unit in [
            "serverosd.service",
            "ssh.service",
            "sshd.service",
            "ssh.socket",
            "ssh@3-10.0.0.1:22-10.0.0.9:50000.service",
            "systemd-networkd.service",
            "systemd-resolved.service",
            "NetworkManager.service",
            "networking.service",
            "dbus.socket",
            "user@1000.service",
        ] {
            assert!(!is_writer(unit), "{unit}");
        }
    }

    #[test]
    fn units_start_with_docker_first() {
        assert_eq!(
            start_order(&names(&[
                "cron.service",
                "certbot.timer",
                "docker.service",
                "podman.socket",
                "docker.socket",
                "containerd.service",
            ])),
            names(&[
                "containerd.service",
                "docker.socket",
                "docker.service",
                "podman.socket",
                "cron.service",
                "certbot.timer",
            ])
        );
    }

    #[test]
    fn only_unit_names_are_taken_from_the_panel() {
        assert!(valid_unit("postgresql@16-main.service"));
        assert!(valid_unit("wg-quick@wg0.service"));
        assert!(valid_unit("docker.socket"));
        assert!(!valid_unit("--root=/x.service"));
        assert!(!valid_unit("cron"));
        assert!(!valid_unit("a b.service"));
        assert!(!valid_unit(".service"));
        assert!(!valid_unit("x.mount"));
    }

    #[test]
    fn list_units_lines_give_their_unit() {
        let lines = names(&[
            "cron.service loaded active running Regular background program processing daemon",
            "● failed.service loaded failed failed Something",
            "",
        ]);
        assert_eq!(
            unit_names(&lines),
            names(&["cron.service", "failed.service"])
        );
    }
}
