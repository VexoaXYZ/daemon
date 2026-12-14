//! Copying a whole machine to another one: the `clone_*` jobs.
//!
//! The destination lets one key write into a staging folder over rsync
//! (`receiver`). The source copies its whole root there, every real
//! filesystem under it, leaving out what belongs to its own hardware and
//! identity (`rules`); the last copy first stops and disables the services
//! that write (`writers`) and ends with a marker that says the copy is
//! finished (`send`, `marker`). The destination then puts the copy in
//! place over its own root, keeping what's its own, with hard links to the
//! staged files so the data isn't copied a second time (`apply`).
//!
//! What each job takes and gives back is in docs/moving-machines.md.

use std::path::{Path, PathBuf};
use std::time::Duration;

use daemon_core::Paths;
use daemon_jobs::{run_child, Failure, Progress};
use daemon_state::State;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

pub mod apply;
pub mod marker;
pub mod receiver;
pub mod rsync;
pub mod rules;
pub mod send;
pub mod writers;

/// The account a source connects to the destination as.
pub const CLONE_USER: &str = "serveros-clone";
/// That account's home, holding only its authorized_keys, owned by root.
pub const RECEIVER_HOME: &str = "/var/lib/serveros-clone";
/// What lets it run rrsync, and nothing else, as root.
pub const SUDOERS: &str = "/etc/sudoers.d/serveros-clone";
pub const RRSYNC: &str = "/usr/bin/rrsync";
/// In the staging root: written last by the final copy.
pub const MARKER: &str = ".serveros-clone-final";

/// The machine a job runs on: its root ("/" but in tests), the daemon's
/// paths under it, its state, and the id the panel gave it.
pub struct Machine<'a> {
    pub root: PathBuf,
    pub paths: Paths,
    pub state: &'a State,
    pub machine_id: String,
}

impl Machine<'_> {
    /// An absolute path on this machine.
    pub fn path(&self, absolute: &str) -> PathBuf {
        self.root.join(absolute.trim_start_matches('/'))
    }

    /// Everything a copy keeps here: the staging root and the sender's
    /// scratch files. Left out of every copy, and left alone by an apply.
    pub fn clone_dir(&self) -> PathBuf {
        self.paths.state_dir.join("clone")
    }

    pub fn staging(&self) -> PathBuf {
        self.clone_dir().join("root")
    }

    pub fn marker(&self) -> PathBuf {
        self.staging().join(MARKER)
    }

    /// Whether systemd runs this machine (always, but in a container).
    pub fn systemd(&self) -> bool {
        self.path("/run/systemd/system").is_dir()
    }
}

/// ID and VERSION_ID from /etc/os-release.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OsRelease {
    pub id: String,
    pub version_id: String,
}

pub fn os_release(machine: &Machine<'_>) -> OsRelease {
    let text = std::fs::read_to_string(machine.path("/etc/os-release"))
        .or_else(|_| std::fs::read_to_string(machine.path("/usr/lib/os-release")))
        .unwrap_or_default();
    parse_os_release(&text)
}

pub fn parse_os_release(text: &str) -> OsRelease {
    let mut release = OsRelease::default();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .to_string();
        match key.trim() {
            "ID" => release.id = value,
            "VERSION_ID" => release.version_id = value,
            _ => {}
        }
    }
    release
}

/// The machine's architecture, as `uname -m` says it.
pub fn arch() -> &'static str {
    std::env::consts::ARCH
}

pub fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|h| h.trim().to_string())
        .unwrap_or_default()
}

/// Bytes free for root on the filesystem holding `path`.
pub fn free_bytes(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    (unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) } == 0)
        .then(|| stat.f_bavail as u64 * stat.f_frsize as u64)
}

/// `*` for any run of characters and `?` for one, as in unit and user
/// patterns.
pub(crate) fn glob(pattern: &str, name: &str) -> bool {
    fn go(p: &[u8], n: &[u8]) -> bool {
        match p.split_first() {
            None => n.is_empty(),
            Some((b'*', rest)) => (0..=n.len()).any(|i| go(rest, &n[i..])),
            Some((b'?', rest)) => !n.is_empty() && go(rest, &n[1..]),
            Some((c, rest)) => n.first() == Some(c) && go(rest, &n[1..]),
        }
    }
    go(pattern.as_bytes(), name.as_bytes())
}

/// Writes a file only root can read.
pub(crate) fn write_private(path: &Path, contents: &str) -> Result<(), Failure> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut f| f.write_all(contents.as_bytes()))
        .map_err(|e| Failure::new("clone", format!("could not write {}: {e}", path.display())))
}

/// A directory only root can enter.
pub(crate) fn private_dir(path: &Path) -> Result<(), Failure> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(path)
        .and_then(|()| std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)))
        .map_err(|e| Failure::new("clone", format!("could not make {}: {e}", path.display())))
}

/// Runs a short command, giving back what it printed, or a failure with
/// what it said on stderr.
pub(crate) async fn run(program: &str, args: &[&str]) -> Result<String, Failure> {
    let output = tokio::process::Command::new(program)
        .args(args)
        .env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("LC_ALL", "C.UTF-8")
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|e| Failure::new("clone", format!("could not run {program}: {e}")))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        let said = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(Failure::new(
            "clone",
            if said.is_empty() {
                format!("{program} {} failed", args.join(" "))
            } else {
                format!("{program} {} failed: {said}", args.join(" "))
            },
        ))
    }
}

/// Whether a program is on the daemon's PATH.
pub(crate) fn on_path(program: &str) -> bool {
    [
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    ]
    .iter()
    .any(|dir| Path::new(dir).join(program).is_file())
}

/// Installs packages from the machine's own repositories (apt only).
pub(crate) async fn install(
    packages: &[&str],
    cancel: &mut watch::Receiver<bool>,
    progress: &Progress,
) -> Result<(), Failure> {
    if !on_path("apt-get") {
        return Err(Failure::new(
            "install",
            format!("{} isn't installed here", packages.join(" and ")),
        )
        .with_next_step(format!(
            "Install {} on this machine, then try again.",
            packages.join(" and ")
        )));
    }
    progress
        .line(format!("installing {}", packages.join(", ")))
        .await;
    let script = format!(
        "apt-get update -q && apt-get install -y -q --no-install-recommends {}",
        packages.join(" ")
    );
    let outcome = run_child(
        "sh",
        &["-c", &script],
        None,
        &[("DEBIAN_FRONTEND", "noninteractive")],
        Duration::from_secs(600),
        cancel,
        progress,
        None,
    )
    .await;
    if outcome.success() {
        Ok(())
    } else {
        Err(Failure::new(
            "install",
            format!("couldn't install {}", packages.join(", ")),
        )
        .with_output(outcome.tail().to_vec()))
    }
}

/// Whether a process is installing packages: dpkg, apt, or an unattended
/// upgrade (not its shutdown watcher, which runs all the time).
fn installing(cmdline: &[u8]) -> bool {
    let args: Vec<&str> = cmdline
        .split(|b| *b == 0)
        .filter_map(|a| std::str::from_utf8(a).ok())
        .take(2)
        .collect();
    let base = |a: &&str| a.rsplit('/').next().unwrap_or_default().to_string();
    let first = args.first().map(base).unwrap_or_default();
    let second = args.get(1).map(base).unwrap_or_default();
    matches!(first.as_str(), "dpkg" | "apt" | "apt-get" | "aptitude")
        || first == "unattended-upgrade"
        || second == "unattended-upgrade"
}

fn installing_now() -> bool {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return false;
    };
    entries.filter_map(Result::ok).any(|e| {
        e.file_name().to_string_lossy().parse::<u32>().is_ok()
            && std::fs::read(e.path().join("cmdline")).is_ok_and(|c| installing(&c))
    })
}

/// Waits (up to ten minutes) for packages being installed to finish, so a
/// copy never catches dpkg's files half written.
pub(crate) async fn wait_for_installs(
    cancel: &mut watch::Receiver<bool>,
    progress: &Progress,
) -> Result<(), Failure> {
    let until = std::time::Instant::now() + Duration::from_secs(600);
    let mut said = false;
    while installing_now() {
        if !said {
            progress
                .line("packages are being installed: waiting for that to finish")
                .await;
            said = true;
        }
        if std::time::Instant::now() > until {
            return Err(Failure::new(
                "packages",
                "packages were still being installed after ten minutes",
            )
            .with_next_step("Let the installation finish, then try again."));
        }
        if *cancel.borrow() {
            return Err(Failure::new("cancelled", "cancelled"));
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::Arc;

    use daemon_jobs::Progress;
    use daemon_state::State;

    // Only the Linux-only tests run rsync.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn progress() -> Progress {
        let state = Arc::new(State::in_memory().unwrap());
        let id = uuid::Uuid::new_v4();
        state.record_job(id, "test", "test", "{}").unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel(4096);
        tokio::spawn(async move { while rx.recv().await.is_some() {} });
        Progress::new(id, state, tx, vec![])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_release_is_read_as_systemd_writes_it() {
        let release = parse_os_release(
            "PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\nID_LIKE=debian\n",
        );
        assert_eq!(
            release,
            OsRelease {
                id: "ubuntu".into(),
                version_id: "24.04".into()
            }
        );
    }

    #[test]
    fn patterns_match_whole_names() {
        assert!(glob("systemd-*", "systemd-journald"));
        assert!(glob("ssh@*", "ssh@3-10.0.0.1:22-10.0.0.9:50000"));
        assert!(glob("e2scrub*", "e2scrub_all"));
        assert!(!glob("ssh", "sshd"));
        assert!(glob("hv-?vp-daemon", "hv-kvp-daemon"));
    }

    #[test]
    fn only_package_installs_count_as_installing() {
        assert!(installing(b"/usr/bin/dpkg\0--configure\0-a\0"));
        assert!(installing(b"apt-get\0install\0nginx\0"));
        assert!(installing(
            b"/usr/bin/python3\0/usr/bin/unattended-upgrade\0--download-only\0"
        ));
        assert!(!installing(
            b"/usr/bin/python3\0/usr/share/unattended-upgrades/unattended-upgrade-shutdown\0--wait-for-signal\0"
        ));
        assert!(!installing(b"/usr/sbin/packagekitd\0"));
    }

    #[test]
    fn paths_follow_the_machine_root() {
        let state = State::in_memory().unwrap();
        let machine = Machine {
            root: PathBuf::from("/tmp/box"),
            paths: Paths::under(Path::new("/tmp/box")),
            state: &state,
            machine_id: "m1".into(),
        };
        assert_eq!(
            machine.staging(),
            PathBuf::from("/tmp/box/var/lib/serveros/clone/root")
        );
        assert_eq!(
            machine.marker(),
            PathBuf::from("/tmp/box/var/lib/serveros/clone/root/.serveros-clone-final")
        );
        assert_eq!(
            machine.path("/etc/sudoers.d/serveros-clone"),
            PathBuf::from("/tmp/box/etc/sudoers.d/serveros-clone")
        );
    }
}
