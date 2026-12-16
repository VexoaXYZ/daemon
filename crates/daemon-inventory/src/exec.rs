use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::process::Command;

use crate::InventoryError;

pub async fn output(program: &str, args: &[&str], timeout: Duration) -> Option<String> {
    let child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .env("LC_ALL", "C")
        .output();

    match tokio::time::timeout(timeout, child).await {
        Ok(Ok(out)) if out.status.success() => {
            Some(String::from_utf8_lossy(&out.stdout).into_owned())
        }
        _ => None,
    }
}

pub async fn output_stderr_ok(program: &str, args: &[&str], timeout: Duration) -> Option<String> {
    let child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env("LC_ALL", "C")
        .output();

    match tokio::time::timeout(timeout, child).await {
        Ok(Ok(out)) if out.status.success() => {
            let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
            text.push('\n');
            text.push_str(&String::from_utf8_lossy(&out.stderr));
            Some(text)
        }
        _ => None,
    }
}

pub async fn output_or_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<Option<String>, InventoryError> {
    let child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .env("LC_ALL", "C")
        .output();

    match tokio::time::timeout(timeout, child).await {
        Ok(Ok(out)) if out.status.success() => {
            Ok(Some(String::from_utf8_lossy(&out.stdout).into_owned()))
        }
        Ok(_) => Ok(None),
        Err(_) => Err(InventoryError::Timeout(format!(
            "{program} {}",
            args.join(" ")
        ))),
    }
}

/// The account nobody's files belong to: where a program runs when there
/// is no better user to run it as.
const NOBODY: (u32, u32) = (65534, 65534);

/// Where a program is looked for by name: the folders root's own commands
/// come from, never a PATH somebody else could have set.
const PROGRAM_DIRS: &[&str] = &[
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
    "/snap/bin",
];

/// The program `name` in the usual folders, when it's there.
pub fn find_program(name: &str) -> Option<PathBuf> {
    if name.is_empty() || name.contains('/') {
        return None;
    }
    PROGRAM_DIRS
        .iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|path| path.is_file())
}

/// A user's uid and gid, from /etc/passwd.
pub fn user_ids(name: &str) -> Option<(u32, u32)> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd_ids(&passwd, name)
}

fn passwd_ids(passwd: &str, name: &str) -> Option<(u32, u32)> {
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        if fields.next()? != name {
            return None;
        }
        fields.next()?;
        Some((fields.next()?.parse().ok()?, fields.next()?.parse().ok()?))
    })
}

/// Whether only root can change what runs when `program` is started: the
/// file itself, once its links are followed, and every folder above it
/// belong to root and nobody else may write to them.
pub fn only_root_can_change(program: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    let Ok(real) = std::fs::canonicalize(program) else {
        return false;
    };
    real.ancestors().all(|part| {
        std::fs::symlink_metadata(part)
            .is_ok_and(|meta| meta.uid() == 0 && meta.mode() & 0o022 == 0)
    })
}

/// Who a program found on the machine is run as when the daemon asks it
/// something (its version, say). The path came from a process's command
/// line or a unit, so whoever started that process chose it, and running
/// it as root would run their program as root.
///
/// As the user the service itself runs as, when that isn't root: the
/// program then does nothing its owner couldn't already. For a service of
/// root's (or of nobody the machine knows), as root only when nobody but
/// root can change the program, and as `nobody` otherwise. `None` is root.
pub fn probe_user(service_user: Option<&str>, program: &Path) -> Option<(u32, u32)> {
    probe_ids(service_user.and_then(user_ids), program)
}

/// `probe_user` for a service whose uid and gid are known. `file` is what
/// decides what runs: the program, or the config a program of the
/// machine's own is handed.
pub fn probe_ids(service_ids: Option<(u32, u32)>, file: &Path) -> Option<(u32, u32)> {
    match service_ids {
        Some((uid, gid)) if uid != 0 => Some((uid, gid)),
        _ if only_root_can_change(file) => None,
        _ => Some(NOBODY),
    }
}

/// A command for something found on the machine: run as `run_as` (see
/// `probe_user`), with an environment of its own rather than the daemon's,
/// and with no way to gain privileges through a setuid program.
pub fn probe_command(program: &Path, run_as: Option<(u32, u32)>) -> Command {
    let mut command = Command::new(program);
    command
        .current_dir("/")
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("LC_ALL", "C");
    // Only root can become somebody else; the daemon is, tests may not be.
    // SAFETY: geteuid only reads this process's own id.
    if unsafe { libc::geteuid() } == 0 {
        if let Some((uid, gid)) = run_as {
            command.uid(uid).gid(gid);
        }
    }
    #[cfg(target_os = "linux")]
    // SAFETY: prctl is a plain system call, fine between fork and exec.
    unsafe {
        command.pre_exec(|| {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command
}

/// Runs a program found on the machine and returns what it printed, like
/// `output` (and `output_stderr_ok` with `stderr_too`), through
/// `probe_command`.
pub async fn probe(
    program: &Path,
    args: &[&str],
    run_as: Option<(u32, u32)>,
    stderr_too: bool,
    timeout: Duration,
) -> Option<String> {
    let mut command = probe_command(program, run_as);
    command
        .args(args)
        .stdout(Stdio::piped())
        .stderr(if stderr_too {
            Stdio::piped()
        } else {
            Stdio::null()
        });

    match tokio::time::timeout(timeout, command.output()).await {
        Ok(Ok(out)) if out.status.success() => {
            let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
            if stderr_too {
                text.push('\n');
                text.push_str(&String::from_utf8_lossy(&out.stderr));
            }
            Some(text)
        }
        _ => None,
    }
}

pub fn version_from_banner(banner: &str) -> Option<String> {
    banner
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | '(' | ')' | '/' | '='))
        .map(|t| t.trim_start_matches('v'))
        .find(|t| {
            let mut parts = t.split('.');
            matches!((parts.next(), parts.next()), (Some(a), Some(b)) if a.chars().all(|c| c.is_ascii_digit()) && b.chars().next().is_some_and(|c| c.is_ascii_digit()))
        })
        .map(|t| t.trim_end_matches(|c: char| !c.is_ascii_alphanumeric()).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pulls_versions_out_of_common_banners() {
        assert_eq!(
            version_from_banner("postgres (PostgreSQL) 16.3 (Ubuntu 16.3-1)").as_deref(),
            Some("16.3")
        );
        assert_eq!(
            version_from_banner("nginx version: nginx/1.24.0").as_deref(),
            Some("1.24.0")
        );
        assert_eq!(
            version_from_banner("Redis server v=7.2.4 sha=00000000:0").as_deref(),
            Some("7.2.4")
        );
        assert_eq!(
            version_from_banner("mysqld  Ver 8.0.36-0ubuntu0.22.04.1 for Linux").as_deref(),
            Some("8.0.36-0ubuntu0.22.04.1")
        );
        assert_eq!(version_from_banner("no numbers here"), None);
    }

    #[test]
    fn users_are_read_from_passwd_by_name() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\nbroken:x:abc\n";
        assert_eq!(passwd_ids(passwd, "www-data"), Some((33, 33)));
        assert_eq!(passwd_ids(passwd, "root"), Some((0, 0)));
        assert_eq!(passwd_ids(passwd, "www"), None);
        assert_eq!(passwd_ids(passwd, "broken"), None);
    }

    #[test]
    fn a_program_somebody_else_can_change_is_not_roots_to_run() {
        use std::os::unix::fs::PermissionsExt;

        // A temporary folder is under one anybody can write to, whoever
        // owns the program in it.
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("redis-server");
        std::fs::write(&program, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!only_root_can_change(&program));
        assert!(!only_root_can_change(Path::new("/no/such/program")));
        assert_eq!(probe_user(None, &program), Some(NOBODY));
        assert_eq!(probe_user(Some("root"), &program), Some(NOBODY));
        assert_eq!(
            probe_user(Some("no-such-user-here"), &program),
            Some(NOBODY)
        );

        assert!(find_program("../bin/sh").is_none());
        assert!(find_program("").is_none());
        if let Some(sh) = find_program("sh") {
            // The machine's own shell, as long as it's set up the usual way.
            if only_root_can_change(&sh) {
                assert_eq!(probe_user(None, &sh), None);
                assert_eq!(probe_user(Some("root"), &sh), None);
            }
        }
    }
}
