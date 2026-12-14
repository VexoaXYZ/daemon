//! The receiving end of a machine copy, on the destination: an account of
//! its own, `serveros-clone`, which one key opens and which can do one
//! thing, run rrsync as root writing only into the staging folder.
//!
//! Not the backup receiver's account: that one is locked by sshd into
//! SFTP inside its own folder, and its keys are rewritten as SFTP-only
//! whenever it changes, so a key there could never run rsync.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use daemon_jobs::{Failure, Progress};
use serde_json::{json, Value};
use tokio::sync::watch;

use crate::{
    arch, free_bytes, glob, install, on_path, os_release, private_dir, run, Machine, CLONE_USER,
    RECEIVER_HOME, RRSYNC, SUDOERS,
};

/// "algorithm base64", as a public key the receiver takes.
pub fn valid_public_key(key: &str) -> bool {
    let mut parts = key.split_whitespace();
    let algo = parts.next().unwrap_or("");
    let body = parts.next().unwrap_or("");
    matches!(
        algo,
        "ssh-ed25519"
            | "ssh-rsa"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
            | "sk-ssh-ed25519@openssh.com"
    ) && body.len() > 20
        && body
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')
        && !key.contains('\n')
}

fn bare(key: &str) -> String {
    key.split_whitespace().take(2).collect::<Vec<_>>().join(" ")
}

/// The key in an authorized_keys line, after the options before it.
fn key_in_line(line: &str) -> Option<String> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let words: Vec<&str> = line.split_whitespace().collect();
    words.iter().enumerate().find_map(|(i, w)| {
        let candidate = format!("{w} {}", words.get(i + 1).unwrap_or(&""));
        valid_public_key(&candidate).then(|| bare(&candidate))
    })
}

/// What a key may run: rrsync, write-only, in the staging folder.
pub fn forced_command(staging: &Path) -> String {
    format!("sudo -n {RRSYNC} -wo {}", staging.display())
}

/// The account's authorized_keys: one line per key, each with nothing
/// allowed but the forced command.
pub fn authorized_keys(
    existing: &str,
    staging: &Path,
    add: Option<&str>,
    remove: Option<&str>,
) -> String {
    let mut keys: Vec<String> = existing.lines().filter_map(key_in_line).collect();
    if let Some(key) = add {
        keys.push(bare(key));
    }
    if let Some(key) = remove {
        let key = bare(key);
        keys.retain(|k| *k != key);
    }
    let mut seen = std::collections::HashSet::new();
    keys.retain(|k| seen.insert(k.clone()));
    keys.iter()
        .map(|key| {
            format!(
                "restrict,command=\"{}\" {key} {CLONE_USER}\n",
                forced_command(staging)
            )
        })
        .collect()
}

/// The sudoers drop-in: rrsync as root, exactly as the forced command runs
/// it, keeping the command the client asked for, which rrsync checks.
pub fn sudoers(staging: &Path) -> String {
    format!(
        "# Written by serverosd while this machine receives a copy of another one.\n\
         # {CLONE_USER} may run rrsync as root, writing only into {staging}.\n\
         Defaults:{CLONE_USER} !requiretty, !use_pty, !log_input, !log_output\n\
         Defaults:{CLONE_USER} env_keep += \"SSH_ORIGINAL_COMMAND\"\n\
         {CLONE_USER} ALL=(root) NOPASSWD: {RRSYNC} -wo {staging}\n",
        staging = staging.display()
    )
}

/// What in sshd's settings for the account (`sshd -T -C user=...`) would
/// keep a key from running the forced command.
pub fn check_sshd(effective: &str) -> Result<(), String> {
    let mut allow_users = Vec::new();
    let mut allow_groups = Vec::new();
    for line in effective.lines() {
        let Some((key, value)) = line.trim().split_once(' ') else {
            continue;
        };
        let value = value.trim();
        let user_part = |pattern: &str| pattern.split('@').next().unwrap_or_default().to_string();
        match key.to_ascii_lowercase().as_str() {
            "forcecommand" if value != "none" => {
                return Err(format!(
                    "sshd runs {value} for {CLONE_USER} instead of the command it's given"
                ))
            }
            "chrootdirectory" if value != "none" => {
                return Err(format!("sshd locks {CLONE_USER} into {value}"))
            }
            "pubkeyauthentication" if value == "no" => return Err("sshd doesn't take keys".into()),
            "allowusers" => allow_users.extend(value.split_whitespace().map(user_part)),
            "allowgroups" => allow_groups.extend(value.split_whitespace().map(str::to_string)),
            "denyusers"
                if value
                    .split_whitespace()
                    .any(|p| glob(&user_part(p), CLONE_USER)) =>
            {
                return Err(format!("sshd's DenyUsers turns {CLONE_USER} away"))
            }
            "denygroups" if value.split_whitespace().any(|p| glob(p, CLONE_USER)) => {
                return Err(format!("sshd's DenyGroups turns {CLONE_USER} away"))
            }
            "authorizedkeysfile"
                if !value.split_whitespace().any(|f| {
                    matches!(
                        f,
                        ".ssh/authorized_keys"
                            | "%h/.ssh/authorized_keys"
                            | "~/.ssh/authorized_keys"
                    )
                }) =>
            {
                return Err(format!(
                    "sshd reads keys from {value}, not ~/.ssh/authorized_keys"
                ))
            }
            _ => {}
        }
    }
    if !allow_users.is_empty() && !allow_users.iter().any(|p| glob(p, CLONE_USER)) {
        return Err(format!("sshd's AllowUsers doesn't let {CLONE_USER} in"));
    }
    if !allow_groups.is_empty() && !allow_groups.iter().any(|p| glob(p, CLONE_USER)) {
        return Err(format!("sshd's AllowGroups doesn't let {CLONE_USER} in"));
    }
    Ok(())
}

fn sshd() -> Option<&'static str> {
    ["/usr/sbin/sshd", "/sbin/sshd", "/usr/bin/sshd"]
        .into_iter()
        .find(|p| Path::new(p).is_file())
}

async fn user_exists() -> bool {
    run("id", &["-u", CLONE_USER]).await.is_ok()
}

fn host_key(machine: &Machine<'_>) -> Option<String> {
    ["ed25519", "ecdsa", "rsa"].iter().find_map(|kind| {
        std::fs::read_to_string(machine.path(&format!("/etc/ssh/ssh_host_{kind}_key.pub")))
            .ok()
            .map(|k| bare(&k))
    })
}

fn fail(e: std::io::Error) -> Failure {
    Failure::new("receiver", e.to_string())
}

/// Sets the receiver up for `public_key` (`clone_receiver`). Running it
/// again with the same key changes nothing.
pub async fn set_up(
    machine: &Machine<'_>,
    public_key: &str,
    cancel: &mut watch::Receiver<bool>,
    progress: &Progress,
) -> Result<Value, Failure> {
    if !valid_public_key(public_key) {
        return Err(Failure::new(
            "receiver",
            "that is not a public key ServerOS recognises",
        ));
    }
    let Some(sshd) = sshd() else {
        return Err(Failure::new("receiver", "OpenSSH's server isn't installed")
            .with_next_step("Install openssh-server on this machine, then try again."));
    };

    // rrsync comes with rsync 3.2.4 and later, and is a Python script.
    let mut missing: Vec<&str> = Vec::new();
    if !Path::new(RRSYNC).is_file() {
        missing.push("rsync");
    }
    if !on_path("sudo") {
        missing.push("sudo");
    }
    if !on_path("python3") {
        missing.push("python3");
    }
    if !missing.is_empty() {
        install(&missing, cancel, progress).await?;
    }
    if !Path::new(RRSYNC).is_file() || run(RRSYNC, &["-h"]).await.is_err() {
        return Err(Failure::new(
            "receiver",
            format!("{RRSYNC} isn't there or won't run: it comes with rsync 3.2.4 and later"),
        )
        .with_next_step(
            "Install rsync 3.2.4 or later and python3 on this machine, then try again.",
        ));
    }
    let main_sudoers = std::fs::read_to_string(machine.path("/etc/sudoers")).unwrap_or_default();
    if !main_sudoers.lines().any(|l| {
        l.trim_start().starts_with("#includedir /etc/sudoers.d")
            || l.trim_start().starts_with("@includedir /etc/sudoers.d")
    }) {
        return Err(Failure::new(
            "receiver",
            "/etc/sudoers doesn't read /etc/sudoers.d, so the copy can't be let in",
        )
        .with_next_step(
            "Add `@includedir /etc/sudoers.d` to /etc/sudoers with visudo, then try again.",
        ));
    }

    if !user_exists().await {
        run(
            "useradd",
            &[
                "--system",
                "--no-create-home",
                "--home-dir",
                RECEIVER_HOME,
                "--shell",
                "/bin/sh",
                CLONE_USER,
            ],
        )
        .await?;
    }
    // A shell for the forced command, and no password, but not locked,
    // which sshd would turn keys away for.
    run("usermod", &["--shell", "/bin/sh", "-p", "*", CLONE_USER]).await?;

    let staging = machine.staging();
    private_dir(&machine.clone_dir())?;
    std::fs::create_dir_all(&staging).map_err(fail)?;

    let home = machine.path(RECEIVER_HOME);
    let ssh_dir = home.join(".ssh");
    let keys_file = ssh_dir.join("authorized_keys");
    std::fs::create_dir_all(&ssh_dir).map_err(fail)?;
    let existing = std::fs::read_to_string(&keys_file).unwrap_or_default();
    let keys = authorized_keys(&existing, &staging, Some(public_key), None);
    if keys != existing {
        std::fs::write(&keys_file, &keys).map_err(fail)?;
    }
    // All root's, so nothing that logs in can change who may.
    for (path, mode) in [
        (home.as_path(), 0o755),
        (ssh_dir.as_path(), 0o755),
        (keys_file.as_path(), 0o644),
    ] {
        std::os::unix::fs::chown(path, Some(0), Some(0)).map_err(fail)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(fail)?;
    }

    let drop_in = machine.path(SUDOERS);
    let wanted = sudoers(&staging);
    if std::fs::read_to_string(&drop_in).ok().as_deref() != Some(wanted.as_str()) {
        // sudo skips names with a dot in them, so it never reads this half
        // written or unchecked.
        let checking = drop_in.with_extension("new");
        std::fs::write(&checking, &wanted).map_err(fail)?;
        std::fs::set_permissions(&checking, std::fs::Permissions::from_mode(0o440))
            .map_err(fail)?;
        if let Err(f) = run("visudo", &["-cf", &checking.to_string_lossy()]).await {
            let _ = std::fs::remove_file(&checking);
            return Err(Failure::new(
                "receiver",
                "visudo didn't accept the rule that lets the copy in",
            )
            .with_output(vec![f.message]));
        }
        std::fs::rename(&checking, &drop_in).map_err(fail)?;
    }

    // sshd -T stops short when /run/sshd isn't there yet (sshd started by
    // its socket, before anyone logged in): then it's not known, not wrong.
    match run(
        sshd,
        &[
            "-T",
            "-C",
            &format!("user={CLONE_USER},host=localhost,addr=127.0.0.1"),
        ],
    )
    .await
    {
        Ok(effective) => {
            if let Err(why) = check_sshd(&effective) {
                return Err(
                    Failure::new("receiver", format!("{why}, so the copy can't come in"))
                        .with_next_step("Change sshd's settings for that account, then try again."),
                );
            }
        }
        Err(f) => {
            progress
                .line(format!(
                    "sshd's settings couldn't be read to check them: {}",
                    f.message
                ))
                .await
        }
    }

    let os = os_release(machine);
    progress
        .line(format!(
            "{CLONE_USER} may write a copy into {}",
            staging.display()
        ))
        .await;
    Ok(json!({
        "user": CLONE_USER,
        "host_key": host_key(machine),
        "staging": staging,
        "free_bytes": free_bytes(&staging),
        "os": os,
        "arch": arch(),
    }))
}

/// Takes the key off the receiver (`clone_cleanup`); once none is left,
/// the rule for sudo, the staging folder (with any copy in it) and the
/// account go too. Running it again changes nothing.
pub async fn clean_up(
    machine: &Machine<'_>,
    public_key: &str,
    progress: &Progress,
) -> Result<Value, Failure> {
    let home = machine.path(RECEIVER_HOME);
    let keys_file = home.join(".ssh/authorized_keys");
    let existing = std::fs::read_to_string(&keys_file).unwrap_or_default();
    let keys = authorized_keys(&existing, &machine.staging(), None, Some(public_key));
    if keys != existing {
        std::fs::write(&keys_file, &keys).map_err(fail)?;
    }
    if !keys.is_empty() {
        progress
            .line("the key is off the receiver; others stay, so the receiver does too")
            .await;
        return Ok(json!({ "removed": true }));
    }
    match std::fs::remove_file(machine.path(SUDOERS)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(fail(e)),
        _ => {}
    }
    let staged = machine.clone_dir();
    let removed = tokio::task::spawn_blocking(move || std::fs::remove_dir_all(staged))
        .await
        .map_err(|e| Failure::new("receiver", e.to_string()))?;
    match removed {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(fail(e)),
        _ => {}
    }
    let mut user_removed = true;
    if user_exists().await {
        if let Err(f) = run("userdel", &[CLONE_USER]).await {
            user_removed = false;
            progress
                .line(format!("{CLONE_USER} couldn't be removed: {}", f.message))
                .await;
        }
    }
    let _ = std::fs::remove_dir_all(&home);
    progress
        .line("the receiver and anything copied into it are gone")
        .await;
    Ok(json!({ "removed": true, "user_removed": user_removed }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_A: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const KEY_B: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIObbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn a_key_may_only_write_into_the_staging_folder() {
        let staging = Path::new("/var/lib/serveros/clone/root");
        let once = authorized_keys("", staging, Some(&format!("{KEY_A} panel")), None);
        assert_eq!(
            once,
            format!("restrict,command=\"sudo -n /usr/bin/rrsync -wo /var/lib/serveros/clone/root\" {KEY_A} serveros-clone\n")
        );
        // The same key again changes nothing; another is a line of its own.
        assert_eq!(authorized_keys(&once, staging, Some(KEY_A), None), once);
        let two = authorized_keys(&once, staging, Some(KEY_B), None);
        assert_eq!(two.lines().count(), 2);
        assert_eq!(authorized_keys(&two, staging, None, Some(KEY_B)), once);
        assert_eq!(authorized_keys(&once, staging, None, Some(KEY_A)), "");
    }

    #[test]
    fn sudo_runs_rrsync_as_the_forced_command_does_and_nothing_else() {
        let staging = Path::new("/var/lib/serveros/clone/root");
        let rule = sudoers(staging);
        assert!(rule.contains(
            "\nserveros-clone ALL=(root) NOPASSWD: /usr/bin/rrsync -wo /var/lib/serveros/clone/root\n"
        ));
        assert!(rule.contains("env_keep += \"SSH_ORIGINAL_COMMAND\""));
        assert!(rule.contains("!use_pty"));
        assert!(forced_command(staging).starts_with("sudo -n /usr/bin/rrsync -wo "));
        assert!(rule.ends_with(&format!(
            "{}\n",
            forced_command(staging).trim_start_matches("sudo -n ")
        )));
    }

    #[test]
    fn sshd_settings_that_would_turn_the_copy_away_are_named() {
        let fine = "port 22\npubkeyauthentication yes\nforcecommand none\nchrootdirectory none\nauthorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2\n";
        assert!(check_sshd(fine).is_ok());
        assert!(check_sshd(&format!("{fine}allowusers deploy serveros-*\n")).is_ok());
        assert!(
            check_sshd(&format!("{fine}allowusers deploy root@10.0.0.1\n"))
                .unwrap_err()
                .contains("AllowUsers")
        );
        assert!(check_sshd(&format!("{fine}denyusers serveros-clone\n")).is_err());
        assert!(check_sshd("forcecommand internal-sftp\n")
            .unwrap_err()
            .contains("internal-sftp"));
        assert!(check_sshd("chrootdirectory /srv\n").is_err());
        assert!(check_sshd("authorizedkeysfile /etc/ssh/keys/%u\n").is_err());
    }

    #[test]
    fn only_public_keys_are_taken() {
        assert!(valid_public_key(KEY_A));
        assert!(!valid_public_key("ssh-ed25519 short"));
        assert!(!valid_public_key("ssh-dss AAAAB3NzaC1kc3MAAACBAP"));
        assert!(!valid_public_key(&format!("{KEY_A}\nssh-rsa x")));
    }
}
