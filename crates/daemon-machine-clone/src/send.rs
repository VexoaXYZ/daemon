//! The sending end, on the source (`clone_send`): its whole root to the
//! destination's staging folder over SSH, the destination's host key
//! pinned. The final copy stops the services that write first (starting
//! them again if it fails), ends with the marker, and then disables them
//! here.

use std::path::Path;
use std::time::Instant;

use daemon_jobs::{Failure, Progress};
use serde_json::{json, Value};
use tokio::sync::watch;

use crate::marker::{export_state, Marker};
use crate::rsync::{self, Ran};
use crate::{
    arch, hostname, install, on_path, os_release, private_dir, rules, wait_for_installs,
    write_private, writers, Machine, CLONE_USER, MARKER,
};

/// Where to send the copy.
#[derive(Debug, Clone, Copy)]
pub struct Target<'a> {
    pub host: &'a str,
    pub port: u16,
    pub private_key: &'a str,
    /// The destination's host key as its receiver gave it, pinned.
    pub host_key: &'a str,
}

/// The host and host key end up as an argument and a known_hosts line, so
/// neither may start with a dash or hold anything a name or key doesn't.
pub fn check_target(target: &Target<'_>) -> Result<(), Failure> {
    let host_ok = (1..=255).contains(&target.host.len())
        && target
            .host
            .starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        && target
            .host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-_:".contains(c));
    let mut key = target.host_key.split_whitespace();
    let algo = key.next().unwrap_or_default();
    let body = key.next().unwrap_or_default();
    let key_ok = crate::receiver::valid_public_key(&format!("{algo} {body}"));
    let private_ok =
        target.private_key.contains("PRIVATE KEY") && !target.private_key.trim().is_empty();
    if !host_ok {
        return Err(Failure::new(
            "copy",
            "the destination's address isn't one SSH can be given",
        ));
    }
    if !key_ok {
        return Err(
            Failure::new("copy", "the destination's host key isn't one SSH can pin")
                .with_next_step("Set the destination up to receive again, and send its host key."),
        );
    }
    if !private_ok || target.port == 0 {
        return Err(Failure::new(
            "copy",
            "the key or port to send with isn't usable",
        ));
    }
    Ok(())
}

/// `user@host:path`, with an IPv6 address in brackets.
fn remote(host: &str, path: &str) -> String {
    if host.contains(':') {
        format!("{CLONE_USER}@[{host}]:{path}")
    } else {
        format!("{CLONE_USER}@{host}:{path}")
    }
}

/// The known_hosts line for the pinned key.
fn known_host(host: &str, port: u16, host_key: &str) -> String {
    let name = if port == 22 {
        host.to_string()
    } else {
        format!("[{host}]:{port}")
    };
    let key: Vec<&str> = host_key.split_whitespace().take(2).collect();
    format!("{name} {}\n", key.join(" "))
}

/// The SSH command rsync runs: only this key, only this host key, no
/// config files, and a broken link noticed.
fn ssh_command(key: &Path, known: &Path, port: u16) -> String {
    format!(
        "ssh -F /dev/null -T -i {} -p {port} -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile={} -o GlobalKnownHostsFile=/dev/null -o ConnectTimeout=20 -o ServerAliveInterval=30 -o ServerAliveCountMax=10 -o Compression=no -o LogLevel=ERROR",
        key.display(),
        known.display()
    )
}

/// rsync's arguments for the whole root: archive with ACLs, extended
/// attributes, hard links and sparse files, owners by number, removing
/// what's gone from the source (but not what the rules leave out).
pub fn root_args(rules_file: &Path, ssh: &str, root: &Path, host: &str) -> Vec<String> {
    let mut source = root.display().to_string();
    if !source.ends_with('/') {
        source.push('/');
    }
    vec![
        "-aAXHS".into(),
        "--numeric-ids".into(),
        "--delete".into(),
        "--no-inc-recursive".into(),
        "--info=progress2".into(),
        "--stats".into(),
        "--timeout=600".into(),
        format!("--filter=merge {}", rules_file.display()),
        "-e".into(),
        ssh.into(),
        source,
        remote(host, "/"),
    ]
}

fn failed(ran: &Ran, what: &str) -> Failure {
    Failure::new(
        "copy",
        format!("{what}: {} (rsync exited {})", rsync::explain(ran.code), ran.code),
    )
    .with_output(ran.tail.clone())
    .with_next_step("Check the destination is online, has room and lets this machine in over SSH, then try again.")
}

/// Sends the copy (`clone_send`). `job` names the scratch folder.
pub async fn send(
    machine: &Machine<'_>,
    target: Target<'_>,
    final_round: bool,
    job: &str,
    cancel: &mut watch::Receiver<bool>,
    progress: &Progress,
) -> Result<Value, Failure> {
    check_target(&target)?;
    if !on_path("rsync") {
        install(&["rsync"], cancel, progress).await?;
    }
    let started = Instant::now();
    // Inside the folder every copy leaves out, so the key is never sent.
    private_dir(&machine.clone_dir())?;
    let scratch = machine.clone_dir().join(format!("send-{job}"));
    private_dir(&scratch)?;
    let result = send_from(machine, &target, final_round, &scratch, cancel, progress).await;
    let _ = std::fs::remove_dir_all(&scratch);
    let (stopped, ran) = result?;
    Ok(json!({
        "stopped": stopped,
        "bytes": ran.stats.bytes,
        "files": ran.stats.files,
        "total_bytes": ran.stats.total_bytes,
        "total_files": ran.stats.total_files,
        "seconds": started.elapsed().as_secs(),
    }))
}

async fn send_from(
    machine: &Machine<'_>,
    target: &Target<'_>,
    final_round: bool,
    scratch: &Path,
    cancel: &mut watch::Receiver<bool>,
    progress: &Progress,
) -> Result<(Vec<String>, Ran), Failure> {
    let key = scratch.join("key");
    let known = scratch.join("known_hosts");
    let rules_file = scratch.join("rules");
    write_private(&key, &format!("{}\n", target.private_key.trim()))?;
    write_private(
        &known,
        &known_host(target.host, target.port, target.host_key),
    )?;
    let mountinfo =
        std::fs::read_to_string(machine.path("/proc/self/mountinfo")).unwrap_or_default();
    let plan = rules::plan(&rules::parse_mountinfo(&mountinfo));
    write_private(&rules_file, &rules::sender_rules(&plan))?;
    let ssh = ssh_command(&key, &known, target.port);

    let mut stopped = Vec::new();
    let mut restart = None;
    if final_round {
        progress.phase("stop", Some(2)).await;
        wait_for_installs(cancel, progress).await?;
        if machine.systemd() {
            stopped = writers::stop(cancel, progress).await?;
            restart = Some(writers::Restart::new(&stopped));
        } else {
            progress
                .line("systemd isn't running here, so there are no services to stop")
                .await;
        }
    }

    let copied = async {
        progress
            .line(format!(
                "copying {} to {} ({})",
                plan.copied.join(", "),
                target.host,
                if final_round {
                    "the final copy"
                } else {
                    "while everything runs"
                }
            ))
            .await;
        let args = root_args(&rules_file, &ssh, &machine.root, target.host);
        let ran = rsync::run(&args, "copy", (5, 95), cancel, progress).await?;
        if !ran.ok() {
            return Err(failed(&ran, "the copy didn't finish"));
        }
        if ran.code == 24 {
            progress
                .line("some files went away while they were being copied")
                .await;
        }
        if final_round {
            progress.phase("finish", Some(96)).await;
            let marker = Marker {
                os: os_release(machine),
                arch: arch().to_string(),
                hostname: hostname(),
                time: time::OffsetDateTime::now_utc().unix_timestamp(),
                machine: Some(machine.machine_id.clone()),
                config: std::fs::read_to_string(machine.paths.config_file()).ok(),
                state: export_state(machine.state, &machine.machine_id),
            };
            let file = scratch.join("marker");
            write_private(
                &file,
                &serde_json::to_string(&marker).map_err(|e| Failure::new("copy", e.to_string()))?,
            )?;
            let args = vec![
                "-a".to_string(),
                "--timeout=120".into(),
                "-e".into(),
                ssh.clone(),
                file.display().to_string(),
                remote(target.host, &format!("/{MARKER}")),
            ];
            let marked = rsync::run(&args, "finish", (96, 99), cancel, progress).await?;
            if marked.code != 0 {
                return Err(failed(
                    &marked,
                    "the copy was sent but couldn't be marked finished",
                ));
            }
            progress
                .line("the copy is finished and marked so on the destination")
                .await;
        }
        Ok(ran)
    }
    .await;

    if let Some(restart) = restart {
        restart.disarm();
    }
    match copied {
        Ok(ran) => {
            // Only now: the copy has them as they were, enabled, so they
            // start on the destination.
            let (_tx, mut never) = watch::channel(false);
            writers::disable(&stopped, &mut never, progress).await;
            Ok((stopped, ran))
        }
        Err(failure) if stopped.is_empty() => Err(failure),
        Err(mut failure) => {
            // The source has to be back up whatever went wrong, even after
            // a cancel.
            let (_tx, mut never) = watch::channel(false);
            let (_, not_started) = writers::start(&stopped, false, &mut never, progress).await;
            failure.message = if not_started.is_empty() {
                format!(
                    "{}; everything stopped for it was started again",
                    failure.message
                )
            } else {
                format!(
                    "{}; {} of what was stopped for it didn't start again",
                    failure.message,
                    not_started
                        .iter()
                        .map(|f| f.unit.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            };
            Err(failure)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST_KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa root@b";
    const PRIVATE: &str =
        "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl\n-----END OPENSSH PRIVATE KEY-----\n";

    fn target(host: &str) -> Target<'_> {
        Target {
            host,
            port: 22,
            private_key: PRIVATE,
            host_key: HOST_KEY,
        }
    }

    #[test]
    fn only_a_plain_host_and_a_real_host_key_are_used() {
        assert!(check_target(&target("104.204.64.198")).is_ok());
        assert!(check_target(&target("2001:db8::1")).is_ok());
        assert!(check_target(&target("box.example.com")).is_ok());
        assert!(check_target(&target("-oProxyCommand=x")).is_err());
        assert!(check_target(&target("a b")).is_err());
        assert!(check_target(&Target {
            host_key: "ssh-ed25519 short",
            ..target("h")
        })
        .is_err());
        assert!(check_target(&Target {
            host_key: "",
            ..target("h")
        })
        .is_err());
        assert!(check_target(&Target {
            private_key: "nope",
            ..target("h")
        })
        .is_err());
    }

    #[test]
    fn the_host_key_is_pinned_for_the_host_and_port() {
        assert_eq!(
            known_host("10.0.0.2", 22, HOST_KEY),
            "10.0.0.2 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        );
        assert!(known_host("10.0.0.2", 2222, HOST_KEY).starts_with("[10.0.0.2]:2222 ssh-ed25519 "));
        let ssh = ssh_command(Path::new("/k"), Path::new("/kh"), 2222);
        for option in [
            "-F /dev/null",
            "-i /k",
            "-p 2222",
            "StrictHostKeyChecking=yes",
            "UserKnownHostsFile=/kh",
            "GlobalKnownHostsFile=/dev/null",
            "BatchMode=yes",
        ] {
            assert!(ssh.contains(option), "{option}");
        }
    }

    #[test]
    fn the_whole_root_goes_to_the_staging_folder_by_its_receiver() {
        let args = root_args(Path::new("/r"), "ssh x", Path::new("/"), "2001:db8::1");
        assert_eq!(args[0], "-aAXHS");
        assert!(args.contains(&"--numeric-ids".to_string()));
        assert!(args.contains(&"--delete".to_string()));
        assert!(!args.iter().any(|a| a == "-x" || a == "--delete-excluded"));
        assert!(args.contains(&"--filter=merge /r".to_string()));
        assert_eq!(
            &args[args.len() - 2..],
            ["/", "serveros-clone@[2001:db8::1]:/"]
        );
        let args = root_args(Path::new("/r"), "ssh x", Path::new("/tmp/box"), "h");
        assert_eq!(args[args.len() - 2], "/tmp/box/");
    }
}
