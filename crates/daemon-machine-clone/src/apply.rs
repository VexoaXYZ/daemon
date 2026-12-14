//! Putting a finished copy in place, on the destination (`clone_apply`).
//! The staged files become the machine's own through hard links, so the
//! data is never copied a second time and it takes about as long as
//! walking the tree; a file on another filesystem than the staging
//! folder is copied instead. What belongs to this machine is left as it
//! is: its kernel, network, identity, the daemon and its own state.

use std::path::Path;

use daemon_jobs::{Failure, Progress};
use serde_json::{json, Value};
use tokio::sync::watch;

use crate::marker::{import_state, merge_config, Marker};
use crate::rsync::{self, Ran};
use crate::rules::{self, CONFIG_CARRIED, MOUNT_DIRS};
use crate::{
    arch, os_release, run, wait_for_installs, write_private, writers, Machine, RECEIVER_HOME,
    SUDOERS,
};

/// rsync's arguments for putting `staging` in place over `root`, with its
/// files hard-linked from the staging folder.
pub fn apply_args(rules_file: &Path, staging: &Path, root: &Path) -> Vec<String> {
    transfer_args(rules_file, staging, root, true, &[])
}

/// rsync's arguments for one pass of putting the copy in place: `link`
/// hard-links the files from the staging folder (only possible on its own
/// filesystem), and `before` are filter rules that come ahead of the
/// apply rules (first match wins).
fn transfer_args(
    rules_file: &Path,
    staging: &Path,
    root: &Path,
    link: bool,
    before: &[String],
) -> Vec<String> {
    let slash = |p: &Path| {
        let mut s = p.display().to_string();
        if !s.ends_with('/') {
            s.push('/');
        }
        s
    };
    let mut args: Vec<String> = vec!["-aAXHS".into(), "--numeric-ids".into(), "--delete".into()];
    if link {
        args.push(format!("--link-dest={}", staging.display()));
    }
    args.extend([
        "--no-inc-recursive".into(),
        "--info=progress2".into(),
        "--stats".into(),
    ]);
    args.extend(before.iter().map(|rule| format!("--filter={rule}")));
    args.extend([
        format!("--filter=merge {}", rules_file.display()),
        slash(staging),
        slash(root),
    ]);
    args
}

/// The filter rules that limit a pass to `point` and what's under it:
/// each folder on the way in, then the mount itself, then nothing else.
fn only(point: &str) -> Vec<String> {
    let mut rules = Vec::new();
    let mut path = String::new();
    let parts: Vec<&str> = point.trim_matches('/').split('/').collect();
    for (i, part) in parts.iter().enumerate() {
        path.push('/');
        path.push_str(part);
        if i + 1 < parts.len() {
            rules.push(format!("+ {}/", rules::pattern(&path)));
        }
    }
    rules.push(format!("+ {}/***", rules::pattern(&path)));
    rules.push("- *".into());
    rules
}

/// The device a path is on, if it can be read.
fn device(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|m| m.dev())
}

/// The folders the copy brought right inside /mnt and /media.
fn carried_mounts(staging: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for dir in MOUNT_DIRS {
        let Ok(entries) = std::fs::read_dir(staging.join(dir.trim_start_matches('/'))) else {
            continue;
        };
        for entry in entries.filter_map(Result::ok) {
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                out.push(format!("{dir}/{}", entry.file_name().to_string_lossy()));
            }
        }
    }
    out.sort();
    out
}

/// Reads the marker and checks the copy can go on this machine.
pub fn finished_copy(machine: &Machine<'_>) -> Result<Marker, Failure> {
    let text = std::fs::read_to_string(machine.marker()).map_err(|_| {
        Failure::new(
            "apply",
            "there's no finished copy here to put in place: the final copy hasn't been sent, or didn't finish",
        )
    })?;
    let marker: Marker = serde_json::from_str(&text)
        .map_err(|e| Failure::new("apply", format!("the copy's marker can't be read: {e}")))?;
    marker
        .check(&os_release(machine), arch())
        .map_err(|why| Failure::new("apply", format!("{why}, so it wasn't put in place")))?;
    for dir in ["etc", "usr", "var"] {
        if !machine.staging().join(dir).is_dir() {
            return Err(Failure::new(
                "apply",
                format!("the copy here has no /{dir}, so it wasn't put in place"),
            ));
        }
    }
    Ok(marker)
}

/// Runs rsync to put the staged copy in place.
pub async fn put_in_place(
    machine: &Machine<'_>,
    cancel: &mut watch::Receiver<bool>,
    progress: &Progress,
) -> Result<Ran, Failure> {
    let staging = machine.staging();
    let mountinfo =
        std::fs::read_to_string(machine.path("/proc/self/mountinfo")).unwrap_or_default();
    let local = rules::plan(&rules::parse_mountinfo(&mountinfo));
    let rules_file = machine.clone_dir().join("apply-rules");
    write_private(
        &rules_file,
        &rules::apply_rules(&local, &carried_mounts(&staging)),
    )?;
    // Hard links can't cross filesystems. When this machine's root is on
    // another filesystem than the staging folder, everything is copied;
    // otherwise each of its other filesystems (a data disk) is left out of
    // the linking pass and copied into in a pass of its own.
    let staged_on = device(&staging);
    let link = staged_on.is_some() && device(&machine.root) == staged_on;
    let elsewhere: Vec<String> = if link {
        local
            .copied
            .iter()
            .filter(|point| point.as_str() != "/")
            .filter(|point| device(&machine.root.join(point.trim_start_matches('/'))) != staged_on)
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    let left_out: Vec<String> = elsewhere
        .iter()
        .map(|point| format!("- {}/", rules::pattern(point)))
        .collect();
    let result = async {
        let ran = rsync::run(
            &transfer_args(&rules_file, &staging, &machine.root, link, &left_out),
            "apply",
            (10, 90),
            cancel,
            progress,
        )
        .await?;
        failed(&ran)?;
        for point in &elsewhere {
            if !staging.join(point.trim_start_matches('/')).is_dir() {
                continue;
            }
            progress
                .line(format!("copying {point} into place: it's on another disk"))
                .await;
            let pass = rsync::run(
                &transfer_args(&rules_file, &staging, &machine.root, false, &only(point)),
                "apply",
                (90, 91),
                cancel,
                progress,
            )
            .await?;
            failed(&pass)?;
        }
        Ok(ran)
    }
    .await;
    let _ = std::fs::remove_file(&rules_file);
    result
}

/// A pass that didn't put everything in place fails the apply.
fn failed(ran: &Ran) -> Result<(), Failure> {
    if ran.ok() {
        return Ok(());
    }
    Err(Failure::new(
        "apply",
        format!(
            "the copy was only partly put in place: {} (rsync exited {})",
            rsync::explain(ran.code),
            ran.code
        ),
    )
    .with_output(ran.tail.clone())
    .with_next_step("The copy is still staged here: put it in place again, or roll the move back."))
}

/// The daemon's own files that come along without being copied as they
/// are: the tunnel's token, and the settings in daemon.toml.
fn take_daemon_files(machine: &Machine<'_>, marker: &Marker, notes: &mut Vec<String>) {
    let from = machine
        .staging()
        .join(rules::CONFIG_DIR.trim_start_matches('/'));
    for name in CONFIG_CARRIED {
        let to = machine.paths.config_dir.join(name);
        match std::fs::read_to_string(from.join(name)) {
            Ok(text) => {
                if let Err(f) = write_private(&to, &text) {
                    notes.push(f.message);
                }
            }
            Err(_) => {
                let _ = std::fs::remove_file(&to);
            }
        }
    }
    let Some(source) = &marker.config else {
        notes.push("the copy didn't bring its daemon settings, so this machine's stay".into());
        return;
    };
    let path = machine.paths.config_file();
    let merged = std::fs::read_to_string(&path)
        .map_err(|e| e.to_string())
        .and_then(|this| merge_config(&this, source));
    match merged.and_then(|text| {
        std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))
    }) {
        Ok(()) => {}
        Err(why) => notes.push(format!(
            "the copy's daemon settings couldn't be taken over ({why}), so this machine's stay"
        )),
    }
}

/// Schedules a restart ten seconds from now, after the job has answered.
async fn reboot_soon() {
    let systemctl = if Path::new("/usr/bin/systemctl").exists() {
        "/usr/bin/systemctl"
    } else {
        "/bin/systemctl"
    };
    if run(
        "systemd-run",
        &[
            "--on-active=10",
            "--timer-property=AccuracySec=1s",
            "--description=Restart once a machine copy is in place",
            systemctl,
            "reboot",
        ],
    )
    .await
    .is_ok()
    {
        return;
    }
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        let _ = std::process::Command::new("systemctl")
            .arg("reboot")
            .status();
    });
}

/// Puts the finished copy in place (`clone_apply`).
pub async fn apply(
    machine: &Machine<'_>,
    reboot: bool,
    cancel: &mut watch::Receiver<bool>,
    progress: &Progress,
) -> Result<Value, Failure> {
    let marker = finished_copy(machine)?;
    progress
        .line(format!(
            "putting the copy of {} in place over this machine",
            if marker.hostname.is_empty() {
                "the other machine"
            } else {
                marker.hostname.as_str()
            }
        ))
        .await;
    wait_for_installs(cancel, progress).await?;
    let systemd = machine.systemd();
    let mut stopped = Vec::new();
    if systemd {
        // apt's own timers could start installing among the files being
        // replaced; they're back at the restart.
        let _ = run(
            "systemctl",
            &["stop", "apt-daily.timer", "apt-daily-upgrade.timer"],
        )
        .await;
        stopped = writers::stop(cancel, progress).await?;
    }

    let ran = put_in_place(machine, cancel, progress).await?;
    progress.phase("finish", Some(92)).await;
    let mut notes = Vec::new();
    take_daemon_files(machine, &marker, &mut notes);
    // Last before the restart, so nothing here writes over it meanwhile.
    match import_state(
        machine.state,
        &marker.state,
        marker.machine.as_deref(),
        &machine.machine_id,
    ) {
        Ok(n) => {
            progress
                .line(format!("took over {n} entries of the copy's app state"))
                .await
        }
        Err(why) => notes.push(format!(
            "the copy's app state couldn't be taken over: {why}"
        )),
    }
    // The staged copy is the files' other name now: unlinking a whole
    // tree takes a while, off the async threads.
    let gone = [machine.clone_dir(), machine.path(RECEIVER_HOME)];
    let _ = tokio::task::spawn_blocking(move || {
        for path in gone {
            let _ = std::fs::remove_dir_all(path);
        }
    })
    .await;
    let _ = std::fs::remove_file(machine.path(SUDOERS));
    for note in &notes {
        progress.line(note.clone()).await;
    }

    let rebooting = reboot && systemd;
    if systemd {
        let _ = run("systemctl", &["daemon-reload"]).await;
    }
    if rebooting {
        reboot_soon().await;
        progress.line("restarting in about ten seconds").await;
    }
    Ok(json!({
        "files": ran.stats.total_files,
        "copied": ran.stats.files,
        "bytes": ran.stats.total_bytes,
        "stopped": stopped,
        "rebooting": rebooting,
        "from": marker.hostname,
        "notes": notes,
    }))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use daemon_core::Paths;
    use daemon_state::State;

    use std::path::PathBuf;

    use super::*;
    use crate::OsRelease;

    fn staged(root: &Path) -> PathBuf {
        root.join("var/lib/serveros/clone/root")
    }

    fn machine<'a>(root: &Path, state: &'a State) -> Machine<'a> {
        Machine {
            root: root.to_path_buf(),
            paths: Paths::under(root),
            state,
            machine_id: "dst-2".into(),
        }
    }

    fn marker(os: OsRelease) -> Marker {
        Marker {
            os,
            arch: arch().to_string(),
            hostname: "move-test-a".into(),
            time: 1,
            machine: Some("src-1".into()),
            config: None,
            state: BTreeMap::new(),
        }
    }

    fn write(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    #[test]
    fn a_pass_for_another_disk_takes_only_that_disk_and_copies_it() {
        assert_eq!(
            only("/var/lib/postgresql"),
            vec!["+ /var/", "+ /var/lib/", "+ /var/lib/postgresql/***", "- *",]
        );
        assert_eq!(only("/mnt/data"), vec!["+ /mnt/", "+ /mnt/data/***", "- *"]);
        let rules = Path::new("/var/lib/serveros/clone/apply-rules");
        let staging = Path::new("/var/lib/serveros/clone/root");
        let args = transfer_args(rules, staging, Path::new("/"), false, &only("/mnt/data"));
        assert!(!args.iter().any(|a| a.starts_with("--link-dest")));
        // The pass's own rules come first, ahead of the apply rules.
        let first_filter = args
            .iter()
            .position(|a| a.starts_with("--filter="))
            .unwrap();
        assert_eq!(args[first_filter], "--filter=+ /mnt/");
        assert_eq!(
            args[args.len() - 3],
            "--filter=merge /var/lib/serveros/clone/apply-rules"
        );
        // The linking pass leaves the other disks out, ahead of the apply
        // rules, so a /mnt mount the copy carries isn't linked across.
        let linking = transfer_args(
            rules,
            staging,
            Path::new("/"),
            true,
            &["- /mnt/data/".into()],
        );
        assert!(linking.contains(&"--link-dest=/var/lib/serveros/clone/root".to_string()));
        let left = linking
            .iter()
            .position(|a| a == "--filter=- /mnt/data/")
            .unwrap();
        let merge = linking
            .iter()
            .position(|a| a.starts_with("--filter=merge"))
            .unwrap();
        assert!(left < merge);
    }

    #[test]
    fn a_copy_is_only_put_in_place_once_finished_and_on_the_same_system() {
        let dir = tempfile::tempdir().unwrap();
        let state = State::in_memory().unwrap();
        let m = machine(dir.path(), &state);
        write(
            &dir.path().join("etc/os-release"),
            "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
        );
        let staging = staged(dir.path());
        for d in ["etc", "usr", "var"] {
            std::fs::create_dir_all(staging.join(d)).unwrap();
        }
        assert!(finished_copy(&m)
            .unwrap_err()
            .message
            .contains("no finished copy"));

        let ubuntu = OsRelease {
            id: "ubuntu".into(),
            version_id: "24.04".into(),
        };
        write(
            &m.marker(),
            &serde_json::to_string(&marker(OsRelease {
                version_id: "22.04".into(),
                ..ubuntu.clone()
            }))
            .unwrap(),
        );
        assert!(finished_copy(&m).unwrap_err().message.contains("22.04"));

        write(
            &m.marker(),
            &serde_json::to_string(&marker(ubuntu)).unwrap(),
        );
        assert_eq!(finished_copy(&m).unwrap().hostname, "move-test-a");
        std::fs::remove_dir(staging.join("usr")).unwrap();
        assert!(finished_copy(&m).unwrap_err().message.contains("/usr"));
    }

    #[test]
    fn the_tunnel_token_and_the_daemon_settings_come_with_the_identity_kept() {
        let dir = tempfile::tempdir().unwrap();
        let state = State::in_memory().unwrap();
        let m = machine(dir.path(), &state);
        write(
            &m.paths.config_file(),
            "version = 1\n\n[panel]\nhost = \"serveros.com\"\nport = 443\n\n[machine]\nid = \"dst-2\"\n",
        );
        write(&m.paths.config_dir.join("daemon.key"), "dest key");
        write(
            &staged(dir.path()).join("etc/serveros/tunnel.env"),
            "TUNNEL_TOKEN=abc\n",
        );
        let mut from = marker(OsRelease::default());
        from.config = Some("version = 1\n\n[panel]\nhost = \"serveros.com\"\nport = 443\n\n[machine]\nid = \"src-1\"\n\n[integrations]\nproxy = \"nginx\"\n".into());
        let mut notes = Vec::new();
        take_daemon_files(&m, &from, &mut notes);
        assert!(notes.is_empty(), "{notes:?}");
        let config = std::fs::read_to_string(m.paths.config_file()).unwrap();
        assert!(config.contains("id = \"dst-2\""), "{config}");
        assert!(config.contains("proxy = \"nginx\""), "{config}");
        assert_eq!(
            std::fs::read_to_string(m.paths.config_dir.join("tunnel.env")).unwrap(),
            "TUNNEL_TOKEN=abc\n"
        );
        assert_eq!(
            std::fs::read_to_string(m.paths.config_dir.join("daemon.key")).unwrap(),
            "dest key"
        );

        // A copy without a tunnel takes this machine's token away.
        std::fs::remove_file(staged(dir.path()).join("etc/serveros/tunnel.env")).unwrap();
        take_daemon_files(&m, &from, &mut notes);
        assert!(!m.paths.config_dir.join("tunnel.env").exists());
    }

    #[test]
    fn rsync_puts_the_staged_root_over_this_one_with_links() {
        let args = apply_args(
            Path::new("/r"),
            Path::new("/var/lib/serveros/clone/root"),
            Path::new("/"),
        );
        assert!(args.contains(&"--link-dest=/var/lib/serveros/clone/root".to_string()));
        assert!(args.contains(&"--delete".to_string()));
        assert!(!args.iter().any(|a| a == "--delete-excluded" || a == "-x"));
        assert_eq!(
            &args[args.len() - 2..],
            ["/var/lib/serveros/clone/root/", "/"]
        );
    }

    /// The copy as a source sends it: an app's files, a hard-linked pair,
    /// a link, users, the daemon's app state, its hostname and a volume.
    #[cfg(target_os = "linux")]
    fn stage(staging: &Path) {
        write(&staging.join("srv/app/data.bin"), "data");
        write(&staging.join("srv/app/a"), "pair");
        std::fs::hard_link(staging.join("srv/app/a"), staging.join("srv/app/b")).unwrap();
        std::os::unix::fs::symlink("data.bin", staging.join("srv/app/latest")).unwrap();
        write(
            &staging.join("etc/passwd"),
            "root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n",
        );
        write(&staging.join("etc/hostname"), "move-test-a\n");
        write(
            &staging.join("var/lib/serveros/apps/web/compose.yaml"),
            "services: {}\n",
        );
        write(&staging.join("usr/bin/tool"), "tool");
        write(&staging.join("mnt/volume_x/db"), "volume");
    }

    /// This machine: its identity, its own files, something the copy
    /// doesn't have, and a provider's disk under /mnt.
    #[cfg(target_os = "linux")]
    fn this_machine(root: &Path) {
        write(&root.join("etc/hostname"), "move-test-b\n");
        write(&root.join("etc/passwd"), "root:x:0:0::/root:/bin/sh\n");
        write(&root.join("etc/serveros/daemon.toml"), "mine");
        write(&root.join("var/lib/serveros/state.db"), "mine");
        write(&root.join("usr/local/bin/serverosd"), "mine");
        write(&root.join("srv/leftover"), "gone");
        write(&root.join("mnt/scratch/x"), "provider's");
    }

    #[cfg(target_os = "linux")]
    fn rsync3() -> bool {
        std::process::Command::new("rsync")
            .arg("--version")
            .output()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("version 3."))
    }

    /// On Linux with rsync 3: the staged files become this machine's as
    /// hard links to them, and what's this machine's own stays.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_copy_is_linked_into_place_and_this_machines_own_stays() {
        use std::os::unix::fs::MetadataExt;
        if !rsync3() {
            eprintln!("skipped: no rsync 3 here");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let state = State::in_memory().unwrap();
        let m = machine(root, &state);
        let staging = m.staging();
        stage(&staging);
        this_machine(root);
        let (_tx, mut cancel) = watch::channel(false);
        let progress = crate::test_support::progress();
        let ran = put_in_place(&m, &mut cancel, &progress).await.unwrap();
        assert!(ran.stats.total_files > 0);

        let inode = |p: &Path| std::fs::metadata(p).unwrap().ino();
        for rel in ["srv/app/data.bin", "usr/bin/tool", "mnt/volume_x/db"] {
            assert_eq!(
                inode(&root.join(rel)),
                inode(&staging.join(rel)),
                "{rel} isn't a hard link to the staged file"
            );
        }
        assert_eq!(
            inode(&root.join("srv/app/a")),
            inode(&root.join("srv/app/b"))
        );
        assert_eq!(
            std::fs::read_link(root.join("srv/app/latest")).unwrap(),
            Path::new("data.bin")
        );
        assert!(std::fs::read_to_string(root.join("etc/passwd"))
            .unwrap()
            .contains("alice"));
        assert!(root
            .join("var/lib/serveros/apps/web/compose.yaml")
            .is_file());
        assert!(!root.join("srv/leftover").exists());
        for (own, text) in [
            ("etc/hostname", "move-test-b\n"),
            ("etc/serveros/daemon.toml", "mine"),
            ("var/lib/serveros/state.db", "mine"),
            ("usr/local/bin/serverosd", "mine"),
            ("mnt/scratch/x", "provider's"),
        ] {
            assert_eq!(
                std::fs::read_to_string(root.join(own)).unwrap(),
                text,
                "{own}"
            );
        }
        assert!(
            staging.join("srv/app/data.bin").is_file(),
            "the staged copy went"
        );
    }

    /// With the staging folder on another filesystem (tmpfs here), files
    /// can't be linked, so they're copied.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn across_filesystems_the_copy_is_copied_into_place() {
        use std::os::unix::fs::MetadataExt;
        let shm = Path::new("/dev/shm");
        if !rsync3() || !shm.is_dir() {
            eprintln!("skipped: no rsync 3 or /dev/shm here");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir_in(shm).unwrap();
        let root = dir.path();
        if std::fs::metadata(root).unwrap().dev()
            == std::fs::metadata(elsewhere.path()).unwrap().dev()
        {
            eprintln!("skipped: /dev/shm is on the same filesystem");
            return;
        }
        let state = State::in_memory().unwrap();
        let m = machine(root, &state);
        std::fs::create_dir_all(&m.paths.state_dir).unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), m.clone_dir()).unwrap();
        let staging = m.staging();
        stage(&staging);
        this_machine(root);
        let (_tx, mut cancel) = watch::channel(false);
        let progress = crate::test_support::progress();
        put_in_place(&m, &mut cancel, &progress).await.unwrap();
        let inode = |p: &Path| std::fs::metadata(p).unwrap().ino();
        assert_eq!(
            std::fs::read_to_string(root.join("srv/app/data.bin")).unwrap(),
            "data"
        );
        assert_ne!(
            inode(&root.join("srv/app/data.bin")),
            inode(&staging.join("srv/app/data.bin"))
        );
        assert_eq!(
            inode(&root.join("srv/app/a")),
            inode(&root.join("srv/app/b"))
        );
        assert_eq!(
            std::fs::read_to_string(root.join("etc/hostname")).unwrap(),
            "move-test-b\n"
        );
    }
}
