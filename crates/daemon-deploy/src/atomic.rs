//! Atomic releases of apps that run on the machine. Each release is built
//! in a folder of its own beside the app's (/var/www/app-releases/<when>-<commit>),
//! with what every release shares (.env, storage) linked in from
//! /var/www/app-releases/shared. Only when it's built does the app's folder,
//! by then a link, switch to it, in one rename: the app never runs half set
//! up, a failed build changes nothing, and going back to a kept release is a
//! switch rather than a build.
//!
//! The first atomic release of an app that's a plain folder moves that
//! folder in as the first kept release and puts a link where it was.
//!
//! The app's user owns the releases folder and everything in it, and this
//! module works in it as root. So it never goes by a path there: each
//! folder is opened without following links ([`Folders`]) and files are
//! named inside the opened folder. A link the user planted is replaced or
//! refused, never followed, and the ledger is read as something the user
//! could have written.

use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use daemon_core::safefs::Dir;
use daemon_jobs::{Failure, Progress};
use daemon_protocol::ReleaseSpec;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::git;
use crate::native::{go_live, run_steps, short, AppUser, Checkout, ReleaseResult, Reloader};

struct Layout {
    app: PathBuf,
    releases: PathBuf,
    shared: PathBuf,
}

/// The ledger's name in the releases folder, and the most of it read.
const LEDGER: &str = "releases.json";
const LEDGER_MAX_BYTES: u64 = 1024 * 1024;

/// The folders a release works in, opened once without following a link:
/// the one the app is in, its releases, and what they share.
struct Folders {
    parent: Dir,
    releases: Dir,
    shared: Dir,
}

impl Folders {
    fn open(layout: &Layout, user: &AppUser) -> Result<Self, Failure> {
        let above = layout.app.parent().unwrap_or(Path::new("/"));
        let parent = Dir::open(above).map_err(|e| {
            Failure::new(
                "prepare",
                format!("could not open {}: {e}", above.display()),
            )
        })?;
        let releases = open_dir(&parent, &layout.releases, user)?;
        let shared = open_dir(&releases, &layout.shared, user)?;
        Ok(Self {
            parent,
            releases,
            shared,
        })
    }

    /// A release's folder, by the path the ledger or the app's link has.
    fn release(&self, layout: &Layout, dir: &Path) -> std::io::Result<Dir> {
        match dir.file_name() {
            Some(name) if layout.is_release(dir) => self.releases.sub(name),
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "not a release folder",
            )),
        }
    }

    /// Removes a release folder and everything in it.
    fn remove_release(&self, layout: &Layout, dir: &Path) -> std::io::Result<()> {
        match dir.file_name() {
            Some(name) if layout.is_release(dir) => self.releases.remove_all(name),
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "not a release folder",
            )),
        }
    }
}

/// The folder `path` (the last part of it, in `parent`), made and given to
/// the app's user when it isn't there. A link there is refused: the user
/// can put one where root is about to work.
fn open_dir(parent: &Dir, path: &Path, user: &AppUser) -> Result<Dir, Failure> {
    let name = path.file_name().unwrap_or_default();
    let refused = |e: std::io::Error| {
        Failure::new(
            "prepare",
            format!(
                "{} is a link or not a folder, so ServerOS left it alone ({e})",
                path.display()
            ),
        )
        .with_next_step("Make it a real folder, or move it away and release again.")
    };
    match parent.sub(name) {
        Ok(dir) => Ok(dir),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            parent.make_dir(name, 0o755).map_err(|e| {
                Failure::new(
                    "prepare",
                    format!("could not create {}: {e}", path.display()),
                )
            })?;
            let dir = parent.sub(name).map_err(refused)?;
            if let Some((uid, gid)) = user.ids {
                let _ = dir.set_owner(uid, gid);
            }
            Ok(dir)
        }
        Err(e) => Err(refused(e)),
    }
}

/// The folder a path inside a release or the shared folder is in, and its
/// own name there.
fn split(path: &str) -> (&Path, &OsStr) {
    let path = Path::new(path);
    (
        path.parent().unwrap_or(Path::new("")),
        path.file_name().unwrap_or_default(),
    )
}

impl Layout {
    fn of(app: &Path) -> Result<Self, Failure> {
        let (Some(parent), Some(name)) = (app.parent(), app.file_name()) else {
            return Err(Failure::new(
                "prepare",
                format!(
                    "{} has no folder above it to keep releases in",
                    app.display()
                ),
            ));
        };
        let releases = parent.join(format!("{}-releases", name.to_string_lossy()));

        Ok(Self {
            app: app.to_path_buf(),
            shared: releases.join("shared"),
            releases,
        })
    }

    /// Where the app's link points now.
    fn live(&self) -> Result<PathBuf, Failure> {
        let target = std::fs::read_link(&self.app).map_err(|e| {
            Failure::new(
                "prepare",
                format!("could not read where {} points: {e}", self.app.display()),
            )
        })?;

        Ok(match self.app.parent() {
            Some(parent) if target.is_relative() => parent.join(target),
            _ => target,
        })
    }

    /// A new release's folder: one that doesn't exist yet, so a build can
    /// never land in (or clean up) a release that's already there.
    fn fresh(&self, commit: &str) -> PathBuf {
        let short = &commit[..12.min(commit.len())];
        let mut when = now();
        loop {
            let dir = self.releases.join(format!("{when}-{short}"));
            if std::fs::symlink_metadata(&dir).is_err() {
                return dir;
            }
            when += 1;
        }
    }

    /// Remove a release that didn't go live, unless it's live or kept:
    /// whatever went wrong, the app's own release is never deleted.
    fn discard(&self, folders: &Folders, dir: &Path, live: &Path, kept: &[Kept]) {
        if dir != live && !kept.iter().any(|k| k.dir == dir) {
            let _ = folders.remove_release(self, dir);
        }
    }

    /// A folder this module made: <unix time>-<commit or "initial">.
    fn is_release(&self, dir: &Path) -> bool {
        dir.parent() == Some(self.releases.as_path())
            && dir
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.split_once('-'))
                .is_some_and(|(when, what)| {
                    !when.is_empty()
                        && when.chars().all(|c| c.is_ascii_digit())
                        && (what == "initial"
                            || (!what.is_empty() && what.chars().all(|c| c.is_ascii_hexdigit())))
                })
    }
}

/// A release that went live, kept for going back to; oldest first.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Kept {
    dir: PathBuf,
    commit: String,
    at: u64,
}

/// The ledger, as far as it can be believed. The app's user can write the
/// file, so a link or anything but a plain file there is not read, and an
/// entry only counts when it names a release folder: nothing in it can
/// point this module at another part of the machine.
fn load(layout: &Layout, folders: &Folders) -> Vec<Kept> {
    use std::io::Read;

    let Ok(file) = folders.releases.open_file(OsStr::new(LEDGER)) else {
        return Vec::new();
    };
    let mut bytes = Vec::new();
    if file.take(LEDGER_MAX_BYTES).read_to_end(&mut bytes).is_err() {
        return Vec::new();
    }
    let mut kept: Vec<Kept> = serde_json::from_slice(&bytes).unwrap_or_default();
    kept.retain(|k| layout.is_release(&k.dir));
    kept
}

/// Writes the ledger as a new file that takes its name: a link the app's
/// user put there is replaced, never written through.
fn save(folders: &Folders, kept: &[Kept]) {
    if let Ok(json) = serde_json::to_vec_pretty(kept) {
        let _ = folders
            .releases
            .write_atomic(OsStr::new(LEDGER), &json, 0o644, None);
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// Paths inside the app: relative, no "..", and never its .git.
fn check_relative(paths: &[String], what: &str) -> Result<(), Failure> {
    for path in paths {
        let p = Path::new(path);
        let plain = !path.is_empty()
            && p.components().all(|c| matches!(c, Component::Normal(_)))
            && p.components().next() != Some(Component::Normal(".git".as_ref()));
        if !plain {
            return Err(Failure::new(
                "prepare",
                format!(
                    "{path:?} can't be {what}: it should be a path inside the app, like storage"
                ),
            ));
        }
    }
    Ok(())
}

/// Makes the link `name` in `dir`, pointing at `target`, for the app's
/// user.
fn link(dir: &Dir, name: &OsStr, target: &Path, user: &AppUser) -> std::io::Result<()> {
    dir.symlink(target, name)?;
    if let Some((uid, gid)) = user.ids {
        let _ = dir.chown(name, uid, gid);
    }
    Ok(())
}

/// Point the app's link at a release, in one rename.
fn switch(layout: &Layout, folders: &Folders, dir: &Path, user: &AppUser) -> Result<(), Failure> {
    let app = layout.app.file_name().unwrap_or_default();
    let next = std::ffi::OsString::from(format!(".{}.next", app.to_string_lossy()));
    let _ = folders.parent.remove_file(&next);
    link(&folders.parent, &next, dir, user)
        .and_then(|()| folders.parent.rename(&next, &folders.parent, app))
        .map_err(|e| {
            let _ = folders.parent.remove_file(&next);
            Failure::new(
                "switch",
                format!(
                    "could not point {} at {}: {e}",
                    layout.app.display(),
                    dir.display()
                ),
            )
        })
}

pub(crate) async fn release(
    progress: &Progress,
    mut cancel: watch::Receiver<bool>,
    spec: &ReleaseSpec,
    user: &AppUser,
    reload: Reloader<'_>,
) -> Result<ReleaseResult, Failure> {
    let layout = Layout::of(Path::new(&spec.path))?;
    check_relative(&spec.shared, "shared")?;
    check_relative(&spec.trim, "trimmed")?;
    let folders = Folders::open(&layout, user)?;
    let token = spec.repo_token.as_ref().map(|t| t.0.as_str());
    let mut kept = load(&layout, &folders);

    let is_link = std::fs::symlink_metadata(&layout.app).is_ok_and(|m| m.file_type().is_symlink());
    if !is_link {
        convert(
            &layout,
            &folders,
            spec,
            user,
            &mut kept,
            &mut cancel,
            progress,
        )
        .await?;
    }

    let live = layout.live()?;
    let previous = commit_of(&live, user, spec, &mut cancel, progress).await;
    if !kept.iter().any(|k| k.dir == live) {
        if let Some(commit) = &previous {
            kept.push(Kept {
                dir: live.clone(),
                commit: commit.clone(),
                at: now(),
            });
        }
    }

    // A kept release of another commit: switch back to it, no build.
    // Releasing the commit that's already live always builds again, so
    // a run that means "rebuild" (new dependencies, say) never switches
    // to an older build of the same commit.
    let rebuild = previous.as_deref() == Some(spec.commit.as_str());
    let reuse = kept
        .iter()
        .rev()
        .find(|k| !rebuild && k.commit == spec.commit && k.dir != live && k.dir.is_dir())
        .map(|k| k.dir.clone());

    let (dir, steps, reused) = match reuse {
        Some(dir) => {
            progress
                .line(format!(
                    "{} is kept in {}; switching back to it",
                    short(&spec.commit),
                    dir.display()
                ))
                .await;
            (dir, Vec::new(), true)
        }
        None => {
            let dir = layout.fresh(&spec.commit);
            match build(
                &layout,
                &folders,
                spec,
                user,
                token,
                &live,
                &dir,
                &mut cancel,
                progress,
            )
            .await
            {
                Ok(steps) => (dir, steps, false),
                Err(failure) => {
                    layout.discard(&folders, &dir, &live, &kept);
                    let still = previous
                        .as_deref()
                        .map(short)
                        .unwrap_or("the release it had");
                    return Err(failure.with_next_step(format!(
                        "Nothing changed: {} is still on {still}. Fix the problem and push again.",
                        spec.path
                    )));
                }
            }
        }
    };

    progress.phase("switch", Some(80)).await;
    switch(&layout, &folders, &dir, user)?;
    progress
        .line(format!("{} now points at {}", spec.path, dir.display()))
        .await;

    if let Err(failure) = go_live(spec, reload, progress).await {
        progress.phase("rollback", Some(90)).await;
        let back = match switch(&layout, &folders, &live, user) {
            Ok(()) => {
                let mut reloaded = Ok(());
                for wanted in &spec.reload {
                    if let Err(e) = reload(wanted.clone()).await {
                        reloaded = Err(e);
                    }
                }
                reloaded
            }
            Err(e) => Err(e),
        };
        if !reused {
            layout.discard(&folders, &dir, &live, &kept);
        }
        let was = previous.as_deref().map(short).unwrap_or("the last release");
        return Err(match back {
            Ok(()) => failure.with_next_step(format!(
                "{} is back on {was}, as it was before. Fix the problem and push again.",
                spec.path
            )),
            Err(back) => Failure {
                next_step: Some(format!(
                    "Switching back to {was} failed too ({}: {}), so the app may be down. Check it from its service page.",
                    back.phase, back.message
                )),
                ..failure
            },
        });
    }

    kept.retain(|k| k.dir != dir);
    kept.push(Kept {
        dir: dir.clone(),
        commit: spec.commit.clone(),
        at: now(),
    });
    prune(&layout, &folders, spec, &mut kept, &dir, progress).await;
    save(&folders, &kept);

    Ok(ReleaseResult {
        service: spec.service.clone(),
        commit: spec.commit.clone(),
        previous,
        steps,
        release: Some(dir.display().to_string()),
        reused,
    })
}

async fn commit_of(
    dir: &Path,
    user: &AppUser,
    spec: &ReleaseSpec,
    cancel: &mut watch::Receiver<bool>,
    progress: &Progress,
) -> Option<String> {
    let checkout = Checkout {
        path: dir,
        user,
        repo: &spec.repo,
        token: None,
    };
    checkout
        .git(&["rev-parse", "HEAD"], cancel, progress)
        .await
        .ok()?
        .into_iter()
        .map(|l| l.trim().to_string())
        .find(|l| git::valid_commit(l))
}

/// The first atomic release of a plain folder: it becomes the first kept
/// release, with a link where it was and what's shared moved out of it.
async fn convert(
    layout: &Layout,
    folders: &Folders,
    spec: &ReleaseSpec,
    user: &AppUser,
    kept: &mut Vec<Kept>,
    cancel: &mut watch::Receiver<bool>,
    progress: &Progress,
) -> Result<(), Failure> {
    if !layout.app.is_dir() {
        return Err(Failure::new(
            "prepare",
            format!("{} is not a folder", layout.app.display()),
        ));
    }
    let commit = commit_of(&layout.app, user, spec, cancel, progress).await;
    let dir = layout.fresh(commit.as_deref().unwrap_or("initial"));
    progress
        .line(format!(
            "first atomic release: {} moves to {} and becomes a link to it",
            spec.path,
            dir.display()
        ))
        .await;

    let app_name = layout.app.file_name().unwrap_or_default();
    let dir_name = dir.file_name().unwrap_or_default();
    folders
        .parent
        .rename(app_name, &folders.releases, dir_name)
        .map_err(|e| {
            Failure::new(
                "prepare",
                format!("could not move {} into {}: {e}", spec.path, dir.display()),
            )
        })?;
    if let Err(e) = link(&folders.parent, app_name, &dir, user) {
        // Put the folder back rather than leave the app without one.
        let _ = folders.releases.rename(dir_name, &folders.parent, app_name);
        return Err(Failure::new(
            "prepare",
            format!("could not link {} to {}: {e}", spec.path, dir.display()),
        ));
    }

    let release = folders
        .releases
        .sub(dir_name)
        .map_err(|e| Failure::new("prepare", format!("could not open {}: {e}", dir.display())))?;
    for path in &spec.shared {
        let (above, name) = split(path);
        // A folder on the way that is a link (in the app or in what's
        // shared) is never gone through as root: the path stays where it is.
        let through_a_link =
            format!("{path} goes through a link, so it was left in the app as it is");
        let inside = match release.descend(above) {
            Ok(inside) => inside,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                progress.line(through_a_link).await;
                continue;
            }
        };
        if !inside.has(name) {
            continue;
        }
        let Ok(out) = folders.shared.descend_or_create(above, user.ids) else {
            progress.line(through_a_link).await;
            continue;
        };
        if out.has(name) {
            progress
                .line(format!(
                    "{path} is already shared, so the copy in the app was left as it is"
                ))
                .await;
            continue;
        }
        inside
            .rename(name, &out, name)
            .and_then(|()| link(&inside, name, &layout.shared.join(path), user))
            .map_err(|e| Failure::new("prepare", format!("could not share {path}: {e}")))?;
        progress
            .line(format!("{path} is now shared by every release"))
            .await;
    }

    if let Some(commit) = commit {
        kept.push(Kept {
            dir,
            commit,
            at: now(),
        });
        save(folders, kept);
    }
    Ok(())
}

/// A new release folder: a clone of the live one moved to the commit, with
/// what's shared linked in, then the app's commands.
#[allow(clippy::too_many_arguments)]
async fn build(
    layout: &Layout,
    folders: &Folders,
    spec: &ReleaseSpec,
    user: &AppUser,
    token: Option<&str>,
    live: &Path,
    dir: &Path,
    cancel: &mut watch::Receiver<bool>,
    progress: &Progress,
) -> Result<Vec<crate::native::StepRun>, Failure> {
    progress.phase("fetch", Some(15)).await;
    let releases = Checkout {
        path: &layout.releases,
        user,
        repo: &spec.repo,
        token: None,
    };
    let (live_arg, dir_arg) = (live.to_string_lossy(), dir.to_string_lossy());
    releases
        .git(
            &["clone", "-q", "--no-checkout", &live_arg, &dir_arg],
            cancel,
            progress,
        )
        .await?;

    let checkout = Checkout {
        path: dir,
        user,
        repo: &spec.repo,
        token,
    };
    // The clone has no refs, only a detached HEAD at the live commit, and
    // fetch tells the server what it already has from refs alone: without
    // one, every release downloaded the whole history again. Name the live
    // commit so only what's new comes down. A clone without a HEAD (a
    // first release) just fetches everything, as before.
    let _ = checkout
        .git(
            &["update-ref", "refs/serveros/live", "HEAD"],
            cancel,
            progress,
        )
        .await;
    checkout.fetch(&spec.commit, cancel, progress).await?;
    progress.phase("checkout", Some(25)).await;
    checkout
        .git(
            &["checkout", "-q", "-f", "--detach", &spec.commit],
            cancel,
            progress,
        )
        .await?;

    // The release was just checked out as the app's user from a repository
    // that can commit links, so the links to what's shared are made inside
    // the folder as it was opened, and no folder on the way may be a link.
    let release = folders
        .release(layout, dir)
        .map_err(|e| Failure::new("checkout", format!("could not open {}: {e}", dir.display())))?;
    for path in &spec.shared {
        let source = layout.shared.join(path);
        if std::fs::symlink_metadata(&source).is_err() {
            progress
                .line(format!(
                    "nothing shared at {path} yet, so the release keeps its own"
                ))
                .await;
            continue;
        }
        let (above, name) = split(path);
        release
            .descend_or_create(above, user.ids)
            .and_then(|at| {
                at.remove_all(name)?;
                link(&at, name, &source, user)
            })
            .map_err(|e| {
                Failure::new("checkout", format!("could not link {path}: {e}")).with_next_step(
                    "A folder on the way to it may be a link in the repository; make it a real folder.",
                )
            })?;
    }

    run_steps(spec, &checkout, cancel, progress).await
}

/// Keep the newest releases, trim the ones that aren't live, and clear out
/// anything left by failed builds. Only ever touches release folders.
async fn prune(
    layout: &Layout,
    folders: &Folders,
    spec: &ReleaseSpec,
    kept: &mut Vec<Kept>,
    live: &Path,
    progress: &Progress,
) {
    let keep = spec.keep.max(1) as usize;
    while kept.len() > keep {
        let Some(i) = kept.iter().position(|k| k.dir != live) else {
            break;
        };
        let old = kept.remove(i);
        if folders.remove_release(layout, &old.dir).is_ok() {
            progress
                .line(format!(
                    "removed the release of {} to keep {keep}",
                    short(&old.commit)
                ))
                .await;
        }
    }

    for k in kept.iter().filter(|k| k.dir != live) {
        let Ok(release) = folders.release(layout, &k.dir) else {
            continue;
        };
        for path in &spec.trim {
            let (above, name) = split(path);
            if let Ok(at) = release.descend(above) {
                let _ = at.remove_all(name);
            }
        }
    }

    for name in folders.releases.names().unwrap_or_default() {
        let dir = layout.releases.join(&name);
        if dir != live && layout.is_release(&dir) && !kept.iter().any(|k| k.dir == dir) {
            let _ = folders.releases.remove_all(&name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_paths_inside_the_app_are_shared() {
        assert!(check_relative(
            &[".env".into(), "storage".into(), "public/uploads".into()],
            "shared"
        )
        .is_ok());
        for bad in ["", "/etc", "../x", "a/../../b", ".git", "./storage"] {
            assert!(check_relative(&[bad.into()], "shared").is_err(), "{bad}");
        }
    }

    #[test]
    fn only_release_folders_count_as_releases() {
        let layout = Layout::of(Path::new("/var/www/app")).unwrap();
        assert_eq!(layout.releases, PathBuf::from("/var/www/app-releases"));
        assert!(layout.is_release(Path::new("/var/www/app-releases/1791500000-8b8472731bba")));
        assert!(layout.is_release(Path::new("/var/www/app-releases/1791500000-initial")));
        assert!(!layout.is_release(Path::new("/var/www/app-releases/shared")));
        assert!(!layout.is_release(Path::new("/var/www/app-releases/releases.json")));
        assert!(!layout.is_release(Path::new("/var/www/other/1791500000-8b8472731bba")));
    }

    fn sh(dir: &Path, script: &str) -> String {
        let out = std::process::Command::new("sh")
            .args(["-c", script])
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@t")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@t")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{script}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn spec(app: &Path, upstream: &Path, commit: &str, build: &str) -> ReleaseSpec {
        ReleaseSpec {
            service: "systemd:app.service".into(),
            path: app.display().to_string(),
            user: "test".into(),
            repo: format!("file://{}", upstream.display()),
            commit: commit.into(),
            steps: vec![daemon_protocol::ReleaseStep {
                name: "build".into(),
                run: build.into(),
                on_rollback: true,
                timeout_secs: 30,
            }],
            reload: vec![daemon_protocol::ReleaseReload {
                service: "systemd:php.service".into(),
                action: daemon_protocol::ServiceAction::Reload,
            }],
            health_url: None,
            discard_changes: false,
            repo_token: None,
            mode: daemon_protocol::ReleaseMode::Atomic,
            shared: vec![".env".into(), "storage".into()],
            keep: 2,
            trim: vec!["node_modules".into()],
        }
    }

    fn read(path: PathBuf) -> String {
        std::fs::read_to_string(path).unwrap().trim().to_string()
    }

    #[tokio::test]
    async fn builds_beside_the_live_release_and_switches_in_one_step() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let upstream = root.join("upstream");
        let app = root.join("app");
        std::fs::create_dir_all(upstream.join("storage")).unwrap();
        sh(&upstream, "git init -q -b main && echo one > version && printf '.env\nnode_modules\n' > .gitignore && echo keep > storage/.gitignore && git add -A && git commit -qm one");
        sh(&root, "git clone -q upstream app");
        // Live state the app made: its .env and something in storage.
        std::fs::write(app.join(".env"), "SECRET=1\n").unwrap();
        std::fs::write(app.join("storage/log"), "line\n").unwrap();
        let one = sh(&upstream, "git rev-parse HEAD");
        sh(&upstream, "echo two > version && git commit -qam two");
        let two = sh(&upstream, "git rev-parse HEAD");
        sh(&upstream, "echo three > version && git commit -qam three");
        let three = sh(&upstream, "git rev-parse HEAD");

        let state = Arc::new(daemon_state::State::in_memory().unwrap());
        let (tx, _rx) = tokio::sync::mpsc::channel(4096);
        let progress = Progress::new(uuid::Uuid::new_v4(), state, tx, vec![]);
        let cancel = watch::channel(false).1;
        let user = AppUser {
            name: "test".into(),
            ids: None,
            home: root.clone(),
        };
        let reloads = Arc::new(AtomicUsize::new(0));
        let fail = Arc::new(AtomicBool::new(false));
        let (counted, failing) = (reloads.clone(), fail.clone());
        let reload = move |_: daemon_protocol::ReleaseReload| -> crate::native::ReloadFuture {
            counted.fetch_add(1, Ordering::SeqCst);
            let fail = failing.swap(false, Ordering::SeqCst);
            Box::pin(async move {
                if fail {
                    Err(Failure::new("reload", "php won't reload"))
                } else {
                    Ok(())
                }
            })
        };
        let build = "cp version built && mkdir -p node_modules && cat .env >> seen";
        let releases = root.join("app-releases");
        let go = |s: ReleaseSpec| {
            let (progress, cancel, user, reload) = (&progress, cancel.clone(), &user, &reload);
            async move { release(progress, cancel, &s, user, reload).await }
        };

        // First release: the folder becomes the first kept release and a link.
        let done = go(spec(&app, &upstream, &two, build)).await.unwrap();
        assert!(std::fs::symlink_metadata(&app)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(done.previous.as_deref(), Some(one.as_str()));
        assert_eq!(read(app.join("built")), "two");
        assert_eq!(
            read(app.join("seen")),
            "SECRET=1",
            "the release sees the shared .env"
        );
        assert_eq!(
            read(app.join("storage/log")),
            "line",
            "storage carried over"
        );
        assert_eq!(read(releases.join("shared/.env")), "SECRET=1");
        let live_two = std::fs::read_link(&app).unwrap();
        assert_eq!(Some(live_two.display().to_string()), done.release);

        // A build that fails changes nothing.
        let failure = go(spec(&app, &upstream, &three, "exit 4"))
            .await
            .unwrap_err();
        assert!(failure.next_step.unwrap().starts_with("Nothing changed"));
        assert_eq!(std::fs::read_link(&app).unwrap(), live_two);
        assert_eq!(read(app.join("built")), "two");

        // A reload that fails after the switch switches straight back.
        fail.store(true, Ordering::SeqCst);
        let failure = go(spec(&app, &upstream, &three, build)).await.unwrap_err();
        assert_eq!(failure.phase, "reload");
        assert!(failure.next_step.unwrap().contains("is back on"));
        assert_eq!(std::fs::read_link(&app).unwrap(), live_two);

        // Three goes live; the release before it loses its node_modules.
        let done = go(spec(&app, &upstream, &three, build)).await.unwrap();
        assert!(!done.reused);
        assert_eq!(read(app.join("built")), "three");
        assert!(!live_two.join("node_modules").exists());
        // It fetched only what was new: the live commit was named for fetch.
        assert_eq!(
            sh(
                &std::fs::read_link(&app).unwrap(),
                "git rev-parse refs/serveros/live"
            ),
            sh(&live_two, "git rev-parse HEAD")
        );

        // Going back to two is a switch, not a build.
        let before = reloads.load(Ordering::SeqCst);
        let back = go(spec(&app, &upstream, &two, "exit 9")).await.unwrap();
        assert!(back.reused && back.steps.is_empty());
        assert_eq!(std::fs::read_link(&app).unwrap(), live_two);
        assert_eq!(read(app.join("built")), "two");
        assert_eq!(reloads.load(Ordering::SeqCst), before + 1);

        // Releasing the live commit again builds it again, every time, and
        // never switches to an older build of it.
        let again = go(spec(
            &app,
            &upstream,
            &two,
            "cp version built && echo first > rebuilt",
        ))
        .await
        .unwrap();
        assert!(!again.reused);
        let first = std::fs::read_link(&app).unwrap();
        assert_ne!(first, live_two);
        assert_eq!(read(app.join("rebuilt")), "first");
        let again = go(spec(
            &app,
            &upstream,
            &two,
            "cp version built && echo second > rebuilt",
        ))
        .await
        .unwrap();
        assert!(!again.reused);
        assert_ne!(std::fs::read_link(&app).unwrap(), first);
        assert_ne!(std::fs::read_link(&app).unwrap(), live_two);
        assert_eq!(read(app.join("rebuilt")), "second");

        // Only two releases are kept, plus what's shared.
        let mut left: Vec<String> = std::fs::read_dir(&releases)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(left.len(), 4, "{left:?}");
        assert!(
            left.contains(&"shared".to_string()) && left.contains(&"releases.json".to_string())
        );
        assert!(!left.iter().any(|n| n.ends_with(&one[..12])), "{left:?}");
    }

    #[tokio::test]
    async fn releasing_the_live_commit_right_after_converting_never_touches_the_live_release() {
        use std::sync::Arc;

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let upstream = root.join("upstream");
        let app = root.join("app");
        std::fs::create_dir_all(&upstream).unwrap();
        sh(
            &upstream,
            "git init -q -b main && echo one > version && git add -A && git commit -qm one",
        );
        sh(&root, "git clone -q upstream app");
        std::fs::write(app.join("served"), "yes\n").unwrap();
        let one = sh(&upstream, "git rev-parse HEAD");

        let state = Arc::new(daemon_state::State::in_memory().unwrap());
        let (tx, _rx) = tokio::sync::mpsc::channel(4096);
        let progress = Progress::new(uuid::Uuid::new_v4(), state, tx, vec![]);
        let user = AppUser {
            name: "test".into(),
            ids: None,
            home: root.clone(),
        };
        let reload = |_: daemon_protocol::ReleaseReload| -> crate::native::ReloadFuture {
            Box::pin(async { Ok(()) })
        };

        // Same commit, same second as the conversion, and the build fails:
        // the converted folder is still there and still live.
        let failure = release(
            &progress,
            watch::channel(false).1,
            &spec(&app, &upstream, &one, "exit 3"),
            &user,
            &reload,
        )
        .await
        .unwrap_err();
        assert_eq!(failure.phase, "build");
        assert_eq!(read(app.join("served")), "yes");
        assert_eq!(read(app.join("version")), "one");

        // And a good build of it goes beside it, not over it.
        let done = release(
            &progress,
            watch::channel(false).1,
            &spec(&app, &upstream, &one, "cp version built"),
            &user,
            &reload,
        )
        .await
        .unwrap();
        assert_eq!(read(app.join("built")), "one");
        let live = std::fs::read_link(&app).unwrap();
        assert_eq!(Some(live.display().to_string()), done.release);
        let kept: Vec<Kept> = serde_json::from_slice(
            &std::fs::read(root.join("app-releases/releases.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(kept.len(), 2);
        assert!(
            kept[0].dir.join("served").exists(),
            "the converted release is kept"
        );
    }

    #[tokio::test]
    async fn links_and_ledger_entries_the_app_user_planted_lead_nowhere() {
        use std::os::unix::fs::symlink;
        use std::sync::Arc;

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let upstream = root.join("upstream");
        let app = root.join("app");
        let outside = root.join("outside");
        std::fs::create_dir_all(outside.join("victim/node_modules")).unwrap();
        std::fs::write(outside.join("victim/node_modules/keep"), "x").unwrap();
        std::fs::create_dir_all(&upstream).unwrap();
        sh(
            &upstream,
            "git init -q -b main && echo one > version && git add -A && git commit -qm one",
        );
        sh(&root, "git clone -q upstream app");
        let mut commits = Vec::new();
        for n in ["two", "three", "four"] {
            sh(
                &upstream,
                &format!("echo {n} > version && git commit -qam {n}"),
            );
            commits.push(sh(&upstream, "git rev-parse HEAD"));
        }
        // A commit whose public folder is a link out of the release.
        sh(
            &upstream,
            &format!(
                "ln -s {} public && git add -A && git commit -qm five",
                outside.display()
            ),
        );
        let five = sh(&upstream, "git rev-parse HEAD");

        let state = Arc::new(daemon_state::State::in_memory().unwrap());
        let (tx, _rx) = tokio::sync::mpsc::channel(4096);
        let progress = Progress::new(uuid::Uuid::new_v4(), state, tx, vec![]);
        let user = AppUser {
            name: "test".into(),
            ids: None,
            home: root.clone(),
        };
        let reload = |_: daemon_protocol::ReleaseReload| -> crate::native::ReloadFuture {
            Box::pin(async { Ok(()) })
        };
        let go = |s: ReleaseSpec| {
            let (progress, user, reload) = (&progress, &user, &reload);
            async move { release(progress, watch::channel(false).1, &s, user, reload).await }
        };
        let releases = root.join("app-releases");
        let ledger = releases.join("releases.json");

        go(spec(&app, &upstream, &commits[0], "true"))
            .await
            .unwrap();
        assert!(ledger.is_file());

        // The ledger swapped for a link: the next release replaces the
        // link with the ledger, and nothing is written where it pointed.
        let target = outside.join("written-by-serverosd");
        std::fs::remove_file(&ledger).unwrap();
        symlink(&target, &ledger).unwrap();
        go(spec(&app, &upstream, &commits[1], "true"))
            .await
            .unwrap();
        assert!(!target.exists(), "the ledger was written through the link");
        assert!(ledger.symlink_metadata().unwrap().is_file());
        assert!(read(ledger.clone()).contains(&commits[1]));

        // A ledger naming a folder elsewhere: it is never trimmed, removed
        // or switched to, and the entry is dropped.
        let mut kept: Vec<Kept> = serde_json::from_slice(&std::fs::read(&ledger).unwrap()).unwrap();
        for at in 1..=3 {
            kept.insert(
                0,
                Kept {
                    dir: outside.join("victim"),
                    commit: commits[2].clone(),
                    at,
                },
            );
        }
        std::fs::write(&ledger, serde_json::to_vec(&kept).unwrap()).unwrap();
        let done = go(spec(&app, &upstream, &commits[2], "true"))
            .await
            .unwrap();
        assert!(!done.reused);
        assert!(std::fs::read_link(&app).unwrap().starts_with(&releases));
        assert!(outside.join("victim/node_modules/keep").is_file());
        let kept: Vec<Kept> = serde_json::from_slice(&std::fs::read(&ledger).unwrap()).unwrap();
        assert!(kept.iter().all(|k| k.dir.starts_with(&releases)));

        // A release whose folder on the way to something shared is a link
        // the repository committed: turned down, with nothing made or
        // removed where the link points, and the app still on its release.
        std::fs::create_dir_all(releases.join("shared/public/uploads")).unwrap();
        std::fs::create_dir_all(outside.join("uploads")).unwrap();
        std::fs::write(outside.join("uploads/keep"), "x").unwrap();
        let live = std::fs::read_link(&app).unwrap();
        let mut linked = spec(&app, &upstream, &five, "true");
        linked.shared.push("public/uploads".into());
        let failure = go(linked).await.unwrap_err();
        assert_eq!(failure.phase, "checkout");
        assert!(outside.join("uploads/keep").is_file());
        assert!(outside.join("uploads").symlink_metadata().unwrap().is_dir());
        assert_eq!(std::fs::read_link(&app).unwrap(), live);

        // The releases folder itself swapped for a link is refused.
        let moved = root.join("moved-releases");
        std::fs::rename(&releases, &moved).unwrap();
        symlink(&outside, &releases).unwrap();
        let failure = go(spec(&app, &upstream, &commits[2], "true"))
            .await
            .unwrap_err();
        assert_eq!(failure.phase, "prepare");
        assert!(!outside.join("releases.json").exists());
        assert!(!outside.join("shared").exists());
    }
}
