use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use daemon_capability::PermittedRoots;
use daemon_core::safefs::Dir;
use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum FileError {
    #[error("{0} is outside the directories ServerOS may reach")]
    OutsideRoots(PathBuf),
    #[error("{0} resolves through a symlink to outside the permitted directories")]
    SymlinkEscape(PathBuf),
    #[error("{0} does not exist")]
    NotFound(PathBuf),
    #[error("{path} is {size} bytes, over the {limit} byte limit for this operation")]
    TooLarge {
        path: PathBuf,
        size: u64,
        limit: u64,
    },
    #[error("not enough free space on {mount}: {needed} bytes needed, {free} free")]
    DiskFull {
        mount: PathBuf,
        needed: u64,
        free: u64,
    },
    #[error("{0} is a directory; only files can be read")]
    IsDirectory(PathBuf),
    #[error("{0} was not saved: the names its backup copy would take are in use")]
    BackupNameTaken(PathBuf),
    #[error("unknown user {0}")]
    UnknownUser(String),
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
}

pub type Result<T> = std::result::Result<T, FileError>;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub kind: EntryKind,
    pub size: u64,
    pub mode: u32,
    pub modified_ts: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
    Other,
}

/// How many seconds on from now a backup copy's name is looked for.
const BACKUP_NAMES_TRIED: i64 = 5;

pub struct Files {
    roots: PermittedRoots,
    pub max_read: u64,
    pub max_write: u64,
    pub min_free_bytes: u64,
}

impl Files {
    pub fn new(roots: PermittedRoots) -> Self {
        Self {
            roots,
            max_read: 8 * 1024 * 1024,
            max_write: 64 * 1024 * 1024,
            min_free_bytes: 256 * 1024 * 1024,
        }
    }

    pub fn roots(&self) -> &PermittedRoots {
        &self.roots
    }

    pub fn resolve(&self, requested: &Path) -> Result<PathBuf> {
        if !self.roots.permits(requested) {
            return Err(FileError::OutsideRoots(requested.into()));
        }

        let normalized = daemon_capability::roots::normalize(requested);
        let parent = normalized
            .parent()
            .ok_or_else(|| FileError::OutsideRoots(requested.into()))?;
        let name = normalized
            .file_name()
            .ok_or_else(|| FileError::OutsideRoots(requested.into()))?;

        let real_parent =
            fs::canonicalize(parent).map_err(|_| FileError::NotFound(parent.into()))?;
        let real = real_parent.join(name);

        if !self.roots.permits(&real) {
            return Err(FileError::SymlinkEscape(requested.into()));
        }

        if let Ok(meta) = fs::symlink_metadata(&real) {
            if meta.file_type().is_symlink() {
                let target =
                    fs::canonicalize(&real).map_err(|_| FileError::NotFound(real.clone()))?;
                if !self.roots.permits(&target) {
                    return Err(FileError::SymlinkEscape(requested.into()));
                }
                return Ok(target);
            }
        }

        Ok(real)
    }

    /// The folder a resolved path is in, and its name there. `resolve`
    /// made the path real a moment ago, so the folder is opened one part
    /// at a time with no link followed: whoever can write there (code in
    /// a container, for a volume) can't swap a part of the path for a link
    /// in between and send the daemon somewhere else.
    fn parent_of(&self, requested: &Path, real: &Path) -> Result<(Dir, OsString)> {
        let (Some(parent), Some(name)) = (real.parent(), real.file_name()) else {
            return Err(FileError::OutsideRoots(requested.into()));
        };
        let dir =
            Dir::open_strict(parent).map_err(|_| FileError::SymlinkEscape(requested.into()))?;
        Ok((dir, name.to_os_string()))
    }

    pub fn list(&self, dir: &Path) -> Result<Vec<Entry>> {
        let real = self.resolve(dir)?;
        let io = |source| FileError::Io {
            path: real.clone(),
            source,
        };
        let opened = Dir::open_strict(&real).map_err(io)?;
        let mut out = Vec::new();

        for name in opened.names().map_err(io)? {
            let Ok(stat) = opened.stat(&name) else {
                continue;
            };

            out.push(Entry {
                name: name.to_string_lossy().into_owned(),
                kind: if stat.is_symlink() {
                    EntryKind::Symlink
                } else if stat.is_dir() {
                    EntryKind::Directory
                } else if stat.is_file() {
                    EntryKind::File
                } else {
                    EntryKind::Other
                },
                size: stat.size,
                mode: stat.permissions(),
                modified_ts: stat.modified,
                symlink_target: stat
                    .is_symlink()
                    .then(|| {
                        opened
                            .read_link(&name)
                            .ok()
                            .map(|p| p.to_string_lossy().into_owned())
                    })
                    .flatten(),
            });
        }

        out.sort_by(|a, b| {
            (a.kind != EntryKind::Directory)
                .cmp(&(b.kind != EntryKind::Directory))
                .then(a.name.cmp(&b.name))
        });

        Ok(out)
    }

    pub fn read(&self, path: &Path) -> Result<Vec<u8>> {
        let real = self.resolve(path)?;
        let (dir, name) = self.parent_of(path, &real)?;
        let stat = dir
            .stat(&name)
            .map_err(|_| FileError::NotFound(path.into()))?;

        if stat.is_dir() {
            return Err(FileError::IsDirectory(path.into()));
        }

        let io = |source| FileError::Io {
            path: real.clone(),
            source,
        };
        let file = dir.open_file(&name).map_err(io)?;
        // The size of what was opened, not of whatever had its name before.
        let size = file.metadata().map_err(io)?.len();
        if size > self.max_read {
            return Err(FileError::TooLarge {
                path: path.into(),
                size,
                limit: self.max_read,
            });
        }

        let mut buf = Vec::with_capacity(size as usize);
        file.take(self.max_read).read_to_end(&mut buf).map_err(io)?;

        Ok(buf)
    }

    /// Writes a file, keeping a copy of what it replaces beside it.
    ///
    /// The copy and the new content both start as new files in the same
    /// folder, which whoever owns the folder could have put links at. So
    /// both are made only if nothing has their name (`create_new`), every
    /// step works on the open folder and the files that were opened, and
    /// the last one is a rename, which replaces a name and never writes
    /// through it.
    pub fn write(&self, path: &Path, content: &[u8], mode: Option<u32>) -> Result<Option<PathBuf>> {
        if content.len() as u64 > self.max_write {
            return Err(FileError::TooLarge {
                path: path.into(),
                size: content.len() as u64,
                limit: self.max_write,
            });
        }

        let real = self.resolve(path)?;
        let parent = real
            .parent()
            .ok_or_else(|| FileError::OutsideRoots(path.into()))?;
        let (dir, name) = self.parent_of(path, &real)?;

        self.ensure_space(parent, content.len() as u64)?;

        let existing = dir.stat(&name).ok();
        if existing.is_some_and(|s| s.is_symlink()) {
            // `resolve` follows a link to its file; one here now was put
            // in since.
            return Err(FileError::SymlinkEscape(path.into()));
        }

        let backup = match existing {
            Some(stat) if stat.is_file() => Some(self.back_up(&dir, &name, &real)?),
            _ => None,
        };

        let mut temp = OsString::from(".");
        temp.push(&name);
        temp.push(".serveros-tmp");
        let temp_path = parent.join(&temp);
        let io = |source| FileError::Io {
            path: temp_path.clone(),
            source,
        };

        // One left by a write that was cut short, or a link somebody put
        // there: removed either way, never opened.
        match dir.remove_file(&temp) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(io(e)),
            _ => {}
        }
        let written = (|| {
            let mut file = dir.create_new(&temp, 0o600).map_err(io)?;
            file.write_all(content).map_err(io)?;
            file.sync_all().map_err(io)?;
            let mode = mode.or(existing.map(|s| s.permissions())).unwrap_or(0o644);
            file.set_permissions(fs::Permissions::from_mode(mode))
                .map_err(io)?;
            if let Some(stat) = existing {
                let _ = std::os::unix::fs::fchown(&file, Some(stat.uid), Some(stat.gid));
            }
            dir.rename(&temp, &dir, &name)
                .map_err(|source| FileError::Io {
                    path: real.clone(),
                    source,
                })
        })();
        if written.is_err() {
            let _ = dir.remove_file(&temp);
        }
        written?;

        Ok(backup)
    }

    /// Copies the file `name` to `<name>.serveros-backup-<unix seconds>`
    /// beside it. If something has that name already (an earlier copy
    /// from the same second, or a link put there), the next few seconds
    /// are tried, then the write is refused: nothing that's there is ever
    /// written to.
    fn back_up(&self, dir: &Dir, name: &OsStr, real: &Path) -> Result<PathBuf> {
        let stamp = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut source = dir.open_file(name).map_err(|source| FileError::Io {
            path: real.into(),
            source,
        })?;

        for stamp in stamp..stamp + BACKUP_NAMES_TRIED {
            let mut backup_name = name.to_os_string();
            backup_name.push(format!(".serveros-backup-{stamp}"));
            let backup_path = real.with_file_name(&backup_name);
            let io = |source| FileError::Io {
                path: backup_path.clone(),
                source,
            };

            let mut copy = match dir.create_new(&backup_name, 0o600) {
                Ok(copy) => copy,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(io(e)),
            };
            let copied = std::io::copy(&mut source, &mut copy)
                .and_then(|_| source.metadata())
                .and_then(|meta| {
                    // As readable as the original; a copy root owns never
                    // carries the original's setuid bits.
                    copy.set_permissions(fs::Permissions::from_mode(
                        meta.permissions().mode() & 0o777,
                    ))
                });
            if let Err(e) = copied {
                let _ = dir.remove_file(&backup_name);
                return Err(io(e));
            }
            return Ok(backup_path);
        }

        Err(FileError::BackupNameTaken(real.into()))
    }

    pub fn delete(&self, path: &Path) -> Result<()> {
        let real = self.resolve(path)?;
        let (dir, name) = self.parent_of(path, &real)?;
        let stat = dir
            .stat(&name)
            .map_err(|_| FileError::NotFound(path.into()))?;

        if stat.is_dir() {
            dir.remove_dir(&name)
        } else {
            dir.remove_file(&name)
        }
        .map_err(|source| FileError::Io { path: real, source })
    }

    pub fn chmod(&self, path: &Path, mode: u32) -> Result<()> {
        let real = self.resolve(path)?;
        let (dir, name) = self.parent_of(path, &real)?;
        dir.chmod(&name, mode & 0o7777)
            .map_err(|source| FileError::Io { path: real, source })
    }

    pub fn chown(&self, path: &Path, user: &str, group: Option<&str>) -> Result<()> {
        let real = self.resolve(path)?;
        let (uid, primary_gid) =
            lookup_user(user).ok_or_else(|| FileError::UnknownUser(user.into()))?;
        let gid = match group {
            Some(g) => lookup_group(g).ok_or_else(|| FileError::UnknownUser(g.into()))?,
            None => primary_gid,
        };

        let (dir, name) = self.parent_of(path, &real)?;
        dir.chown(&name, uid, gid)
            .map_err(|source| FileError::Io { path: real, source })
    }

    fn ensure_space(&self, dir: &Path, needed: u64) -> Result<()> {
        let Some(free) = free_bytes(dir) else {
            return Ok(());
        };

        if free.saturating_sub(needed) < self.min_free_bytes {
            return Err(FileError::DiskFull {
                mount: dir.into(),
                needed,
                free,
            });
        }

        Ok(())
    }
}

pub fn lookup_user(name: &str) -> Option<(u32, u32)> {
    let text = fs::read_to_string("/etc/passwd").ok()?;

    text.lines().find_map(|line| {
        let mut parts = line.split(':');
        (parts.next()? == name).then(|| {
            parts.next();
            let uid = parts.next()?.parse().ok()?;
            let gid = parts.next()?.parse().ok()?;
            Some((uid, gid))
        })?
    })
}

pub fn lookup_group(name: &str) -> Option<u32> {
    let text = fs::read_to_string("/etc/group").ok()?;

    text.lines().find_map(|line| {
        let mut parts = line.split(':');
        (parts.next()? == name).then(|| {
            parts.next();
            parts.next()?.parse().ok()
        })?
    })
}

#[cfg(unix)]
fn free_bytes(dir: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(dir.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };

    (unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) } == 0)
        .then(|| stat.f_bavail as u64 * stat.f_frsize as u64)
}

#[cfg(not(unix))]
fn free_bytes(_: &Path) -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode_of(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
    }

    fn sandbox() -> (tempfile::TempDir, Files, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path())
            .unwrap()
            .join("srv")
            .join("app");
        fs::create_dir_all(&root).unwrap();
        let mut files = Files::new(PermittedRoots::new([root.clone()]));
        files.min_free_bytes = 0;

        (dir, files, root)
    }

    #[test]
    fn reads_and_lists_inside_the_root() {
        let (_dir, files, root) = sandbox();
        fs::write(root.join("a.txt"), b"hello").unwrap();
        fs::create_dir(root.join("logs")).unwrap();

        assert_eq!(files.read(&root.join("a.txt")).unwrap(), b"hello");

        let listing = files.list(&root).unwrap();
        assert_eq!(
            listing.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
            vec!["logs", "a.txt"]
        );
        assert_eq!(listing[0].kind, EntryKind::Directory);
    }

    #[test]
    fn refuses_paths_outside_and_symlinks_that_escape() {
        let (dir, files, root) = sandbox();
        let outside = fs::canonicalize(dir.path()).unwrap().join("secret.txt");
        fs::write(&outside, b"nope").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link.txt")).unwrap();
        std::os::unix::fs::symlink(root.join("a.txt"), root.join("inside.txt")).unwrap();
        fs::write(root.join("a.txt"), b"yes").unwrap();

        assert!(matches!(
            files.read(&outside),
            Err(FileError::OutsideRoots(_))
        ));
        assert!(matches!(
            files.read(&root.join("link.txt")),
            Err(FileError::SymlinkEscape(_))
        ));
        assert!(matches!(
            files.read(&root.join("../../secret.txt")),
            Err(FileError::OutsideRoots(_))
        ));
        assert_eq!(files.read(&root.join("inside.txt")).unwrap(), b"yes");
    }

    #[test]
    fn writes_atomically_with_a_backup_and_preserved_mode() {
        let (_dir, files, root) = sandbox();
        let path = root.join("config.yml");
        fs::write(&path, b"old").unwrap();
        files.chmod(&path, 0o640).unwrap();

        let backup = files.write(&path, b"new", None).unwrap().unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(fs::read(&backup).unwrap(), b"old");
        assert!(backup.to_string_lossy().contains(".serveros-backup-"));
        assert_eq!(mode_of(&path), 0o640);
        assert!(!root.join(".config.yml.serveros-tmp").exists());

        assert!(files
            .write(&root.join("fresh.txt"), b"x", Some(0o600))
            .unwrap()
            .is_none());
    }

    #[test]
    fn oversized_reads_are_refused_with_the_limit() {
        let (_dir, mut files, root) = sandbox();
        files.max_read = 4;
        fs::write(root.join("big.bin"), b"123456").unwrap();

        assert!(matches!(
            files.read(&root.join("big.bin")),
            Err(FileError::TooLarge {
                size: 6,
                limit: 4,
                ..
            })
        ));
    }

    #[test]
    fn delete_refuses_non_empty_directories() {
        let (_dir, files, root) = sandbox();
        fs::create_dir(root.join("d")).unwrap();
        fs::write(root.join("d/x"), b"").unwrap();

        assert!(files.delete(&root.join("d")).is_err());
        files.delete(&root.join("d/x")).unwrap();
        files.delete(&root.join("d")).unwrap();
        assert!(!root.join("d").exists());
    }

    /// A volume and a folder outside it: what code in a container can
    /// write to, and what it can't.
    fn volume() -> (tempfile::TempDir, Files, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        let (volume, host) = (base.join("volume"), base.join("host"));
        fs::create_dir_all(&volume).unwrap();
        fs::create_dir_all(&host).unwrap();
        let mut files = Files::new(PermittedRoots::new([volume.clone()]));
        files.min_free_bytes = 0;
        (dir, files, volume, host)
    }

    fn now() -> i64 {
        time::OffsetDateTime::now_utc().unix_timestamp()
    }

    /// Saving a file makes a backup copy and a temporary file beside it.
    /// Whoever owns the folder can put links at those names first; neither
    /// may be followed out of the folder.
    #[test]
    fn links_planted_at_a_save_s_helper_files_are_not_followed() {
        use std::os::unix::fs::symlink;

        let (_dir, files, volume, host) = volume();
        fs::write(
            volume.join("note.txt"),
            b"content chosen in the container\n",
        )
        .unwrap();
        let stamp = now();
        for t in stamp..stamp + 2 {
            symlink(
                host.join("from-backup"),
                volume.join(format!("note.txt.serveros-backup-{t}")),
            )
            .unwrap();
        }
        symlink(
            host.join("from-temp"),
            volume.join(".note.txt.serveros-tmp"),
        )
        .unwrap();

        let backup = files
            .write(&volume.join("note.txt"), b"the edit\n", None)
            .unwrap()
            .unwrap();

        assert_eq!(fs::read_dir(&host).unwrap().count(), 0, "nothing outside");
        let note = fs::symlink_metadata(volume.join("note.txt")).unwrap();
        assert!(note.file_type().is_file(), "still a file, not a link");
        assert_eq!(fs::read(volume.join("note.txt")).unwrap(), b"the edit\n");
        assert!(backup.starts_with(&volume));
        assert!(fs::symlink_metadata(&backup).unwrap().file_type().is_file());
        assert_eq!(
            fs::read(&backup).unwrap(),
            b"content chosen in the container\n"
        );
        assert!(!volume.join(".note.txt.serveros-tmp").exists());
    }

    #[test]
    fn a_save_is_refused_when_every_backup_name_is_taken() {
        use std::os::unix::fs::symlink;

        let (_dir, files, volume, host) = volume();
        fs::write(volume.join("note.txt"), b"before\n").unwrap();
        let stamp = now();
        for t in stamp..stamp + 60 {
            symlink(
                host.join("from-backup"),
                volume.join(format!("note.txt.serveros-backup-{t}")),
            )
            .unwrap();
        }

        assert!(matches!(
            files.write(&volume.join("note.txt"), b"the edit\n", None),
            Err(FileError::BackupNameTaken(_))
        ));
        assert_eq!(fs::read_dir(&host).unwrap().count(), 0, "nothing outside");
        assert_eq!(fs::read(volume.join("note.txt")).unwrap(), b"before\n");
    }

    /// `resolve` checks a path and the operation uses it a moment later.
    /// A folder swapped for a link in between must not be followed.
    #[test]
    fn a_folder_swapped_for_a_link_after_the_check_is_not_followed() {
        use std::os::unix::fs::symlink;

        let (_dir, files, volume, host) = volume();
        fs::create_dir(volume.join("conf")).unwrap();
        fs::write(volume.join("conf/app.yml"), b"inside").unwrap();
        fs::write(host.join("app.yml"), b"the machine's").unwrap();
        fs::set_permissions(host.join("app.yml"), fs::Permissions::from_mode(0o600)).unwrap();

        // What `resolve` answered while conf was still a folder.
        let requested = volume.join("conf/app.yml");
        let real = files.resolve(&requested).unwrap();
        fs::rename(volume.join("conf"), volume.join("conf.real")).unwrap();
        symlink(&host, volume.join("conf")).unwrap();

        assert!(matches!(
            files.parent_of(&requested, &real),
            Err(FileError::SymlinkEscape(_))
        ));
        // And asked afresh, the link is seen to lead out.
        for refused in [
            files.read(&requested).map(|_| ()),
            files.write(&requested, b"x", None).map(|_| ()),
            files.chmod(&requested, 0o777),
            files.delete(&requested),
            files.list(&volume.join("conf")).map(|_| ()),
        ] {
            assert!(matches!(refused, Err(FileError::SymlinkEscape(_))));
        }
        assert_eq!(fs::read(host.join("app.yml")).unwrap(), b"the machine's");
        assert_eq!(mode_of(&host.join("app.yml")), 0o600);
    }

    #[test]
    fn a_link_in_a_listing_is_shown_as_a_link_with_where_it_points() {
        use std::os::unix::fs::symlink;

        let (_dir, files, volume, host) = volume();
        fs::write(volume.join("a.txt"), b"12345").unwrap();
        symlink(&host, volume.join("out")).unwrap();

        let listing = files.list(&volume).unwrap();
        let link = listing.iter().find(|e| e.name == "out").unwrap();
        assert_eq!(link.kind, EntryKind::Symlink);
        assert_eq!(link.symlink_target.as_deref(), host.to_str());
        let file = listing.iter().find(|e| e.name == "a.txt").unwrap();
        assert_eq!((file.kind, file.size), (EntryKind::File, 5));
        assert!(file.modified_ts > 0);
    }
}
