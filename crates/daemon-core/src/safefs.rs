//! File operations for folders somebody other than root can write to: an
//! app's own folder, a container's volume, a user's home, a checkout of
//! somebody's repository. The daemon runs as root, so a path it follows
//! through a symlink planted there lands wherever the link points.
//!
//! Everything here works from a folder that is already open (`Dir`), one
//! name at a time, and never follows a link in that name. Nothing is
//! checked and then used by path: what was opened is what gets read,
//! written, owned or renamed.

// libc's integer types differ between Linux and macOS, so some casts that
// change nothing on one are needed on the other.
#![allow(clippy::unnecessary_cast)]

use std::collections::VecDeque;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};

/// The most links followed while finding a path inside a root.
const MAX_LINKS: usize = 40;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn cstring(bytes: &[u8]) -> io::Result<CString> {
    CString::new(bytes).map_err(|_| invalid("a path can't hold a null byte"))
}

/// One name in a folder: never empty, `.`, `..` or a path.
fn single(name: &OsStr) -> io::Result<CString> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(invalid("not the name of one file in a folder"));
    }
    cstring(bytes)
}

fn done(ret: libc::c_int) -> io::Result<()> {
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn open_at(dir: RawFd, name: &CStr, flags: libc::c_int, mode: u32) -> io::Result<OwnedFd> {
    loop {
        // SAFETY: `name` is a valid C string and `dir` an open descriptor
        // (or AT_FDCWD); the descriptor that comes back is owned here.
        let fd = unsafe {
            libc::openat(
                dir,
                name.as_ptr(),
                flags | libc::O_CLOEXEC,
                mode as libc::c_uint,
            )
        };
        if fd >= 0 {
            // SAFETY: a descriptor openat just returned, owned by nobody else.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// What a name in a folder is, without following it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stat {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub links: u64,
    pub inode: u64,
    pub size: u64,
    /// When it last changed, in Unix seconds.
    pub modified: i64,
}

impl Stat {
    fn kind(&self) -> u32 {
        self.mode & libc::S_IFMT as u32
    }

    pub fn is_dir(&self) -> bool {
        self.kind() == libc::S_IFDIR as u32
    }

    pub fn is_file(&self) -> bool {
        self.kind() == libc::S_IFREG as u32
    }

    pub fn is_symlink(&self) -> bool {
        self.kind() == libc::S_IFLNK as u32
    }

    /// The permission bits.
    pub fn permissions(&self) -> u32 {
        self.mode & 0o7777
    }
}

/// An open folder.
#[derive(Debug)]
pub struct Dir {
    fd: OwnedFd,
}

/// Where a path inside a root ended up: the folder its last part is in,
/// and that part's name there. The name is not a link when it's found.
#[derive(Debug)]
pub struct Located {
    pub dir: Dir,
    pub name: OsString,
    /// The folder's path inside the root, with every link followed.
    pub inside: PathBuf,
}

impl Located {
    /// The path inside the root, with every link followed.
    pub fn path(&self) -> PathBuf {
        self.inside.join(&self.name)
    }
}

impl Dir {
    /// Opens a folder by a path nobody but root controls. Links in it are
    /// followed.
    pub fn open(path: &Path) -> io::Result<Self> {
        let path = cstring(path.as_os_str().as_bytes())?;
        open_at(libc::AT_FDCWD, &path, libc::O_RDONLY | libc::O_DIRECTORY, 0).map(|fd| Self { fd })
    }

    /// Opens a folder by an absolute path, one part at a time from `/`,
    /// and fails if any part is a link. For a path that was made real
    /// (canonical) a moment ago: if somebody swapped a part of it for a
    /// link since, this fails rather than follow it.
    pub fn open_strict(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(invalid("not an absolute path"));
        }
        let mut dir = Self::open(Path::new("/"))?;
        for part in path.components() {
            match part {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(name) => dir = dir.sub(name)?,
                Component::ParentDir | Component::Prefix(_) => {
                    return Err(invalid("a path with .. in it"));
                }
            }
        }
        Ok(dir)
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        self.fd.try_clone().map(|fd| Self { fd })
    }

    fn raw(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// The folder `name` in this one. A link is refused.
    pub fn sub(&self, name: &OsStr) -> io::Result<Self> {
        let name = single(name)?;
        open_at(
            self.raw(),
            &name,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            0,
        )
        .map(|fd| Self { fd })
    }

    /// The folder at `relative` below this one: plain names only, and no
    /// part of it a link.
    pub fn descend(&self, relative: &Path) -> io::Result<Self> {
        let mut dir = self.try_clone()?;
        for part in relative.components() {
            match part {
                Component::Normal(name) => dir = dir.sub(name)?,
                Component::CurDir => {}
                _ => return Err(invalid("not a path inside the folder")),
            }
        }
        Ok(dir)
    }

    /// `descend`, making the folders that aren't there yet (mode 0755),
    /// owned by `owner` when given.
    pub fn descend_or_create(
        &self,
        relative: &Path,
        owner: Option<(u32, u32)>,
    ) -> io::Result<Self> {
        let mut dir = self.try_clone()?;
        for part in relative.components() {
            let name = match part {
                Component::Normal(name) => name,
                Component::CurDir => continue,
                _ => return Err(invalid("not a path inside the folder")),
            };
            dir = match dir.sub(name) {
                Ok(next) => next,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    match dir.make_dir(name, 0o755) {
                        Ok(()) => {
                            let made = dir.sub(name)?;
                            if let Some((uid, gid)) = owner {
                                made.set_owner(uid, gid)?;
                            }
                            made
                        }
                        // Made by somebody else in the meantime.
                        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => dir.sub(name)?,
                        Err(e) => return Err(e),
                    }
                }
                Err(e) => return Err(e),
            };
        }
        Ok(dir)
    }

    pub fn make_dir(&self, name: &OsStr, mode: u32) -> io::Result<()> {
        let name = single(name)?;
        // SAFETY: a valid C string and an open descriptor.
        done(unsafe { libc::mkdirat(self.raw(), name.as_ptr(), mode as libc::mode_t) })
    }

    /// What `name` is, without following it.
    pub fn stat(&self, name: &OsStr) -> io::Result<Stat> {
        let name = single(name)?;
        // SAFETY: fstatat fills the zeroed struct it is given.
        let st = unsafe {
            let mut st: libc::stat = std::mem::zeroed();
            done(libc::fstatat(
                self.raw(),
                name.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            ))?;
            st
        };
        Ok(Stat {
            mode: st.st_mode as u32,
            uid: st.st_uid,
            gid: st.st_gid,
            links: st.st_nlink as u64,
            inode: st.st_ino as u64,
            size: st.st_size as u64,
            modified: st.st_mtime as i64,
        })
    }

    /// Whether `name` is there at all, a dangling link included.
    pub fn has(&self, name: &OsStr) -> bool {
        self.stat(name).is_ok()
    }

    /// Opens the file `name` for reading. A link is refused, and so is
    /// anything that isn't a plain file (a pipe would block, a device
    /// would answer).
    pub fn open_file(&self, name: &OsStr) -> io::Result<File> {
        let name = single(name)?;
        let fd = open_at(
            self.raw(),
            &name,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            0,
        )?;
        let file = File::from(fd);
        if !file.metadata()?.is_file() {
            return Err(invalid("not a plain file"));
        }
        Ok(file)
    }

    /// Makes the file `name` for writing. Fails if anything has that name
    /// already, a link included, so nothing that was there is written to.
    pub fn create_new(&self, name: &OsStr, mode: u32) -> io::Result<File> {
        let name = single(name)?;
        open_at(
            self.raw(),
            &name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
            mode,
        )
        .map(File::from)
    }

    /// Removes the file or link `name` itself.
    pub fn remove_file(&self, name: &OsStr) -> io::Result<()> {
        let name = single(name)?;
        // SAFETY: a valid C string and an open descriptor.
        done(unsafe { libc::unlinkat(self.raw(), name.as_ptr(), 0) })
    }

    /// Removes the empty folder `name`.
    pub fn remove_dir(&self, name: &OsStr) -> io::Result<()> {
        let name = single(name)?;
        // SAFETY: a valid C string and an open descriptor.
        done(unsafe { libc::unlinkat(self.raw(), name.as_ptr(), libc::AT_REMOVEDIR) })
    }

    /// Removes `name` and, when it's a folder, everything in it. A link is
    /// removed, never followed. Nothing there is fine.
    pub fn remove_all(&self, name: &OsStr) -> io::Result<()> {
        match self.stat(name) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
            Ok(stat) if stat.is_dir() => {
                let inner = self.sub(name)?;
                for child in inner.names()? {
                    inner.remove_all(&child)?;
                }
                self.remove_dir(name)
            }
            Ok(_) => self.remove_file(name),
        }
    }

    /// Renames `from` in this folder to `to` in `into`, replacing what's
    /// there. Neither name is followed.
    pub fn rename(&self, from: &OsStr, into: &Dir, to: &OsStr) -> io::Result<()> {
        let (from, to) = (single(from)?, single(to)?);
        // SAFETY: valid C strings and open descriptors.
        done(unsafe { libc::renameat(self.raw(), from.as_ptr(), into.raw(), to.as_ptr()) })
    }

    /// Where the link `name` points.
    pub fn read_link(&self, name: &OsStr) -> io::Result<PathBuf> {
        let name = single(name)?;
        let mut buf = vec![0u8; libc::PATH_MAX as usize];
        // SAFETY: readlinkat writes at most `buf.len()` bytes into `buf`.
        let len = unsafe {
            libc::readlinkat(
                self.raw(),
                name.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        if len < 0 {
            return Err(io::Error::last_os_error());
        }
        buf.truncate(len as usize);
        Ok(PathBuf::from(OsString::from_vec(buf)))
    }

    /// Makes the link `name`, pointing at `target`.
    pub fn symlink(&self, target: &Path, name: &OsStr) -> io::Result<()> {
        let name = single(name)?;
        let target = cstring(target.as_os_str().as_bytes())?;
        // SAFETY: valid C strings and an open descriptor.
        done(unsafe { libc::symlinkat(target.as_ptr(), self.raw(), name.as_ptr()) })
    }

    /// Gives `name` itself to a user: a link is owned, not followed.
    pub fn chown(&self, name: &OsStr, uid: u32, gid: u32) -> io::Result<()> {
        let name = single(name)?;
        // SAFETY: a valid C string and an open descriptor.
        done(unsafe {
            libc::fchownat(
                self.raw(),
                name.as_ptr(),
                uid,
                gid,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        })
    }

    /// Sets the mode of `name`. A link is refused.
    pub fn chmod(&self, name: &OsStr, mode: u32) -> io::Result<()> {
        let name = single(name)?;
        #[cfg(target_os = "linux")]
        {
            // Linux has no chmod that doesn't follow, so: open the name
            // itself without following it, make sure it isn't a link, and
            // change what was opened.
            let fd = open_at(self.raw(), &name, libc::O_PATH | libc::O_NOFOLLOW, 0)?;
            let file = File::from(fd);
            if file.metadata()?.file_type().is_symlink() {
                return Err(invalid("a link has no mode of its own"));
            }
            let opened = cstring(format!("/proc/self/fd/{}", file.as_raw_fd()).as_bytes())?;
            // SAFETY: a valid C string naming a descriptor this process holds.
            done(unsafe { libc::chmod(opened.as_ptr(), mode as libc::mode_t) })
        }
        #[cfg(not(target_os = "linux"))]
        {
            // SAFETY: a valid C string and an open descriptor.
            done(unsafe {
                libc::fchmodat(
                    self.raw(),
                    name.as_ptr(),
                    mode as libc::mode_t,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            })
        }
    }

    /// Gives this folder itself to a user.
    pub fn set_owner(&self, uid: u32, gid: u32) -> io::Result<()> {
        // SAFETY: an open descriptor.
        done(unsafe { libc::fchown(self.raw(), uid, gid) })
    }

    /// Sets this folder's own mode.
    pub fn set_mode(&self, mode: u32) -> io::Result<()> {
        // SAFETY: an open descriptor.
        done(unsafe { libc::fchmod(self.raw(), mode as libc::mode_t) })
    }

    /// Which folder this is: its device and inode. Two descriptors with
    /// the same pair are the same folder, whatever path led to each.
    pub fn identity(&self) -> io::Result<(u64, u64)> {
        // SAFETY: fstat fills the zeroed struct it is given.
        let st = unsafe {
            let mut st: libc::stat = std::mem::zeroed();
            done(libc::fstat(self.raw(), &mut st))?;
            st
        };
        Ok((st.st_dev as u64, st.st_ino as u64))
    }

    /// A path to `name` that goes through this open folder itself
    /// (`/proc/self/fd/<n>/<name>`), for code that works by path. Whatever
    /// happens to the path the folder was found by, this one still leads
    /// into the folder that was opened. It is only good while this `Dir`
    /// is alive, and whoever uses it must not follow `name` if it's a link.
    pub fn path_through(&self, name: &OsStr) -> io::Result<PathBuf> {
        single(name)?;
        #[cfg(target_os = "linux")]
        let base = format!("/proc/self/fd/{}", self.raw());
        #[cfg(not(target_os = "linux"))]
        let base = format!("/dev/fd/{}", self.raw());
        Ok(PathBuf::from(base).join(name))
    }

    /// Who owns this folder.
    pub fn owner(&self) -> io::Result<(u32, u32)> {
        // SAFETY: fstat fills the zeroed struct it is given.
        let st = unsafe {
            let mut st: libc::stat = std::mem::zeroed();
            done(libc::fstat(self.raw(), &mut st))?;
            st
        };
        Ok((st.st_uid, st.st_gid))
    }

    /// The names in this folder, in no order, without `.` and `..`.
    pub fn names(&self) -> io::Result<Vec<OsString>> {
        let raw = self.fd.try_clone()?.into_raw_fd();
        // SAFETY: fdopendir takes over `raw`; closedir closes it. Each
        // entry is read before the next readdir call replaces it.
        unsafe {
            let stream = libc::fdopendir(raw);
            if stream.is_null() {
                let error = io::Error::last_os_error();
                libc::close(raw);
                return Err(error);
            }
            // The copy shares its position with every other one.
            libc::rewinddir(stream);
            let mut names = Vec::new();
            loop {
                let entry = libc::readdir(stream);
                if entry.is_null() {
                    break;
                }
                let name = CStr::from_ptr((*entry).d_name.as_ptr()).to_bytes();
                if name != b"." && name != b".." {
                    names.push(OsString::from_vec(name.to_vec()));
                }
            }
            libc::closedir(stream);
            Ok(names)
        }
    }

    /// Writes a file in one step: the bytes go to a new file beside it,
    /// which then takes its name. Whatever had the name (a link, a hard
    /// link to another file) is replaced, never written through.
    pub fn write_atomic(
        &self,
        name: &OsStr,
        bytes: &[u8],
        mode: u32,
        owner: Option<(u32, u32)>,
    ) -> io::Result<()> {
        single(name)?;
        let mut temp = OsString::from(".");
        temp.push(name);
        temp.push(".serveros-tmp");

        match self.remove_file(&temp) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let written = (|| {
            let mut file = self.create_new(&temp, 0o600)?;
            file.write_all(bytes)?;
            if let Some((uid, gid)) = owner {
                std::os::unix::fs::fchown(&file, Some(uid), Some(gid))?;
            }
            file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(mode))?;
            file.sync_all()?;
            self.rename(&temp, self, name)
        })();
        if written.is_err() {
            let _ = self.remove_file(&temp);
        }
        written
    }

    /// Finds `path` as a process whose root folder is this one would: links
    /// are followed, an absolute one from this folder, and `..` never goes
    /// above it. So a link a container plants (`/var/log/x -> /etc`) leads
    /// to the container's own `/etc`, never the machine's.
    pub fn locate(&self, path: &Path) -> io::Result<Located> {
        fn parts(path: &Path) -> impl Iterator<Item = OsString> + '_ {
            path.components().filter_map(|part| match part {
                Component::Normal(name) => Some(name.to_os_string()),
                Component::ParentDir => Some(OsString::from("..")),
                _ => None,
            })
        }

        let mut todo: VecDeque<OsString> = parts(path).collect();
        let mut stack: Vec<(Dir, OsString)> = Vec::new();
        let mut links = 0;

        while let Some(name) = todo.pop_front() {
            if name == ".." {
                stack.pop();
                continue;
            }
            let here = stack.last().map_or(self, |(dir, _)| dir);
            let last = todo.is_empty();
            match here.stat(&name) {
                Ok(stat) if stat.is_symlink() => {
                    links += 1;
                    if links > MAX_LINKS {
                        // Not `InvalidInput`: that is how the root folder itself
                        // is told apart below.
                        return Err(io::Error::from_raw_os_error(libc::ELOOP));
                    }
                    let target = here.read_link(&name)?;
                    if target.is_absolute() {
                        stack.clear();
                    }
                    for (i, part) in parts(&target).enumerate() {
                        todo.insert(i, part);
                    }
                }
                Ok(stat) if stat.is_dir() && !last => {
                    let next = here.sub(&name)?;
                    stack.push((next, name));
                }
                Ok(_) if !last => {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "a part of the path is not a folder",
                    ));
                }
                Err(e) if !last => return Err(e),
                // The last part: what it is, or that it's missing, is for
                // whoever opens it.
                Ok(_) | Err(_) => {
                    let inside = stack
                        .iter()
                        .fold(PathBuf::from("/"), |path, (_, name)| path.join(name));
                    return Ok(Located {
                        dir: here.try_clone()?,
                        name,
                        inside,
                    });
                }
            }
        }

        // The path was `/`, or ended in `..`: the folder itself.
        match stack.pop() {
            Some((_, name)) => {
                let inside = stack
                    .iter()
                    .fold(PathBuf::from("/"), |path, (_, name)| path.join(name));
                let dir = stack.last().map_or(self, |(dir, _)| dir).try_clone()?;
                Ok(Located { dir, name, inside })
            }
            None => Err(invalid("the root folder has no name in itself")),
        }
    }

    /// Opens the folder at `path` inside this root (see `locate`).
    pub fn open_dir_inside(&self, path: &Path) -> io::Result<Self> {
        match self.locate(path) {
            Ok(found) => found.dir.sub(&found.name),
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => self.try_clone(),
            Err(e) => Err(e),
        }
    }

    /// Opens the file at `path` inside this root for reading (see `locate`).
    pub fn open_file_inside(&self, path: &Path) -> io::Result<File> {
        let found = self.locate(path)?;
        found.dir.open_file(&found.name)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

    use super::*;

    fn sandbox() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        (tmp, base)
    }

    fn name(text: &str) -> &OsStr {
        OsStr::new(text)
    }

    #[test]
    fn names_are_one_file_in_the_folder_and_nothing_else() {
        let (_tmp, base) = sandbox();
        let dir = Dir::open(&base).unwrap();
        for bad in ["", ".", "..", "a/b", "/etc/passwd", "../x"] {
            assert!(dir.create_new(name(bad), 0o600).is_err(), "{bad:?}");
            assert!(dir.stat(name(bad)).is_err(), "{bad:?}");
            assert!(dir.remove_all(name(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn links_are_never_followed() {
        let (_tmp, base) = sandbox();
        std::fs::create_dir_all(base.join("mine/sub")).unwrap();
        std::fs::create_dir_all(base.join("other")).unwrap();
        std::fs::write(base.join("other/secret"), "secret").unwrap();
        symlink(base.join("other"), base.join("mine/dir-link")).unwrap();
        symlink(base.join("other/secret"), base.join("mine/file-link")).unwrap();
        let dir = Dir::open(&base.join("mine")).unwrap();

        assert!(dir.sub(name("dir-link")).is_err());
        assert!(dir.descend(Path::new("dir-link")).is_err());
        assert!(dir.descend(Path::new("../other")).is_err());
        assert!(dir
            .descend_or_create(Path::new("dir-link/new"), None)
            .is_err());
        assert!(!base.join("other/new").exists());
        assert!(dir.open_file(name("file-link")).is_err());
        assert!(dir.create_new(name("file-link"), 0o600).is_err());
        assert!(dir.chmod(name("file-link"), 0o777).is_err());
        assert_eq!(
            std::fs::metadata(base.join("other/secret")).unwrap().mode() & 0o777,
            0o644
        );
        assert!(Dir::open_strict(&base.join("mine/dir-link")).is_err());
        assert!(Dir::open_strict(&base.join("mine/sub")).is_ok());
        assert!(Dir::open_strict(Path::new("mine/sub")).is_err());

        // Writing replaces the link; removing removes the link.
        dir.write_atomic(name("file-link"), b"new", 0o640, None)
            .unwrap();
        assert_eq!(std::fs::read(base.join("other/secret")).unwrap(), b"secret");
        assert_eq!(std::fs::read(base.join("mine/file-link")).unwrap(), b"new");
        assert_eq!(
            std::fs::metadata(base.join("mine/file-link"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o640
        );
        dir.remove_all(name("dir-link")).unwrap();
        assert!(base.join("other/secret").exists());
        assert!(!dir.has(name("dir-link")));
    }

    #[test]
    fn folders_are_made_listed_and_removed_whole() {
        let (_tmp, base) = sandbox();
        let dir = Dir::open(&base).unwrap();
        let deep = dir.descend_or_create(Path::new("a/b/c"), None).unwrap();
        deep.create_new(name("file"), 0o600).unwrap();
        deep.symlink(Path::new("/etc"), name("link")).unwrap();
        assert_eq!(deep.read_link(name("link")).unwrap(), Path::new("/etc"));
        let mut names = deep.names().unwrap();
        names.sort();
        assert_eq!(names, ["file", "link"]);
        assert_eq!(deep.names().unwrap().len(), 2, "listing twice works");

        dir.remove_all(name("a")).unwrap();
        assert!(!base.join("a").exists());
        assert!(Path::new("/etc").is_dir());
        dir.remove_all(name("a")).unwrap();
    }

    #[test]
    fn a_path_inside_a_root_never_leaves_it() {
        let (_tmp, base) = sandbox();
        // The machine's own file, and a container's root beside it.
        std::fs::create_dir_all(base.join("etc")).unwrap();
        std::fs::write(base.join("etc/shadow"), "the machine's").unwrap();
        let root = base.join("root");
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::create_dir_all(root.join("var/log/nginx")).unwrap();
        std::fs::write(root.join("etc/shadow"), "the container's").unwrap();
        std::fs::write(root.join("var/log/nginx/access.log"), "a line").unwrap();
        // Links as a container would plant them: absolute, relative and up.
        symlink(base.join("etc"), root.join("var/log/abs")).unwrap();
        symlink("/etc", root.join("var/log/x")).unwrap();
        symlink("../../../../../../etc", root.join("var/log/up")).unwrap();
        symlink("nginx/access.log", root.join("var/log/current")).unwrap();
        symlink("loop-b", root.join("loop-a")).unwrap();
        symlink("loop-a", root.join("loop-b")).unwrap();
        let dir = Dir::open(&root).unwrap();
        let read = |path: &str| {
            let mut text = String::new();
            let mut file = dir.open_file_inside(Path::new(path))?;
            std::io::Read::read_to_string(&mut file, &mut text)?;
            Ok::<_, io::Error>(text)
        };

        assert_eq!(read("/var/log/x/shadow").unwrap(), "the container's");
        assert_eq!(read("/var/log/up/shadow").unwrap(), "the container's");
        assert_eq!(read("/../../etc/shadow").unwrap(), "the container's");
        assert_eq!(read("/var/log/current").unwrap(), "a line");
        // The machine's /etc isn't inside the root under that path.
        assert!(read("/var/log/abs/shadow").is_err());
        assert!(read("/loop-a").is_err());
        assert!(read("/var/log/nginx").is_err(), "a folder isn't a file");

        let found = dir.locate(Path::new("/var/log/x/shadow")).unwrap();
        assert_eq!(found.path(), Path::new("/etc/shadow"));
        let found = dir.locate(Path::new("/var/log/current")).unwrap();
        assert_eq!(found.path(), Path::new("/var/log/nginx/access.log"));
        let missing = dir.locate(Path::new("/var/log/nginx/none.log")).unwrap();
        assert!(!missing.dir.has(&missing.name));
        assert!(dir.locate(Path::new("/nowhere/at/all")).is_err());

        let logs = dir.open_dir_inside(Path::new("/var/log/x")).unwrap();
        assert_eq!(logs.names().unwrap(), ["shadow"]);
        assert!(dir.open_dir_inside(Path::new("/")).is_ok());
    }
}
