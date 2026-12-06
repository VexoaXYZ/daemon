//! The web servers running on this machine, found by process name, on the
//! machine itself or inside containers (Docker, Coolify, Dokploy, compose):
//! a container's processes are processes here too. Read-only: this reads
//! /proc, and files inside a container through its process's root.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};

use daemon_core::safefs::Dir;

/// The most of a config file inside a container's root that is read.
const MAX_INSIDE_READ: u64 = 4 * 1024 * 1024;

/// The servers looked for, by the name their process goes by.
pub const SERVERS: &[&str] = &["nginx", "httpd", "apache2", "caddy", "traefik"];

/// The most processes looked at, so a machine with very many can't slow
/// the daemon down.
const MAX_PROCS: usize = 20_000;
/// The most web servers reported.
const MAX_FOUND: usize = 40;

/// The environment variables kept from a server's process: only the ones
/// that say where its config is. Anything else (secrets, most of all) is
/// never read into memory past this filter.
const ENV_KEYS: &[&str] = &[
    "HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "CADDY_ADMIN",
    "APACHE_LOG_DIR",
];

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WebProcess {
    pub pid: u32,
    /// "nginx", "apache", "caddy" or "traefik".
    pub server: String,
    pub args: Vec<String>,
    /// Only `ENV_KEYS`, plus `TRAEFIK_*` for Traefik (its config can be
    /// all environment variables).
    pub env: BTreeMap<String, String>,
    /// The container it runs in, by Docker's 64-character ID.
    pub container_id: Option<String>,
    /// Where its files are as seen from here: `/` on the machine, its
    /// process's root inside a container.
    pub root: PathBuf,
    /// Its working directory, inside its root.
    pub cwd: Option<PathBuf>,
    /// The uid and gid it runs as.
    pub owner: Option<(u32, u32)>,
}

impl WebProcess {
    pub fn in_container(&self) -> bool {
        self.root != Path::new("/")
    }

    /// A path inside its root, as seen from here.
    pub fn path(&self, inside: &Path) -> PathBuf {
        rooted(&self.root, inside)
    }

    /// The value of `--name=value`, `--name value` or `-n value`.
    pub fn arg(&self, names: &[&str]) -> Option<String> {
        arg_of(&self.args, names)
    }
}

pub fn arg_of(args: &[String], names: &[&str]) -> Option<String> {
    let mut iter = args.iter().peekable();
    while let Some(arg) = iter.next() {
        for name in names {
            if let Some(value) = arg.strip_prefix(&format!("{name}=")) {
                return Some(value.to_string());
            }
            if arg.eq_ignore_ascii_case(name) {
                return iter.peek().map(|v| v.to_string());
            }
        }
    }
    None
}

/// `inside` (an absolute path in a root) as seen from here.
pub fn rooted(root: &Path, inside: &Path) -> PathBuf {
    if root == Path::new("/") {
        return inside.to_path_buf();
    }
    let relative = inside.strip_prefix("/").unwrap_or(inside);
    root.join(relative)
}

/// What a log path inside a root ends up being once its symlinks are
/// followed inside that root: official images point access logs at the
/// container's output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolved {
    /// A file, as seen from here. Inside a container's root, a path with
    /// no link left in it.
    File(PathBuf),
    Stdout,
    Stderr,
    /// Nowhere that can be read: a folder on the way is missing, or the
    /// links never end.
    Nowhere,
}

/// Whether paths are the machine's own, read as they are, or a
/// container's, where every link has to be followed inside its root.
fn is_machine(root: &Path) -> bool {
    root == Path::new("/")
}

/// The folder `path` (absolute, inside the root) is in, opened inside the
/// root with every link followed there, with that folder's real path
/// inside the root and the path's last name.
fn folder_inside(root: &Dir, path: &Path) -> Option<(Dir, PathBuf, OsString)> {
    let name = path.file_name()?.to_os_string();
    let parent = path.parent()?;
    match root.locate(parent) {
        Ok(found) => {
            let dir = found.dir.sub(&found.name).ok()?;
            Some((dir, found.inside.join(&found.name), name))
        }
        // The root folder itself.
        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {
            Some((root.try_clone().ok()?, PathBuf::from("/"), name))
        }
        Err(_) => None,
    }
}

/// Where `inside` leads. For a container's root this never leaves the
/// root: a container chooses what is in its own files, links included,
/// and `/proc/<pid>/root/var/log/x` with `x -> /etc` would otherwise be
/// the machine's `/etc` to the kernel. So the links are followed here, one
/// name at a time, each read inside the opened root, and what comes back
/// has none left in it. Whoever opens that path later must still not
/// follow links (the container can put one there afterwards); see
/// `daemon_deploy::existing::Tailer::read_inside`.
pub fn resolve_in(root: &Path, inside: &Path) -> Resolved {
    if is_machine(root) {
        return resolve_on_machine(inside);
    }
    let Ok(opened) = Dir::open(root) else {
        return Resolved::Nowhere;
    };
    let mut path = inside.to_path_buf();
    for _ in 0..8 {
        match stream_of(&path) {
            Some(1) => return Resolved::Stdout,
            Some(2) => return Resolved::Stderr,
            _ => {}
        }
        let Some((dir, folder, name)) = folder_inside(&opened, &path) else {
            return Resolved::Nowhere;
        };
        match dir.read_link(&name) {
            Ok(target) => {
                path = if target.is_absolute() {
                    target
                } else {
                    folder.join(target)
                };
            }
            Err(_) => return Resolved::File(rooted(root, &folder.join(name))),
        }
    }
    Resolved::Nowhere
}

fn resolve_on_machine(inside: &Path) -> Resolved {
    let mut path = inside.to_path_buf();
    for _ in 0..8 {
        match stream_of(&path) {
            Some(1) => return Resolved::Stdout,
            Some(2) => return Resolved::Stderr,
            _ => {}
        }
        match std::fs::read_link(&path) {
            Ok(target) => {
                path = if target.is_absolute() {
                    target
                } else {
                    path.parent().unwrap_or(Path::new("/")).join(target)
                };
            }
            Err(_) => return Resolved::File(path),
        }
    }
    Resolved::File(path)
}

/// 1 or 2 for the paths that mean a process's own output.
fn stream_of(path: &Path) -> Option<u8> {
    match path.to_str()? {
        "/dev/stdout" | "/proc/self/fd/1" | "/dev/fd/1" | "/proc/1/fd/1" => Some(1),
        "/dev/stderr" | "/proc/self/fd/2" | "/dev/fd/2" | "/proc/1/fd/2" => Some(2),
        _ => None,
    }
}

/// What `inside` is in a container's root, links followed inside it:
/// whether it's a file or a folder.
fn kind_inside(root: &Dir, inside: &Path) -> Option<daemon_core::safefs::Stat> {
    let found = root.locate(inside).ok()?;
    found.dir.stat(&found.name).ok()
}

/// Reads a file inside a root, following its symlinks inside that root.
/// In a container's root the file is opened through the root itself, one
/// name at a time, so nothing the container does to the path meanwhile
/// makes this read a file of the machine's.
pub fn read_in(root: &Path, inside: &Path) -> Option<String> {
    if is_machine(root) {
        return match resolve_on_machine(inside) {
            Resolved::File(path) => std::fs::read_to_string(path).ok(),
            _ => None,
        };
    }
    if stream_of(inside).is_some() {
        return None;
    }
    let file = Dir::open(root).ok()?.open_file_inside(inside).ok()?;
    let mut text = String::new();
    file.take(MAX_INSIDE_READ).read_to_string(&mut text).ok()?;
    Some(text)
}

/// Whether `inside` is a folder in the root.
pub fn is_dir_in(root: &Path, inside: &Path) -> bool {
    if is_machine(root) {
        return matches!(resolve_on_machine(inside), Resolved::File(ref d) if d.is_dir());
    }
    Dir::open(root)
        .ok()
        .and_then(|root| kind_inside(&root, inside))
        .is_some_and(|stat| stat.is_dir())
}

/// The files inside a root an include pattern names (`*` in the last part
/// only, as nginx, Apache and Caddy configs use it), in name order, as
/// paths inside the root.
pub fn glob_in(root: &Path, pattern: &Path, budget: &mut usize) -> Vec<PathBuf> {
    let Some(name) = pattern.file_name().and_then(|n| n.to_str()) else {
        return Vec::new();
    };
    let parent = pattern.parent().unwrap_or(Path::new("/"));
    // A container's root is opened once, and everything is looked up
    // inside it.
    let opened = if is_machine(root) {
        None
    } else {
        match Dir::open(root) {
            Ok(dir) => Some(dir),
            Err(_) => return Vec::new(),
        }
    };
    let is_file = |inside: &Path| match &opened {
        None => matches!(resolve_on_machine(inside), Resolved::File(ref f) if f.is_file()),
        Some(root) => kind_inside(root, inside).is_some_and(|stat| stat.is_file()),
    };
    if !name.contains('*') {
        if *budget > 0 && is_file(pattern) {
            *budget -= 1;
            return vec![pattern.to_path_buf()];
        }
        return Vec::new();
    }
    let (head, tail) = name.split_once('*').unwrap_or((name, ""));
    let listed: Vec<OsString> = match &opened {
        None => {
            let Resolved::File(dir) = resolve_on_machine(parent) else {
                return Vec::new();
            };
            let Ok(entries) = std::fs::read_dir(dir) else {
                return Vec::new();
            };
            entries.flatten().map(|e| e.file_name()).collect()
        }
        Some(root) => {
            let Ok(names) = root.open_dir_inside(parent).and_then(|dir| dir.names()) else {
                return Vec::new();
            };
            names
        }
    };
    let mut names: Vec<String> = listed
        .into_iter()
        .filter_map(|f| f.into_string().ok())
        .filter(|f| f.starts_with(head) && f.ends_with(tail) && f.len() >= head.len() + tail.len())
        .collect();
    names.sort();
    let mut found = Vec::new();
    for file in names {
        if *budget == 0 {
            break;
        }
        let inside = parent.join(&file);
        if is_file(&inside) {
            *budget -= 1;
            found.push(inside);
        }
    }
    found
}

/// Every web server process on the machine, one per server and container:
/// the first of its name whose parent isn't one too (nginx's master, not
/// its workers).
pub fn discover() -> Vec<WebProcess> {
    discover_in(Path::new("/proc"))
}

pub fn discover_in(proc_dir: &Path) -> Vec<WebProcess> {
    let Ok(entries) = std::fs::read_dir(proc_dir) else {
        return Vec::new();
    };
    let own_ns = std::fs::read_link(proc_dir.join("self/ns/mnt")).ok();
    let mut found: Vec<WebProcess> = Vec::new();
    let mut seen: Vec<(String, Option<String>, Option<PathBuf>)> = Vec::new();
    let mut pids: Vec<u32> = entries
        .flatten()
        .take(MAX_PROCS)
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect();
    pids.sort_unstable();
    for pid in pids {
        if found.len() >= MAX_FOUND {
            break;
        }
        let dir = proc_dir.join(pid.to_string());
        let Ok(comm) = std::fs::read_to_string(dir.join("comm")) else {
            continue;
        };
        let Some(server) = server_of(comm.trim()) else {
            continue;
        };
        let parent = parent_of(&dir);
        if let Some(parent) = parent {
            let parent_comm =
                std::fs::read_to_string(proc_dir.join(parent.to_string()).join("comm"))
                    .unwrap_or_default();
            if server_of(parent_comm.trim()) == Some(server) {
                continue;
            }
        }
        let args = read_args(&dir.join("cmdline"));
        let ns = std::fs::read_link(dir.join("ns/mnt")).ok();
        // In a container means in another mount namespace than the
        // daemon's; the cgroup says which container, and stands in when
        // the namespaces can't be read.
        let cgroup = container_of(&std::fs::read_to_string(dir.join("cgroup")).unwrap_or_default());
        let in_container = match (&own_ns, &ns) {
            (Some(own), Some(theirs)) => own != theirs,
            _ => cgroup.is_some(),
        };
        let container_id = if in_container { cgroup } else { None };
        let key = (server.to_string(), container_id.clone(), ns.clone());
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        let root = if in_container {
            dir.join("root")
        } else {
            PathBuf::from("/")
        };
        let cwd = std::fs::read_link(dir.join("cwd")).ok();
        let owner = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&dir).ok().map(|m| (m.uid(), m.gid()))
        };
        found.push(WebProcess {
            pid,
            server: server.to_string(),
            args,
            env: read_env(&dir.join("environ"), server == "traefik"),
            container_id,
            root,
            cwd,
            owner,
        });
    }
    found
}

fn server_of(comm: &str) -> Option<&'static str> {
    match comm {
        "nginx" => Some("nginx"),
        "httpd" | "apache2" => Some("apache"),
        "caddy" => Some("caddy"),
        "traefik" => Some("traefik"),
        _ => None,
    }
}

fn parent_of(dir: &Path) -> Option<u32> {
    let stat = std::fs::read_to_string(dir.join("stat")).ok()?;
    // pid (comm) state ppid ...: comm can hold spaces and brackets.
    let after = &stat[stat.rfind(')')? + 1..];
    after.split_whitespace().nth(1)?.parse().ok()
}

fn read_args(path: &Path) -> Vec<String> {
    let Ok(bytes) = std::fs::read(path) else {
        return Vec::new();
    };
    bytes
        .split(|b| *b == 0)
        .filter(|a| !a.is_empty())
        .take(200)
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect()
}

fn read_env(path: &Path, traefik: bool) -> BTreeMap<String, String> {
    let Ok(bytes) = std::fs::read(path) else {
        return BTreeMap::new();
    };
    bytes
        .split(|b| *b == 0)
        .filter_map(|pair| {
            let pair = std::str::from_utf8(pair).ok()?;
            let (key, value) = pair.split_once('=')?;
            let wanted = ENV_KEYS.contains(&key)
                || (traefik
                    && key.starts_with("TRAEFIK_")
                    && (key.contains("ACCESSLOG")
                        || key.starts_with("TRAEFIK_API")
                        || key.starts_with("TRAEFIK_ENTRYPOINTS_TRAEFIK")
                        || key.starts_with("TRAEFIK_PROVIDERS_FILE")));
            wanted.then(|| (key.to_string(), value.to_string()))
        })
        .collect()
}

/// The Docker container ID in a process's cgroup paths: `docker-<id>.scope`
/// (systemd) or `/docker/<id>` (cgroupfs).
pub fn container_of(cgroup: &str) -> Option<String> {
    for line in cgroup.lines() {
        let path = line.rsplit(':').next().unwrap_or(line);
        for part in path.split('/').rev() {
            let id = part
                .strip_prefix("docker-")
                .and_then(|p| p.strip_suffix(".scope"))
                .unwrap_or(part);
            if id.len() == 64 && id.chars().all(|c| c.is_ascii_hexdigit()) {
                return Some(id.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_ids_come_from_either_cgroup_layout() {
        let id = "a".repeat(64);
        assert_eq!(
            container_of(&format!("0::/system.slice/docker-{id}.scope\n")),
            Some(id.clone())
        );
        assert_eq!(
            container_of(&format!("12:memory:/docker/{id}\n")),
            Some(id.clone())
        );
        assert_eq!(container_of("0::/system.slice/nginx.service\n"), None);
    }

    #[test]
    fn args_are_read_either_way() {
        let args: Vec<String> = [
            "caddy",
            "run",
            "--config",
            "/etc/caddy/Caddyfile",
            "--adapter=caddyfile",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(
            arg_of(&args, &["--config"]).as_deref(),
            Some("/etc/caddy/Caddyfile")
        );
        assert_eq!(arg_of(&args, &["--adapter"]).as_deref(), Some("caddyfile"));
        assert_eq!(arg_of(&args, &["--resume"]), None);
    }

    #[test]
    fn links_to_the_containers_output_are_its_output() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("var/log/nginx")).unwrap();
        std::fs::create_dir_all(root.join("etc/nginx/sites-available")).unwrap();
        std::fs::create_dir_all(root.join("etc/nginx/sites-enabled")).unwrap();
        std::os::unix::fs::symlink("/dev/stdout", root.join("var/log/nginx/access.log")).unwrap();
        std::os::unix::fs::symlink("/dev/stderr", root.join("var/log/nginx/error.log")).unwrap();
        std::fs::write(root.join("etc/nginx/sites-available/shop"), "server {}\n").unwrap();
        // An absolute link, as Debian's sites-enabled has them: followed
        // inside the root, not on the machine.
        std::os::unix::fs::symlink(
            "/etc/nginx/sites-available/shop",
            root.join("etc/nginx/sites-enabled/shop"),
        )
        .unwrap();

        assert_eq!(
            resolve_in(root, Path::new("/var/log/nginx/access.log")),
            Resolved::Stdout
        );
        assert_eq!(
            resolve_in(root, Path::new("/var/log/nginx/error.log")),
            Resolved::Stderr
        );
        assert_eq!(
            read_in(root, Path::new("/etc/nginx/sites-enabled/shop")).as_deref(),
            Some("server {}\n")
        );
        let mut budget = 10;
        assert_eq!(
            glob_in(root, Path::new("/etc/nginx/sites-enabled/*"), &mut budget),
            vec![PathBuf::from("/etc/nginx/sites-enabled/shop")]
        );
        assert_eq!(budget, 9);
    }

    #[test]
    fn a_link_in_a_container_s_files_never_leads_out_of_its_root() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let tmp = tmp.path().canonicalize().unwrap();
        // The machine's own file, outside the container's root.
        let machine = tmp.join("machine-etc");
        std::fs::create_dir_all(&machine).unwrap();
        std::fs::write(machine.join("shadow"), "root:machine-hash:1::::::\n").unwrap();
        // The container's files.
        let root = tmp.join("root");
        std::fs::create_dir_all(root.join("var/log/nginx")).unwrap();
        std::fs::create_dir_all(root.join("srv/logs")).unwrap();
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::write(root.join("etc/shadow"), "root:container-hash:1::::::\n").unwrap();
        std::fs::write(root.join("srv/logs/access.log"), "a line\n").unwrap();

        // A folder on the way that is a link to somewhere on the machine:
        // it is looked for inside the root, where it isn't.
        symlink(&machine, root.join("var/log/x")).unwrap();
        let through = Path::new("/var/log/x/shadow");
        assert_eq!(resolve_in(&root, through), Resolved::Nowhere);
        assert_eq!(read_in(&root, through), None);
        assert!(glob_in(&root, Path::new("/var/log/x/*"), &mut 10).is_empty());
        assert!(!is_dir_in(&root, Path::new("/var/log/x")));

        // `/etc` in a container is the container's own, and so is `..`.
        symlink("/etc", root.join("var/log/y")).unwrap();
        symlink("../../../../../../etc", root.join("var/log/z")).unwrap();
        for inside in ["/var/log/y/shadow", "/var/log/z/shadow"] {
            assert_eq!(
                resolve_in(&root, Path::new(inside)),
                Resolved::File(root.join("etc/shadow")),
                "{inside}"
            );
            assert_eq!(
                read_in(&root, Path::new(inside)).as_deref(),
                Some("root:container-hash:1::::::\n")
            );
        }

        // The file itself a link out: nowhere. A link that stays inside is
        // followed, and what comes back has no link left in it.
        symlink(machine.join("shadow"), root.join("var/log/nginx/out.log")).unwrap();
        assert_eq!(read_in(&root, Path::new("/var/log/nginx/out.log")), None);
        symlink("/srv/logs", root.join("var/log/app")).unwrap();
        assert_eq!(
            resolve_in(&root, Path::new("/var/log/app/access.log")),
            Resolved::File(root.join("srv/logs/access.log"))
        );
        assert_eq!(
            glob_in(&root, Path::new("/var/log/app/*.log"), &mut 10),
            [PathBuf::from("/var/log/app/access.log")]
        );
        assert!(is_dir_in(&root, Path::new("/var/log/app")));

        // Links that never end lead nowhere.
        symlink("loop", root.join("var/log/loop")).unwrap();
        assert_eq!(
            resolve_in(&root, Path::new("/var/log/loop/access.log")),
            Resolved::Nowhere
        );
    }

    #[test]
    fn finds_masters_not_workers() {
        let dir = tempfile::tempdir().unwrap();
        let proc_dir = dir.path();
        let make = |pid: u32, comm: &str, ppid: u32, cmd: &[&str]| {
            let d = proc_dir.join(pid.to_string());
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("comm"), format!("{comm}\n")).unwrap();
            std::fs::write(d.join("stat"), format!("{pid} ({comm}) S {ppid} 1 1")).unwrap();
            std::fs::write(d.join("cmdline"), cmd.join("\0")).unwrap();
            std::fs::write(d.join("environ"), "HOME=/var/lib/caddy\0SECRET=x\0").unwrap();
            std::fs::write(d.join("cgroup"), "0::/system.slice/x.service\n").unwrap();
        };
        make(10, "nginx", 1, &["nginx: master process /usr/sbin/nginx"]);
        make(11, "nginx", 10, &["nginx: worker process"]);
        make(
            20,
            "caddy",
            1,
            &["/usr/bin/caddy", "run", "--config", "/etc/caddy/Caddyfile"],
        );
        make(30, "bash", 1, &["bash"]);
        let found = discover_in(proc_dir);
        let names: Vec<(&str, u32)> = found.iter().map(|p| (p.server.as_str(), p.pid)).collect();
        assert_eq!(names, vec![("nginx", 10), ("caddy", 20)]);
        assert_eq!(
            found[1].env.get("HOME").map(String::as_str),
            Some("/var/lib/caddy")
        );
        assert!(!found[1].env.contains_key("SECRET"));
        assert!(!found[1].in_container());
    }
}
