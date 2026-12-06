//! What on the machine is using CPU and memory but isn't a service: things
//! started from a login session, tmux or cron, containers Docker doesn't
//! run, and the kernel's own threads. Service samples only cover systemd's
//! system services and Docker's containers, so without this a busy machine
//! can show services that add up to a few percent.

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Instant;

use daemon_protocol::{OtherUsage, ProcessGroup};

/// How many groups are sent, busiest first.
const TOP: usize = 15;
const KERNEL: &str = "kernel";

#[derive(Default)]
pub struct ProcessSampler {
    /// Each process seen last time: when it started and the CPU ticks it had used.
    previous: HashMap<u32, (u64, u64)>,
    last: Option<(Instant, f64)>,
}

impl ProcessSampler {
    /// `None` on the first pass (there is nothing to compare with yet) and
    /// where /proc can't be read.
    pub fn sample(&mut self, proc_root: &Path, cores: f32) -> Option<OtherUsage> {
        let ticks_per_sec = sysconf(libc::_SC_CLK_TCK, 100) as f64;
        let page = sysconf(libc::_SC_PAGESIZE, 4096);
        let uptime = std::fs::read_to_string(proc_root.join("uptime"))
            .ok()
            .and_then(|t| t.split_whitespace().next()?.parse::<f64>().ok())?;
        let users = parse_passwd(&std::fs::read_to_string("/etc/passwd").unwrap_or_default());
        let host_files = std::fs::read_link(proc_root.join("1/ns/mnt")).ok();

        let at = Instant::now();
        let before = self.last.replace((at, uptime));
        let mut seen = HashMap::new();
        let mut groups: HashMap<(String, String, bool), ProcessGroup> = HashMap::new();

        for entry in std::fs::read_dir(proc_root).ok()?.filter_map(|e| e.ok()) {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|n| n.parse::<u32>().ok())
            else {
                continue;
            };
            let dir = entry.path();
            let Some(stat) = std::fs::read_to_string(dir.join("stat"))
                .ok()
                .and_then(|t| parse_stat(&t))
            else {
                continue;
            };
            seen.insert(pid, (stat.started, stat.ticks));

            let cgroup = std::fs::read_to_string(dir.join("cgroup")).unwrap_or_default();
            if in_a_service(&cgroup_path(&cgroup)) {
                continue;
            }

            let used = match (self.previous.get(&pid), before) {
                (Some((started, ticks)), _) if *started == stat.started => {
                    stat.ticks.saturating_sub(*ticks)
                }
                // Started since the last pass: all the CPU it has used is new.
                (_, Some((_, then))) if stat.started as f64 / ticks_per_sec >= then => stat.ticks,
                _ => 0,
            };
            let elapsed = before.map(|(then, _)| at.duration_since(then).as_secs_f64());
            let cpu_percent = match elapsed {
                Some(secs) if secs > 0.0 => {
                    (used as f64 / ticks_per_sec / secs * 100.0) as f32 / cores.max(1.0)
                }
                _ => 0.0,
            };

            let kernel = pid == 2 || stat.parent == 2;
            let uid = entry.metadata().map(|m| m.uid()).unwrap_or(0);
            let key = if kernel {
                (KERNEL.to_string(), "root".to_string(), true)
            } else {
                let files = std::fs::read_link(dir.join("ns/mnt")).ok();
                let user = user_name(uid, &users, sees_other_files(&host_files, &files));
                (stat.name, user, false)
            };
            let group = groups.entry(key.clone()).or_insert_with(|| ProcessGroup {
                name: key.0,
                user: key.1,
                kernel: key.2,
                cpu_percent: 0.0,
                mem_used: 0,
                processes: 0,
            });
            group.cpu_percent += cpu_percent;
            group.mem_used += stat.resident_pages * page;
            group.processes += 1;
        }

        self.previous = seen;
        before?;

        Some(summarise(groups.into_values().collect()))
    }
}

fn summarise(mut groups: Vec<ProcessGroup>) -> OtherUsage {
    let cpu_percent: f32 = groups.iter().map(|g| g.cpu_percent).sum();
    let mem_used = groups.iter().map(|g| g.mem_used).sum();
    let processes = groups.iter().map(|g| g.processes).sum();

    groups.sort_by(|a, b| {
        b.cpu_percent
            .total_cmp(&a.cpu_percent)
            .then(b.mem_used.cmp(&a.mem_used))
            .then(a.name.cmp(&b.name))
    });
    groups.truncate(TOP);
    for group in &mut groups {
        group.cpu_percent = round(group.cpu_percent);
    }

    OtherUsage {
        cpu_percent: round(cpu_percent.min(100.0)),
        mem_used,
        processes,
        top: groups,
    }
}

fn round(value: f32) -> f32 {
    (value * 100.0).round() / 100.0
}

fn sysconf(name: libc::c_int, fallback: u64) -> u64 {
    // SAFETY: sysconf only reads a system constant.
    let value = unsafe { libc::sysconf(name) };
    if value > 0 {
        value as u64
    } else {
        fallback
    }
}

#[derive(Debug, PartialEq)]
struct ProcStat {
    name: String,
    parent: u32,
    /// User and system time together, in clock ticks.
    ticks: u64,
    /// When it started, in clock ticks since boot.
    started: u64,
    resident_pages: u64,
}

/// One /proc/<pid>/stat line. The name sits in brackets and can itself hold
/// spaces and brackets, so the fields are counted from the last `)`.
fn parse_stat(text: &str) -> Option<ProcStat> {
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    let name = text.get(open + 1..close)?.to_string();
    let rest: Vec<&str> = text.get(close + 1..)?.split_whitespace().collect();
    let number = |i: usize| rest.get(i)?.parse::<u64>().ok();

    Some(ProcStat {
        name,
        parent: number(1)? as u32,
        ticks: number(11)? + number(12)?,
        started: number(19)?,
        resident_pages: rest.get(21)?.parse::<i64>().ok()?.max(0) as u64,
    })
}

/// The process's cgroup: the one line on cgroup v2, systemd's own hierarchy
/// on v1.
fn cgroup_path(text: &str) -> String {
    let path = |line: &str| line.splitn(3, ':').nth(2).map(str::to_string);

    text.lines()
        .find(|l| l.starts_with("0::"))
        .or_else(|| text.lines().find(|l| l.contains(":name=systemd:")))
        .or_else(|| text.lines().next())
        .and_then(path)
        .unwrap_or_default()
}

/// Whether the service samples already count this process: it runs in one of
/// systemd's system services, or in a Docker container.
fn in_a_service(cgroup: &str) -> bool {
    let parts: Vec<&str> = cgroup.split('/').filter(|p| !p.is_empty()).collect();

    let container = parts
        .iter()
        .any(|p| p.starts_with("docker-") && p.ends_with(".scope"))
        || parts.first() == Some(&"docker");
    let service =
        parts.first() == Some(&"system.slice") && parts.iter().any(|p| p.ends_with(".service"));

    container || service
}

/// Whether a process sees files of its own rather than the machine's, as one
/// in a container does (Kubernetes, Podman, LXC). Its user ids then belong
/// to the container's passwd file, not the machine's.
fn sees_other_files<T: PartialEq>(host: &Option<T>, own: &Option<T>) -> bool {
    matches!((host, own), (Some(host), Some(own)) if host != own)
}

/// The name the machine gives the user, or the bare id where the machine's
/// names don't apply or it has none.
fn user_name(uid: u32, users: &HashMap<u32, String>, foreign: bool) -> String {
    match users.get(&uid) {
        Some(name) if !foreign => name.clone(),
        _ => uid.to_string(),
    }
}

fn parse_passwd(text: &str) -> HashMap<u32, String> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            let uid = fields.nth(1)?.parse().ok()?;
            Some((uid, name.to_string()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_lines_parse_even_with_brackets_in_the_name() {
        let line = "4242 (tmux: server (1)) S 1 4242 4242 0 -1 4194560 100 0 0 0 30 12 0 0 20 0 1 0 5000 1000000 250 18446744073709551615 0 0 0";
        assert_eq!(
            parse_stat(line),
            Some(ProcStat {
                name: "tmux: server (1)".into(),
                parent: 1,
                ticks: 42,
                started: 5000,
                resident_pages: 250,
            })
        );
        assert_eq!(parse_stat("nonsense"), None);
    }

    #[test]
    fn only_system_services_and_docker_containers_count_as_services() {
        for counted in [
            "/system.slice/nginx.service",
            "/system.slice/system-postgresql.slice/postgresql@16-main.service",
            "/system.slice/docker-abc123.scope",
            "/docker/abc123",
            "/user.slice/user-1000.slice/user@1000.service/app.slice/docker-abc.scope",
        ] {
            assert!(in_a_service(counted), "{counted}");
        }
        for other in [
            "/",
            "/user.slice/user-1000.slice/session-12.scope",
            "/user.slice/user-1000.slice/user@1000.service/app.slice/tmux.scope",
            "/machine.slice/libpod-abc.scope",
            "/init.scope",
        ] {
            assert!(!in_a_service(other), "{other}");
        }
    }

    #[test]
    fn the_cgroup_is_read_on_v2_and_v1() {
        assert_eq!(
            cgroup_path("0::/user.slice/user-1000.slice/session-3.scope\n"),
            "/user.slice/user-1000.slice/session-3.scope"
        );
        assert_eq!(
            cgroup_path("12:cpu,cpuacct:/a\n1:name=systemd:/system.slice/cron.service\n"),
            "/system.slice/cron.service"
        );
        assert_eq!(cgroup_path(""), "");
    }

    #[test]
    fn passwd_lines_give_names() {
        let users = parse_passwd(
            "root:x:0:0:root:/root:/bin/bash\ndeploy:x:1000:1000::/home/deploy:/bin/sh\nbroken\n",
        );
        assert_eq!(users[&0], "root");
        assert_eq!(users[&1000], "deploy");
        assert_eq!(users.len(), 2);
    }

    #[test]
    fn a_container_s_users_are_shown_by_id_not_by_the_machine_s_names() {
        let users = parse_passwd(
            "root:x:0:0::/root:/bin/sh\nmessagebus:x:101:101::/nonexistent:/bin/false\n",
        );
        let host = Some("mnt:[4026531841]");

        assert!(!sees_other_files(&host, &Some("mnt:[4026531841]")));
        assert!(sees_other_files(&host, &Some("mnt:[4026532500]")));
        assert!(!sees_other_files(&host, &None));
        assert!(!sees_other_files(&None, &Some("mnt:[4026532500]")));

        assert_eq!(user_name(101, &users, false), "messagebus");
        assert_eq!(user_name(101, &users, true), "101");
        assert_eq!(user_name(472, &users, false), "472");
    }

    #[test]
    fn the_busiest_groups_come_first_and_the_totals_cover_everything() {
        let group = |name: &str, cpu: f32, mem: u64| ProcessGroup {
            name: name.into(),
            user: "deploy".into(),
            kernel: false,
            cpu_percent: cpu,
            mem_used: mem,
            processes: 1,
        };
        let mut groups: Vec<ProcessGroup> = (0..20)
            .map(|i| group(&format!("idle{i:02}"), 0.0, 10))
            .collect();
        groups.push(group("claude", 41.256, 500));
        groups.push(group("node", 12.0, 900));

        let usage = summarise(groups);

        assert_eq!(usage.cpu_percent, 53.26);
        assert_eq!(usage.mem_used, 1600);
        assert_eq!(usage.processes, 22);
        assert_eq!(usage.top.len(), TOP);
        assert_eq!(usage.top[0].name, "claude");
        assert_eq!(usage.top[0].cpu_percent, 41.26);
        assert_eq!(usage.top[1].name, "node");
        assert_eq!(usage.top[2].name, "idle00");
    }

    /// Only that it reads: where the tests run (a service, a container)
    /// decides which processes count as other.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_real_proc_is_readable() {
        let mut sampler = ProcessSampler::default();
        assert!(sampler.sample(Path::new("/proc"), 1.0).is_none());

        let usage = sampler.sample(Path::new("/proc"), 1.0).unwrap();

        assert!(usage.processes > 0, "{usage:?}");
    }

    #[test]
    fn a_fake_proc_is_sampled_between_two_passes() {
        let root = std::env::temp_dir().join(format!("serverosd-procs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let write = |pid: u32, name: &str, parent: u32, ticks: u64, cgroup: &str| {
            let dir = root.join(pid.to_string());
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("stat"),
                format!("{pid} ({name}) S {parent} 0 0 0 -1 0 0 0 0 0 {ticks} 0 0 0 20 0 1 0 100 0 10 0"),
            )
            .unwrap();
            std::fs::write(dir.join("cgroup"), format!("0::{cgroup}\n")).unwrap();
        };
        std::fs::create_dir_all(root.join("self")).unwrap();
        std::fs::write(root.join("uptime"), "1000.00 900.00\n").unwrap();
        write(
            10,
            "claude",
            1,
            100,
            "/user.slice/user-1000.slice/session-1.scope",
        );
        write(11, "nginx", 1, 100, "/system.slice/nginx.service");
        write(12, "kworker/0:1", 2, 100, "/");

        let mut sampler = ProcessSampler::default();
        assert!(sampler.sample(&root, 1.0).is_none());

        write(
            10,
            "claude",
            1,
            400,
            "/user.slice/user-1000.slice/session-1.scope",
        );
        write(11, "nginx", 1, 900, "/system.slice/nginx.service");
        let usage = sampler.sample(&root, 1.0).unwrap();

        let names: Vec<&str> = usage.top.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(names, vec!["claude", KERNEL]);
        assert!(usage.top[0].cpu_percent > 0.0);
        assert_eq!(usage.top[1].cpu_percent, 0.0);
        assert!(usage.top[1].kernel);
        assert_eq!(usage.processes, 2);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
