//! Before updates: which services installing each waiting package may
//! restart, so the panel can say so before anyone presses install.
//!
//! It starts from the services, not the packages: the services systemd has
//! loaded are few, a package's file list can be thousands of lines. For each
//! service it asks the package manager who owns its unit file and the program
//! its main process runs. A package that owns the unit file restarts it on
//! upgrade by packaging convention (Debian's dh_installsystemd, the RHEL
//! family's %systemd_postun_with_restart); one that only owns the program
//! may, depending on its install scripts. Neither is certain, which is why
//! each entry says how it was found.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::time::Duration;

use daemon_jobs::capture_child;
use serde::Serialize;
use tokio::sync::watch;

use super::packages::PackageUpdate;

/// Units looked at, at most. A normal machine loads a hundred or two.
const MAX_UNITS: usize = 1000;

/// Services per package, at most, so one odd package can't fill the report.
const MAX_PER_PACKAGE: usize = 20;

/// The daemon and gateway restart with their own updates.
const OURS: &[&str] = &["serverosd.service", "serveros-gateway.service"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpcomingRestart {
    pub unit: String,
    /// Active now (running, or a oneshot that has run and stays up).
    pub running: bool,
    /// "unit": the package owns the service's unit file, so its upgrade
    /// restarts it by convention. "program": the package owns the program
    /// the service runs, and may restart it.
    pub via: &'static str,
}

/// One loaded service, from `systemctl show`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Service {
    unit: String,
    running: bool,
    fragment: Option<String>,
    main_pid: u32,
}

/// Fills `services` on each package: what installing it may restart. Leaves
/// every package's `services` as None when the machine can't be asked
/// (no systemd, no dpkg or rpm), so the panel knows it doesn't know.
pub async fn annotate(
    manager: &str,
    packages: &mut [PackageUpdate],
    cancel: &mut watch::Receiver<bool>,
) {
    if packages.is_empty() || !Path::new("/run/systemd/system").exists() {
        return;
    }
    let Some(services) = services(cancel).await else {
        return;
    };

    let mut paths: BTreeSet<String> = BTreeSet::new();
    let mut exes: HashMap<String, String> = HashMap::new();
    for service in &services {
        if let Some(fragment) = &service.fragment {
            paths.extend(aliases(fragment));
        }
        if service.running && service.main_pid > 1 {
            let exe = std::fs::read_link(format!("/proc/{}/exe", service.main_pid))
                .ok()
                .and_then(|p| p.to_str().map(str::to_string))
                // A program an update already replaced reads "(deleted)":
                // the stale-service scan covers that case after the install.
                .filter(|p| !p.ends_with(" (deleted)"));
            if let Some(exe) = exe {
                paths.extend(aliases(&exe));
                exes.insert(service.unit.clone(), exe);
            }
        }
    }
    let Some(owners) = owners(manager, &paths, cancel).await else {
        return;
    };

    let waiting: BTreeSet<&str> = packages.iter().map(|p| p.name.as_str()).collect();
    let found = match_services(&services, &exes, &owners, &waiting);
    for package in packages.iter_mut() {
        package.services = Some(found.get(&package.name).cloned().unwrap_or_default());
    }
}

/// Every loaded service with its state, unit file and main process.
async fn services(cancel: &mut watch::Receiver<bool>) -> Option<Vec<Service>> {
    let listed = capture_child(
        "systemctl",
        &[
            "list-units",
            "--type=service",
            "--all",
            "--no-legend",
            "--plain",
            "--full",
        ],
        &[],
        Duration::from_secs(30),
        cancel,
        MAX_UNITS,
    )
    .await;
    if listed.code() != Some(0) {
        return None;
    }
    let units = parse_list_units(listed.stdout());
    if units.is_empty() {
        return Some(Vec::new());
    }

    let mut out = Vec::new();
    for chunk in units.chunks(100) {
        let mut args = vec![
            "show",
            "--property=Id,ActiveState,FragmentPath,MainPID",
            "--",
        ];
        args.extend(chunk.iter().map(String::as_str));
        let shown = capture_child(
            "systemctl",
            &args,
            &[],
            Duration::from_secs(30),
            cancel,
            chunk.len() * 6,
        )
        .await;
        if shown.code() != Some(0) {
            return None;
        }
        out.extend(parse_show(shown.stdout()));
    }
    Some(out)
}

/// Who owns each path: path -> package names.
async fn owners(
    manager: &str,
    paths: &BTreeSet<String>,
    cancel: &mut watch::Receiver<bool>,
) -> Option<HashMap<String, BTreeSet<String>>> {
    if paths.is_empty() {
        return Some(HashMap::new());
    }
    if manager == "apt" {
        let mut owners = HashMap::new();
        let list: Vec<&str> = paths.iter().map(String::as_str).collect();
        for chunk in list.chunks(200) {
            let mut args = vec!["-S", "--"];
            args.extend(chunk);
            // dpkg-query exits 1 when any path isn't a package's; the rest
            // still get their line.
            let found = capture_child(
                "dpkg-query",
                &args,
                &[],
                Duration::from_secs(60),
                cancel,
                chunk.len() * 4,
            )
            .await;
            if !matches!(found.code(), Some(0 | 1)) {
                return None;
            }
            for (path, names) in parse_dpkg_search(found.stdout()) {
                owners
                    .entry(path)
                    .or_insert_with(BTreeSet::new)
                    .extend(names);
            }
        }
        return Some(owners);
    }

    // rpm -qf prints one line per owner and nothing that says which path it
    // was for, so one path at a time. There are only a few dozen.
    let mut owners = HashMap::new();
    for path in paths {
        let found = capture_child(
            "rpm",
            &["-qf", "--qf", "%{NAME}\\n", "--", path],
            &[],
            Duration::from_secs(30),
            cancel,
            10,
        )
        .await;
        if found.code() != Some(0) {
            continue;
        }
        let names: BTreeSet<String> = found
            .stdout()
            .iter()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty() && !l.contains(' '))
            .collect();
        if !names.is_empty() {
            owners.insert(path.clone(), names);
        }
    }
    Some(owners)
}

/// A path as the package database may have it: merged-/usr machines run
/// /usr/lib/systemd/system/x.service that dpkg recorded as
/// /lib/systemd/system/x.service, and the other way round.
fn aliases(path: &str) -> Vec<String> {
    let mut out = vec![path.to_string()];
    for (merged, legacy) in [
        ("/usr/lib/", "/lib/"),
        ("/usr/bin/", "/bin/"),
        ("/usr/sbin/", "/sbin/"),
    ] {
        if let Some(rest) = path.strip_prefix(merged) {
            out.push(format!("{legacy}{rest}"));
        } else if let Some(rest) = path.strip_prefix(legacy) {
            out.push(format!("{merged}{rest}"));
        }
    }
    out
}

/// package name -> the services installing it may restart.
fn match_services(
    services: &[Service],
    exes: &HashMap<String, String>,
    owners: &HashMap<String, BTreeSet<String>>,
    waiting: &BTreeSet<&str>,
) -> HashMap<String, Vec<UpcomingRestart>> {
    let owned_by = |path: &str| -> BTreeSet<String> {
        aliases(path)
            .iter()
            .filter_map(|p| owners.get(p))
            .flatten()
            .filter(|name| waiting.contains(name.as_str()))
            .cloned()
            .collect()
    };

    let mut found: BTreeMap<String, BTreeMap<String, UpcomingRestart>> = BTreeMap::new();
    for service in services {
        if OURS.contains(&service.unit.as_str()) {
            continue;
        }
        let by_unit = service
            .fragment
            .as_deref()
            .map(owned_by)
            .unwrap_or_default();
        let by_program = exes
            .get(&service.unit)
            .map(|exe| owned_by(exe))
            .unwrap_or_default();

        for (names, via) in [(by_unit, "unit"), (by_program, "program")] {
            for name in names {
                let entry = found.entry(name).or_default();
                // Found both ways: the unit file is the stronger answer.
                entry
                    .entry(service.unit.clone())
                    .or_insert_with(|| UpcomingRestart {
                        unit: service.unit.clone(),
                        running: service.running,
                        via,
                    });
            }
        }
    }

    found
        .into_iter()
        .map(|(name, units)| {
            let mut list: Vec<UpcomingRestart> = units.into_values().collect();
            // Running ones first: they're what an install interrupts.
            list.sort_by(|a, b| b.running.cmp(&a.running).then(a.unit.cmp(&b.unit)));
            list.truncate(MAX_PER_PACKAGE);
            (name, list)
        })
        .collect()
}

/// `systemctl list-units --plain --no-legend`: "unit load active sub description".
/// Units systemd couldn't find a file for aren't installed by anything.
fn parse_list_units(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let unit = words.next()?.trim_start_matches('●');
            let load = words.next()?;
            (load == "loaded" && unit.ends_with(".service") && !unit.starts_with('-'))
                .then(|| unit.to_string())
        })
        .collect()
}

/// `systemctl show` for several units: blocks of Key=Value split by a blank line.
fn parse_show(lines: &[String]) -> Vec<Service> {
    let mut out = Vec::new();
    let mut current = Service::default();
    let mut flush = |current: &mut Service| {
        if !current.unit.is_empty() {
            out.push(std::mem::take(current));
        } else {
            *current = Service::default();
        }
    };
    for line in lines {
        if line.trim().is_empty() {
            flush(&mut current);
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key {
            "Id" => current.unit = value.to_string(),
            "ActiveState" => current.running = value == "active" || value == "reloading",
            "FragmentPath" => current.fragment = (!value.is_empty()).then(|| value.to_string()),
            "MainPID" => current.main_pid = value.parse().unwrap_or(0),
            _ => {}
        }
    }
    flush(&mut current);
    out
}

/// `dpkg-query -S`: "pkg1, pkg2:amd64: /path". Diversions and paths no
/// package owns are left out.
fn parse_dpkg_search(lines: &[String]) -> Vec<(String, Vec<String>)> {
    lines
        .iter()
        .filter_map(|line| {
            if line.starts_with("diversion ") {
                return None;
            }
            let (packages, path) = line.split_once(": ")?;
            let path = path.trim();
            if !path.starts_with('/') {
                return None;
            }
            let names = packages
                .split(", ")
                .map(|p| p.split(':').next().unwrap_or(p).trim().to_string())
                .filter(|p| !p.is_empty())
                .collect::<Vec<_>>();
            (!names.is_empty()).then(|| (path.to_string(), names))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(text: &str) -> Vec<String> {
        text.lines().map(str::to_string).collect()
    }

    #[test]
    fn list_units_keeps_loaded_services_only() {
        let units = parse_list_units(&lines(
            "nginx.service loaded active running A high performance web server\n\
             ● ghost.service not-found inactive dead ghost.service\n\
             postgresql@16-main.service loaded active running PostgreSQL Cluster 16-main\n\
             cron.service loaded inactive dead Regular background program\n\
             -evil.service loaded active running no\n",
        ));
        assert_eq!(
            units,
            vec![
                "nginx.service",
                "postgresql@16-main.service",
                "cron.service"
            ]
        );
    }

    #[test]
    fn show_reads_one_block_per_unit() {
        let services = parse_show(&lines(
            "Id=postgresql.service\nActiveState=active\nFragmentPath=/usr/lib/systemd/system/postgresql.service\nMainPID=0\n\n\
             Id=postgresql@16-main.service\nActiveState=active\nFragmentPath=/usr/lib/systemd/system/postgresql@.service\nMainPID=812\n\n\
             Id=cron.service\nActiveState=inactive\nFragmentPath=\nMainPID=0\n",
        ));
        assert_eq!(services.len(), 3);
        assert_eq!(services[1].unit, "postgresql@16-main.service");
        assert!(services[1].running);
        assert_eq!(services[1].main_pid, 812);
        assert_eq!(services[2].fragment, None);
        assert!(!services[2].running);
    }

    #[test]
    fn dpkg_search_splits_owners_and_drops_diversions() {
        let found = parse_dpkg_search(&lines(
            "postgresql-common: /lib/systemd/system/postgresql.service\n\
             libc6:amd64, libc6:i386: /usr/share/doc/libc6\n\
             diversion by dash from: /bin/sh\n\
             dpkg-query: no path found matching pattern /usr/bin/thing\n",
        ));
        assert_eq!(
            found,
            vec![
                (
                    "/lib/systemd/system/postgresql.service".to_string(),
                    vec!["postgresql-common".to_string()]
                ),
                (
                    "/usr/share/doc/libc6".to_string(),
                    vec!["libc6".to_string(), "libc6".to_string()]
                ),
            ]
        );
    }

    #[test]
    fn merged_usr_paths_match_either_way() {
        assert_eq!(
            aliases("/usr/lib/systemd/system/nginx.service"),
            vec![
                "/usr/lib/systemd/system/nginx.service",
                "/lib/systemd/system/nginx.service"
            ]
        );
        assert_eq!(aliases("/sbin/sshd"), vec!["/sbin/sshd", "/usr/sbin/sshd"]);
        assert_eq!(aliases("/opt/app/run"), vec!["/opt/app/run"]);
    }

    #[test]
    fn packages_map_to_the_services_they_own_or_run() {
        let services = vec![
            Service {
                unit: "postgresql.service".into(),
                running: true,
                fragment: Some("/usr/lib/systemd/system/postgresql.service".into()),
                main_pid: 0,
            },
            Service {
                unit: "postgresql@16-main.service".into(),
                running: true,
                fragment: Some("/usr/lib/systemd/system/postgresql@.service".into()),
                main_pid: 812,
            },
            Service {
                unit: "nginx.service".into(),
                running: false,
                fragment: Some("/usr/lib/systemd/system/nginx.service".into()),
                main_pid: 0,
            },
            Service {
                unit: "serverosd.service".into(),
                running: true,
                fragment: Some("/etc/systemd/system/serverosd.service".into()),
                main_pid: 40,
            },
        ];
        let exes = HashMap::from([(
            "postgresql@16-main.service".to_string(),
            "/usr/lib/postgresql/16/bin/postgres".to_string(),
        )]);
        let owners = HashMap::from([
            (
                "/lib/systemd/system/postgresql.service".to_string(),
                BTreeSet::from(["postgresql-common".to_string()]),
            ),
            (
                "/lib/systemd/system/postgresql@.service".to_string(),
                BTreeSet::from(["postgresql-common".to_string()]),
            ),
            (
                "/usr/lib/postgresql/16/bin/postgres".to_string(),
                BTreeSet::from(["postgresql-16".to_string()]),
            ),
            (
                "/lib/systemd/system/nginx.service".to_string(),
                BTreeSet::from(["nginx-common".to_string()]),
            ),
            (
                "/etc/systemd/system/serverosd.service".to_string(),
                BTreeSet::from(["openssl".to_string()]),
            ),
        ]);
        let waiting = BTreeSet::from([
            "postgresql-16",
            "postgresql-common",
            "nginx-common",
            "openssl",
            "curl",
        ]);

        let found = match_services(&services, &exes, &owners, &waiting);
        assert_eq!(
            found["postgresql-16"],
            vec![UpcomingRestart {
                unit: "postgresql@16-main.service".into(),
                running: true,
                via: "program"
            }]
        );
        assert_eq!(
            found["postgresql-common"]
                .iter()
                .map(|r| (r.unit.as_str(), r.via))
                .collect::<Vec<_>>(),
            vec![
                ("postgresql.service", "unit"),
                ("postgresql@16-main.service", "unit")
            ]
        );
        assert_eq!(
            found["nginx-common"],
            vec![UpcomingRestart {
                unit: "nginx.service".into(),
                running: false,
                via: "unit"
            }]
        );
        // Our own service is never reported; nothing owns curl's.
        assert!(!found.contains_key("openssl"));
        assert!(!found.contains_key("curl"));
    }
}
