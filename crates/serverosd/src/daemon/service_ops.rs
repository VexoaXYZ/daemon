use std::collections::BTreeMap;
use std::time::Duration;

use daemon_deploy::container::APP_LABEL;
use daemon_jobs::{Failure, JobContext};
use daemon_protocol::{AdoptedCapability, DeploySpec, ServiceOrigin};
use daemon_services::{ManagedService, Registry, RunBy};
use serde_json::{json, Value};
use tokio::process::Command;

use super::app::App;

pub fn container_of(service: &ManagedService) -> Option<&str> {
    match &service.run_by {
        RunBy::Docker { container } | RunBy::Compose { container, .. } => Some(container),
        _ => None,
    }
}

pub use daemon_services::exec::exec;

pub async fn container_exists(key: &str) -> bool {
    let Some(id) = key.strip_prefix("docker:") else {
        return true;
    };

    match tokio::process::Command::new("docker")
        .args(["container", "inspect", "--format", "{{.Id}}", id])
        .kill_on_drop(true)
        .output()
        .await
    {
        Ok(out) => {
            out.status.success()
                || !String::from_utf8_lossy(&out.stderr).contains("No such container")
        }
        Err(_) => true,
    }
}

pub async fn remove(
    app: &App,
    ctx: &JobContext,
    service: &ManagedService,
    delete_data: bool,
) -> Result<Value, Failure> {
    let registry = Registry::new(&app.state);
    let progress = &ctx.progress;

    match &service.run_by {
        RunBy::Compose { project, .. } => {
            let label = format!("label=com.docker.compose.project={project}");
            let containers = docker_lines(&["ps", "-aq", "--filter", &label]).await;
            if !containers.is_empty() {
                let mut args = vec!["rm", "-f"];
                args.extend(containers.iter().map(String::as_str));
                docker(&args).await?;
            }
            progress
                .line(format!(
                    "removed {} container(s) of {project}",
                    containers.len()
                ))
                .await;

            let _ = docker(&["network", "rm", &format!("{project}_default")]).await;

            let mut volumes = Vec::new();
            if delete_data {
                volumes = docker_lines(&["volume", "ls", "-q", "--filter", &label]).await;
                if !volumes.is_empty() {
                    let mut args = vec!["volume", "rm", "-f"];
                    args.extend(volumes.iter().map(String::as_str));
                    docker(&args).await?;
                }
                progress
                    .line(format!("deleted {} volume(s)", volumes.len()))
                    .await;
            }

            for managed in registry.all().unwrap_or_default() {
                if matches!(&managed.run_by, RunBy::Compose { project: p, .. } if p == project) {
                    let _ = registry.remove(&managed.key);
                }
            }

            Ok(json!({ "removed": containers.len(), "volumes_deleted": volumes.len() }))
        }
        RunBy::Docker { container } => {
            // A release of an app ServerOS deployed keeps its data in the
            // app's named volumes, which `rm -v` leaves: find them first.
            let app_volumes = if delete_data {
                let format = format!("{{{{index .Config.Labels \"{APP_LABEL}\"}}}}");
                match docker(&["inspect", "--format", &format, container]).await {
                    Ok(app) if !app.trim().is_empty() => {
                        let label = format!("label={APP_LABEL}={}", app.trim());
                        docker_lines(&["volume", "ls", "-q", "--filter", &label]).await
                    }
                    _ => Vec::new(),
                }
            } else {
                Vec::new()
            };

            // A scaled app's copies go with its release's container.
            let copies = release_copies(app, container).await;

            let mut args = vec!["rm", "-f"];
            if delete_data {
                args.push("-v");
            }
            args.push(container);
            docker(&args).await?;
            let _ = registry.remove(&service.key);
            progress.line(format!("removed {container}")).await;
            if let Some((app_name, commit, copies)) = copies {
                for copy in &copies {
                    let _ = docker(&["rm", "-f", copy]).await;
                    progress.line(format!("removed {copy}, a copy of it")).await;
                }
                let _ = daemon_deploy::releases::ReleaseLedger::new(&app.state).set_copies(
                    &app_name,
                    &commit,
                    Vec::new(),
                );
            }

            let mut deleted = usize::from(delete_data);
            for volume in &app_volumes {
                match docker(&["volume", "rm", volume]).await {
                    Ok(_) => {
                        deleted += 1;
                        progress.line(format!("deleted volume {volume}")).await;
                    }
                    Err(failure) => {
                        progress
                            .line(format!(
                                "kept volume {volume}: {} (an older release still uses it)",
                                failure.message
                            ))
                            .await;
                    }
                }
            }

            Ok(json!({ "removed": 1, "volumes_deleted": deleted }))
        }
        _ => Err(Failure::new(
            "remove",
            format!(
                "{} isn't a container, so ServerOS won't remove it",
                service.name
            ),
        )
        .with_next_step("Stop it instead, or remove it on the machine yourself.")),
    }
}

const DAEMON_DEPENDENCIES: &[&str] = &["serverosd", "serveros-gateway"];

fn is_daemon_dependency(name: &str, image: &str) -> bool {
    let name = name.trim_start_matches('/').to_ascii_lowercase();
    let image = image.to_ascii_lowercase();
    let repo = image.rsplit('/').next().unwrap_or(&image);
    let repo = repo.split([':', '@']).next().unwrap_or(repo);

    DAEMON_DEPENDENCIES
        .iter()
        .any(|d| name == *d || name.starts_with(&format!("{d}-")) || repo == *d)
}

fn parse_mounts(out: &str) -> (Vec<String>, Vec<String>) {
    let mut volumes = Vec::new();
    let mut binds = Vec::new();

    for line in out.lines().map(str::trim).filter(|l| !l.is_empty()) {
        match line.split_once(' ') {
            Some(("volume", name)) if !name.is_empty() => volumes.push(name.to_string()),
            Some(("bind", path)) if !path.is_empty() => binds.push(path.to_string()),
            _ => {}
        }
    }

    (volumes, binds)
}

/// A systemd service: stopped, kept from starting at boot, and its unit
/// file deleted when it was made on the machine (a package's stays). The
/// files and data it works with are never touched.
pub async fn remove_systemd(
    app: &App,
    ctx: &JobContext,
    service: &ManagedService,
    unit: &str,
) -> Result<Value, Failure> {
    let progress = &ctx.progress;
    let removed = daemon_services::systemd::SystemdAdapter::default()
        .remove(unit)
        .await
        .map_err(|e| {
            Failure::new("remove", e.to_string())
                .with_next_step("Stop it instead, or remove it on the machine yourself.")
        })?;
    let _ = Registry::new(&app.state).remove(&service.key);

    progress
        .line(format!("stopped {unit} and turned it off at boot"))
        .await;
    for path in &removed.deleted {
        progress.line(format!("deleted {path}")).await;
    }
    if removed.package_owned {
        progress
            .line(format!("{unit} came with a package, so its files were left; uninstall the package to remove it completely"))
            .await;
    }

    Ok(json!({
        "removed": 1,
        "unit_files_deleted": removed.deleted,
        "package_owned": removed.package_owned,
    }))
}

pub async fn remove_adopted(
    app: &App,
    ctx: &JobContext,
    service: &ManagedService,
    delete_volumes: bool,
) -> Result<Value, Failure> {
    let progress = &ctx.progress;
    let Some(container) = container_of(service) else {
        return Err(Failure::new(
            "remove",
            format!(
                "{} isn't a container, so ServerOS won't remove it",
                service.name
            ),
        )
        .with_next_step("Stop it instead, or remove it on the machine yourself."));
    };

    let identity = docker(&[
        "container",
        "inspect",
        "--format",
        "{{.Name}}|{{.Config.Image}}",
        container,
    ])
    .await?;
    let (name, image) = identity
        .trim()
        .split_once('|')
        .unwrap_or((identity.trim(), ""));
    if is_daemon_dependency(name, image) {
        return Err(Failure::new(
            "remove",
            format!(
                "{} is part of ServerOS itself, so it can't be removed from here",
                service.name
            ),
        )
        .with_next_step("Uninstall ServerOS from the machine instead."));
    }

    let mounts = docker(&[
        "container",
        "inspect",
        "--format",
        "{{range .Mounts}}{{.Type}} {{if eq .Type \"volume\"}}{{.Name}}{{else}}{{.Source}}{{end}}\n{{end}}",
        container,
    ])
    .await?;
    let (volumes, binds) = parse_mounts(&mounts);

    docker(&["rm", "-f", container]).await?;
    let _ = Registry::new(&app.state).remove(&service.key);
    progress.line(format!("removed {container}")).await;

    let mut deleted = Vec::new();
    let mut kept = Vec::new();
    if delete_volumes {
        for volume in &volumes {
            match docker(&["volume", "rm", volume]).await {
                Ok(_) => deleted.push(volume.clone()),
                Err(e) => {
                    progress
                        .line(format!("kept volume {volume}: {}", e.message))
                        .await;
                    kept.push(volume.clone());
                }
            }
        }
        progress
            .line(format!("deleted {} volume(s)", deleted.len()))
            .await;
    } else {
        kept = volumes;
        if !kept.is_empty() {
            progress
                .line(format!("kept {} volume(s)", kept.len()))
                .await;
        }
    }
    if !binds.is_empty() {
        progress
            .line(format!(
                "left {} folder(s) on the machine untouched",
                binds.len()
            ))
            .await;
    }

    Ok(json!({
        "removed": 1,
        "volumes_deleted": deleted.len(),
        "volumes_kept": kept,
        "folders_kept": binds,
    }))
}

pub async fn register_deploy(app: &App, spec: &DeploySpec, container: &str) -> Vec<String> {
    let registry = Registry::new(&app.state);
    let project = format!("serveros-{}", sanitise(&spec.service));
    let now = daemon_state::State::now();
    let compose = spec.compose_file.is_some();

    let rows = if compose {
        let label = format!("label=com.docker.compose.project={project}");
        docker_lines(&[
            "ps",
            "-a",
            "--filter",
            &label,
            "--format",
            "{{.ID}} {{.Names}} {{.Label \"com.docker.compose.service\"}}",
        ])
        .await
    } else {
        let name = format!("name=^{container}$");
        docker_lines(&[
            "ps",
            "-a",
            "--filter",
            &name,
            "--format",
            "{{.ID}} {{.Names}}",
        ])
        .await
    };

    let mut keys = Vec::new();
    for row in rows {
        let mut parts = row.split_whitespace();
        let (Some(id), Some(name)) = (parts.next(), parts.next()) else {
            continue;
        };
        let key = format!("docker:{}", &id[..id.len().min(12)]);
        let run_by = if compose {
            RunBy::Compose {
                container: name.to_string(),
                project: project.clone(),
                dir: String::new(),
                service: parts.next().map(str::to_string),
            }
        } else {
            RunBy::Docker {
                container: name.to_string(),
            }
        };

        let _ = registry.upsert(ManagedService {
            key: key.clone(),
            name: name.to_string(),
            run_by,
            origin: ServiceOrigin::Created,
            adopted_at: now,
            capabilities: vec![
                AdoptedCapability::Lifecycle,
                AdoptedCapability::Logs,
                AdoptedCapability::Metrics,
                AdoptedCapability::Deploy,
                AdoptedCapability::Rollback,
            ],
            roots: Vec::new(),
            config_paths: Vec::new(),
            data_dir: None,
            added_artifacts: Vec::new(),
        });
        app.broker.record_created_service(key.clone());
        keys.push(key);
    }

    // The app each container that's still there belongs to, from its
    // label, so `shop` never claims `shop-api`'s containers.
    let apps: BTreeMap<String, String> = docker_lines(&[
        "ps",
        "-a",
        "--format",
        &format!("{{{{.Names}}}}\t{{{{.Label \"{APP_LABEL}\"}}}}"),
    ])
    .await
    .iter()
    .filter_map(|row| row.split_once('\t'))
    .map(|(name, app)| (name.to_string(), app.trim().to_string()))
    .collect();
    for managed in registry.all().unwrap_or_default() {
        let ours = match &managed.run_by {
            RunBy::Compose { project: p, .. } => p == &project,
            RunBy::Docker { container } => is_release_of(&spec.service, container, &apps),
            _ => false,
        };
        if ours && managed.origin == ServiceOrigin::Created && !keys.contains(&managed.key) {
            let _ = registry.remove(&managed.key);
        }
    }

    keys
}

/// Whether `container` is one of `service`'s releases. The deployer names
/// them `serveros-<app>-<commit>`, with `-b` after it for a commit started
/// again beside itself, and labels them with the app. A container that's
/// still there is told by its label; one that's gone by its name, where the
/// part after the app has to be a commit: up to 12 hex characters.
fn is_release_of(service: &str, container: &str, apps: &BTreeMap<String, String>) -> bool {
    if let Some(app) = apps.get(container).filter(|app| !app.is_empty()) {
        return app == service;
    }
    let Some(rest) = container.strip_prefix(&format!("serveros-{}-", sanitise(service))) else {
        return false;
    };
    let commit = rest.strip_suffix("-b").unwrap_or(rest);
    (1..=12).contains(&commit.len()) && commit.chars().all(|c| c.is_ascii_hexdigit())
}

pub async fn register_earlier_deploys(app: &App) -> usize {
    let registry = Registry::new(&app.state);
    let now = daemon_state::State::now();
    let rows = docker_lines(&[
        "ps",
        "-a",
        "--format",
        "{{.ID}}\t{{.Names}}\t{{.Label \"com.docker.compose.project\"}}\t{{.Label \"com.docker.compose.service\"}}",
    ])
    .await;

    let mut count = 0;
    for row in rows {
        let mut cols = row.split('\t');
        let (Some(id), Some(name)) = (cols.next(), cols.next()) else {
            continue;
        };
        let project = cols.next().unwrap_or("").trim();
        let compose_service = cols.next().unwrap_or("").trim();

        let run_by = if project.starts_with("serveros-") {
            RunBy::Compose {
                container: name.to_string(),
                project: project.to_string(),
                dir: String::new(),
                service: (!compose_service.is_empty()).then(|| compose_service.to_string()),
            }
        } else if project.is_empty() && name.starts_with("serveros-") {
            RunBy::Docker {
                container: name.to_string(),
            }
        } else {
            continue;
        };

        let key = format!("docker:{}", &id[..id.len().min(12)]);
        let already_created = registry
            .get(&key)
            .ok()
            .flatten()
            .is_some_and(|m| m.origin == ServiceOrigin::Created);
        if already_created {
            continue;
        }

        let _ = registry.upsert(ManagedService {
            key: key.clone(),
            name: name.to_string(),
            run_by,
            origin: ServiceOrigin::Created,
            adopted_at: now,
            capabilities: vec![
                AdoptedCapability::Lifecycle,
                AdoptedCapability::Logs,
                AdoptedCapability::Metrics,
                AdoptedCapability::Deploy,
                AdoptedCapability::Rollback,
            ],
            roots: Vec::new(),
            config_paths: Vec::new(),
            data_dir: None,
            added_artifacts: Vec::new(),
        });
        app.broker.record_created_service(key);
        count += 1;
    }

    count
}

fn sanitise(service: &str) -> String {
    service
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// The copies of an app's live release, when `container` is that
/// release's own container: its app, commit and copies' names.
pub async fn release_copies(app: &App, container: &str) -> Option<(String, String, Vec<String>)> {
    copies_of(app, container).await.ok().flatten()
}

/// As `release_copies`, failing when the container can't be read and the
/// ledger has a live release of that name with copies, rather than saying
/// it has none. One the ledger has no copies for has none, read or not.
async fn copies_of(
    app: &App,
    container: &str,
) -> Result<Option<(String, String, Vec<String>)>, Failure> {
    // By name: `container` may be the container's id.
    let format = format!("{{{{.Name}}}} {{{{index .Config.Labels \"{APP_LABEL}\"}}}}");
    match docker(&["inspect", "--format", &format, container]).await {
        Ok(out) => Ok(copies_in(app, &out)),
        Err(failure) => {
            let ledger = daemon_deploy::releases::ReleaseLedger::new(&app.state);
            match live_with_copies(&ledger.live_releases(), container) {
                Some(_) => Err(failure),
                None => Ok(None),
            }
        }
    }
}

/// The live release named `container` that has copies, if any.
fn live_with_copies<'a>(
    live: &'a [(String, daemon_deploy::releases::Release)],
    container: &str,
) -> Option<&'a (String, daemon_deploy::releases::Release)> {
    let name = container.trim_start_matches('/');
    live.iter()
        .find(|(_, r)| r.container == name && !r.copies.is_empty())
}

fn copies_in(app: &App, inspected: &str) -> Option<(String, String, Vec<String>)> {
    let (name, service) = inspected.trim().split_once(' ')?;
    let (name, service) = (name.trim_start_matches('/'), service.trim().to_string());
    if service.is_empty() {
        return None;
    }
    let live = daemon_deploy::releases::ReleaseLedger::new(&app.state).current(&service)?;
    (live.container == name && !live.copies.is_empty()).then(|| {
        let copies = live.copies.iter().map(|c| c.container.clone()).collect();
        (service, live.commit, copies)
    })
}

/// Starts, stops or restarts a scaled app's copies with its own container,
/// so stopping the app takes it offline rather than leaving the proxy
/// sending its requests to the copies.
/// Every copy is tried; any that didn't follow fail the job.
pub async fn act_on_copies(
    app: &App,
    ctx: &JobContext,
    container: &str,
    verb: &str,
) -> Result<(), Failure> {
    let Some((_, _, copies)) = copies_of(app, container).await.map_err(|failure| {
        Failure::new(
            "copies",
            format!(
                "couldn't tell whether {container} has copies to {verb} too: {}",
                failure.message
            ),
        )
    })?
    else {
        return Ok(());
    };
    let mut failed = Vec::new();
    for copy in copies {
        match docker(&[verb, &copy]).await {
            Ok(_) => {
                ctx.progress
                    .line(format!("{verb}: {copy}, a copy of it"))
                    .await
            }
            Err(failure) => {
                ctx.progress
                    .line(format!(
                        "couldn't {verb} {copy}, a copy of it: {}",
                        failure.message
                    ))
                    .await;
                failed.push(copy);
            }
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(Failure::new(
            "copies",
            format!("couldn't {verb} {}, copies of it", failed.join(", ")),
        ))
    }
}

async fn docker(args: &[&str]) -> Result<String, Failure> {
    let output = tokio::time::timeout(
        Duration::from_secs(120),
        Command::new("docker")
            .args(args)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| Failure::new("docker", format!("docker {} timed out", args.join(" "))))?
    .map_err(|e| {
        Failure::new("docker", e.to_string()).with_next_step("Install Docker on the machine.")
    })?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(Failure::new(
            "docker",
            String::from_utf8_lossy(&output.stderr).trim().to_string(),
        ))
    }
}

async fn docker_lines(args: &[&str]) -> Vec<String> {
    docker(args)
        .await
        .map(|out| {
            out.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_daemon_and_gateway_are_never_removable() {
        assert!(is_daemon_dependency(
            "/serveros-gateway",
            "ghcr.io/serveroshq/serveros-gateway:1.4"
        ));
        assert!(is_daemon_dependency("/gw", "serveros-gateway@sha256:abc"));
        assert!(is_daemon_dependency("/serverosd", "debian:12"));
        assert!(!is_daemon_dependency(
            "/8f2c1d-wings",
            "ghcr.io/pterodactyl/yolks:java_17"
        ));
        assert!(!is_daemon_dependency("/my-serverosd-notes", "nginx:1.27"));
    }

    #[test]
    fn mounts_split_into_volumes_and_host_folders() {
        let (volumes, binds) = parse_mounts(
            "volume pgdata\nbind /var/lib/pterodactyl/volumes/8f2c\nvolume 3a9e0c\ntmpfs \n",
        );

        assert_eq!(volumes, vec!["pgdata", "3a9e0c"]);
        assert_eq!(binds, vec!["/var/lib/pterodactyl/volumes/8f2c"]);
    }

    #[test]
    fn an_apps_releases_are_its_own_containers_only() {
        let none = BTreeMap::new();
        for name in [
            "serveros-shop-abcdef123456",
            "serveros-shop-abcdef123456-b",
            "serveros-shop-a1b2c3d",
        ] {
            assert!(is_release_of("shop", name, &none), "{name}");
        }
        for name in [
            "serveros-shop-api-abcdef123456",
            "serveros-shop-api-abcdef123456-b",
            "serveros-shop-staging-a1b2c3d",
            "serveros-shop",
            "serveros-shop-",
            "serveros-shop-abcdef1234567",
            "serveros-shopping-abcdef123456",
        ] {
            assert!(!is_release_of("shop", name, &none), "{name}");
        }
        assert!(is_release_of(
            "shop-api",
            "serveros-shop-api-abcdef123456",
            &none
        ));

        // A container that's still there goes by its label.
        let apps = BTreeMap::from([
            ("serveros-shop-cafe-b".to_string(), "shop-cafe".to_string()),
            ("serveros-shop-cafe".to_string(), "shop".to_string()),
            ("serveros-shop-abc123".to_string(), String::new()),
        ]);
        assert!(!is_release_of("shop", "serveros-shop-cafe-b", &apps));
        assert!(is_release_of("shop", "serveros-shop-cafe", &apps));
        assert!(is_release_of("shop", "serveros-shop-abc123", &apps));
        // Names go through the same sanitising as the deployer's.
        assert!(is_release_of("my app", "serveros-my-app-abc1234", &none));
        assert_eq!(
            daemon_deploy::container::container_name("my app", "abc1234"),
            "serveros-my-app-abc1234"
        );
    }

    #[test]
    fn only_a_live_release_with_copies_needs_its_container_read() {
        let release = |container: &str, copies: usize| daemon_deploy::releases::Release {
            commit: "abc".into(),
            image: "x".into(),
            container: container.into(),
            port: 21000,
            deployed_at: 0,
            status: "live".into(),
            http: true,
            compose: false,
            health: None,
            container_port: None,
            network: None,
            compose_file: None,
            copies: (2..2 + copies as u32)
                .map(|n| daemon_deploy::releases::Copy {
                    container: format!("{container}-c{n}"),
                    port: 21000 + n as u16,
                })
                .collect(),
        };
        let live = vec![
            ("shop".to_string(), release("serveros-shop-abc", 2)),
            ("blog".to_string(), release("serveros-blog-abc", 0)),
        ];
        assert!(live_with_copies(&live, "serveros-shop-abc").is_some());
        assert!(live_with_copies(&live, "/serveros-shop-abc").is_some());
        assert!(live_with_copies(&live, "serveros-blog-abc").is_none());
        assert!(live_with_copies(&live, "3f2a9c1e0b7d").is_none());
    }

    #[test]
    fn sanitise_matches_the_deployer() {
        assert_eq!(sanitise("my app.v2"), "my-app-v2");
        assert_eq!(sanitise("cache_1"), "cache_1");
    }
}
