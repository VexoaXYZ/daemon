//! Copies of an app's live release behind its proxy: started beside it and
//! health checked before the proxy sends them anything, and taken out of
//! the proxy and given time to finish what they were doing before they
//! stop. Scaling shares the app's lock with deploys and rollbacks, and
//! never waits for one: it's refused while one runs.

use std::collections::BTreeMap;
use std::sync::LazyLock;
use std::time::Duration;

use daemon_jobs::{Failure, JobContext, Progress};
use daemon_protocol::{HealthCheck, ResourceLimits};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use super::{Deployer, APP_LOCKS};
use crate::container::{self, RunSpec};
use crate::health::{self, Target};
use crate::releases::{self, Copy, Release, ReleaseLedger};

/// Held while one app reads the machine's free memory and promises some
/// of it to the copies it's about to start, so two never count the same
/// memory. Only that long: the copies then start without it.
static ADMIT: LazyLock<tokio::sync::Mutex<()>> = LazyLock::new(Default::default);

/// How long an app waits for another to finish counting memory.
const ADMIT_WAIT: Duration = Duration::from_secs(90);

/// Memory promised to copies that are starting, in MB: free memory as the
/// machine reports it doesn't count them until they've started.
static PROMISED_MB: std::sync::Mutex<u64> = std::sync::Mutex::new(0);

/// Memory kept for copies until they've started (or failed to): dropped,
/// it's given back.
pub(super) struct Promise(u64);

impl Drop for Promise {
    fn drop(&mut self) {
        let mut promised = PROMISED_MB.lock().unwrap_or_else(|p| p.into_inner());
        *promised = promised.saturating_sub(self.0);
    }
}

/// The machine's room for copies of `container`, less what's promised to
/// copies still starting, read while no other app reads it.
pub(super) struct Admission {
    _admit: tokio::sync::MutexGuard<'static, ()>,
    pub room: Option<Room>,
}

impl Admission {
    /// Keeps the memory `count` copies need until the promise is dropped,
    /// and lets the next app count what's left.
    pub fn promise(self, count: u32) -> Promise {
        let mb = self.room.map_or(0, |r| r.per_copy_mb * count as u64);
        *PROMISED_MB.lock().unwrap_or_else(|p| p.into_inner()) += mb;
        Promise(mb)
    }
}

pub(super) async fn admit(
    service: &str,
    container: &str,
    limits: Option<&ResourceLimits>,
) -> Result<Admission, Failure> {
    let admit = tokio::time::timeout(ADMIT_WAIT, ADMIT.lock())
        .await
        .map_err(|_| {
            Failure::new(
                "busy",
                format!("another app was still counting the machine's memory, so no copies of {service} were started"),
            )
            .with_next_step("Try again in a minute.")
        })?;
    let room = room(container, limits).await.map(|mut room| {
        let promised = *PROMISED_MB.lock().unwrap_or_else(|p| p.into_inner());
        room.available_mb = room.available_mb.saturating_sub(promised);
        room
    });
    Ok(Admission {
        _admit: admit,
        room,
    })
}

/// The most copies an app runs.
pub const MAX_REPLICAS: u32 = 20;

/// How long a copy taken out of the proxy has to finish its requests
/// when the job doesn't say.
const DEFAULT_DRAIN: Duration = Duration::from_secs(10);
const MAX_DRAIN: Duration = Duration::from_secs(300);
/// Traefik applies a changed site about two seconds after it's written, so
/// a copy gets at least this long after the proxy is reloaded.
const MIN_DRAIN: Duration = Duration::from_secs(3);

/// How long copies taken out of the proxy get before they stop.
fn drain_time(asked: Option<u32>) -> Duration {
    asked
        .map(|s| Duration::from_secs(s as u64))
        .unwrap_or(DEFAULT_DRAIN)
        .clamp(MIN_DRAIN, MAX_DRAIN)
}

/// Memory a copy is counted as needing at the least, when it has no
/// limit and uses less than this.
const MIN_COPY_MB: u64 = 64;

#[derive(Debug, Clone, Serialize)]
pub struct ScaleResult {
    pub service: String,
    pub commit: String,
    /// The local port of the release's own container.
    pub port: u16,
    /// How many copies run now, the release's own container included.
    pub replicas: u32,
    /// How many were asked for.
    pub wanted: u32,
    pub copies: Vec<Copy>,
    pub started: Vec<String>,
    pub stopped: Vec<String>,
    /// Why fewer were started than asked for, when they were.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// What the machine had when copies were started.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory: Option<Room>,
}

/// The name of a release's `nth` copy (2 and up): the release's own
/// container is the first.
pub fn copy_name(container: &str, nth: u32) -> String {
    format!("{container}-c{nth}")
}

/// The number in a copy's name, for one of `container`'s copies.
fn copy_number(container: &str, name: &str) -> Option<u32> {
    name.strip_prefix(container)?
        .strip_prefix("-c")?
        .parse()
        .ok()
        .filter(|n| *n >= 2)
}

/// Memory the machine has for more copies, in MB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Room {
    pub available_mb: u64,
    /// Kept free for everything else on the machine.
    pub reserve_mb: u64,
    /// What one more copy is counted as needing.
    pub per_copy_mb: u64,
}

impl Room {
    /// How many more copies fit.
    pub fn fits(&self) -> u32 {
        let spare = self.available_mb.saturating_sub(self.reserve_mb);
        (spare / self.per_copy_mb.max(1)).min(u32::MAX as u64) as u32
    }
}

/// MemTotal and MemAvailable from /proc/meminfo, in MB.
fn parse_meminfo(text: &str) -> Option<(u64, u64)> {
    let field = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name))
            .and_then(|rest| {
                rest.trim()
                    .trim_end_matches("kB")
                    .trim()
                    .parse::<u64>()
                    .ok()
            })
            .map(|kb| kb / 1024)
    };
    Some((field("MemTotal:")?, field("MemAvailable:")?))
}

/// A tenth of the machine, at least 256 MB, is never given to copies.
fn reserve_mb(total_mb: u64) -> u64 {
    (total_mb / 10).max(256)
}

/// What one copy is counted as needing: its memory limit when it has
/// one, else what the running copy uses with a quarter on top.
fn per_copy_mb(limit_mb: Option<u64>, used_mb: Option<u64>) -> u64 {
    let used = used_mb.map(|u| u + u / 4).unwrap_or(0);
    limit_mb.unwrap_or(0).max(used).max(MIN_COPY_MB)
}

/// The first number of `docker stats`' MemUsage (`12.5MiB / 1.9GiB`), in
/// MB.
fn parse_mem_usage(text: &str) -> Option<u64> {
    let used = text.split('/').next()?.trim();
    let split = used.find(|c: char| c.is_ascii_alphabetic())?;
    let (number, unit) = used.split_at(split);
    let number: f64 = number.trim().parse().ok()?;
    let bytes = match unit.trim() {
        "B" => number,
        "KiB" | "kB" | "KB" => number * 1024.0,
        "MiB" | "MB" => number * 1024.0 * 1024.0,
        "GiB" | "GB" => number * 1024.0 * 1024.0 * 1024.0,
        "TiB" | "TB" => number * 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    Some((bytes / (1024.0 * 1024.0)).ceil() as u64)
}

async fn used_mb(container: &str) -> Option<u64> {
    let out = tokio::time::timeout(
        Duration::from_secs(30),
        tokio::process::Command::new("docker")
            .args([
                "stats",
                "--no-stream",
                "--format",
                "{{.MemUsage}}",
                container,
            ])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    out.status
        .success()
        .then(|| parse_mem_usage(&String::from_utf8_lossy(&out.stdout)))
        .flatten()
}

/// How much room the machine has for copies of `container`.
pub async fn room(container: &str, limits: Option<&ResourceLimits>) -> Option<Room> {
    let used = used_mb(container).await;
    // Read after docker stats, which can be slow, so it's what's free now.
    let (total, available) = parse_meminfo(&std::fs::read_to_string("/proc/meminfo").ok()?)?;
    Some(Room {
        available_mb: available,
        reserve_mb: reserve_mb(total),
        per_copy_mb: per_copy_mb(limits.and_then(|l| l.memory_mb), used),
    })
}

/// What a running container of the app was started with, read back from
/// Docker, so a copy of it starts the same way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Running {
    pub image: String,
    /// The app's own settings: the container's, less what its image sets
    /// to the same value.
    pub env: BTreeMap<String, String>,
    /// Writable folders kept in volumes or bind mounts, as `kind source:path`.
    /// Read-only mounts are excluded because copies can safely share them.
    pub mounts: Vec<String>,
    /// All volumes/bind mounts as `(source, destination[:ro])` for starting copies.
    pub volume_specs: Vec<(String, String)>,
    /// The shared network it's on, if any.
    pub network: Option<String>,
    pub limits: ResourceLimits,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct Inspected {
    /// The exact image it runs, which its tag may no longer name.
    #[serde(rename = "Image", default)]
    id: String,
    #[serde(rename = "Config")]
    config: InspectedConfig,
    #[serde(rename = "Mounts", default)]
    mounts: Vec<InspectedMount>,
    #[serde(rename = "HostConfig")]
    host: InspectedHost,
    #[serde(rename = "NetworkSettings")]
    network: InspectedNetworks,
}

#[derive(Deserialize)]
struct InspectedConfig {
    #[serde(rename = "Image")]
    image: String,
    #[serde(rename = "Env", default)]
    env: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct InspectedMount {
    #[serde(rename = "Type")]
    kind: String,
    #[serde(rename = "Name", default)]
    name: String,
    #[serde(rename = "Source", default)]
    source: String,
    #[serde(rename = "Destination")]
    destination: String,
    #[serde(rename = "RW", default = "default_true")]
    rw: bool,
}

#[derive(Deserialize)]
struct InspectedHost {
    #[serde(rename = "NanoCpus", default)]
    nano_cpus: u64,
    #[serde(rename = "Memory", default)]
    memory: u64,
}

#[derive(Deserialize)]
struct InspectedNetworks {
    #[serde(rename = "Networks", default)]
    networks: Option<BTreeMap<String, serde_json::Value>>,
}

fn env_map(list: &[String]) -> BTreeMap<String, String> {
    list.iter()
        .filter_map(|e| e.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// A container's `docker inspect` and its image's `Config.Env`, read
/// into what a copy needs.
pub fn parse_running(container_json: &str, image_env_json: &str) -> Option<Running> {
    let inspected: Inspected = match serde_json::from_str::<Vec<Inspected>>(container_json.trim()) {
        Ok(mut list) if !list.is_empty() => list.remove(0),
        _ => serde_json::from_str(container_json.trim()).ok()?,
    };
    let image_env = serde_json::from_str::<Option<Vec<String>>>(image_env_json.trim())
        .ok()
        .flatten()
        .unwrap_or_default();
    let image_env = env_map(&image_env);
    let env = env_map(&inspected.config.env.unwrap_or_default())
        .into_iter()
        .filter(|(k, v)| image_env.get(k) != Some(v))
        .collect();
    let mounts = inspected
        .mounts
        .iter()
        .filter(|m| m.rw)
        .map(|m| {
            let source = if m.name.is_empty() {
                &m.source
            } else {
                &m.name
            };
            format!("{} {source}:{}", m.kind, m.destination)
        })
        .collect();
    let volume_specs = inspected
        .mounts
        .iter()
        .filter_map(|m| {
            let source = if m.name.is_empty() {
                m.source.as_str()
            } else {
                m.name.as_str()
            };
            if source.is_empty() || m.destination.is_empty() {
                return None;
            }
            let dest = if m.rw {
                m.destination.clone()
            } else {
                format!("{}:ro", m.destination)
            };
            Some((source.to_string(), dest))
        })
        .collect();
    let network = inspected
        .network
        .networks
        .unwrap_or_default()
        .into_keys()
        .find(|n| !matches!(n.as_str(), "bridge" | "host" | "none"));
    let cpu_millis = (inspected.host.nano_cpus > 0)
        .then_some((inspected.host.nano_cpus / 1_000_000) as u32)
        .filter(|m| *m > 0);
    let memory_mb = (inspected.host.memory > 0).then_some(inspected.host.memory / (1024 * 1024));
    Some(Running {
        image: if inspected.id.is_empty() {
            inspected.config.image
        } else {
            inspected.id
        },
        env,
        mounts,
        volume_specs,
        network,
        limits: ResourceLimits {
            cpu_millis,
            memory_mb,
        },
    })
}

async fn docker_text(args: &[&str]) -> Result<String, String> {
    let out = tokio::time::timeout(
        Duration::from_secs(60),
        tokio::process::Command::new("docker")
            .args(args)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| format!("docker {} timed out", args.join(" ")))?
    .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

pub async fn inspect_running(container: &str) -> Result<Running, Failure> {
    let fail = |e: String| {
        Failure::new(
            "scale",
            format!("couldn't read how {container} was started: {e}"),
        )
    };
    let json = docker_text(&["container", "inspect", container])
        .await
        .map_err(fail)?;
    let image = serde_json::from_str::<Vec<serde_json::Value>>(&json)
        .ok()
        .and_then(|l| l.first()?.get("Image")?.as_str().map(str::to_string))
        .unwrap_or_default();
    let image_env = docker_text(&[
        "image",
        "inspect",
        "--format",
        "{{json .Config.Env}}",
        &image,
    ])
    .await
    .unwrap_or_else(|_| "null".into());
    parse_running(&json, &image_env).ok_or_else(|| fail("unexpected docker output".into()))
}

/// The app's containers that are copies of one of its releases (by name:
/// a release's container with `-c2` and on) but aren't copies the ledger
/// knows of: left by a daemon stopped mid-scale. A release's own container
/// is never one, whatever its commit looks like.
fn strays(all: &[String], releases: &[String], keep: &[String]) -> Vec<String> {
    all.iter()
        .filter(|n| !releases.contains(n) && !keep.contains(n))
        .filter(|n| releases.iter().any(|r| copy_number(r, n).is_some()))
        .cloned()
        .collect()
}

/// The containers of `all`'s releases other than the live one that are
/// still running: a release a `keep_previous` deploy left for another
/// machine's proxy until a `retire` job stops it. Its copies aren't the
/// ledger's (only the live release's are), but they're still sent
/// requests, so nothing but `retire` removes them.
fn held_for_retire(all: &releases::ServiceReleases, running: &[String]) -> Vec<String> {
    all.releases
        .iter()
        .filter(|r| all.current.as_deref() != Some(r.commit.as_str()))
        .filter(|r| running.contains(&r.container))
        .map(|r| r.container.clone())
        .collect()
}

/// The copies in `names` of one of the `held` releases' containers.
fn copies_held(names: &[String], held: &[String]) -> Vec<String> {
    names
        .iter()
        .filter(|n| held.iter().any(|h| copy_number(h, n).is_some()))
        .cloned()
        .collect()
}

/// The copies the ledger doesn't know of are removed (within the app's
/// lock, so never one a deploy is starting), except those of a release
/// still running until it's retired.
pub(super) async fn sweep_strays(
    service: &str,
    all: &releases::ServiceReleases,
    keep: &[String],
    progress: &Progress,
) {
    let label = format!("label={}={service}", container::APP_LABEL);
    let Ok(listed) = docker_text(&[
        "ps",
        "-a",
        "--filter",
        &label,
        "--format",
        "{{.Names}}\t{{.State}}",
    ])
    .await
    else {
        return;
    };
    let (names, running) = names_and_running(&listed);
    let releases: Vec<String> = all.releases.iter().map(|r| r.container.clone()).collect();
    let mut keep = keep.to_vec();
    keep.extend(copies_held(&names, &held_for_retire(all, &running)));
    for stray in strays(&names, &releases, &keep) {
        progress
            .line(format!(
                "removing {stray}, a copy left from before that nothing sends requests to"
            ))
            .await;
        container::remove(&stray, progress).await;
    }
}

/// Container names, and those running, from `docker ps` lines of a name, a
/// tab, then the state.
fn names_and_running(listed: &str) -> (Vec<String>, Vec<String>) {
    let mut names = Vec::new();
    let mut running = Vec::new();
    for line in listed.lines() {
        let (name, state) = line.trim().split_once('\t').unwrap_or((line.trim(), ""));
        if name.is_empty() {
            continue;
        }
        if state == "running" {
            running.push(name.to_string());
        }
        names.push(name.to_string());
    }
    (names, running)
}

/// Whether `name`, by its name alone, is a copy of one of `service`'s
/// releases: `serveros-<app>-<commit>`, or that with `-b`, then `-c2` on.
fn is_copy_name(service: &str, name: &str) -> bool {
    let Some((base, nth)) = name.rsplit_once("-c") else {
        return false;
    };
    if nth.is_empty()
        || !nth.bytes().all(|b| b.is_ascii_digit())
        || nth.parse::<u32>().map_or(true, |n| n < 2)
    {
        return false;
    }
    let prefix = format!("serveros-{}-", crate::git::sanitise(service));
    let Some(rest) = base.strip_prefix(&prefix) else {
        return false;
    };
    let commit = rest.strip_suffix("-b").unwrap_or(rest);
    (7..=12).contains(&commit.len())
        && commit
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether `retire` removes `name` as a copy rather than stopping and
/// keeping it as a release to roll back to: a copy of a release the ledger
/// has, or named strictly as a copy of one of the app's releases. A
/// release whose commit is `c` and digits is never taken for one.
fn retires_as_copy(service: &str, releases: &[Release], name: &str) -> bool {
    releases
        .iter()
        .any(|r| copy_number(&r.container, name).is_some())
        || is_copy_name(service, name)
}

/// The host ports in `docker inspect`'s `HostConfig.PortBindings`.
fn bound_ports(json: &str) -> Vec<u16> {
    serde_json::from_str::<Option<BTreeMap<String, Option<Vec<serde_json::Value>>>>>(json.trim())
        .ok()
        .flatten()
        .unwrap_or_default()
        .into_values()
        .flatten()
        .flatten()
        .filter_map(|b| b.get("HostPort")?.as_str()?.parse().ok())
        .collect()
}

/// Copies to remove when the daemon starts: named as a copy of one of the
/// app's releases, but neither a copy the ledger keeps for its live release
/// nor on a port the proxy sends the app to. Left by a daemon stopped, or a
/// job cut off, partway through a scale, or by a deploy killed before its
/// release was recorded.
fn orphans(
    service: &str,
    containers: &[(String, Vec<u16>)],
    kept: &[String],
    routed: &[u16],
) -> Vec<String> {
    containers
        .iter()
        .filter(|(name, _)| is_copy_name(service, name) && !kept.contains(name))
        .filter(|(_, ports)| !ports.iter().any(|p| routed.contains(p)))
        .map(|(name, _)| name.clone())
        .collect()
}

/// The local port for a new copy: its usual one, or the next that's free.
async fn copy_port(container: &str, nth: u32, also_taken: &[u16]) -> Result<u16, Failure> {
    let claimed = container::claimed_ports().await;
    container::pick_port(releases::copy_port(container, nth), |port| {
        claimed.contains(&port) || also_taken.contains(&port) || !container::port_is_free(port)
    })
    .ok_or_else(|| {
        Failure::new(
            "start",
            "every local port ServerOS gives apps (20000 to 29999) is in use",
        )
    })
}

/// Everything a copy of a release needs to start like the release's own
/// container.
pub(super) struct CopyPlan<'a> {
    pub service: &'a str,
    pub image: &'a str,
    pub env: &'a container::EnvPlan,
    pub env_file: Option<&'a std::path::Path>,
    pub volumes: &'a [(String, String)],
    pub network: Option<&'a str>,
    pub container_port: u16,
    pub limits: Option<&'a ResourceLimits>,
    pub health: Option<&'a HealthCheck>,
    pub domains: &'a [String],
}

impl Deployer {
    /// Starts copies of a release, numbered after the ones it has, until
    /// it runs `total`. Each is health checked before the next starts. On
    /// a failure the copies this started are removed again. `started` has
    /// each one's name as soon as its container is made.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn start_copies(
        &self,
        plan: &CopyPlan<'_>,
        primary: &str,
        primary_port: u16,
        existing: &[Copy],
        count: u32,
        started: &std::sync::Mutex<Vec<String>>,
        cancel: &mut watch::Receiver<bool>,
        progress: &Progress,
    ) -> Result<Vec<Copy>, Failure> {
        let mut taken: Vec<u16> = std::iter::once(primary_port)
            .chain(existing.iter().map(|c| c.port))
            .collect();
        let mut used: Vec<u32> = existing
            .iter()
            .filter_map(|c| copy_number(primary, &c.container))
            .collect();
        let mut new: Vec<Copy> = Vec::new();
        let log_rotation = !container::docker_sets_logging();
        for _ in 0..count {
            let nth = (2..).find(|n| !used.contains(n)).unwrap_or(2);
            used.push(nth);
            let name = copy_name(primary, nth);
            let port = match copy_port(primary, nth, &taken).await {
                Ok(port) => port,
                Err(failure) => {
                    for copy in &new {
                        container::remove(&copy.container, progress).await;
                    }
                    return Err(failure);
                }
            };
            taken.push(port);
            progress
                .line(format!(
                    "starting copy {nth} of {} as {name} on port {port}",
                    plan.service
                ))
                .await;
            started
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(name.clone());
            container::remove(&name, progress).await;
            let run = RunSpec {
                name: &name,
                image: plan.image,
                service: plan.service,
                env: plan.env,
                env_file: plan.env_file,
                volumes: plan.volumes,
                network: plan.network,
                log_rotation,
            };
            let ran = container::run(
                &run,
                port,
                plan.container_port,
                plan.limits,
                Duration::from_secs(120),
                cancel,
                progress,
            )
            .await;
            let target = Target {
                host_port: port,
                container_port: Some(plan.container_port),
                domains: plan.domains,
            };
            let checked = match ran {
                Ok(()) => {
                    let check = plan.health.cloned().unwrap_or_else(health::default_check);
                    Self::check(&name, target, Some(&check), cancel, progress).await
                }
                Err(failure) => Err(failure),
            };
            if let Err(failure) = checked {
                for copy in new
                    .iter()
                    .map(|c: &Copy| c.container.as_str())
                    .chain([name.as_str()])
                {
                    container::remove(copy, progress).await;
                }
                return Err(Failure {
                    message: format!(
                        "copy {nth} of {} didn't start: {}",
                        plan.service, failure.message
                    ),
                    ..failure
                });
            }
            new.push(Copy {
                container: name,
                port,
            });
        }
        Ok(new)
    }

    /// Takes copies out of the proxy, gives them `drain` to finish, and
    /// stops and removes them. The proxy already sends them nothing when
    /// this is called.
    pub(super) async fn drain_copies(
        &self,
        copies: &[Copy],
        drain: Duration,
        cancel: &mut watch::Receiver<bool>,
        progress: &Progress,
    ) -> Vec<String> {
        if copies.is_empty() {
            return Vec::new();
        }
        progress
            .line(format!(
                "giving {} {} seconds to finish their requests before they stop",
                copies
                    .iter()
                    .map(|c| c.container.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                drain.as_secs()
            ))
            .await;
        tokio::time::sleep(drain).await;
        let mut stopped = Vec::new();
        for copy in copies {
            if let Err(e) =
                container::stop(&copy.container, Duration::from_secs(90), cancel, progress).await
            {
                progress
                    .line(format!(
                        "{} did not stop cleanly: {}",
                        copy.container, e.message
                    ))
                    .await;
            }
            container::remove(&copy.container, progress).await;
            stopped.push(copy.container.clone());
        }
        stopped
    }

    /// A copy plan for `release`, from its running container: refused for
    /// an app that keeps writable data in volumes or bind mounts unless
    /// `shared_storage` is confirmed. Read-only mounts are allowed.
    async fn plan_from_running(
        &self,
        service: &str,
        release: &Release,
        shared_storage: bool,
    ) -> Result<(Running, container::EnvPlan, Option<std::path::PathBuf>), Failure> {
        let running = inspect_running(&release.container).await?;
        if !running.mounts.is_empty() && !shared_storage {
            return Err(Failure::new(
                "scale",
                format!(
                    "{service} keeps data on the machine ({}), and copies of it would share it",
                    running.mounts.join(", ")
                ),
            )
            .with_next_step(
                "Keep the app's data in a database or object storage instead, or confirm shared storage, then scale it.",
            ));
        }
        let env = container::plan_env(&running.env)?;
        let env_file =
            self.write_env(service, &release.commit, &super::docker_env_file(&env.file))?;
        Ok((running, env, env_file))
    }

    /// Starts copies of a release that's running on its own (just rolled
    /// back to) until it runs `total`, reading how to start them from its
    /// container. Without room for all of them it starts as many as fit,
    /// none at the least, and says so: a rollback is no time to refuse.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn copies_of_running(
        &self,
        service: &str,
        release: &Release,
        total: u32,
        domains: &[String],
        started: &std::sync::Mutex<Vec<String>>,
        cancel: &mut watch::Receiver<bool>,
        progress: &Progress,
    ) -> Result<(Vec<Copy>, Option<String>), Failure> {
        let wanted = total.saturating_sub(release.replicas());
        if wanted == 0 {
            return Ok((Vec::new(), None));
        }
        let shared_storage = self
            .state
            .kv_get(&format!("deploy.{service}.shared_storage"))
            .ok()
            .flatten()
            .as_deref()
            == Some("1");
        let (running, env, env_file) = self
            .plan_from_running(service, release, shared_storage)
            .await?;
        let limits = (!running.limits.is_empty()).then_some(&running.limits);
        let admission = admit(service, &release.container, limits).await?;
        let (count, note) = match admission.room {
            Some(room) => as_many_as_fit(service, wanted, room),
            None => (wanted, None),
        };
        if let Some(note) = &note {
            progress.line(note.clone()).await;
        }
        if count == 0 {
            return Ok((Vec::new(), note));
        }
        let _promise = admission.promise(count);
        let container_port = release.container_port.unwrap_or(80);
        let health = release.health.clone().unwrap_or_else(health::default_check);
        let plan = CopyPlan {
            service,
            image: &running.image,
            env: &env,
            env_file: env_file.as_deref(),
            volumes: &running.volume_specs,
            network: running.network.as_deref(),
            container_port,
            limits,
            health: Some(&health),
            domains,
        };
        let copies = self
            .start_copies(
                &plan,
                &release.container,
                release.port,
                &release.copies,
                count,
                started,
                cancel,
                progress,
            )
            .await?;
        Ok((copies, note))
    }

    /// Removes copies nothing knows of, for every app, when the daemon
    /// starts. An app a job holds is left alone. Returns what was removed.
    pub async fn reconcile_copies(&self) -> Vec<String> {
        let format = format!(
            "{{{{.Names}}}}\t{{{{.State}}}}\t{{{{.Label \"{}\"}}}}",
            container::APP_LABEL
        );
        let filter = format!("label={}", container::APP_LABEL);
        let Ok(list) = docker_text(&["ps", "-a", "--filter", &filter, "--format", &format]).await
        else {
            return Vec::new();
        };
        // Every container of each app, by name, then which are running.
        let mut by_app: BTreeMap<String, (Vec<String>, Vec<String>)> = BTreeMap::new();
        for line in list.lines() {
            let mut parts = line.trim().splitn(3, '\t');
            let (Some(name), Some(state), Some(service)) =
                (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            if service.is_empty() {
                continue;
            }
            let (names, running) = by_app.entry(service.to_string()).or_default();
            names.push(name.to_string());
            if state == "running" {
                running.push(name.to_string());
            }
        }
        let ledger = ReleaseLedger::new(&self.state);
        let sites = self.proxy().our_sites();
        let mut removed = Vec::new();
        for (service, (names, running)) in by_app {
            if !names.iter().any(|n| is_copy_name(&service, n)) {
                continue;
            }
            let lock = std::sync::Arc::clone(
                APP_LOCKS
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .entry(service.clone())
                    .or_default(),
            );
            let Ok(_lock) = lock.try_lock_owned() else {
                continue;
            };
            // An app whose ledger can't be read keeps everything: copies
            // for another machine's proxy have no site here to go by.
            let Ok(all) = ledger.try_load(&service) else {
                continue;
            };
            let mut kept: Vec<String> = all
                .current
                .as_ref()
                .and_then(|c| all.releases.iter().find(|r| &r.commit == c))
                .map(|r| r.copies.iter().map(|c| c.container.clone()).collect())
                .unwrap_or_default();
            kept.extend(copies_held(&names, &held_for_retire(&all, &running)));
            let routed: Vec<u16> = sites
                .iter()
                .find(|(stem, _)| *stem == crate::git::sanitise(&service))
                .map(|(_, site)| site.ports())
                .unwrap_or_default();
            let mut containers = Vec::new();
            for name in names.into_iter().filter(|n| is_copy_name(&service, n)) {
                // A copy whose ports can't be read is kept.
                let Ok(json) = docker_text(&[
                    "container",
                    "inspect",
                    "--format",
                    "{{json .HostConfig.PortBindings}}",
                    &name,
                ])
                .await
                else {
                    continue;
                };
                containers.push((name, bound_ports(&json)));
            }
            for name in orphans(&service, &containers, &kept, &routed) {
                if docker_text(&["rm", "-f", &name]).await.is_ok() {
                    removed.push(name);
                }
            }
        }
        removed
    }

    /// Runs the app's live release as `replicas` copies. `elsewhere`: they
    /// are served by another machine's proxy, so nothing is published
    /// here, and 0 stops them all. For Compose apps, `compose_service` names
    /// the stateless service inside the Compose file to scale.
    #[allow(clippy::too_many_arguments)]
    pub async fn scale(
        &self,
        ctx: &JobContext,
        service: &str,
        replicas: u32,
        drain: Option<u32>,
        elsewhere: bool,
        compose_service: Option<&str>,
        shared_storage: bool,
    ) -> Result<ScaleResult, Failure> {
        let progress = &ctx.progress;
        let mut cancel = ctx.cancel.clone();
        if replicas == 0 && !elsewhere {
            return Err(
                Failure::new("scale", "an app runs as one copy at the least")
                    .with_next_step("Stop the app instead to take it offline."),
            );
        }
        if replicas > MAX_REPLICAS {
            return Err(Failure::new(
                "scale",
                format!("an app runs as {MAX_REPLICAS} copies at the most"),
            ));
        }
        // Never waits behind a deploy or rollback: the panel asks again
        // once it's over.
        let lock = std::sync::Arc::clone(
            APP_LOCKS
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .entry(service.to_string())
                .or_default(),
        );
        let Ok(_lock) = lock.try_lock_owned() else {
            return Err(Failure::new(
                "busy",
                format!("a deploy, rollback or scale of {service} is running, so it wasn't scaled"),
            )
            .with_next_step("Scale it again once that's finished."));
        };

        let ledger = ReleaseLedger::new(&self.state);
        let mut release = ledger.current(service).ok_or_else(|| {
            Failure::new("scale", format!("{service} has no live release to scale"))
                .with_next_step("Deploy it first.")
        })?;
        if shared_storage {
            let _ = self
                .state
                .kv_set(&format!("deploy.{service}.shared_storage"), "1");
        }
        if release.is_compose() {
            let Some(target) = compose_service.map(str::trim).filter(|s| !s.is_empty()) else {
                return Err(Failure::new(
                    "scale",
                    "apps run from a Compose file need a stateless compose service to scale",
                )
                .with_next_step("Pick a stateless service in the Compose file, then scale it."));
            };
            return self
                .scale_compose(
                    service,
                    &release,
                    target,
                    replicas,
                    super::deploy_budget(ctx.timeout),
                    &mut cancel,
                    progress,
                )
                .await;
        }
        // Stopping them all starts nothing, so needs no health check.
        if !release.http && replicas > 0 {
            return Err(Failure::new(
                "scale",
                format!("{service} has no health check, so a copy can't be told to be up before it's sent requests"),
            )
            .with_next_step("Give the app a health check and deploy it, then scale it."));
        }
        let proxy = self.proxy();
        // Its domains as the proxy serves them now, read within the app's
        // lock: the list a deploy saved may not be written yet. Copies for
        // another machine's proxy have none here.
        let served = if elsewhere {
            None
        } else {
            proxy
                .our_sites()
                .into_iter()
                .find(|(stem, _)| *stem == crate::git::sanitise(service))
                .map(|(_, site)| site)
        };
        if !elsewhere
            && (served.is_none() || proxy.backend == daemon_core::config::ProxyBackend::None)
        {
            return Err(Failure::new(
                "scale",
                format!("{service} isn't served by ServerOS's reverse proxy, which shares requests between copies"),
            )
            .with_next_step("Give the app a domain served by Caddy, nginx, Apache or Traefik, then scale it."));
        }
        let domains: &[String] = match &served {
            Some(site) if site.port == release.port => &site.domains,
            _ => &[],
        };
        if !elsewhere && served.as_ref().is_none_or(|site| site.port != release.port) {
            return Err(Failure::new(
                "scale",
                format!("the proxy isn't sending {service}'s domains to its live release"),
            )
            .with_next_step("Deploy the app again so the proxy serves it, then scale it."));
        }
        match container::state(&release.container).await {
            Ok((status, _)) if status == "running" => {}
            // Stopping them all again after its container stopped but the
            // ledger wasn't written: what's left is recording it.
            _ if replicas == 0 => {}
            other => {
                return Err(Failure::new(
                    "scale",
                    format!(
                        "{service}'s live release isn't running ({}), so it can't be copied",
                        other.map(|(s, _)| s).unwrap_or_else(|e| e)
                    ),
                )
                .with_next_step("Start the app or deploy it again, then scale it."));
            }
        }

        // A copy that died (it crashed, or Docker or the machine restarted
        // without it) still counts as a copy in the ledger. Take it out of
        // the proxy and forget it, so the steps below start a new one.
        // Only one that's gone, exited or dead: one restarting or paused
        // is left alone, and one that can't be read fails the job.
        let mut alive = Vec::new();
        let mut dead = Vec::new();
        for copy in &release.copies {
            let state = container::state(&copy.container).await;
            match copy_is_gone(&state) {
                Ok(true) => dead.push(copy.clone()),
                Ok(false) => alive.push(copy.clone()),
                Err(e) => {
                    return Err(Failure::new(
                        "scale",
                        format!("couldn't tell whether {} is running: {e}", copy.container),
                    )
                    .with_next_step("Check Docker on the machine, then scale again."))
                }
            }
        }
        if !dead.is_empty() {
            progress
                .line(format!(
                    "{} of {service} isn't running: taking it out of the proxy so it can be replaced",
                    dead.iter()
                        .map(|c| c.container.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ))
                .await;
            // Copies for another machine's proxy: that machine's panel
            // takes the address out of its list.
            if !elsewhere {
                proxy.ensure_installed(&mut cancel, progress).await?;
                let ports: Vec<u16> = std::iter::once(release.port)
                    .chain(alive.iter().map(|c| c.port))
                    .collect();
                proxy
                    .publish(service, domains, &ports, None, &mut cancel, progress)
                    .await?;
            }
            ledger
                .set_copies(service, &release.commit, alive.clone())
                .map_err(|e| Failure::new("record", e.to_string()))?;
            for copy in &dead {
                container::remove(&copy.container, progress).await;
            }
            release.copies = alive;
        }

        // The proxy may not send to what the ledger lists: a scale that
        // stopped between the two (a full disk, a daemon killed). The
        // ledger's copies are the ones running, so the proxy follows it.
        if let Some(site) = served.as_ref().filter(|s| s.ports() != release.ports()) {
            progress
                .line(format!(
                    "the proxy sends {service} to ports {:?}, not its copies' {:?}: pointing it at its copies",
                    site.ports(),
                    release.ports()
                ))
                .await;
            proxy.ensure_installed(&mut cancel, progress).await?;
            proxy
                .publish(
                    service,
                    domains,
                    &release.ports(),
                    None,
                    &mut cancel,
                    progress,
                )
                .await?;
        }
        // Only once the proxy sends nothing to them.
        let keep: Vec<String> = release.copies.iter().map(|c| c.container.clone()).collect();
        sweep_strays(service, &ledger.load(service), &keep, progress).await;

        let have = release.replicas();
        let short = &release.commit[..7.min(release.commit.len())];
        let mut result = ScaleResult {
            service: service.to_string(),
            commit: release.commit.clone(),
            port: release.port,
            replicas: have,
            wanted: replicas,
            copies: release.copies.clone(),
            started: Vec::new(),
            stopped: Vec::new(),
            note: None,
            memory: None,
        };
        if replicas == have {
            progress
                .line(format!(
                    "{service} already runs as {have} {}",
                    copies_word(have)
                ))
                .await;
            return Ok(result);
        }

        // A proxy set up by an older daemon may need setting up first;
        // Apache's balancer modules are turned on when the site gets copies.
        if !elsewhere {
            proxy.ensure_installed(&mut cancel, progress).await?;
        }

        if replicas > have {
            progress.phase("start", Some(20)).await;
            progress
                .line(format!(
                    "scaling {service} up from {have} to {replicas} copies of release {short}"
                ))
                .await;
            let (running, env, env_file) = self
                .plan_from_running(service, &release, shared_storage)
                .await?;
            let limits = (!running.limits.is_empty()).then_some(&running.limits);
            let mut count = replicas - have;
            let admission = admit(service, &release.container, limits).await?;
            if let Some(room) = admission.room {
                result.memory = Some(room);
                progress
                    .line(format!(
                        "the machine has {} MB of memory free, keeps {} MB for everything else, and counts {} MB a copy",
                        room.available_mb, room.reserve_mb, room.per_copy_mb
                    ))
                    .await;
                if room.fits() == 0 {
                    return Err(Failure::new("memory", memory_note(service, count, room))
                        .with_next_step(
                            "Free some memory on the machine, or give it more, then scale again.",
                        ));
                }
                if room.fits() < count {
                    let note = memory_note(service, count, room);
                    progress.line(note.clone()).await;
                    result.note = Some(note);
                    count = room.fits();
                }
            }
            let _promise = admission.promise(count);
            let container_port = release.container_port.unwrap_or(80);
            let health = release.health.clone().unwrap_or_else(health::default_check);
            let plan = CopyPlan {
                service,
                image: &running.image,
                env: &env,
                env_file: env_file.as_deref(),
                volumes: &running.volume_specs,
                network: running.network.as_deref(),
                container_port,
                limits,
                health: Some(&health),
                domains,
            };
            let started = std::sync::Mutex::new(Vec::new());
            let new = self
                .start_copies(
                    &plan,
                    &release.container,
                    release.port,
                    &release.copies,
                    count,
                    &started,
                    &mut cancel,
                    progress,
                )
                .await?;

            let all: Vec<Copy> = release
                .copies
                .iter()
                .cloned()
                .chain(new.iter().cloned())
                .collect();
            let ports: Vec<u16> = std::iter::once(release.port)
                .chain(all.iter().map(|c| c.port))
                .collect();
            if !elsewhere {
                progress.phase("proxy", Some(80)).await;
                if let Err(failure) = proxy
                    .publish(service, domains, &ports, None, &mut cancel, progress)
                    .await
                {
                    for copy in &new {
                        container::remove(&copy.container, progress).await;
                    }
                    return Err(failure);
                }
            }
            if let Err(e) = ledger.set_copies(service, &release.commit, all.clone()) {
                // Back as it was: the proxy sends to the copies on record,
                // and the new ones go. Copies for another machine's proxy
                // weren't offered to it yet, so there's no proxy to move.
                let back = if elsewhere {
                    None
                } else {
                    let (_tx, mut never) = super::never();
                    proxy
                        .publish(
                            service,
                            domains,
                            &release.ports(),
                            None,
                            &mut never,
                            progress,
                        )
                        .await
                        .err()
                };
                for copy in &new {
                    container::remove(&copy.container, progress).await;
                }
                return Err(record_failure(e, back));
            }
            result.replicas = 1 + all.len() as u32;
            result.started = new.iter().map(|c| c.container.clone()).collect();
            result.copies = all;
            progress
                .line(if elsewhere {
                    format!(
                        "{service} runs as {} {} here now, for another machine's proxy to share requests with",
                        result.replicas,
                        copies_word(result.replicas)
                    )
                } else {
                    format!(
                        "{service} runs as {} {} now, and the proxy shares requests between them",
                        result.replicas,
                        copies_word(result.replicas)
                    )
                })
                .await;
            return Ok(result);
        }

        let drain = drain_time(drain);
        if replicas == 0 {
            // Another machine's proxy has stopped sending here: all of it
            // goes, its own container kept stopped like any old release.
            progress
                .line(format!(
                    "stopping all {have} {} of {service} here",
                    copies_word(have)
                ))
                .await;
            ledger
                .set_copies(service, &release.commit, Vec::new())
                .map_err(|e| Failure::new("record", e.to_string()))?;
            let (_tx, mut never) = super::never();
            // Its own container gets the same time to finish as its copies.
            if release.copies.is_empty() {
                progress
                    .line(format!(
                        "giving {} {} seconds to finish its requests before it stops",
                        release.container,
                        drain.as_secs()
                    ))
                    .await;
                tokio::time::sleep(drain).await;
            }
            result.stopped = self
                .drain_copies(&release.copies, drain, &mut never, progress)
                .await;
            if let Err(e) = container::stop(
                &release.container,
                Duration::from_secs(90),
                &mut never,
                progress,
            )
            .await
            {
                if !stopped_or_gone(container::state(&release.container).await) {
                    return Err(Failure::new(
                        "scale",
                        format!("{} didn't stop: {}", release.container, e.message),
                    )
                    .with_next_step("Scale it to 0 again."));
                }
            }
            result.stopped.push(release.container.clone());
            ledger
                .retire(service, &release.commit)
                .map_err(|e| Failure::new("record", e.to_string()))?;
            result.replicas = 0;
            result.copies = Vec::new();
            return Ok(result);
        }

        let drop = (have - replicas) as usize;
        let keep_count = release.copies.len() - drop;
        let (kept, leaving) = release.copies.split_at(keep_count);
        progress
            .line(format!(
                "scaling {service} down from {have} to {replicas} copies: taking {} out of the proxy first",
                leaving
                    .iter()
                    .map(|c| c.container.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
            .await;
        let ports: Vec<u16> = std::iter::once(release.port)
            .chain(kept.iter().map(|c| c.port))
            .collect();
        if !elsewhere {
            progress.phase("proxy", Some(30)).await;
            proxy
                .publish(service, domains, &ports, None, &mut cancel, progress)
                .await?;
        }
        if let Err(e) = ledger.set_copies(service, &release.commit, kept.to_vec()) {
            // Back as it was: the copies still run, and the proxy sends to
            // them again. Another machine's proxy was never moved here.
            let back = if elsewhere {
                None
            } else {
                let (_tx, mut never) = super::never();
                proxy
                    .publish(
                        service,
                        domains,
                        &release.ports(),
                        None,
                        &mut never,
                        progress,
                    )
                    .await
                    .err()
            };
            return Err(record_failure(e, back));
        }

        progress.phase("drain", Some(60)).await;
        let (_tx, mut never) = super::never();
        result.stopped = self
            .drain_copies(leaving, drain, &mut never, progress)
            .await;
        result.replicas = replicas;
        result.copies = kept.to_vec();
        progress
            .line(format!(
                "{service} runs as {replicas} {} now",
                copies_word(replicas)
            ))
            .await;
        Ok(result)
    }

    /// Scales a single stateless service inside a Compose app using
    /// `docker compose up -d --no-recreate --scale <service>=<replicas>`.
    #[allow(clippy::too_many_arguments)]
    async fn scale_compose(
        &self,
        service: &str,
        release: &Release,
        target: &str,
        replicas: u32,
        timeout: Duration,
        cancel: &mut watch::Receiver<bool>,
        progress: &Progress,
    ) -> Result<ScaleResult, Failure> {
        if !valid_compose_service(target) {
            return Err(Failure::new(
                "scale",
                format!("{target:?} isn't a valid Compose service name"),
            ));
        }
        if is_database_service(target) {
            return Err(Failure::new(
                "scale",
                format!("{target} looks like a database service and can't be scaled automatically"),
            )
            .with_next_step("Pick a stateless web or API service from the Compose file."));
        }
        let dir = self.compose_dir(service);
        if !dir.exists() {
            return Err(Failure::new(
                "scale",
                format!("{service}'s Compose directory is missing on this machine"),
            )
            .with_next_step("Deploy the app again first."));
        }
        let file = release.compose_file.as_deref().unwrap_or("compose.yaml");
        let env_file = self.env_file(service, &release.commit);
        let scale_arg = format!("{target}={replicas}");
        let mut args: Vec<String> = vec![
            "compose".into(),
            "-p".into(),
            release.container.clone(),
            "-f".into(),
            file.into(),
        ];
        if env_file.exists() {
            args.push("--env-file".into());
            args.push(env_file.to_string_lossy().into_owned());
        }
        args.extend([
            "up".into(),
            "-d".into(),
            "--no-recreate".into(),
            "--scale".into(),
            scale_arg,
            target.into(),
        ]);
        progress.phase("scale", Some(40)).await;
        progress
            .line(format!(
                "scaling Compose service {target} in {service} to {replicas} {}",
                copies_word(replicas)
            ))
            .await;
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let outcome = daemon_jobs::run_child(
            "docker",
            &arg_refs,
            Some(&dir),
            &[],
            timeout,
            cancel,
            progress,
            None,
        )
        .await;
        if !outcome.success() {
            return Err(Failure::new(
                "scale",
                format!("docker compose failed to scale {target} to {replicas}"),
            )
            .with_output(outcome.tail().to_vec()));
        }
        progress
            .line(format!(
                "Compose service {target} in {service} runs as {replicas} {} now",
                copies_word(replicas)
            ))
            .await;
        Ok(ScaleResult {
            service: service.to_string(),
            commit: release.commit.clone(),
            port: release.port,
            replicas,
            wanted: replicas,
            copies: Vec::new(),
            started: Vec::new(),
            stopped: Vec::new(),
            note: Some(format!("Scaled Compose service {target} to {replicas}.")),
            memory: None,
        })
    }
}

/// Whether `name` is a safe Compose service name.
pub fn valid_compose_service(name: &str) -> bool {
    let mut chars = name.chars();
    (1..=63).contains(&name.len())
        && matches!(chars.next(), Some(c) if c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Whether a Compose service name looks like a database or stateful datastore.
pub fn is_database_service(name: &str) -> bool {
    const DATABASE_TOKENS: &[&str] = &[
        "postgres",
        "postgresql",
        "pgsql",
        "pg",
        "mysql",
        "mariadb",
        "redis",
        "valkey",
        "mongo",
        "mongodb",
        "memcached",
        "clickhouse",
        "influxdb",
        "cockroach",
        "cassandra",
        "elasticsearch",
        "opensearch",
        "sqlite",
        "db",
        "database",
    ];
    let lower = name.to_ascii_lowercase();
    if DATABASE_TOKENS.contains(&lower.as_str()) {
        return true;
    }
    lower
        .split(['-', '_', '.'])
        .any(|token| DATABASE_TOKENS.contains(&token))
}

#[derive(Debug)]
pub struct EdgeUpstreams<'a> {
    pub edge: bool,
    pub domains: &'a [String],
    pub tls_mode: Option<&'a str>,
    pub dns_provider: Option<&'a str>,
    pub env: &'a BTreeMap<String, String>,
    pub options: Option<&'a daemon_protocol::SiteOptions>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RetireResult {
    pub service: String,
    /// Old releases' own containers, stopped and kept for a rollback.
    pub stopped: Vec<String>,
    /// Old releases' copies, removed.
    pub removed: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpstreamsResult {
    pub service: String,
    pub remote: Vec<String>,
}

impl Deployer {
    /// Stops what of the app isn't its live release: after a
    /// `keep_previous` deploy, once another machine's proxy has moved to
    /// the new release. Old releases' own containers are stopped and kept
    /// for a rollback; copies of them are removed.
    /// When `rollback` is true, unstages a failed coordinated rollout: stops
    /// and removes the newly staged current release and restores the previous
    /// release as current so live traffic on the old copies is never interrupted.
    pub async fn retire(
        &self,
        ctx: &JobContext,
        service: &str,
        rollback: bool,
    ) -> Result<RetireResult, Failure> {
        let progress = &ctx.progress;
        let mut cancel = ctx.cancel.clone();
        let until = std::time::Instant::now() + super::deploy_budget(ctx.timeout);
        let _lock = super::lock_app(service, until, &mut cancel, progress).await?;
        let ledger = ReleaseLedger::new(&self.state);
        // Unreadable, every container could look old: nothing is stopped.
        let mut all = ledger.try_load(service).map_err(|e| {
            Failure::new("retire", format!("couldn't read {service}'s releases: {e}"))
        })?;
        if rollback {
            let current_commit = all.current.clone();
            let previous = all
                .releases
                .iter()
                .rev()
                .find(|r| current_commit.as_deref() != Some(r.commit.as_str()))
                .map(|r| r.commit.clone());
            let Some(prev_commit) = previous else {
                return Err(Failure::new(
                    "retire",
                    format!("{service} has no previous release to restore when unstaging"),
                ));
            };
            let staged_containers: Vec<String> = current_commit
                .as_deref()
                .and_then(|c| all.releases.iter().find(|r| r.commit == c))
                .map(|r| {
                    std::iter::once(r.container.clone())
                        .chain(r.copies.iter().map(|c| c.container.clone()))
                        .collect()
                })
                .unwrap_or_default();
            let mut result = RetireResult {
                service: service.to_string(),
                stopped: Vec::new(),
                removed: Vec::new(),
            };
            let (_tx, mut never) = super::never();
            for name in &staged_containers {
                if let Err(e) =
                    container::stop(name, Duration::from_secs(30), &mut never, progress).await
                {
                    progress
                        .line(format!("{name} did not stop cleanly: {}", e.message))
                        .await;
                }
                container::remove(name, progress).await;
                result.removed.push(name.clone());
            }
            if let Some(staged) = &current_commit {
                all.releases.retain(|r| &r.commit != staged);
            }
            all.current = Some(prev_commit.clone());
            ledger.save(service, &all).map_err(|e| {
                Failure::new(
                    "retire",
                    format!("couldn't restore {service}'s previous release in ledger: {e}"),
                )
            })?;
            progress
                .line(format!(
                    "unstaged failed rollout of {service} ({} removed) and kept release {}",
                    result.removed.len(),
                    &prev_commit[..prev_commit.len().min(7)]
                ))
                .await;
            return Ok(result);
        }
        let live: Vec<String> = all
            .current
            .as_ref()
            .and_then(|c| all.releases.iter().find(|r| &r.commit == c))
            .map(|r| {
                std::iter::once(r.container.clone())
                    .chain(r.copies.iter().map(|c| c.container.clone()))
                    .collect()
            })
            .unwrap_or_default();
        let label = format!("label={}={service}", container::APP_LABEL);
        // Stopped ones too: a copy stopped by a retire cut off before it
        // was removed.
        let listed = docker_text(&[
            "ps",
            "-a",
            "--filter",
            &label,
            "--format",
            "{{.Names}} {{.State}}",
        ])
        .await
        .map_err(|e| {
            Failure::new(
                "retire",
                format!("couldn't list {service}'s containers: {e}"),
            )
        })?;
        let mut result = RetireResult {
            service: service.to_string(),
            stopped: Vec::new(),
            removed: Vec::new(),
        };
        let mut still_running = Vec::new();
        let (_tx, mut never) = super::never();
        for (name, state) in listed.lines().filter_map(|l| l.trim().split_once(' ')) {
            if live.iter().any(|l| l == name) {
                continue;
            }
            let copy = retires_as_copy(service, &all.releases, name);
            let running = matches!(state, "running" | "restarting" | "paused");
            // Old releases already stopped stay as they are, for a rollback.
            if !running && !copy {
                continue;
            }
            if running {
                if let Err(e) =
                    container::stop(name, Duration::from_secs(90), &mut never, progress).await
                {
                    progress
                        .line(format!("{name} did not stop cleanly: {}", e.message))
                        .await;
                }
            }
            if copy {
                container::remove(name, progress).await;
                result.removed.push(name.to_string());
            } else if stopped_or_gone(container::state(name).await) {
                result.stopped.push(name.to_string());
            } else {
                still_running.push(name.to_string());
            }
        }
        if !still_running.is_empty() {
            return Err(Failure::new(
                "retire",
                format!("{} didn't stop", still_running.join(", ")),
            )
            .with_next_step("Retire it again."));
        }
        progress
            .line(format!(
                "stopped {} old release(s) of {service} and removed {} old copies",
                result.stopped.len(),
                result.removed.len()
            ))
            .await;
        Ok(result)
    }

    /// Sends the app's site here to its copies on other machines too.
    /// `networks` is this machine's address on each project network it's
    /// in, like 10.88.3.2/24: every remote copy must be another machine on one.
    /// When `options.edge` is true, this machine acts as an edge/multi-entry
    /// proxy and may also list local loopback copies (`127.0.0.1:<port>`).
    pub async fn upstreams(
        &self,
        ctx: &JobContext,
        service: &str,
        remote: &[String],
        networks: &[String],
        options: &EdgeUpstreams<'_>,
    ) -> Result<UpstreamsResult, Failure> {
        let progress = &ctx.progress;
        let mut cancel = ctx.cancel.clone();
        let until = std::time::Instant::now() + super::deploy_budget(ctx.timeout);
        let _lock = super::lock_app(service, until, &mut cancel, progress).await?;

        let allowed_local_ports: Vec<u16> = if options.edge {
            ReleaseLedger::new(&self.state)
                .load(service)
                .releases
                .iter()
                .flat_map(crate::releases::Release::ports)
                .filter(|&p| p > 0)
                .collect()
        } else {
            Vec::new()
        };

        let mut local_ports = Vec::new();
        let mut wireguard = Vec::new();
        for addr in remote {
            if options.edge {
                if let Some(port) = crate::proxy::valid_local_upstream(addr) {
                    if !allowed_local_ports.contains(&port) {
                        return Err(Failure::new(
                            "upstreams",
                            format!(
                                "127.0.0.1:{port} does not belong to {service} on this machine"
                            ),
                        ));
                    }
                    local_ports.push(port);
                    continue;
                }
            }
            if !crate::proxy::on_network(addr, networks) {
                let on = if networks.is_empty() {
                    "this machine is on no project network".to_string()
                } else {
                    format!(
                        "this machine's project networks are {}",
                        networks.join(", ")
                    )
                };
                return Err(Failure::new(
                    "upstreams",
                    format!("{addr} isn't another machine on this machine's project network: {on}"),
                )
                .with_next_step("Put both machines on the project's network, then scale again."));
            }
            wireguard.push(addr.clone());
        }

        let proxy = self.proxy();
        if proxy.backend == daemon_core::config::ProxyBackend::None {
            return Err(Failure::new(
                "upstreams",
                "this machine uses an external proxy, so ServerOS can't share its requests with other machines",
            ));
        }

        if options.edge {
            let edge_name = crate::proxy::Proxy::edge_site_name(service);
            let edge_stem = crate::git::sanitise(&edge_name);
            let active =
                !options.domains.is_empty() && (!local_ports.is_empty() || !wireguard.is_empty());
            if active && options.tls_mode == Some("origin_ca") {
                let cert = options
                    .env
                    .get("SERVEROS_ORIGIN_CERT")
                    .map(String::as_str)
                    .unwrap_or("")
                    .trim();
                let key = options
                    .env
                    .get("SERVEROS_ORIGIN_KEY")
                    .map(String::as_str)
                    .unwrap_or("")
                    .trim();
                if cert.is_empty() || key.is_empty() {
                    return Err(Failure::new(
                        "upstreams",
                        format!(
                            "origin_ca TLS requested for {service} without certificate and key"
                        ),
                    ));
                }
                proxy.write_origin_cert(&edge_name, cert, key)?;
                progress
                    .line(format!("installed Origin CA certificate for {service}"))
                    .await;
            } else if active {
                proxy.remove_origin_cert(&edge_stem);
                if matches!(options.tls_mode, Some("dns01" | "dns_01")) {
                    progress
                        .line(format!(
                            "edge HTTPS for {service} will use the proxy's configured ACME certificate handler"
                        ))
                        .await;
                }
            }
            if active {
                proxy.ensure_installed(&mut cancel, progress).await?;
                proxy.ensure_import()?;
            }
            let https = match options.tls_mode {
                Some("tunnel") => Some(false),
                _ => Some(true),
            };
            progress
                .line(if active {
                    format!(
                        "{service}'s edge site routes {} to {} upstream(s)",
                        options.domains.join(", "),
                        local_ports.len() + wireguard.len()
                    )
                } else {
                    format!("removing {service}'s edge site from this machine")
                })
                .await;
            proxy
                .publish_edge(
                    service,
                    options.domains,
                    &local_ports,
                    &wireguard,
                    https,
                    options.options,
                    &mut cancel,
                    progress,
                )
                .await?;
            return Ok(UpstreamsResult {
                service: service.to_string(),
                remote: remote.to_vec(),
            });
        }

        if !wireguard.is_empty() {
            proxy.ensure_installed(&mut cancel, progress).await?;
        }
        progress
            .line(if wireguard.is_empty() {
                format!("{service}'s site sends nothing to other machines now")
            } else {
                format!(
                    "{service}'s site also sends requests to {} on other machines",
                    wireguard.join(", ")
                )
            })
            .await;
        proxy
            .set_remote(service, &wireguard, &mut cancel, progress)
            .await?;
        Ok(UpstreamsResult {
            service: service.to_string(),
            remote: remote.to_vec(),
        })
    }
}

/// Whether a container is confirmed stopped, or no longer there, from
/// `container::state`.
fn stopped_or_gone(state: Result<(String, u64), String>) -> bool {
    match state {
        Ok((status, _)) => !matches!(status.as_str(), "running" | "restarting" | "paused"),
        Err(e) => e.contains("No such container"),
    }
}

fn copies_word(n: u32) -> &'static str {
    if n == 1 {
        "copy"
    } else {
        "copies"
    }
}

/// Whether a copy, from `container::state`, is gone and to be replaced:
/// only when Docker has no such container, or it exited or is dead. One
/// restarting, paused or just created is kept, and any other error is
/// passed on, since it says nothing about the copy.
fn copy_is_gone(state: &Result<(String, u64), String>) -> Result<bool, String> {
    match state {
        Ok((status, _)) => Ok(matches!(status.as_str(), "exited" | "dead")),
        Err(e) if e.to_ascii_lowercase().contains("no such container") => Ok(true),
        Err(e) => Err(e.clone()),
    }
}

/// The ledger couldn't be written after the proxy was changed, and the
/// proxy was pointed back (or couldn't be).
fn record_failure(e: daemon_state::StateError, back: Option<Failure>) -> Failure {
    let message = match back {
        None => format!("couldn't record the copies ({e}), so the app was left as it was"),
        Some(f) => format!(
            "couldn't record the copies ({e}), and the proxy couldn't be pointed back at the ones on record: {}",
            f.message
        ),
    };
    Failure::new("record", message)
        .with_next_step("Check the machine's disk has room, then scale again.")
}

/// A deploy starts the new release's copies beside the live release's, and
/// never runs fewer than it was asked for: without room for all of them it
/// fails, before anything is moved.
pub(super) fn room_for_all(service: &str, wanted: u32, room: Room) -> Result<(), Failure> {
    if room.fits() >= wanted {
        return Ok(());
    }
    Err(Failure::new(
        "memory",
        format!(
            "{}, and the new release's copies start beside the live ones, so the live release was left serving",
            memory_note(service, wanted, room)
        ),
    )
    .with_next_step(
        "Scale the app down, or free some memory on the machine, then deploy again.",
    ))
}

/// How many of `wanted` copies a rollback starts: as many as fit, and why
/// not all of them when that's fewer.
pub(super) fn as_many_as_fit(service: &str, wanted: u32, room: Room) -> (u32, Option<String>) {
    let fits = room.fits();
    if fits >= wanted {
        return (wanted, None);
    }
    let runs = 1 + fits;
    let note = format!(
        "{}. It was rolled back as {runs} {}",
        memory_note(service, wanted, room),
        copies_word(runs)
    );
    (fits, Some(note))
}

/// Whether a rollback whose copies couldn't start goes on as one copy
/// instead of failing: when the app can't be copied, or its copies'
/// memory couldn't be counted or didn't fit.
pub(super) fn rollback_runs_once(failure: &Failure) -> bool {
    matches!(failure.phase.as_str(), "scale" | "memory" | "busy")
}

pub(super) fn memory_note(service: &str, wanted: u32, room: Room) -> String {
    let fits = room.fits();
    let what = match fits {
        0 => "none fit".to_string(),
        1 => "only 1 fits".to_string(),
        n => format!("only {n} fit"),
    };
    format!(
        "{wanted} more {} of {service} would need about {} MB, and the machine has {} MB to spare after keeping {} MB free, so {what}",
        copies_word(wanted),
        room.per_copy_mb * wanted as u64,
        room.available_mb.saturating_sub(room.reserve_mb),
        room.reserve_mb
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_are_named_after_their_release_and_numbered_from_two() {
        assert_eq!(copy_name("serveros-shop-abc", 2), "serveros-shop-abc-c2");
        assert_eq!(
            copy_number("serveros-shop-abc", "serveros-shop-abc-c3"),
            Some(3)
        );
        assert_eq!(
            copy_number("serveros-shop-abc", "serveros-shop-abc-b-c3"),
            None
        );
        assert_eq!(
            copy_number("serveros-shop-abc", "serveros-shop-abc-c1"),
            None
        );
        assert_eq!(copy_number("serveros-shop-abc", "serveros-shop-abc"), None);
    }

    #[test]
    fn memory_is_read_from_meminfo_and_a_tenth_is_kept_free() {
        let text = "MemTotal:        4030000 kB\nMemFree:          100000 kB\nMemAvailable:    2048000 kB\n";
        assert_eq!(parse_meminfo(text), Some((3935, 2000)));
        assert_eq!(reserve_mb(3935), 393);
        assert_eq!(reserve_mb(1000), 256);
        assert_eq!(parse_meminfo("MemTotal: 1 kB\n"), None);
    }

    #[test]
    fn a_copy_counts_its_limit_or_what_it_uses_with_room_to_grow() {
        assert_eq!(per_copy_mb(Some(512), Some(100)), 512);
        assert_eq!(per_copy_mb(None, Some(400)), 500);
        assert_eq!(per_copy_mb(Some(256), Some(400)), 500);
        assert_eq!(per_copy_mb(None, None), MIN_COPY_MB);
        assert_eq!(per_copy_mb(None, Some(10)), MIN_COPY_MB);
    }

    #[test]
    fn only_as_many_copies_as_fit_beside_the_reserve() {
        let room = Room {
            available_mb: 1000,
            reserve_mb: 256,
            per_copy_mb: 200,
        };
        assert_eq!(room.fits(), 3);
        let full = Room {
            available_mb: 200,
            reserve_mb: 256,
            per_copy_mb: 64,
        };
        assert_eq!(full.fits(), 0);
        assert!(memory_note("shop", 4, room).contains("only 3 fit"));
        assert!(memory_note("shop", 1, full).contains("none fit"));
    }

    #[test]
    fn a_deploy_without_room_for_every_copy_fails_rather_than_run_fewer() {
        let room = Room {
            available_mb: 1000,
            reserve_mb: 256,
            per_copy_mb: 200,
        };
        assert!(room_for_all("shop", 3, room).is_ok());
        let failure = room_for_all("shop", 4, room).unwrap_err();
        assert_eq!(failure.phase, "memory");
        assert!(
            failure.message.contains("only 3 fit"),
            "{}",
            failure.message
        );
        assert!(
            failure.message.contains("left serving"),
            "{}",
            failure.message
        );
    }

    #[test]
    fn a_rollback_without_room_for_every_copy_runs_as_many_as_fit() {
        let room = |available_mb| Room {
            available_mb,
            reserve_mb: 256,
            per_copy_mb: 200,
        };
        assert_eq!(as_many_as_fit("shop", 3, room(1000)), (3, None));
        let (count, note) = as_many_as_fit("shop", 4, room(1000));
        assert_eq!(count, 3);
        let note = note.unwrap();
        assert!(note.contains("only 3 fit"), "{note}");
        assert!(note.contains("rolled back as 4 copies"), "{note}");
        // None fit: the release's own container still runs.
        let (count, note) = as_many_as_fit("shop", 4, room(300));
        assert_eq!(count, 0);
        let note = note.unwrap();
        assert!(
            note.contains("none fit. It was rolled back as 1 copy"),
            "{note}"
        );
        // A rollback never fails for its copies' memory: it runs once.
        for phase in ["scale", "memory", "busy"] {
            assert!(rollback_runs_once(&Failure::new(phase, "")), "{phase}");
        }
        for phase in ["health", "start", "cancelled"] {
            assert!(!rollback_runs_once(&Failure::new(phase, "")), "{phase}");
        }
    }

    #[test]
    fn only_a_copy_that_is_gone_exited_or_dead_is_replaced() {
        let state = |s: &str| Ok((s.to_string(), 0));
        assert_eq!(copy_is_gone(&state("exited")), Ok(true));
        assert_eq!(copy_is_gone(&state("dead")), Ok(true));
        for kept in ["running", "restarting", "paused", "created"] {
            assert_eq!(copy_is_gone(&state(kept)), Ok(false), "{kept}");
        }
        assert_eq!(
            copy_is_gone(&Err(
                "Error response from daemon: No such container: serveros-shop-abc-c2".into()
            )),
            Ok(true)
        );
        assert!(copy_is_gone(&Err("docker container inspect timed out".into())).is_err());
        assert!(copy_is_gone(&Err(
            "Cannot connect to the Docker daemon at unix:///var/run/docker.sock".into()
        ))
        .is_err());
    }

    #[test]
    fn a_drain_outlasts_traefiks_reload_and_has_a_ceiling() {
        assert_eq!(drain_time(None), Duration::from_secs(10));
        assert_eq!(drain_time(Some(0)), Duration::from_secs(3));
        assert_eq!(drain_time(Some(2)), Duration::from_secs(3));
        assert_eq!(drain_time(Some(30)), Duration::from_secs(30));
        assert_eq!(drain_time(Some(9000)), Duration::from_secs(300));
    }

    #[test]
    fn memory_promised_to_starting_copies_is_kept_until_they_start() {
        let room = Room {
            available_mb: 1000,
            reserve_mb: 256,
            per_copy_mb: 200,
        };
        let before = *PROMISED_MB.lock().unwrap();
        let promise = Admission {
            _admit: ADMIT.try_lock().unwrap(),
            room: Some(room),
        }
        .promise(3);
        assert_eq!(*PROMISED_MB.lock().unwrap(), before + 600);
        // The lock is let go as soon as the memory is promised.
        assert!(ADMIT.try_lock().is_ok());
        drop(promise);
        assert_eq!(*PROMISED_MB.lock().unwrap(), before);
    }

    #[test]
    fn copies_are_told_by_name_from_releases_and_other_apps() {
        for copy in [
            "serveros-shop-abcdef123456-c2",
            "serveros-shop-abcdef123456-b-c3",
            "serveros-shop-a1b2c3d-c20",
            "serveros-shop-c12345678901-c2",
        ] {
            assert!(is_copy_name("shop", copy), "{copy}");
        }
        for other in [
            "serveros-shop-abcdef123456",
            "serveros-shop-abcdef123456-b",
            "serveros-shop-c1234567",
            "serveros-shop-c12345678901",
            "serveros-shop-abcdef123456-c1",
            "serveros-shop-abcdef123456-c",
            "serveros-shop-abcdef123456-c+2",
            "serveros-shop-api-abcdef123456-c2",
            "serveros-shop-abcdef1234567-c2",
            "serveros-shop-ABCDEF123456-c2",
            "serveros-shop-abcdef123456-release-c2",
            "shop-abcdef123456-c2",
        ] {
            assert!(!is_copy_name("shop", other), "{other}");
        }
        assert!(is_copy_name(
            "shop-api",
            "serveros-shop-api-abcdef123456-c2"
        ));
    }

    #[test]
    fn only_copies_neither_kept_nor_routed_are_orphans() {
        assert_eq!(
            bound_ports(r#"{"8000/tcp":[{"HostIp":"127.0.0.1","HostPort":"23104"}]}"#),
            vec![23104]
        );
        assert_eq!(bound_ports("null"), Vec::<u16>::new());
        assert_eq!(bound_ports("{}"), Vec::<u16>::new());
        let containers = vec![
            ("serveros-shop-abcdef123456".to_string(), vec![21000]),
            ("serveros-shop-abcdef123456-c2".to_string(), vec![21001]),
            ("serveros-shop-abcdef123456-c3".to_string(), vec![21002]),
            ("serveros-shop-abcdef123456-c4".to_string(), vec![21003]),
            ("serveros-shop-0123456789ab-c2".to_string(), vec![]),
            // A release whose commit is c and digits, not a copy.
            ("serveros-shop-c12345678901".to_string(), vec![]),
            ("serveros-shop-c12345678901-c2".to_string(), vec![]),
        ];
        assert_eq!(
            orphans(
                "shop",
                &containers,
                &["serveros-shop-abcdef123456-c2".to_string()],
                &[21000, 21001, 21003],
            ),
            vec![
                "serveros-shop-abcdef123456-c3".to_string(),
                "serveros-shop-0123456789ab-c2".to_string(),
                "serveros-shop-c12345678901-c2".to_string()
            ]
        );
    }

    #[test]
    fn retire_keeps_a_release_whose_commit_looks_like_a_copy_number() {
        // Commit c and 11 digits: the release is stopped and kept for a
        // rollback, never removed, whether the ledger still has it or not.
        let release = |commit: &str| Release {
            commit: commit.into(),
            image: "x".into(),
            container: crate::container::container_name("shop", commit),
            port: 21000,
            deployed_at: 0,
            status: "standby".into(),
            http: true,
            compose: false,
            health: None,
            container_port: None,
            network: None,
            compose_file: None,
            copies: Vec::new(),
        };
        let releases = vec![release("abcdef123456"), release("c12345678901")];
        for kept in [
            "serveros-shop-c12345678901",
            "serveros-shop-c98765432109",
            "serveros-shop-abcdef123456",
            "serveros-shop-abcdef123456-b",
            "serveros-shop-c1234567",
        ] {
            assert!(!retires_as_copy("shop", &releases, kept), "{kept}");
            assert!(!retires_as_copy("shop", &[], kept), "{kept}");
        }
        for copy in [
            "serveros-shop-c12345678901-c2",
            "serveros-shop-abcdef123456-c3",
            "serveros-shop-0123456789ab-c2",
        ] {
            assert!(retires_as_copy("shop", &releases, copy), "{copy}");
        }
    }

    #[test]
    fn docker_stats_memory_reads_in_mb() {
        assert_eq!(parse_mem_usage("12.5MiB / 1.944GiB"), Some(13));
        assert_eq!(parse_mem_usage("1.5GiB / 4GiB"), Some(1536));
        assert_eq!(parse_mem_usage("900KiB / 4GiB"), Some(1));
        assert_eq!(parse_mem_usage("0B / 0B"), Some(0));
        assert_eq!(parse_mem_usage("--"), None);
    }

    #[test]
    fn a_running_container_reads_back_without_its_images_own_settings() {
        let container = r#"[{
            "Image": "sha256:abc",
            "Config": {"Image": "serveros/shop:abc", "Env": ["PATH=/usr/bin", "PORT=3000", "SECRET=a=b", "LANG=C.UTF-8"]},
            "Mounts": [],
            "HostConfig": {"NanoCpus": 500000000, "Memory": 268435456},
            "NetworkSettings": {"Networks": {"bridge": {}, "serveros": {}}}
        }]"#;
        let image = r#"["PATH=/usr/bin","LANG=en_US.UTF-8"]"#;
        let running = parse_running(container, image).unwrap();
        // Its exact image, not the tag, which a rebuild may have moved.
        assert_eq!(running.image, "sha256:abc");
        assert_eq!(
            running.env,
            BTreeMap::from([
                ("LANG".to_string(), "C.UTF-8".to_string()),
                ("PORT".to_string(), "3000".to_string()),
                ("SECRET".to_string(), "a=b".to_string()),
            ])
        );
        assert_eq!(running.network.as_deref(), Some("serveros"));
        assert_eq!(running.limits.cpu_millis, Some(500));
        assert_eq!(running.limits.memory_mb, Some(256));
        assert!(running.mounts.is_empty());

        let with_data = r#"[{
            "Config": {"Image": "x", "Env": null},
            "Mounts": [{"Type": "volume", "Name": "serveros-shop-data", "Source": "/var/lib/docker/volumes/x", "Destination": "/data"},
                       {"Type": "bind", "Source": "/srv/uploads", "Destination": "/uploads"}],
            "HostConfig": {},
            "NetworkSettings": {"Networks": {"bridge": {}}}
        }]"#;
        let running = parse_running(with_data, "null").unwrap();
        assert_eq!(
            running.mounts,
            vec![
                "volume serveros-shop-data:/data",
                "bind /srv/uploads:/uploads"
            ]
        );
        assert_eq!(running.network, None);
        assert!(running.limits.is_empty());
    }

    #[test]
    fn a_container_counts_as_stopped_only_when_docker_says_so() {
        assert!(stopped_or_gone(Ok(("exited".into(), 0))));
        assert!(stopped_or_gone(Err(
            "Error response from daemon: No such container: shop-abc".into()
        )));
        assert!(!stopped_or_gone(Ok(("running".into(), 0))));
        assert!(!stopped_or_gone(Ok(("restarting".into(), 3))));
        assert!(!stopped_or_gone(Err(
            "Cannot connect to the Docker daemon".into()
        )));
    }

    #[test]
    fn copies_of_a_release_waiting_to_be_retired_are_kept() {
        let release = |commit: &str| Release {
            commit: commit.into(),
            image: "x".into(),
            container: format!("serveros-shop-{commit}"),
            port: 21000,
            deployed_at: 0,
            status: "standby".into(),
            http: true,
            compose: false,
            health: None,
            container_port: None,
            network: None,
            compose_file: None,
            copies: Vec::new(),
        };
        let all = releases::ServiceReleases {
            current: Some("bbbbbbbbbbbb".into()),
            releases: vec![
                release("aaaaaaaaaaaa"),
                release("cccccccccccc"),
                release("bbbbbbbbbbbb"),
            ],
        };
        let (names, running) = names_and_running(
            "serveros-shop-aaaaaaaaaaaa\trunning\nserveros-shop-aaaaaaaaaaaa-c2\trunning\nserveros-shop-bbbbbbbbbbbb\trunning\nserveros-shop-bbbbbbbbbbbb-c2\trunning\nserveros-shop-cccccccccccc\texited\nserveros-shop-cccccccccccc-c2\trunning\nserveros-shop-dddddddddddd-c2\trunning\n",
        );
        assert_eq!(names.len(), 7);
        assert_eq!(running.len(), 6);
        // The live release isn't held, nor one already stopped, nor one
        // the ledger doesn't know.
        let held = held_for_retire(&all, &running);
        assert_eq!(held, vec!["serveros-shop-aaaaaaaaaaaa".to_string()]);
        assert_eq!(
            copies_held(&names, &held),
            vec!["serveros-shop-aaaaaaaaaaaa-c2".to_string()]
        );
    }

    #[test]
    fn strays_are_copies_the_ledger_does_not_know() {
        // A release whose commit starts with c and digits looks like a
        // copy by its name alone, and is never taken for one.
        let all = vec![
            "serveros-shop-abc".to_string(),
            "serveros-shop-abc-c2".to_string(),
            "serveros-shop-abc-c3".to_string(),
            "serveros-shop-abc-b".to_string(),
            "serveros-shop-abc-release".to_string(),
            "serveros-shop-c12345678901".to_string(),
            "serveros-shop-c12345678901-c2".to_string(),
        ];
        let releases = vec![
            "serveros-shop-abc".to_string(),
            "serveros-shop-c12345678901".to_string(),
        ];
        assert_eq!(
            strays(&all, &releases, &["serveros-shop-abc-c2".to_string()]),
            vec![
                "serveros-shop-abc-c3".to_string(),
                "serveros-shop-c12345678901-c2".to_string()
            ]
        );
    }

    #[test]
    fn read_only_mounts_do_not_block_scaling_and_keep_ro_spec() {
        let with_ro = r#"[{
            "Config": {"Image": "x", "Env": null},
            "Mounts": [
                {"Type": "volume", "Name": "serveros-shop-assets", "Source": "/var/lib/docker/volumes/a", "Destination": "/assets", "RW": false},
                {"Type": "bind", "Source": "/srv/config", "Destination": "/etc/app", "RW": false}
            ],
            "HostConfig": {},
            "NetworkSettings": {"Networks": {"bridge": {}}}
        }]"#;
        let running = parse_running(with_ro, "null").unwrap();
        assert!(running.mounts.is_empty());
        assert_eq!(
            running.volume_specs,
            vec![
                ("serveros-shop-assets".to_string(), "/assets:ro".to_string()),
                ("/srv/config".to_string(), "/etc/app:ro".to_string()),
            ]
        );
    }

    #[test]
    fn compose_service_names_are_validated_and_databases_blocked() {
        assert!(valid_compose_service("web"));
        assert!(valid_compose_service("api-v2"));
        assert!(valid_compose_service("worker_1.0"));
        assert!(!valid_compose_service(""));
        assert!(!valid_compose_service("-bad"));
        assert!(!valid_compose_service("bad name"));
        assert!(!valid_compose_service("bad;rm"));

        assert!(is_database_service("postgres"));
        assert!(is_database_service("app-redis"));
        assert!(is_database_service("primary_mysql"));
        assert!(is_database_service("db"));
        assert!(!is_database_service("web"));
        assert!(!is_database_service("api"));
        assert!(!is_database_service("worker"));
    }
}
