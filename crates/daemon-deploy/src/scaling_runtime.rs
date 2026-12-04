//! Managed Docker replicas. Every mutation shares the deploy and host-resource locks.
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use daemon_core::{config::ProxyBackend, Paths};
use daemon_jobs::{run_child, Failure, JobContext, Progress};
use daemon_protocol::ResourceLimits;
use daemon_state::State;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::watch;

use crate::container::{self, RunSpec};
use crate::deployer::{lock_app, lock_resources, write_private};
use crate::health::{self, Target};
use crate::proxy::Proxy;
use crate::releases::{Release, ReleaseLedger};
use crate::scaling::MAX_REPLICAS;

pub type ScalingSettings = crate::scaling::ScalingConfig;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManualScaleRequest {
    pub service: String,
    /// Total copies, including the release ledger's primary.
    pub replicas: u32,
    #[serde(default)]
    pub domains: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplicaPhase {
    Starting,
    Active,
    Draining,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Replica {
    pub container: String,
    pub port: u16,
    pub phase: ReplicaPhase,
    /// None means there is no proof that stopping is safe.
    pub drain_workers: Option<Vec<Worker>>,
    #[serde(default = "yes")]
    pub remove_after_drain: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScalingInventory {
    pub service: String,
    pub primary: String,
    pub primary_port: u16,
    pub desired_replicas: u32,
    pub replicas: Vec<Replica>,
    pub last_decision: Option<RuntimeDecision>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeDecision {
    pub at: i64,
    pub desired_replicas: u32,
    pub outcome: String,
    pub reason: String,
}

fn yes() -> bool {
    true
}

fn fail(message: impl Into<String>) -> Failure {
    Failure::new("scale", message)
}
fn key(kind: &str, service: &str) -> String {
    format!("scale.{kind}:{service}")
}
fn read<T: serde::de::DeserializeOwned>(state: &State, key: &str) -> Result<Option<T>, Failure> {
    state
        .kv_get(key)
        .map_err(|e| fail(e.to_string()))?
        .map(|s| serde_json::from_str(&s).map_err(|_| fail("invalid persisted scaling state")))
        .transpose()
}
fn write<T: Serialize>(state: &State, key: &str, value: &T) -> Result<(), Failure> {
    let json = serde_json::to_string(value).map_err(|e| fail(e.to_string()))?;
    state.kv_set(key, &json).map_err(|e| fail(e.to_string()))
}
pub fn settings(state: &State, service: &str) -> Result<ScalingSettings, Failure> {
    Ok(read(state, &key("settings", service))?.unwrap_or_default())
}
pub fn configure(state: &State, service: &str, settings: &ScalingSettings) -> Result<(), Failure> {
    settings
        .validate()
        .map_err(|problem| fail(format!("invalid scaling settings: {problem:?}")))?;
    write(state, &key("settings", service), settings)?;
    let mut services: Vec<String> = read(state, "scale.services")?.unwrap_or_default();
    if !services.iter().any(|s| s == service) {
        services.push(service.into());
        services.sort();
    }
    write(state, "scale.services", &services)
}
pub fn services(state: &State) -> Result<Vec<String>, Failure> {
    Ok(read(state, "scale.services")?.unwrap_or_default())
}
pub fn status(state: &State, service: &str) -> Result<ScalingInventory, Failure> {
    Ok(
        read(state, &key("inventory", service))?.unwrap_or_else(|| ScalingInventory {
            service: service.into(),
            desired_replicas: 1,
            ..Default::default()
        }),
    )
}
fn save(state: &State, inventory: &ScalingInventory) -> Result<(), Failure> {
    write(state, &key("inventory", &inventory.service), inventory)
}
fn decision(
    state: &State,
    service: &str,
    desired: u32,
    outcome: &str,
    reason: &str,
) -> Result<(), Failure> {
    let d = RuntimeDecision {
        at: State::now(),
        desired_replicas: desired,
        outcome: outcome.into(),
        reason: reason.into(),
    };
    state
        .record_scaling_decision(
            service,
            &serde_json::to_value(&d).map_err(|e| fail(e.to_string()))?,
        )
        .map_err(|e| fail(e.to_string()))?;
    write(state, &key("decision", service), &d)?;
    let mut inventory = status(state, service)?;
    inventory.last_decision = Some(d);
    save(state, &inventory)
}

pub async fn scale(
    paths: &Paths,
    state: &State,
    proxy: &Proxy,
    ctx: &JobContext,
    request: &ManualScaleRequest,
) -> Result<ScalingInventory, Failure> {
    let mut cancel = ctx.cancel.clone();
    let until = Instant::now() + ctx.timeout;
    let _app = lock_app(&request.service, until, &mut cancel, &ctx.progress).await?;
    let _resources = lock_resources(until, &mut cancel).await?;
    state.record_scaling_decision(&request.service, &serde_json::json!({
        "source": "manual", "outcome": "requested", "desired_replicas": request.replicas, "reason": "operator requested a replica count"
    })).map_err(|e| fail(e.to_string()))?;
    write(
        state,
        &format!("scale.last_changed:{}", request.service),
        &Some(State::now().max(0) as u64),
    )?;
    let result = tokio::select! {
        result = scale_locked(paths, state, proxy, request, &mut cancel, &ctx.progress) => result,
        _ = tokio::time::sleep_until(until.into()) => Err(fail("scaling timed out; tracked starting/draining copies are retained")),
    };
    match &result {
        Ok(_) => decision(
            state,
            &request.service,
            request.replicas,
            "applied",
            "healthy backends published; non-drained copies remain tracked",
        )?,
        Err(e) => decision(
            state,
            &request.service,
            request.replicas,
            "refused_or_failed",
            &e.message,
        )?,
    }
    result
        .map(|_| status(state, &request.service))
        .and_then(|r| r)
}

pub(crate) async fn scale_locked(
    paths: &Paths,
    state: &State,
    proxy: &Proxy,
    request: &ManualScaleRequest,
    cancel: &mut watch::Receiver<bool>,
    progress: &Progress,
) -> Result<ScalingInventory, Failure> {
    let service = &request.service;
    if service.is_empty() || request.replicas == 0 || request.replicas > MAX_REPLICAS {
        return Err(fail("replicas must be between 1 and 32 for a named app"));
    }
    let settings = settings(state, service)?;
    if proxy.backend != ProxyBackend::Nginx {
        return Err(fail(
            "safe scaling currently requires nginx graceful worker draining",
        ));
    }
    settings
        .validate()
        .map_err(|problem| fail(format!("invalid scaling settings: {problem:?}")))?;
    let memory_mb = settings.memory_mb;
    if memory_mb < 6 {
        return Err(fail(
            "per-copy memory budget must be at least Docker's 6 MiB minimum",
        ));
    }
    let memory_bytes = memory_mb
        .checked_mul(1024 * 1024)
        .filter(|v| *v <= i64::MAX as u64)
        .ok_or_else(|| fail("memory budget overflow"))?;
    let release = ReleaseLedger::new(state)
        .current(service)
        .ok_or_else(|| fail("no managed live release"))?;
    if release.is_compose() || !release.http || release.container_port.is_none() {
        return Err(fail("only managed HTTP Docker singleton apps with an explicit health check can scale; Compose is unsupported"));
    }
    if proxy.backend == ProxyBackend::None || !proxy.site_file(service).is_file() {
        return Err(fail("app must have a managed reverse-proxy site"));
    }
    let inspected = inspect(&release.container).await?;
    let image_id = inspected
        .get("Image")
        .and_then(Value::as_str)
        .filter(|s| s.starts_with("sha256:"))
        .ok_or_else(|| fail("missing immutable image ID"))?;
    let image = inspect_image(image_id).await?;
    let env = validate_clone(&inspected, &image, service, &release)?;
    if inspected.pointer("/State/Running").and_then(Value::as_bool) != Some(true) {
        return Err(fail("primary is not running"));
    }
    let mut inventory = status(state, service)?;
    if !inventory.primary.is_empty() && inventory.primary != release.container {
        health::wait_healthy(
            Target {
                host_port: release.port,
                container_port: release.container_port,
                domains: &request.domains,
            },
            release.health.as_ref(),
            cancel,
            progress,
        )
        .await?;
        let barrier = DrainBarrier::capture(proxy);
        switch_pool(proxy, service, &[release.port], cancel, progress).await?;
        finish_replacement(state, service, &release, None, barrier, progress).await?;
        inventory = status(state, service)?;
    }
    inventory.primary = release.container.clone();
    inventory.primary_port = release.port;
    // An interrupted switch may already have published a Starting copy. Remove it from routing first.
    if inventory
        .replicas
        .iter()
        .any(|r| r.phase == ReplicaPhase::Starting)
    {
        let barrier = DrainBarrier::capture(proxy);
        for replica in &mut inventory.replicas {
            if replica.phase == ReplicaPhase::Starting {
                replica.phase = ReplicaPhase::Draining;
                replica.drain_workers = None;
            }
        }
        save(state, &inventory)?;
        let active_ports: Vec<u16> = std::iter::once(release.port)
            .chain(
                inventory
                    .replicas
                    .iter()
                    .filter(|r| r.phase == ReplicaPhase::Active)
                    .map(|r| r.port),
            )
            .collect();
        switch_pool(proxy, service, &active_ports, cancel, progress).await?;
        for replica in &mut inventory.replicas {
            if replica.phase == ReplicaPhase::Draining {
                replica.drain_workers = barrier.workers.clone();
            }
        }
        save(state, &inventory)?;
        reap(state, &mut inventory, progress).await?;
    }
    let active = inventory
        .replicas
        .iter()
        .filter(|r| r.phase == ReplicaPhase::Active)
        .count() as u32
        + 1;
    if !within_or_converging(
        active,
        request.replicas,
        settings.policy.min_replicas,
        settings.policy.max_replicas,
    ) {
        return Err(fail(
            "requested copies must be within configured bounds or strictly converge toward them",
        ));
    }
    let additional = request.replicas.saturating_sub(active);
    let mut smallest_cap = inspected
        .pointer("/HostConfig/Memory")
        .and_then(Value::as_u64)
        .ok_or_else(|| fail("missing primary memory configuration"))?;
    for replica in inventory
        .replicas
        .iter()
        .filter(|r| r.phase == ReplicaPhase::Active)
    {
        let copy = inspect(&replica.container).await?;
        smallest_cap = smallest_cap.min(
            copy.pointer("/HostConfig/Memory")
                .and_then(Value::as_u64)
                .ok_or_else(|| fail("missing active replica memory cap"))?,
        );
    }
    if additional > 0 || memory_bytes > smallest_cap {
        let available = available_memory()?;
        // Reserve complete caps, not idle RSS, including copies retained for draining.
        let committed = managed_memory_caps().await?;
        let required = memory_bytes
            .checked_mul(u64::from(request.replicas))
            .and_then(|v| v.checked_add(committed))
            .and_then(|v| {
                v.checked_add(
                    settings
                        .policy
                        .memory_reserve_mb
                        .max(256)
                        .checked_mul(1024 * 1024)?,
                )
            })
            .ok_or_else(|| fail("memory reservation overflow"))?;
        if available < required {
            return Err(fail(format!("insufficient MemAvailable: need {required} bytes including hard caps and headroom, have {available}")));
        }
    }
    health::wait_healthy(
        Target {
            host_port: release.port,
            container_port: release.container_port,
            domains: &request.domains,
        },
        release.health.as_ref(),
        cancel,
        progress,
    )
    .await?;
    check_cancel(cancel)?;
    let capability = docker(&[
        "info".into(),
        "--format".into(),
        "{{.MemoryLimit}} {{.SwapLimit}}".into(),
    ])
    .await?;
    let swaps = if capability.trim() == "true false" {
        Some(
            std::fs::read_to_string("/proc/swaps")
                .map_err(|_| fail("cannot verify that unsupported swap limiting is safe"))?,
        )
    } else {
        None
    };
    if !memory_limits_supported(&capability, swaps.as_deref()) {
        return Err(fail("Docker cannot enforce hard memory limits, or swap is active without enforceable swap limits"));
    }
    ensure_live_cap_safe(&inspected, memory_bytes)?;
    docker(&[
        "update".into(),
        "--memory".into(),
        memory_bytes.to_string(),
        "--memory-swap".into(),
        memory_bytes.to_string(),
        release.container.clone(),
    ])
    .await?;
    let primary = inspect(&release.container).await?;
    if !limits_confirmed(&primary, memory_bytes, capability.trim() == "true true") {
        return Err(fail("Docker did not confirm the primary's hard memory cap"));
    }
    for replica in inventory
        .replicas
        .iter()
        .filter(|r| r.phase == ReplicaPhase::Active)
    {
        let inspected = inspect(&replica.container).await?;
        if inspected
            .pointer("/Config/Labels/com.serveros.managed")
            .and_then(Value::as_str)
            != Some("true")
            || inspected
                .pointer("/Config/Labels/com.serveros.app")
                .and_then(Value::as_str)
                != Some(service.as_str())
        {
            return Err(fail("active replica ownership changed"));
        }
        ensure_live_cap_safe(&inspected, memory_bytes)?;
        docker(&[
            "update".into(),
            "--memory".into(),
            memory_bytes.to_string(),
            "--memory-swap".into(),
            memory_bytes.to_string(),
            replica.container.clone(),
        ])
        .await?;
        let inspected = inspect(&replica.container).await?;
        if !limits_confirmed(&inspected, memory_bytes, capability.trim() == "true true") {
            return Err(fail("active replica hard limits could not be confirmed"));
        }
    }
    let plan = container::plan_env(&env)?;
    std::fs::create_dir_all(&paths.run_dir).map_err(|e| fail(e.to_string()))?;
    let env_path = paths
        .run_dir
        .join(format!("scale-{}.env", uuid::Uuid::new_v4()));
    let _env_file = PrivateEnv::new(env_path, &plan.file)?;
    let cpu_millis = primary
        .pointer("/HostConfig/NanoCpus")
        .and_then(Value::as_u64)
        .filter(|v| *v > 0)
        .map(|v| u32::try_from(v.div_ceil(1_000_000)).map_err(|_| fail("CPU limit overflow")))
        .transpose()?;
    let limits = ResourceLimits {
        cpu_millis,
        memory_mb: Some(memory_mb),
    };
    let mut ports = container::claimed_ports().await;
    for replica in &inventory.replicas {
        ports.insert(replica.port);
    }
    for _ in 0..additional {
        check_cancel(cancel)?;
        let port = container::pick_port(20_000, |p| {
            ports.contains(&p) || std::net::TcpListener::bind(("127.0.0.1", p)).is_err()
        })
        .ok_or_else(|| fail("no free replica port"))?;
        ports.insert(port);
        let name = format!(
            "serveros-{}-replica-{}",
            crate::git::sanitise(service),
            uuid::Uuid::new_v4().simple()
        );
        inventory.replicas.push(Replica {
            container: name.clone(),
            port,
            phase: ReplicaPhase::Starting,
            drain_workers: None,
            remove_after_drain: true,
        });
        save(state, &inventory)?;
        let run = RunSpec {
            name: &name,
            image: image_id,
            service,
            env: &plan,
            env_file: Some(&_env_file.0),
            volumes: &[],
            network: release.network.as_deref(),
            log_rotation: true,
        };
        run_replica(
            &run,
            port,
            release.container_port.unwrap(),
            &limits,
            &primary,
            cancel,
            progress,
        )
        .await?;
        let copy = inspect(&name).await?;
        if !limits_confirmed(&copy, memory_bytes, capability.trim() == "true true") {
            return Err(fail("replica has no confirmed hard memory cap"));
        }
        health::wait_healthy(
            Target {
                host_port: port,
                container_port: release.container_port,
                domains: &request.domains,
            },
            release.health.as_ref(),
            cancel,
            progress,
        )
        .await?;
        // Keep Starting until publication. A cancelled operation cannot silently add it later.
    }
    let mut desired_ports = vec![release.port];
    let mut keep = BTreeSet::new();
    for replica in inventory
        .replicas
        .iter()
        .filter(|r| r.phase != ReplicaPhase::Draining)
        .take(request.replicas.saturating_sub(1) as usize)
    {
        health::wait_healthy(
            Target {
                host_port: replica.port,
                container_port: release.container_port,
                domains: &request.domains,
            },
            release.health.as_ref(),
            cancel,
            progress,
        )
        .await?;
        desired_ports.push(replica.port);
        keep.insert(replica.container.clone());
    }
    health::wait_healthy(
        Target {
            host_port: release.port,
            container_port: release.container_port,
            domains: &request.domains,
        },
        release.health.as_ref(),
        cancel,
        progress,
    )
    .await?;
    let barrier = DrainBarrier::capture(proxy);
    // Persist intent before the reload: interruption can only retain a copy, never stop a live backend.
    for replica in &mut inventory.replicas {
        if !keep.contains(&replica.container) && replica.phase != ReplicaPhase::Draining {
            replica.phase = ReplicaPhase::Draining;
            replica.drain_workers = None;
        }
    }
    save(state, &inventory)?;
    check_cancel(cancel)?;
    switch_pool(proxy, service, &desired_ports, cancel, progress).await?;
    for replica in &mut inventory.replicas {
        if keep.contains(&replica.container) {
            replica.phase = ReplicaPhase::Active;
        }
    }
    inventory.desired_replicas = request.replicas;
    save(state, &inventory)?;
    // A second, acknowledged reload also resolves interrupted switches without trusting the old intent.
    for replica in &mut inventory.replicas {
        if replica.phase == ReplicaPhase::Draining {
            replica.drain_workers = barrier.workers.clone();
        }
    }
    save(state, &inventory)?;
    reap(state, &mut inventory, progress).await?;
    decision(
        state,
        service,
        request.replicas,
        "applied",
        "healthy replica membership published",
    )?;
    status(state, service)
}

async fn switch_pool(
    proxy: &Proxy,
    service: &str,
    ports: &[u16],
    cancel: &mut watch::Receiver<bool>,
    progress: &Progress,
) -> Result<(), Failure> {
    proxy.switch_to_many(service, ports).await?;
    // A cancelled prior reload may have left the desired text on disk but not in nginx.
    crate::deployer::reload_snapshot(proxy, cancel, progress).await
}

fn within_or_converging(current: u32, desired: u32, min: u32, max: u32) -> bool {
    (min..=max).contains(&desired)
        || (current > max && desired >= max && desired < current)
        || (current < min && desired <= min && desired > current)
}

pub(crate) fn deployment_limits(
    state: &State,
    service: &str,
    requested: Option<&ResourceLimits>,
) -> Result<Option<ResourceLimits>, Failure> {
    let config = settings(state, service)?;
    if config.memory_mb == 0 {
        return Ok(requested.cloned().filter(|l| !l.is_empty()));
    }
    config
        .validate()
        .map_err(|e| fail(format!("invalid persisted scaling configuration: {e:?}")))?;
    if requested
        .and_then(|l| l.memory_mb)
        .is_some_and(|mb| mb != config.memory_mb)
    {
        return Err(fail("deploy memory limit differs from the persisted per-copy scaling limit; update scaling configuration first"));
    }
    let mut limits = requested.cloned().unwrap_or(ResourceLimits {
        cpu_millis: None,
        memory_mb: None,
    });
    limits.memory_mb = Some(config.memory_mb);
    Ok(Some(limits))
}

pub(crate) async fn enforce_memory_cap(name: &str, memory_mb: u64) -> Result<(), Failure> {
    let bytes = memory_mb
        .checked_mul(1024 * 1024)
        .filter(|v| *v <= i64::MAX as u64)
        .ok_or_else(|| fail("memory budget overflow"))?;
    let capability = docker(&[
        "info".into(),
        "--format".into(),
        "{{.MemoryLimit}} {{.SwapLimit}}".into(),
    ])
    .await?;
    let swaps = if capability.trim() == "true false" {
        Some(std::fs::read_to_string("/proc/swaps").map_err(|_| fail("cannot inspect host swap"))?)
    } else {
        None
    };
    if !memory_limits_supported(&capability, swaps.as_deref()) {
        return Err(fail("host cannot enforce configured memory limits"));
    }
    ensure_live_cap_safe(&inspect(name).await?, bytes)?;
    docker(&[
        "update".into(),
        "--memory".into(),
        bytes.to_string(),
        "--memory-swap".into(),
        bytes.to_string(),
        name.into(),
    ])
    .await?;
    if !limits_confirmed(
        &inspect(name).await?,
        bytes,
        capability.trim() == "true true",
    ) {
        return Err(fail("hard memory limit was not confirmed"));
    }
    Ok(())
}

fn ensure_live_cap_safe(container: &Value, bytes: u64) -> Result<(), Failure> {
    if container.pointer("/State/Running").and_then(Value::as_bool) != Some(true) {
        return Ok(());
    }
    let cap = container
        .pointer("/HostConfig/Memory")
        .and_then(Value::as_u64)
        .ok_or_else(|| fail("missing current memory cap"))?;
    if cap != 0 && bytes >= cap {
        return Ok(());
    }
    let pid = container
        .pointer("/State/Pid")
        .and_then(Value::as_u64)
        .filter(|p| *p > 0)
        .ok_or_else(|| fail("cannot inspect live memory before reducing its cap"))?;
    let cgroups = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .map_err(|_| fail("cannot inspect live container memory before reducing its cap"))?;
    let path = cgroups
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .ok_or_else(|| fail("live memory-cap reductions require readable cgroup v2 accounting"))?;
    let path = std::path::Path::new(path);
    if path
        .components()
        .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return Err(fail("container cgroup path is not in this host namespace"));
    }
    let used: u64 = std::fs::read_to_string(
        std::path::Path::new("/sys/fs/cgroup")
            .join(
                path.strip_prefix("/")
                    .map_err(|_| fail("invalid cgroup path"))?,
            )
            .join("memory.current"),
    )
    .map_err(|_| fail("cannot read live container memory usage"))?
    .trim()
    .parse()
    .map_err(|_| fail("invalid container memory usage"))?;
    if used
        .saturating_add(used / 4)
        .saturating_add(6 * 1024 * 1024)
        > bytes
    {
        return Err(fail("new memory cap is too close to live usage; deploy a new capped release rather than risking the serving container"));
    }
    Ok(())
}

fn check_cancel(cancel: &watch::Receiver<bool>) -> Result<(), Failure> {
    if *cancel.borrow() {
        Err(Failure::new(
            "cancelled",
            "scaling cancelled; tracked copies retained",
        ))
    } else {
        Ok(())
    }
}

struct PrivateEnv(std::path::PathBuf);
impl PrivateEnv {
    fn new(path: std::path::PathBuf, env: &BTreeMap<String, String>) -> Result<Self, Failure> {
        let guard = Self(path);
        let body: String = env.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
        write_private(&guard.0, body.as_bytes()).map_err(|e| fail(e.to_string()))?;
        Ok(guard)
    }
}
impl Drop for PrivateEnv {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_replica(
    run: &RunSpec<'_>,
    port: u16,
    container_port: u16,
    limits: &ResourceLimits,
    primary: &Value,
    cancel: &mut watch::Receiver<bool>,
    progress: &Progress,
) -> Result<(), Failure> {
    let mut args = container::create_args(run, port, container_port, Some(limits))?;
    let mut extra = vec![
        "--memory-swap".to_owned(),
        format!(
            "{}m",
            limits
                .memory_mb
                .ok_or_else(|| fail("missing replica memory cap"))?
        ),
    ];
    if let Some(parent) = primary
        .pointer("/HostConfig/CgroupParent")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        extra.extend(["--cgroup-parent".to_owned(), parent.to_owned()]);
    }
    if let Some(pids) = primary
        .pointer("/HostConfig/PidsLimit")
        .and_then(Value::as_i64)
    {
        extra.extend(["--pids-limit".to_owned(), pids.to_string()]);
    }
    args.splice(1..1, extra);
    let refs: Vec<_> = args.iter().map(String::as_str).collect();
    let env: Vec<_> = run
        .env
        .client_env
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let created = run_child(
        "docker",
        &refs,
        None,
        &env,
        Duration::from_secs(90),
        cancel,
        progress,
        None,
    )
    .await;
    if !created.success() {
        return Err(fail(
            "replica creation failed; its name is retained for reconciliation",
        ));
    }
    if let Some(network) = run.network {
        container::check_network(network)?;
        docker(&[
            "network".into(),
            "connect".into(),
            "--alias".into(),
            container::network_alias(run.service),
            network.into(),
            run.name.into(),
        ])
        .await?;
    }
    check_cancel(cancel)?;
    container::start(run.name, Duration::from_secs(90), cancel, progress).await
}

fn limits_confirmed(container: &Value, bytes: u64, swap_controller: bool) -> bool {
    container
        .pointer("/HostConfig/Memory")
        .and_then(Value::as_u64)
        == Some(bytes)
        && (!swap_controller
            || container
                .pointer("/HostConfig/MemorySwap")
                .and_then(Value::as_u64)
                == Some(bytes))
}

async fn docker(args: &[String]) -> Result<String, Failure> {
    let output = tokio::time::timeout(
        Duration::from_secs(45),
        tokio::process::Command::new("docker")
            .args(args)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| fail("Docker command timed out"))?
    .map_err(|_| fail("could not run Docker"))?;
    if !output.status.success() {
        return Err(fail(
            "Docker refused the scaling operation; inspect the local Docker daemon logs",
        ));
    }
    String::from_utf8(output.stdout).map_err(|_| fail("Docker returned invalid UTF-8"))
}
async fn inspect(name: &str) -> Result<Value, Failure> {
    inspect_args(&["container", "inspect", name]).await
}
async fn inspect_image(name: &str) -> Result<Value, Failure> {
    inspect_args(&["image", "inspect", name]).await
}
async fn inspect_args(args: &[&str]) -> Result<Value, Failure> {
    let raw = docker(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>()).await?;
    let mut values: Vec<Value> =
        serde_json::from_str(&raw).map_err(|_| fail("invalid Docker inspect response"))?;
    if values.len() != 1 {
        return Err(fail("ambiguous Docker inspect response"));
    }
    Ok(values.remove(0))
}

fn empty(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Bool(b) => !b,
        Value::Number(n) => n.as_i64() == Some(0),
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
    }
}

fn validate_clone(
    container: &Value,
    image: &Value,
    service: &str,
    release: &Release,
) -> Result<BTreeMap<String, String>, Failure> {
    let config = container
        .get("Config")
        .and_then(Value::as_object)
        .ok_or_else(|| fail("missing Config"))?;
    let host = container
        .get("HostConfig")
        .and_then(Value::as_object)
        .ok_or_else(|| fail("missing HostConfig"))?;
    if container
        .get("Mounts")
        .and_then(Value::as_array)
        .is_none_or(|a| !a.is_empty())
        || !config.get("Volumes").is_some_and(empty)
    {
        return Err(fail(
            "mounts and image-declared volumes cannot be replicated",
        ));
    }
    let labels = config
        .get("Labels")
        .and_then(Value::as_object)
        .ok_or_else(|| fail("missing managed labels"))?;
    if labels.get("com.serveros.managed").and_then(Value::as_str) != Some("true")
        || labels.get(container::APP_LABEL).and_then(Value::as_str) != Some(service)
    {
        return Err(fail("container is not this app's managed primary"));
    }
    for (name, value) in labels {
        if name != "com.serveros.managed"
            && name != container::APP_LABEL
            && image
                .pointer("/Config/Labels")
                .and_then(Value::as_object)
                .and_then(|m| m.get(name))
                != Some(value)
        {
            return Err(fail("custom runtime labels cannot be cloned exactly"));
        }
    }
    for (k, v) in labels {
        let marker = format!("{k}={}", v.as_str().unwrap_or("")).to_ascii_lowercase();
        if [
            "com.docker.compose",
            "com.docker.swarm",
            "worker",
            "scheduler",
            "cron",
            "database",
            "singleton",
        ]
        .iter()
        .any(|s| marker.contains(s))
        {
            return Err(fail(
                "Compose, Swarm, workers, schedules and local databases cannot scale",
            ));
        }
    }
    for arg in ["Entrypoint", "Cmd"].into_iter().flat_map(|field| {
        config
            .get(field)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
    }) {
        let arg = arg
            .as_str()
            .ok_or_else(|| fail("invalid command configuration"))?;
        let word = arg.rsplit('/').next().unwrap_or(arg).to_ascii_lowercase();
        if [
            "postgres",
            "mysqld",
            "mariadbd",
            "redis-server",
            "mongod",
            "celery",
            "sidekiq",
            "rq",
            "cron",
            "crond",
            "supervisord",
            "s6-svscan",
        ]
        .contains(&word.as_str())
            || matches!(word.as_str(), "worker" | "scheduler")
        {
            return Err(fail(
                "database, worker, scheduler and multi-process entrypoints cannot be replicated",
            ));
        }
    }
    for field in [
        "Entrypoint",
        "Cmd",
        "User",
        "WorkingDir",
        "Healthcheck",
        "StopSignal",
        "ExposedPorts",
        "Shell",
    ] {
        if config.get(field).unwrap_or(&Value::Null)
            != image
                .pointer(&format!("/Config/{field}"))
                .unwrap_or(&Value::Null)
        {
            return Err(fail(format!(
                "custom Config.{field} cannot be cloned safely"
            )));
        }
    }
    for field in ["OpenStdin", "StdinOnce", "Tty", "AttachStdin"] {
        if config.get(field).and_then(Value::as_bool) != Some(false) {
            return Err(fail(format!("interactive Config.{field} is unsupported")));
        }
    }
    if !image.pointer("/Config/Volumes").is_none_or(empty) {
        return Err(fail("image declares persistent volumes"));
    }
    let cport = format!(
        "{}/tcp",
        release
            .container_port
            .ok_or_else(|| fail("missing container port"))?
    );
    let expected_binding =
        serde_json::json!({ cport: [{"HostIp":"127.0.0.1", "HostPort":release.port.to_string()}] });
    if host.get("PortBindings") != Some(&expected_binding) {
        return Err(fail("only a single loopback HTTP port can be cloned"));
    }
    if host.get("Privileged").and_then(Value::as_bool) != Some(false) {
        return Err(fail("missing or privileged HostConfig"));
    }
    for (field, value) in host {
        let supported = match field.as_str() {
            "NetworkMode" => matches!(value.as_str(), Some("default" | "bridge")),
            "CgroupnsMode" | "IpcMode" => matches!(value.as_str(), Some("private" | "")),
            "ConsoleSize" => *value == serde_json::json!([0, 0]),
            "CgroupParent" => value
                .as_str()
                .is_some_and(|s| !s.contains(['\n', '\r', '\0'])),
            "PidsLimit" => value.is_null() || value.as_i64().is_some_and(|n| n >= -1),
            "Runtime" => matches!(value.as_str(), Some("runc" | "")),
            "RestartPolicy" => {
                value.get("Name").and_then(Value::as_str) == Some("unless-stopped")
                    && value.get("MaximumRetryCount").and_then(Value::as_u64) == Some(0)
            }
            "PortBindings" => true,
            "Memory" | "MemorySwap" | "NanoCpus" => value.as_i64().is_some_and(|n| n >= -1),
            "ShmSize" => value.as_u64() == Some(67_108_864),
            "ExtraHosts" => *value == serde_json::json!(["host.docker.internal:host-gateway"]),
            "MaskedPaths" | "ReadonlyPaths" => value
                .as_array()
                .is_some_and(|a| a.iter().all(Value::is_string)),
            "LogConfig" => value
                .get("Type")
                .and_then(Value::as_str)
                .is_some_and(|s| matches!(s, "json-file" | "local" | "")),
            _ => empty(value),
        };
        if !supported {
            return Err(fail(format!(
                "HostConfig.{field} is not a supported safe singleton setting"
            )));
        }
    }
    let networks = container
        .pointer("/NetworkSettings/Networks")
        .and_then(Value::as_object)
        .ok_or_else(|| fail("missing network inventory"))?;
    if !networks.contains_key("bridge")
        || networks
            .keys()
            .any(|n| n != "bridge" && Some(n.as_str()) != release.network.as_deref())
    {
        return Err(fail("unmanaged container networks cannot be replicated"));
    }
    let env = config
        .get("Env")
        .and_then(Value::as_array)
        .ok_or_else(|| fail("missing Config.Env"))?;
    let mut vars = BTreeMap::new();
    for value in env {
        let (name, value) = value
            .as_str()
            .and_then(|s| s.split_once('='))
            .ok_or_else(|| fail("invalid Config.Env"))?;
        if vars.insert(name.into(), value.into()).is_some() {
            return Err(fail("duplicate environment keys cannot be cloned exactly"));
        }
    }
    Ok(vars)
}

fn memory_limits_supported(capability: &str, swaps: Option<&str>) -> bool {
    match capability.trim() {
        "true true" => true,
        "true false" => swaps.is_some_and(|text| {
            let mut lines = text.lines();
            lines.next().is_some_and(|line| {
                line.split_whitespace()
                    .eq(["Filename", "Type", "Size", "Used", "Priority"])
            }) && lines.all(|line| line.trim().is_empty())
        }),
        _ => false,
    }
}

fn available_memory() -> Result<u64, Failure> {
    let available = mem_available(
        &std::fs::read_to_string("/proc/meminfo")
            .map_err(|_| fail("MemAvailable is unavailable"))?,
    )?;
    match std::fs::read_to_string("/sys/fs/cgroup/memory.max") {
        Ok(max) if max.trim() == "max" => Ok(available),
        Ok(max) => {
            let max: u64 = max
                .trim()
                .parse()
                .map_err(|_| fail("invalid cgroup memory limit"))?;
            let used: u64 = std::fs::read_to_string("/sys/fs/cgroup/memory.current")
                .map_err(|_| fail("missing cgroup memory usage"))?
                .trim()
                .parse()
                .map_err(|_| fail("invalid cgroup memory usage"))?;
            Ok(available.min(max.saturating_sub(used)))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(available),
        Err(_) => Err(fail("cannot read the host memory limit")),
    }
}

fn mem_available(text: &str) -> Result<u64, Failure> {
    let mut words = text
        .lines()
        .find_map(|l| l.strip_prefix("MemAvailable:"))
        .ok_or_else(|| fail("MemAvailable is missing"))?
        .split_whitespace();
    let n: u64 = words
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| fail("invalid MemAvailable"))?;
    if words.next() != Some("kB") || words.next().is_some() {
        return Err(fail("invalid MemAvailable units"));
    }
    n.checked_mul(1024)
        .ok_or_else(|| fail("MemAvailable overflow"))
}
async fn managed_memory_caps() -> Result<u64, Failure> {
    let ids = docker(&[
        "ps".into(),
        "-q".into(),
        "--filter".into(),
        "label=com.serveros.managed=true".into(),
    ])
    .await?;
    let mut sum = 0u64;
    for id in ids.split_whitespace() {
        let value = inspect(id).await?;
        let cap = value
            .pointer("/HostConfig/Memory")
            .and_then(Value::as_u64)
            .ok_or_else(|| fail("cannot inspect existing memory commitments"))?;
        sum = sum
            .checked_add(cap)
            .ok_or_else(|| fail("memory commitment overflow"))?;
    }
    Ok(sum)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Worker {
    pid: u32,
    start: String,
}
#[derive(Debug, Clone)]
pub(crate) struct DrainBarrier {
    workers: Option<Vec<Worker>>,
}
impl DrainBarrier {
    pub(crate) fn unknown() -> Self {
        Self { workers: None }
    }
    pub(crate) fn capture(proxy: &Proxy) -> Self {
        Self {
            workers: (proxy.backend == ProxyBackend::Nginx)
                .then(capture_workers)
                .flatten(),
        }
    }
}
fn process_start(pid: u32) -> std::io::Result<String> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    stat.rsplit_once(')')
        .and_then(|(_, s)| s.split_whitespace().nth(19))
        .map(str::to_string)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid process stat"))
}
fn capture_workers() -> Option<Vec<Worker>> {
    let mut workers = Vec::new();
    for entry in std::fs::read_dir("/proc").ok()? {
        let entry = entry.ok()?;
        let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse().ok()) else {
            continue;
        };
        let command = match std::fs::read(entry.path().join("cmdline")) {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        };
        if command.starts_with(b"nginx: worker process") {
            workers.push(Worker {
                pid,
                start: process_start(pid).ok()?,
            });
        }
    }
    (!workers.is_empty()).then_some(workers)
}
fn drained(workers: &Option<Vec<Worker>>) -> bool {
    workers.as_ref().is_some_and(|workers| {
        !workers.is_empty()
            && workers.iter().all(|w| match process_start(w.pid) {
                Ok(start) => start != w.start,
                Err(e) => e.kind() == std::io::ErrorKind::NotFound,
            })
    })
}
async fn reap(
    state: &State,
    inventory: &mut ScalingInventory,
    progress: &Progress,
) -> Result<(), Failure> {
    let until = Instant::now() + Duration::from_secs(30);
    while inventory.replicas.iter().any(|r| {
        r.phase == ReplicaPhase::Draining && r.drain_workers.is_some() && !drained(&r.drain_workers)
    }) && Instant::now() < until
    {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (_sender, mut never) = watch::channel(false);
    let mut removed = BTreeSet::new();
    let names = docker(&[
        "container".into(),
        "ls".into(),
        "--all".into(),
        "--format".into(),
        "{{.Names}}".into(),
    ])
    .await?;
    let names: BTreeSet<_> = names.lines().collect();
    for replica in &inventory.replicas {
        if !names.contains(replica.container.as_str()) {
            removed.insert(replica.container.clone());
            continue;
        }
        if replica.phase == ReplicaPhase::Draining && drained(&replica.drain_workers) {
            let inspected = inspect(&replica.container).await?;
            if inspected
                .pointer("/Config/Labels/com.serveros.managed")
                .and_then(Value::as_str)
                != Some("true")
                || inspected
                    .pointer("/Config/Labels/com.serveros.app")
                    .and_then(Value::as_str)
                    != Some(inventory.service.as_str())
            {
                return Err(fail(
                    "retained container ownership changed; refusing to stop it",
                ));
            }
            container::stop(
                &replica.container,
                Duration::from_secs(45),
                &mut never,
                progress,
            )
            .await?;
            if replica.remove_after_drain {
                docker(&["rm".into(), replica.container.clone()]).await?;
            }
            removed.insert(replica.container.clone());
        }
    }
    inventory
        .replicas
        .retain(|r| !removed.contains(&r.container));
    save(state, inventory)
}

/// Called after the singleton route is acknowledged and the new release is promoted.
/// Inventory is durable before stopping anything, including the superseded primary.
pub(crate) async fn finish_replacement(
    state: &State,
    service: &str,
    release: &Release,
    previous: Option<&Release>,
    barrier: DrainBarrier,
    progress: &Progress,
) -> Result<(), Failure> {
    let mut inventory = status(state, service)?;
    if !inventory.primary.is_empty()
        && inventory.primary != release.container
        && !inventory
            .replicas
            .iter()
            .any(|r| r.container == inventory.primary)
    {
        inventory.replicas.push(Replica {
            container: inventory.primary.clone(),
            port: inventory.primary_port,
            phase: ReplicaPhase::Draining,
            drain_workers: barrier.workers.clone(),
            remove_after_drain: false,
        });
    }
    inventory.primary = release.container.clone();
    inventory.primary_port = release.port;
    inventory.desired_replicas = 1;
    inventory
        .replicas
        .retain(|r| r.container != release.container);
    if let Some(old) =
        crate::deployer::to_drain(previous, &release.container).filter(|p| !p.is_compose())
    {
        if !inventory
            .replicas
            .iter()
            .any(|r| r.container == old.container)
        {
            inventory.replicas.push(Replica {
                container: old.container.clone(),
                port: old.port,
                phase: ReplicaPhase::Draining,
                drain_workers: barrier.workers.clone(),
                remove_after_drain: old.commit == release.commit,
            });
        }
    }
    for replica in &mut inventory.replicas {
        replica.phase = ReplicaPhase::Draining;
        replica.drain_workers = barrier.workers.clone();
    }
    save(state, &inventory)?;
    reap(state, &mut inventory, progress).await?;
    if !inventory.replicas.is_empty() {
        progress.line("old copies retained in scaling inventory: in-flight requests have not been proven drained").await;
    }
    Ok(())
}

pub(crate) fn retained(state: &State, service: &str, name: &str) -> bool {
    status(state, service)
        .map(|s| s.replicas.iter().any(|r| r.container == name))
        .unwrap_or(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (Value, Value, Release) {
        let config = serde_json::json!({"Volumes":null,"Labels":{"com.serveros.managed":"true","com.serveros.app":"shop"},"Env":["A=one=two"],"Cmd":["app"],"OpenStdin":false,"StdinOnce":false,"Tty":false,"AttachStdin":false});
        let c = serde_json::json!({"Config":config,"Mounts":[],"HostConfig":{"Privileged":false,"NetworkMode":"default","PortBindings":{"80/tcp":[{"HostIp":"127.0.0.1","HostPort":"20001"}]}},"NetworkSettings":{"Networks":{"bridge":{}}}});
        let image = serde_json::json!({"Config":{"Cmd":["app"]}});
        let r: Release = serde_json::from_value(serde_json::json!({"commit":"abc","image":"image","container":"primary","port":20001,"deployed_at":0,"status":"live","http":true,"container_port":80})).unwrap();
        (c, image, r)
    }
    #[test]
    fn clone_preserves_environment_values() {
        let (c, i, r) = fixture();
        assert_eq!(validate_clone(&c, &i, "shop", &r).unwrap()["A"], "one=two");
    }
    #[test]
    fn rejects_mounts_host_network_privilege_and_unknown_nondefaults() {
        for (pointer, value) in [
            ("/Mounts", serde_json::json!([{"Type":"bind"}])),
            ("/Config/Volumes", serde_json::json!({"/data":{}})),
            ("/HostConfig/Privileged", Value::Bool(true)),
            ("/HostConfig/NetworkMode", Value::String("host".into())),
            (
                "/HostConfig/Devices",
                serde_json::json!([{"PathOnHost":"/dev/sda"}]),
            ),
            ("/HostConfig/FutureDanger", Value::Bool(true)),
        ] {
            let (mut c, i, r) = fixture();
            if let Some(slot) = c.pointer_mut(pointer) {
                *slot = value;
            } else {
                c["HostConfig"][pointer.rsplit('/').next().unwrap()] = value;
            }
            assert!(validate_clone(&c, &i, "shop", &r).is_err(), "{pointer}");
        }
    }
    #[test]
    fn rejects_missing_safety_fields_and_custom_commands() {
        let (mut c, i, r) = fixture();
        c["HostConfig"]
            .as_object_mut()
            .unwrap()
            .remove("Privileged");
        assert!(validate_clone(&c, &i, "shop", &r).is_err());
        let (mut c, i, r) = fixture();
        c["Config"]["Cmd"] = serde_json::json!(["worker"]);
        assert!(validate_clone(&c, &i, "shop", &r).is_err());
    }
    #[test]
    fn rejects_compose_worker_and_database_labels() {
        for key in [
            "com.docker.compose.project",
            "app.worker",
            "app.database",
            "app.scheduler",
        ] {
            let (mut c, i, r) = fixture();
            c["Config"]["Labels"][key] = Value::String("yes".into());
            assert!(validate_clone(&c, &i, "shop", &r).is_err());
        }
    }
    #[test]
    fn memory_is_fail_closed() {
        assert_eq!(
            mem_available("MemTotal: 999 kB\nMemAvailable: 1024 kB\n").unwrap(),
            1_048_576
        );
        for text in [
            "MemFree: 100 kB",
            "MemAvailable: 4 MB",
            "MemAvailable: -4 kB",
            "MemAvailable: 18446744073709551615 kB",
        ] {
            assert!(mem_available(text).is_err());
        }
    }
    #[test]
    fn unknown_drain_is_never_safe() {
        assert!(!drained(&None));
        assert!(!drained(&Some(vec![])));
    }
    #[test]
    fn running_worker_is_not_drained() {
        let pid = std::process::id();
        let start = process_start(pid).unwrap();
        assert!(!drained(&Some(vec![Worker { pid, start }])));
    }
    #[test]
    fn settings_require_persisted_explicit_opt_in_and_valid_memory() {
        let state = State::in_memory().unwrap();
        assert!(!settings(&state, "shop").unwrap().stateless);
        let config = ScalingSettings {
            stateless: true,
            memory_mb: 128,
            policy: crate::scaling::ScalingPolicy {
                replica_memory_mb: Some(128),
                ..Default::default()
            },
        };
        configure(&state, "shop", &config).unwrap();
        assert!(settings(&state, "shop").unwrap().stateless);
        assert_eq!(
            settings(&state, "shop").unwrap().policy.replica_memory_mb,
            Some(128)
        );
        assert_eq!(services(&state).unwrap(), vec!["shop"]);
    }
    #[test]
    fn corrupt_inventory_fails_closed() {
        let state = State::in_memory().unwrap();
        state.kv_set("scale.inventory:shop", "{broken").unwrap();
        assert!(status(&state, "shop").is_err());
        assert!(retained(&state, "shop", "anything"));
    }
    #[test]
    fn decision_is_durable_with_inventory() {
        let state = State::in_memory().unwrap();
        decision(&state, "shop", 3, "refused", "no memory").unwrap();
        assert_eq!(
            status(&state, "shop")
                .unwrap()
                .last_decision
                .unwrap()
                .desired_replicas,
            3
        );
        assert!(state.kv_get("scale.decision:shop").unwrap().is_some());
    }
    #[test]
    fn missing_swap_controller_is_safe_only_when_host_has_no_swap() {
        assert!(memory_limits_supported("true true", None));
        assert!(memory_limits_supported(
            "true false",
            Some("Filename Type Size Used Priority\n")
        ));
        for swaps in [
            None,
            Some(""),
            Some("Filename Type Size Used Priority\n/dev/sda 1 1 1 1\n"),
        ] {
            assert!(!memory_limits_supported("true false", swaps));
        }
        assert!(!memory_limits_supported("false true", None));
    }
    #[test]
    fn private_ipc_console_and_cgroup_resource_defaults_are_safe() {
        let (mut c, i, r) = fixture();
        c["HostConfig"]["IpcMode"] = serde_json::json!("private");
        c["HostConfig"]["ConsoleSize"] = serde_json::json!([0, 0]);
        c["HostConfig"]["CgroupParent"] = serde_json::json!("/bounded-containers");
        c["HostConfig"]["PidsLimit"] = serde_json::json!(16384);
        assert!(validate_clone(&c, &i, "shop", &r).is_ok());
        c["HostConfig"]["IpcMode"] = serde_json::json!("host");
        assert!(validate_clone(&c, &i, "shop", &r).is_err());
    }
    #[test]
    fn cap_confirmation_does_not_claim_unsupported_swap_enforcement() {
        let c = serde_json::json!({"HostConfig":{"Memory":67108864,"MemorySwap":-1}});
        assert!(limits_confirmed(&c, 67108864, false));
        assert!(!limits_confirmed(&c, 67108864, true));
        assert!(!limits_confirmed(&c, 33554432, false));
    }
    #[test]
    fn changed_bounds_allow_only_strict_convergence() {
        assert!(within_or_converging(8, 7, 1, 3));
        assert!(within_or_converging(4, 3, 1, 3));
        assert!(!within_or_converging(8, 8, 1, 3));
        assert!(!within_or_converging(8, 9, 1, 3));
        assert!(within_or_converging(1, 2, 3, 5));
        assert!(!within_or_converging(2, 1, 3, 5));
        assert!(!within_or_converging(3, 2, 3, 5));
        assert!(within_or_converging(3, 5, 3, 5));
    }
    #[test]
    fn deployed_primary_inherits_persisted_memory_limit() {
        let state = State::in_memory().unwrap();
        let config = ScalingSettings {
            stateless: true,
            memory_mb: 128,
            ..Default::default()
        };
        configure(&state, "shop", &config).unwrap();
        assert_eq!(
            deployment_limits(&state, "shop", None)
                .unwrap()
                .unwrap()
                .memory_mb,
            Some(128)
        );
        let requested = ResourceLimits {
            cpu_millis: Some(500),
            memory_mb: Some(128),
        };
        assert_eq!(
            deployment_limits(&state, "shop", Some(&requested))
                .unwrap()
                .unwrap(),
            requested
        );
        let conflicting = ResourceLimits {
            cpu_millis: None,
            memory_mb: Some(256),
        };
        assert!(deployment_limits(&state, "shop", Some(&conflicting)).is_err());
    }
    #[test]
    fn increasing_a_live_hard_cap_does_not_require_unsafe_rss_guessing() {
        let c = serde_json::json!({"State":{"Running":true},"HostConfig":{"Memory":67108864}});
        assert!(ensure_live_cap_safe(&c, 134217728).is_ok());
        assert!(ensure_live_cap_safe(&c, 33554432).is_err());
    }
}
