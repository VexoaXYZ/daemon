//! Local telemetry for the scaling controller. Incomplete samples are never reused.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::Deserialize;
use tokio::process::Command;

async fn docker(args: &[String]) -> Option<String> {
    let output = tokio::time::timeout(
        Duration::from_secs(10),
        Command::new("docker")
            .args(args)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8(output.stdout).ok())
        .flatten()
}

/// CPU utilization relative to each container's available CPU capacity.
pub async fn sample_cpu(containers: &[String]) -> Option<f64> {
    if containers.is_empty() || containers.len() > crate::scaling::MAX_REPLICAS as usize {
        return None;
    }
    let mut inspect = vec![
        "inspect".into(), "--format".into(),
        "{{.Name}} {{.State.Running}} {{.HostConfig.NanoCpus}} {{.HostConfig.CpuQuota}} {{.HostConfig.CpuPeriod}} {{json .HostConfig.CpusetCpus}}".into(),
    ];
    inspect.extend_from_slice(containers);
    let capacity = parse_capacity(&docker(&inspect).await?, host_cpu_capacity())?;
    let mut stats = vec![
        "stats".into(),
        "--no-stream".into(),
        "--format".into(),
        "{{json .}}".into(),
    ];
    stats.extend_from_slice(containers);
    parse_cpu(&docker(&stats).await?, containers, &capacity)
}

fn host_cpu_capacity() -> f64 {
    std::thread::available_parallelism()
        .map(|n| n.get() as f64)
        .unwrap_or(1.0)
}

fn parse_capacity(text: &str, host_cpus: f64) -> Option<BTreeMap<String, f64>> {
    let mut capacities = BTreeMap::new();
    for line in text.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() != 6 || fields[1] != "true" {
            return None;
        }
        let nano: u64 = fields[2].parse().ok()?;
        let quota: i64 = fields[3].parse().ok()?;
        let period: u64 = fields[4].parse().ok()?;
        let mut capacity = host_cpus;
        if nano > 0 {
            capacity = capacity.min(nano as f64 / 1_000_000_000.0);
        }
        if quota > 0 {
            if period == 0 {
                return None;
            }
            capacity = capacity.min(quota as f64 / period as f64);
        }
        let cpuset: String = serde_json::from_str(fields[5]).ok()?;
        if !cpuset.is_empty() {
            capacity = capacity.min(cpuset_count(&cpuset)? as f64);
        }
        if !capacity.is_finite() || capacity <= 0.0 {
            return None;
        }
        if capacities
            .insert(fields[0].trim_start_matches('/').to_owned(), capacity)
            .is_some()
        {
            return None;
        }
    }
    Some(capacities)
}

fn cpuset_count(cpuset: &str) -> Option<u64> {
    let mut count = 0_u64;
    let mut last_end = None;
    for part in cpuset.split(',') {
        let (start, end) = match part.split_once('-') {
            Some((a, b)) => (a.parse::<u64>().ok()?, b.parse::<u64>().ok()?),
            None => {
                let n = part.parse::<u64>().ok()?;
                (n, n)
            }
        };
        if end < start || last_end.is_some_and(|last| start <= last) {
            return None;
        }
        count = count.checked_add(end.checked_sub(start)?.checked_add(1)?)?;
        last_end = Some(end);
    }
    Some(count)
}

fn parse_cpu(text: &str, containers: &[String], capacities: &BTreeMap<String, f64>) -> Option<f64> {
    #[derive(Deserialize)]
    struct Stat {
        #[serde(rename = "Name")]
        name: String,
        #[serde(rename = "CPUPerc")]
        cpu: String,
    }
    let mut samples = BTreeMap::new();
    for line in text.lines() {
        let stat: Stat = serde_json::from_str(line).ok()?;
        let raw: f64 = stat.cpu.strip_suffix('%')?.parse().ok()?;
        let value = raw / capacities.get(&stat.name)?;
        if !value.is_finite() || !(0.0..=101.0).contains(&value) {
            return None;
        }
        if samples.insert(stat.name, value.min(100.0)).is_some() {
            return None;
        }
    }
    if samples.len() != containers.len() || capacities.len() != containers.len() {
        return None;
    }
    let total: f64 = containers
        .iter()
        .map(|name| samples.get(name).copied())
        .collect::<Option<Vec<_>>>()?
        .iter()
        .sum();
    Some(total / containers.len() as f64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_requires_a_valid_sample_for_every_replica() {
        let names = vec!["a".into(), "b".into()];
        let capacity = parse_capacity(
            "/a true 500000000 0 0 \"\"\n/b true 0 100000 100000 \"\"",
            4.0,
        )
        .unwrap();
        let stats =
            "{\"Name\":\"a\",\"CPUPerc\":\"40.00%\"}\n{\"Name\":\"b\",\"CPUPerc\":\"60.00%\"}";
        assert_eq!(parse_cpu(stats, &names, &capacity), Some(70.0));
        assert_eq!(
            parse_cpu(stats.lines().next().unwrap(), &names, &capacity),
            None
        );
        assert_eq!(
            parse_cpu(&format!("{stats}\n{stats}"), &names, &capacity),
            None
        );
        assert_eq!(
            parse_cpu(&stats.replace("40.00", "NaN"), &names, &capacity),
            None
        );
        assert_eq!(
            parse_cpu(&stats.replace("40.00%", "--"), &names, &capacity),
            None
        );
    }

    #[test]
    fn stopped_or_unreadable_capacity_holds() {
        assert!(parse_capacity("/a false 0 0 0 \"\"", 2.0).is_none());
        assert!(parse_capacity("/a true 0 100 0 \"\"", 2.0).is_none());
        assert_eq!(
            parse_capacity("/a true 0 0 0 \"0-1,4\"", 8.0).unwrap()["a"],
            3.0
        );
        assert_eq!(cpuset_count("1-0"), None);
        assert_eq!(cpuset_count("0-2,2-4"), None);
    }
}

use daemon_jobs::{Failure, JobContext};
use daemon_state::{scaling::ScalingRecord, State};
use serde::Serialize;
use std::sync::{Arc, LazyLock};
use std::time::Instant;

use crate::deployer::{lock_app, lock_resources, try_lock_app};
use crate::scaling::{self, CpuSample, MemorySample, ScalingAction, ScalingSnapshot};
use crate::scaling_runtime::{
    self, ManualScaleRequest, ReplicaPhase, ScalingInventory, ScalingSettings,
};
use crate::{Deployer, ReleaseLedger};

static SETTINGS_LOCK: LazyLock<Arc<tokio::sync::Mutex<()>>> =
    LazyLock::new(|| Arc::new(tokio::sync::Mutex::new(())));
static CONTROLLER_EPOCH: LazyLock<String> = LazyLock::new(|| uuid::Uuid::new_v4().to_string());
const SERVICES_KEY: &str = "scale.services";

#[derive(Debug, Serialize)]
pub struct ScalingView {
    pub settings: ScalingSettings,
    pub inventory: ScalingInventory,
    pub decisions: Vec<ScalingRecord>,
}

#[derive(Default, Deserialize, Serialize)]
struct ControllerHistory {
    epoch: String,
    membership: Vec<String>,
    samples: Vec<CpuSample>,
}

fn failure(error: impl std::fmt::Display) -> Failure {
    Failure::new("autoscale", error.to_string())
}

fn read<T: serde::de::DeserializeOwned + Default>(state: &State, key: &str) -> Result<T, Failure> {
    state
        .kv_get(key)
        .map_err(failure)?
        .map(|raw| serde_json::from_str(&raw).map_err(failure))
        .transpose()
        .map(|value| value.unwrap_or_default())
}

fn write<T: Serialize>(state: &State, key: &str, value: &T) -> Result<(), Failure> {
    state
        .kv_set(key, &serde_json::to_string(value).map_err(failure)?)
        .map_err(failure)
}

fn record(state: &State, service: &str, value: serde_json::Value) -> Result<(), Failure> {
    state
        .record_scaling_decision(service, &value)
        .map(|_| ())
        .map_err(failure)
}

impl Deployer {
    pub fn scaling_services(&self) -> Result<Vec<String>, Failure> {
        let mut services: Vec<String> = read(&self.state, SERVICES_KEY)?;
        services.extend(self.pending_scaling_handoffs()?);
        services.sort();
        services.dedup();
        Ok(services)
    }

    pub fn scaling_view(&self, service: &str, before: Option<i64>) -> Result<ScalingView, Failure> {
        Ok(ScalingView {
            settings: scaling_runtime::settings(&self.state, service)?,
            inventory: self.scaling_status(service)?,
            decisions: self
                .state
                .scaling_decisions(service, before, 100)
                .map_err(failure)?,
        })
    }

    pub async fn configure_scaling(
        &self,
        ctx: &JobContext,
        service: &str,
        settings: ScalingSettings,
    ) -> Result<ScalingView, Failure> {
        let mut cancel = ctx.cancel.clone();
        let until = Instant::now() + ctx.timeout;
        let _app = lock_app(service, until, &mut cancel, &ctx.progress).await?;
        let _settings = tokio::select! {
            guard = Arc::clone(&SETTINGS_LOCK).lock_owned() => guard,
            _ = tokio::time::sleep_until(until.into()) => return Err(failure("settings lock timed out")),
            _ = crate::deployer::cancelled(&mut cancel) => return Err(failure("settings cancelled")),
        };
        if ReleaseLedger::new(&self.state).current(service).is_none() {
            return Err(failure(
                "only managed deployed applications can opt in to scaling",
            ));
        }
        settings
            .validate()
            .map_err(|error| failure(format!("invalid scaling settings: {error:?}")))?;
        record(
            &self.state,
            service,
            serde_json::json!({"source":"settings", "outcome":"requested", "reason":"operator updated scaling settings", "settings":settings}),
        )?;
        scaling_runtime::configure(&self.state, service, &settings)?;
        let mut services: Vec<String> = read(&self.state, SERVICES_KEY)?;
        if !services.iter().any(|name| name == service) {
            services.push(service.into());
            services.sort();
            write(&self.state, SERVICES_KEY, &services)?;
        }
        // A threshold change must not reuse observations collected for another policy.
        write(
            &self.state,
            &format!("scale.controller:{service}"),
            &ControllerHistory::default(),
        )?;
        self.scaling_view(service, None)
    }

    pub async fn autoscale(&self, ctx: &JobContext, service: &str) -> Result<ScalingView, Failure> {
        let result = async {
            if self.pending_scaling_handoffs()?.iter().any(|name| name == service) {
                record(
                    &self.state,
                    service,
                    serde_json::json!({"source":"automatic", "outcome":"reconciling", "reason":"interrupted deployment handoff"}),
                )?;
                self.reconcile_scaling_deployment(ctx, service).await?;
            }
            self.autoscale_inner(ctx, service).await
        }.await;
        if let Err(error) = &result {
            record(
                &self.state,
                service,
                serde_json::json!({"source":"automatic", "outcome":"refused_or_failed", "reason":error.message}),
            )?;
        }
        result
    }

    async fn autoscale_inner(
        &self,
        ctx: &JobContext,
        service: &str,
    ) -> Result<ScalingView, Failure> {
        let Some(_app) = try_lock_app(service) else {
            record(
                &self.state,
                service,
                serde_json::json!({"source":"automatic", "action":"hold", "reason":"deploy_rollback_or_scale_in_progress"}),
            )?;
            return self.scaling_view(service, None);
        };
        let until = Instant::now() + ctx.timeout;
        let mut cancel = ctx.cancel.clone();
        let settings = scaling_runtime::settings(&self.state, service)?;
        let inventory = self.scaling_status(service)?;
        let release = ReleaseLedger::new(&self.state)
            .current(service)
            .ok_or_else(|| failure("no live release; holding replicas steady"))?;
        let mut membership = vec![release.container.clone()];
        membership.extend(
            inventory
                .replicas
                .iter()
                .filter(|replica| replica.phase == ReplicaPhase::Active)
                .map(|replica| replica.container.clone()),
        );
        membership.sort();
        membership.dedup();
        let key = format!("scale.controller:{service}");
        let mut history: ControllerHistory = read(&self.state, &key)?;
        if history.epoch != *CONTROLLER_EPOCH || history.membership != membership {
            history = ControllerHistory {
                epoch: CONTROLLER_EPOCH.clone(),
                membership: membership.clone(),
                samples: Vec::new(),
            };
        }
        let now = u64::try_from(State::now()).map_err(failure)?;
        if settings.policy.enabled {
            match sample_cpu(&membership).await {
                Some(utilization_percent) => {
                    let sampled_at = u64::try_from(State::now()).map_err(failure)?;
                    if history
                        .samples
                        .last()
                        .is_none_or(|last| last.timestamp_secs < sampled_at)
                    {
                        history.samples.push(CpuSample {
                            timestamp_secs: sampled_at,
                            utilization_percent,
                        });
                    }
                }
                None => history.samples.clear(),
            }
        }
        let now = u64::try_from(State::now()).unwrap_or(now);
        let oldest = now.saturating_sub(
            settings
                .policy
                .scale_down_window_secs
                .saturating_add(settings.policy.max_sample_gap_secs),
        );
        history
            .samples
            .retain(|sample| sample.timestamp_secs >= oldest);
        if history.samples.len() > 2048 {
            history.samples.drain(..history.samples.len() - 2048);
        }
        write(&self.state, &key, &history)?;
        let snapshot = ScalingSnapshot {
            current_replicas: membership.len() as u32,
            last_scaled_at_secs: read::<Option<u64>>(
                &self.state,
                &format!("scale.last_changed:{service}"),
            )?,
            cpu_samples: history.samples,
            memory: available_memory_mb().map(|available_mb| MemorySample {
                timestamp_secs: now,
                available_mb,
            }),
        };
        let decision = scaling::evaluate(
            &settings.effective_policy(),
            &crate::scaling::ScalingSafety {
                stateless_confirmed: settings.stateless,
                ..Default::default()
            },
            &snapshot,
            now,
        );
        record(
            &self.state,
            service,
            serde_json::json!({"source":"automatic", "outcome":"evaluated", "decision":decision}),
        )?;
        if decision.action != ScalingAction::Hold {
            let _resources = lock_resources(until, &mut cancel).await?;
            let request = ManualScaleRequest {
                service: service.into(),
                replicas: decision.desired_replicas,
                domains: Vec::new(),
            };
            write(
                &self.state,
                &format!("scale.last_changed:{service}"),
                &Some(now),
            )?;
            let proxy = self.proxy();
            let result = tokio::select! {
                result = scaling_runtime::scale_locked(&self.paths, &self.state, &proxy, &request, &mut cancel, &ctx.progress) => result,
                _ = tokio::time::sleep_until(until.into()) => Err(failure("automatic scaling timed out; tracked copies retained")),
            };
            result?;
            record(
                &self.state,
                service,
                serde_json::json!({"source":"automatic", "outcome":"applied", "decision":decision}),
            )?;
        }
        self.scaling_view(service, None)
    }
}

fn available_memory_mb() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    let available = text
        .lines()
        .find_map(|line| line.strip_prefix("MemAvailable:"))?
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()?
        / 1024;
    let limit = std::fs::read_to_string("/sys/fs/cgroup/memory.max")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    let used = std::fs::read_to_string("/sys/fs/cgroup/memory.current")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    Some(match (limit, used) {
        (Some(limit), Some(used)) => available.min(limit.saturating_sub(used) / (1024 * 1024)),
        _ => available,
    })
}

#[cfg(test)]
mod controller_tests {
    use super::*;

    #[tokio::test]
    async fn early_failures_and_busy_apps_have_reasoned_decisions() {
        let root = tempfile::tempdir().unwrap();
        let state = Arc::new(State::in_memory().unwrap());
        let deployer = Deployer {
            paths: daemon_core::Paths::under(root.path()),
            state: Arc::clone(&state),
            proxy: std::sync::RwLock::new(crate::proxy::Proxy::default()),
            build_limits: crate::container::BuildLimits {
                cpu_percent: 100,
                memory_mb: 512,
            },
        };
        let (updates, _receiver) = tokio::sync::mpsc::channel(10);
        let (_sender, cancel) = tokio::sync::watch::channel(false);
        let id = uuid::Uuid::new_v4();
        let ctx = JobContext {
            id,
            command: serde_json::from_value(serde_json::json!({
                "actor": {"kind":"daemon", "name":"autoscaler"},
                "job": {"type":"autoscale", "service":"journal-test"}
            }))
            .unwrap(),
            progress: daemon_jobs::Progress::new(id, Arc::clone(&state), updates, vec![]),
            cancel,
            timeout: Duration::from_secs(5),
        };
        assert!(deployer.autoscale(&ctx, "journal-test").await.is_err());
        let records = state.scaling_decisions("journal-test", None, 10).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].decision["outcome"], "refused_or_failed");
        assert!(records[0].decision["reason"]
            .as_str()
            .unwrap()
            .contains("no live release"));

        let _guard = try_lock_app("journal-test").unwrap();
        deployer.autoscale(&ctx, "journal-test").await.unwrap();
        let records = state.scaling_decisions("journal-test", None, 10).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(
            records[0].decision["reason"],
            "deploy_rollback_or_scale_in_progress"
        );
        assert!(state
            .kv_get("scale.controller:journal-test")
            .unwrap()
            .is_none());
    }
}
