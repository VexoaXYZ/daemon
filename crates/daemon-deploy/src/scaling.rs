//! Pure, fail-closed policy for opt-in horizontal scaling of stateless apps.
//!
//! The caller supplies per-replica CPU utilization normalized to its CPU limit,
//! invalidates samples when replica membership changes, and applies decisions
//! only after its own deployment/health checks. This module performs no I/O.

use serde::{Deserialize, Serialize};

pub const MAX_REPLICAS: u32 = 32;

/// Per-service settings persisted by the runtime. A raw JSON protocol boundary
/// keeps daemon-protocol independent of daemon-deploy.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScalingConfig {
    /// Explicit acknowledgement that concurrent copies share no local state.
    pub stateless: bool,
    /// Enforced memory limit for each replica; zero is never valid.
    pub memory_mb: u64,
    pub policy: ScalingPolicy,
}

impl ScalingConfig {
    pub fn validate(&self) -> Result<(), InvalidPolicy> {
        if !self.stateless {
            return Err(InvalidPolicy::StatelessAcknowledgement);
        }
        if self.memory_mb == 0 {
            return Err(InvalidPolicy::MemoryBudget);
        }
        if self
            .policy
            .replica_memory_mb
            .is_some_and(|budget| budget != self.memory_mb)
        {
            return Err(InvalidPolicy::MemoryBudget);
        }
        self.effective_policy().validate()
    }

    /// The same limit used to launch a replica is used for headroom checks.
    pub fn effective_policy(&self) -> ScalingPolicy {
        ScalingPolicy {
            replica_memory_mb: Some(self.memory_mb),
            ..self.policy.clone()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScalingPolicy {
    pub enabled: bool,
    pub min_replicas: u32,
    pub max_replicas: u32,
    pub scale_up_cpu_percent: f64,
    pub scale_down_cpu_percent: f64,
    pub scale_up_window_secs: u64,
    pub scale_down_window_secs: u64,
    pub scale_up_cooldown_secs: u64,
    pub scale_down_cooldown_secs: u64,
    pub max_sample_age_secs: u64,
    pub max_sample_gap_secs: u64,
    /// A hard per-replica memory budget, not its current idle RSS.
    pub replica_memory_mb: Option<u64>,
    pub memory_reserve_mb: u64,
}

impl Default for ScalingPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            min_replicas: 1,
            max_replicas: 1,
            scale_up_cpu_percent: 75.0,
            scale_down_cpu_percent: 25.0,
            scale_up_window_secs: 15,
            scale_down_window_secs: 300,
            scale_up_cooldown_secs: 30,
            scale_down_cooldown_secs: 300,
            max_sample_age_secs: 30,
            max_sample_gap_secs: 30,
            replica_memory_mb: None,
            memory_reserve_mb: 512,
        }
    }
}

impl ScalingPolicy {
    pub fn validate(&self) -> Result<(), InvalidPolicy> {
        if self.min_replicas == 0
            || self.max_replicas < self.min_replicas
            || self.max_replicas > MAX_REPLICAS
        {
            return Err(InvalidPolicy::ReplicaLimits);
        }
        if !self.scale_up_cpu_percent.is_finite()
            || !self.scale_down_cpu_percent.is_finite()
            || self.scale_down_cpu_percent <= 0.0
            || self.scale_down_cpu_percent >= self.scale_up_cpu_percent
            || self.scale_up_cpu_percent > 100.0
        {
            return Err(InvalidPolicy::CpuThresholds);
        }
        if self.scale_up_window_secs == 0
            || self.scale_down_window_secs <= self.scale_up_window_secs
            || self.scale_up_cooldown_secs == 0
            || self.scale_down_cooldown_secs < self.scale_up_cooldown_secs
            || self.max_sample_age_secs == 0
            || self.max_sample_gap_secs == 0
        {
            return Err(InvalidPolicy::Timing);
        }
        if self.replica_memory_mb == Some(0) {
            return Err(InvalidPolicy::MemoryBudget);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvalidPolicy {
    StatelessAcknowledgement,
    ReplicaLimits,
    CpuThresholds,
    Timing,
    MemoryBudget,
}

/// Inventory must positively confirm statelessness; absence of known blockers
/// alone is not enough. Include image-declared volumes and external schedulers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScalingSafety {
    pub stateless_confirmed: bool,
    pub persistent_volumes: bool,
    pub scheduled_tasks: bool,
    pub local_database: bool,
    pub singleton_processes: bool,
    pub compose: bool,
}

impl ScalingSafety {
    pub fn blockers(&self) -> Vec<SafetyBlocker> {
        let mut blockers = Vec::new();
        for (blocked, reason) in [
            (
                !self.stateless_confirmed,
                SafetyBlocker::StatelessNotConfirmed,
            ),
            (self.persistent_volumes, SafetyBlocker::PersistentVolumes),
            (self.scheduled_tasks, SafetyBlocker::ScheduledTasks),
            (self.local_database, SafetyBlocker::LocalDatabase),
            (self.singleton_processes, SafetyBlocker::SingletonProcesses),
            (self.compose, SafetyBlocker::Compose),
        ] {
            if blocked {
                blockers.push(reason);
            }
        }
        blockers
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetyBlocker {
    StatelessNotConfirmed,
    PersistentVolumes,
    ScheduledTasks,
    LocalDatabase,
    SingletonProcesses,
    Compose,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CpuSample {
    pub timestamp_secs: u64,
    /// Mean utilization across all healthy replicas, relative to their limits.
    pub utilization_percent: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemorySample {
    pub timestamp_secs: u64,
    /// Host available memory (including reclaimable cache), not free memory.
    pub available_mb: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ScalingSnapshot {
    pub current_replicas: u32,
    pub last_scaled_at_secs: Option<u64>,
    /// Ascending timestamps, covering the current replica membership only.
    pub cpu_samples: Vec<CpuSample>,
    pub memory: Option<MemorySample>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScalingAction {
    Hold,
    ScaleUp,
    ScaleDown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum ScalingReason {
    Disabled,
    InvalidPolicy { problem: InvalidPolicy },
    Unsafe { blockers: Vec<SafetyBlocker> },
    NoRunningReplicas,
    MissingCpuMetrics,
    InvalidCpuMetrics,
    StaleCpuMetrics,
    InsufficientCpuHistory,
    CpuWithinTarget,
    AtMaximum,
    AtMinimum,
    Cooldown { remaining_secs: u64 },
    ClockSkew,
    MissingMemoryBudget,
    MissingMemoryMetrics,
    StaleMemoryMetrics,
    InsufficientMemory { required_mb: u64, available_mb: u64 },
    MemoryCalculationOverflow,
    CpuHigh,
    CpuLow,
    BelowMinimum,
    AboveMaximum,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScalingDecision {
    pub action: ScalingAction,
    pub current_replicas: u32,
    pub desired_replicas: u32,
    pub reason: ScalingReason,
}

impl ScalingDecision {
    fn hold(current_replicas: u32, reason: ScalingReason) -> Self {
        Self {
            action: ScalingAction::Hold,
            current_replicas,
            desired_replicas: current_replicas,
            reason,
        }
    }
}

/// Evaluate once, without mutating history or starting/stopping a replica.
/// Missing, stale or incomplete telemetry never triggers a scaling operation.
pub fn evaluate(
    policy: &ScalingPolicy,
    safety: &ScalingSafety,
    snapshot: &ScalingSnapshot,
    now_secs: u64,
) -> ScalingDecision {
    let current = snapshot.current_replicas;
    let hold = |reason| ScalingDecision::hold(current, reason);
    if !policy.enabled {
        return hold(ScalingReason::Disabled);
    }
    if let Err(problem) = policy.validate() {
        return hold(ScalingReason::InvalidPolicy { problem });
    }
    let blockers = safety.blockers();
    if !blockers.is_empty() {
        return hold(ScalingReason::Unsafe { blockers });
    }
    if current == 0 {
        return hold(ScalingReason::NoRunningReplicas);
    }
    if snapshot
        .last_scaled_at_secs
        .is_some_and(|last| last > now_secs)
    {
        return hold(ScalingReason::ClockSkew);
    }
    if let Err(reason) = check_cpu(policy, snapshot, now_secs) {
        return hold(reason);
    }

    let (action, desired, reason) = if current < policy.min_replicas {
        (
            ScalingAction::ScaleUp,
            policy.min_replicas,
            ScalingReason::BelowMinimum,
        )
    } else if current > policy.max_replicas {
        (
            ScalingAction::ScaleDown,
            policy.max_replicas,
            ScalingReason::AboveMaximum,
        )
    } else if sustained(policy, snapshot, now_secs, true) {
        if current == policy.max_replicas {
            return hold(ScalingReason::AtMaximum);
        }
        (ScalingAction::ScaleUp, current + 1, ScalingReason::CpuHigh)
    } else if sustained(policy, snapshot, now_secs, false) {
        if current == policy.min_replicas {
            return hold(ScalingReason::AtMinimum);
        }
        (ScalingAction::ScaleDown, current - 1, ScalingReason::CpuLow)
    } else {
        let latest = snapshot.cpu_samples.last().expect("checked CPU samples");
        return hold(
            if latest.utilization_percent >= policy.scale_up_cpu_percent
                || latest.utilization_percent <= policy.scale_down_cpu_percent
            {
                ScalingReason::InsufficientCpuHistory
            } else {
                ScalingReason::CpuWithinTarget
            },
        );
    };

    let cooldown = if action == ScalingAction::ScaleUp {
        policy.scale_up_cooldown_secs
    } else {
        policy.scale_down_cooldown_secs
    };
    if let Some(last) = snapshot.last_scaled_at_secs {
        let elapsed = now_secs - last;
        if elapsed < cooldown {
            return hold(ScalingReason::Cooldown {
                remaining_secs: cooldown - elapsed,
            });
        }
    }
    if action == ScalingAction::ScaleUp {
        if let Err(reason) = check_memory(policy, snapshot, now_secs, desired - current) {
            return hold(reason);
        }
    }
    ScalingDecision {
        action,
        current_replicas: current,
        desired_replicas: desired,
        reason,
    }
}

fn check_cpu(
    policy: &ScalingPolicy,
    snapshot: &ScalingSnapshot,
    now: u64,
) -> Result<(), ScalingReason> {
    let samples = &snapshot.cpu_samples;
    let latest = samples.last().ok_or(ScalingReason::MissingCpuMetrics)?;
    if samples.iter().any(|sample| {
        sample.timestamp_secs > now
            || !sample.utilization_percent.is_finite()
            || !(0.0..=100.0).contains(&sample.utilization_percent)
    }) || samples
        .windows(2)
        .any(|pair| pair[0].timestamp_secs >= pair[1].timestamp_secs)
    {
        return Err(ScalingReason::InvalidCpuMetrics);
    }
    if now - latest.timestamp_secs > policy.max_sample_age_secs {
        return Err(ScalingReason::StaleCpuMetrics);
    }
    Ok(())
}

fn sustained(policy: &ScalingPolicy, snapshot: &ScalingSnapshot, now: u64, up: bool) -> bool {
    let window = if up {
        policy.scale_up_window_secs
    } else {
        policy.scale_down_window_secs
    };
    let Some(start) = now.checked_sub(window) else {
        return false;
    };
    if snapshot
        .last_scaled_at_secs
        .is_some_and(|last| last > start)
    {
        return false;
    }
    let samples = &snapshot.cpu_samples;
    let Some(first) = samples
        .iter()
        .rposition(|sample| sample.timestamp_secs <= start)
    else {
        return false;
    };
    let relevant = &samples[first..];
    if relevant.len() < 2
        || start - relevant[0].timestamp_secs > policy.max_sample_gap_secs
        || now - relevant.last().expect("nonempty samples").timestamp_secs
            > policy.max_sample_gap_secs
        || relevant.windows(2).any(|pair| {
            pair[1].timestamp_secs - pair[0].timestamp_secs > policy.max_sample_gap_secs
        })
    {
        return false;
    }
    relevant.iter().all(|sample| {
        if up {
            sample.utilization_percent >= policy.scale_up_cpu_percent
        } else {
            sample.utilization_percent <= policy.scale_down_cpu_percent
        }
    })
}

fn check_memory(
    policy: &ScalingPolicy,
    snapshot: &ScalingSnapshot,
    now: u64,
    additional: u32,
) -> Result<(), ScalingReason> {
    let budget = policy
        .replica_memory_mb
        .ok_or(ScalingReason::MissingMemoryBudget)?;
    let memory = snapshot.memory.ok_or(ScalingReason::MissingMemoryMetrics)?;
    if memory.timestamp_secs > now {
        return Err(ScalingReason::ClockSkew);
    }
    if now - memory.timestamp_secs > policy.max_sample_age_secs {
        return Err(ScalingReason::StaleMemoryMetrics);
    }
    let required_mb = budget
        .checked_mul(u64::from(additional))
        .and_then(|required| required.checked_add(policy.memory_reserve_mb))
        .ok_or(ScalingReason::MemoryCalculationOverflow)?;
    if memory.available_mb < required_mb {
        return Err(ScalingReason::InsufficientMemory {
            required_mb,
            available_mb: memory.available_mb,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_000;

    fn policy() -> ScalingPolicy {
        ScalingPolicy {
            enabled: true,
            max_replicas: 4,
            replica_memory_mb: Some(256),
            ..Default::default()
        }
    }

    fn safe() -> ScalingSafety {
        ScalingSafety {
            stateless_confirmed: true,
            ..Default::default()
        }
    }

    fn snapshot(cpu: f64) -> ScalingSnapshot {
        ScalingSnapshot {
            current_replicas: 2,
            cpu_samples: (700..=NOW)
                .step_by(5)
                .map(|timestamp_secs| CpuSample {
                    timestamp_secs,
                    utilization_percent: cpu,
                })
                .collect(),
            memory: Some(MemorySample {
                timestamp_secs: NOW,
                available_mb: 2048,
            }),
            ..Default::default()
        }
    }

    #[test]
    fn persisted_config_requires_explicit_acknowledgement_and_memory_limit() {
        let empty: ScalingConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(
            empty.validate(),
            Err(InvalidPolicy::StatelessAcknowledgement)
        );
        let mut config = ScalingConfig {
            stateless: true,
            ..empty
        };
        assert_eq!(config.validate(), Err(InvalidPolicy::MemoryBudget));
        config.memory_mb = 256;
        assert_eq!(config.validate(), Ok(()));
        assert_eq!(config.effective_policy().replica_memory_mb, Some(256));
        assert!(!config.effective_policy().enabled);
        config.policy.min_replicas = 0;
        assert_eq!(config.validate(), Err(InvalidPolicy::ReplicaLimits));
        config.policy = ScalingPolicy {
            replica_memory_mb: Some(512),
            ..Default::default()
        };
        assert_eq!(config.validate(), Err(InvalidPolicy::MemoryBudget));
        assert!(
            serde_json::from_str::<ScalingConfig>(r#"{"stateles":true,"memory_mb":256}"#).is_err()
        );
        assert!(serde_json::from_str::<ScalingConfig>(
            r#"{"stateless":true,"memory_mb":256,"policy":{"enable":true}}"#
        )
        .is_err());
        let valid = ScalingConfig {
            stateless: true,
            memory_mb: 256,
            policy: policy(),
        };
        assert_eq!(valid.validate(), Ok(()));
        assert_eq!(
            serde_json::from_value::<ScalingConfig>(serde_json::to_value(&valid).unwrap()).unwrap(),
            valid
        );
    }

    #[test]
    fn scaling_is_opt_in_and_serde_defaults_are_safe() {
        let default: ScalingPolicy = serde_json::from_str("{}").unwrap();
        assert_eq!(default, ScalingPolicy::default());
        assert_eq!(default.min_replicas, 1);
        assert_eq!(default.max_replicas, 1);
        assert_eq!(
            evaluate(&default, &safe(), &snapshot(90.0), NOW).reason,
            ScalingReason::Disabled
        );
        assert!(serde_json::from_str::<ScalingPolicy>(r#"{"enable":true}"#).is_err());
    }

    #[test]
    fn invalid_limits_thresholds_and_timing_fail_closed() {
        for policy in [
            ScalingPolicy {
                min_replicas: 0,
                ..policy()
            },
            ScalingPolicy {
                min_replicas: 5,
                ..policy()
            },
            ScalingPolicy {
                max_replicas: MAX_REPLICAS + 1,
                ..policy()
            },
            ScalingPolicy {
                scale_up_cpu_percent: f64::NAN,
                ..policy()
            },
            ScalingPolicy {
                scale_down_cpu_percent: 80.0,
                ..policy()
            },
            ScalingPolicy {
                scale_down_window_secs: 15,
                ..policy()
            },
            ScalingPolicy {
                scale_down_cooldown_secs: 1,
                ..policy()
            },
            ScalingPolicy {
                max_sample_gap_secs: 0,
                ..policy()
            },
            ScalingPolicy {
                replica_memory_mb: Some(0),
                ..policy()
            },
        ] {
            assert!(matches!(
                evaluate(&policy, &safe(), &snapshot(90.0), NOW).reason,
                ScalingReason::InvalidPolicy { .. }
            ));
        }
    }

    #[test]
    fn every_stateful_blocker_prevents_scaling_in_either_direction() {
        let cases = [
            (
                ScalingSafety::default(),
                SafetyBlocker::StatelessNotConfirmed,
            ),
            (
                ScalingSafety {
                    persistent_volumes: true,
                    ..safe()
                },
                SafetyBlocker::PersistentVolumes,
            ),
            (
                ScalingSafety {
                    scheduled_tasks: true,
                    ..safe()
                },
                SafetyBlocker::ScheduledTasks,
            ),
            (
                ScalingSafety {
                    local_database: true,
                    ..safe()
                },
                SafetyBlocker::LocalDatabase,
            ),
            (
                ScalingSafety {
                    singleton_processes: true,
                    ..safe()
                },
                SafetyBlocker::SingletonProcesses,
            ),
            (
                ScalingSafety {
                    compose: true,
                    ..safe()
                },
                SafetyBlocker::Compose,
            ),
        ];
        for (safety, blocker) in cases {
            for cpu in [10.0, 90.0] {
                let decision = evaluate(&policy(), &safety, &snapshot(cpu), NOW);
                assert_eq!(decision.action, ScalingAction::Hold);
                assert_eq!(
                    decision.reason,
                    ScalingReason::Unsafe {
                        blockers: vec![blocker]
                    }
                );
            }
        }
    }

    #[test]
    fn fast_up_slow_down_and_neutral_band() {
        let mut input = snapshot(90.0);
        input
            .cpu_samples
            .retain(|sample| sample.timestamp_secs >= NOW - 15);
        let up = evaluate(&policy(), &safe(), &input, NOW);
        assert_eq!(
            (up.action, up.desired_replicas, up.reason),
            (ScalingAction::ScaleUp, 3, ScalingReason::CpuHigh)
        );
        for sample in &mut input.cpu_samples {
            sample.utilization_percent = 10.0;
        }
        assert_eq!(
            evaluate(&policy(), &safe(), &input, NOW).reason,
            ScalingReason::InsufficientCpuHistory
        );
        let down = evaluate(&policy(), &safe(), &snapshot(10.0), NOW);
        assert_eq!(
            (down.action, down.desired_replicas, down.reason),
            (ScalingAction::ScaleDown, 1, ScalingReason::CpuLow)
        );
        assert_eq!(
            evaluate(&policy(), &safe(), &snapshot(50.0), NOW).reason,
            ScalingReason::CpuWithinTarget
        );
    }

    #[test]
    fn spikes_and_gaps_do_not_form_a_sustained_window() {
        let mut input = snapshot(90.0);
        input
            .cpu_samples
            .iter_mut()
            .find(|sample| sample.timestamp_secs == NOW - 5)
            .unwrap()
            .utilization_percent = 50.0;
        assert_eq!(
            evaluate(&policy(), &safe(), &input, NOW).action,
            ScalingAction::Hold
        );
        input = snapshot(10.0);
        input
            .cpu_samples
            .retain(|sample| !(800..850).contains(&sample.timestamp_secs));
        assert_eq!(
            evaluate(&policy(), &safe(), &input, NOW).reason,
            ScalingReason::InsufficientCpuHistory
        );
    }

    #[test]
    fn one_sample_cannot_establish_sustained_load() {
        let mut input = snapshot(90.0);
        input.cpu_samples = vec![CpuSample {
            timestamp_secs: NOW - 15,
            utilization_percent: 90.0,
        }];
        assert_eq!(
            evaluate(&policy(), &safe(), &input, NOW).reason,
            ScalingReason::InsufficientCpuHistory
        );
    }

    #[test]
    fn honors_replica_bounds_and_never_scales_to_zero() {
        let mut input = snapshot(90.0);
        input.current_replicas = 4;
        assert_eq!(
            evaluate(&policy(), &safe(), &input, NOW).reason,
            ScalingReason::AtMaximum
        );
        input = snapshot(10.0);
        input.current_replicas = 1;
        assert_eq!(
            evaluate(&policy(), &safe(), &input, NOW).reason,
            ScalingReason::AtMinimum
        );
        input.current_replicas = 0;
        assert_eq!(
            evaluate(&policy(), &safe(), &input, NOW).reason,
            ScalingReason::NoRunningReplicas
        );
        input.current_replicas = 8;
        assert_eq!(
            evaluate(&policy(), &safe(), &input, NOW).desired_replicas,
            4
        );
        input.current_replicas = 1;
        let p = ScalingPolicy {
            min_replicas: 3,
            ..policy()
        };
        assert_eq!(evaluate(&p, &safe(), &input, NOW).desired_replicas, 3);
    }

    #[test]
    fn cooldown_and_observation_history_restart_after_any_scale() {
        let mut input = snapshot(90.0);
        input.last_scaled_at_secs = Some(NOW - 20);
        assert_eq!(
            evaluate(&policy(), &safe(), &input, NOW).reason,
            ScalingReason::Cooldown { remaining_secs: 10 }
        );
        input.last_scaled_at_secs = Some(NOW - 30);
        assert_eq!(
            evaluate(&policy(), &safe(), &input, NOW).action,
            ScalingAction::ScaleUp
        );
        input.last_scaled_at_secs = Some(NOW - 10);
        assert_eq!(
            evaluate(&policy(), &safe(), &input, NOW).reason,
            ScalingReason::InsufficientCpuHistory
        );
        input.last_scaled_at_secs = Some(NOW + 1);
        assert_eq!(
            evaluate(&policy(), &safe(), &input, NOW).reason,
            ScalingReason::ClockSkew
        );
        input = snapshot(10.0);
        let p = ScalingPolicy {
            scale_down_cooldown_secs: 400,
            ..policy()
        };
        input.last_scaled_at_secs = Some(NOW - 300);
        assert_eq!(
            evaluate(&p, &safe(), &input, NOW).reason,
            ScalingReason::Cooldown {
                remaining_secs: 100
            }
        );
    }

    #[test]
    fn missing_stale_future_nonfinite_and_unordered_cpu_hold() {
        let mut input = snapshot(90.0);
        input.cpu_samples.clear();
        assert_eq!(
            evaluate(&policy(), &safe(), &input, NOW).reason,
            ScalingReason::MissingCpuMetrics
        );
        input = snapshot(90.0);
        assert_eq!(
            evaluate(&policy(), &safe(), &input, NOW + 31).reason,
            ScalingReason::StaleCpuMetrics
        );
        for value in [f64::NAN, f64::INFINITY, -1.0, 101.0] {
            input.cpu_samples.last_mut().unwrap().utilization_percent = value;
            assert_eq!(
                evaluate(&policy(), &safe(), &input, NOW).reason,
                ScalingReason::InvalidCpuMetrics
            );
        }
        input = snapshot(90.0);
        input.cpu_samples.last_mut().unwrap().timestamp_secs = NOW + 1;
        assert_eq!(
            evaluate(&policy(), &safe(), &input, NOW).reason,
            ScalingReason::InvalidCpuMetrics
        );
        input = snapshot(90.0);
        input.cpu_samples.swap(0, 1);
        assert_eq!(
            evaluate(&policy(), &safe(), &input, NOW).reason,
            ScalingReason::InvalidCpuMetrics
        );
        input = snapshot(90.0);
        input.cpu_samples.push(*input.cpu_samples.last().unwrap());
        assert_eq!(
            evaluate(&policy(), &safe(), &input, NOW).reason,
            ScalingReason::InvalidCpuMetrics
        );
    }

    #[test]
    fn memory_headroom_includes_reserve_and_all_new_replicas() {
        let mut input = snapshot(90.0);
        input.memory.as_mut().unwrap().available_mb = 767;
        assert_eq!(
            evaluate(&policy(), &safe(), &input, NOW).reason,
            ScalingReason::InsufficientMemory {
                required_mb: 768,
                available_mb: 767
            }
        );
        input.memory.as_mut().unwrap().available_mb = 768;
        assert_eq!(
            evaluate(&policy(), &safe(), &input, NOW).action,
            ScalingAction::ScaleUp
        );
        let p = ScalingPolicy {
            min_replicas: 4,
            ..policy()
        };
        assert_eq!(
            evaluate(&p, &safe(), &input, NOW).reason,
            ScalingReason::InsufficientMemory {
                required_mb: 1024,
                available_mb: 768
            }
        );
        let p = ScalingPolicy {
            replica_memory_mb: Some(u64::MAX),
            ..policy()
        };
        assert_eq!(
            evaluate(&p, &safe(), &input, NOW).reason,
            ScalingReason::MemoryCalculationOverflow
        );
    }

    #[test]
    fn up_requires_fresh_memory_and_budget_but_down_does_not() {
        let mut input = snapshot(90.0);
        let p = ScalingPolicy {
            replica_memory_mb: None,
            ..policy()
        };
        assert_eq!(
            evaluate(&p, &safe(), &input, NOW).reason,
            ScalingReason::MissingMemoryBudget
        );
        input.memory = None;
        assert_eq!(
            evaluate(&policy(), &safe(), &input, NOW).reason,
            ScalingReason::MissingMemoryMetrics
        );
        input.memory = Some(MemorySample {
            timestamp_secs: NOW - 31,
            available_mb: 2048,
        });
        assert_eq!(
            evaluate(&policy(), &safe(), &input, NOW).reason,
            ScalingReason::StaleMemoryMetrics
        );
        input.memory.as_mut().unwrap().timestamp_secs = NOW + 1;
        assert_eq!(
            evaluate(&policy(), &safe(), &input, NOW).reason,
            ScalingReason::ClockSkew
        );
        input = snapshot(10.0);
        input.memory = None;
        assert_eq!(
            evaluate(&p, &safe(), &input, NOW).action,
            ScalingAction::ScaleDown
        );
    }

    #[test]
    fn decisions_have_structured_serializable_reasons() {
        let decision = evaluate(&policy(), &ScalingSafety::default(), &snapshot(90.0), NOW);
        let json = serde_json::to_value(&decision).unwrap();
        assert_eq!(json["action"], "hold");
        assert_eq!(json["reason"]["code"], "unsafe");
        assert_eq!(json["reason"]["blockers"][0], "stateless_not_confirmed");
        assert_eq!(
            serde_json::from_value::<ScalingDecision>(json).unwrap(),
            decision
        );
    }
}
