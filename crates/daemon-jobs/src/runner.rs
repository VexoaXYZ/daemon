use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use daemon_protocol::{Command, Job, JobState, JobUpdate, PanelMode};
use daemon_state::{JobStatus, State};
use tokio::sync::{mpsc, watch};
use tracing::{info, warn};
use uuid::Uuid;

use crate::progress::Progress;
use crate::Failure;

pub struct JobContext {
    pub id: Uuid,
    pub command: Command,
    pub progress: Progress,
    pub cancel: watch::Receiver<bool>,
    pub timeout: Duration,
}

pub type HandlerFuture = Pin<Box<dyn Future<Output = Result<serde_json::Value, Failure>> + Send>>;

pub trait Handler: Send + Sync + 'static {
    fn handle(&self, ctx: JobContext) -> HandlerFuture;

    /// Values to keep out of the job as state.db records it: each is
    /// replaced wherever it is a whole value, and scrubbed from longer text.
    fn known_secrets(&self, _job: &Job) -> Vec<String> {
        Vec::new()
    }

    /// Values to scrub from the job's log wherever they turn up. Without
    /// a list of its own, a job's known secrets of 8 characters or more.
    fn log_secrets(&self, job: &Job) -> Vec<String> {
        daemon_core::redact::long_values(self.known_secrets(job))
    }
}

pub struct Runner {
    state: Arc<State>,
    handler: Arc<dyn Handler>,
    updates: mpsc::Sender<JobUpdate>,
    default_timeout: Duration,
    running: Arc<Mutex<HashMap<Uuid, watch::Sender<bool>>>>,
    mode: Arc<Mutex<PanelMode>>,
}

impl Runner {
    pub fn new(
        state: Arc<State>,
        handler: Arc<dyn Handler>,
        updates: mpsc::Sender<JobUpdate>,
        default_timeout: Duration,
    ) -> Self {
        Self {
            state,
            handler,
            updates,
            default_timeout,
            running: Arc::default(),
            mode: Arc::new(Mutex::new(PanelMode::Managed)),
        }
    }

    pub fn set_mode(&self, mode: PanelMode) {
        *self.mode.lock().unwrap_or_else(|p| p.into_inner()) = mode;
    }

    pub fn running_count(&self) -> usize {
        self.running.lock().unwrap_or_else(|p| p.into_inner()).len()
    }

    pub async fn submit(&self, id: Uuid, command: Command) {
        let secrets = self.handler.known_secrets(&command.job);
        let log_secrets = self.handler.log_secrets(&command.job);
        let payload = recorded_payload(&command.job, &secrets);
        let actor = format!("{:?} {}", command.actor.kind, command.actor.name).to_lowercase();
        let kind = job_kind(&command.job);

        let fresh = match self.state.record_job(id, &actor, kind, &payload) {
            Ok(fresh) => fresh,
            Err(e) => {
                warn!(error = %e, "could not record job; refusing rather than running unrecorded");
                self.terminal(
                    id,
                    JobState::Refused,
                    None,
                    Some(Failure::new(
                        "ledger",
                        format!("state.db is not writable: {e}"),
                    )),
                )
                .await;
                return;
            }
        };

        if !fresh {
            self.replay(id).await;
            return;
        }

        let _ = self
            .updates
            .send(JobUpdate {
                job_id: id,
                state: JobState::Accepted,
                phase: None,
                progress: None,
                log: vec![],
                result: None,
                error: None,
            })
            .await;

        let read_only = matches!(
            *self.mode.lock().unwrap_or_else(|p| p.into_inner()),
            PanelMode::ReadOnly
        );

        if read_only && mutates(&command.job) {
            self.terminal(
                id,
                JobState::Refused,
                None,
                Some(
                    Failure::new("policy", "this machine is in read-only mode")
                        .with_next_step("Turn off read-only mode for this machine in the panel."),
                ),
            )
            .await;
            return;
        }

        let timeout = command
            .timeout_secs
            .map(Duration::from_secs)
            .unwrap_or(self.default_timeout);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        self.running
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(id, cancel_tx);

        let progress = Progress::new(
            id,
            Arc::clone(&self.state),
            self.updates.clone(),
            log_secrets,
        );
        let held = progress.clone();
        let ctx = JobContext {
            id,
            command,
            progress,
            cancel: cancel_rx,
            timeout,
        };
        let handler = Arc::clone(&self.handler);
        let state = Arc::clone(&self.state);
        let updates = self.updates.clone();
        let running = Arc::clone(&self.running);

        let _ = state.start_job(id);
        info!(job = %id, kind, "job started");

        tokio::spawn(async move {
            let outcome = tokio::time::timeout(timeout, handler.handle(ctx)).await;
            running
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&id);

            let (status, result, error) = match outcome {
                Ok(Ok(value)) => (JobState::Succeeded, Some(value), None),
                Ok(Err(failure)) if failure.phase == "cancelled" => (JobState::Cancelled, None, Some(failure)),
                Ok(Err(failure)) => (JobState::Failed, None, Some(failure)),
                Err(_) => (JobState::TimedOut, None, Some(Failure::new("timeout", format!("gave up after {timeout:?}")).with_next_step("Retry; if it keeps timing out, raise limits.job_timeout_secs in daemon.toml."))),
            };

            held.flush().await;
            let error = error.map(|failure| scrubbed(failure, &held));
            finish(&state, &updates, id, status, result, error).await;
        });
    }

    pub fn cancel(&self, id: Uuid) -> bool {
        match self
            .running
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&id)
        {
            Some(tx) => tx.send(true).is_ok(),
            None => false,
        }
    }

    async fn replay(&self, id: Uuid) {
        let Ok(Some(record)) = self.state.job(id) else {
            return;
        };

        let (state, result, error) = match record.status {
            JobStatus::Accepted | JobStatus::Running => (JobState::Running, None, None),
            JobStatus::Succeeded => (
                JobState::Succeeded,
                record
                    .result
                    .as_deref()
                    .and_then(|r| serde_json::from_str(r).ok()),
                None,
            ),
            JobStatus::Failed => (
                JobState::Failed,
                None,
                record
                    .error
                    .as_deref()
                    .and_then(|e| serde_json::from_str(e).ok()),
            ),
            JobStatus::TimedOut => (
                JobState::TimedOut,
                None,
                record
                    .error
                    .as_deref()
                    .and_then(|e| serde_json::from_str(e).ok()),
            ),
            JobStatus::Refused => (
                JobState::Refused,
                None,
                record
                    .error
                    .as_deref()
                    .and_then(|e| serde_json::from_str(e).ok()),
            ),
            JobStatus::Cancelled => (JobState::Cancelled, None, None),
        };

        info!(job = %id, ?state, "re-delivered job answered from the ledger");
        let _ = self
            .updates
            .send(JobUpdate {
                job_id: id,
                state,
                phase: record.phase,
                progress: None,
                log: vec![],
                result,
                error,
            })
            .await;
    }

    async fn terminal(
        &self,
        id: Uuid,
        status: JobState,
        result: Option<serde_json::Value>,
        error: Option<Failure>,
    ) {
        finish(&self.state, &self.updates, id, status, result, error).await;
    }

    pub async fn close_unfinished(&self, reason: &str) -> usize {
        let Ok(unfinished) = self.state.unfinished_jobs() else {
            return 0;
        };
        let count = unfinished.len();

        for record in unfinished {
            let failure = Failure::new(
                "interrupted",
                format!("the daemon {reason} while this job was {:?}", record.status)
                    .to_lowercase(),
            )
            .with_next_step("Check the service's state, then retry the job.");
            finish(
                &self.state,
                &self.updates,
                record.id,
                JobState::Failed,
                None,
                Some(failure),
            )
            .await;
        }

        count
    }
}

/// A failure as state.db keeps it and the panel gets it: every field
/// scrubbed as the job's log is, whoever wrote it, so a message or an
/// output tail built from a command's output keeps no value either.
fn scrubbed(failure: Failure, progress: &Progress) -> Failure {
    Failure {
        phase: failure.phase,
        message: progress.scrub(&failure.message),
        output_tail: failure
            .output_tail
            .iter()
            .map(|line| progress.scrub(line))
            .collect(),
        next_step: failure.next_step.map(|step| progress.scrub(&step)),
    }
}

/// The job as state.db keeps it: a setting, token or password the handler
/// knows of is replaced wherever it is a whole value, and scrubbed from
/// longer text as the log is, so it never rests on disk.
fn recorded_payload(job: &Job, secrets: &[String]) -> String {
    fn scrub(value: &mut serde_json::Value, whole: &[&str], within: &[&str]) {
        match value {
            serde_json::Value::String(s) => {
                *s = if !s.is_empty() && whole.contains(&s.as_str()) {
                    daemon_core::redact::REDACTED.to_string()
                } else {
                    daemon_core::redact::redact_known(s, within)
                };
            }
            serde_json::Value::Array(items) => {
                items.iter_mut().for_each(|v| scrub(v, whole, within))
            }
            serde_json::Value::Object(map) => {
                map.values_mut().for_each(|v| scrub(v, whole, within))
            }
            _ => {}
        }
    }

    let mut value = serde_json::to_value(job).unwrap_or_default();
    let whole: Vec<&str> = secrets.iter().map(String::as_str).collect();
    // Inside longer text only the longer ones: a short value (a port) is
    // too likely to be part of something else.
    let within: Vec<&str> = whole.iter().copied().filter(|s| s.len() >= 8).collect();
    scrub(&mut value, &whole, &within);
    value.to_string()
}

async fn finish(
    state: &State,
    updates: &mpsc::Sender<JobUpdate>,
    id: Uuid,
    status: JobState,
    result: Option<serde_json::Value>,
    error: Option<Failure>,
) {
    let ledger_status = match status {
        JobState::Succeeded => JobStatus::Succeeded,
        JobState::TimedOut => JobStatus::TimedOut,
        JobState::Refused => JobStatus::Refused,
        JobState::Cancelled => JobStatus::Cancelled,
        _ => JobStatus::Failed,
    };
    let error_json = error
        .as_ref()
        .map(|e| serde_json::to_string(&e.clone().into_protocol()).unwrap_or_default());
    let result_json = result.as_ref().map(|r| r.to_string());

    let _ = state.finish_job(
        id,
        ledger_status,
        result_json.as_deref(),
        error_json.as_deref(),
    );

    match &error {
        Some(e) => info!(job = %id, ?status, phase = %e.phase, "job finished: {}", e.message),
        None => info!(job = %id, ?status, "job finished"),
    }

    let _ = updates
        .send(JobUpdate {
            job_id: id,
            state: status,
            phase: error.as_ref().map(|e| e.phase.clone()),
            progress: None,
            log: vec![],
            result,
            error: error.map(Failure::into_protocol),
        })
        .await;
}

pub fn job_kind(job: &Job) -> &'static str {
    match job {
        Job::Discover => "discover",
        Job::Facts => "facts",
        Job::ServiceAction { .. } => "service_action",
        Job::ServiceLogs { .. } => "service_logs",
        Job::ServiceInspect { .. } => "service_inspect",
        Job::ReadFile { .. } => "read_file",
        Job::WriteFile { .. } => "write_file",
        Job::ListDir { .. } => "list_dir",
        Job::DeleteFile { .. } => "delete_file",
        Job::Chmod { .. } => "chmod",
        Job::Chown { .. } => "chown",
        Job::Deploy(_) => "deploy",
        Job::Release(_) => "release",
        Job::Rollback { .. } => "rollback",
        Job::Scale { .. } => "scale",
        Job::Upstreams { .. } => "upstreams",
        Job::Retire { .. } => "retire",
        Job::Backup { .. } => "backup",
        Job::BackupTo { .. } => "backup_to",
        Job::BackupReceiver { .. } => "backup_receiver",
        Job::Restore { .. } => "restore",
        Job::PackageUpdates { .. } => "package_updates",
        Job::PackageInstall { .. } => "package_install",
        Job::PackageInstallVersions { .. } => "package_install_versions",
        Job::PackageAdd { .. } => "package_add",
        Job::PackageHold { .. } => "package_hold",
        Job::RestartStale { .. } => "restart_stale",
        Job::Reboot => "reboot",
        Job::FirewallRule { .. } => "firewall_rule",
        Job::SshKey { .. } => "ssh_key",
        Job::Adopt { .. } => "adopt",
        Job::Unadopt { .. } => "unadopt",
        Job::ServiceExec { .. } => "service_exec",
        Job::AgentRun { .. } => "agent_run",
        Job::ServerlessBuild(_) => "serverless_build",
        Job::DatabaseQuery { .. } => "database_query",
        Job::ServiceRemove { .. } => "service_remove",
        Job::ServiceRepair { .. } => "service_repair",
        Job::OpenTerminal { .. } => "open_terminal",
        Job::TailLogs { .. } => "tail_logs",
        Job::DeployKey { .. } => "deploy_key",
        Job::ResolveRef { .. } => "resolve_ref",
        Job::RepoInspect { .. } => "repo_inspect",
        Job::DockerInstall => "docker_install",
        Job::Snapshots { .. } => "snapshots",
        Job::DiskUsage { .. } => "disk_usage",
        Job::ServiceClone { .. } => "service_clone",
        Job::Network(_) => "network",
        Job::Tunnel { .. } => "tunnel",
        Job::SiteOptions { .. } => "site_options",
        Job::Traffic { .. } => "traffic",
        Job::TrafficTiming { .. } => "traffic_timing",
        Job::TrafficLogging { .. } => "traffic_logging",
        Job::TrafficSource { .. } => "traffic_source",
        Job::DockerResources => "docker_resources",
        Job::DockerPrune { .. } => "docker_prune",
        Job::ImageUpdate { .. } => "image_update",
        Job::ImagePackages { .. } => "image_packages",
        Job::CloneReceiver { .. } => "clone_receiver",
        Job::CloneSend { .. } => "clone_send",
        Job::CloneApply { .. } => "clone_apply",
        Job::CloneStop { .. } => "clone_stop",
        Job::CloneStart { .. } => "clone_start",
        Job::CloneCleanup { .. } => "clone_cleanup",
    }
}

pub fn mutates(job: &Job) -> bool {
    !matches!(
        job,
        Job::Discover
            | Job::Facts
            | Job::ServiceLogs { .. }
            | Job::ServiceInspect { .. }
            | Job::ReadFile { .. }
            | Job::ListDir { .. }
            | Job::TailLogs { .. }
            | Job::PackageUpdates { apply: false, .. }
            | Job::TrafficTiming { apply: false, .. }
            | Job::TrafficLogging { apply: false, .. }
            | Job::Snapshots { .. }
            | Job::DiskUsage { .. }
            | Job::ResolveRef { .. }
            | Job::RepoInspect { .. }
            | Job::DockerResources
            | Job::ImagePackages { .. }
    )
}

#[cfg(test)]
mod tests {
    use daemon_protocol::{Actor, ActorKind};

    use super::*;

    struct EchoHandler;

    impl Handler for EchoHandler {
        fn handle(&self, ctx: JobContext) -> HandlerFuture {
            Box::pin(async move {
                match ctx.command.job {
                    Job::Discover => {
                        ctx.progress.phase("scanning", Some(50)).await;
                        Ok(serde_json::json!({"services": 2}))
                    }
                    Job::Facts => {
                        Err(Failure::new("facts", "procfs missing")
                            .with_output(vec!["boom".into()]))
                    }
                    Job::DockerInstall => {
                        // As a deploy takes in values fetched from OpenBao.
                        ctx.progress
                            .add_secrets(["example pass phrase".into(), "zq7".into()]);
                        ctx.progress
                            .line("password: example pass phrase rejected for zq7")
                            .await;
                        Err(
                            Failure::new("login", "login as zq7 failed: example pass phrase")
                                .with_output(vec![
                                    "Step 1/2 : RUN login".into(),
                                    "password: example pass phrase rejected".into(),
                                ]),
                        )
                    }
                    Job::Reboot => {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                        Ok(serde_json::Value::Null)
                    }
                    _ => Ok(serde_json::Value::Null),
                }
            })
        }
    }

    fn command(job: Job) -> Command {
        Command {
            actor: Actor {
                kind: ActorKind::User,
                name: "dylan@serveros.com".into(),
                id: None,
                via: None,
                client: None,
                tool: None,
                call: None,
            },
            confirmed: true,
            timeout_secs: None,
            job,
        }
    }

    async fn collect_until_terminal(rx: &mut mpsc::Receiver<JobUpdate>) -> Vec<JobUpdate> {
        let mut updates = Vec::new();
        while let Some(update) = rx.recv().await {
            let terminal = update.state.is_terminal();
            updates.push(update);
            if terminal {
                break;
            }
        }
        updates
    }

    #[tokio::test]
    async fn runs_a_job_and_replays_it_on_redelivery() {
        let state = Arc::new(State::in_memory().unwrap());
        let (tx, mut rx) = mpsc::channel(64);
        let runner = Runner::new(
            Arc::clone(&state),
            Arc::new(EchoHandler),
            tx,
            Duration::from_secs(5),
        );
        let id = Uuid::new_v4();

        runner.submit(id, command(Job::Discover)).await;
        let updates = collect_until_terminal(&mut rx).await;

        assert_eq!(updates[0].state, JobState::Accepted);
        assert!(updates
            .iter()
            .any(|u| u.phase.as_deref() == Some("scanning")));
        assert_eq!(updates.last().unwrap().state, JobState::Succeeded);
        assert_eq!(
            updates.last().unwrap().result,
            Some(serde_json::json!({"services": 2}))
        );

        runner.submit(id, command(Job::Discover)).await;
        let replay = rx.recv().await.unwrap();

        assert_eq!(replay.state, JobState::Succeeded);
        assert_eq!(replay.result, Some(serde_json::json!({"services": 2})));
        assert_eq!(state.job(id).unwrap().unwrap().status, JobStatus::Succeeded);
    }

    #[tokio::test]
    async fn failures_name_the_phase_and_carry_output() {
        let state = Arc::new(State::in_memory().unwrap());
        let (tx, mut rx) = mpsc::channel(64);
        let runner = Runner::new(state, Arc::new(EchoHandler), tx, Duration::from_secs(5));

        runner.submit(Uuid::new_v4(), command(Job::Facts)).await;
        let updates = collect_until_terminal(&mut rx).await;
        let last = updates.last().unwrap();

        assert_eq!(last.state, JobState::Failed);
        let error = last.error.as_ref().unwrap();
        assert_eq!(error.phase, "facts");
        assert_eq!(error.output_tail, vec!["boom"]);
    }

    #[tokio::test]
    async fn failures_keep_no_known_values_in_the_update_or_state_db() {
        let state = Arc::new(State::in_memory().unwrap());
        let (tx, mut rx) = mpsc::channel(64);
        let runner = Runner::new(
            Arc::clone(&state),
            Arc::new(EchoHandler),
            tx,
            Duration::from_secs(5),
        );
        let id = Uuid::new_v4();

        runner.submit(id, command(Job::DockerInstall)).await;
        let updates = collect_until_terminal(&mut rx).await;
        let error = updates.last().unwrap().error.clone().unwrap();
        let logged: Vec<String> = updates.iter().flat_map(|u| u.log.clone()).collect();

        assert_eq!(logged, ["password: [redacted] rejected for [redacted]"]);
        assert_eq!(error.message, "login as [redacted] failed: [redacted]");
        assert_eq!(
            error.output_tail,
            ["Step 1/2 : RUN login", "password: [redacted] rejected"]
        );
        let record = state.job(id).unwrap().unwrap();
        for stored in [record.log, record.error.unwrap()] {
            assert!(!stored.contains("pass phrase"), "{stored}");
            assert!(!stored.contains("zq7"), "{stored}");
        }
    }

    #[tokio::test]
    async fn slow_jobs_time_out_and_read_only_refuses_mutations() {
        let state = Arc::new(State::in_memory().unwrap());
        let (tx, mut rx) = mpsc::channel(64);
        let runner = Runner::new(state, Arc::new(EchoHandler), tx, Duration::from_millis(200));

        runner.submit(Uuid::new_v4(), command(Job::Reboot)).await;
        assert_eq!(
            collect_until_terminal(&mut rx).await.last().unwrap().state,
            JobState::TimedOut
        );

        runner.set_mode(PanelMode::ReadOnly);
        runner.submit(Uuid::new_v4(), command(Job::Reboot)).await;
        let updates = collect_until_terminal(&mut rx).await;
        assert_eq!(updates.last().unwrap().state, JobState::Refused);

        let network = Job::Network(Box::new(daemon_protocol::NetworkSpec {
            network: "p7k2q9".into(),
            action: daemon_protocol::NetworkAction::Down,
            address: None,
            listen_port: None,
            peers: vec![],
            expose: vec![],
        }));
        assert!(mutates(&network));
        runner.submit(Uuid::new_v4(), command(network)).await;
        assert_eq!(
            collect_until_terminal(&mut rx).await.last().unwrap().state,
            JobState::Refused
        );

        // Every step of copying a machine changes one.
        for job in [
            Job::CloneReceiver {
                public_key: "ssh-ed25519 AAAA".into(),
            },
            Job::CloneSend {
                host: "203.0.113.9".into(),
                port: 22,
                user: None,
                private_key: "k".into(),
                host_key: "ssh-ed25519 AAAA".into(),
                final_round: false,
            },
            Job::CloneApply { reboot: false },
            Job::CloneStop { disable: false },
            Job::CloneStart { units: vec![] },
            Job::CloneCleanup {
                public_key: "ssh-ed25519 AAAA".into(),
            },
        ] {
            assert!(mutates(&job), "{}", job_kind(&job));
            assert!(job_kind(&job).starts_with("clone_"));
            runner.submit(Uuid::new_v4(), command(job)).await;
            assert_eq!(
                collect_until_terminal(&mut rx).await.last().unwrap().state,
                JobState::Refused
            );
        }

        let tunnel = Job::Tunnel {
            action: daemon_protocol::TunnelAction::Down,
            token: None,
        };
        assert!(mutates(&tunnel));
        runner.submit(Uuid::new_v4(), command(tunnel)).await;
        assert_eq!(
            collect_until_terminal(&mut rx).await.last().unwrap().state,
            JobState::Refused
        );

        // Adding response times to a site's own config is a change; asking
        // what it would add is not.
        let timing = Job::TrafficTiming {
            site: "nginx.shop.test".into(),
            apply: true,
        };
        assert!(mutates(&timing));
        assert!(!mutates(&Job::TrafficTiming {
            site: "nginx.shop.test".into(),
            apply: false,
        }));
        runner.submit(Uuid::new_v4(), command(timing)).await;
        assert_eq!(
            collect_until_terminal(&mut rx).await.last().unwrap().state,
            JobState::Refused
        );

        // So is starting or stopping a site's log, and counting a file by
        // hand; a dry run of the first is not.
        let logging = Job::TrafficLogging {
            site: "caddy.shop.test".into(),
            action: daemon_protocol::TrafficLoggingAction::Add,
            apply: true,
        };
        assert!(mutates(&logging));
        assert!(!mutates(&Job::TrafficLogging {
            site: "caddy.shop.test".into(),
            action: daemon_protocol::TrafficLoggingAction::Remove,
            apply: false,
        }));
        assert!(mutates(&Job::TrafficSource {
            action: daemon_protocol::TrafficLoggingAction::Add,
            name: "api".into(),
            path: Some("/srv/api/access.log".into()),
        }));
        runner.submit(Uuid::new_v4(), command(logging)).await;
        assert_eq!(
            collect_until_terminal(&mut rx).await.last().unwrap().state,
            JobState::Refused
        );

        // Installing Docker changes the machine; reading a repository
        // doesn't.
        assert_eq!(job_kind(&Job::DockerInstall), "docker_install");
        assert!(mutates(&Job::DockerInstall));
        runner
            .submit(Uuid::new_v4(), command(Job::DockerInstall))
            .await;
        assert_eq!(
            collect_until_terminal(&mut rx).await.last().unwrap().state,
            JobState::Refused
        );
        let inspect = Job::RepoInspect {
            service: None,
            repo: "https://github.com/acme/web.git".into(),
            git_ref: None,
            base_dir: None,
            repo_token: None,
        };
        assert_eq!(job_kind(&inspect), "repo_inspect");
        assert!(!mutates(&inspect));
        runner.submit(Uuid::new_v4(), command(inspect)).await;
        assert_eq!(
            collect_until_terminal(&mut rx).await.last().unwrap().state,
            JobState::Succeeded
        );

        // A serverless build is refused like a deploy.
        let build = Job::ServerlessBuild(daemon_protocol::ServerlessBuildSpec {
            run: "app-1".into(),
            image: "node:22".into(),
            command: "npm run build".into(),
            env: Default::default(),
            checkout: daemon_protocol::AgentCheckout {
                repo: "https://github.com/acme/web.git".into(),
                branch: "main".into(),
                token: None,
            },
            commit: None,
            base_dir: None,
            timeout_secs: None,
            cpus: None,
            memory_mb: None,
            cache: None,
        });
        assert_eq!(job_kind(&build), "serverless_build");
        assert!(mutates(&build));
        runner.submit(Uuid::new_v4(), command(build)).await;
        assert_eq!(
            collect_until_terminal(&mut rx).await.last().unwrap().state,
            JobState::Refused
        );

        runner.submit(Uuid::new_v4(), command(Job::Discover)).await;
        assert_eq!(
            collect_until_terminal(&mut rx).await.last().unwrap().state,
            JobState::Succeeded
        );
    }

    #[tokio::test]
    async fn unfinished_jobs_are_closed_on_restart() {
        let state = Arc::new(State::in_memory().unwrap());
        let id = Uuid::new_v4();
        state.record_job(id, "user", "deploy", "{}").unwrap();
        state.start_job(id).unwrap();
        let (tx, mut rx) = mpsc::channel(64);
        let runner = Runner::new(
            Arc::clone(&state),
            Arc::new(EchoHandler),
            tx,
            Duration::from_secs(1),
        );

        assert_eq!(runner.close_unfinished("restarted").await, 1);

        let update = rx.recv().await.unwrap();
        assert_eq!(update.state, JobState::Failed);
        assert!(update.error.unwrap().message.contains("restarted"));
        assert_eq!(state.job(id).unwrap().unwrap().status, JobStatus::Failed);
    }

    #[test]
    fn recorded_jobs_keep_no_secrets() {
        let job = Job::ServiceExec {
            service: "docker:abc".into(),
            command: "pg_dump -h \"$SOURCE_HOST\" > /tmp/x".into(),
            timeout_secs: Some(3600),
            env: [
                ("SOURCE_PASSWORD", "pa\"ss\\word-with-quotes"),
                ("SOURCE_PORT", "5432"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        };
        let secrets = vec!["pa\"ss\\word-with-quotes".to_string(), "5432".to_string()];
        let payload = recorded_payload(&job, &secrets);

        assert!(!payload.contains("word-with-quotes"), "{payload}");
        assert!(!payload.contains("5432"), "{payload}");
        // What isn't a secret is kept, and it is still the job's JSON.
        let back: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(back["type"], "service_exec");
        assert_eq!(back["env"]["SOURCE_PASSWORD"], "[redacted]");
        assert_eq!(back["command"], "pg_dump -h \"$SOURCE_HOST\" > /tmp/x");
        assert_eq!(back["timeout_secs"], 3600);
    }
}
