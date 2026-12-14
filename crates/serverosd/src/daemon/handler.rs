use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine;
use daemon_audit::Actor;
use daemon_capability::{DataOp, DeployOp, MachineOp, Operation, Request, ServiceOp};
use daemon_jobs::{Failure, Handler, HandlerFuture, JobContext};
use daemon_protocol::driver::Outbound;
use daemon_protocol::{ActorKind, FirewallAction, Job, ServiceAction};
use daemon_services::docker::DockerAdapter;
use daemon_services::systemd::SystemdAdapter;
use daemon_services::{Lifecycle, ManagedService, Registry, RunBy};
use daemon_streams::logs::Source;
use daemon_streams::LogTail;
use serde_json::{json, Value};

use super::app::App;
use super::{machine, packages, ports, restarts};

pub struct JobHandler {
    pub app: Arc<App>,
}

impl Handler for JobHandler {
    fn handle(&self, ctx: JobContext) -> HandlerFuture {
        let app = Arc::clone(&self.app);
        Box::pin(async move { handle(app, ctx).await })
    }

    fn known_secrets(&self, job: &Job) -> Vec<String> {
        match job {
            Job::Deploy(spec) => deploy_secrets(spec),
            Job::Release(spec) => spec.repo_token.iter().map(|t| t.0.clone()).collect(),
            Job::ResolveRef { repo_token, .. } | Job::RepoInspect { repo_token, .. } => repo_token
                .iter()
                .map(|t| t.0.clone())
                .filter(|s| !s.is_empty())
                .collect(),
            Job::BackupTo { destination, .. } => super::backup_ops::secrets(destination),
            Job::CloneSend { private_key, .. } => vec![private_key.clone()],
            Job::ServiceExec { .. } => daemon_services::exec::secrets(job),
            Job::AgentRun { env, checkout, .. } => {
                super::agent_run::secrets(env, checkout.as_ref())
            }
            Job::ServerlessBuild(spec) => super::serverless_build::secrets(spec),
            Job::ImageUpdate { registries, .. } => registries
                .iter()
                .map(|r| r.password.0.clone())
                .filter(|s| !s.is_empty())
                .collect(),
            // Only ever a hash, but there's no reason to keep it in logs.
            Job::SiteOptions { options, .. } => options
                .basic_auth
                .iter()
                .map(|auth| auth.hash.clone())
                .collect(),
            // The token as sent and as used (trimmed), so neither form is
            // ever logged or kept.
            Job::Tunnel {
                token: Some(token), ..
            } => [token.clone(), token.trim().to_string()]
                .into_iter()
                .filter(|t| !t.is_empty())
                .collect(),
            Job::Upstreams { env, .. } => job_env_secrets(env),
            _ => Vec::new(),
        }
    }

    fn log_secrets(&self, job: &Job) -> Vec<String> {
        match job {
            Job::Deploy(spec) => deploy_log_secrets(spec),
            _ => daemon_core::redact::long_values(self.known_secrets(job)),
        }
    }
}

/// An edge job's secrets (its Origin CA certificate and key, a DNS
/// provider's token), as sent and as used (trimmed): never kept in the job
/// recorded in state.db, nor logged.
fn job_env_secrets(env: &daemon_protocol::JobSecrets) -> Vec<String> {
    env.0
        .values()
        .flat_map(|v| [v.clone(), v.trim().to_string()])
        .filter(|v| !v.is_empty())
        .collect()
}

/// A deploy's settings (the app's and its build's), repository token and
/// registry passwords: scrubbed from the job kept in state.db and from its
/// log.
fn deploy_secrets(spec: &daemon_protocol::DeploySpec) -> Vec<String> {
    let build_args = spec.build.iter().flat_map(|b| b.args.values());
    spec.env
        .values()
        .chain(build_args)
        .cloned()
        .chain(spec.build.iter().flat_map(|b| b.args.values().cloned()))
        .chain(spec.repo_token.iter().map(|t| t.0.clone()))
        .chain(spec.registries.iter().map(|r| r.password.0.clone()))
        .chain(wrap_tokens(spec))
        .filter(|s| !s.is_empty())
        .collect()
}

/// A pre-deploy snapshot as the deploy's result lists it. The name is
/// scrubbed as the log is: a Compose container's name can be made from
/// the app's settings. The key (`docker:<id>`) and snapshot id are kept.
fn snapshot_entry(
    key: &str,
    name: &str,
    manifest: (&str, u64),
    progress: &daemon_jobs::Progress,
) -> Value {
    json!({
        "service": key,
        "name": progress.scrub(name),
        "snapshot": manifest.0,
        "bytes": manifest.1,
    })
}

/// Every value fetched from OpenBao, to scrub from the log: all of them,
/// whatever their names, and a value over several lines (a PEM key) line
/// by line too, since that's how it would turn up.
fn fetched_secrets(values: &std::collections::BTreeMap<String, String>) -> Vec<String> {
    values
        .values()
        .flat_map(|value| {
            let lines = value
                .lines()
                .map(|line| line.trim().to_string())
                .filter(|_| value.contains('\n'));
            std::iter::once(value.clone()).chain(lines)
        })
        .collect()
}

/// Takes in the settings fetched from OpenBao: every value is scrubbed
/// from the job's log from here on, before anything can print it, and
/// they join the deploy's settings.
async fn take_in_secrets(
    progress: &daemon_jobs::Progress,
    spec: &mut daemon_protocol::DeploySpec,
    values: std::collections::BTreeMap<String, String>,
) {
    progress.add_secrets(fetched_secrets(&values));
    progress
        .line(format!("{} setting(s) read from OpenBao", values.len()))
        .await;
    spec.env.extend(values);
}

/// The event for a one-time token OpenBao turned down before it ran out:
/// someone else unwrapped it first, so the panel can show it apart from
/// a failed deploy. The detail and the action are the deploy's own, so
/// they say when this machine's clock may be the cause instead. It names
/// the settings, never a value or a token.
fn secret_token_used(
    service: &str,
    host: &str,
    settings: &[String],
    failure: &Failure,
) -> daemon_protocol::Event {
    daemon_protocol::Event {
        kind: daemon_protocol::EventKind::SecretTokenUsed,
        severity: daemon_protocol::Severity::Warning,
        summary: format!(
            "A one-time OpenBao token for {} was turned down before it ran out",
            settings.join(", ")
        ),
        detail: Some(format!(
            "{}. The deploy of {service} stopped before anything was built.",
            failure.message
        )),
        service: Some(service.to_string()),
        data: [
            ("host".to_string(), host.to_string()),
            ("settings".to_string(), settings.join(",")),
        ]
        .into_iter()
        .collect(),
        suggested_action: failure.next_step.clone(),
    }
}

/// The one-time tokens a deploy's secret settings are fetched with.
fn wrap_tokens(spec: &daemon_protocol::DeploySpec) -> impl Iterator<Item = String> + '_ {
    spec.secrets
        .iter()
        .flat_map(|s| s.wraps.iter().map(|w| w.token.0.clone()))
}

/// What's scrubbed from a deploy's log: the token and registry passwords
/// always, and the settings and build settings that look secret, so
/// `APP_ENV=production` or a domain still reads as itself.
fn deploy_log_secrets(spec: &daemon_protocol::DeploySpec) -> Vec<String> {
    let build_args = spec.build.iter().flat_map(|b| b.args.iter());
    let settings = spec
        .env
        .iter()
        .chain(build_args)
        .map(|(k, v)| (k.as_str(), v.as_str()));
    daemon_core::redact::env_secrets(settings)
        .into_iter()
        .chain(spec.repo_token.iter().map(|t| t.0.clone()))
        .chain(spec.registries.iter().map(|r| r.password.0.clone()))
        .chain(wrap_tokens(spec))
        .filter(|s| !s.is_empty())
        .collect()
}

/// Who asked for the job, and where from: the panel's job id always, and
/// for an agent the MCP call (via, client, tool, call id), so each line in
/// actions.log traces back to the request that caused it.
fn actor_of(ctx: &JobContext) -> Actor {
    let a = &ctx.command.actor;
    let actor = match a.kind {
        ActorKind::User => Actor::user(&a.name),
        ActorKind::Automation | ActorKind::Panel => Actor::automation(&a.name),
        ActorKind::Scheduler => Actor::scheduler(),
        ActorKind::Local => Actor::local(&a.name),
        ActorKind::Daemon => Actor::daemon(),
    };
    let mut actor = actor.with("job", ctx.id.to_string());
    for (key, value) in [
        ("via", &a.via),
        ("client", &a.client),
        ("tool", &a.tool),
        ("call", &a.call),
    ] {
        if let Some(value) = value {
            actor = actor.with(key, value.clone());
        }
    }
    actor
}

fn denied(d: daemon_capability::Denied) -> Failure {
    Failure::new("policy", d.explanation).with_next_step(
        "This action is outside what ServerOS may do on this machine; see the Trust page.",
    )
}

async fn managed(app: &App, key: &str) -> Result<ManagedService, Failure> {
    let registry = Registry::new(&app.state);
    let lookup = || {
        registry
            .get(key)
            .map_err(|e| Failure::new("registry", e.to_string()))
    };

    if let Some(service) = lookup()? {
        return Ok(service);
    }

    if key.starts_with("docker:") && super::service_ops::register_earlier_deploys(app).await > 0 {
        if let Some(service) = lookup()? {
            return Ok(service);
        }
    }

    Err(
        Failure::new("service", format!("{key} is not managed by ServerOS"))
            .with_next_step("Adopt it from the machine's Services tab first."),
    )
}

fn explain_wings_mount(failure: Failure) -> Failure {
    if !failure
        .message
        .contains("bind source path does not exist: /run/wings/")
    {
        return failure;
    }

    Failure::new(
        "service",
        "This container was set up by Pterodactyl and needs a file Wings used to create, so Docker won't start it.",
    )
    .with_next_step("Repair it from its service page: ServerOS recreates it without that file and keeps its data.")
}

async fn lifecycle(
    service: &ManagedService,
    action: Option<ServiceAction>,
    logs: Option<u32>,
) -> Result<Value, Failure> {
    let map = |e: daemon_services::ServiceError| Failure::new("service", e.to_string());

    match &service.run_by {
        RunBy::Systemd { unit } => {
            let adapter = SystemdAdapter::default();
            if let Some(a) = action {
                adapter.act(unit, a).await.map_err(map)?;
            }
            if let Some(n) = logs {
                return Ok(json!({"lines": adapter.logs(unit, n).await.map_err(map)?}));
            }
            Ok(json!({"status": adapter.status(unit).await.map_err(map)?}))
        }
        RunBy::Docker { container } | RunBy::Compose { container, .. } => {
            let adapter = DockerAdapter::default();
            if let Some(a) = action {
                adapter.act(container, a).await.map_err(map)?;
            }
            if let Some(n) = logs {
                return Ok(json!({"lines": adapter.logs(container, n).await.map_err(map)?}));
            }
            Ok(json!({"status": adapter.status(container).await.map_err(map)?}))
        }
        RunBy::Observed { manager } => Err(Failure::new(
            "service",
            format!(
                "{} is run by {manager}, which ServerOS can observe but not control",
                service.name
            ),
        )),
    }
}

/// The id the panel gave this machine, which a number of backups to keep is
/// remembered for.
fn machine_id(app: &App) -> String {
    app.config
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .machine
        .id
        .clone()
}

/// This machine, as the machine copy jobs see it.
fn clone_machine(app: &App) -> daemon_machine_clone::Machine<'_> {
    daemon_machine_clone::Machine {
        root: std::path::PathBuf::from("/"),
        paths: app.paths.clone(),
        state: &app.state,
        machine_id: machine_id(app),
    }
}

/// For the actions log: how many backups of the service the machine keeps,
/// when the panel said.
fn kept_note(app: &App, keep: Option<usize>) -> String {
    if keep.is_none() {
        return String::new();
    }
    format!(
        ", keeping the last {}",
        app.snapshotter.keeping(keep).kept()
    )
}

/// Put a snapshot back, stopping and starting the service the way its
/// manager does where the strategy needs it. `keep` is from
/// [`super::backup_ops::keep_for`]: with none, its pre-restore snapshot
/// prunes to the default. That snapshot counts toward the backups kept only
/// once the caller counts it.
async fn restore_one(
    app: &App,
    ctx: &JobContext,
    managed: &ManagedService,
    strategy: &daemon_backup::Strategy,
    snapshot: &str,
    keep: Option<usize>,
) -> Result<(daemon_backup::PreRestore, daemon_backup::Manifest), Failure> {
    let mut cancel = ctx.cancel.clone();
    let snapshotter = app.snapshotter.keeping(keep);
    match &managed.run_by {
        RunBy::Systemd { .. } => {
            snapshotter
                .restore_uncounted(
                    managed,
                    strategy,
                    snapshot,
                    &SystemdAdapter::default(),
                    &mut cancel,
                    &ctx.progress,
                )
                .await
        }
        _ => {
            snapshotter
                .restore_uncounted(
                    managed,
                    strategy,
                    snapshot,
                    &DockerAdapter::default(),
                    &mut cancel,
                    &ctx.progress,
                )
                .await
        }
    }
}

/// What a deploy replaces: the live release's container, or every container
/// of a Compose app. Nothing on a first deploy.
/// Moves the machine to the proxy a deploy asked for, if it isn't the one
/// in use, and keeps the choice in daemon.toml so it holds after a restart.
async fn switch_proxy(app: &App, name: &str, ctx: &JobContext) -> Result<(), Failure> {
    let wanted = daemon_core::config::ProxyBackend::from_name(name)
        .filter(|b| daemon_core::config::ProxyBackend::CHOOSABLE.contains(b))
        .ok_or_else(|| {
            Failure::new(
                "proxy",
                format!("{name:?} isn't a reverse proxy ServerOS can use"),
            )
            .with_next_step(
                "Pick Caddy, nginx, Apache, Traefik, or None to route the domain yourself.",
            )
        })?;
    let current = app.deployer.proxy();
    if current.backend == wanted {
        return Ok(());
    }

    ctx.progress.phase("proxy", Some(5)).await;
    let mut cancel = ctx.cancel.clone();
    let next = current
        .switch_to(wanted, &mut cancel, &ctx.progress)
        .await?;
    app.deployer.set_proxy(next);

    let mut config = app.config.write().unwrap();
    config.integrations.proxy = wanted;
    if let Err(e) = config.save(&app.paths.config_file()) {
        tracing::warn!(error = %e, "couldn't save the proxy choice; it holds until the daemon restarts");
    }
    Ok(())
}

fn deploy_targets(app: &App, spec: &daemon_protocol::DeploySpec) -> Vec<ManagedService> {
    let Some(current) = daemon_deploy::ReleaseLedger::new(&app.state).current(&spec.service) else {
        return Vec::new();
    };
    let project = format!("serveros-{}", daemon_deploy::git::sanitise(&spec.service));

    Registry::new(&app.state)
        .all()
        .unwrap_or_default()
        .into_iter()
        .filter(|m| match &m.run_by {
            RunBy::Compose { project: p, .. } => spec.compose_file.is_some() && p == &project,
            RunBy::Docker { container } => container == &current.container,
            _ => false,
        })
        // A recreated container can still be on record under its old id
        // too; it's one container, so it's snapshotted once.
        .fold(Vec::<ManagedService>::new(), |mut kept, m| {
            if !kept.iter().any(|k| k.name == m.name) {
                kept.push(m);
            }
            kept
        })
}

async fn handle(app: Arc<App>, ctx: JobContext) -> Result<Value, Failure> {
    let actor = actor_of(&ctx);
    let confirmed = ctx.command.confirmed;
    // What a grant writes to actions.log is scrubbed as the job's log is,
    // including values the job only learns while running.
    let scrub: daemon_capability::Scrub = {
        let progress = ctx.progress.clone();
        Arc::new(move |text: &str| progress.scrub(text))
    };
    let authorize = |op: Operation| {
        app.broker
            .authorize_scrubbed(
                Request {
                    actor: actor.clone(),
                    operation: op,
                    confirmed,
                },
                Arc::clone(&scrub),
            )
            .map_err(denied)
    };
    let job = ctx.command.job.clone();

    match job {
        Job::Discover => {
            let grant = authorize(Operation::Machine(MachineOp::ListUnits))?;
            ctx.progress.phase("scanning", Some(10)).await;
            let result = app
                .importer
                .scan()
                .await
                .map_err(|e| Failure::new("discover", e.to_string()));
            grant.finish(&result.as_ref().map(|_| ()), None);
            let (report, events) = result?;
            let summary = json!({"services": report.services.len(), "unknown": report.unknown.len(), "complete": report.complete});
            for event in events {
                app.raise(event).await;
            }
            app.send(Outbound::Inventory(report)).await;
            Ok(summary)
        }

        Job::Facts => {
            let grant = authorize(Operation::Machine(MachineOp::ReadFacts))?;
            let facts = {
                let mut current = app.facts.write().unwrap_or_else(|p| p.into_inner());
                let mut facts = daemon_telemetry::gather_facts();
                facts.security = current.security.clone();
                *current = facts.clone();
                facts
            };
            app.send(Outbound::Facts(facts.clone())).await;
            grant.finish::<String>(&Ok(()), None);
            Ok(serde_json::to_value(facts).unwrap_or(Value::Null))
        }

        Job::ServiceAction { service, action } => {
            let managed = managed(&app, &service).await?;
            let op = match action {
                ServiceAction::Start => ServiceOp::Start {
                    service: managed.name.clone(),
                },
                ServiceAction::Stop => ServiceOp::Stop {
                    service: managed.name.clone(),
                },
                ServiceAction::Restart => ServiceOp::Restart {
                    service: managed.name.clone(),
                },
                ServiceAction::Reload => ServiceOp::Reload {
                    service: managed.name.clone(),
                },
            };
            let grant = authorize(Operation::Service(op))?;
            let mut result = lifecycle(&managed, Some(action), None)
                .await
                .map_err(explain_wings_mount);
            if let (Ok(_), RunBy::Docker { container }) = (&result, &managed.run_by) {
                let verb = match action {
                    ServiceAction::Start => Some("start"),
                    ServiceAction::Stop => Some("stop"),
                    ServiceAction::Restart => Some("restart"),
                    ServiceAction::Reload => None,
                };
                if let Some(verb) = verb {
                    if let Err(failure) =
                        super::service_ops::act_on_copies(&app, &ctx, container, verb).await
                    {
                        result = Err(failure);
                    }
                }
            }
            grant.finish(&result.as_ref().map(|_| ()), None);
            result
        }

        Job::ServiceRepair { service } => {
            let managed = managed(&app, &service).await?;
            let container = super::service_ops::container_of(&managed)
                .ok_or_else(|| {
                    Failure::new(
                        "repair",
                        format!(
                            "{} isn't a container, so there's nothing to repair",
                            managed.name
                        ),
                    )
                })?
                .to_string();
            let grant = authorize(Operation::Service(ServiceOp::Repair {
                service: managed.key.clone(),
            }))?;
            ctx.progress
                .line(format!(
                    "recreating {} without the Wings mounts",
                    managed.name
                ))
                .await;
            let result = DockerAdapter::default()
                .repair_wings(&container)
                .await
                .map_err(|e| Failure::new("repair", e.to_string()));
            if let Ok(repaired) = &result {
                let short = &repaired.new_id[..repaired.new_id.len().min(12)];
                let _ = Registry::new(&app.state).rekey(
                    &managed.key,
                    &format!("docker:{short}"),
                    short,
                );
                app.sync_adopted();
                for dropped in &repaired.dropped {
                    ctx.progress.line(format!("dropped {dropped}")).await;
                }
                if repaired.old_kept {
                    ctx.progress
                        .line(format!(
                            "the old container is still there as {}-before-repair",
                            repaired.name
                        ))
                        .await;
                }
            }
            grant.finish(
                &result.as_ref().map(|_| ()),
                Some("restart: unless-stopped"),
            );
            let repaired = result?;
            let short = &repaired.new_id[..repaired.new_id.len().min(12)];
            Ok(json!({
                "service": format!("docker:{short}"),
                "previous": managed.key,
                "dropped": repaired.dropped,
                "old_kept": repaired.old_kept,
            }))
        }

        Job::ServiceInspect { service } => {
            // Any container, adopted or not: discovery reads the same thing.
            let container = service
                .strip_prefix("docker:")
                .filter(|c| daemon_services::docker::valid_container_ref(c))
                .ok_or_else(|| {
                    Failure::new(
                        "inspect",
                        format!("{service:?} isn't a container, so there's no config to show"),
                    )
                })?
                .to_string();
            let grant = authorize(Operation::Service(ServiceOp::Inspect {
                service: service.clone(),
            }))?;
            let result = DockerAdapter::default()
                .inspect(&container)
                .await
                .map(|inspect| json!({ "inspect": inspect }))
                .map_err(|e| Failure::new("inspect", e.to_string()));
            grant.finish(&result.as_ref().map(|_| ()), None);
            result
        }

        Job::ServiceExec {
            service,
            command,
            timeout_secs,
            env,
        } => {
            let managed = managed(&app, &service).await?;
            let container = super::service_ops::container_of(&managed)
                .ok_or_else(|| {
                    Failure::new(
                        "exec",
                        format!(
                            "{} isn't a container, so there's nowhere to run the command",
                            managed.name
                        ),
                    )
                })?
                .to_string();
            let grant = authorize(Operation::Service(ServiceOp::Exec {
                service: managed.key.clone(),
            }))?;
            let result =
                super::service_ops::exec(&ctx, &container, &command, timeout_secs, &env).await;
            let summary: String = command.chars().take(80).collect();
            grant.finish(&result.as_ref().map(|_| ()), Some(&summary));
            result
        }

        Job::AgentRun {
            run,
            service,
            tools,
            command,
            env,
            service_env,
            checkout,
            timeout_secs,
            cpus,
            memory_mb,
            allow_hosts,
        } => {
            let plan = super::agent_run::plan(
                &run,
                &ctx.id,
                tools,
                command,
                env,
                service_env,
                checkout,
                timeout_secs,
                cpus,
                memory_mb,
                allow_hosts,
            )?;
            let managed = managed(&app, &service).await?;
            let container = super::service_ops::container_of(&managed)
                .ok_or_else(|| {
                    Failure::new(
                        "agent_run",
                        format!(
                            "{} isn't a container, so there's no image to run the agent from",
                            managed.name
                        ),
                    )
                })?
                .to_string();
            let grant = authorize(Operation::Service(ServiceOp::AgentRun {
                service: managed.key.clone(),
            }))?;
            let binary = std::env::current_exe().unwrap_or_else(|_| app.paths.binary.clone());
            let result =
                super::agent_run::run(&ctx, &plan, &container, &app.paths.jobs_dir(), &binary)
                    .await;
            let summary = format!("{} (allowed: {})", plan.name, plan.allow.join(","));
            let summary: String = summary.chars().take(300).collect();
            grant.finish(&result.as_ref().map(|_| ()), Some(&summary));
            result
        }

        Job::ServerlessBuild(spec) => {
            let plan = super::serverless_build::plan(&ctx.id, spec)?;
            let jobs_dir = app.paths.jobs_dir();
            let grant = authorize(Operation::Deploy(DeployOp::ServerlessBuild {
                run: plan.name.clone(),
                image: plan.image.clone(),
                workspace: super::serverless_build::folder(&jobs_dir, &plan),
            }))?;
            let result = super::serverless_build::run(&ctx, &plan, &jobs_dir).await;
            let summary = format!("{} ({})", plan.name, plan.image);
            let summary: String = summary.chars().take(300).collect();
            grant.finish(&result.as_ref().map(|_| ()), Some(&summary));
            result
        }

        Job::DatabaseQuery {
            service,
            engine,
            database,
            sql,
            read_only,
            count,
            nonce,
        } => {
            let managed = managed(&app, &service).await?;
            let grant = authorize(Operation::Service(ServiceOp::Exec {
                service: managed.key.clone(),
            }))?;
            let query = super::database::Query {
                engine: &engine,
                database: database.as_deref(),
                sql: &sql,
                read_only,
                count,
                nonce: &nonce,
            };
            let result = super::database::query(&ctx, &managed, &query).await;
            let summary = if read_only {
                "database query (read-only)"
            } else {
                "database query"
            };
            grant.finish(&result.as_ref().map(|_| ()), Some(summary));
            result
        }

        Job::ServiceRemove {
            service,
            delete_data,
            delete_adopted_volumes,
        } => {
            let managed = match managed(&app, &service).await {
                Ok(managed) => managed,
                Err(_) if !super::service_ops::container_exists(&service).await => {
                    ctx.progress
                        .line(format!("{service} was already removed"))
                        .await;
                    return Ok(json!({ "removed": 0, "volumes_deleted": 0 }));
                }
                Err(failure) => return Err(failure),
            };
            let adopted = managed.origin == daemon_protocol::ServiceOrigin::Discovered;
            if adopted && delete_data && !delete_adopted_volumes {
                return Err(Failure::new(
                    "remove",
                    format!(
                        "{} was adopted, so deleting its data needs delete_adopted_volumes as well",
                        managed.name
                    ),
                )
                .with_next_step("Remove it and keep the data, or ask again with both flags."));
            }
            let grant = authorize(Operation::Service(ServiceOp::Remove {
                service: managed.key.clone(),
            }))?;
            let result = if let RunBy::Systemd { unit } = &managed.run_by {
                super::service_ops::remove_systemd(&app, &ctx, &managed, unit).await
            } else if adopted {
                super::service_ops::remove_adopted(&app, &ctx, &managed, delete_data).await
            } else {
                super::service_ops::remove(&app, &ctx, &managed, delete_data).await
            };
            app.sync_adopted();
            let note = match (adopted, delete_data) {
                (true, true) => Some("adopted; docker volumes deleted"),
                (true, false) => Some("adopted; data kept"),
                (false, true) => Some("data deleted"),
                (false, false) => None,
            };
            grant.finish(&result.as_ref().map(|_| ()), note);
            result
        }

        Job::ServiceLogs { service, lines } => {
            let managed = managed(&app, &service).await?;
            let grant = authorize(Operation::Service(ServiceOp::ReadLogs {
                service: managed.name.clone(),
            }))?;
            let result = lifecycle(&managed, None, Some(lines)).await;
            grant.finish(
                &result.as_ref().map(|_| ()),
                Some(&format!("{lines} lines")),
            );
            result
        }

        Job::ListDir { path, .. } => {
            let path = PathBuf::from(path);
            let grant = authorize(Operation::Data(DataOp::Browse { path: path.clone() }))?;
            let result = app
                .files
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .list(&path)
                .map_err(|e| Failure::new("files", e.to_string()));
            grant.finish(&result.as_ref().map(|_| ()), None);
            Ok(json!({"entries": result?}))
        }

        Job::ReadFile { path, .. } => {
            let path = PathBuf::from(path);
            let grant = authorize(Operation::Data(DataOp::ReadFile { path: path.clone() }))?;
            let result = app
                .files
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .read(&path)
                .map_err(|e| Failure::new("files", e.to_string()));
            grant.finish(
                &result.as_ref().map(|_| ()),
                result
                    .as_ref()
                    .ok()
                    .map(|b| format!("{} bytes", b.len()))
                    .as_deref(),
            );
            let bytes = result?;
            Ok(
                json!({"size": bytes.len(), "content_b64": base64::engine::general_purpose::STANDARD.encode(&bytes)}),
            )
        }

        Job::WriteFile {
            path,
            content_b64,
            mode,
            ..
        } => {
            let path = PathBuf::from(path);
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(content_b64.trim())
                .map_err(|_| Failure::new("files", "content was not valid base64"))?;
            let grant = authorize(Operation::Data(DataOp::WriteFile { path: path.clone() }))?;
            let result = app
                .files
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .write(&path, &bytes, mode)
                .map_err(|e| Failure::new("files", e.to_string()));
            grant.finish(
                &result.as_ref().map(|_| ()),
                result
                    .as_ref()
                    .ok()
                    .and_then(|b| b.as_ref().map(|p| format!("backup at {}", p.display())))
                    .as_deref(),
            );
            Ok(json!({"backup": result?.map(|p| p.display().to_string()), "bytes": bytes.len()}))
        }

        Job::DeleteFile { path, .. } => {
            let path = PathBuf::from(path);
            let grant = authorize(Operation::Data(DataOp::DeleteFile { path: path.clone() }))?;
            let result = app
                .files
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .delete(&path)
                .map_err(|e| Failure::new("files", e.to_string()));
            grant.finish(&result, None);
            result.map(|_| Value::Null)
        }

        Job::Chmod { path, mode, .. } => {
            let path = PathBuf::from(path);
            let grant = authorize(Operation::Data(DataOp::Chmod { path: path.clone() }))?;
            let result = app
                .files
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .chmod(&path, mode)
                .map_err(|e| Failure::new("files", e.to_string()));
            grant.finish(&result, Some(&format!("{mode:o}")));
            result.map(|_| Value::Null)
        }

        Job::Chown {
            path, user, group, ..
        } => {
            let path = PathBuf::from(path);
            let grant = authorize(Operation::Data(DataOp::Chown { path: path.clone() }))?;
            let result = app
                .files
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .chown(&path, &user, group.as_deref())
                .map_err(|e| Failure::new("files", e.to_string()));
            grant.finish(
                &result,
                Some(&format!("{user}:{}", group.unwrap_or_default())),
            );
            result.map(|_| Value::Null)
        }

        Job::DeployKey { service } => {
            let grant = authorize(Operation::Deploy(DeployOp::FetchSource {
                service: service.clone(),
                workspace: app.paths.jobs_dir(),
            }))?;
            let result = app.deployer.deploy_key(&service, &ctx.progress).await;
            grant.finish(&result.as_ref().map(|_| ()), Some("deploy key"));
            Ok(json!({"public_key": result?}))
        }

        Job::ResolveRef {
            service,
            repo,
            git_ref,
            repo_token,
        } => {
            let grant = authorize(Operation::Deploy(DeployOp::FetchSource {
                service: service.clone(),
                workspace: app.paths.jobs_dir(),
            }))?;
            let mut cancel = ctx.cancel.clone();
            let result = app
                .deployer
                .resolve_ref(
                    &service,
                    &repo,
                    git_ref.as_deref(),
                    repo_token.as_ref().map(|t| t.0.as_str()),
                    &mut cancel,
                )
                .await;
            grant.finish(&result.as_ref().map(|_| ()), Some("resolve ref"));
            Ok(json!(result?))
        }

        Job::RepoInspect {
            service,
            repo,
            git_ref,
            base_dir,
            repo_token,
        } => {
            let job = ctx.id.to_string();
            let grant = authorize(Operation::Deploy(DeployOp::InspectSource {
                service: service.clone().unwrap_or_else(|| "repository".into()),
                workspace: app.paths.jobs_dir().join(&job),
            }))?;
            ctx.progress.phase("inspect", Some(10)).await;
            let mut cancel = ctx.cancel.clone();
            let result = app
                .deployer
                .inspect_repo(
                    &job,
                    service.as_deref(),
                    &repo,
                    git_ref.as_deref(),
                    base_dir.as_deref(),
                    repo_token.as_ref().map(|t| t.0.as_str()),
                    &mut cancel,
                )
                .await;
            grant.finish(
                &result.as_ref().map(|_| ()),
                result
                    .as_ref()
                    .ok()
                    .map(|r| format!("commit {}", &r.commit[..7.min(r.commit.len())]))
                    .as_deref(),
            );
            Ok(serde_json::to_value(result?).unwrap_or(Value::Null))
        }

        Job::DockerInstall => {
            let grant = authorize(Operation::Machine(MachineOp::InstallDocker))?;
            let mut cancel = ctx.cancel.clone();
            let result = daemon_deploy::docker_install::install(&mut cancel, &ctx.progress).await;
            grant.finish(
                &result.as_ref().map(|_| ()),
                result
                    .as_ref()
                    .ok()
                    .map(|r| format!("Docker {}", r.version))
                    .as_deref(),
            );
            let result = result?;
            // A fresh look at the machine, so the panel sees Docker (its
            // systemd unit, then its containers) without waiting.
            app.discovery_wake.notify_one();
            Ok(serde_json::to_value(result).unwrap_or(Value::Null))
        }

        Job::Deploy(mut spec) => {
            let workspace = app.paths.jobs_dir().join(ctx.id.to_string());
            let grant = authorize(Operation::Deploy(DeployOp::Build {
                service: spec.service.clone(),
                workspace,
            }))?;
            // Settings kept in the workspace's OpenBao are fetched first, so
            // a token that ran out stops the deploy before anything is
            // snapshotted or built. From here they are settings like any
            // other, and every value is scrubbed from the log.
            if let Some(refs) = spec.secrets.take() {
                use daemon_deploy::secrets;
                ctx.progress.phase("env", Some(2)).await;
                // Read again for each answer: a few slow calls can
                // outlast a token, and that isn't someone else using it.
                let now = || time::OffsetDateTime::now_utc().unix_timestamp();
                // Checked before actions.log names anything from it.
                if let Err(failure) = secrets::check(&refs, &spec.env) {
                    grant.finish(&Err(failure.clone()), None);
                    return Err(failure);
                }
                let host = secrets::host(&refs.address).unwrap_or_default().to_string();
                let reading = authorize(Operation::Deploy(DeployOp::ReadSecrets {
                    service: spec.service.clone(),
                    host: host.clone(),
                    settings: secrets::settings(&refs),
                }))?;
                let resolved = secrets::resolve(&refs, now).await;
                reading.finish(&resolved.as_ref().map(|_| ()).map_err(|u| &u.failure), None);
                match resolved {
                    Ok(values) => take_in_secrets(&ctx.progress, &mut spec, values).await,
                    Err(unresolved) => {
                        if !unresolved.used.is_empty() {
                            app.raise(secret_token_used(
                                &spec.service,
                                &host,
                                &unresolved.used,
                                &unresolved.failure,
                            ))
                            .await;
                        }
                        grant.finish(&Err(unresolved.failure.clone()), None);
                        return Err(unresolved.failure);
                    }
                }
            }
            // Snapshot what this deploy replaces, so it can be rolled back
            // with its data. If that fails, nothing is deployed.
            let mut snapshots = Vec::new();
            if spec.snapshot_before {
                let mut targets = deploy_targets(&app, &spec);
                for key in &spec.snapshot_also {
                    match managed(&app, key).await {
                        Ok(also) if !targets.iter().any(|t| t.key == also.key) => {
                            targets.push(also)
                        }
                        Ok(_) => {}
                        Err(_) => {
                            ctx.progress
                                .line(format!("{key} isn't managed by ServerOS here, so it wasn't snapshotted"))
                                .await;
                        }
                    }
                }
                for target in targets {
                    let strategy = match super::backup_ops::data_strategy(&target).await {
                        Ok(Some(strategy)) => strategy,
                        Ok(None) => continue,
                        Err(failure) => {
                            grant.finish(&Err(failure.clone()), None);
                            return Err(failure);
                        }
                    };
                    ctx.progress.phase("snapshot", Some(3)).await;
                    let snap = authorize(Operation::Data(DataOp::Snapshot {
                        service: target.name.clone(),
                    }))?;
                    let estimate = app
                        .snapshotter
                        .list(&target.name)
                        .last()
                        .map(|m| m.total_bytes)
                        .unwrap_or(256 * 1024 * 1024);
                    let mut cancel = ctx.cancel.clone();
                    let taken = app
                        .snapshotter
                        .take(
                            &target,
                            &strategy,
                            daemon_backup::PRE_DEPLOY,
                            estimate,
                            &mut cancel,
                            &ctx.progress,
                        )
                        .await;
                    snap.finish(
                        &taken.as_ref().map(|_| ()),
                        taken
                            .as_ref()
                            .ok()
                            .map(|m| format!("pre-deploy snapshot {}", m.id))
                            .as_deref(),
                    );
                    let manifest = match taken {
                        Ok(manifest) => manifest,
                        Err(failure) => {
                            let failure = failure.with_next_step(
                                "Nothing was deployed. Free some disk space, or deploy with the snapshot before deploying turned off.",
                            );
                            grant.finish(&Err(failure.clone()), None);
                            return Err(failure);
                        }
                    };
                    ctx.progress
                        .line(format!("snapshot {} of {} taken", manifest.id, target.name))
                        .await;
                    snapshots.push(snapshot_entry(
                        &target.key,
                        &target.name,
                        (&manifest.id, manifest.total_bytes),
                        &ctx.progress,
                    ));
                }
            }

            if let Some(name) = spec.proxy.as_deref() {
                if let Err(failure) = switch_proxy(&app, name, &ctx).await {
                    grant.finish(&Err(failure.clone()), None);
                    return Err(failure);
                }
            }

            let result = app.deployer.deploy(&ctx, &spec).await;
            grant.finish(
                &result.as_ref().map(|_| ()),
                result
                    .as_ref()
                    .ok()
                    .map(|r| format!("commit {}", &r.commit[..7.min(r.commit.len())]))
                    .as_deref(),
            );
            let result = result?;

            app.broker.record_created_service(spec.service.clone());
            let registered =
                super::service_ops::register_deploy(&app, &spec, &result.container).await;
            ctx.progress
                .line(format!(
                    "{} container(s) now managed by ServerOS",
                    registered.len()
                ))
                .await;
            let _ = app.state.kv_set(
                &format!("deploy.{}.domains", spec.service),
                &serde_json::to_string(&spec.domains).unwrap_or_default(),
            );
            let manifest = app.paths.manifest_file();
            let _ = daemon_uninstall::Manifest::record(
                &manifest,
                daemon_uninstall::Artifact::Container {
                    name: result.container.clone(),
                },
            );
            for copy in &result.copies {
                let _ = daemon_uninstall::Manifest::record(
                    &manifest,
                    daemon_uninstall::Artifact::Container {
                        name: copy.container.clone(),
                    },
                );
            }
            let proxy = app.deployer.proxy();
            // None, or a proxy that could not be attached, wrote no site file.
            if !spec.domains.is_empty()
                && proxy.backend != daemon_core::config::ProxyBackend::None
                && result.proxy_note.is_none()
            {
                let _ = daemon_uninstall::Manifest::record(
                    &manifest,
                    daemon_uninstall::Artifact::File {
                        path: proxy.site_file(&spec.service),
                    },
                );
                if let Some(line) = proxy.include_line() {
                    let _ = daemon_uninstall::Manifest::record(
                        &manifest,
                        daemon_uninstall::Artifact::LineInFile {
                            path: proxy.main_config.clone(),
                            line: line.into(),
                        },
                    );
                }
            }

            let mut value = serde_json::to_value(result).unwrap_or(Value::Null);
            if let Value::Object(fields) = &mut value {
                fields.insert("pre_deploy_snapshots".into(), Value::Array(snapshots));
                fields.insert("proxy".into(), Value::String(proxy.backend.name().into()));
            }
            Ok(value)
        }

        Job::Release(spec) => {
            let owner = managed(&app, &spec.service).await?;
            let grant = authorize(Operation::Deploy(DeployOp::Release {
                service: owner.name.clone(),
                path: PathBuf::from(&spec.path),
            }))?;
            let user = match daemon_deploy::native::AppUser::lookup(&spec.user) {
                Ok(user) => user,
                Err(failure) => {
                    grant.finish(&Err(failure.clone()), None);
                    return Err(failure);
                }
            };
            let reload_app = Arc::clone(&app);
            let reload_actor = actor.clone();
            let reload_scrub = Arc::clone(&scrub);
            let reload = move |wanted: daemon_protocol::ReleaseReload| -> daemon_deploy::native::ReloadFuture {
                let app = Arc::clone(&reload_app);
                let actor = reload_actor.clone();
                let scrub = Arc::clone(&reload_scrub);
                Box::pin(async move {
                    let target = managed(&app, &wanted.service).await?;
                    let service = target.name.clone();
                    let op = match wanted.action {
                        ServiceAction::Start => ServiceOp::Start { service },
                        ServiceAction::Stop => ServiceOp::Stop { service },
                        ServiceAction::Restart => ServiceOp::Restart { service },
                        ServiceAction::Reload => ServiceOp::Reload { service },
                    };
                    let grant = app
                        .broker
                        .authorize_scrubbed(
                            Request {
                                actor,
                                operation: Operation::Service(op),
                                confirmed,
                            },
                            scrub,
                        )
                        .map_err(denied)?;
                    let result = lifecycle(&target, Some(wanted.action), None).await.map(|_| ());
                    grant.finish(&result, None);
                    result
                })
            };
            let result = daemon_deploy::native::release(&ctx, &spec, &user, &reload).await;
            // An atomic release's files live beside the app's folder, which is
            // now a link to them: ServerOS may open them as it could the folder.
            if result.is_ok() && spec.mode == daemon_protocol::ReleaseMode::Atomic {
                let releases =
                    PathBuf::from(format!("{}-releases", spec.path.trim_end_matches('/')));
                if !owner.roots.contains(&releases) {
                    let mut owner = owner.clone();
                    owner.roots.push(releases.clone());
                    let _ = Registry::new(&app.state).upsert(owner);
                }
                app.add_roots(&[releases]);
            }
            grant.finish(
                &result.as_ref().map(|_| ()),
                result
                    .as_ref()
                    .ok()
                    .map(|r| format!("commit {}", &r.commit[..7.min(r.commit.len())]))
                    .as_deref(),
            );
            Ok(serde_json::to_value(result?).unwrap_or(Value::Null))
        }

        Job::Upstreams {
            service,
            remote,
            edge,
            domains,
            options,
            tls_mode,
            env,
        } => {
            let grant = authorize(Operation::Deploy(DeployOp::WriteProxyConfig {
                service: service.clone(),
            }))?;
            // Copies on other machines are only reached over a project
            // network this machine is in.
            let networks: Vec<String> = app
                .networks
                .stored()
                .into_iter()
                .filter(|n| n.action == daemon_protocol::NetworkAction::Up)
                .filter_map(|n| n.address)
                .collect();
            if edge {
                let job = daemon_deploy::deployer::EdgeJob {
                    domains: &domains,
                    remote: &remote,
                    options: options.as_ref(),
                    tls: tls_mode.unwrap_or(daemon_protocol::EdgeTls::Auto),
                    secrets: &env,
                };
                let result = app.deployer.edge(&ctx, &service, &job, &networks).await;
                grant.finish(
                    &result.as_ref().map(|_| ()),
                    Some(&if domains.is_empty() {
                        "edge site removed".to_string()
                    } else {
                        format!("edge site for {}", domains.join(", "))
                    }),
                );
                return Ok(serde_json::to_value(result?).unwrap_or(Value::Null));
            }
            let result = app
                .deployer
                .upstreams(&ctx, &service, &remote, &networks)
                .await;
            grant.finish(
                &result.as_ref().map(|_| ()),
                Some(&format!("{} on other machines", remote.len())),
            );
            Ok(serde_json::to_value(result?).unwrap_or(Value::Null))
        }

        Job::Retire { service, rollback } => {
            let grant = authorize(Operation::Deploy(DeployOp::Scale {
                service: service.clone(),
            }))?;
            let result = app.deployer.retire(&ctx, &service, rollback).await;
            grant.finish(&result.as_ref().map(|_| ()), None);
            Ok(serde_json::to_value(result?).unwrap_or(Value::Null))
        }

        Job::Scale {
            service,
            replicas,
            drain_secs,
            elsewhere,
            shared_storage,
            compose_service,
        } => {
            let grant = authorize(Operation::Deploy(DeployOp::Scale {
                service: service.clone(),
            }))?;
            let result = app
                .deployer
                .scale(
                    &ctx,
                    &service,
                    replicas,
                    drain_secs,
                    elsewhere,
                    shared_storage,
                    compose_service.as_deref(),
                )
                .await;
            grant.finish(
                &result.as_ref().map(|_| ()),
                result
                    .as_ref()
                    .ok()
                    .map(|r| format!("{} copies", r.replicas))
                    .as_deref(),
            );
            let result = result?;
            let manifest = app.paths.manifest_file();
            for name in &result.started {
                let _ = daemon_uninstall::Manifest::record(
                    &manifest,
                    daemon_uninstall::Artifact::Container { name: name.clone() },
                );
            }
            // A fresh look, so the panel sees the copies (and their usage)
            // without waiting for the next scan.
            app.discovery_wake.notify_one();
            Ok(serde_json::to_value(result).unwrap_or(Value::Null))
        }

        Job::Rollback {
            service,
            release,
            restore,
            keep,
        } => {
            let grant = authorize(Operation::Deploy(DeployOp::Rollback {
                service: service.clone(),
            }))?;
            let kept: Option<Vec<String>> = app
                .state
                .kv_get(&format!("deploy.{service}.domains"))
                .ok()
                .flatten()
                .and_then(|j| serde_json::from_str(&j).ok());
            // No domains on record (a deploy from before they were kept):
            // the ones its site serves now, so the rollback points that
            // site at the release it goes back to instead of taking it off.
            let domains = kept
                .or_else(|| app.deployer.proxy().own_domains(&service))
                .unwrap_or_default();
            let result = app
                .deployer
                .rollback(&ctx, &service, release.as_deref(), &domains)
                .await;
            grant.finish(&result.as_ref().map(|_| ()), None);
            if let Ok(rolled) = &result {
                let manifest = app.paths.manifest_file();
                for copy in &rolled.copies {
                    let _ = daemon_uninstall::Manifest::record(
                        &manifest,
                        daemon_uninstall::Artifact::Container {
                            name: copy.container.clone(),
                        },
                    );
                }
            }
            let mut value = serde_json::to_value(result?).unwrap_or(Value::Null);

            // Then the data, from before the deploy that's been undone. Each
            // restore snapshots what's there first, so it can be undone too.
            // The panel records those snapshots only if the whole rollback
            // works, so until then they don't count toward the backups kept,
            // like a failed restore's.
            let mut restored = Vec::new();
            let mut uncounted = Vec::new();
            let all = async {
                for wanted in &restore {
                    let managed = managed(&app, &wanted.service).await?;
                    let strategy = super::backup_ops::strategy_for(&managed).await?;
                    // Older panels send no number on a rollback; it keeps
                    // the one the panel last sent for the service then.
                    let (grant, keep) = super::backup_ops::keep_once_allowed(
                        &app.state,
                        &machine_id(&app),
                        &managed.name,
                        keep,
                        || {
                            authorize(Operation::Data(DataOp::Restore {
                                service: managed.name.clone(),
                                snapshot: wanted.snapshot.clone(),
                            }))
                        },
                    )?;
                    let result =
                        restore_one(&app, &ctx, &managed, &strategy, &wanted.snapshot, keep)
                            .await;
                    grant.finish(
                        &result.as_ref().map(|_| ()),
                        result
                            .as_ref()
                            .ok()
                            .map(|(safety, _)| format!("pre-restore snapshot {}", safety.id()))
                            .as_deref(),
                    );
                    let (safety, manifest) = result.map_err(|f| {
                        f.with_next_step(
                            "The code is rolled back, but its data isn't. Restore the snapshot from the backups history.",
                        )
                    })?;
                    restored.push(json!({
                        "service": managed.key,
                        "restored": manifest.id,
                        "pre_restore_snapshot": safety.id(),
                    }));
                    uncounted.push((managed.name, safety));
                }
                Ok::<(), Failure>(())
            }
            .await;
            if let Err(failure) = all {
                for (name, safety) in &uncounted {
                    ctx.progress
                        .line(format!(
                            "the data {name} had before its restore is in pre-restore snapshot {}; as the rollback failed, it's kept but not counted toward the backups kept",
                            safety.id()
                        ))
                        .await;
                }
                return Err(failure);
            }
            for (_, safety) in uncounted {
                safety.count(&ctx.progress).await;
            }
            if let Value::Object(fields) = &mut value {
                fields.insert("restored".into(), Value::Array(restored));
            }
            Ok(value)
        }

        Job::ServiceClone {
            service,
            name,
            port,
            container_port,
            domain,
            copy_data,
        } => {
            let managed = managed(&app, &service).await?;
            let grant = authorize(Operation::Service(ServiceOp::Create {
                service: name.clone(),
            }))?;
            ctx.progress
                .line(format!("cloning {} as {name}", managed.name))
                .await;
            let result = super::clone::clone(
                &app,
                &ctx,
                &managed,
                super::clone::CloneRequest {
                    name: name.clone(),
                    port,
                    container_port,
                    domain,
                    copy_data,
                },
            )
            .await;
            grant.finish(&result.as_ref().map(|_| ()), Some(&name));
            result
        }

        Job::DiskUsage { path } => {
            let path = super::disk_usage::checked_path(path)?;
            let grant = authorize(Operation::Machine(MachineOp::ReadMetrics))?;
            let result = super::disk_usage::report(&path).await;
            grant.finish(&result.as_ref().map(|_| ()), Some(&path));
            Ok(serde_json::to_value(result?).unwrap_or(Value::Null))
        }

        Job::DockerResources => {
            let grant = authorize(Operation::Machine(MachineOp::ListContainers))?;
            ctx.progress.phase("reading", Some(10)).await;
            let result = DockerAdapter::default()
                .resources()
                .await
                .map_err(|e| Failure::new("docker", e.to_string()));
            grant.finish(&result.as_ref().map(|_| ()), None);
            result
        }

        Job::DockerPrune {
            images,
            volumes,
            build_cache,
        } => {
            let grant = authorize(Operation::Machine(MachineOp::PruneDocker))?;
            ctx.progress.phase("removing", Some(10)).await;
            let result = DockerAdapter::default()
                .prune(&images, &volumes, build_cache)
                .await
                .map_err(|e| Failure::new("prune", e.to_string()));
            if let Ok(done) = &result {
                for skipped in done["skipped"].as_array().into_iter().flatten() {
                    let what = skipped
                        .get("image")
                        .or_else(|| skipped.get("volume"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let why = skipped.get("reason").and_then(Value::as_str).unwrap_or("");
                    ctx.progress.line(format!("kept {what}: {why}")).await;
                }
            }
            grant.finish(
                &result.as_ref().map(|_| ()),
                Some(&format!(
                    "{} images, {} volumes{}",
                    images.len(),
                    volumes.len(),
                    if build_cache { ", build cache" } else { "" }
                )),
            );
            result
        }

        Job::ImageUpdate {
            service,
            registries,
        } => {
            let container = service
                .strip_prefix("docker:")
                .filter(|c| daemon_services::docker::valid_container_ref(c))
                .ok_or_else(|| {
                    Failure::new(
                        "update",
                        format!("{service:?} isn't a container, so there's no image to update"),
                    )
                })?
                .to_string();
            let grant = authorize(Operation::Machine(MachineOp::UpdateImage {
                container: container.clone(),
            }))?;
            let docker = DockerAdapter::default();
            ctx.progress.phase("pulling", Some(10)).await;
            let pulled = match docker.pull_for(&container, &registries).await {
                Ok(pulled) => pulled,
                Err(e) => {
                    let failure = Failure::new("pull", e.to_string());
                    grant.finish(&Err::<(), _>(&failure), None);
                    return Err(failure);
                }
            };
            if pulled.new_image == pulled.old_image {
                ctx.progress
                    .line(format!("{} is already the newest image", pulled.reference))
                    .await;
                grant.finish::<String>(&Ok(()), Some("already up to date"));
                return Ok(json!({
                    "service": service,
                    "updated": false,
                    "image": pulled.reference,
                    "image_id": pulled.old_image,
                }));
            }
            ctx.progress
                .line(format!("pulled a newer {}", pulled.reference))
                .await;
            ctx.progress.phase("recreating", Some(60)).await;
            let result = docker
                .recreate_on_new_image(&container, &pulled.old_image)
                .await
                .map_err(|e| Failure::new("recreate", e.to_string()));
            grant.finish(&result.as_ref().map(|_| ()), Some(&pulled.reference));
            let updated = result?;
            let short = &updated.new_id[..updated.new_id.len().min(12)];
            let old_short = &updated.old_id[..updated.old_id.len().min(12)];
            if Registry::new(&app.state)
                .rekey(
                    &format!("docker:{old_short}"),
                    &format!("docker:{short}"),
                    short,
                )
                .unwrap_or(false)
            {
                app.sync_adopted();
            }
            if updated.old_kept {
                ctx.progress
                    .line(format!(
                        "the old container is still there as {}-before-update",
                        updated.name
                    ))
                    .await;
            }
            Ok(json!({
                "service": format!("docker:{short}"),
                "previous": service,
                "updated": true,
                "image": pulled.reference,
                "image_id": pulled.new_image,
                "previous_image_id": pulled.old_image,
                "old_kept": updated.old_kept,
            }))
        }

        Job::ImagePackages { image } => {
            let grant = authorize(Operation::Machine(MachineOp::ListContainers))?;
            let result = DockerAdapter::default()
                .image_packages(&image)
                .await
                .map_err(|e| Failure::new("packages", e.to_string()));
            grant.finish(&result.as_ref().map(|_| ()), Some(&image));
            result
        }

        Job::Snapshots { service } => {
            let managed = managed(&app, &service).await?;
            Ok(json!({"snapshots": app.snapshotter.list(&managed.name)}))
        }

        Job::Backup { service, reason } => {
            let managed = managed(&app, &service).await?;
            let strategy = super::backup_ops::strategy_for(&managed).await?;
            let grant = authorize(Operation::Data(DataOp::Snapshot {
                service: managed.name.clone(),
            }))?;
            let mut cancel = ctx.cancel.clone();
            let result = super::backup_ops::take_local(
                &app.snapshotter,
                super::backup_ops::keep_for(&app.state, &machine_id(&app), &managed.name, None),
                &managed,
                &strategy,
                &reason,
                &mut cancel,
                &ctx.progress,
            )
            .await;
            grant.finish(
                &result.as_ref().map(|_| ()),
                result
                    .as_ref()
                    .ok()
                    .map(|m| format!("{} bytes via {}", m.total_bytes, m.strategy))
                    .as_deref(),
            );
            Ok(serde_json::to_value(result?).unwrap_or(Value::Null))
        }

        Job::BackupTo {
            service,
            reason,
            prefix,
            destination,
            keep,
        } => {
            let managed = managed(&app, &service).await?;
            let (grant, keep) = super::backup_ops::keep_once_allowed(
                &app.state,
                &machine_id(&app),
                &managed.name,
                keep,
                || {
                    authorize(Operation::Data(DataOp::Snapshot {
                        service: managed.name.clone(),
                    }))
                },
            )?;
            let result = super::backup_ops::backup_to(
                &app,
                &ctx,
                &managed,
                &reason,
                &prefix,
                &destination,
                keep,
            )
            .await;
            grant.finish(
                &result.as_ref().map(|_| ()),
                result
                    .as_ref()
                    .ok()
                    .and_then(|v| v["location"].as_str())
                    .map(|l| format!("sent to {l}{}", kept_note(&app, keep)))
                    .as_deref(),
            );
            result
        }

        Job::BackupReceiver {
            public_key,
            public_keys,
        } => {
            let grant = authorize(Operation::Machine(MachineOp::ManageSshKeys {
                user: super::backup_ops::RECEIVER_USER.into(),
            }))?;
            let keys = match public_keys {
                Some(keys) => super::backup_ops::ReceiverKeys::Exactly(keys),
                None => super::backup_ops::ReceiverKeys::Add(public_key),
            };
            let result = super::backup_ops::receiver(keys).await;
            grant.finish(&result.as_ref().map(|_| ()), Some("backup receiver"));
            result
        }

        Job::Restore {
            service,
            snapshot,
            keep,
            received,
        } => {
            let managed = managed(&app, &service).await?;
            // Containers' data is in what they mount, which only inspecting
            // them now tells; the same way the backup found it.
            let strategy = super::backup_ops::strategy_for(&managed).await?;
            let (grant, keep) = super::backup_ops::keep_once_allowed(
                &app.state,
                &machine_id(&app),
                &managed.name,
                keep,
                || {
                    authorize(Operation::Data(DataOp::Restore {
                        service: managed.name.clone(),
                        snapshot: snapshot.clone(),
                    }))
                },
            )?;
            let result = async {
                let sent_from = match &received {
                    Some(received) => {
                        ctx.progress.phase("receive", Some(2)).await;
                        Some(
                            super::backup_ops::take_received(
                                &app, &managed, &strategy, received, &snapshot,
                            )
                            .await?,
                        )
                    }
                    None => None,
                };
                let (safety, restored) =
                    restore_one(&app, &ctx, &managed, &strategy, &snapshot, keep).await?;
                // Restored, and kept with this machine's own snapshots: the
                // copy sent here isn't needed any more.
                if let Some(folder) = sent_from {
                    let _ = std::fs::remove_dir_all(folder);
                }
                Ok::<_, Failure>((safety.count(&ctx.progress).await, restored))
            }
            .await;
            grant.finish(
                &result.as_ref().map(|_| ()),
                result
                    .as_ref()
                    .ok()
                    .map(|(safety, _)| {
                        let from = if received.is_some() {
                            ", sent from another machine"
                        } else {
                            ""
                        };
                        format!(
                            "pre-restore snapshot {safety}{from}{}",
                            kept_note(&app, keep)
                        )
                    })
                    .as_deref(),
            );
            let (safety, restored) = result?;
            Ok(json!({"restored": restored.id, "pre_restore_snapshot": safety}))
        }

        Job::PackageUpdates {
            apply,
            security_only,
        } => {
            let grant = authorize(Operation::Machine(if apply {
                MachineOp::ApplyPackageUpdates { security_only }
            } else {
                MachineOp::QueryPackageUpdates
            }))?;
            let result = packages::package_updates(&ctx, apply, security_only).await;
            grant.finish(
                &result.as_ref().map(|_| ()),
                result
                    .as_ref()
                    .ok()
                    .map(|r| {
                        format!(
                            "{} upgradable, {} security",
                            r.upgradable.len(),
                            r.security.len()
                        )
                    })
                    .as_deref(),
            );
            Ok(serde_json::to_value(result?).unwrap_or(Value::Null))
        }

        Job::PackageInstall { packages } => {
            let grant = authorize(Operation::Machine(MachineOp::ApplyPackageUpdates {
                security_only: false,
            }))?;
            let result = packages::install_packages(&ctx, &packages).await;
            grant.finish(
                &result.as_ref().map(|_| ()),
                Some(format!("{} packages", packages.len())).as_deref(),
            );
            Ok(serde_json::to_value(result?).unwrap_or(Value::Null))
        }

        Job::PackageAdd { packages: names } => {
            let grant = authorize(Operation::Machine(MachineOp::AddPackages {
                packages: names.clone(),
            }))?;
            let result = packages::add_packages(&ctx, &names).await;
            grant.finish(&result.as_ref().map(|_| ()), Some(names.join(" ").as_str()));
            Ok(serde_json::to_value(result?).unwrap_or(Value::Null))
        }

        Job::PackageInstallVersions {
            packages: versions,
            allow_downgrade,
        } => {
            let grant = authorize(Operation::Machine(MachineOp::ApplyPackageUpdates {
                security_only: false,
            }))?;
            let result = packages::install_versions(&ctx, &versions, allow_downgrade).await;
            let note = versions
                .iter()
                .map(|p| format!("{}={}", p.name, p.version))
                .collect::<Vec<_>>()
                .join(" ");
            grant.finish(&result.as_ref().map(|_| ()), Some(note.as_str()));
            Ok(serde_json::to_value(result?).unwrap_or(Value::Null))
        }

        Job::PackageHold {
            packages: names,
            hold,
        } => {
            let grant = authorize(Operation::Machine(MachineOp::HoldPackages {
                hold,
                packages: names.clone(),
            }))?;
            let result = packages::hold_packages(&ctx, &names, hold).await;
            grant.finish(
                &result.as_ref().map(|_| ()),
                result
                    .as_ref()
                    .ok()
                    .map(|r| format!("{} held", r.held.len()))
                    .as_deref(),
            );
            Ok(serde_json::to_value(result?).unwrap_or(Value::Null))
        }

        Job::RestartStale { units, systemd } => {
            let grant = authorize(Operation::Machine(MachineOp::RestartStaleServices {
                units: units.clone(),
            }))?;
            let result = restarts::restart_stale(&ctx, &units, systemd).await;
            grant.finish(
                &result.as_ref().map(|_| ()),
                Some(format!("{} services", units.len())).as_deref(),
            );
            Ok(serde_json::to_value(result?).unwrap_or(Value::Null))
        }

        Job::CloneReceiver { public_key } => {
            let grant = authorize(Operation::Machine(MachineOp::CloneReceive { open: true }))?;
            let mut cancel = ctx.cancel.clone();
            let result = daemon_machine_clone::receiver::set_up(
                &clone_machine(&app),
                &public_key,
                &mut cancel,
                &ctx.progress,
            )
            .await;
            grant.finish(&result.as_ref().map(|_| ()), Some("machine copy receiver"));
            result
        }

        Job::CloneSend {
            host,
            port,
            user: _,
            private_key,
            host_key,
            final_round,
        } => {
            let grant = authorize(Operation::Machine(MachineOp::CloneSend {
                host: host.clone(),
                stop_writers: final_round,
            }))?;
            let mut cancel = ctx.cancel.clone();
            let target = daemon_machine_clone::send::Target {
                host: &host,
                port,
                private_key: &private_key,
                host_key: &host_key,
            };
            let result = daemon_machine_clone::send::send(
                &clone_machine(&app),
                target,
                final_round,
                &ctx.id.to_string(),
                &mut cancel,
                &ctx.progress,
            )
            .await;
            grant.finish(
                &result.as_ref().map(|_| ()),
                Some(if final_round { "final copy" } else { "copy" }),
            );
            result
        }

        Job::CloneApply { reboot } => {
            let grant = authorize(Operation::Machine(MachineOp::CloneApply))?;
            let mut cancel = ctx.cancel.clone();
            let result = daemon_machine_clone::apply::apply(
                &clone_machine(&app),
                reboot,
                &mut cancel,
                &ctx.progress,
            )
            .await;
            grant.finish(
                &result.as_ref().map(|_| ()),
                Some(if reboot {
                    "restarting after"
                } else {
                    "no restart"
                }),
            );
            result
        }

        Job::CloneStop { disable } => {
            let grant = authorize(Operation::Machine(MachineOp::CloneUnits {
                units: Vec::new(),
                start: false,
            }))?;
            let mut cancel = ctx.cancel.clone();
            let result = daemon_machine_clone::writers::stop(&mut cancel, &ctx.progress).await;
            if let (true, Ok(units)) = (disable, &result) {
                daemon_machine_clone::writers::disable(units, &mut cancel, &ctx.progress).await;
            }
            grant.finish(
                &result.as_ref().map(|_| ()),
                result.as_ref().ok().map(|u| u.join(",")).as_deref(),
            );
            Ok(json!({ "stopped": result? }))
        }

        Job::CloneStart { units } => {
            let grant = authorize(Operation::Machine(MachineOp::CloneUnits {
                units: units.clone(),
                start: true,
            }))?;
            let mut cancel = ctx.cancel.clone();
            let (started, failed) =
                daemon_machine_clone::writers::start(&units, true, &mut cancel, &ctx.progress)
                    .await;
            grant.finish::<String>(&Ok(()), Some(&format!("{} didn't start", failed.len())));
            Ok(json!({ "started": started, "failed": failed }))
        }

        Job::CloneCleanup { public_key } => {
            let grant = authorize(Operation::Machine(MachineOp::CloneReceive { open: false }))?;
            let result = daemon_machine_clone::receiver::clean_up(
                &clone_machine(&app),
                &public_key,
                &ctx.progress,
            )
            .await;
            grant.finish(&result.as_ref().map(|_| ()), None);
            result
        }

        Job::Reboot => {
            let grant = authorize(Operation::Machine(MachineOp::Reboot))?;
            machine::reboot_soon();
            grant.finish::<String>(&Ok(()), Some("in 5 seconds"));
            Ok(json!({"rebooting_in_secs": 5}))
        }

        Job::FirewallRule { action, rule } => {
            let grant = authorize(Operation::Machine(MachineOp::WriteFirewall {
                rule: format!("{action:?} {rule}").to_lowercase(),
            }))?;
            let backend = app.config.read().unwrap().integrations.firewall;
            if matches!(action, FirewallAction::Open | FirewallAction::Close) {
                let result =
                    ports::change(&ctx, backend, &app.paths.state_dir, action, &rule).await;
                grant.finish(&result.as_ref().map(|_| ()), None);
                return result;
            }
            let result = machine::firewall(&ctx, backend, action, &rule).await;
            if result.is_ok() {
                ports::persist(&ctx, backend, &app.paths.state_dir).await;
            }
            grant.finish(&result.as_ref().map(|_| ()), None);
            Ok(json!({"status": result?}))
        }

        Job::Network(spec) => {
            // Checked before the audit line, which names the network.
            daemon_network::spec::check_network_id(&spec.network)?;
            let grant = authorize(Operation::Machine(MachineOp::WriteNetwork {
                network: spec.network.clone(),
            }))?;
            let backend = app.config.read().unwrap().integrations.firewall;
            let result = app
                .networks
                .apply(
                    &daemon_network::exec::SystemExec,
                    backend,
                    &spec,
                    Some(&ctx.progress),
                )
                .await;
            grant.finish(
                &result.as_ref().map(|_| ()),
                Some(&format!("{:?}", spec.action).to_lowercase()),
            );
            result
        }

        Job::Tunnel { action, token } => {
            // Checked before the audit line and before anything changes;
            // a refusal never repeats the token.
            let token = match action {
                daemon_protocol::TunnelAction::Up => {
                    Some(super::tunnel::check_token(token.as_deref())?)
                }
                daemon_protocol::TunnelAction::Down => None,
            };
            let grant = authorize(Operation::Machine(MachineOp::WriteTunnel))?;
            let files = super::tunnel::Files::new(&app.paths.config_dir);
            let mut cancel = ctx.cancel.clone();
            let result = super::tunnel::apply(
                &app.deployer.proxy(),
                &files,
                action,
                token.as_ref(),
                &mut cancel,
                &ctx.progress,
            )
            .await;
            grant.finish(
                &result.as_ref().map(|_| ()),
                Some(match action {
                    daemon_protocol::TunnelAction::Up => "up",
                    daemon_protocol::TunnelAction::Down => "down",
                }),
            );
            result
        }

        Job::SiteOptions { service, options } => {
            daemon_deploy::site_options::validate(&options)?;
            let grant = authorize(Operation::Deploy(DeployOp::WriteProxyConfig {
                service: service.clone(),
            }))?;
            let mut cancel = ctx.cancel.clone();
            let result = app
                .deployer
                .proxy()
                .set_site_options(&service, &options, &mut cancel, &ctx.progress)
                .await;
            grant.finish(&result.as_ref().map(|_| ()), Some("site options"));
            result
        }

        Job::Traffic { enabled } => {
            let grant = authorize(Operation::Deploy(DeployOp::WriteProxyConfig {
                service: "traffic".into(),
            }))?;
            let mut cancel = ctx.cancel.clone();
            let proxy = app.deployer.proxy();
            // With no proxy of ServerOS's, only the sites in the machine's
            // own web server configs are counted.
            let ours = if proxy.backend == daemon_core::config::ProxyBackend::None {
                Ok(json!({ "enabled": enabled, "sites": 0 }))
            } else {
                proxy.set_traffic(enabled, &mut cancel, &ctx.progress).await
            };
            let result = match ours {
                Ok(mut value) => {
                    app.state
                        .kv_set(
                            super::traffic::EXISTING_KEY,
                            if enabled { "on" } else { "off" },
                        )
                        .map_err(|e| {
                            Failure::new("traffic", format!("could not save the setting: {e}"))
                        })?;
                    let (existing, unlogged) = if enabled {
                        let planned = super::traffic::existing_plan(&app, &proxy).await;
                        let unlogged = planned
                            .sites
                            .iter()
                            .filter(|s| s.info.unlogged.is_some())
                            .count();
                        (planned.sites.len() - unlogged, unlogged)
                    } else {
                        (0, 0)
                    };
                    if enabled {
                        ctx.progress
                            .line(format!(
                                "Counting {existing} site(s) from the access logs the machine's own web servers already write, read only"
                            ))
                            .await;
                        if unlogged > 0 {
                            ctx.progress
                                .line(format!("{unlogged} site(s) write no access log, so there's nothing to count for them yet"))
                                .await;
                        }
                    }
                    value["existing"] = json!(existing);
                    value["unlogged"] = json!(unlogged);
                    Ok(value)
                }
                Err(failure) => Err(failure),
            };
            grant.finish(
                &result.as_ref().map(|_| ()),
                Some(if enabled { "on" } else { "off" }),
            );
            result
        }

        Job::TrafficTiming { site, apply } => {
            let proxy = app.deployer.proxy();
            let places = timing_places(&app, &proxy);
            let planned = super::traffic::existing_plan(&app, &proxy).await;
            let found = planned.site(&site).ok_or_else(|| {
                Failure::new(
                    "traffic",
                    format!("{site} isn't a site this machine's own web server serves"),
                )
            })?;
            let fix = daemon_deploy::timing::plan_fix(found, &places)?;
            if !apply {
                return Ok(fix.describe(false));
            }
            let grant = authorize(Operation::Deploy(DeployOp::WriteProxyConfig {
                service: format!("traffic-timing:{site}"),
            }))?;
            let mut cancel = ctx.cancel.clone();
            let result =
                daemon_deploy::timing::apply_fix(&fix, &places, &mut cancel, &ctx.progress).await;
            grant.finish(&result.as_ref().map(|_| ()), Some("response times"));
            result
        }

        Job::TrafficLogging {
            site,
            action,
            apply,
        } => {
            let proxy = app.deployer.proxy();
            let places = timing_places(&app, &proxy);
            let planned = super::traffic::existing_plan(&app, &proxy).await;
            let found = planned.site(&site).ok_or_else(|| {
                Failure::new(
                    "traffic",
                    format!("{site} isn't a site of this machine's own web servers"),
                )
            })?;
            let fix = match action {
                daemon_protocol::TrafficLoggingAction::Add => {
                    daemon_deploy::logging::plan_add(found, &places)?
                }
                daemon_protocol::TrafficLoggingAction::Remove => {
                    daemon_deploy::logging::plan_remove(found, &places)?
                }
            };
            if !apply {
                return Ok(fix.describe(false));
            }
            let grant = authorize(Operation::Deploy(DeployOp::WriteProxyConfig {
                service: format!("traffic-logging:{site}"),
            }))?;
            let mut cancel = ctx.cancel.clone();
            let result =
                daemon_deploy::timing::apply_fix(&fix, &places, &mut cancel, &ctx.progress).await;
            grant.finish(
                &result.as_ref().map(|_| ()),
                Some(match action {
                    daemon_protocol::TrafficLoggingAction::Add => "logging on",
                    daemon_protocol::TrafficLoggingAction::Remove => "logging off",
                }),
            );
            result
        }

        Job::TrafficSource { action, name, path } => {
            let grant = authorize(Operation::Deploy(DeployOp::WriteProxyConfig {
                service: format!("traffic-source:{name}"),
            }))?;
            let result = set_manual(&app, action, &name, path.as_deref());
            grant.finish(&result.as_ref().map(|_| ()), Some("log file"));
            result
        }

        Job::SshKey {
            user,
            action,
            public_key,
        } => {
            let grant = authorize(Operation::Machine(MachineOp::ManageSshKeys {
                user: user.clone(),
            }))?;
            let result = machine::ssh_key(&user, action, &public_key);
            grant.finish(
                &result.as_ref().map(|_| ()),
                Some(&format!("{action:?}").to_lowercase()),
            );
            Ok(json!({"keys": result?}))
        }

        Job::Adopt { service, dry_run } => {
            if dry_run {
                return Ok(serde_json::to_value(
                    app.importer
                        .preview(&service)
                        .map_err(|e| Failure::new("adopt", e.to_string()))?,
                )
                .unwrap_or(Value::Null));
            }
            let grant = authorize(Operation::Service(ServiceOp::Adopt {
                service: service.clone(),
            }))?;
            let result = app
                .importer
                .adopt(&service, daemon_state::State::now())
                .map_err(|e| Failure::new("adopt", e.to_string()));
            grant.finish(
                &result.as_ref().map(|_| ()),
                Some("no restart, no config changes"),
            );
            let outcome = result?;
            app.sync_adopted();
            app.add_roots(&outcome.new_roots);
            Ok(serde_json::to_value(outcome).unwrap_or(Value::Null))
        }

        Job::Unadopt { service } => {
            let grant = authorize(Operation::Service(ServiceOp::Unadopt {
                service: service.clone(),
            }))?;
            let result = app
                .importer
                .unadopt(&service)
                .map_err(|e| Failure::new("unadopt", e.to_string()));
            app.sync_adopted();
            grant.finish(
                &result.as_ref().map(|_| ()),
                result
                    .as_ref()
                    .ok()
                    .map(|r| format!("{} ServerOS-added artifact(s) removed", r.len()))
                    .as_deref(),
            );
            Ok(json!({"removed": result?}))
        }

        Job::OpenTerminal { user, session } => {
            let grant = authorize(Operation::Data(DataOp::OpenTerminal { user: user.clone() }))?;
            let result = app
                .sessions
                .open(session, &user, &actor.name, app.stream_sender())
                .map_err(|e| Failure::new("terminal", e.to_string()));
            grant.finish(
                &result.as_ref().map(|_| ()),
                Some(&format!("session {session}")),
            );
            let opened = result?;
            Ok(json!({"session": session, "user": opened.user, "recording": opened.recording}))
        }

        Job::TailLogs { source, session } => {
            let parsed = Source::parse(&source).ok_or_else(|| {
                Failure::new(
                    "logs",
                    format!("{source:?} is not a log source (unit:, docker:, or file:)"),
                )
            })?;
            let op = match &parsed {
                Source::Unit(unit) => Operation::Machine(MachineOp::ReadJournal {
                    unit: Some(unit.clone()),
                }),
                Source::Container(c) => {
                    Operation::Service(ServiceOp::ReadLogs { service: c.clone() })
                }
                Source::File(path) => Operation::Machine(MachineOp::ReadNamedLog {
                    path: PathBuf::from(path),
                }),
            };
            let grant = authorize(op)?;
            let result = LogTail::start(session, &parsed, 200, app.stream_sender())
                .map_err(|e| Failure::new("logs", e.to_string()));
            grant.finish(
                &result.as_ref().map(|_| ()),
                Some(&format!("session {session}")),
            );
            app.tails
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(session, result?);
            Ok(json!({"session": session}))
        }
    }
}

#[allow(dead_code)]
fn _keep(_: &Path) {}

/// Where the logging and timing changes put things.
fn timing_places(app: &App, proxy: &daemon_deploy::proxy::Proxy) -> daemon_deploy::timing::Places {
    daemon_deploy::timing::Places {
        traffic_dir: proxy.traffic_dir.clone(),
        nginx_conf: ["/etc/nginx/nginx.conf", "/usr/local/nginx/conf/nginx.conf"]
            .into_iter()
            .map(PathBuf::from)
            .find(|p| p.exists())
            .unwrap_or_else(|| PathBuf::from("/etc/nginx/nginx.conf")),
        nginx_format_file: daemon_deploy::timing::NGINX_FORMAT_FILE.into(),
        backups: app.paths.state_dir.join("backups").join("traffic-timing"),
    }
}

/// The most log files that can be set by hand.
const MAX_MANUAL: usize = 20;

/// Adds or removes a log file set by hand. Only ever read, like the web
/// servers' own logs.
fn set_manual(
    app: &App,
    action: daemon_protocol::TrafficLoggingAction,
    name: &str,
    path: Option<&str>,
) -> Result<Value, Failure> {
    let refuse = |message: String| Failure::new("traffic", message);
    let mut list = super::traffic::manual(app);
    let key = match action {
        daemon_protocol::TrafficLoggingAction::Add => {
            let name = name.trim();
            if name.is_empty() || name.len() > 60 {
                return Err(refuse("give the log a name of up to 60 characters".into()));
            }
            let path = PathBuf::from(path.unwrap_or_default().trim());
            let forbidden = ["/proc", "/sys", "/dev", "/run/secrets"];
            if !path.is_absolute() || forbidden.iter().any(|f| path.starts_with(f)) {
                return Err(refuse(format!(
                    "{} isn't a log file ServerOS can read",
                    path.display()
                )));
            }
            if !std::fs::metadata(&path).is_ok_and(|m| m.is_file()) {
                return Err(refuse(format!("there's no file at {}", path.display()))
                    .with_next_step(
                        "Check the path, and that the app has written to it at least once.",
                    ));
            }
            let key = daemon_deploy::existing::manual_key(name);
            list.retain(|m| m.key != key);
            if list.len() >= MAX_MANUAL {
                return Err(refuse(format!(
                    "ServerOS reads at most {MAX_MANUAL} log files set by hand"
                )));
            }
            list.push(daemon_deploy::existing::Manual {
                key: key.clone(),
                name: name.to_string(),
                path,
            });
            key
        }
        daemon_protocol::TrafficLoggingAction::Remove => {
            let before = list.len();
            list.retain(|m| m.key != name && m.name != name);
            if list.len() == before {
                return Err(refuse(format!("{name} isn't a log file set by hand")));
            }
            name.to_string()
        }
    };
    let json = serde_json::to_string(&list).unwrap_or_else(|_| "[]".into());
    app.state
        .kv_set(super::traffic::MANUAL_KEY, &json)
        .map_err(|e| refuse(format!("could not save the setting: {e}")))?;
    Ok(json!({ "site": key, "files": list.len() }))
}

#[cfg(test)]
mod secret_tests {
    use super::deploy_secrets;

    const EDGE_TOKEN: &str = "cfut_edgeToken0123456789abcdefXYZ";
    const EDGE_CERT_BODY: &str = "MIIDedgeCertificateBodyLine0123456789abcdef";
    const EDGE_KEY_BODY: [&str; 2] = [
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjEdgeKeyLineOne",
        "EdgeKeyLineTwo0123456789abcdefABCDEF0123456789",
    ];

    fn edge_cert() -> String {
        format!("-----BEGIN CERTIFICATE-----\n{EDGE_CERT_BODY}\n-----END CERTIFICATE-----\n")
    }

    fn edge_key() -> String {
        let [one, two] = EDGE_KEY_BODY;
        format!("-----BEGIN PRIVATE KEY-----\n{one}\n{two}\n-----END PRIVATE KEY-----\n")
    }

    /// The real handler, plus what a proxy that turned them down might
    /// print: the token and certificate in a line, the token in the error.
    struct EchoingEdge(super::JobHandler);

    impl daemon_jobs::Handler for EchoingEdge {
        fn handle(&self, ctx: daemon_jobs::JobContext) -> daemon_jobs::HandlerFuture {
            let progress = ctx.progress.clone();
            let real = self.0.handle(ctx);
            Box::pin(async move {
                progress
                    .line(format!("proxy: token {EDGE_TOKEN} refused"))
                    .await;
                progress
                    .line(format!("proxy: bad certificate {}", edge_cert()))
                    .await;
                real.await.map_err(|f| {
                    daemon_jobs::Failure::new(
                        f.phase,
                        format!("{} (proxy: token {EDGE_TOKEN} refused)", f.message),
                    )
                })
            })
        }

        fn known_secrets(&self, job: &daemon_protocol::Job) -> Vec<String> {
            self.0.known_secrets(job)
        }

        fn log_secrets(&self, job: &daemon_protocol::Job) -> Vec<String> {
            self.0.log_secrets(job)
        }
    }

    /// An edge job run as the daemon runs it: the real handler on a real
    /// `App` (in a temporary folder), through the runner. It stops at the
    /// project network check, before anything on the machine changes.
    #[tokio::test]
    async fn an_edge_jobs_certificate_key_and_token_never_reach_state_db_or_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let paths = daemon_core::Paths::under(dir.path());
        for (owned, _) in paths.owned_directories() {
            std::fs::create_dir_all(owned).unwrap();
        }
        let state = std::sync::Arc::new(daemon_state::State::in_memory().unwrap());
        let audit =
            std::sync::Arc::new(daemon_audit::AuditLog::open(&paths.actions_log()).unwrap());
        let broker = std::sync::Arc::new(daemon_capability::Broker::new(
            std::sync::Arc::clone(&audit),
            Default::default(),
        ));
        let (outbound, _outbound_rx) = tokio::sync::mpsc::channel(64);
        let app = std::sync::Arc::new(super::App::new(
            paths.clone(),
            daemon_core::Config::new("api.serveros.com", "mch_1"),
            daemon_core::BuildInfo::current(),
            std::sync::Arc::clone(&state),
            audit,
            broker,
            daemon_identity::Identity {
                key_pem: String::new(),
                cert_pem: String::new(),
                ca_pem: String::new(),
            },
            outbound,
            daemon_selfupdate::RollbackGuard {
                binary: paths.binary.clone(),
                state_dir: paths.state_dir.clone(),
            },
            None,
        ));
        let (tx, mut rx) = tokio::sync::mpsc::channel(256);
        let runner = daemon_jobs::Runner::new(
            std::sync::Arc::clone(&state),
            std::sync::Arc::new(EchoingEdge(super::JobHandler {
                app: std::sync::Arc::clone(&app),
            })),
            tx,
            std::time::Duration::from_secs(5),
        );
        let job: daemon_protocol::Job = serde_json::from_value(serde_json::json!({
            "type": "upstreams", "service": "shop", "edge": true,
            "domains": ["shop.example.com"], "remote": ["10.64.3.3:23104"],
            "tls_mode": "origin_ca",
            "env": {
                "SERVEROS_ORIGIN_CERT": edge_cert(),
                "SERVEROS_ORIGIN_KEY": edge_key(),
                // As pasted, newline and all: scrubbed as sent and trimmed.
                "CLOUDFLARE_API_TOKEN": format!("{EDGE_TOKEN}\n"),
            },
        }))
        .unwrap();
        let id = uuid::Uuid::new_v4();
        runner
            .submit(
                id,
                daemon_protocol::Command {
                    actor: daemon_protocol::Actor {
                        kind: daemon_protocol::ActorKind::User,
                        name: "someone".into(),
                        id: None,
                        via: None,
                        client: None,
                        tool: None,
                        call: None,
                    },
                    confirmed: true,
                    timeout_secs: None,
                    job,
                },
            )
            .await;
        let mut sent = Vec::new();
        while let Some(update) = rx.recv().await {
            sent.extend(update.log);
            if let Some(error) = &update.error {
                sent.push(serde_json::to_string(error).unwrap());
            }
            if update.state.is_terminal() {
                assert_eq!(update.state, daemon_protocol::JobState::Failed);
                break;
            }
        }

        let record = state.job(id).unwrap().unwrap();
        let error = record.error.clone().unwrap_or_default();
        // The real handler ran, and stopped where it should.
        assert!(
            error.contains("isn't another machine on this machine's project network"),
            "{error}"
        );
        let actions = std::fs::read_to_string(paths.actions_log()).unwrap();
        let never = [
            EDGE_TOKEN,
            EDGE_CERT_BODY,
            EDGE_KEY_BODY[0],
            EDGE_KEY_BODY[1],
        ];
        for secret in never {
            assert!(
                !record.payload.contains(secret),
                "{secret} in {}",
                record.payload
            );
            assert!(!record.log.contains(secret), "{secret} in {}", record.log);
            assert!(!error.contains(secret), "{secret} in {error}");
            assert!(
                !sent.iter().any(|l| l.contains(secret)),
                "{secret} in {sent:?}"
            );
            assert!(!actions.contains(secret), "{secret} in {actions}");
        }
        // What the job was is still there to read.
        for kept in [
            "\"service\":\"shop\"",
            "shop.example.com",
            "10.64.3.3:23104",
            "\"tls_mode\":\"origin_ca\"",
            "SERVEROS_ORIGIN_KEY",
        ] {
            assert!(
                record.payload.contains(kept),
                "{kept} not in {}",
                record.payload
            );
        }
        assert!(
            record.log.contains("proxy: token [redacted] refused"),
            "{}",
            record.log
        );
    }

    #[test]
    fn a_snapshot_in_the_result_keeps_no_known_value_in_its_name() {
        let state = std::sync::Arc::new(daemon_state::State::in_memory().unwrap());
        let (tx, _rx) = tokio::sync::mpsc::channel(4);
        let progress = daemon_jobs::Progress::new(uuid::Uuid::new_v4(), state, tx, vec![]);
        progress.add_secrets(["example pass phrase".to_string()]);
        assert_eq!(
            super::snapshot_entry(
                "docker:0123456789ab",
                "serveros-shop-example pass phrase-1",
                ("20261209-120000", 42),
                &progress
            ),
            serde_json::json!({
                "service": "docker:0123456789ab",
                "name": "serveros-shop-[redacted]-1",
                "snapshot": "20261209-120000",
                "bytes": 42,
            })
        );
    }

    #[test]
    fn deploy_secrets_cover_registry_passwords_and_the_repo_token() {
        let spec: daemon_protocol::DeploySpec = serde_json::from_value(serde_json::json!({
            "service": "web",
            "commit": "abc",
            "env": {"APP_KEY": "base64:k"},
            "repo_token": "ghs_token",
            "registries": [{"host": "ghcr.io", "username": "acme", "password": "ghp_secret"}],
        }))
        .unwrap();
        let mut secrets = deploy_secrets(&spec);
        secrets.sort();
        assert_eq!(secrets, ["base64:k", "ghp_secret", "ghs_token"]);
    }

    /// Runs a deploy the way the real handler keeps its secrets: the same
    /// lists of what to scrub, and the same way fetched values are taken
    /// in. Then it prints every token and value it has.
    struct FetchingDeploy;

    impl daemon_jobs::Handler for FetchingDeploy {
        fn handle(&self, ctx: daemon_jobs::JobContext) -> daemon_jobs::HandlerFuture {
            Box::pin(async move {
                let daemon_protocol::Job::Deploy(mut spec) = ctx.command.job.clone() else {
                    unreachable!()
                };
                let refs = spec.secrets.take().unwrap();
                let fetched = std::collections::BTreeMap::from([
                    ("DB_PASSWORD".to_string(), "fetched-db-pass".to_string()),
                    ("API_KEY".to_string(), "sk-fetched-key".to_string()),
                    ("MODE".to_string(), "live".to_string()),
                ]);
                super::take_in_secrets(&ctx.progress, &mut spec, fetched).await;
                for wrap in &refs.wraps {
                    ctx.progress
                        .line(format!("unwrapping {}", wrap.token.0))
                        .await;
                }
                ctx.progress
                    .line(format!(
                        "cloning with {}",
                        spec.repo_token.as_ref().unwrap().0
                    ))
                    .await;
                for (name, value) in &spec.env {
                    ctx.progress.line(format!("{name}={value}")).await;
                }
                Ok(serde_json::Value::Null)
            })
        }

        fn known_secrets(&self, job: &daemon_protocol::Job) -> Vec<String> {
            match job {
                daemon_protocol::Job::Deploy(spec) => deploy_secrets(spec),
                _ => Vec::new(),
            }
        }

        fn log_secrets(&self, job: &daemon_protocol::Job) -> Vec<String> {
            match job {
                daemon_protocol::Job::Deploy(spec) => super::deploy_log_secrets(spec),
                _ => Vec::new(),
            }
        }
    }

    #[tokio::test]
    async fn tokens_and_fetched_values_never_reach_state_db_or_the_log() {
        let state = std::sync::Arc::new(daemon_state::State::in_memory().unwrap());
        let (tx, mut rx) = tokio::sync::mpsc::channel(256);
        let runner = daemon_jobs::Runner::new(
            std::sync::Arc::clone(&state),
            std::sync::Arc::new(FetchingDeploy),
            tx,
            std::time::Duration::from_secs(5),
        );
        let job: daemon_protocol::Job = serde_json::from_value(serde_json::json!({
            "type": "deploy",
            "service": "web",
            "commit": "abc",
            "env": {"APP_ENV": "production"},
            "repo_token": "ghs_repo_token_1",
            "secrets": {
                "address": "https://bao.example.com:8200",
                "wraps": [
                    {"token": "hvs.wrap-one", "expires_at": 1800000300, "env": {"DB_PASSWORD": "password"}},
                    {"token": "hvs.wrap-two", "env": {"API_KEY": "key", "MODE": "mode"}},
                ],
            },
        }))
        .unwrap();
        let id = uuid::Uuid::new_v4();
        runner
            .submit(
                id,
                daemon_protocol::Command {
                    actor: daemon_protocol::Actor {
                        kind: daemon_protocol::ActorKind::User,
                        name: "someone".into(),
                        id: None,
                        via: None,
                        client: None,
                        tool: None,
                        call: None,
                    },
                    confirmed: true,
                    timeout_secs: None,
                    job,
                },
            )
            .await;
        let mut sent = Vec::new();
        while let Some(update) = rx.recv().await {
            sent.extend(update.log);
            if update.state.is_terminal() {
                assert_eq!(update.state, daemon_protocol::JobState::Succeeded);
                break;
            }
        }

        let record = state.job(id).unwrap().unwrap();
        let never = [
            "hvs.wrap-one",
            "hvs.wrap-two",
            "ghs_repo_token_1",
            "fetched-db-pass",
            "sk-fetched-key",
        ];
        for secret in never {
            assert!(
                !record.payload.contains(secret),
                "{secret} in {}",
                record.payload
            );
            assert!(!record.log.contains(secret), "{secret} in {}", record.log);
            assert!(
                !sent.iter().any(|l| l.contains(secret)),
                "{secret} in {sent:?}"
            );
        }
        // Every fetched value is scrubbed whatever its name, down to the
        // shortest the log scrubs (4 characters); plain settings stay.
        assert!(record.log.contains("MODE=[redacted]"), "{}", record.log);
        assert!(record.log.contains("APP_ENV=production"), "{}", record.log);
        assert!(
            record.log.contains("unwrapping [redacted]"),
            "{}",
            record.log
        );
        // The job as kept still says where its secrets came from.
        assert!(record.payload.contains("bao.example.com:8200"));
    }

    #[test]
    fn the_used_token_event_names_settings_and_never_a_token() {
        let failure = daemon_jobs::Failure::new(
            "env",
            "OpenBao at bao.example.com:8200 turned down the one-time token for API_KEY, DB_PASSWORD before it ran out by this machine's clock: something else unwrapped it first, or this machine's clock is behind",
        )
        .with_next_step("Look in OpenBao's audit log for who unwrapped it.");
        let event = super::secret_token_used(
            "web",
            "bao.example.com:8200",
            &["API_KEY".to_string(), "DB_PASSWORD".to_string()],
            &failure,
        );
        assert_eq!(event.kind, daemon_protocol::EventKind::SecretTokenUsed);
        assert_eq!(event.service.as_deref(), Some("web"));
        assert_eq!(event.data["settings"], "API_KEY,DB_PASSWORD");
        assert_eq!(event.data["host"], "bao.example.com:8200");
        assert!(event.summary.contains("API_KEY, DB_PASSWORD"));
        // The deploy's own words, clock and all.
        assert!(event.detail.as_deref().is_some_and(
            |d| d.contains("or this machine's clock is behind. The deploy of web stopped")
        ));
        assert_eq!(
            event.suggested_action.as_deref(),
            Some("Look in OpenBao's audit log for who unwrapped it.")
        );
        let wire = serde_json::to_value(&event).unwrap();
        assert_eq!(wire["kind"], "secret_token_used");
    }

    #[test]
    fn a_deploy_s_one_time_tokens_and_fetched_values_are_secrets() {
        let spec: daemon_protocol::DeploySpec = serde_json::from_value(serde_json::json!({
            "service": "web",
            "commit": "abc",
            "env": {"APP_ENV": "production"},
            "secrets": {
                "address": "https://bao.example.com:8200",
                "wraps": [
                    {"token": "hvs.wrap-one", "env": {"DB_PASSWORD": "password"}},
                    {"token": "hvs.wrap-two", "env": {"API_KEY": "key"}},
                ],
            },
        }))
        .unwrap();
        // Scrubbed from the job state.db keeps, and from its log.
        for list in [deploy_secrets(&spec), super::deploy_log_secrets(&spec)] {
            assert!(list.iter().any(|s| s == "hvs.wrap-one"), "{list:?}");
            assert!(list.iter().any(|s| s == "hvs.wrap-two"), "{list:?}");
        }

        let fetched = super::fetched_secrets(&std::collections::BTreeMap::from([
            ("MODE".to_string(), "live".to_string()),
            (
                "SIGNING_PEM".to_string(),
                "-----BEGIN X-----\n  QUJDREVGR0hJSktM\n-----END X-----".to_string(),
            ),
        ]));
        for scrubbed in ["live", "QUJDREVGR0hJSktM", "-----BEGIN X-----"] {
            assert!(fetched.iter().any(|s| s == scrubbed), "{scrubbed}");
        }
    }

    #[test]
    fn deploy_logs_keep_plain_settings_and_lose_secret_ones() {
        let spec: daemon_protocol::DeploySpec = serde_json::from_value(serde_json::json!({
            "service": "web",
            "commit": "abc",
            "env": {
                "APP_ENV": "production",
                "APP_URL": "https://shop.example.com",
                "APP_KEY": "base64:k",
                "SIGNING_PEM": "-----BEGIN X-----\nQUJDREVGR0hJSktMTU5PUFFSU1RVVldY\n-----END X-----",
            },
            "build": {"args": {"NPM_TOKEN": "npm_abc", "NODE_VERSION": "22"}},
            "repo_token": "ghs_token",
            "registries": [{"host": "ghcr.io", "username": "acme", "password": "ghp_secret"}],
        }))
        .unwrap();
        let logged = super::deploy_log_secrets(&spec);
        for scrubbed in [
            "base64:k",
            "npm_abc",
            "ghs_token",
            "ghp_secret",
            "QUJDREVGR0hJSktMTU5PUFFSU1RVVldY",
        ] {
            assert!(logged.iter().any(|s| s == scrubbed), "{scrubbed}");
        }
        for kept in ["production", "https://shop.example.com", "22"] {
            assert!(!logged.iter().any(|s| s == kept), "{kept}");
        }

        // The job state.db keeps has none of them, build settings included.
        let all = deploy_secrets(&spec);
        for value in ["production", "npm_abc", "22"] {
            assert!(all.iter().any(|s| s == value), "{value}");
        }
    }
}
