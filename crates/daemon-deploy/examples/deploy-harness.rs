//! Test harness for deploys; not shipped. It does what serverosd does with
//! `deploy`, `repo_inspect`, `docker_install` and `resolve_ref` jobs, minus
//! the panel connection: it takes jobs as the panel sends them, one JSON
//! line per connection on a unix socket, runs each through the real job
//! runner and the daemon's own Deployer, and answers with the job's final
//! update and its log as one JSON line. Secrets are scrubbed from the log
//! as serverosd scrubs them.
//!
//!   deploy-harness serve --socket /run/sosdeploy.sock \
//!       [--network-state /var/lib/serveros-net]
//!   echo '{"type":"deploy",...}' | socat - UNIX-CONNECT:/run/sosdeploy.sock
//!
//! Every job update is also appended to `/var/lib/serveros/harness.log`.

use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use daemon_core::Paths;
use daemon_deploy::container::BuildLimits;
use daemon_deploy::proxy::Proxy;
use daemon_deploy::Deployer;
use daemon_jobs::{Failure, Handler, HandlerFuture, JobContext, Runner};
use daemon_protocol::{Actor, ActorKind, Command, Job, JobUpdate};
use daemon_state::State;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::mpsc;

struct DeployHandler {
    deployer: Arc<Deployer>,
    /// The network-harness's state folder, for this machine's networks.
    network_state: PathBuf,
}

/// This machine's address on each network the network-harness has up, as
/// serverosd reads them from its own state. None when it has none.
fn network_addresses(dir: &std::path::Path) -> Vec<String> {
    let db = dir.join("state.db");
    if !db.exists() {
        return Vec::new();
    }
    let Ok(state) = State::open(&db) else {
        return Vec::new();
    };
    daemon_network::Networks::new(Arc::new(state), dir.join("networks"))
        .stored()
        .into_iter()
        .filter(|n| n.action == daemon_protocol::NetworkAction::Up)
        .filter_map(|n| n.address)
        .collect()
}

impl Handler for DeployHandler {
    fn handle(&self, ctx: JobContext) -> HandlerFuture {
        let deployer = Arc::clone(&self.deployer);
        let network_state = self.network_state.clone();
        Box::pin(async move {
            let mut cancel = ctx.cancel.clone();
            let value = |v: serde_json::Result<serde_json::Value>| v.unwrap_or_default();
            match ctx.command.job.clone() {
                Job::Deploy(spec) => {
                    let result = deployer.deploy(&ctx, &spec).await;
                    // As serverosd does: rollbacks and scaling read the
                    // domains the app was last deployed with.
                    if result.is_ok() {
                        let _ = deployer.state.kv_set(
                            &format!("deploy.{}.domains", spec.service),
                            &serde_json::to_string(&spec.domains).unwrap_or_default(),
                        );
                    }
                    result.map(|r| value(serde_json::to_value(r)))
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
                    // As serverosd does, from the networks the
                    // network-harness beside it was told to have.
                    let networks = network_addresses(&network_state);
                    if edge {
                        let job = daemon_deploy::deployer::EdgeJob {
                            domains: &domains,
                            remote: &remote,
                            options: options.as_ref(),
                            tls: tls_mode.unwrap_or(daemon_protocol::EdgeTls::Auto),
                            secrets: &env,
                        };
                        deployer
                            .edge(&ctx, &service, &job, &networks)
                            .await
                            .map(|r| value(serde_json::to_value(r)))
                    } else {
                        deployer
                            .upstreams(&ctx, &service, &remote, &networks)
                            .await
                            .map(|r| value(serde_json::to_value(r)))
                    }
                }
                Job::Retire { service, rollback } => deployer
                    .retire(&ctx, &service, rollback)
                    .await
                    .map(|r| value(serde_json::to_value(r))),
                Job::Scale {
                    service,
                    replicas,
                    drain_secs,
                    elsewhere,
                    shared_storage,
                    compose_service,
                } => deployer
                    .scale(
                        &ctx,
                        &service,
                        replicas,
                        drain_secs,
                        elsewhere,
                        shared_storage,
                        compose_service.as_deref(),
                    )
                    .await
                    .map(|r| value(serde_json::to_value(r))),
                Job::Rollback { service, release, .. } => {
                    let domains: Vec<String> = deployer
                        .state
                        .kv_get(&format!("deploy.{service}.domains"))
                        .ok()
                        .flatten()
                        .and_then(|j| serde_json::from_str(&j).ok())
                        .unwrap_or_default();
                    deployer
                        .rollback(&ctx, &service, release.as_deref(), &domains)
                        .await
                        .map(|r| value(serde_json::to_value(r)))
                }
                Job::RepoInspect {
                    service,
                    repo,
                    git_ref,
                    base_dir,
                    repo_token,
                } => deployer
                    .inspect_repo(
                        &ctx.id.to_string(),
                        service.as_deref(),
                        &repo,
                        git_ref.as_deref(),
                        base_dir.as_deref(),
                        repo_token.as_ref().map(|t| t.0.as_str()),
                        &mut cancel,
                    )
                    .await
                    .map(|r| value(serde_json::to_value(r))),
                Job::DockerInstall => {
                    daemon_deploy::docker_install::install(&mut cancel, &ctx.progress)
                        .await
                        .map(|r| value(serde_json::to_value(r)))
                }
                Job::ResolveRef {
                    service,
                    repo,
                    git_ref,
                    repo_token,
                } => deployer
                    .resolve_ref(
                        &service,
                        &repo,
                        git_ref.as_deref(),
                        repo_token.as_ref().map(|t| t.0.as_str()),
                        &mut cancel,
                    )
                    .await
                    .map(|r| value(serde_json::to_value(r))),
                _ => Err(Failure::new(
                    "harness",
                    "only deploy, scale, rollback, repo_inspect, docker_install and resolve_ref jobs here",
                )),
            }
        })
    }

    // As serverosd's handler: settings, build settings, tokens and
    // registry passwords are scrubbed from the log.
    fn known_secrets(&self, job: &Job) -> Vec<String> {
        match job {
            Job::Deploy(spec) => spec
                .env
                .values()
                .cloned()
                .chain(spec.build.iter().flat_map(|b| b.args.values().cloned()))
                .chain(spec.repo_token.iter().map(|t| t.0.clone()))
                .chain(spec.registries.iter().map(|r| r.password.0.clone()))
                .filter(|s| !s.is_empty())
                .collect(),
            Job::RepoInspect { repo_token, .. } | Job::ResolveRef { repo_token, .. } => {
                repo_token.iter().map(|t| t.0.clone()).collect()
            }
            _ => Vec::new(),
        }
    }
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn log(path: &PathBuf, line: &str) {
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = writeln!(f, "{line}");
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) != Some("serve") {
        eprintln!("usage: deploy-harness serve --socket PATH");
        std::process::exit(2);
    }
    let socket = PathBuf::from(arg(&args, "--socket").unwrap_or("/run/sosdeploy.sock".into()));
    let network_state =
        PathBuf::from(arg(&args, "--network-state").unwrap_or("/var/lib/serveros-net".into()));
    let paths = Paths::default();
    for (dir, _) in paths.owned_directories() {
        std::fs::create_dir_all(dir)?;
    }
    let log_path = paths.state_dir.join("harness.log");
    let state = Arc::new(State::open(&paths.state_db())?);
    let deployer = Arc::new(Deployer {
        paths: paths.clone(),
        state: Arc::clone(&state),
        proxy: std::sync::RwLock::new(Proxy::default()),
        build_limits: BuildLimits {
            cpu_percent: 200,
            memory_mb: 4096,
        },
    });

    // As serverosd does when it starts: copies nothing knows of go.
    {
        let deployer = Arc::clone(&deployer);
        tokio::spawn(async move {
            let removed = deployer.reconcile_copies().await;
            if !removed.is_empty() {
                eprintln!(
                    "removed copies that neither the ledger nor the proxy knew of: {removed:?}"
                );
            }
        });
    }

    let (tx, mut updates) = mpsc::channel::<JobUpdate>(1024);
    let runner = Arc::new(Runner::new(
        Arc::clone(&state),
        Arc::new(DeployHandler {
            deployer: Arc::clone(&deployer),
            network_state,
        }),
        tx,
        Duration::from_secs(3600),
    ));

    // Each job's updates go to the connection that sent it, so jobs run
    // side by side (a scale sent while a deploy runs, say).
    type Waiting = Arc<std::sync::Mutex<HashMap<uuid::Uuid, mpsc::UnboundedSender<JobUpdate>>>>;
    let waiting: Waiting = Arc::default();
    {
        let waiting = Arc::clone(&waiting);
        tokio::spawn(async move {
            while let Some(update) = updates.recv().await {
                if let Ok(text) = serde_json::to_string(&update) {
                    log(&log_path, &text);
                }
                let to = waiting.lock().unwrap().get(&update.job_id).cloned();
                if let Some(to) = to {
                    let _ = to.send(update);
                }
            }
        });
    }

    let _ = std::fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket)?;
    eprintln!("listening on {}", socket.display());

    loop {
        let (stream, _) = listener.accept().await?;
        let runner = Arc::clone(&runner);
        let waiting = Arc::clone(&waiting);
        tokio::spawn(async move {
            let (read, mut write) = stream.into_split();
            let mut line = String::new();
            if BufReader::new(read).read_line(&mut line).await.is_err() {
                return;
            }

            let job: Job = match serde_json::from_str(&line) {
                Ok(job) => job,
                Err(e) => {
                    let answer = serde_json::json!({"state": "rejected", "error": e.to_string()});
                    let _ = write.write_all(format!("{answer}\n").as_bytes()).await;
                    return;
                }
            };
            let id = uuid::Uuid::new_v4();
            let (to, mut mine) = mpsc::unbounded_channel();
            waiting.lock().unwrap().insert(id, to);
            runner
                .submit(
                    id,
                    Command {
                        actor: Actor {
                            kind: ActorKind::Panel,
                            name: "e2e".into(),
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

            let mut lines = Vec::new();
            while let Some(update) = mine.recv().await {
                lines.extend(update.log.clone());
                if update.state.is_terminal() {
                    let answer = serde_json::json!({
                        "state": update.state,
                        "result": update.result,
                        "error": update.error,
                        "log": lines,
                    });
                    // A client that went away doesn't stop the harness; the
                    // answer is in harness.log either way.
                    let _ = write.write_all(format!("{answer}\n").as_bytes()).await;
                    break;
                }
            }
            waiting.lock().unwrap().remove(&id);
        });
    }
}
