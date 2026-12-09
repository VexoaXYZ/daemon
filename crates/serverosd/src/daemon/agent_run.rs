//! `agent_run`: a coding agent's run in a container of its own.
//!
//! Each run gets:
//! - a folder on the machine, `jobs/agent-run-<name>`, mounted at `/work`.
//!   The daemon clones the repository into `/work/repo` before anything
//!   starts, with the token in git's environment only, so the token never
//!   enters the container or the checkout's `.git/config`;
//! - an internal Docker network, with no way out of its own;
//! - an egress proxy (`serverosd egress-proxy`, this binary mounted
//!   read-only into a container of the same image) on that network and the
//!   default bridge: the only way out, for the hosts on the run's allow
//!   list;
//! - the run's container, from the Coding agent's image with that
//!   service's tool volumes mounted read-only: all capabilities dropped but
//!   the few its script needs to hand the checkout to a user of its own, no
//!   new privileges, a read-only root with `/tmp` in memory, CPU, memory
//!   and process limits, no DNS of its own and no Docker socket.
//!
//! Its output streams into the job's log as `service_exec`'s does. When it
//! ends, however it ends (finished, failed, timed out, cancelled), the
//! containers, the network and the folder are removed; anything a daemon
//! restart left behind is removed when the daemon starts.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use daemon_deploy::git::{self as deploy_git, Auth, FetchOptions};
use daemon_jobs::{capture_child, run_child, Captured, ChildOutcome, Failure, JobContext};
use daemon_protocol::AgentCheckout;
use daemon_services::docker::DockerAdapter;
use serde_json::{json, Value};

use crate::egress::Rule;

/// The longest a run may take, its clone included.
pub const MAX_RUN: Duration = Duration::from_secs(3600 + 600);

/// Without a timeout from the panel, a run gets this long.
pub const DEFAULT_RUN: Duration = Duration::from_secs(20 * 60);

/// Labels every container and network of a run, for the sweep on start.
pub const LABEL: &str = "serveros.agent-run";

const PROXY_PORT: u16 = 3128;

const DEFAULT_CPUS: u16 = 2;
const DEFAULT_MEMORY_MB: u64 = 4096;
const MIN_MEMORY_MB: u64 = 512;
const PIDS: i64 = 4096;
const MAX_ALLOW: usize = 200;

/// The only capabilities the run keeps: enough for its script (root in the
/// container) to give the checkout to a user of the run's own and drop to
/// it, and to end what that user started.
const CAPS: [&str; 6] = [
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "SETUID",
    "SETGID",
    "KILL",
];

/// What a run is asked to do, checked.
#[derive(Debug, Clone)]
pub struct Plan {
    /// `serveros-run-<run>-<job>`: the run's container and network.
    pub name: String,
    pub tools: Vec<String>,
    pub command: String,
    pub env: BTreeMap<String, String>,
    pub service_env: Vec<String>,
    pub checkout: Option<AgentCheckout>,
    pub timeout: Duration,
    pub cpus: u16,
    pub memory_mb: u64,
    pub allow: Vec<String>,
}

impl Plan {
    fn proxy_name(&self) -> String {
        format!("{}-egress", self.name)
    }
}

/// Everything about a run that can be wrong is found here, before
/// anything is made or logged.
#[allow(clippy::too_many_arguments)]
pub fn plan(
    run: &str,
    job: &uuid::Uuid,
    tools: Vec<String>,
    command: String,
    env: BTreeMap<String, String>,
    service_env: Vec<String>,
    checkout: Option<AgentCheckout>,
    timeout_secs: Option<u64>,
    cpus: Option<u16>,
    memory_mb: Option<u64>,
    allow_hosts: Vec<String>,
) -> Result<Plan, Failure> {
    let bad = |message: String| Failure::new("agent_run", message);
    if run.is_empty()
        || run.len() > 40
        || run.starts_with('-')
        || !run
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(bad(format!("{run:?} isn't a run name")));
    }
    if let Some(name) = env.keys().chain(&service_env).find(|n| !valid_env_name(n)) {
        return Err(bad(format!("{name} isn't a setting a run can be given")));
    }
    if let Some(path) = tools.iter().find(|p| !valid_tool_path(p)) {
        return Err(bad(format!("{path:?} isn't a folder to borrow")));
    }
    if let Some(checkout) = &checkout {
        if !checkout.repo.starts_with("https://") || !deploy_git::valid_repo(&checkout.repo) {
            return Err(bad(format!(
                "{:?} isn't an https:// repository address",
                checkout.repo
            )));
        }
        if !deploy_git::valid_ref(&checkout.branch) {
            return Err(bad(format!("{:?} isn't a branch name", checkout.branch)));
        }
    }
    if allow_hosts.len() > MAX_ALLOW {
        return Err(bad(format!("a run can allow {MAX_ALLOW} hosts at most")));
    }
    let mut allow = Vec::new();
    for entry in &allow_hosts {
        Rule::parse(entry).ok_or_else(|| bad(format!("{entry:?} isn't a host to allow")))?;
        let entry = entry.trim().to_ascii_lowercase();
        if !allow.contains(&entry) {
            allow.push(entry);
        }
    }
    let machine_cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(u16::MAX as usize) as u16;

    Ok(Plan {
        name: format!("serveros-run-{run}-{}", &job.simple().to_string()[..8]),
        tools,
        command,
        env,
        service_env,
        checkout,
        timeout: timeout_secs
            .map(Duration::from_secs)
            .unwrap_or(DEFAULT_RUN)
            .min(MAX_RUN),
        cpus: cpus.unwrap_or(DEFAULT_CPUS).clamp(1, machine_cpus.max(1)),
        memory_mb: memory_mb.unwrap_or(DEFAULT_MEMORY_MB).max(MIN_MEMORY_MB),
        allow,
    })
}

/// A setting's name: letters, digits and underscores, not starting with a
/// digit, none the loader reads, and none of the proxy settings the run
/// sets itself. Values go to Docker over its socket, never through a
/// process's environment or arguments, so the names root programs read
/// aren't a concern here: PATH and HOME are the container's own.
pub fn valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !daemon_jobs::loader_reads(name)
        && !name.to_ascii_uppercase().ends_with("_PROXY")
        && !name.eq_ignore_ascii_case("NODE_USE_ENV_PROXY")
}

/// An absolute path in the container, plainly written.
fn valid_tool_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() > 1
        && path.len() <= 200
        && !path.split('/').any(|p| p == ".." || p == ".")
        && path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.'))
}

/// The image the run starts from and the volumes it borrows, read from the
/// Coding agent's container. Only named volumes mounted at one of `tools`
/// are borrowed: never a folder of the machine's, so never the Docker
/// socket.
pub fn borrowed(
    inspect: &Value,
    tools: &[String],
) -> Result<(String, Vec<(String, String)>), Failure> {
    let image = inspect
        .get("Image")
        .and_then(Value::as_str)
        .filter(|i| !i.is_empty())
        .ok_or_else(|| Failure::new("agent_run", "the Coding agent's container has no image"))?
        .to_string();
    let mounts = inspect
        .get("Mounts")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut volumes = Vec::new();
    for path in tools {
        let volume = mounts.iter().find_map(|m| {
            let at = m.get("Destination").and_then(Value::as_str)?;
            let kind = m.get("Type").and_then(Value::as_str)?;
            let name = m.get("Name").and_then(Value::as_str)?;
            (at == path && kind == "volume" && !name.is_empty()).then(|| name.to_string())
        });
        let volume = volume.ok_or_else(|| {
            Failure::new(
                "agent_run",
                format!("the Coding agent's container has no volume at {path}"),
            )
            .with_next_step("Redeploy the Coding agent template.")
        })?;
        volumes.push((volume, path.clone()));
    }
    Ok((image, volumes))
}

/// The proxy's container: this binary, read-only, as nobody, with nothing
/// else of the machine's.
pub fn proxy_body(plan: &Plan, image: &str, binary: &Path) -> Value {
    let mut cmd = vec![
        "egress-proxy".to_string(),
        "--listen".into(),
        format!("0.0.0.0:{PROXY_PORT}"),
    ];
    for host in &plan.allow {
        cmd.push("--allow".into());
        cmd.push(host.clone());
    }
    json!({
        "Image": image,
        "Entrypoint": ["/serveros-egress"],
        "Cmd": cmd,
        "User": "65534:65534",
        "Env": [],
        "Labels": { LABEL: plan.name },
        "HostConfig": {
            "NetworkMode": "bridge",
            "Mounts": [{
                "Type": "bind",
                "Source": binary.display().to_string(),
                "Target": "/serveros-egress",
                "ReadOnly": true,
            }],
            "ExtraHosts": ["host.docker.internal:host-gateway"],
            "CapDrop": ["ALL"],
            "SecurityOpt": ["no-new-privileges"],
            "ReadonlyRootfs": true,
            "Privileged": false,
            "Memory": 256u64 << 20,
            "PidsLimit": 256,
            "LogConfig": { "Type": "json-file", "Config": { "max-size": "1m" } },
        },
    })
}

/// The run's container.
pub fn run_body(
    plan: &Plan,
    copied: &BTreeMap<String, String>,
    image: &str,
    volumes: &[(String, String)],
    work: &Path,
    proxy_ip: &str,
) -> Value {
    let proxy = format!("http://{proxy_ip}:{PROXY_PORT}");
    let mut env: Vec<String> = copied
        .iter()
        .chain(&plan.env)
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    for name in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
        env.push(format!("{name}={proxy}"));
    }
    env.push("NO_PROXY=localhost,127.0.0.1,::1".into());
    env.push("no_proxy=localhost,127.0.0.1,::1".into());
    // Node's own fetch only uses the proxy when told to.
    env.push("NODE_USE_ENV_PROXY=1".into());
    env.push("SERVEROS_AGENT_WORK=/work".into());
    if plan.checkout.is_some() {
        env.push("SERVEROS_AGENT_CHECKOUT=/work/repo".into());
    }
    let mut mounts = vec![json!({
        "Type": "bind",
        "Source": work.display().to_string(),
        "Target": "/work",
    })];
    for (volume, path) in volumes {
        mounts.push(json!({
            "Type": "volume",
            "Source": volume,
            "Target": path,
            "ReadOnly": true,
        }));
    }
    let memory = plan.memory_mb << 20;
    json!({
        "Image": image,
        "Entrypoint": ["sh", "-c"],
        "Cmd": [plan.command],
        "Env": env,
        "WorkingDir": "/work",
        "Labels": { LABEL: plan.name },
        "AttachStdout": true,
        "AttachStderr": true,
        "Tty": false,
        "HostConfig": {
            "NetworkMode": plan.name,
            "Mounts": mounts,
            "Tmpfs": { "/tmp": "rw,exec,nosuid,nodev,size=2g" },
            "ReadonlyRootfs": true,
            "Privileged": false,
            "CapDrop": ["ALL"],
            "CapAdd": CAPS,
            "SecurityOpt": ["no-new-privileges"],
            "NanoCpus": i64::from(plan.cpus) * 1_000_000_000,
            "Memory": memory,
            "MemorySwap": memory,
            "PidsLimit": PIDS,
            // The proxy resolves names; the run has no DNS of its own for
            // anything outside its network.
            "Dns": ["127.0.0.1"],
            "Init": true,
            "LogConfig": { "Type": "json-file", "Config": { "max-size": "10m" } },
        },
    })
}

/// The named settings from a container's own environment (`Config.Env`),
/// leaving out any the run sets itself.
pub fn service_env(
    inspect: &Value,
    names: &[String],
    set: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    inspect
        .pointer("/Config/Env")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter_map(|pair| pair.split_once('='))
        .filter(|(name, _)| names.iter().any(|n| n == name) && !set.contains_key(*name))
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect()
}

/// A name whose value is kept out of the log.
fn secret_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    ["KEY", "TOKEN", "SECRET", "PASSWORD", "AUTH"]
        .iter()
        .any(|w| upper.contains(w))
}

/// The hosts the proxy refused, from its log.
pub fn blocked_hosts(log: &[String]) -> Vec<String> {
    let hosts: BTreeSet<String> = log
        .iter()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter_map(|v| v.get("blocked")?.as_str().map(String::from))
        .filter(|h| Rule::parse(h).is_some())
        .collect();
    hosts.into_iter().collect()
}

/// The folder of the machine's a run works in.
pub fn folder(jobs_dir: &Path, plan: &Plan) -> PathBuf {
    jobs_dir.join(format!("agent-run-{}", &plan.name["serveros-run-".len()..]))
}

/// Runs it. `binary` is serverosd itself, for the proxy.
pub async fn run(
    ctx: &JobContext,
    plan: &Plan,
    container: &str,
    jobs_dir: &Path,
    binary: &Path,
) -> Result<Value, Failure> {
    let dir = folder(jobs_dir, plan);
    let result = run_in(ctx, plan, container, &dir, binary).await;
    clean_up(plan, &dir).await;
    result
}

async fn run_in(
    ctx: &JobContext,
    plan: &Plan,
    container: &str,
    dir: &Path,
    binary: &Path,
) -> Result<Value, Failure> {
    let docker = DockerAdapter::default();
    let inspect = docker
        .inspect(container)
        .await
        .map_err(|e| Failure::new("agent_run", e.to_string()))?;
    let (image, volumes) = borrowed(&inspect, &plan.tools)?;
    let copied = if plan.service_env.is_empty() {
        BTreeMap::new()
    } else {
        let full = docker
            .inspect_with_secrets(container)
            .await
            .map_err(|e| Failure::new("agent_run", e.to_string()))?;
        service_env(&full, &plan.service_env, &plan.env)
    };
    ctx.progress.add_secrets(
        copied
            .iter()
            .filter(|(name, _)| secret_name(name))
            .map(|(_, value)| value.clone()),
    );

    let work = dir.join("work");
    std::fs::create_dir_all(&work)
        .map_err(|e| Failure::new("agent_run", format!("couldn't make the run's folder: {e}")))?;
    restrict(dir);

    if let Some(checkout) = &plan.checkout {
        ctx.progress.phase("cloning", Some(10)).await;
        clone(ctx, checkout, &work.join("repo")).await?;
    }

    ctx.progress.phase("isolating", Some(20)).await;
    ctx.progress
        .line(format!(
            "Starting a fresh container. It can reach: {}",
            if plan.allow.is_empty() {
                "nothing outside it".to_string()
            } else {
                plan.allow.join(", ")
            }
        ))
        .await;
    let quick = Duration::from_secs(60);
    docker_cli(
        ctx,
        &[
            "network",
            "create",
            "--internal",
            "--label",
            &format!("{LABEL}={}", plan.name),
            &plan.name,
        ],
        quick,
    )
    .await?;
    let proxy = plan.proxy_name();
    docker
        .create(&proxy, &proxy_body(plan, &image, binary))
        .await
        .map_err(|e| Failure::new("agent_run", e.to_string()))?;
    docker_cli(ctx, &["network", "connect", &plan.name, &proxy], quick).await?;
    docker_cli(ctx, &["start", &proxy], quick).await?;
    let format = format!(
        "{{{{(index .NetworkSettings.Networks \"{}\").IPAddress}}}}",
        plan.name
    );
    let ip = docker_capture(ctx, &["inspect", "--format", &format, &proxy], quick)
        .await?
        .first()
        .map(|l| l.trim().to_string())
        .filter(|ip| ip.parse::<std::net::IpAddr>().is_ok())
        .ok_or_else(|| Failure::new("agent_run", "the egress proxy has no address"))?;

    docker
        .create(
            &plan.name,
            &run_body(plan, &copied, &image, &volumes, &work, &ip),
        )
        .await
        .map_err(|e| Failure::new("agent_run", e.to_string()))?;

    ctx.progress.phase("running", Some(30)).await;
    let mut cancel = ctx.cancel.clone();
    let outcome = run_child(
        "docker",
        &["start", "--attach", &plan.name],
        None,
        &[],
        plan.timeout,
        &mut cancel,
        &ctx.progress,
        None,
    )
    .await;

    // What the proxy refused, said in the log for the panel to read, and
    // in the result.
    let blocked = match docker_capture(ctx, &["logs", &proxy], quick).await {
        Ok(log) => blocked_hosts(&log),
        Err(_) => Vec::new(),
    };
    if !blocked.is_empty() {
        ctx.progress
            .line(format!("::serveros-blocked:: {}", blocked.join(" ")))
            .await;
    }

    match outcome {
        ChildOutcome::Exited { code, .. } => Ok(json!({
            "exit_code": code,
            "isolation": "container",
            "allowed_hosts": plan.allow,
            "blocked_hosts": blocked,
        })),
        ChildOutcome::TimedOut { .. } => Err(Failure::new(
            "agent_run",
            format!("the run was still going after {}s", plan.timeout.as_secs()),
        )
        .with_next_step("Give the agent more time, or a smaller task.")),
        ChildOutcome::Cancelled { .. } => Err(Failure::new("cancelled", "run cancelled")),
        ChildOutcome::Unstartable(e) => Err(Failure::new("agent_run", e)),
    }
}

/// Only root reads the run's folder on the machine.
fn restrict(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
}

/// The branch's commit, fetched into `into` with the token in git's
/// environment, then the branch checked out with `origin/<branch>` where
/// it started. Nothing of the agent's has run in the checkout yet.
async fn clone(ctx: &JobContext, checkout: &AgentCheckout, into: &Path) -> Result<(), Failure> {
    let token = checkout.token.as_ref().map(|t| t.0.as_str());
    let auth = Auth {
        deploy_key: None,
        token,
    };
    let mut cancel = ctx.cancel.clone();
    ctx.progress
        .line(format!(
            "Cloning {} at {}",
            checkout.repo.trim_end_matches(".git"),
            checkout.branch
        ))
        .await;
    let resolved =
        deploy_git::resolve_ref(&checkout.repo, Some(&checkout.branch), auth, &mut cancel).await?;
    let options = FetchOptions {
        submodules: false,
        lfs: false,
    };
    deploy_git::fetch(
        &checkout.repo,
        &resolved.commit,
        into,
        auth,
        options,
        Duration::from_secs(600),
        &mut cancel,
        &ctx.progress,
    )
    .await?;
    let origin = format!("refs/remotes/origin/{}", checkout.branch);
    for args in [
        vec!["update-ref", origin.as_str(), resolved.commit.as_str()],
        vec!["checkout", "-q", "-B", checkout.branch.as_str()],
    ] {
        let mut full = vec!["-c", "core.hooksPath=/dev/null"];
        full.extend(args);
        let outcome = run_child(
            "git",
            &full,
            Some(into),
            &[],
            Duration::from_secs(60),
            &mut cancel,
            &ctx.progress,
            None,
        )
        .await;
        if !outcome.success() {
            return Err(Failure::new("agent_run", "couldn't check out the branch")
                .with_output(outcome.tail().to_vec()));
        }
    }
    Ok(())
}

async fn docker_cli(ctx: &JobContext, args: &[&str], timeout: Duration) -> Result<(), Failure> {
    docker_capture(ctx, args, timeout).await.map(|_| ())
}

async fn docker_capture(
    ctx: &JobContext,
    args: &[&str],
    timeout: Duration,
) -> Result<Vec<String>, Failure> {
    let mut cancel = ctx.cancel.clone();
    match capture_child("docker", args, &[], timeout, &mut cancel, 10_000).await {
        Captured::Exited {
            code: 0, stdout, ..
        } => Ok(stdout),
        Captured::Exited { code, stderr, .. } => Err(Failure::new(
            "agent_run",
            format!("docker {} exited {code}", args[0]),
        )
        .with_output(stderr)),
        Captured::TimedOut => Err(Failure::new(
            "agent_run",
            format!("docker {} timed out", args[0]),
        )),
        Captured::Cancelled => Err(Failure::new("cancelled", "run cancelled")),
        Captured::Unstartable(e) => {
            Err(Failure::new("agent_run", e).with_next_step("Install Docker on the machine."))
        }
    }
}

/// Removes the run's containers, network and folder. Never fails: what
/// can't be removed now is removed when the daemon next starts.
pub async fn clean_up(plan: &Plan, dir: &Path) {
    let proxy = plan.proxy_name();
    quiet_docker(&["rm", "--force", "--volumes", &plan.name, &proxy]).await;
    quiet_docker(&["network", "rm", &plan.name]).await;
    let _ = std::fs::remove_dir_all(dir);
}

/// What runs left behind when the daemon stopped in the middle of them:
/// removed as it starts, before any new run.
pub async fn sweep(jobs_dir: &Path) -> usize {
    let filter = format!("label={LABEL}");
    let mut removed = 0;
    if let Some(ids) = quiet_docker(&["ps", "--all", "--quiet", "--filter", &filter]).await {
        let ids: Vec<&str> = ids
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if !ids.is_empty() {
            let mut args = vec!["rm", "--force", "--volumes"];
            args.extend(ids.iter().copied());
            quiet_docker(&args).await;
            removed += ids.len();
        }
    }
    if let Some(ids) = quiet_docker(&["network", "ls", "--quiet", "--filter", &filter]).await {
        for id in ids.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
            quiet_docker(&["network", "rm", id]).await;
        }
    }
    if let Ok(entries) = std::fs::read_dir(jobs_dir) {
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with("agent-run-")
                && std::fs::remove_dir_all(entry.path()).is_ok()
            {
                removed += 1;
            }
        }
    }
    removed
}

async fn quiet_docker(args: &[&str]) -> Option<Vec<String>> {
    let (_tx, mut cancel) = tokio::sync::watch::channel(false);
    match capture_child(
        "docker",
        args,
        &[],
        Duration::from_secs(20),
        &mut cancel,
        10_000,
    )
    .await
    {
        Captured::Exited {
            code: 0, stdout, ..
        } => Some(stdout),
        _ => None,
    }
}

/// The values a run carries, for the runner to scrub from its log.
pub fn secrets(env: &BTreeMap<String, String>, checkout: Option<&AgentCheckout>) -> Vec<String> {
    env.values()
        .cloned()
        .chain(checkout.and_then(|c| c.token.as_ref()).map(|t| t.0.clone()))
        .filter(|s| !s.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use daemon_protocol::RepoToken;

    fn job() -> uuid::Uuid {
        uuid::Uuid::parse_str("0123456789abcdef0123456789abcdef").unwrap()
    }

    fn sample() -> Plan {
        plan(
            "wf-12-agent",
            &job(),
            vec!["/opt/agent".into()],
            "exec sh -c \"$SERVEROS_AGENT_SCRIPT\" serveros-agent".into(),
            BTreeMap::from([
                ("ANTHROPIC_API_KEY".to_string(), "sk-ant-secret".to_string()),
                ("SERVEROS_AGENT_KIND".to_string(), "claude".to_string()),
                (
                    "PATH".to_string(),
                    "/opt/agent/bin:/usr/bin:/bin".to_string(),
                ),
            ]),
            vec!["PATH".into(), "OPENAI_API_KEY".into()],
            Some(AgentCheckout {
                repo: "https://github.com/acme/shop.git".into(),
                branch: "main".into(),
                token: Some(RepoToken("ghs_clone_token".into())),
            }),
            Some(1200),
            Some(2),
            Some(4096),
            vec![
                "api.anthropic.com".into(),
                "*.npmjs.org".into(),
                "API.anthropic.com".into(),
            ],
        )
        .unwrap()
    }

    #[test]
    fn a_plan_is_checked_before_anything_runs() {
        let p = sample();
        assert_eq!(p.name, "serveros-run-wf-12-agent-01234567");
        assert_eq!(p.allow, vec!["api.anthropic.com", "*.npmjs.org"]);
        assert_eq!(p.timeout, Duration::from_secs(1200));

        let with = |run: &str, env: &[(&str, &str)], hosts: &[&str], repo: &str, tools: &[&str]| {
            plan(
                run,
                &job(),
                tools.iter().map(|s| s.to_string()).collect(),
                "true".into(),
                env.iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                vec![],
                (!repo.is_empty()).then(|| AgentCheckout {
                    repo: repo.into(),
                    branch: "main".into(),
                    token: None,
                }),
                None,
                None,
                None,
                hosts.iter().map(|s| s.to_string()).collect(),
            )
        };
        assert!(with("ok-1", &[], &[], "", &[]).is_ok());
        for run in ["", "UPPER", "-x", "a b", "a_b", &"x".repeat(41)] {
            assert!(with(run, &[], &[], "", &[]).is_err(), "{run}");
        }
        for name in [
            "LD_PRELOAD",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "1X",
            "A-B",
            "NODE_USE_ENV_PROXY",
        ] {
            assert!(with("r", &[(name, "x")], &[], "", &[]).is_err(), "{name}");
        }
        for host in ["", "a b", "http://x.com", "*"] {
            assert!(with("r", &[], &[host], "", &[]).is_err(), "{host}");
        }
        for repo in [
            "http://github.com/a/b",
            "git@github.com:a/b.git",
            "file:///tmp/x",
            "-https://x",
        ] {
            assert!(with("r", &[], &[], repo, &[]).is_err(), "{repo}");
        }
        for tool in ["opt/agent", "/", "/opt/../var/run", "/opt/a b"] {
            assert!(with("r", &[], &[], "", &[tool]).is_err(), "{tool}");
        }

        // Limits are kept within reason.
        let p = plan(
            "r",
            &job(),
            vec![],
            "true".into(),
            BTreeMap::new(),
            vec![],
            None,
            Some(99_999),
            Some(999),
            Some(1),
            vec![],
        )
        .unwrap();
        assert_eq!(p.timeout, MAX_RUN);
        assert!(
            p.cpus >= 1
                && usize::from(p.cpus) <= std::thread::available_parallelism().unwrap().get()
        );
        assert_eq!(p.memory_mb, MIN_MEMORY_MB);
    }

    #[test]
    fn only_named_volumes_at_the_tool_paths_are_borrowed() {
        let inspect = json!({
            "Image": "sha256:abc",
            "Mounts": [
                {"Type": "volume", "Name": "agent_tools", "Destination": "/opt/agent"},
                {"Type": "volume", "Name": "agent_home", "Destination": "/root"},
                {"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock"},
            ],
        });
        let (image, volumes) = borrowed(&inspect, &["/opt/agent".into()]).unwrap();
        assert_eq!(image, "sha256:abc");
        assert_eq!(
            volumes,
            vec![("agent_tools".to_string(), "/opt/agent".to_string())]
        );

        // A bind mount (the Docker socket, a folder of the machine's) is
        // never borrowed, whatever path the panel names.
        let err = borrowed(&inspect, &["/var/run/docker.sock".into()]).unwrap_err();
        assert!(err.message.contains("no volume at /var/run/docker.sock"));
        assert!(borrowed(&json!({"Mounts": []}), &[]).is_err());
    }

    #[test]
    fn the_run_container_has_no_privileges_and_no_way_out_but_the_proxy() {
        let p = sample();
        let copied = BTreeMap::from([
            ("PATH".to_string(), "/opt/agent/bin:/bin".to_string()),
            ("OPENAI_API_KEY".to_string(), "sk-from-service".to_string()),
        ]);
        let body = run_body(
            &p,
            &copied,
            "sha256:abc",
            &[("agent_tools".into(), "/opt/agent".into())],
            Path::new("/var/lib/serveros/jobs/agent-run-x/work"),
            "172.30.0.2",
        );
        let host = &body["HostConfig"];
        assert_eq!(host["NetworkMode"], p.name);
        assert_eq!(host["Privileged"], false);
        assert_eq!(host["ReadonlyRootfs"], true);
        assert_eq!(host["CapDrop"], json!(["ALL"]));
        assert_eq!(host["CapAdd"], json!(CAPS));
        assert!(!CAPS.iter().any(|c| matches!(
            *c,
            "SYS_ADMIN" | "NET_ADMIN" | "NET_RAW" | "SYS_PTRACE" | "MKNOD"
        )));
        assert_eq!(host["SecurityOpt"], json!(["no-new-privileges"]));
        assert_eq!(host["NanoCpus"], 2_000_000_000i64);
        assert_eq!(host["Memory"], 4096u64 << 20);
        assert_eq!(host["MemorySwap"], host["Memory"]);
        assert_eq!(host["PidsLimit"], PIDS);
        assert_eq!(host["Dns"], json!(["127.0.0.1"]));
        assert!(host.get("Binds").is_none());
        let mounts = host["Mounts"].as_array().unwrap();
        assert_eq!(mounts.len(), 2);
        assert_eq!(mounts[0]["Target"], "/work");
        assert_eq!(
            mounts[1],
            json!({"Type": "volume", "Source": "agent_tools", "Target": "/opt/agent", "ReadOnly": true})
        );
        assert!(!body.to_string().contains("docker.sock"));

        let env: Vec<&str> = body["Env"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(env.contains(&"HTTPS_PROXY=http://172.30.0.2:3128"));
        assert!(env.contains(&"https_proxy=http://172.30.0.2:3128"));
        assert!(env.contains(&"SERVEROS_AGENT_CHECKOUT=/work/repo"));
        assert!(env.contains(&"ANTHROPIC_API_KEY=sk-ant-secret"));
        // A setting the run sets itself wins over the service's own.
        assert!(env.contains(&"OPENAI_API_KEY=sk-from-service"));
        let path: Vec<&&str> = env.iter().filter(|e| e.starts_with("PATH=")).collect();
        assert_eq!(path.last().unwrap(), &&"PATH=/opt/agent/bin:/usr/bin:/bin");
        // The clone's token is the daemon's alone.
        assert!(!body.to_string().contains("ghs_clone_token"));
        assert_eq!(body["Cmd"], json!([p.command]));
    }

    #[test]
    fn the_proxy_runs_as_nobody_with_this_binary_read_only() {
        let p = sample();
        let body = proxy_body(&p, "sha256:abc", Path::new("/usr/local/bin/serverosd"));
        let host = &body["HostConfig"];
        assert_eq!(body["User"], "65534:65534");
        assert_eq!(body["Entrypoint"], json!(["/serveros-egress"]));
        assert_eq!(
            body["Cmd"],
            json!([
                "egress-proxy",
                "--listen",
                "0.0.0.0:3128",
                "--allow",
                "api.anthropic.com",
                "--allow",
                "*.npmjs.org"
            ])
        );
        assert_eq!(host["CapDrop"], json!(["ALL"]));
        assert_eq!(host["ReadonlyRootfs"], true);
        assert_eq!(host["Mounts"][0]["ReadOnly"], true);
        assert_eq!(host["Mounts"][0]["Source"], "/usr/local/bin/serverosd");
        assert_eq!(body["Labels"][LABEL], p.name);
        assert!(!body.to_string().contains("sk-ant-secret"));
    }

    #[test]
    fn only_the_named_settings_are_copied_from_the_service() {
        let inspect = json!({"Config": {"Env": [
            "PATH=/opt/agent/bin:/bin",
            "ANTHROPIC_API_KEY=sk-service",
            "GH_TOKEN=ghp_service",
            "OPENAI_API_KEY=sk-openai=with=equals",
        ]}});
        let set = BTreeMap::from([("ANTHROPIC_API_KEY".to_string(), "sk-workspace".to_string())]);
        let names: Vec<String> = ["PATH", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "MISSING"]
            .map(String::from)
            .to_vec();
        assert_eq!(
            service_env(&inspect, &names, &set),
            BTreeMap::from([
                (
                    "OPENAI_API_KEY".to_string(),
                    "sk-openai=with=equals".to_string()
                ),
                ("PATH".to_string(), "/opt/agent/bin:/bin".to_string()),
            ])
        );
        assert!(secret_name("OPENAI_API_KEY") && secret_name("CLAUDE_CODE_OAUTH_TOKEN"));
        assert!(!secret_name("PATH"));
    }

    #[test]
    fn blocked_hosts_come_from_the_proxy_log() {
        let log = [
            r#"{"blocked":"evil.example.com"}"#,
            "something else",
            r#"{"blocked":"pypi.org"}"#,
            r#"{"blocked":"evil.example.com"}"#,
            r#"{"blocked":"not a host"}"#,
            r#"{"blocked":"host.docker.internal:11434"}"#,
        ]
        .map(String::from);
        assert_eq!(
            blocked_hosts(&log),
            vec!["evil.example.com", "host.docker.internal:11434", "pypi.org"]
        );
    }

    #[test]
    fn the_folder_is_named_after_the_run() {
        let p = sample();
        assert_eq!(
            folder(Path::new("/var/lib/serveros/jobs"), &p),
            PathBuf::from("/var/lib/serveros/jobs/agent-run-wf-12-agent-01234567")
        );
    }

    #[test]
    fn the_settings_and_the_token_are_secrets() {
        let p = sample();
        let s = secrets(&p.env, p.checkout.as_ref());
        assert!(s.contains(&"sk-ant-secret".to_string()));
        assert!(s.contains(&"ghs_clone_token".to_string()));
    }

    /// The whole run against real Docker:
    /// `cargo build -p serverosd && cargo test -p serverosd real_docker -- --ignored`
    /// as root on Linux with Docker, git and network, and the
    /// `buildpack-deps:bookworm-curl` image (glibc, like a test build).
    /// Folders are made under `target/`, so Docker Desktop can mount them
    /// when the test runs in a container sharing the checkout's path.
    #[tokio::test]
    #[ignore = "needs Docker"]
    async fn real_docker_run_is_fenced_in_and_cleaned_up() {
        use daemon_jobs::{Handler, HandlerFuture, Runner};
        use daemon_protocol::{Actor, ActorKind, Command, Job, JobState};
        use std::sync::Arc;

        // The serverosd built next to this test, wherever cargo put the test.
        let exe = std::env::current_exe().unwrap();
        let binary = exe
            .ancestors()
            .map(|a| a.join("serverosd"))
            .find(|c| c.is_file())
            .expect("build serverosd first");
        let target = binary.parent().unwrap().to_path_buf();
        let jobs_dir = target.join("agent-run-test-jobs");
        std::fs::create_dir_all(&jobs_dir).unwrap();

        let tag = std::process::id();
        let template = format!("serveros-agent-template-{tag}");
        let volume = format!("serveros-agent-tools-{tag}");
        let docker = |args: &[&str]| {
            std::process::Command::new("docker")
                .args(args)
                .output()
                .unwrap()
        };
        docker(&["volume", "create", &volume]);
        let started = docker(&[
            "run",
            "-d",
            "--name",
            &template,
            "-v",
            &format!("{volume}:/opt/agent"),
            "-e",
            "SERVICE_KEY=svc-secret-value",
            "-e",
            "GH_TOKEN=ghp_never_copied",
            "buildpack-deps:bookworm-curl",
            "sh",
            "-c",
            "echo tool > /opt/agent/marker; sleep 600",
        ]);
        assert!(started.status.success(), "{started:?}");

        struct RunHandler {
            container: String,
            jobs_dir: PathBuf,
            binary: PathBuf,
        }
        impl Handler for RunHandler {
            fn handle(&self, ctx: JobContext) -> HandlerFuture {
                let (container, jobs_dir, binary) = (
                    self.container.clone(),
                    self.jobs_dir.clone(),
                    self.binary.clone(),
                );
                Box::pin(async move {
                    let Job::AgentRun {
                        run: name,
                        tools,
                        command,
                        env,
                        service_env,
                        checkout,
                        timeout_secs,
                        cpus,
                        memory_mb,
                        allow_hosts,
                        ..
                    } = ctx.command.job.clone()
                    else {
                        return Err(Failure::new("test", "only agent_run"));
                    };
                    let plan = plan(
                        &name,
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
                    run(&ctx, &plan, &container, &jobs_dir, &binary).await
                })
            }
            fn known_secrets(&self, job: &Job) -> Vec<String> {
                match job {
                    Job::AgentRun { env, checkout, .. } => secrets(env, checkout.as_ref()),
                    _ => Vec::new(),
                }
            }
        }

        let script = r#"
            set -u
            echo "marker: $(cat /opt/agent/marker)"
            touch /opt/agent/x 2>/dev/null && echo "tools: writable" || echo "tools: read-only"
            touch /usr/x 2>/dev/null && echo "root: writable" || echo "root: read-only"
            [ -S /var/run/docker.sock ] && echo "socket: yes" || echo "socket: no"
            echo "v1: ${MY_KEY:-none}" | sed 's/sk-real-[a-z]*/[seen]/'
            echo "v2: ${SERVICE_KEY:-none}"
            echo "v3: ${GH_TOKEN:-none}"
            [ -d /work/repo/.git ] && echo "checkout: $(cat /work/repo/.git/HEAD) $(test -f /work/repo/.git/refs/remotes/origin/master && echo with-origin)"
            grep -rq ghs_ /work/repo/.git/config && echo "token in checkout: yes" || echo "token in checkout: no"
            curl -s -o /dev/null -w "allowed: %{http_code}\n" https://github.com/ || echo "allowed: failed"
            curl -s -o /dev/null -w "blocked: %{http_code}\n" https://example.com/ || echo "blocked: refused"
            curl -s --noproxy '*' -m 5 -o /dev/null https://1.1.1.1/ && echo "direct: yes" || echo "direct: no"
            getent hosts example.com >/dev/null && echo "dns: yes" || echo "dns: no"
            curl -s -m 5 -o /dev/null http://169.254.169.254/ -w "%{http_code}\n" | sed 's/^/metadata: /'
        "#;
        let state = Arc::new(daemon_state::State::in_memory().unwrap());
        let (tx, mut rx) = tokio::sync::mpsc::channel(512);
        let runner = Runner::new(
            Arc::clone(&state),
            Arc::new(RunHandler {
                container: template.clone(),
                jobs_dir: jobs_dir.clone(),
                binary,
            }),
            tx,
            Duration::from_secs(600),
        );
        let id = uuid::Uuid::new_v4();
        runner
            .submit(
                id,
                Command {
                    actor: Actor {
                        kind: ActorKind::Panel,
                        name: "test".into(),
                        id: None,
                        via: None,
                        client: None,
                        tool: None,
                        call: None,
                    },
                    confirmed: true,
                    timeout_secs: None,
                    job: Job::AgentRun {
                        run: "real".into(),
                        service: "docker:x".into(),
                        tools: vec!["/opt/agent".into()],
                        command: script.into(),
                        env: BTreeMap::from([("MY_KEY".to_string(), "sk-real-key".to_string())]),
                        service_env: vec!["SERVICE_KEY".into(), "PATH".into()],
                        checkout: Some(AgentCheckout {
                            repo: "https://github.com/octocat/Hello-World.git".into(),
                            branch: "master".into(),
                            // A public repository: GitHub turns down a made-up token.
                            token: None,
                        }),
                        timeout_secs: Some(120),
                        cpus: Some(1),
                        memory_mb: Some(512),
                        allow_hosts: vec!["github.com".into()],
                    },
                },
            )
            .await;
        let mut log = Vec::new();
        let mut last = None;
        while let Some(update) = rx.recv().await {
            log.extend(update.log.clone());
            if update.state.is_terminal() {
                last = Some(update);
                break;
            }
        }
        let last = last.unwrap();
        let said = log.join("\n");
        eprintln!("{said}\n{:?}\n{:?}", last.result, last.error);

        assert_eq!(last.state, JobState::Succeeded, "{said}");
        for line in [
            "marker: tool",
            "tools: read-only",
            "root: read-only",
            "socket: no",
            "v1: [seen]",
            "v2: [redacted]",
            "v3: none",
            "checkout: ref: refs/heads/master with-origin",
            "token in checkout: no",
            "allowed: 200",
            "blocked: refused",
            "direct: no",
            "dns: no",
            "::serveros-blocked:: 169.254.169.254 example.com",
        ] {
            assert!(said.contains(line), "{line:?} missing from:\n{said}");
        }
        let result = last.result.unwrap();
        assert_eq!(result["exit_code"], 0);
        assert_eq!(result["isolation"], "container");
        assert_eq!(
            result["blocked_hosts"],
            json!(["169.254.169.254", "example.com"])
        );

        // Nothing of the run is left.
        let left = docker(&["ps", "-a", "-q", "--filter", &format!("label={LABEL}")]);
        assert!(String::from_utf8_lossy(&left.stdout).trim().is_empty());
        let nets = docker(&["network", "ls", "-q", "--filter", &format!("label={LABEL}")]);
        assert!(String::from_utf8_lossy(&nets.stdout).trim().is_empty());
        assert_eq!(std::fs::read_dir(&jobs_dir).unwrap().count(), 0);

        // A run that outlives its time is stopped, and leaves nothing either.
        runner
            .submit(
                uuid::Uuid::new_v4(),
                Command {
                    actor: Actor {
                        kind: ActorKind::Panel,
                        name: "test".into(),
                        id: None,
                        via: None,
                        client: None,
                        tool: None,
                        call: None,
                    },
                    confirmed: true,
                    timeout_secs: None,
                    job: Job::AgentRun {
                        run: "slow".into(),
                        service: "docker:x".into(),
                        tools: vec![],
                        command: "echo started; sleep 120".into(),
                        env: BTreeMap::new(),
                        service_env: vec![],
                        checkout: None,
                        timeout_secs: Some(3),
                        cpus: None,
                        memory_mb: None,
                        allow_hosts: vec![],
                    },
                },
            )
            .await;
        let mut last = None;
        while let Some(update) = rx.recv().await {
            if update.state.is_terminal() {
                last = Some(update);
                break;
            }
        }
        docker(&["rm", "-f", &template]);
        docker(&["volume", "rm", &volume]);
        let last = last.unwrap();
        assert_eq!(last.state, JobState::Failed);
        assert!(last.error.unwrap().message.contains("still going after 3s"));
        let left = docker(&["ps", "-a", "-q", "--filter", &format!("label={LABEL}")]);
        assert!(String::from_utf8_lossy(&left.stdout).trim().is_empty());
        let nets = docker(&["network", "ls", "-q", "--filter", &format!("label={LABEL}")]);
        assert!(String::from_utf8_lossy(&nets.stdout).trim().is_empty());
        assert_eq!(std::fs::read_dir(&jobs_dir).unwrap().count(), 0);
    }
}
