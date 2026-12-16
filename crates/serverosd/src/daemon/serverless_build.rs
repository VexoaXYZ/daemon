//! `serverless_build`: the panel's build script for an app that runs
//! somewhere else (Cloudflare Workers, AWS Lambda, a static site on
//! Cloudflare or S3), run in a container of its own.
//!
//! Each build gets:
//! - a folder on the machine, `jobs/serverless-build-<run>-<job>`, only
//!   root reads, mounted at `/work`. The daemon clones the repository into
//!   `/work/repo` before anything starts, with the token in git's
//!   environment only, so the token never enters the container or the
//!   checkout's `.git/config`. `/work/out` starts empty: the script may
//!   leave a `result.json` there;
//! - a container from the panel's image, pulled first, on Docker's default
//!   bridge with ordinary internet access (the script installs packages
//!   and talks to the provider's API itself): run as root with all
//!   capabilities dropped but the few npm and apt need, no new privileges,
//!   CPU, memory and process limits, no Docker socket and nothing of the
//!   machine's but `/work` and, when the panel names one, a cache volume
//!   at `/cache` that's kept between builds.
//!
//! The daemon knows nothing of any provider: it runs the script, streams
//! its output into the job's log as `agent_run` does, and hands back the
//! exit code, the commit and the script's `result.json`. However the build
//! ends, the container and the folder are removed, never the cache;
//! anything a daemon restart left behind is removed when the daemon starts.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use daemon_deploy::git::FetchOptions;
use daemon_jobs::{run_child, ChildOutcome, Failure, JobContext};
use daemon_protocol::{AgentCheckout, ServerlessBuildSpec};
use daemon_services::docker::DockerAdapter;
use serde_json::{json, Value};

use super::agent_run::valid_env_name;
use super::sandbox::{self, Kind};

const KIND: Kind = Kind {
    phase: "serverless_build",
    noun: "build",
};

/// Labels every build container, for the sweep on start.
pub const LABEL: &str = "serveros.serverless-build";

/// Labels the cache volumes builds make, so they can be found. They're
/// never removed by the daemon.
pub const CACHE_LABEL: &str = "serveros.serverless-build-cache";

/// Folders of builds in the jobs folder start with this.
const FOLDER_PREFIX: &str = "serverless-build-";

/// Without a timeout from the panel, the build's script gets this long.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(20 * 60);

/// The longest the build's script may take.
pub const MAX_TIMEOUT: Duration = Duration::from_secs(60 * 60);

/// The largest `result.json` handed back.
pub const MAX_RESULT_BYTES: u64 = 256 * 1024;

const MAX_COMMAND_BYTES: usize = 64 * 1024;
const MAX_IMAGE: usize = 255;
const MAX_BASE_DIR: usize = 200;
const DEFAULT_CPUS: u16 = 2;
const DEFAULT_MEMORY_MB: u64 = 4096;
const MIN_MEMORY_MB: u64 = 512;
const PIDS: i64 = 4096;
const PULL_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Time kept back from the job's own limit, so the build is stopped and
/// cleaned up before the runner gives up on the job.
const CLEAN_UP_MARGIN: Duration = Duration::from_secs(30);

/// The only capabilities the build keeps: root in the container installing
/// packages (apt hands downloads to its own user, dpkg and tar set owners,
/// modes and setgid bits) and ending what it started.
const CAPS: [&str; 7] = [
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "FSETID",
    "SETUID",
    "SETGID",
    "KILL",
];

/// What a build is asked to do, checked.
#[derive(Debug, Clone)]
pub struct Plan {
    /// `serveros-build-<run>-<job>`: the build's container.
    pub name: String,
    pub image: String,
    pub command: String,
    pub env: BTreeMap<String, String>,
    pub checkout: AgentCheckout,
    /// Lowercase, when the panel named one.
    pub commit: Option<String>,
    /// Relative to the checkout, without `.` parts or a trailing `/`.
    pub base_dir: Option<String>,
    pub timeout: Duration,
    pub cpus: u16,
    pub memory_mb: u64,
    pub cache: Option<String>,
}

impl Plan {
    /// The named volume mounted at `/cache`.
    pub fn cache_volume(&self) -> Option<String> {
        self.cache
            .as_ref()
            .map(|c| format!("serveros-build-cache-{c}"))
    }

    /// Where in the container the script runs.
    pub fn workdir(&self) -> String {
        match &self.base_dir {
            Some(dir) => format!("/work/repo/{dir}"),
            None => "/work/repo".into(),
        }
    }
}

/// Everything about a build that can be wrong is found here, before
/// anything is made or logged.
pub fn plan(job: &uuid::Uuid, spec: ServerlessBuildSpec) -> Result<Plan, Failure> {
    let bad = |message: String| KIND.fail(message);
    let ServerlessBuildSpec {
        run,
        image,
        command,
        env,
        checkout,
        commit,
        base_dir,
        timeout_secs,
        cpus,
        memory_mb,
        cache,
    } = spec;

    if !sandbox::valid_name(&run) {
        return Err(bad(format!("{run:?} isn't a build name")));
    }
    if !valid_image(&image) {
        return Err(bad(format!("{image:?} isn't a Docker image")));
    }
    if command.trim().is_empty() {
        return Err(bad("the build has no script to run".into()));
    }
    if command.len() > MAX_COMMAND_BYTES {
        return Err(bad("the build's script is over 64 KiB".into()));
    }
    if command.contains('\0') {
        return Err(bad("the build's script has a NUL character in it".into()));
    }
    if let Some(name) = env.keys().find(|n| !valid_env_name(n)) {
        return Err(bad(format!("{name} isn't a setting a build can be given")));
    }
    if let Some((name, _)) = env.iter().find(|(_, v)| v.contains('\0')) {
        return Err(bad(format!("{name} has a NUL character in its value")));
    }
    if let Some(problem) = sandbox::checkout_problem(&checkout) {
        return Err(bad(problem));
    }
    let commit = match commit {
        Some(c) if valid_commit(&c) => Some(c.to_ascii_lowercase()),
        Some(c) => return Err(bad(format!("{c:?} isn't a commit"))),
        None => None,
    };
    let base_dir = match base_dir {
        Some(dir) => normal_base_dir(&dir)
            .ok_or_else(|| bad(format!("{dir:?} isn't a folder in the repository")))?,
        None => None,
    };
    if let Some(cache) = cache.as_ref().filter(|c| !sandbox::valid_name(c)) {
        return Err(bad(format!("{cache:?} isn't a cache name")));
    }
    let machine_cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(u16::MAX as usize) as u16;

    Ok(Plan {
        name: format!("serveros-build-{run}-{}", &job.simple().to_string()[..8]),
        image,
        command,
        env,
        checkout,
        commit,
        base_dir,
        timeout: timeout_secs
            .map(Duration::from_secs)
            .unwrap_or(DEFAULT_TIMEOUT)
            .clamp(Duration::from_secs(1), MAX_TIMEOUT),
        cpus: cpus.unwrap_or(DEFAULT_CPUS).clamp(1, machine_cpus.max(1)),
        memory_mb: memory_mb.unwrap_or(DEFAULT_MEMORY_MB).max(MIN_MEMORY_MB),
        cache,
    })
}

/// A Docker image reference, plainly written: `node:22-bookworm`,
/// `public.ecr.aws/sam/build-nodejs20.x`, `ghcr.io/acme/builder@sha256:…`.
/// Docker itself checks the rest when it pulls.
pub fn valid_image(image: &str) -> bool {
    !image.is_empty()
        && image.len() <= MAX_IMAGE
        && image.starts_with(|c: char| c.is_ascii_alphanumeric())
        && !image.ends_with(['/', ':', '@'])
        && image
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | ':' | '@'))
        && !image.contains("//")
        && !image.contains("..")
        && image.matches('@').count() <= 1
}

/// 7 to 40 hex characters.
pub fn valid_commit(commit: &str) -> bool {
    (7..=40).contains(&commit.len()) && commit.chars().all(|c| c.is_ascii_hexdigit())
}

/// A folder in the repository, written plainly: relative, no `..`, no NUL
/// or other control characters, 200 bytes at most. `./apps/web/` comes
/// back as `apps/web`, and the repository's own folder (`.`, empty) as
/// `None`.
pub fn normal_base_dir(dir: &str) -> Option<Option<String>> {
    if dir.len() > MAX_BASE_DIR
        || dir.starts_with('/')
        || dir.contains('\\')
        || dir.chars().any(char::is_control)
    {
        return None;
    }
    let parts: Vec<&str> = dir
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    if parts.contains(&"..") {
        return None;
    }
    Some((!parts.is_empty()).then(|| parts.join("/")))
}

/// The folder of the machine's a build works in.
pub fn folder(jobs_dir: &Path, plan: &Plan) -> PathBuf {
    jobs_dir.join(format!(
        "{FOLDER_PREFIX}{}",
        &plan.name["serveros-build-".len()..]
    ))
}

/// The build's container.
pub fn container_body(plan: &Plan, work: &Path) -> Value {
    let mut env = BTreeMap::from([
        ("HOME".to_string(), "/root".to_string()),
        ("CI".to_string(), "1".to_string()),
    ]);
    // The panel's settings win over these.
    env.extend(plan.env.clone());
    let env: Vec<String> = env.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let mut mounts = vec![json!({
        "Type": "bind",
        "Source": work.display().to_string(),
        "Target": "/work",
    })];
    if let Some(volume) = plan.cache_volume() {
        mounts.push(json!({
            "Type": "volume",
            "Source": volume,
            "Target": "/cache",
        }));
    }
    let memory = plan.memory_mb << 20;
    json!({
        "Image": plan.image,
        "Entrypoint": ["sh", "-c"],
        "Cmd": [plan.command],
        "Env": env,
        "User": "0:0",
        "WorkingDir": plan.workdir(),
        "Labels": { LABEL: plan.name },
        "AttachStdout": true,
        "AttachStderr": true,
        "Tty": false,
        "HostConfig": {
            "NetworkMode": "bridge",
            "Mounts": mounts,
            "Privileged": false,
            "CapDrop": ["ALL"],
            "CapAdd": CAPS,
            "SecurityOpt": ["no-new-privileges"],
            "NanoCpus": i64::from(plan.cpus) * 1_000_000_000,
            "Memory": memory,
            "MemorySwap": memory,
            "PidsLimit": PIDS,
            "Init": true,
            "LogConfig": { "Type": "json-file", "Config": { "max-size": "10m" } },
        },
    })
}

/// Runs it, and removes the container and the folder however it ends.
pub async fn run(ctx: &JobContext, plan: &Plan, jobs_dir: &Path) -> Result<Value, Failure> {
    let started = Instant::now();
    let dir = folder(jobs_dir, plan);
    let cleanup = Cleanup::new(plan.name.clone(), dir.clone());
    let result = run_in(ctx, plan, &dir, started).await;
    cleanup.now().await;
    result
}

async fn run_in(
    ctx: &JobContext,
    plan: &Plan,
    dir: &Path,
    started: Instant,
) -> Result<Value, Failure> {
    let work = dir.join("work");
    let out = work.join("out");
    std::fs::create_dir_all(&out)
        .map_err(|e| KIND.fail(format!("couldn't make the build's folder: {e}")))?;
    sandbox::restrict(dir);

    ctx.progress.phase("cloning", Some(10)).await;
    let repo = work.join("repo");
    let commit = sandbox::clone(
        ctx,
        KIND,
        &plan.checkout,
        plan.commit.as_deref(),
        FetchOptions::default(),
        &repo,
    )
    .await?;
    ctx.progress.line(format!("Checked out {commit}")).await;
    check_base_dir(&repo, plan.base_dir.as_deref())?;

    ctx.progress.phase("pulling", Some(20)).await;
    pull(ctx, &plan.image).await?;
    if let Some(volume) = plan.cache_volume() {
        // Made with a label the first time, kept as it is after that.
        sandbox::docker_cli(
            ctx,
            KIND,
            &[
                "volume",
                "create",
                "--label",
                &format!(
                    "{CACHE_LABEL}={}",
                    plan.cache.as_deref().unwrap_or_default()
                ),
                &volume,
            ],
            Duration::from_secs(60),
        )
        .await?;
    }

    DockerAdapter::default()
        .create(&plan.name, &container_body(plan, &work))
        .await
        .map_err(|e| KIND.fail(e.to_string()))?;

    // The script gets its own time, but never more than the job has left,
    // so the build is stopped and cleaned up here rather than dropped.
    let left = ctx
        .timeout
        .saturating_sub(started.elapsed())
        .saturating_sub(CLEAN_UP_MARGIN);
    if left.is_zero() {
        return Err(KIND
            .fail("the job had no time left to run the build")
            .with_next_step("Give the job more time."));
    }
    let timeout = plan.timeout.min(left);

    ctx.progress.phase("building", Some(30)).await;
    ctx.progress
        .line(format!("Running the build in {}", plan.image))
        .await;
    let mut cancel = ctx.cancel.clone();
    let outcome = run_child(
        "docker",
        &["start", "--attach", &plan.name],
        None,
        &[],
        timeout,
        &mut cancel,
        &ctx.progress,
        None,
    )
    .await;

    match outcome {
        ChildOutcome::Exited { code: 0, .. } => {
            let output = match read_result(&out) {
                Ok(value) => value,
                Err(why) => {
                    ctx.progress.line(why).await;
                    Value::Null
                }
            };
            Ok(json!({
                "exit_code": 0,
                "commit": commit,
                "output": output,
            }))
        }
        ChildOutcome::Exited { code, tail } => {
            let failure = KIND
                .fail(format!("The build exited with code {code}."))
                .with_output(tail);
            Err(if out_of_memory(ctx, &plan.name).await {
                failure.with_next_step(format!(
                    "It ran out of memory. Give it more than {} MB.",
                    plan.memory_mb
                ))
            } else {
                failure
            })
        }
        ChildOutcome::TimedOut { tail } => Err(KIND
            .fail(format!(
                "The build was still going after {}s.",
                timeout.as_secs()
            ))
            .with_output(tail)
            .with_next_step("Give the build more time, up to an hour.")),
        ChildOutcome::Cancelled { .. } => Err(KIND.cancelled()),
        ChildOutcome::Unstartable(e) => Err(KIND.fail(e)),
    }
}

/// The folder the script runs in must be a folder of the checkout's: not
/// missing, and not a link out of it.
fn check_base_dir(repo: &Path, base_dir: Option<&str>) -> Result<(), Failure> {
    let Some(dir) = base_dir else {
        return Ok(());
    };
    let inside = match (repo.join(dir).canonicalize(), repo.canonicalize()) {
        (Ok(path), Ok(root)) => path.starts_with(&root) && path.is_dir(),
        _ => false,
    };
    if inside {
        Ok(())
    } else {
        Err(KIND
            .fail(format!("The repository has no folder {dir}."))
            .with_next_step("Check the app's base folder."))
    }
}

/// Pulls the image, or makes do with the copy the machine already has when
/// the registry won't give it (Docker Hub's pull limit, say).
async fn pull(ctx: &JobContext, image: &str) -> Result<(), Failure> {
    ctx.progress.line(format!("Pulling {image}")).await;
    let mut cancel = ctx.cancel.clone();
    let outcome = run_child(
        "docker",
        &["pull", "--quiet", image],
        None,
        &[],
        PULL_TIMEOUT,
        &mut cancel,
        &ctx.progress,
        None,
    )
    .await;
    match outcome {
        ChildOutcome::Exited { code: 0, .. } => Ok(()),
        ChildOutcome::Cancelled { .. } => Err(KIND.cancelled()),
        ChildOutcome::Unstartable(e) => Err(KIND
            .fail(e)
            .with_next_step("Install Docker on the machine.")),
        failed => {
            if sandbox::quiet_docker(&["image", "inspect", "--format", "{{.Id}}", image])
                .await
                .is_some()
            {
                ctx.progress
                    .line(format!(
                        "Couldn't pull {image}, so the copy already on this machine is used."
                    ))
                    .await;
                return Ok(());
            }
            Err(KIND
                .fail(format!("Couldn't pull {image}."))
                .with_output(failed.tail().to_vec())
                .with_next_step(
                    "Check the image's name, and that this machine can reach its registry.",
                ))
        }
    }
}

/// Whether Docker stopped the container for using more memory than it had.
async fn out_of_memory(ctx: &JobContext, name: &str) -> bool {
    sandbox::docker_capture(
        ctx,
        KIND,
        &["inspect", "--format", "{{.State.OOMKilled}}", name],
        Duration::from_secs(30),
    )
    .await
    .is_ok_and(|out| out.first().is_some_and(|l| l.trim() == "true"))
}

/// What the script left in `out/result.json`, if it's a JSON object of
/// [`MAX_RESULT_BYTES`] at most; otherwise why it isn't handed back, as a
/// line for the log. Read only after the container has stopped, and
/// neither `out` nor the file is followed if the script made it a link,
/// so nothing of the machine's own can be read through it.
pub fn read_result(out: &Path) -> Result<Value, String> {
    use std::io::Read;

    let kept = |why: &str| format!("result.json {why}, so the build has no output.");
    match std::fs::symlink_metadata(out) {
        Ok(meta) if meta.is_dir() => {}
        _ => return Err(kept("couldn't be read: /work/out isn't a folder")),
    }
    let path = out.join("result.json");
    let file = match open_plain(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(kept("wasn't written"));
        }
        Err(_) => return Err(kept("couldn't be read: it isn't a plain file")),
    };
    match file.metadata() {
        Ok(meta) if !meta.is_file() => return Err(kept("isn't a plain file")),
        Ok(meta) if meta.len() > MAX_RESULT_BYTES => return Err(kept("is over 256 KiB")),
        Ok(_) => {}
        Err(_) => return Err(kept("couldn't be read")),
    }
    let mut bytes = Vec::new();
    if file
        .take(MAX_RESULT_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return Err(kept("couldn't be read"));
    }
    if bytes.len() as u64 > MAX_RESULT_BYTES {
        return Err(kept("is over 256 KiB"));
    }
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(value @ Value::Object(_)) => Ok(value),
        Ok(_) => Err(kept("isn't a JSON object")),
        Err(_) => Err(kept("isn't JSON")),
    }
}

/// Opens a file without following a link, and without waiting on a FIFO.
fn open_plain(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    options.open(path)
}

/// Removes the build's container and folder: awaited when the build ends,
/// or started in the background if the job is dropped half way (the
/// runner gave up on it). Never the cache volume.
struct Cleanup {
    name: String,
    dir: PathBuf,
    armed: bool,
}

impl Cleanup {
    fn new(name: String, dir: PathBuf) -> Self {
        Self {
            name,
            dir,
            armed: true,
        }
    }

    async fn now(mut self) {
        self.armed = false;
        clean_up(&self.name, &self.dir).await;
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let (name, dir) = (self.name.clone(), self.dir.clone());
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn(async move { clean_up(&name, &dir).await });
            }
            Err(_) => {
                let _ = std::fs::remove_dir_all(&dir);
            }
        }
    }
}

/// Removes the build's container (with its anonymous volumes, never a
/// named one) and its folder. Never fails: what can't be removed now is
/// removed when the daemon next starts.
async fn clean_up(name: &str, dir: &Path) {
    sandbox::quiet_docker(&["rm", "--force", "--volumes", name]).await;
    let _ = std::fs::remove_dir_all(dir);
}

/// What builds left behind when the daemon stopped in the middle of them:
/// removed as it starts, before any new build. Cache volumes stay.
pub async fn sweep(jobs_dir: &Path) -> usize {
    sandbox::sweep(jobs_dir, LABEL, FOLDER_PREFIX).await
}

/// The values a build carries, for the runner to scrub from its log and
/// the job ledger: every setting's value and the clone's token.
pub fn secrets(spec: &ServerlessBuildSpec) -> Vec<String> {
    sandbox::secrets(&spec.env, Some(&spec.checkout))
}

#[cfg(test)]
mod tests {
    use super::*;
    use daemon_protocol::RepoToken;

    fn job() -> uuid::Uuid {
        uuid::Uuid::parse_str("0123456789abcdef0123456789abcdef").unwrap()
    }

    fn spec() -> ServerlessBuildSpec {
        ServerlessBuildSpec {
            run: "app-12-build-7".into(),
            image: "node:22-bookworm".into(),
            command: "npm ci && npx opennextjs-cloudflare build".into(),
            env: BTreeMap::from([
                (
                    "CLOUDFLARE_API_TOKEN".to_string(),
                    "cf-secret-token".to_string(),
                ),
                ("NODE_ENV".to_string(), "production".to_string()),
            ]),
            checkout: AgentCheckout {
                repo: "https://github.com/acme/shop.git".into(),
                branch: "main".into(),
                token: Some(RepoToken("ghs_clone_token".into())),
            },
            commit: Some("0123456789ABCDEF0123456789abcdef01234567".into()),
            base_dir: Some("./apps/web/".into()),
            timeout_secs: Some(1800),
            cpus: Some(2),
            memory_mb: Some(4096),
            cache: Some("app-12".into()),
        }
    }

    #[test]
    fn a_plan_is_checked_before_anything_runs() {
        let p = plan(&job(), spec()).unwrap();
        assert_eq!(p.name, "serveros-build-app-12-build-7-01234567");
        assert_eq!(
            p.commit.as_deref(),
            Some("0123456789abcdef0123456789abcdef01234567")
        );
        assert_eq!(p.base_dir.as_deref(), Some("apps/web"));
        assert_eq!(p.workdir(), "/work/repo/apps/web");
        assert_eq!(p.timeout, Duration::from_secs(1800));
        assert_eq!(
            p.cache_volume().as_deref(),
            Some("serveros-build-cache-app-12")
        );
        assert_eq!(
            folder(Path::new("/var/lib/serveros/jobs"), &p),
            PathBuf::from("/var/lib/serveros/jobs/serverless-build-app-12-build-7-01234567")
        );

        let with = |change: &dyn Fn(&mut ServerlessBuildSpec)| {
            let mut s = spec();
            change(&mut s);
            plan(&job(), s)
        };
        for run in ["", "UPPER", "-x", "a b", "a_b", "a/b", &"x".repeat(41)] {
            assert!(with(&|s| s.run = run.into()).is_err(), "{run}");
        }
        for image in [
            "",
            "-node",
            "--privileged",
            "node 22",
            "node:22;rm",
            "node$(x)",
            "/node",
            "node/",
            "node:",
            "a//b",
            "../x",
            "a@b@c",
            &"n".repeat(256),
        ] {
            assert!(with(&|s| s.image = image.into()).is_err(), "{image}");
        }
        for image in [
            "node:22-bookworm",
            "node",
            "public.ecr.aws/sam/build-nodejs20.x:latest",
            "localhost:5000/builder",
            "ghcr.io/acme/builder@sha256:0123456789abcdef",
        ] {
            assert!(with(&|s| s.image = image.into()).is_ok(), "{image}");
        }
        for command in ["", "   ", "a\0b"] {
            assert!(
                with(&|s| s.command = command.into()).is_err(),
                "{command:?}"
            );
        }
        assert!(with(&|s| s.command = "x".repeat(64 * 1024 + 1)).is_err());
        assert!(with(&|s| s.command = "x".repeat(64 * 1024)).is_ok());
        for name in ["LD_PRELOAD", "1X", "A-B", "HTTPS_PROXY", ""] {
            assert!(
                with(&|s| {
                    s.env.insert(name.into(), "x".into());
                })
                .is_err(),
                "{name}"
            );
        }
        assert!(with(&|s| {
            s.env.insert("OK".into(), "a\0b".into());
        })
        .is_err());
        for repo in [
            "http://github.com/a/b",
            "git@github.com:a/b.git",
            "-https://x",
        ] {
            assert!(with(&|s| s.checkout.repo = repo.into()).is_err(), "{repo}");
        }
        assert!(with(&|s| s.checkout.branch = "-x".into()).is_err());
        for commit in [
            "",
            "abc12",
            "xyz1234",
            "0123456789abcdef0123456789abcdef012345678",
            "HEAD",
            "main",
        ] {
            assert!(
                with(&|s| s.commit = Some(commit.into())).is_err(),
                "{commit}"
            );
        }
        for commit in ["abc1234", "0123456789abcdef0123456789abcdef01234567"] {
            assert!(
                with(&|s| s.commit = Some(commit.into())).is_ok(),
                "{commit}"
            );
        }
        for dir in [
            "../x",
            "a/../../x",
            "a/..",
            "/etc",
            "a\0b",
            "a\nb",
            "a\\b",
            &"d".repeat(201),
        ] {
            assert!(with(&|s| s.base_dir = Some(dir.into())).is_err(), "{dir:?}");
        }
        for cache in ["", "UPPER", "-x", "a_b", &"c".repeat(41)] {
            assert!(with(&|s| s.cache = Some(cache.into())).is_err(), "{cache}");
        }

        // The repository's own folder needs no base folder.
        for dir in ["", ".", "./", "././"] {
            let p = with(&|s| s.base_dir = Some(dir.into())).unwrap();
            assert_eq!(p.base_dir, None, "{dir:?}");
            assert_eq!(p.workdir(), "/work/repo");
        }
        assert_eq!(
            with(&|s| s.base_dir = Some("apps//web/./x".into()))
                .unwrap()
                .base_dir
                .as_deref(),
            Some("apps/web/x")
        );

        // Limits are kept within reason.
        let p = with(&|s| {
            s.timeout_secs = Some(99_999);
            s.cpus = Some(999);
            s.memory_mb = Some(1);
        })
        .unwrap();
        assert_eq!(p.timeout, MAX_TIMEOUT);
        assert!(
            p.cpus >= 1
                && usize::from(p.cpus) <= std::thread::available_parallelism().unwrap().get()
        );
        assert_eq!(p.memory_mb, MIN_MEMORY_MB);
        let p = with(&|s| {
            s.timeout_secs = None;
            s.cpus = None;
            s.memory_mb = None;
        })
        .unwrap();
        assert_eq!(p.timeout, DEFAULT_TIMEOUT);
        assert_eq!(p.memory_mb, DEFAULT_MEMORY_MB);
        assert!(p.cpus >= 1 && p.cpus <= DEFAULT_CPUS);
        assert_eq!(
            with(&|s| s.timeout_secs = Some(0)).unwrap().timeout,
            Duration::from_secs(1)
        );
    }

    #[test]
    fn the_build_container_has_only_its_folder_and_its_cache() {
        let p = plan(&job(), spec()).unwrap();
        let body = container_body(
            &p,
            Path::new("/var/lib/serveros/jobs/serverless-build-x/work"),
        );
        let host = &body["HostConfig"];
        assert_eq!(body["Image"], "node:22-bookworm");
        assert_eq!(body["Entrypoint"], json!(["sh", "-c"]));
        assert_eq!(body["Cmd"], json!([p.command]));
        assert_eq!(body["User"], "0:0");
        assert_eq!(body["WorkingDir"], "/work/repo/apps/web");
        assert_eq!(body["Labels"][LABEL], p.name);
        assert_eq!(host["NetworkMode"], "bridge");
        assert_eq!(host["Privileged"], false);
        assert_eq!(host["CapDrop"], json!(["ALL"]));
        assert_eq!(host["CapAdd"], json!(CAPS));
        assert!(!CAPS.iter().any(|c| matches!(
            *c,
            "SYS_ADMIN" | "NET_ADMIN" | "NET_RAW" | "SYS_PTRACE" | "MKNOD" | "SYS_MODULE"
        )));
        assert_eq!(host["SecurityOpt"], json!(["no-new-privileges"]));
        assert_eq!(host["NanoCpus"], i64::from(p.cpus) * 1_000_000_000);
        assert_eq!(host["Memory"], 4096u64 << 20);
        assert_eq!(host["MemorySwap"], host["Memory"]);
        assert_eq!(host["PidsLimit"], PIDS);
        assert!(host.get("Binds").is_none());
        assert_eq!(
            host["Mounts"],
            json!([
                {"Type": "bind", "Source": "/var/lib/serveros/jobs/serverless-build-x/work", "Target": "/work"},
                {"Type": "volume", "Source": "serveros-build-cache-app-12", "Target": "/cache"},
            ])
        );
        assert!(!body.to_string().contains("docker.sock"));
        // The clone's token is the daemon's alone.
        assert!(!body.to_string().contains("ghs_clone_token"));

        let env: Vec<&str> = body["Env"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(env.contains(&"HOME=/root"));
        assert!(env.contains(&"CI=1"));
        assert!(env.contains(&"CLOUDFLARE_API_TOKEN=cf-secret-token"));
        assert!(env.contains(&"NODE_ENV=production"));

        // No cache, no volume; the panel's settings win over the build's own.
        let mut s = spec();
        s.cache = None;
        s.base_dir = None;
        s.env.insert("CI".into(), "true".into());
        let p = plan(&job(), s).unwrap();
        let body = container_body(&p, Path::new("/w"));
        assert_eq!(body["HostConfig"]["Mounts"].as_array().unwrap().len(), 1);
        assert_eq!(body["WorkingDir"], "/work/repo");
        let env = body["Env"].as_array().unwrap();
        assert!(env.contains(&json!("CI=true")) && !env.contains(&json!("CI=1")));
    }

    #[test]
    fn result_json_is_handed_back_only_when_it_is_a_small_object() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let file = out.join("result.json");

        let err = read_result(&out).unwrap_err();
        assert!(err.contains("wasn't written"), "{err}");

        std::fs::write(
            &file,
            r#"{"url": "https://shop.acme.workers.dev", "version": 3}"#,
        )
        .unwrap();
        assert_eq!(
            read_result(&out).unwrap(),
            json!({"url": "https://shop.acme.workers.dev", "version": 3})
        );

        for (content, why) in [
            ("[1, 2]", "isn't a JSON object"),
            ("\"done\"", "isn't a JSON object"),
            ("null", "isn't a JSON object"),
            ("{not json", "isn't JSON"),
            ("", "isn't JSON"),
        ] {
            std::fs::write(&file, content).unwrap();
            let err = read_result(&out).unwrap_err();
            assert!(err.contains(why), "{content:?}: {err}");
        }

        // 256 KiB is fine; a byte more isn't.
        let pad = |n: usize| format!(r#"{{"x":"{}"}}"#, "a".repeat(n - 8));
        std::fs::write(&file, pad(MAX_RESULT_BYTES as usize)).unwrap();
        assert!(read_result(&out).is_ok());
        std::fs::write(&file, pad(MAX_RESULT_BYTES as usize + 1)).unwrap();
        let err = read_result(&out).unwrap_err();
        assert!(err.contains("over 256 KiB"), "{err}");

        // A folder where the file should be.
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        assert!(read_result(&out).is_err());
        std::fs::remove_dir(&file).unwrap();

        #[cfg(unix)]
        {
            // A link to a file of the machine's is never followed, whether
            // it's the file or the folder.
            let secret = dir.path().join("secret.json");
            std::fs::write(&secret, r#"{"secret": "machine's own"}"#).unwrap();
            std::os::unix::fs::symlink(&secret, &file).unwrap();
            let err = read_result(&out).unwrap_err();
            assert!(err.contains("isn't a plain file"), "{err}");
            std::fs::remove_file(&file).unwrap();

            let elsewhere = dir.path().join("elsewhere");
            std::fs::create_dir(&elsewhere).unwrap();
            std::fs::write(elsewhere.join("result.json"), r#"{"secret": 1}"#).unwrap();
            let linked = dir.path().join("linked-out");
            std::os::unix::fs::symlink(&elsewhere, &linked).unwrap();
            let err = read_result(&linked).unwrap_err();
            assert!(err.contains("isn't a folder"), "{err}");

            // A FIFO is not waited on.
            let fifo = std::ffi::CString::new(file.to_str().unwrap()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
            let err = read_result(&out).unwrap_err();
            assert!(err.contains("plain file"), "{err}");
        }

        // Nothing at all where the folder should be.
        assert!(read_result(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn the_base_folder_must_be_in_the_checkout() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(repo.join("apps/web")).unwrap();
        std::fs::write(repo.join("README.md"), "hi").unwrap();
        assert!(check_base_dir(&repo, None).is_ok());
        assert!(check_base_dir(&repo, Some("apps/web")).is_ok());
        let err = check_base_dir(&repo, Some("apps/api")).unwrap_err();
        assert_eq!(err.message, "The repository has no folder apps/api.");
        assert!(check_base_dir(&repo, Some("README.md")).is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.path(), repo.join("out")).unwrap();
            assert!(check_base_dir(&repo, Some("out")).is_err());
        }
    }

    #[test]
    fn every_setting_and_the_token_are_secrets() {
        let s = secrets(&spec());
        for value in ["cf-secret-token", "production", "ghs_clone_token"] {
            assert!(s.contains(&value.to_string()), "{value} in {s:?}");
        }
        let mut least = spec();
        least.env.clear();
        least.checkout.token = None;
        assert!(secrets(&least).is_empty());
    }
}
