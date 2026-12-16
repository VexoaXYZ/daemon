//! What `agent_run` and `serverless_build` share: a name for the run, a
//! folder on the machine only root reads, the daemon's own clone of the
//! repository with its token in git's environment only, the docker
//! commands around a throwaway container, and the sweep of what a daemon
//! restart left behind.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use daemon_deploy::git::{self as deploy_git, Auth, FetchOptions};
use daemon_jobs::{capture_child, run_child, Captured, Failure, JobContext};
use daemon_protocol::AgentCheckout;

/// Which job is speaking: the phase its failures carry, and what it calls
/// itself in them.
#[derive(Debug, Clone, Copy)]
pub struct Kind {
    pub phase: &'static str,
    pub noun: &'static str,
}

impl Kind {
    pub fn fail(self, message: impl Into<String>) -> Failure {
        Failure::new(self.phase, message)
    }

    pub fn cancelled(self) -> Failure {
        Failure::new("cancelled", format!("{} cancelled", self.noun))
    }
}

/// A run's name, which names its container and folder: lowercase letters,
/// digits and `-`, 1 to 40 of them, not starting with `-`.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 40
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// What's wrong with a repository to clone, if anything: it must be an
/// `https://` address, and the branch a plain name.
pub fn checkout_problem(checkout: &AgentCheckout) -> Option<String> {
    if !checkout.repo.starts_with("https://") || !deploy_git::valid_repo(&checkout.repo) {
        return Some(format!(
            "{:?} isn't an https:// repository address",
            checkout.repo
        ));
    }
    if !deploy_git::valid_ref(&checkout.branch) {
        return Some(format!("{:?} isn't a branch name", checkout.branch));
    }
    None
}

/// Only root reads the run's folder on the machine.
pub fn restrict(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
}

/// The repository cloned into `into` by the daemon, with the token in
/// git's environment only, so it never enters `.git/config` or a
/// container: the branch checked out at `commit`, or at its newest commit
/// when there's none, with `origin/<branch>` at its newest when that's
/// what was fetched. No hook runs. Gives back the full commit checked out.
pub async fn clone(
    ctx: &JobContext,
    kind: Kind,
    checkout: &AgentCheckout,
    commit: Option<&str>,
    options: FetchOptions,
    into: &Path,
) -> Result<String, Failure> {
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
    let newest = deploy_git::resolve_ref(&checkout.repo, Some(&checkout.branch), auth, &mut cancel)
        .await?
        .commit;
    let wanted = commit.map(str::to_ascii_lowercase);
    let target = match wanted {
        None => newest.clone(),
        Some(c) if newest.starts_with(&c) => newest.clone(),
        Some(c) if c.len() == 40 => c,
        Some(c) => full_commit(ctx, kind, checkout, &c, into).await?,
    };
    deploy_git::fetch(
        &checkout.repo,
        &target,
        into,
        auth,
        options,
        Duration::from_secs(600),
        &mut cancel,
        &ctx.progress,
    )
    .await?;

    let origin = format!("refs/remotes/origin/{}", checkout.branch);
    let mut steps = Vec::new();
    if target == newest {
        steps.push(vec!["update-ref", origin.as_str(), newest.as_str()]);
    }
    steps.push(vec!["checkout", "-q", "-B", checkout.branch.as_str()]);
    for args in steps {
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
            return Err(kind
                .fail("couldn't check out the branch")
                .with_output(outcome.tail().to_vec()));
        }
    }

    let into_arg = into.to_string_lossy();
    match capture_child(
        "git",
        &["-C", &into_arg, "rev-parse", "HEAD"],
        &[],
        Duration::from_secs(30),
        &mut cancel,
        5,
    )
    .await
    {
        Captured::Exited {
            code: 0, stdout, ..
        } => stdout
            .first()
            .map(|l| l.trim().to_ascii_lowercase())
            .filter(|sha| deploy_git::valid_commit(sha))
            .ok_or_else(|| kind.fail("couldn't tell which commit was checked out")),
        Captured::Cancelled => Err(kind.cancelled()),
        _ => Err(kind.fail("couldn't tell which commit was checked out")),
    }
}

/// The full commit an abbreviated one names on the branch, from the
/// branch's history fetched without file contents into `into`, which is
/// emptied again for the real fetch.
async fn full_commit(
    ctx: &JobContext,
    kind: Kind,
    checkout: &AgentCheckout,
    short: &str,
    into: &Path,
) -> Result<String, Failure> {
    std::fs::create_dir_all(into)
        .map_err(|e| kind.fail(format!("couldn't make the checkout's folder: {e}")))?;
    let found = history_lookup(ctx, kind, checkout, short, into).await;
    let _ = std::fs::remove_dir_all(into);
    found?.ok_or_else(|| {
        kind.fail(format!("{short} isn't a commit on {}", checkout.branch))
            .with_next_step("Check the commit, or give all 40 characters of it.")
    })
}

async fn history_lookup(
    ctx: &JobContext,
    kind: Kind,
    checkout: &AgentCheckout,
    short: &str,
    into: &Path,
) -> Result<Option<String>, Failure> {
    let mut cancel = ctx.cancel.clone();
    let mut env: Vec<(&'static str, String)> = vec![("GIT_TERMINAL_PROMPT", "0".into())];
    if let Some(token) = checkout.token.as_ref().filter(|t| !t.0.is_empty()) {
        env.extend(deploy_git::token_env(&checkout.repo, &token.0));
    }
    let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let at = into.to_string_lossy().into_owned();
    // The branch's commits and trees, no file contents, nothing checked out.
    let clone = [
        "clone",
        "-q",
        "--no-checkout",
        "--filter=blob:none",
        "--single-branch",
        "--no-tags",
        "--branch",
        checkout.branch.as_str(),
        "--",
        checkout.repo.as_str(),
        at.as_str(),
    ];
    let unread = || kind.fail(format!("couldn't read the history of {}", checkout.branch));
    match capture_child(
        "git",
        &clone,
        &env,
        Duration::from_secs(600),
        &mut cancel,
        10,
    )
    .await
    {
        Captured::Exited { code: 0, .. } => {}
        Captured::Cancelled => return Err(kind.cancelled()),
        Captured::Exited { stderr, .. } => return Err(unread().with_output(stderr)),
        _ => return Err(unread()),
    }
    let wanted = format!("{short}^{{commit}}");
    let args = [
        "-C",
        at.as_str(),
        "rev-parse",
        "--verify",
        "-q",
        wanted.as_str(),
    ];
    match capture_child("git", &args, &env, Duration::from_secs(30), &mut cancel, 5).await {
        Captured::Exited {
            code: 0, stdout, ..
        } => Ok(stdout
            .first()
            .map(|l| l.trim().to_ascii_lowercase())
            .filter(|sha| sha.len() == 40 && deploy_git::valid_commit(sha))),
        Captured::Cancelled => Err(kind.cancelled()),
        _ => Ok(None),
    }
}

pub async fn docker_cli(
    ctx: &JobContext,
    kind: Kind,
    args: &[&str],
    timeout: Duration,
) -> Result<(), Failure> {
    docker_capture(ctx, kind, args, timeout).await.map(|_| ())
}

pub async fn docker_capture(
    ctx: &JobContext,
    kind: Kind,
    args: &[&str],
    timeout: Duration,
) -> Result<Vec<String>, Failure> {
    let mut cancel = ctx.cancel.clone();
    match capture_child("docker", args, &[], timeout, &mut cancel, 10_000).await {
        Captured::Exited {
            code: 0, stdout, ..
        } => Ok(stdout),
        Captured::Exited { code, stderr, .. } => Err(kind
            .fail(format!("docker {} exited {code}", args[0]))
            .with_output(stderr)),
        Captured::TimedOut => Err(kind.fail(format!("docker {} timed out", args[0]))),
        Captured::Cancelled => Err(kind.cancelled()),
        Captured::Unstartable(e) => Err(kind
            .fail(e)
            .with_next_step("Install Docker on the machine.")),
    }
}

/// A docker command whose failure doesn't matter: what it printed, if it
/// worked.
pub async fn quiet_docker(args: &[&str]) -> Option<Vec<String>> {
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

/// What runs left behind when the daemon stopped in the middle of them:
/// the containers and networks labelled `label` and the folders in
/// `jobs_dir` starting with `prefix`. Named volumes are never removed.
pub async fn sweep(jobs_dir: &Path, label: &str, prefix: &str) -> usize {
    let filter = format!("label={label}");
    let mut removed = 0;
    if let Some(ids) = quiet_docker(&["ps", "--all", "--quiet", "--filter", &filter]).await {
        let ids: Vec<&str> = ids
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if !ids.is_empty() {
            // `--volumes` takes a container's anonymous volumes, never a
            // named one.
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
            if entry.file_name().to_string_lossy().starts_with(prefix)
                && std::fs::remove_dir_all(entry.path()).is_ok()
            {
                removed += 1;
            }
        }
    }
    removed
}

/// The values a run carries, for the runner to scrub from its log and the
/// job ledger: every setting's value, a value over several lines line by
/// line too (a PEM key turns up in a log that way), and the clone's token.
pub fn secrets(env: &BTreeMap<String, String>, checkout: Option<&AgentCheckout>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let lines = env
        .values()
        .filter(|v| v.contains('\n'))
        .flat_map(|v| v.lines().map(str::trim))
        .filter(|l| l.len() >= 8)
        .map(String::from);
    for value in env
        .values()
        .cloned()
        .chain(lines)
        .chain(checkout.and_then(|c| c.token.as_ref()).map(|t| t.0.clone()))
    {
        if !value.is_empty() && !out.contains(&value) {
            out.push(value);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use daemon_protocol::RepoToken;

    #[test]
    fn run_names_are_plain() {
        assert!(valid_name("wf-12-agent") && valid_name("a") && valid_name(&"x".repeat(40)));
        for bad in [
            "",
            "UPPER",
            "-x",
            "a b",
            "a_b",
            "a/b",
            "a.b",
            &"x".repeat(41),
        ] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn only_https_repositories_and_plain_branches_are_cloned() {
        let with = |repo: &str, branch: &str| AgentCheckout {
            repo: repo.into(),
            branch: branch.into(),
            token: None,
        };
        assert!(checkout_problem(&with("https://github.com/a/b.git", "main")).is_none());
        for repo in [
            "http://github.com/a/b",
            "git@github.com:a/b.git",
            "file:///tmp/x",
            "-https://x",
            "https://github.com/a b",
        ] {
            assert!(checkout_problem(&with(repo, "main")).is_some(), "{repo}");
        }
        for branch in ["", "-x", "a b", "a..b"] {
            assert!(
                checkout_problem(&with("https://github.com/a/b", branch)).is_some(),
                "{branch}"
            );
        }
    }

    #[test]
    fn every_setting_and_the_token_are_secrets() {
        let env = BTreeMap::from([
            ("API_TOKEN".to_string(), "cf-secret-token".to_string()),
            ("NODE_ENV".to_string(), "production".to_string()),
            ("EMPTY".to_string(), String::new()),
            (
                "KEY".to_string(),
                "-----BEGIN KEY-----\n  abcdefgh12345678  \nshort\n-----END KEY-----".to_string(),
            ),
        ]);
        let checkout = AgentCheckout {
            repo: "https://github.com/a/b".into(),
            branch: "main".into(),
            token: Some(RepoToken("ghs_clone_token".into())),
        };
        let s = secrets(&env, Some(&checkout));
        for value in [
            "cf-secret-token",
            "production",
            "ghs_clone_token",
            "abcdefgh12345678",
            "-----BEGIN KEY-----",
        ] {
            assert!(s.contains(&value.to_string()), "{value} in {s:?}");
        }
        assert!(!s.contains(&String::new()));
        assert!(!s.contains(&"short".to_string()));
        assert!(secrets(&BTreeMap::new(), None).is_empty());
    }
}
