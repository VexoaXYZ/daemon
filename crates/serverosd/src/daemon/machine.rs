use std::path::Path;
use std::time::Duration;

use daemon_core::config::FirewallBackend;
use daemon_jobs::{run_child, Failure, JobContext};
use daemon_protocol::{FirewallAction, KeyAction};

pub fn reboot_soon() {
    tokio::spawn(async {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let _ = std::process::Command::new("systemctl")
            .arg("reboot")
            .status();
    });
}

pub fn valid_firewall_rule(rule: &str) -> bool {
    !rule.is_empty()
        && rule.len() < 120
        && rule.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, ' ' | '/' | '.' | ':' | ',' | '-' | '_')
        })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortRule {
    pub port: u16,
    pub proto: String,
    pub source: Option<String>,
}

pub fn parse_port_rule(rule: &str) -> Option<PortRule> {
    let words: Vec<&str> = rule.split_whitespace().collect();

    let (port_spec, source, proto_word) = match words.as_slice() {
        [spec] => (*spec, None, None),
        ["from", source, "to", "any", "port", spec] => (*spec, Some(*source), None),
        ["from", source, "to", "any", "port", spec, "proto", proto] => {
            (*spec, Some(*source), Some(*proto))
        }
        _ => return None,
    };

    let (port, proto) = match port_spec.split_once('/') {
        Some((port, proto)) => (port, Some(proto)),
        None => (port_spec, proto_word),
    };
    let port: u16 = port.parse().ok().filter(|p| *p > 0)?;
    let proto = proto.unwrap_or("tcp");

    if !matches!(proto, "tcp" | "udp") {
        return None;
    }

    if let Some(source) = source {
        let valid = source
            .chars()
            .all(|c| c.is_ascii_hexdigit() || matches!(c, '.' | ':' | '/'));
        if !valid {
            return None;
        }
    }

    Some(PortRule {
        port,
        proto: proto.to_string(),
        source: source.map(str::to_string),
    })
}

impl PortRule {
    pub fn nft_expression(&self, action: FirewallAction) -> String {
        let verdict = match action {
            FirewallAction::Deny | FirewallAction::Close => "drop",
            FirewallAction::Allow | FirewallAction::Delete | FirewallAction::Open => "accept",
        };
        let source = match &self.source {
            Some(s) if s.contains(':') => format!("ip6 saddr {s} "),
            Some(s) => format!("ip saddr {s} "),
            None => String::new(),
        };

        format!("{source}{} dport {} {verdict}", self.proto, self.port)
    }

    pub fn iptables_args(&self, action: FirewallAction) -> Vec<String> {
        let mut args = Vec::new();

        if let Some(source) = &self.source {
            args.extend(["-s".to_string(), source.clone()]);
        }

        args.extend([
            "-p".to_string(),
            self.proto.clone(),
            "--dport".to_string(),
            self.port.to_string(),
            "-j".to_string(),
            match action {
                FirewallAction::Deny | FirewallAction::Close => "DROP",
                FirewallAction::Allow | FirewallAction::Delete | FirewallAction::Open => "ACCEPT",
            }
            .to_string(),
        ]);

        args
    }
}

const NFT_TABLE: &str = "inet serveros";
const NFT_CHAIN: &str = "input";

pub async fn firewall(
    ctx: &JobContext,
    backend: FirewallBackend,
    action: FirewallAction,
    rule: &str,
) -> Result<Vec<String>, Failure> {
    if !valid_firewall_rule(rule) {
        return Err(Failure::new(
            "firewall",
            format!("{rule:?} is not a rule ServerOS will pass to the firewall"),
        ));
    }

    match backend {
        FirewallBackend::Ufw => firewall_ufw(ctx, action, rule).await,
        FirewallBackend::Nftables => firewall_nft(ctx, action, rule).await,
        FirewallBackend::Iptables => firewall_iptables(ctx, action, rule).await,
        FirewallBackend::None => Err(Failure::new(
            "firewall",
            "no firewall backend is configured on this machine",
        )
        .with_next_step(
            "Set `[integrations] firewall` to ufw, nftables, or iptables in daemon.toml.",
        )),
    }
}

fn require_tool(tool: &str, paths: &[&str], install: &str) -> Result<(), Failure> {
    if paths.iter().any(|p| Path::new(p).exists()) {
        Ok(())
    } else {
        Err(Failure::new(
            "firewall",
            format!("{tool} is not installed on this machine"),
        )
        .with_next_step(install))
    }
}

pub(super) async fn run(
    ctx: &JobContext,
    program: &str,
    args: &[&str],
    secs: u64,
) -> daemon_jobs::child::ChildOutcome {
    let mut cancel = ctx.cancel.clone();

    run_child(
        program,
        args,
        None,
        &[],
        Duration::from_secs(secs),
        &mut cancel,
        &ctx.progress,
        None,
    )
    .await
}

async fn firewall_ufw(
    ctx: &JobContext,
    action: FirewallAction,
    rule: &str,
) -> Result<Vec<String>, Failure> {
    require_tool("ufw", &["/usr/sbin/ufw"], "apt install ufw")?;

    let mut args: Vec<&str> = match action {
        FirewallAction::Allow | FirewallAction::Open => vec!["allow"],
        FirewallAction::Deny | FirewallAction::Close => vec!["deny"],
        FirewallAction::Delete => vec!["delete", "allow"],
    };
    args.extend(rule.split_whitespace());

    let outcome = run(ctx, "ufw", &args, 60).await;

    if !outcome.success() {
        return Err(
            Failure::new("firewall", "ufw refused the rule").with_output(outcome.tail().to_vec())
        );
    }

    Ok(run(ctx, "ufw", &["status", "numbered"], 30)
        .await
        .tail()
        .to_vec())
}

fn parsed(rule: &str) -> Result<PortRule, Failure> {
    parse_port_rule(rule).ok_or_else(|| {
        Failure::new(
            "firewall",
            format!("{rule:?} is not a port rule this backend can apply"),
        )
        .with_next_step(
            "Use `PORT/PROTO` or `from CIDR to any port PORT`, or switch the backend to ufw.",
        )
    })
}

async fn firewall_nft(
    ctx: &JobContext,
    action: FirewallAction,
    rule: &str,
) -> Result<Vec<String>, Failure> {
    require_tool(
        "nft",
        &["/usr/sbin/nft", "/sbin/nft"],
        "apt install nftables",
    )?;
    let port_rule = parsed(rule)?;
    let expression = port_rule.nft_expression(action);

    let table = format!("add table {NFT_TABLE}");
    let chain = format!(
        "add chain {NFT_TABLE} {NFT_CHAIN} {{ type filter hook input priority 0; policy accept; }}"
    );
    for setup in [table, chain] {
        let outcome = run(ctx, "nft", &[setup.as_str()], 30).await;
        if !outcome.success() {
            return Err(
                Failure::new("firewall", "could not prepare the nftables table")
                    .with_output(outcome.tail().to_vec()),
            );
        }
    }

    match action {
        FirewallAction::Allow
        | FirewallAction::Deny
        | FirewallAction::Open
        | FirewallAction::Close => {
            let add = format!("add rule {NFT_TABLE} {NFT_CHAIN} {expression}");
            let outcome = run(ctx, "nft", &[add.as_str()], 30).await;
            if !outcome.success() {
                return Err(Failure::new("firewall", "nft refused the rule")
                    .with_output(outcome.tail().to_vec()));
            }
        }
        FirewallAction::Delete => {
            let list = format!("list chain {NFT_TABLE} {NFT_CHAIN}");
            let listing = run(ctx, "nft", &["-a", list.as_str()], 30).await;
            let Some(handle) = nft_handle(listing.tail(), &expression) else {
                return Err(Failure::new(
                    "firewall",
                    format!("no rule matching {rule:?} in the ServerOS chain"),
                ));
            };
            let delete = format!("delete rule {NFT_TABLE} {NFT_CHAIN} handle {handle}");
            let outcome = run(ctx, "nft", &[delete.as_str()], 30).await;
            if !outcome.success() {
                return Err(Failure::new("firewall", "nft could not delete the rule")
                    .with_output(outcome.tail().to_vec()));
            }
        }
    }

    let list = format!("list chain {NFT_TABLE} {NFT_CHAIN}");
    Ok(run(ctx, "nft", &[list.as_str()], 30).await.tail().to_vec())
}

pub fn nft_handle(lines: &[String], expression: &str) -> Option<u64> {
    lines.iter().find_map(|line| {
        let (rule, handle) = line.trim().rsplit_once("# handle ")?;
        (rule.trim() == expression)
            .then(|| handle.trim().parse().ok())
            .flatten()
    })
}

async fn firewall_iptables(
    ctx: &JobContext,
    action: FirewallAction,
    rule: &str,
) -> Result<Vec<String>, Failure> {
    require_tool(
        "iptables",
        &["/usr/sbin/iptables", "/sbin/iptables"],
        "apt install iptables",
    )?;
    let port_rule = parsed(rule)?;
    let ipv6 = port_rule.source.as_deref().is_some_and(|s| s.contains(':'));
    let program = if ipv6 { "ip6tables" } else { "iptables" };

    let mut args = vec![
        match action {
            FirewallAction::Delete => "-D",
            _ => "-A",
        }
        .to_string(),
        "INPUT".to_string(),
    ];
    args.extend(port_rule.iptables_args(action));
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();

    let outcome = run(ctx, program, &arg_refs, 30).await;
    if !outcome.success() {
        return Err(
            Failure::new("firewall", format!("{program} refused the rule"))
                .with_output(outcome.tail().to_vec()),
        );
    }

    let mut status = run(ctx, program, &["-S", "INPUT"], 30)
        .await
        .tail()
        .to_vec();
    if !Path::new("/usr/sbin/netfilter-persistent").exists() {
        status.push(
            "note: iptables rules do not survive a reboot without netfilter-persistent".into(),
        );
    }

    Ok(status)
}

pub fn valid_public_key(key: &str) -> bool {
    let mut parts = key.split_whitespace();
    let algo = parts.next().unwrap_or("");
    let body = parts.next().unwrap_or("");

    matches!(
        algo,
        "ssh-ed25519"
            | "ssh-rsa"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "sk-ssh-ed25519@openssh.com"
    ) && body.len() > 20
        && body
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')
        && !key.contains('\n')
}

pub fn ssh_key(user: &str, action: KeyAction, public_key: &str) -> Result<usize, Failure> {
    if !valid_public_key(public_key) {
        return Err(Failure::new(
            "ssh",
            "that is not a public key ServerOS recognises (ed25519, rsa, ecdsa)",
        ));
    }

    let (uid, gid, home, _) = daemon_streams::pty::lookup(user)
        .ok_or_else(|| Failure::new("ssh", format!("user {user} does not exist")))?;

    ssh_key_in(Path::new(&home), uid, gid, action, public_key)
}

/// The most of an authorized_keys file that's read: far more than any real
/// one holds.
const MAX_AUTHORIZED_KEYS: u64 = 1024 * 1024;

/// Adds a key to, or takes one out of, `home/.ssh/authorized_keys`.
///
/// The home belongs to the user, and this runs as root, so nothing in it
/// is trusted to be what its name says: `.ssh` and `authorized_keys` are
/// opened without following links and refused when they are one, the old
/// file is only read when it's the user's own plain file, and the new one
/// is written beside it and renamed into place, so a file somewhere else
/// is never written to or handed to the user.
fn ssh_key_in(
    home: &Path,
    uid: u32,
    gid: u32,
    action: KeyAction,
    public_key: &str,
) -> Result<usize, Failure> {
    use std::ffi::OsStr;
    use std::io::{ErrorKind, Read};
    use std::os::unix::fs::MetadataExt;

    use daemon_core::safefs::Dir;

    let (ssh_name, keys_name) = (OsStr::new(".ssh"), OsStr::new("authorized_keys"));
    let fail = |what: &str, e: std::io::Error| Failure::new("ssh", format!("{what}: {e}"));
    let not_plain = |what: &str| {
        Failure::new(
            "ssh",
            format!(
                "{} is a link or not the user's own, so ServerOS left it alone",
                home.join(what).display()
            ),
        )
        .with_next_step("Remove it on the machine, then try again.")
    };

    let home_dir = Dir::open(home).map_err(|e| fail("could not open the user's home", e))?;
    match home_dir.make_dir(ssh_name, 0o700) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(fail("could not create .ssh", e)),
    }
    let ssh_dir = home_dir.sub(ssh_name).map_err(|_| not_plain(".ssh"))?;
    let (owner, _) = ssh_dir
        .owner()
        .map_err(|e| fail("could not read .ssh", e))?;
    if owner != uid && owner != 0 {
        return Err(not_plain(".ssh"));
    }
    // On the folder that was opened, not on whatever has its name now.
    let _ = ssh_dir.set_owner(uid, gid);
    let _ = ssh_dir.set_mode(0o700);

    let existing = match ssh_dir.open_file(keys_name) {
        Ok(file) => {
            let meta = file
                .metadata()
                .map_err(|e| fail("could not read authorized_keys", e))?;
            // A second name for somebody else's file (a hard link) would
            // have its contents copied into a file the user can read.
            if (meta.uid() != uid && meta.uid() != 0) || meta.nlink() != 1 {
                return Err(not_plain(".ssh/authorized_keys"));
            }
            let mut text = String::new();
            file.take(MAX_AUTHORIZED_KEYS)
                .read_to_string(&mut text)
                .map_err(|e| fail("could not read authorized_keys", e))?;
            text
        }
        Err(e) if e.kind() == ErrorKind::NotFound => String::new(),
        Err(_) => return Err(not_plain(".ssh/authorized_keys")),
    };

    let normalised = public_key
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    let mut lines: Vec<String> = existing.lines().map(str::to_string).collect();

    match action {
        KeyAction::Add => {
            if !lines
                .iter()
                .any(|l| l.split_whitespace().take(2).collect::<Vec<_>>().join(" ") == normalised)
            {
                lines.push(public_key.trim().to_string());
            }
        }
        KeyAction::Remove => lines
            .retain(|l| l.split_whitespace().take(2).collect::<Vec<_>>().join(" ") != normalised),
    }

    ssh_dir
        .write_atomic(
            keys_name,
            (lines.join("\n") + "\n").as_bytes(),
            0o600,
            Some((uid, gid)),
        )
        .map_err(|e| fail("could not write authorized_keys", e))?;

    Ok(lines.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_rules_parse_into_every_backend_s_syntax() {
        let simple = parse_port_rule("22/tcp").unwrap();
        assert_eq!(
            simple.nft_expression(FirewallAction::Allow),
            "tcp dport 22 accept"
        );
        assert_eq!(
            simple.iptables_args(FirewallAction::Deny),
            vec!["-p", "tcp", "--dport", "22", "-j", "DROP"]
        );

        let scoped = parse_port_rule("from 10.0.0.0/8 to any port 5432").unwrap();
        assert_eq!(
            scoped.nft_expression(FirewallAction::Deny),
            "ip saddr 10.0.0.0/8 tcp dport 5432 drop"
        );
        assert_eq!(parse_port_rule("53/udp").unwrap().proto, "udp");
        assert_eq!(
            parse_port_rule("from 2001:db8::/32 to any port 443 proto udp")
                .unwrap()
                .nft_expression(FirewallAction::Allow),
            "ip6 saddr 2001:db8::/32 udp dport 443 accept"
        );
        assert!(parse_port_rule("22/icmp").is_none());
        assert!(parse_port_rule("0").is_none());
        assert!(parse_port_rule("allow 22").is_none());

        let listing = vec![
            "table inet serveros {".to_string(),
            "\t\ttcp dport 22 accept # handle 4".to_string(),
            "\t\ttcp dport 80 accept # handle 9".to_string(),
        ];
        assert_eq!(nft_handle(&listing, "tcp dport 80 accept"), Some(9));
        assert_eq!(nft_handle(&listing, "tcp dport 81 accept"), None);
    }

    #[test]
    fn validates_firewall_rules_and_public_keys() {
        assert!(valid_firewall_rule("22/tcp"));
        assert!(valid_firewall_rule("from 10.0.0.0/8 to any port 5432"));
        assert!(!valid_firewall_rule("22; rm -rf /"));

        assert!(valid_public_key(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGmpAbc123def456ghi789jkl012 dylan@laptop"
        ));
        assert!(!valid_public_key("ssh-ed25519 short"));
        assert!(!valid_public_key(
            "command=\"rm -rf\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGmpAbc123def456ghi789jkl012"
        ));
    }

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGmpAbc123def456ghi789jkl012 dylan@laptop";
    const OTHER: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtherKey00000000000000000000 sam@desk";

    /// A home folder, and who the tests run as (root in CI, or not).
    fn home() -> (tempfile::TempDir, std::path::PathBuf, u32, u32) {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap().join("home");
        std::fs::create_dir(&home).unwrap();
        // SAFETY: both only read this process's own ids.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        (tmp, home, uid, gid)
    }

    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    }

    #[test]
    fn keys_are_added_once_and_removed() {
        let (_tmp, home, uid, gid) = home();
        let file = home.join(".ssh/authorized_keys");

        assert_eq!(ssh_key_in(&home, uid, gid, KeyAction::Add, KEY).unwrap(), 1);
        assert_eq!(ssh_key_in(&home, uid, gid, KeyAction::Add, KEY).unwrap(), 1);
        assert_eq!(
            ssh_key_in(&home, uid, gid, KeyAction::Add, OTHER).unwrap(),
            2
        );
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            format!("{KEY}\n{OTHER}\n")
        );
        assert_eq!(mode(&home.join(".ssh")), 0o700);
        assert_eq!(mode(&file), 0o600);

        assert_eq!(
            ssh_key_in(&home, uid, gid, KeyAction::Remove, KEY).unwrap(),
            1
        );
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            format!("{OTHER}\n")
        );
        assert!(!home.join(".ssh/.authorized_keys.serveros-tmp").exists());
    }

    /// The home is the user's own, so they can put a link where the job
    /// writes. The job must refuse it: following it would rewrite a file
    /// somewhere else as root and hand it to the user.
    #[test]
    fn a_link_planted_in_the_home_is_refused_and_its_target_left_alone() {
        use std::os::unix::fs::{symlink, MetadataExt};

        for planted in ["authorized_keys", ".ssh", "hard link"] {
            let (tmp, home, uid, gid) = home();
            let elsewhere = tmp.path().join("elsewhere");
            std::fs::create_dir(&elsewhere).unwrap();
            let marker = elsewhere.join("authorized_keys");
            std::fs::write(&marker, "somebody else's file\n").unwrap();
            std::fs::set_permissions(&marker, std::os::unix::fs::PermissionsExt::from_mode(0o644))
                .unwrap();
            let before = std::fs::metadata(&marker).unwrap();
            let folder_mode = mode(&elsewhere);

            match planted {
                ".ssh" => symlink(&elsewhere, home.join(".ssh")).unwrap(),
                "authorized_keys" => {
                    std::fs::create_dir(home.join(".ssh")).unwrap();
                    symlink(&marker, home.join(".ssh/authorized_keys")).unwrap();
                }
                _ => {
                    std::fs::create_dir(home.join(".ssh")).unwrap();
                    std::fs::hard_link(&marker, home.join(".ssh/authorized_keys")).unwrap();
                }
            }

            for action in [KeyAction::Add, KeyAction::Remove] {
                let refused = ssh_key_in(&home, uid, gid, action, KEY).unwrap_err();
                assert!(refused.message.contains("left it alone"), "{planted}");
            }
            let after = std::fs::metadata(&marker).unwrap();
            assert_eq!(
                std::fs::read_to_string(&marker).unwrap(),
                "somebody else's file\n",
                "{planted}"
            );
            assert_eq!(after.mode(), before.mode(), "{planted}");
            assert_eq!(after.uid(), before.uid(), "{planted}");
            assert_eq!(mode(&elsewhere), folder_mode, "{planted}");
            let names: Vec<_> = std::fs::read_dir(&elsewhere)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(
                names,
                ["authorized_keys"],
                "{planted}: nothing else written there"
            );
        }
    }
}
