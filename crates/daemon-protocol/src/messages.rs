use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Hello {
    pub machine_id: String,
    pub daemon_version: String,
    pub daemon_commit: String,
    pub channel: String,
    pub supported_majors: Vec<u16>,
    pub facts: MachineFacts,
    #[serde(default)]
    pub oldest_local_sample_ts: Option<i64>,
    /// How IP addresses in log lines are masked before they leave: "off",
    /// "partial" or "hash". Missing from daemons that can't.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_ip_masking: Option<String>,
    /// Services and line patterns never sent. Missing from daemons that
    /// can't skip.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_skip: Option<LogSkipRules>,
    /// Whether the daemon reads SSH settings and failed sign-ins for the
    /// panel's security watch. Missing from daemons that can't.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_watch: Option<bool>,
    /// Whether the daemon looks for what's running on its own. Missing
    /// from daemons that can't be told not to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery: Option<bool>,
    /// Whether log lines are sent at all. Missing from daemons that can't
    /// be told not to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logs: Option<bool>,
    /// Whether new releases install on their own or wait for the panel.
    /// Missing from daemons that can't be told.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updates_automatic: Option<bool>,
    /// Whether crash and error reports are on in `daemon.toml`. Missing
    /// from daemons that can't be told. A local `SERVEROS_ERROR_REPORTS=0`
    /// still keeps them off whatever this says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_reports: Option<bool>,
    /// The version it stays on; null when it doesn't. Always sent (even as
    /// null), so a panel can tell "no pin" from a daemon that can't say:
    /// those leave it out.
    #[serde(default, deserialize_with = "present")]
    pub pinned_version: Option<Option<String>>,
    /// The reverse proxy that serves this machine's app domains: caddy,
    /// nginx, apache, traefik or none. Missing from daemons that can't
    /// switch proxies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// Whether deploys can carry `secrets` (OpenBao response-wrapping
    /// tokens) and have them unwrapped here. Missing from daemons that
    /// would ignore the field and deploy without those settings, so the
    /// panel only sends it when this is true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deploy_secrets: Option<bool>,
    /// Whether a wrap's `path` is checked before its token is unwrapped:
    /// OpenBao is asked where the token was made (`sys/wrapping/lookup`),
    /// and a token made anywhere else, or sent without a `path`, is refused.
    /// Missing from daemons that would ignore `path` and unwrap without
    /// asking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deploy_secrets_path: Option<bool>,
}

/// What the panel decides for a machine: each one present is applied and
/// kept, each one missing is left as it is. Sent in `reconfigure` and, for
/// a new machine, with its enrolment, so it holds from the first start.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MachineSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logs: Option<bool>,
    /// "off", "partial" or "hash": masking IPs in outgoing log lines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_ip_masking: Option<String>,
    /// Replaces the machine's log skip rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_skip: Option<LogSkipRules>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_watch: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updates_automatic: Option<bool>,
    /// Crash and error reports to ServerOS, switched without a restart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_reports: Option<bool>,
    /// "stable" or "canary".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updates_channel: Option<String>,
    /// A version to stay on, or null to stop staying on one.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub pinned_version: Option<Option<String>>,
}

/// Tells a field that's there but null (`Some(None)`, "clear it") apart
/// from one that's missing (`None`, "leave it").
fn present<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// Log skip rules as the panel and daemon pass them: service names (with
/// `*`) whose lines are never sent, and line patterns (regular
/// expressions), each for every service or the ones its rule matches.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LogSkipRules {
    #[serde(default)]
    pub services: Vec<String>,
    #[serde(default)]
    pub patterns: Vec<LogSkipPattern>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LogSkipPattern {
    #[serde(default)]
    pub service: Option<String>,
    pub pattern: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HelloAck {
    pub major: u16,
    #[serde(default)]
    pub panel_version: String,
    #[serde(default)]
    pub last_seen_seq: Option<u64>,
    #[serde(default)]
    pub mode: PanelMode,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum PanelMode {
    #[default]
    Managed,
    ReadOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct MachineFacts {
    pub hostname: String,
    pub os: String,
    pub os_version: String,
    pub kernel: String,
    pub arch: String,
    pub libc: String,
    pub cpu_model: String,
    pub cpu_cores: u32,
    pub memory_bytes: u64,
    pub disks: Vec<DiskFact>,
    pub interfaces: Vec<InterfaceFact>,
    pub timezone: String,
    pub boot_ts: i64,
    #[serde(default)]
    pub init_system: String,
    #[serde(default)]
    pub docker_version: Option<String>,
    #[serde(default)]
    pub hosting: HostingFacts,
    /// What the security watch reads: SSH settings, failed sign-ins and
    /// automatic updates. None while the watch is off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<SecurityFacts>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SecurityFacts {
    /// The SSH server's effective settings; None when there isn't one.
    pub ssh: Option<SshFacts>,
    /// Failed SSH sign-ins in the last `window_secs`; None when the
    /// machine's logs couldn't be read.
    pub logins: Option<LoginFacts>,
    /// Whether security updates install themselves (unattended-upgrades,
    /// dnf-automatic); None when the package manager isn't one we know.
    pub auto_updates: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SshFacts {
    pub ports: Vec<u16>,
    /// As sshd says it: yes, no, prohibit-password or forced-commands-only.
    pub permit_root_login: String,
    pub password_authentication: bool,
    pub kbd_interactive_authentication: bool,
    pub use_pam: bool,
    /// "sshd -T" when it ran, "config" when read from sshd_config.
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct LoginFacts {
    pub window_secs: u64,
    /// Connections that failed to sign in (each source address and port
    /// once, however many tries it made).
    pub failed: u32,
    /// Distinct addresses they came from. The addresses themselves never
    /// leave the machine.
    pub sources: u32,
    /// Failed connections that tried root.
    pub root: u32,
    /// Connections that signed in with a password.
    pub accepted_password: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct HostingFacts {
    pub provider: Option<String>,
    pub region: Option<String>,
    pub zone: Option<String>,
    pub instance_type: Option<String>,
    pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiskFact {
    pub mount: String,
    pub device: String,
    pub fs_type: String,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InterfaceFact {
    pub name: String,
    pub addresses: Vec<String>,
    pub mac: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Heartbeat {
    pub uptime_secs: u64,
    pub daemon_version: String,
    pub daemon_uptime_secs: u64,
    #[serde(default)]
    pub load_1m: f32,
    #[serde(default)]
    pub running_jobs: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Sample {
    pub ts: i64,
    #[serde(default)]
    pub service: Option<String>,
    pub cpu_percent: f32,
    #[serde(default)]
    pub cpu_per_core: Vec<f32>,
    pub load: [f32; 3],
    pub mem_total: u64,
    pub mem_used: u64,
    pub mem_available: u64,
    pub mem_cached: u64,
    pub swap_total: u64,
    pub swap_used: u64,
    pub disks: Vec<DiskSample>,
    pub net_rx_bytes: u64,
    pub net_tx_bytes: u64,
    pub net_rx_errors: u64,
    pub net_tx_errors: u64,
    pub process_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restarts: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiskSample {
    pub mount: String,
    pub used_bytes: u64,
    pub free_bytes: u64,
    pub inodes_used: u64,
    pub inodes_free: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TelemetryBatch {
    pub samples: Vec<Sample>,
    #[serde(default)]
    pub backfill: bool,
    #[serde(default)]
    pub gap_before: bool,
    /// Per-site traffic rollups, for machines with traffic on. Left out
    /// when there are none, so the batch reads as it always did.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub traffic: Vec<TrafficRollup>,
    /// The sites counted from the machine's own web server configs (not
    /// ones ServerOS wrote), all of them, when the list changed or every
    /// few minutes while traffic is on. Left out otherwise, so older
    /// panels read the batch as they always did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_sites: Option<Vec<TrafficSite>>,
    /// What is using the machine but isn't a service, sent beside the
    /// service samples. Left out when it wasn't measured, so older panels
    /// read the batch as they always did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other: Option<OtherUsage>,
}

/// Everything running outside systemd's system services and Docker's
/// containers: what was started from a login session, tmux or cron,
/// containers Docker doesn't run, and the kernel's own threads. The totals
/// cover all of it; `top` names the busiest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OtherUsage {
    /// Of the whole machine, like a service sample's.
    pub cpu_percent: f32,
    pub mem_used: u64,
    pub processes: u32,
    pub top: Vec<ProcessGroup>,
}

/// Processes with the same name run by the same user, added together.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProcessGroup {
    pub name: String,
    pub user: String,
    /// The kernel's own threads, all in one group.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub kernel: bool,
    pub cpu_percent: f32,
    pub mem_used: u64,
    pub processes: u32,
}

/// A site the daemon counts traffic for that ServerOS didn't write: one
/// the machine's own nginx, Apache, Caddy or Traefik serves from its own
/// config (on the machine or in a container), counted from the access log
/// that config already writes. Sites whose config writes no access log are
/// listed too, with `unlogged` saying why, so the panel can say so.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrafficSite {
    /// Its key in rollups: the server and its first name
    /// (`nginx.shop.example.com`, `caddy.any` for a catch-all), with the
    /// container after a dash when it runs in one
    /// (`nginx-web.shop.example.com`), or for a log several sites share
    /// without saying which, the server and the file
    /// (`nginx.log.access.log-1a2b3c`). Always has a dot, which the keys of
    /// sites ServerOS writes never have.
    pub site: String,
    /// "nginx", "apache", "caddy" or "traefik".
    pub server: String,
    /// Its server names, first one first.
    #[serde(default)]
    pub names: Vec<String>,
    /// The access logs it's counted from.
    #[serde(default)]
    pub logs: Vec<String>,
    /// The lines say how long each request took, so rollups carry p50 and
    /// p95.
    #[serde(default)]
    pub timed: bool,
    /// Several sites write this log and its lines don't say which, so
    /// they're counted together as this one.
    #[serde(default)]
    pub shared: bool,
    /// ServerOS added a copy of its log with response times, and counts
    /// from that.
    #[serde(default)]
    pub copy: bool,
    /// The config files its server blocks or VirtualHosts are in.
    #[serde(default)]
    pub configs: Vec<String>,
    /// Local ports it passes requests on to.
    #[serde(default)]
    pub upstream_ports: Vec<u16>,
    /// The container the web server runs in, by name, when it runs in one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    /// Containers it passes requests on to, by name (Traefik's labels).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstream_containers: Vec<String>,
    /// It answers every host no other site does (no host in its config).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub catch_all: bool,
    /// The folders it serves files from (`root`, `DocumentRoot`, Caddy's
    /// `root`), so the panel can tie it to the app that lives there.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roots: Vec<String>,
    /// Local sockets it passes requests on to (php-fpm's, most often).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sockets: Vec<String>,
    /// Why nothing is counted, when nothing is: "off" (its config writes no
    /// access log) or "elsewhere" (to syslog, the journal or a pipe, which
    /// can't be read). None for a site that's counted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlogged: Option<String>,
    /// ServerOS can change its config on request (`TrafficLogging`): a
    /// config file on this machine, not one inside a container image or a
    /// config only an API holds.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub editable: bool,
    /// Set by hand (`TrafficSource`): a log file an app writes itself.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub manual: bool,
}

/// One site's traffic in one whole minute, rolled up on the machine. Sent
/// once, when the minute is over. Nothing in it identifies a visitor.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct TrafficRollup {
    /// The site's file stem: the app's name with anything but letters,
    /// digits, `-` and `_` turned into `-`.
    pub site: String,
    /// Unix time of the minute's start.
    pub minute: i64,
    pub requests: u64,
    pub status_2xx: u64,
    pub status_3xx: u64,
    pub status_4xx: u64,
    pub status_5xx: u64,
    /// Response bytes sent.
    pub bytes: u64,
    #[serde(default)]
    pub p50_ms: Option<f32>,
    #[serde(default)]
    pub p95_ms: Option<f32>,
    /// Visitors first seen today (UTC) in this minute, so a day's minutes
    /// add up to its unique visitors. Counted from a hash of IP and user
    /// agent with a salt that changes every day and never leaves the
    /// machine.
    pub visitors: u64,
    /// The most requested paths, without query strings, with counts.
    #[serde(default)]
    pub paths: Vec<(String, u64)>,
    /// The hosts of the most common referrers (other sites only), with
    /// counts.
    #[serde(default)]
    pub referrers: Vec<(String, u64)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InventoryReport {
    pub scanned_at: i64,
    pub duration_ms: u64,
    pub complete: bool,
    pub services: Vec<DiscoveredService>,
    #[serde(default)]
    pub listeners: Vec<Listener>,
    #[serde(default)]
    pub certificates: Vec<CertificateInfo>,
    #[serde(default)]
    pub scheduled: Vec<ScheduledTask>,
    #[serde(default)]
    pub unknown: Vec<UnknownListener>,
    #[serde(default)]
    pub warnings: Vec<String>,
    /// What the firewall lets in, from the backend ServerOS changes rules
    /// with. Absent from daemons that don't read it.
    #[serde(default)]
    pub firewall: Option<FirewallReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct FirewallReport {
    /// ufw, nftables, iptables or none: the `[integrations] firewall` setting.
    pub backend: String,
    pub installed: bool,
    /// Whether it filters incoming traffic at all (ufw can be installed but off).
    pub active: bool,
    #[serde(default)]
    pub default_incoming: Option<FirewallVerdict>,
    /// Rules about incoming traffic, in the order they're checked.
    #[serde(default)]
    pub rules: Vec<FirewallRuleInfo>,
    /// Each port listening beyond loopback, and whether the firewall lets the
    /// internet reach it.
    #[serde(default)]
    pub ports: Vec<PortExposure>,
    /// Rules ServerOS couldn't read (interfaces, jumps to other chains): a
    /// port they might open or close is reported as unknown, never blocked.
    #[serde(default)]
    pub unreadable: u32,
    #[serde(default)]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum FirewallVerdict {
    Allow,
    /// ufw's rate-limited allow.
    Limit,
    Deny,
    Reject,
}

impl FirewallVerdict {
    pub fn lets_in(self) -> bool {
        matches!(self, FirewallVerdict::Allow | FirewallVerdict::Limit)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallRuleInfo {
    pub verdict: FirewallVerdict,
    /// Empty: every port.
    #[serde(default)]
    pub ports: Vec<PortRange>,
    /// tcp or udp; none for both.
    #[serde(default)]
    pub proto: Option<String>,
    /// An address or CIDR; none for anywhere.
    #[serde(default)]
    pub source: Option<String>,
    /// Applies to IPv6 only.
    #[serde(default)]
    pub ipv6: bool,
    /// Added by ServerOS.
    #[serde(default)]
    pub managed: bool,
    /// Matches ServerOS can't read (an interface, a jump to another chain):
    /// its verdict and ports are as far as could be told, and a port it may
    /// let in is reported as unknown.
    #[serde(default)]
    pub opaque: bool,
    /// The rule as the firewall shows it.
    pub text: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn single(port: u16) -> Self {
        Self {
            start: port,
            end: port,
        }
    }

    pub fn contains(&self, port: u16) -> bool {
        (self.start..=self.end).contains(&port)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortExposure {
    pub port: u16,
    pub proto: String,
    pub exposure: Exposure,
    /// The rule or policy that decided it.
    #[serde(default)]
    pub because: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Exposure {
    /// Anyone on the internet can connect.
    Open,
    /// Only some addresses are allowed.
    Restricted,
    Blocked,
    /// Published by Docker, whose rules come before the host firewall's.
    Docker,
    /// Rules ServerOS can't read may decide it.
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredService {
    pub key: String,
    pub name: String,
    pub kind: ServiceKind,
    pub manager: ServiceManager,
    pub status: ServiceStatus,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub exec: Option<String>,
    #[serde(default)]
    pub config_paths: Vec<String>,
    #[serde(default)]
    pub data_dir: Option<String>,
    pub confidence: u8,
    #[serde(default)]
    pub details: BTreeMap<String, String>,
    pub capabilities: Vec<AdoptedCapability>,
    #[serde(default)]
    pub origin: ServiceOrigin,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ServiceKind {
    WebServer,
    Database,
    Cache,
    App,
    GameServer,
    Container,
    Runtime,
    Proxy,
    Other,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ServiceManager {
    Systemd,
    Docker,
    Compose,
    Pm2,
    Supervisor,
    Screen,
    Cron,
    Manual,
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ServiceStatus {
    Running,
    Stopped,
    Failed,
    Restarting,
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "snake_case")]
pub enum ServiceOrigin {
    #[default]
    Discovered,
    Created,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum AdoptedCapability {
    Lifecycle,
    Logs,
    Metrics,
    Config,
    Backup,
    Deploy,
    Rollback,
    Files,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Listener {
    pub proto: String,
    pub address: String,
    pub port: u16,
    pub pid: Option<u32>,
    pub exe: Option<String>,
    pub user: Option<String>,
    #[serde(default)]
    pub cmdline: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnknownListener {
    pub port: u16,
    pub exe: Option<String>,
    pub pid: Option<u32>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CertificateInfo {
    /// Local alert identity, independent of the path or chain.
    #[serde(skip)]
    pub leaf_sha256: String,
    pub path: String,
    pub subject: String,
    pub issuer: String,
    pub not_after: i64,
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub renewal: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScheduledTask {
    pub source: String,
    pub schedule: String,
    pub command: String,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_run: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Event {
    pub kind: EventKind,
    pub severity: Severity,
    pub summary: String,
    #[serde(default)]
    pub detail: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub data: BTreeMap<String, String>,
    #[serde(default)]
    pub suggested_action: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    DiskFillProjected,
    DiskThreshold,
    MemoryPressure,
    OomKill,
    RestartLoop,
    ServiceCrashed,
    CertificateExpiring,
    SecurityUpdates,
    RebootRequired,
    SustainedLoad,
    ServiceDiscovered,
    ServiceGone,
    UpdateAvailable,
    UpdateApplied,
    UpdateRolledBack,
    DaemonRestarted,
    ClockSkew,
    PreExisting,
    /// A deploy's one-time OpenBao token was turned down before it ran
    /// out: someone else unwrapped it first.
    SecretTokenUsed,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Command {
    pub actor: Actor,
    #[serde(default)]
    pub confirmed: bool,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    pub job: Job,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Actor {
    pub kind: ActorKind,
    pub name: String,
    #[serde(default)]
    pub id: Option<String>,
    /// How the person asked: "mcp" (an AI agent), "api", "web", "workflow".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// The app they asked through, like "Claude".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    /// The MCP tool or API operation that asked for this job.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// The panel's id for that call, to match this job to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    User,
    Automation,
    Panel,
    Scheduler,
    Local,
    Daemon,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BackupDestination {
    S3 {
        endpoint: String,
        region: String,
        bucket: String,
        access_key: String,
        secret_key: String,
        #[serde(default)]
        path_style: bool,
    },
    Sftp {
        host: String,
        #[serde(default = "default_ssh_port")]
        port: u16,
        user: String,
        private_key: String,
        host_key: Option<String>,
    },
}

fn default_ssh_port() -> u16 {
    22
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Job {
    Discover,
    Facts,
    ServiceAction {
        service: String,
        action: ServiceAction,
    },
    ServiceLogs {
        service: String,
        lines: u32,
    },
    /// A container's `docker inspect`, any container on the machine, adopted
    /// or not; environment values are never sent.
    ServiceInspect {
        service: String,
    },
    ReadFile {
        path: String,
        service: Option<String>,
    },
    WriteFile {
        path: String,
        content_b64: String,
        mode: Option<u32>,
        service: Option<String>,
    },
    ListDir {
        path: String,
        service: Option<String>,
    },
    DeleteFile {
        path: String,
        service: Option<String>,
    },
    Chmod {
        path: String,
        mode: u32,
        service: Option<String>,
    },
    Chown {
        path: String,
        user: String,
        group: Option<String>,
        service: Option<String>,
    },
    Deploy(Box<DeploySpec>),
    /// Deploy a commit onto an app that runs straight on the machine (a
    /// Laravel app behind PHP-FPM, say): check it out where the app lives,
    /// run its steps as the app's user, reload its services and check it's
    /// healthy, putting the last commit back if any of that fails.
    Release(Box<ReleaseSpec>),
    /// Run an app's live release as `replicas` copies behind its proxy:
    /// copies are started beside it and health checked before the proxy
    /// sends them anything, and taken out of the proxy and drained before
    /// they stop. Waits for nothing: refused while a deploy or rollback of
    /// the app is running.
    Scale {
        service: String,
        replicas: u32,
        /// Seconds a copy taken out of the proxy is given to finish what it
        /// was doing before it's stopped. Missing means 10.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        drain_secs: Option<u32>,
        /// The app's copies here are served by another machine's proxy
        /// (see `DeploySpec::elsewhere`): nothing here is published, the
        /// panel has taken copies out of that proxy before it scales down,
        /// and 0 stops them all.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        elsewhere: bool,
        /// The operator confirmed the app's read-write volumes are on
        /// storage every copy shares, so an app that writes to them may be
        /// scaled. Kept for the app's later scales and rollbacks.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        shared_storage: bool,
        /// For an app run from a Compose file: the one stateless service in
        /// it to run as `replicas` copies, which Compose names
        /// (`serveros-www-web-1`, `-2`, …). A service that looks like a
        /// database is refused.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        compose_service: Option<String>,
    },
    /// Sends the app's site here to its copies on other machines too, as
    /// `address:port` on a project network, keeping everything else about
    /// the site. Replaces the list; empty takes them all out.
    ///
    /// With `edge`, this machine serves the app's domains itself though
    /// the app isn't deployed here: as a dedicated edge proxy, or as a
    /// machine whose copies were started for another machine's proxy and
    /// now answer visitors directly too. It gets a site of its own for the
    /// app, sending `domains` to `remote`, where `127.0.0.1:port` is one of
    /// the app's copies here. Empty `domains` takes that site away. An
    /// app's own site is never replaced or removed this way. The panel
    /// sends `edge` only to daemons that have it: an older one ignores it.
    Upstreams {
        service: String,
        remote: Vec<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        edge: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        domains: Vec<String>,
        /// The edge site's switches, as on `SiteOptions`. None keeps them.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        options: Option<SiteOptions>,
        /// How the edge site gets HTTPS. Missing means `auto`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls_mode: Option<EdgeTls>,
        /// Secrets for `tls_mode`, set only as the job is sent:
        /// `SERVEROS_ORIGIN_CERT` and `SERVEROS_ORIGIN_KEY` for `origin_ca`.
        #[serde(default, skip_serializing_if = "JobSecrets::is_empty")]
        env: JobSecrets,
    },
    /// Stops the app's containers that aren't its live release's: the
    /// release a `keep_previous` deploy left running, and copies of it.
    ///
    /// With `rollback`, the other way round, for a rollout called off before
    /// another machine's proxy moved over: the release the `keep_previous`
    /// deploy staged is stopped and removed with its copies, and the release
    /// still running beside it is the live one again, its containers left as
    /// they are.
    Retire {
        service: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        rollback: bool,
    },
    Rollback {
        service: String,
        release: Option<String>,
        /// Data to put back once the code is rolled back: the snapshots taken
        /// before the deploy that came after the release rolled back to.
        #[serde(default)]
        restore: Vec<SnapshotRef>,
        /// The machine's number of backups kept, as on `Restore`, for the
        /// snapshot each restore takes just before it. Older panels don't
        /// send it.
        #[serde(default)]
        keep: Option<usize>,
    },
    Backup {
        service: String,
        reason: String,
    },
    BackupTo {
        service: String,
        reason: String,
        prefix: String,
        destination: BackupDestination,
        /// How many of the service's backups the machine keeps, the oldest
        /// removed beyond it; at least 2. Older panels don't send it, and the
        /// daemon then keeps its default.
        #[serde(default)]
        keep: Option<usize>,
    },
    BackupReceiver {
        /// The one key to add (panels before key lists).
        #[serde(default)]
        public_key: String,
        /// When given, exactly the keys allowed in, replacing any others;
        /// empty switches the receiver off.
        #[serde(default)]
        public_keys: Option<Vec<String>>,
    },
    Restore {
        service: String,
        snapshot: String,
        /// The machine's number of backups kept, as on `BackupTo`, for the
        /// snapshot taken just before the restore.
        #[serde(default)]
        keep: Option<usize>,
        /// A snapshot another machine sent to this one's backup receiver, to
        /// restore here instead of one of this machine's own: the path it was
        /// sent to inside the receiver's folder, ending in `snapshot` (what
        /// the sender's `backup_to` reported as its location). Used to move
        /// a service's data to a new machine.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        received: Option<String>,
    },
    PackageUpdates {
        apply: bool,
        security_only: bool,
    },
    PackageInstall {
        packages: Vec<String>,
    },
    /// Install packages that aren't on the machine yet, by name, from the
    /// repositories it already has. A job of its own rather than a field on
    /// `PackageInstall` (which only upgrades), so a daemon that predates it
    /// refuses the job instead of upgrading and reporting success.
    PackageAdd {
        packages: Vec<String>,
    },
    /// Install exactly these versions, for machines that should match each
    /// other or a version tested elsewhere. A job of its own rather than a
    /// field on `PackageInstall`, so a daemon that predates it drops the job
    /// instead of installing the latest versions. Held packages stay held.
    PackageInstallVersions {
        packages: Vec<PackageVersion>,
        #[serde(default)]
        allow_downgrade: bool,
    },
    /// Hold packages at the version installed (apt-mark, or dnf/yum
    /// versionlock), or let them go again.
    PackageHold {
        packages: Vec<String>,
        hold: bool,
    },
    /// Restart the services still running files an update replaced, so the
    /// update takes effect without a reboot. Only units the daemon finds
    /// stale when the job runs are restarted; `systemd` re-executes PID 1
    /// in place when it is.
    RestartStale {
        units: Vec<String>,
        #[serde(default)]
        systemd: bool,
    },
    Reboot,
    FirewallRule {
        action: FirewallAction,
        rule: String,
    },
    SshKey {
        user: String,
        action: KeyAction,
        public_key: String,
    },
    Adopt {
        service: String,
        dry_run: bool,
    },
    ServiceExec {
        service: String,
        command: String,
        #[serde(default)]
        timeout_secs: Option<u64>,
        /// Settings handed to the command inside the container, by name,
        /// so secrets (a database password) stay out of the command line,
        /// the job's log and `ps`.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        env: BTreeMap<String, String>,
    },
    /// A coding agent's run in a container of its own, removed afterwards
    /// with its network and files. The container starts from the image of
    /// `service` (the Coding agent), borrows that container's volumes at
    /// `tools` read-only, runs `command` with `sh -c` and no privileges, and
    /// reaches the internet only through an egress proxy that lets through
    /// the hosts in `allow_hosts`. The repository is cloned by the daemon,
    /// outside the container, so its token never enters it.
    AgentRun {
        /// Names the run's container, network and folder: lowercase
        /// letters, digits and `-`, up to 40.
        run: String,
        service: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        tools: Vec<String>,
        command: String,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        env: BTreeMap<String, String>,
        /// Settings copied from the Coding agent container's own
        /// environment when `env` doesn't set them: its PATH, keys set on
        /// the service. Only these names; nothing else of it is copied.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        service_env: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        checkout: Option<AgentCheckout>,
        #[serde(default)]
        timeout_secs: Option<u64>,
        /// Whole CPUs; the machine's count at most.
        #[serde(default)]
        cpus: Option<u16>,
        #[serde(default)]
        memory_mb: Option<u64>,
        /// `host`, `host:port` or `*.domain`. A host without a port is
        /// allowed on 443 and 80.
        #[serde(default)]
        allow_hosts: Vec<String>,
    },
    /// A build of an app that runs somewhere else (Cloudflare Workers, AWS
    /// Lambda, a static site on Cloudflare or S3): the panel's script runs
    /// in a throwaway container, in a fresh clone of the repository, and
    /// builds and uploads the app itself. The daemon only runs it, streams
    /// its output into the log and hands back what it left in
    /// `/work/out/result.json`. The clone is the daemon's, so the
    /// repository's token never enters the container.
    ServerlessBuild(ServerlessBuildSpec),
    /// A query against a database the machine runs itself (PostgreSQL,
    /// MySQL or MariaDB as a systemd unit), for the panel's Database tab.
    /// The daemon runs the client with fixed arguments, and the query only
    /// reaches it as a setting, so this can't run anything else on the host.
    /// Containers use `service_exec` instead.
    DatabaseQuery {
        service: String,
        /// `postgres` or `mysql`: checked against what the service is.
        engine: String,
        #[serde(default)]
        database: Option<String>,
        sql: String,
        #[serde(default = "default_true")]
        read_only: bool,
        /// Print how many rows the query changed after its output.
        #[serde(default)]
        count: bool,
        /// 32 hex characters marking each section of the output.
        nonce: String,
    },
    ServiceRepair {
        service: String,
    },
    ServiceRemove {
        service: String,
        #[serde(default)]
        delete_data: bool,
        #[serde(default)]
        delete_adopted_volumes: bool,
    },
    Unadopt {
        service: String,
    },
    OpenTerminal {
        user: String,
        session: Uuid,
    },
    TailLogs {
        source: String,
        session: Uuid,
    },
    DeployKey {
        service: String,
    },
    /// The commit a branch or tag points at, asked of the repository over
    /// the service's deploy key, so a private repository on any git host
    /// can be deployed pinned to a commit. Missing `ref` means the
    /// repository's default branch.
    ResolveRef {
        service: String,
        repo: String,
        #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
        git_ref: Option<String>,
        /// A token for a private HTTPS repository, as a deploy sends it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repo_token: Option<RepoToken>,
    },
    /// A repository's files at a commit, without building anything, so the
    /// panel can tell what kind of app it is on any git host: the commit,
    /// its files up to three folders deep, and the small files that say how
    /// an app is built. An SSH address uses the service's deploy key; an
    /// HTTPS one is read as public or with `repo_token`. Missing `ref`
    /// means the default branch. Read-only.
    RepoInspect {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        service: Option<String>,
        repo: String,
        #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
        git_ref: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base_dir: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repo_token: Option<RepoToken>,
    },
    /// Install Docker Engine with its Compose and Buildx plugins from
    /// Docker's own package repository (apt on Debian and Ubuntu, dnf on
    /// Fedora and the RHEL family). Does nothing when Docker already runs
    /// with both plugins. Needs confirmation; refused in read-only mode.
    DockerInstall,
    Snapshots {
        service: String,
    },
    /// A copy of a running container under a new name, to try things on:
    /// on a host port and/or a domain, with its data copied or empty.
    ServiceClone {
        service: String,
        name: String,
        #[serde(default)]
        port: Option<u16>,
        #[serde(default)]
        container_port: Option<u16>,
        #[serde(default)]
        domain: Option<String>,
        #[serde(default)]
        copy_data: bool,
    },
    /// What's using the disk under a folder (the root filesystem when left
    /// out). Read-only.
    DiskUsage {
        #[serde(default)]
        path: Option<String>,
    },
    /// A project's private WireGuard network on this machine: bring it up
    /// as exactly the given state (peers and exposed ports replaced
    /// wholesale), or take it down.
    Network(Box<NetworkSpec>),
    /// A Cloudflare Tunnel on this machine: up runs cloudflared with the
    /// tunnel's token (kept root-only, never on a command line) and serves
    /// the machine's app domains over plain HTTP for the tunnel to carry;
    /// down takes it away and puts HTTPS back.
    Tunnel {
        action: TunnelAction,
        /// The tunnel token from Cloudflare. Needed for up.
        #[serde(default)]
        token: Option<String>,
    },
    /// An app's site switches: a maintenance page, a password in front of
    /// it and redirects, as exactly these (each job replaces the last).
    /// Applied to the app's site at once, with no redeploy, and kept
    /// through later deploys, proxy switches and tunnels. A job of its
    /// own, so a daemon that predates it refuses it instead of ignoring it.
    SiteOptions {
        service: String,
        #[serde(default)]
        options: SiteOptions,
    },
    /// Traffic for every site ServerOS runs here, on or off: the proxy
    /// writes access logs that the daemon rolls up per site and minute and
    /// reports with telemetry. Raw lines, IPs and user agents never leave
    /// the machine. A job of its own, so an older daemon refuses it.
    Traffic {
        enabled: bool,
    },
    /// Response times for one site the machine's own nginx or Apache
    /// serves (see `TrafficSite`): adds a second access log in ServerOS's
    /// format to its server blocks, and a log format in a file ServerOS
    /// owns. Without `apply` it changes nothing and says exactly which
    /// lines it would add, where. With it, the files are backed up, the
    /// config is checked and reloaded, and put back if the check fails.
    TrafficTiming {
        site: String,
        #[serde(default)]
        apply: bool,
    },
    /// Starts (`add`) or stops (`remove`) ServerOS's own access log for one
    /// site of the machine's own web server (see `TrafficSite`): for a site
    /// whose config writes no log, a log of ServerOS's own in its block
    /// (Caddy: a named `log`; nginx and Apache: the same copy as
    /// `TrafficTiming`; Traefik on the machine: an `accessLog` section).
    /// `remove` takes out exactly the lines ServerOS added, for either job.
    /// Without `apply` nothing changes and the result lists every line and
    /// where. With it, files are backed up, the config is checked, put back
    /// if the check fails, and the server reloaded. A job of its own, so an
    /// older daemon refuses it.
    TrafficLogging {
        site: String,
        action: TrafficLoggingAction,
        #[serde(default)]
        apply: bool,
    },
    /// Counts a log file an app writes itself (common, combined or JSON
    /// lines), for an app with no web server in front: `add` with a name
    /// and the file, `remove` by the site's key. Kept by the daemon.
    TrafficSource {
        action: TrafficLoggingAction,
        /// The site's name (`add`) or key (`remove`).
        name: String,
        #[serde(default)]
        path: Option<String>,
    },
    /// Docker's images, volumes and build cache on this machine: what each
    /// takes on disk and which containers use it. Read-only.
    DockerResources,
    /// Removes the images and volumes named, and the build cache when
    /// asked. Only ones no container uses, running or stopped: the daemon
    /// checks, and Docker refuses the rest anyway. A job of its own, so an
    /// older daemon refuses it.
    DockerPrune {
        /// Image ids (`sha256:…`).
        #[serde(default)]
        images: Vec<String>,
        /// Volume names.
        #[serde(default)]
        volumes: Vec<String>,
        #[serde(default)]
        build_cache: bool,
    },
    /// Pulls a container's image again and, when there's a newer one,
    /// recreates the container on it with the same settings. If the new
    /// container doesn't stay up, the old one is put back. Any container
    /// on the machine (`docker:<id>`), adopted or not.
    ImageUpdate {
        service: String,
        /// Logins for pulling a private image, used for this pull only.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        registries: Vec<RegistryLogin>,
    },
    /// The OS release and installed packages of an image (dpkg or apk), read
    /// from a container made from it without running anything inside, so
    /// the panel can look them up for known vulnerabilities. Read-only.
    ImagePackages {
        /// The image id (`sha256:…`).
        image: String,
    },
    /// Copying a whole machine to another one, step 1, on the destination:
    /// lets exactly this key write a copy of another machine into
    /// /var/lib/serveros/clone/root with rsync, and nothing else. The
    /// result names the account to connect as (`serveros-clone`), the host
    /// key to pin, the room there is and the OS. Idempotent. The steps and
    /// what each copies are in docs/moving-machines.md.
    CloneReceiver {
        public_key: String,
    },
    /// On the source: copies its whole root to the destination's receiver,
    /// every real filesystem under it, leaving out what belongs to its own
    /// hardware and identity. `final` first stops the services that write
    /// (and starts them again if the copy fails), then marks the copy
    /// finished.
    CloneSend {
        host: String,
        #[serde(default = "default_ssh_port")]
        port: u16,
        /// Accepted for the panel's sake; the receiver's own account is
        /// always the one used.
        #[serde(default)]
        user: Option<String>,
        private_key: String,
        host_key: String,
        #[serde(default, rename = "final")]
        final_round: bool,
    },
    /// On the destination, once a finished copy is there: stops what
    /// writes, puts the copy in place over everything but what belongs to
    /// this machine, and with `reboot` restarts it about ten seconds after
    /// answering.
    CloneApply {
        #[serde(default)]
        reboot: bool,
    },
    /// Stops the services that write, as the final copy does; `disable`
    /// keeps them from starting at the next boot.
    CloneStop {
        #[serde(default)]
        disable: bool,
    },
    /// Enables and starts exactly these units again (what a stop or a
    /// final copy reported stopping).
    CloneStart {
        units: Vec<String>,
    },
    /// On the destination: takes the key off the receiver, and once none
    /// is left, the receiver and the copy too. Idempotent.
    CloneCleanup {
        public_key: String,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TrafficLoggingAction {
    Add,
    Remove,
}

/// The switches on one app's site. All off is a plain site.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SiteOptions {
    /// Visitors get a "back soon" page (503) while the app keeps running
    /// behind it.
    #[serde(default)]
    pub maintenance: bool,
    /// The maintenance page's HTML, instead of the plain default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintenance_html: Option<String>,
    /// A username and password in front of the site (HTTP basic auth).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basic_auth: Option<BasicAuth>,
    /// Also answer on the first domain's www name (or its bare name, for a
    /// www domain) and send visitors there to the first domain.
    #[serde(default)]
    pub www_redirect: bool,
    /// Paths sent somewhere else, checked before the app sees them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirects: Vec<PathRedirect>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BasicAuth {
    pub user: String,
    /// The password's bcrypt hash. The password itself never leaves the
    /// panel.
    pub hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PathRedirect {
    /// An exact path on the site, like `/old-pricing`.
    pub from: String,
    /// A path on the same site (`/pricing`) or a full http(s) address.
    pub to: String,
    /// 301 when true, 302 when false.
    #[serde(default = "default_true")]
    pub permanent: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum TunnelAction {
    Up,
    Down,
}

/// One project network as this machine should have it. "up" is declarative
/// and idempotent; "down" only needs `network`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkSpec {
    /// The project's network id, `[a-z0-9]{1,12}`; the interface is
    /// `sos{network}`.
    pub network: String,
    pub action: NetworkAction,
    /// This machine's address on the network with its prefix, like
    /// `10.88.3.2/24`. Needed for up.
    #[serde(default)]
    pub address: Option<String>,
    /// The UDP port the interface listens on. Needed for up.
    #[serde(default)]
    pub listen_port: Option<u16>,
    /// Every peer the interface should have; any others are removed.
    #[serde(default)]
    pub peers: Vec<NetworkPeer>,
    /// Every port to offer on this machine's network address; any others
    /// are closed.
    #[serde(default)]
    pub expose: Vec<NetworkExpose>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum NetworkAction {
    Up,
    Down,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkPeer {
    /// The peer's WireGuard public key, base64.
    pub public_key: String,
    /// The peer's address on the network, like `10.88.3.3/32`.
    pub address: String,
    /// Where to reach it, `host:port`; left out for a peer that can only
    /// dial in.
    #[serde(default)]
    pub endpoint: Option<String>,
}

/// A port offered on this machine's network address, forwarded to a
/// service listening on loopback or the Docker bridge.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkExpose {
    pub port: u16,
    /// `127.0.0.1:5432`, say.
    pub target: String,
}

/// A package at a version, as the package manager writes it: Debian
/// versions as dpkg has them (`1:2.3-4ubuntu1`), RPM ones as
/// `[epoch:]version-release` (`1:3.0.7-28.el9`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct PackageVersion {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
    Reload,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum FirewallAction {
    Allow,
    Deny,
    Delete,
    /// Let the internet reach `PORT/PROTO`, removing what blocks it.
    Open,
    /// Stop the internet reaching `PORT/PROTO`, removing what lets it in.
    /// Refused for SSH and for ports Docker publishes.
    Close,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum KeyAction {
    Add,
    Remove,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeploySpec {
    pub service: String,
    #[serde(default)]
    pub repo: String,
    pub commit: String,
    #[serde(default)]
    pub files: BTreeMap<String, String>,
    #[serde(default)]
    pub compose_file: Option<String>,
    #[serde(default)]
    pub dockerfile: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub health: Option<HealthCheck>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub port: Option<u16>,
    /// Snapshot the app's data before deploying over it, so a deploy that
    /// breaks it (a bad migration) can be rolled back with its data.
    #[serde(default = "default_true")]
    pub snapshot_before: bool,
    /// Other services to snapshot with it, by key: the database the app
    /// keeps its data in, say.
    #[serde(default)]
    pub snapshot_also: Vec<String>,
    /// A short-lived token for a private HTTPS repository (a GitHub App
    /// installation token), sent fresh with each deploy and never stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_token: Option<RepoToken>,
    /// Settings whose values the daemon fetches from the workspace's
    /// OpenBao as the deploy starts, so the panel never holds them. Sent
    /// fresh with each deploy and never stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets: Option<SecretRefs>,
    /// The reverse proxy the machine should serve its domains with
    /// (caddy, nginx, apache or traefik). When it isn't the one in use,
    /// the deploy moves every site on the machine over to it first.
    /// Missing means keep the current one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// Whether the domains are served over HTTPS (a certificate, and HTTP
    /// redirected to it). Missing keeps what the app had, HTTPS for a new
    /// one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub https: Option<bool>,
    /// The folder the app is built from, for an app in a monorepo: a path
    /// relative to the repository's root, like `apps/web`. The image is
    /// built with it as the context, `dockerfile` is relative to it, and
    /// `files` are written into it. Compose deploys ignore it, since
    /// `compose_file` is a path already. Missing builds from the root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_dir: Option<String>,
    /// CPU and memory limits for the app's container (docker run --cpus
    /// and --memory). Missing runs it without limits, as before. Compose
    /// deploys don't apply them; the result's `limits` says what was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<ResourceLimits>,
    /// Registry logins for pulling private images during this deploy only
    /// (a Dockerfile's FROM, a Compose file's images). They're written to a
    /// Docker config made for the job and removed with it, never to the
    /// machine's own, and never stored or logged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registries: Vec<RegistryLogin>,
    /// How the app's image is made. Missing builds `dockerfile` (or runs
    /// `compose_file`), as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<BuildSpec>,
    /// Named volumes for the app's data, mounted in every release, on top
    /// of the folders the Dockerfile declares with VOLUME. Each is the
    /// Docker volume `serveros-<service>-<name>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<VolumeMount>,
    /// Run once in a throwaway container of the new release (same image,
    /// settings, volumes and network) before it starts serving: migrations,
    /// say. A non-zero exit or a timeout fails the deploy, and the live
    /// release keeps serving. Runs as `sh -c <command>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_command: Option<String>,
    /// Run inside the new container (`sh -c`) once it's live. A failure is
    /// a warning in the log; the deploy still succeeds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_deploy_command: Option<String>,
    /// A Docker network the app's container joins, made if missing, with
    /// the service's name as its address there, so apps on one machine reach
    /// each other by name. Missing keeps Docker's default bridge, as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// How many copies of the new release to run behind the proxy. Missing
    /// keeps as many as the live release runs (one for an app never
    /// scaled), so a deploy never scales an app down by leaving it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replicas: Option<u32>,
    /// The release is copies for another machine's proxy, which reaches
    /// them over a project network: they run without domains or a proxy
    /// here.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub elsewhere: bool,
    /// The release that was live keeps running, with its copies, until a
    /// `retire` job: another machine's proxy still sends to it until it's
    /// moved to the new one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub keep_previous: bool,
    /// The deploy puts copies elsewhere back on the release the app's own
    /// machine rolled back to: as a rollback, without memory for all its
    /// copies it runs as many as fit rather than fail.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rollback: bool,
    /// As on `Job::Scale`: the app's read-write volumes are on storage
    /// every copy shares, so it may run as `replicas` copies all the same.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shared_storage: bool,
    /// As on `Job::Scale`: the Compose file's service to run as `replicas`
    /// copies, or as many as run now when `replicas` is missing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose_service: Option<String>,
}

/// How an app's image is made.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BuildSpec {
    #[serde(default)]
    pub method: BuildMethod,
    /// For `image`: what to run, like `ghcr.io/acme/api:1.4`, or pinned as
    /// `name@sha256:…`. Pulled with the job's `registries`; nothing is
    /// fetched or built.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// For `dockerfile`: the stage to build (`docker build --target`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Settings the build can read: a Dockerfile's ARGs, or Railpack's build
    /// environment. Not given to the running app unless also in `env`.
    /// Never logged, and never put on a command line.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub args: BTreeMap<String, String>,
    /// For `railpack`: commands that replace the ones it works out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_command: Option<String>,
    /// Build from scratch: no layer cache, and no reusing an image already
    /// built for the same commit.
    #[serde(default)]
    pub no_cache: bool,
    /// Fetch the repository's submodules (recursively, shallow).
    #[serde(default = "default_true")]
    pub submodules: bool,
    /// Fetch the repository's Git LFS files.
    #[serde(default = "default_true")]
    pub lfs: bool,
}

impl Default for BuildSpec {
    fn default() -> Self {
        Self {
            method: BuildMethod::default(),
            image: None,
            target: None,
            args: BTreeMap::new(),
            install_command: None,
            build_command: None,
            start_command: None,
            no_cache: false,
            submodules: true,
            lfs: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BuildMethod {
    /// The repository's Dockerfile (`DeploySpec::dockerfile`).
    #[default]
    Dockerfile,
    /// No Dockerfile: Railpack works out how to build and start the app
    /// from its files (package.json, requirements.txt, go.mod, …).
    Railpack,
    /// A prebuilt image (`BuildSpec::image`).
    Image,
}

/// A named volume mounted into an app's container.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VolumeMount {
    /// `[a-z0-9][a-z0-9_.-]{0,62}`.
    pub name: String,
    /// An absolute path in the container.
    pub path: String,
    /// Mounted read-only (`:ro`): copies of the app can share it, so an app
    /// whose volumes are all read-only can be scaled.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read_only: bool,
}

/// Limits on what an app's container may use.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResourceLimits {
    /// Thousandths of a CPU: 500 is half a CPU, 2000 is two.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_millis: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mb: Option<u64>,
}

impl ResourceLimits {
    pub fn is_empty(&self) -> bool {
        self.cpu_millis.is_none() && self.memory_mb.is_none()
    }
}

/// A login for a container registry: Docker Hub (`docker.io`), GitHub's
/// (`ghcr.io`) or a self-hosted one (`registry.example.com:5000`). Its
/// Debug leaves the password out, so a logged spec doesn't leak it.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegistryLogin {
    pub host: String,
    pub username: String,
    pub password: RepoToken,
}

impl std::fmt::Debug for RegistryLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistryLogin")
            .field("host", &self.host)
            .field("username", &self.username)
            .field("password", &"[redacted]")
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseSpec {
    /// The adopted service the app belongs to, by key; the app's folder
    /// must be one ServerOS may open because of it.
    pub service: String,
    /// The app's folder: a git checkout.
    pub path: String,
    /// Who the checkout and the steps run as. Never root.
    pub user: String,
    pub repo: String,
    pub commit: String,
    #[serde(default)]
    pub steps: Vec<ReleaseStep>,
    /// Adopted services to reload or restart once the steps have run.
    #[serde(default)]
    pub reload: Vec<ReleaseReload>,
    /// An https address that answers 200 when the app is up.
    #[serde(default)]
    pub health_url: Option<String>,
    /// Throw away edits made on the machine to files git tracks. Without
    /// it, a checkout with edits is left alone and the release fails.
    #[serde(default)]
    pub discard_changes: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_token: Option<RepoToken>,
    /// In place updates the checkout where it is. Atomic builds each
    /// release in a folder of its own beside it and switches the app's
    /// folder (then a link) to it in one step, so the app never runs half
    /// set up, and going back to a kept release is a switch, not a build.
    #[serde(default)]
    pub mode: ReleaseMode,
    /// Atomic only: what every release shares rather than ships, relative
    /// to the app's folder: its .env, its storage.
    #[serde(default = "default_shared")]
    pub shared: Vec<String>,
    /// Atomic only: how many releases to keep for going back to.
    #[serde(default = "default_keep")]
    pub keep: u32,
    /// Atomic only: folders removed from releases once they're no longer
    /// live, to save disk: a Laravel app's node_modules, once its assets
    /// are built. Nothing by default, since a Node app runs from them.
    #[serde(default = "default_trim")]
    pub trim: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseMode {
    #[default]
    InPlace,
    Atomic,
}

fn default_shared() -> Vec<String> {
    vec![".env".into(), "storage".into()]
}

fn default_keep() -> u32 {
    3
}

fn default_trim() -> Vec<String> {
    Vec::new()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseStep {
    pub name: String,
    /// A shell command, run with sh -c in the app's folder.
    pub run: String,
    /// Run it again on the old commit when a release is put back:
    /// installs and builds yes, migrations no.
    #[serde(default = "default_true")]
    pub on_rollback: bool,
    #[serde(default = "default_step_timeout")]
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseReload {
    pub service: String,
    #[serde(default = "default_reload_action")]
    pub action: ServiceAction,
}

fn default_step_timeout() -> u64 {
    600
}

fn default_reload_action() -> ServiceAction {
    ServiceAction::Reload
}

/// How an edge site (`Job::Upstreams` with `edge`) gets HTTPS.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EdgeTls {
    /// The proxy gets a certificate the usual way, over the HTTP challenge.
    Auto,
    /// Over a DNS challenge with the DNS provider's token. No proxy here
    /// does that yet: the site gets one the usual way instead.
    Dns01,
    /// With the certificate and key the job carries (a Cloudflare Origin
    /// CA certificate), for a site only reached through Cloudflare.
    OriginCa,
    /// Plain HTTP: a tunnel in front of the machine does HTTPS.
    Tunnel,
}

/// Secret settings a job carries, by name. Its Debug names them but
/// never says their values, so a logged job doesn't leak them.
#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct JobSecrets(pub BTreeMap<String, String>);

impl JobSecrets {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }
}

impl std::fmt::Debug for JobSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.0.keys().map(|k| format!("{k}=[redacted]")))
            .finish()
    }
}

/// The repository an agent run works in, cloned by the daemon into the
/// run's `/work/repo` before the container starts: `branch` checked out,
/// with `origin/<branch>` at the commit it started from.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentCheckout {
    /// An `https://` address.
    pub repo: String,
    pub branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<RepoToken>,
}

/// What a `serverless_build` job runs. See [`Job::ServerlessBuild`].
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServerlessBuildSpec {
    /// Names the build's container and folder: lowercase letters, digits
    /// and `-`, up to 40, not starting with `-`.
    pub run: String,
    /// The Docker image the build runs in, like `node:22-bookworm`. Pulled
    /// before the build starts.
    pub image: String,
    /// Run with `sh -c` as root, in the checkout (or `base_dir` in it).
    pub command: String,
    /// Settings for the script. Every value is treated as a secret: kept
    /// out of the log and the job ledger.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Cloned by the daemon into `/work/repo`.
    pub checkout: AgentCheckout,
    /// The commit to build, 7 to 40 hex characters, instead of the
    /// branch's newest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    /// The folder in the repository to run in, like `apps/web`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    /// Whole CPUs; the machine's count at most.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mb: Option<u64>,
    /// Names a Docker volume, `serveros-build-cache-<cache>`, mounted at
    /// `/cache` and kept between builds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<String>,
}

/// Names the settings but never their values, so a logged job doesn't
/// leak them.
impl std::fmt::Debug for ServerlessBuildSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerlessBuildSpec")
            .field("run", &self.run)
            .field("image", &self.image)
            .field("command", &self.command)
            .field("env", &self.env.keys().collect::<Vec<_>>())
            .field("checkout", &self.checkout)
            .field("commit", &self.commit)
            .field("base_dir", &self.base_dir)
            .field("timeout_secs", &self.timeout_secs)
            .field("cpus", &self.cpus)
            .field("memory_mb", &self.memory_mb)
            .field("cache", &self.cache)
            .finish()
    }
}

/// A repository token. Its Debug says nothing, so a logged spec doesn't
/// leak it.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct RepoToken(pub String);

impl std::fmt::Debug for RepoToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RepoToken([redacted])")
    }
}

/// Where a deploy's secret settings come from: an OpenBao, and one
/// single-use response-wrapping token per secret. The panel asks OpenBao
/// to wrap each secret it would have read, so it gets a token instead of
/// the values, and only the machine that unwraps one ever sees them.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretRefs {
    /// The OpenBao's API address, like `https://bao.example.com:8200`.
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// The key-value mount's version, 1 or 2: it decides where the keys
    /// sit in what a token unwraps to.
    #[serde(default = "default_kv_version")]
    pub kv: u8,
    pub wraps: Vec<SecretWrap>,
}

fn default_kv_version() -> u8 {
    2
}

/// One wrapped secret, and the settings filled from it: setting name to
/// the key in the secret.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretWrap {
    pub token: WrapToken,
    /// When the token runs out, in Unix seconds: OpenBao's `creation_time`
    /// plus `ttl` from the `wrap_info` it answered the panel with. A token
    /// OpenBao turns down before then was used by someone else, which is
    /// worth an event of its own; after it, it only ran out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    /// The API path the panel asked OpenBao to read to make the token, like
    /// `secret/data/apps/web`: the path in its own request, never the
    /// `creation_path` OpenBao answered with, since a tampered answer would
    /// then bring both the token and the path to check it against. OpenBao
    /// is asked where the token was made before it is unwrapped, and
    /// anything else is refused, as is a token without a path: every
    /// released daemon with `deploy_secrets` also says
    /// `deploy_secrets_path`, and the panel always sends one to those.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub env: BTreeMap<String, String>,
}

/// A response-wrapping token. Its Debug says nothing, so a logged spec
/// doesn't leak it.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct WrapToken(pub String);

impl std::fmt::Debug for WrapToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WrapToken([redacted])")
    }
}

/// One service's snapshot, by the service's key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotRef {
    pub service: String,
    pub snapshot: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthCheck {
    pub path: String,
    /// The status that counts as healthy. 0 means any HTTP response below
    /// 500: the app answers on its port.
    #[serde(default = "default_expected_status")]
    pub expected_status: u16,
    #[serde(default = "default_health_timeout")]
    pub timeout_secs: u64,
    #[serde(default = "default_health_retries")]
    pub retries: u32,
    /// Seconds a new release gets to boot before failed tries count against
    /// `retries`; tries keep running every `interval_secs` during it.
    /// Missing means none, as before.
    #[serde(default)]
    pub start_period_secs: u64,
    /// Seconds between tries. Missing waits 2, 4, 8, then 16 seconds, as
    /// before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_secs: Option<u64>,
}

fn default_true() -> bool {
    true
}

fn default_expected_status() -> u16 {
    200
}

fn default_health_timeout() -> u64 {
    30
}

fn default_health_retries() -> u32 {
    5
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobUpdate {
    pub job_id: Uuid,
    pub state: JobState,
    #[serde(default)]
    pub phase: Option<String>,
    #[serde(default)]
    pub progress: Option<u8>,
    #[serde(default)]
    pub log: Vec<String>,
    #[serde(default)]
    pub result: Option<serde_json::Value>,
    #[serde(default)]
    pub error: Option<JobError>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Accepted,
    Running,
    Succeeded,
    Failed,
    TimedOut,
    Refused,
    Cancelled,
}

impl JobState {
    pub fn is_terminal(self) -> bool {
        !matches!(self, JobState::Accepted | JobState::Running)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobError {
    pub phase: String,
    pub message: String,
    #[serde(default)]
    pub output_tail: Vec<String>,
    #[serde(default)]
    pub next_step: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StreamFrame {
    pub session: Uuid,
    pub kind: StreamKind,
    pub data_b64: String,
    #[serde(default)]
    pub eof: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum StreamKind {
    PtyInput,
    PtyOutput,
    PtyResize,
    LogLine,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LogBatch {
    pub lines: Vec<LogEntry>,
    #[serde(default)]
    pub dropped: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LogEntry {
    pub service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub ts: i64,
    pub stream: LogStream,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u8>,
    pub line: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum LogStream {
    Stdout,
    Stderr,
    Journal,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Control {
    SelfUpdate {
        version: String,
        url: String,
        sha256: String,
        signature: String,
        #[serde(default)]
        channel: Option<String>,
        #[serde(default)]
        min_from: Option<String>,
        #[serde(default)]
        approved: bool,
    },
    Reconfigure {
        #[serde(default)]
        mode: Option<PanelMode>,
        #[serde(flatten)]
        settings: MachineSettings,
    },
    Disconnect {
        reason: String,
    },
    Backfill {
        from_ts: i64,
        to_ts: i64,
    },
    CancelJob {
        job_id: Uuid,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jobs_are_tagged_by_type() {
        let job = Job::ServiceAction {
            service: "nginx".into(),
            action: ServiceAction::Reload,
        };
        let json = serde_json::to_value(&job).unwrap();

        assert_eq!(json["type"], "service_action");
        assert_eq!(json["action"], "reload");
    }

    #[test]
    fn a_restore_names_a_received_snapshot_only_when_it_is_one() {
        let own: Job = serde_json::from_str(
            r#"{"type":"restore","service":"docker:abc","snapshot":"1700-daily"}"#,
        )
        .unwrap();
        assert_eq!(
            own,
            Job::Restore {
                service: "docker:abc".into(),
                snapshot: "1700-daily".into(),
                received: None,
                keep: None,
            }
        );
        assert!(serde_json::to_value(&own)
            .unwrap()
            .get("received")
            .is_none());

        let sent: Job = serde_json::from_str(
            r#"{"type":"restore","service":"docker:abc","snapshot":"1700-move","received":"moves/7/shop-db-1/1700-move"}"#,
        )
        .unwrap();
        assert!(
            matches!(sent, Job::Restore { received: Some(r), .. } if r == "moves/7/shop-db-1/1700-move")
        );
    }

    #[test]
    fn traffic_is_a_job_of_its_own_and_rides_on_telemetry() {
        let job: Job = serde_json::from_str(r#"{"type":"traffic","enabled":true}"#).unwrap();
        assert_eq!(job, Job::Traffic { enabled: true });

        let job: Job =
            serde_json::from_str(r#"{"type":"traffic_timing","site":"nginx.shop.test"}"#).unwrap();
        assert_eq!(
            job,
            Job::TrafficTiming {
                site: "nginx.shop.test".into(),
                apply: false
            }
        );

        // Sites from the machine's own configs: sent whole, even when none.
        let sites: TelemetryBatch = serde_json::from_str(
            r#"{"samples":[],"traffic_sites":[{"site":"nginx.shop.test","server":"nginx","names":["shop.test"],"logs":["/var/log/nginx/access.log"],"shared":true}]}"#,
        )
        .unwrap();
        let listed = sites.traffic_sites.unwrap();
        assert!(listed[0].shared && !listed[0].timed && listed[0].upstream_ports.is_empty());
        let none = TelemetryBatch {
            samples: Vec::new(),
            backfill: false,
            gap_before: false,
            traffic: Vec::new(),
            traffic_sites: Some(Vec::new()),
            other: None,
        };
        assert_eq!(
            serde_json::to_value(&none).unwrap()["traffic_sites"],
            serde_json::json!([])
        );

        // A batch without traffic reads and writes as it always did.
        let old: TelemetryBatch = serde_json::from_str(r#"{"samples":[]}"#).unwrap();
        assert!(old.traffic.is_empty());
        assert!(!serde_json::to_string(&old).unwrap().contains("traffic"));

        let batch = TelemetryBatch {
            samples: Vec::new(),
            backfill: false,
            gap_before: false,
            traffic: vec![TrafficRollup {
                site: "shop".into(),
                minute: 1763640000,
                requests: 3,
                status_2xx: 3,
                p95_ms: Some(12.5),
                paths: vec![("/".into(), 3)],
                ..Default::default()
            }],
            traffic_sites: None,
            other: None,
        };
        let json = serde_json::to_value(&batch).unwrap();
        assert!(json.get("traffic_sites").is_none());
        assert!(json.get("other").is_none());
        assert_eq!(json["traffic"][0]["site"], "shop");
        assert_eq!(json["traffic"][0]["paths"][0][0], "/");
        assert_eq!(json["traffic"][0]["paths"][0][1], 3);
        assert_eq!(json["traffic"][0]["p50_ms"], serde_json::Value::Null);
        let back: TelemetryBatch = serde_json::from_value(json).unwrap();
        assert_eq!(back, batch);
    }

    #[test]
    fn resolve_ref_jobs_name_the_ref_ref() {
        let raw = serde_json::json!({
            "type": "resolve_ref",
            "service": "web",
            "repo": "git@gitlab.com:acme/web.git",
            "ref": "main",
        });
        let job = serde_json::from_value::<Job>(raw.clone()).unwrap();
        assert_eq!(
            job,
            Job::ResolveRef {
                service: "web".into(),
                repo: "git@gitlab.com:acme/web.git".into(),
                git_ref: Some("main".into()),
                repo_token: None,
            }
        );
        assert_eq!(serde_json::to_value(&job).unwrap(), raw);

        let raw = serde_json::json!({"type": "resolve_ref", "service": "web", "repo": "x"});
        assert!(matches!(
            serde_json::from_value::<Job>(raw).unwrap(),
            Job::ResolveRef {
                git_ref: None,
                repo_token: None,
                ..
            }
        ));

        let raw = serde_json::json!({
            "type": "resolve_ref",
            "service": "web",
            "repo": "https://github.com/acme/private.git",
            "repo_token": "ghs_abc",
        });
        let Job::ResolveRef { repo_token, .. } = serde_json::from_value::<Job>(raw).unwrap() else {
            panic!("not a resolve_ref");
        };
        assert_eq!(repo_token, Some(RepoToken("ghs_abc".into())));
    }

    #[test]
    fn an_edge_upstreams_job_reads_as_the_panel_sends_it_and_its_secrets_never_print() {
        // As panel#203 sends it: health and dns_provider aren't used.
        let raw = serde_json::json!({
            "type": "upstreams", "service": "shop", "edge": true,
            "domains": ["shop.example.com"],
            "remote": ["10.64.3.3:23104", "127.0.0.1:21000"],
            "health": {"path": "/up", "expected_status": 200},
            "options": {"maintenance": true},
            "tls_mode": "origin_ca", "dns_provider": "cloudflare",
            "env": {"SERVEROS_ORIGIN_CERT": "cert-pem", "SERVEROS_ORIGIN_KEY": "key-pem"},
        });
        let job: Job = serde_json::from_value(raw).unwrap();
        let Job::Upstreams {
            service,
            remote,
            edge,
            domains,
            options,
            tls_mode,
            env,
        } = job.clone()
        else {
            panic!("not upstreams");
        };
        assert_eq!(service, "shop");
        assert!(edge);
        assert_eq!(domains, vec!["shop.example.com".to_string()]);
        assert_eq!(remote.len(), 2);
        assert!(options.is_some_and(|o| o.maintenance));
        assert_eq!(tls_mode, Some(EdgeTls::OriginCa));
        assert_eq!(env.get("SERVEROS_ORIGIN_KEY"), Some("key-pem"));
        let printed = format!("{job:?}");
        assert!(
            !printed.contains("key-pem") && !printed.contains("cert-pem"),
            "{printed}"
        );
        assert!(printed.contains("SERVEROS_ORIGIN_KEY"), "{printed}");

        // A plain upstreams job is written as before.
        let plain = serde_json::json!({"type": "upstreams", "service": "shop", "remote": ["10.64.3.3:23104"]});
        let job: Job = serde_json::from_value(plain.clone()).unwrap();
        assert_eq!(serde_json::to_value(&job).unwrap(), plain);
    }

    #[test]
    fn a_volume_can_be_read_only_and_one_without_it_is_written_as_before() {
        let plain = serde_json::json!({"name": "data", "path": "/data"});
        let volume: VolumeMount = serde_json::from_value(plain.clone()).unwrap();
        assert!(!volume.read_only);
        assert_eq!(serde_json::to_value(&volume).unwrap(), plain);

        let raw = serde_json::json!({
            "type": "deploy", "service": "web", "commit": "abc",
            "volumes": [{"name": "assets", "path": "/assets", "read_only": true}, {"name": "data", "path": "/data"}],
        });
        let job: Job = serde_json::from_value(raw.clone()).unwrap();
        let Job::Deploy(spec) = &job else {
            panic!("not a deploy");
        };
        assert!(spec.volumes[0].read_only);
        assert!(!spec.volumes[1].read_only);
        assert_eq!(
            serde_json::to_value(&job).unwrap()["volumes"],
            raw["volumes"]
        );
    }

    #[test]
    fn scales_and_deploys_can_confirm_shared_storage_and_are_written_as_before_without_it() {
        let plain = serde_json::json!({"type": "scale", "service": "web", "replicas": 3});
        let job: Job = serde_json::from_value(plain.clone()).unwrap();
        assert!(matches!(
            job,
            Job::Scale {
                shared_storage: false,
                ..
            }
        ));
        assert_eq!(serde_json::to_value(&job).unwrap(), plain);
        let raw = serde_json::json!({"type": "scale", "service": "web", "replicas": 3, "shared_storage": true});
        let job: Job = serde_json::from_value(raw.clone()).unwrap();
        assert!(matches!(
            job,
            Job::Scale {
                shared_storage: true,
                ..
            }
        ));
        assert_eq!(serde_json::to_value(&job).unwrap(), raw);

        let plain =
            serde_json::json!({"type": "deploy", "service": "web", "commit": "abc", "replicas": 2});
        let job: Job = serde_json::from_value(plain).unwrap();
        let wire = serde_json::to_value(&job).unwrap();
        assert!(wire.get("shared_storage").is_none(), "{wire}");
        let raw = serde_json::json!({"type": "deploy", "service": "web", "commit": "abc", "replicas": 2, "shared_storage": true});
        let Job::Deploy(spec) = serde_json::from_value::<Job>(raw).unwrap() else {
            panic!("not a deploy");
        };
        assert!(spec.shared_storage);
    }

    #[test]
    fn scales_and_deploys_can_name_a_compose_service_and_are_written_as_before_without_it() {
        let plain = serde_json::json!({"type": "scale", "service": "www", "replicas": 3});
        let job: Job = serde_json::from_value(plain.clone()).unwrap();
        assert!(matches!(
            job,
            Job::Scale {
                compose_service: None,
                ..
            }
        ));
        assert_eq!(serde_json::to_value(&job).unwrap(), plain);
        let raw = serde_json::json!({"type": "scale", "service": "www", "replicas": 3, "compose_service": "web"});
        let job: Job = serde_json::from_value(raw.clone()).unwrap();
        let Job::Scale {
            compose_service, ..
        } = &job
        else {
            panic!("not a scale");
        };
        assert_eq!(compose_service.as_deref(), Some("web"));
        assert_eq!(serde_json::to_value(&job).unwrap(), raw);

        let plain = serde_json::json!({"type": "deploy", "service": "www", "commit": "abc", "compose_file": "compose.yaml"});
        let job: Job = serde_json::from_value(plain).unwrap();
        let wire = serde_json::to_value(&job).unwrap();
        assert!(wire.get("compose_service").is_none(), "{wire}");
        let raw = serde_json::json!({"type": "deploy", "service": "www", "commit": "abc", "compose_file": "compose.yaml", "replicas": 2, "compose_service": "web"});
        let Job::Deploy(spec) = serde_json::from_value::<Job>(raw).unwrap() else {
            panic!("not a deploy");
        };
        assert_eq!(spec.compose_service.as_deref(), Some("web"));
    }

    #[test]
    fn a_retire_job_can_roll_back_and_a_plain_one_is_written_as_before() {
        let plain = serde_json::json!({"type": "retire", "service": "web"});
        let job: Job = serde_json::from_value(plain.clone()).unwrap();
        assert_eq!(
            job,
            Job::Retire {
                service: "web".into(),
                rollback: false,
            }
        );
        assert_eq!(serde_json::to_value(&job).unwrap(), plain);

        let raw = serde_json::json!({"type": "retire", "service": "web", "rollback": true});
        let job: Job = serde_json::from_value(raw.clone()).unwrap();
        assert_eq!(
            job,
            Job::Retire {
                service: "web".into(),
                rollback: true,
            }
        );
        assert_eq!(serde_json::to_value(&job).unwrap(), raw);
    }

    #[test]
    fn a_deploy_can_carry_wrapped_secrets_and_their_tokens_never_print() {
        let raw = serde_json::json!({
            "type": "deploy", "service": "web", "commit": "abc",
            "secrets": {
                "address": "https://bao.example.com:8200",
                "namespace": "team-a",
                "wraps": [{"token": "hvs.wrap-one", "expires_at": 1796547900, "env": {"DB_PASSWORD": "password"}}],
            },
        });
        let Job::Deploy(spec) = serde_json::from_value::<Job>(raw).unwrap() else {
            panic!("not a deploy");
        };
        let secrets = spec.secrets.clone().expect("secrets");
        assert_eq!(secrets.address, "https://bao.example.com:8200");
        assert_eq!(secrets.namespace.as_deref(), Some("team-a"));
        assert_eq!(secrets.kv, 2, "version 2 unless the panel says otherwise");
        assert_eq!(secrets.wraps[0].token, WrapToken("hvs.wrap-one".into()));
        assert_eq!(secrets.wraps[0].expires_at, Some(1796547900));
        assert_eq!(secrets.wraps[0].env["DB_PASSWORD"], "password");
        assert_eq!(secrets.wraps[0].path, None, "no path from older panels");
        assert!(!format!("{spec:?}").contains("hvs.wrap-one"));

        // A wrap can name the path it was made for, and is sent back with it.
        let with_path: SecretWrap = serde_json::from_value(serde_json::json!({
            "token": "hvs.wrap-two",
            "path": "secret/data/apps/web",
            "env": {"API_KEY": "stripe_key"},
        }))
        .unwrap();
        assert_eq!(with_path.path.as_deref(), Some("secret/data/apps/web"));
        let sent = serde_json::to_value(&with_path).unwrap();
        assert_eq!(sent["path"], "secret/data/apps/web");
        assert!(serde_json::to_value(&secrets.wraps[0])
            .unwrap()
            .get("path")
            .is_none());

        // A deploy without any is sent, and read, as before.
        let plain: DeploySpec =
            serde_json::from_value(serde_json::json!({"service": "web", "commit": "abc"})).unwrap();
        assert!(plain.secrets.is_none());
        assert!(serde_json::to_value(&plain)
            .unwrap()
            .get("secrets")
            .is_none());
    }

    #[test]
    fn a_hello_says_whether_wrap_paths_are_checked() {
        let facts = serde_json::to_value(MachineFacts::default()).unwrap();
        let older: Hello = serde_json::from_value(serde_json::json!({
            "machine_id": "m", "daemon_version": "1.0.0", "daemon_commit": "abc",
            "channel": "stable", "supported_majors": [1], "facts": facts,
            "pinned_version": null, "deploy_secrets": true,
        }))
        .unwrap();
        assert_eq!(older.deploy_secrets, Some(true));
        assert_eq!(older.deploy_secrets_path, None);
        assert!(serde_json::to_value(&older)
            .unwrap()
            .get("deploy_secrets_path")
            .is_none());

        let newer = Hello {
            deploy_secrets_path: Some(true),
            ..older
        };
        assert_eq!(
            serde_json::to_value(&newer).unwrap()["deploy_secrets_path"],
            true
        );
    }

    #[test]
    fn repo_inspect_jobs_need_only_the_repository() {
        let raw =
            serde_json::json!({"type": "repo_inspect", "repo": "https://github.com/acme/web.git"});
        let job = serde_json::from_value::<Job>(raw.clone()).unwrap();
        assert_eq!(
            job,
            Job::RepoInspect {
                service: None,
                repo: "https://github.com/acme/web.git".into(),
                git_ref: None,
                base_dir: None,
                repo_token: None,
            }
        );
        assert_eq!(serde_json::to_value(&job).unwrap(), raw);

        let raw = serde_json::json!({
            "type": "repo_inspect",
            "service": "web",
            "repo": "git@gitlab.com:acme/web.git",
            "ref": "release/2",
            "base_dir": "apps/web",
            "repo_token": "glpat-x",
        });
        let job = serde_json::from_value::<Job>(raw.clone()).unwrap();
        let Job::RepoInspect {
            service,
            git_ref,
            base_dir,
            repo_token,
            ..
        } = &job
        else {
            panic!("not a repo_inspect");
        };
        assert_eq!(service.as_deref(), Some("web"));
        assert_eq!(git_ref.as_deref(), Some("release/2"));
        assert_eq!(base_dir.as_deref(), Some("apps/web"));
        assert_eq!(repo_token, &Some(RepoToken("glpat-x".into())));
        assert_eq!(serde_json::to_value(&job).unwrap(), raw);
    }

    #[test]
    fn build_settings_fetch_submodules_and_lfs_unless_told_not_to() {
        let raw = serde_json::json!({
            "type": "deploy", "service": "web", "commit": "abc",
            "build": {"method": "railpack", "start_command": "node server.js"},
        });
        let Job::Deploy(spec) = serde_json::from_value::<Job>(raw).unwrap() else {
            panic!("not a deploy");
        };
        let build = spec.build.unwrap();
        assert_eq!(build.method, BuildMethod::Railpack);
        assert!(build.submodules && build.lfs && !build.no_cache);
        assert_eq!(build.start_command.as_deref(), Some("node server.js"));
        assert_eq!(BuildSpec::default().method, BuildMethod::Dockerfile);
        assert!(BuildSpec::default().submodules && BuildSpec::default().lfs);

        let build: BuildSpec = serde_json::from_value(serde_json::json!({
            "method": "image", "image": "nginx:alpine", "submodules": false, "lfs": false,
        }))
        .unwrap();
        assert_eq!(build.method, BuildMethod::Image);
        assert!(!build.submodules && !build.lfs);
    }

    #[test]
    fn docker_install_is_a_job_with_no_fields() {
        let raw = serde_json::json!({"type": "docker_install"});
        let job = serde_json::from_value::<Job>(raw.clone()).unwrap();
        assert_eq!(job, Job::DockerInstall);
        assert_eq!(serde_json::to_value(&job).unwrap(), raw);
    }

    #[test]
    fn deploy_jobs_build_from_a_folder_only_when_given_one() {
        let raw = serde_json::json!({"type": "deploy", "service": "web", "commit": "abc"});
        let Job::Deploy(spec) = serde_json::from_value::<Job>(raw).unwrap() else {
            panic!("not a deploy");
        };
        assert_eq!(spec.base_dir, None);
        assert!(serde_json::to_value(&*spec)
            .unwrap()
            .get("base_dir")
            .is_none());

        let raw = serde_json::json!({
            "type": "deploy",
            "service": "web",
            "commit": "abc",
            "base_dir": "apps/web",
        });
        let Job::Deploy(spec) = serde_json::from_value::<Job>(raw).unwrap() else {
            panic!("not a deploy");
        };
        assert_eq!(spec.base_dir.as_deref(), Some("apps/web"));
    }

    #[test]
    fn deploy_jobs_carry_limits_and_registry_logins_only_when_given() {
        let raw = serde_json::json!({"type": "deploy", "service": "web", "commit": "abc"});
        let Job::Deploy(spec) = serde_json::from_value::<Job>(raw).unwrap() else {
            panic!("not a deploy");
        };
        assert_eq!(spec.limits, None);
        assert!(spec.registries.is_empty());
        let json = serde_json::to_value(&*spec).unwrap();
        assert!(json.get("limits").is_none() && json.get("registries").is_none());

        let raw = serde_json::json!({
            "type": "deploy",
            "service": "web",
            "commit": "abc",
            "limits": {"cpu_millis": 500, "memory_mb": 512},
            "registries": [{"host": "ghcr.io", "username": "acme", "password": "ghp_secret"}],
        });
        let Job::Deploy(spec) = serde_json::from_value::<Job>(raw).unwrap() else {
            panic!("not a deploy");
        };
        assert_eq!(
            spec.limits,
            Some(ResourceLimits {
                cpu_millis: Some(500),
                memory_mb: Some(512)
            })
        );
        assert_eq!(spec.registries[0].host, "ghcr.io");
        assert_eq!(spec.registries[0].password.0, "ghp_secret");
        let logged = format!("{spec:?}");
        assert!(logged.contains("ghcr.io") && !logged.contains("ghp_secret"));
        assert!(ResourceLimits::default().is_empty());
    }

    #[test]
    fn package_version_jobs_have_their_own_types() {
        let raw = serde_json::json!({
            "type": "package_install_versions",
            "packages": [{"name": "openssl", "version": "1:3.0.7-28.el9"}],
            "allow_downgrade": true,
        });
        assert_eq!(
            serde_json::from_value::<Job>(raw).unwrap(),
            Job::PackageInstallVersions {
                packages: vec![PackageVersion {
                    name: "openssl".into(),
                    version: "1:3.0.7-28.el9".into(),
                }],
                allow_downgrade: true,
            }
        );

        let raw = serde_json::json!({"type": "package_add", "packages": ["git", "unzip"]});
        assert_eq!(
            serde_json::from_value::<Job>(raw).unwrap(),
            Job::PackageAdd {
                packages: vec!["git".into(), "unzip".into()],
            }
        );

        let raw = serde_json::json!({"type": "restart_stale", "units": ["nginx.service"]});
        assert_eq!(
            serde_json::from_value::<Job>(raw).unwrap(),
            Job::RestartStale {
                units: vec!["nginx.service".into()],
                systemd: false,
            }
        );

        let raw = serde_json::json!({"type": "package_hold", "packages": ["nginx"], "hold": true});
        assert_eq!(
            serde_json::from_value::<Job>(raw).unwrap(),
            Job::PackageHold {
                packages: vec!["nginx".into()],
                hold: true,
            }
        );
    }

    #[test]
    fn backup_jobs_keep_a_number_only_when_the_panel_sends_one() {
        let destination = serde_json::json!({
            "type": "sftp", "host": "backup.example", "user": "u", "private_key": "k", "host_key": null,
        });
        let raw = serde_json::json!({
            "type": "backup_to", "service": "db", "reason": "scheduled", "prefix": "",
            "destination": destination.clone(),
        });
        let Job::BackupTo { keep, .. } = serde_json::from_value::<Job>(raw).unwrap() else {
            panic!("not a backup_to job");
        };
        assert_eq!(keep, None, "older panels send no keep");

        let raw = serde_json::json!({
            "type": "backup_to", "service": "db", "reason": "scheduled", "prefix": "",
            "destination": destination, "keep": 3,
        });
        let Job::BackupTo { keep, .. } = serde_json::from_value::<Job>(raw).unwrap() else {
            panic!("not a backup_to job");
        };
        assert_eq!(keep, Some(3));

        let raw = serde_json::json!({"type": "restore", "service": "db", "snapshot": "1-manual"});
        assert_eq!(
            serde_json::from_value::<Job>(raw).unwrap(),
            Job::Restore {
                service: "db".into(),
                snapshot: "1-manual".into(),
                keep: None,
                received: None,
            }
        );
        let raw = serde_json::json!({"type": "restore", "service": "db", "snapshot": "1-manual", "keep": 14});
        assert_eq!(
            serde_json::from_value::<Job>(raw).unwrap(),
            Job::Restore {
                service: "db".into(),
                snapshot: "1-manual".into(),
                keep: Some(14),
                received: None,
            }
        );

        let restore = serde_json::json!([{"service": "x:db", "snapshot": "1-pre-deploy"}]);
        let raw = serde_json::json!({"type": "rollback", "service": "web", "release": "r1", "restore": restore.clone()});
        let Job::Rollback { keep, .. } = serde_json::from_value::<Job>(raw).unwrap() else {
            panic!("not a rollback job");
        };
        assert_eq!(keep, None, "older panels send no keep on a rollback");
        let raw = serde_json::json!({"type": "rollback", "service": "web", "release": "r1", "restore": restore, "keep": 30});
        let Job::Rollback { keep, .. } = serde_json::from_value::<Job>(raw).unwrap() else {
            panic!("not a rollback job");
        };
        assert_eq!(keep, Some(30));
    }

    #[test]
    fn machine_clone_jobs_read_the_panel_s_json() {
        let raw = serde_json::json!({"type": "clone_receiver", "public_key": "ssh-ed25519 AAAA"});
        assert_eq!(
            serde_json::from_value::<Job>(raw).unwrap(),
            Job::CloneReceiver {
                public_key: "ssh-ed25519 AAAA".into()
            }
        );
        let raw = serde_json::json!({
            "type": "clone_send", "host": "104.204.64.198", "port": 22,
            "user": "serveros-backups", "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----",
            "host_key": "ssh-ed25519 AAAA", "final": true,
        });
        let job = serde_json::from_value::<Job>(raw).unwrap();
        assert_eq!(
            job,
            Job::CloneSend {
                host: "104.204.64.198".into(),
                port: 22,
                user: Some("serveros-backups".into()),
                private_key: "-----BEGIN OPENSSH PRIVATE KEY-----".into(),
                host_key: "ssh-ed25519 AAAA".into(),
                final_round: true,
            }
        );
        // Written back the way the panel writes it.
        assert_eq!(serde_json::to_value(&job).unwrap()["final"], true);
        let raw = serde_json::json!({"type": "clone_send", "host": "h", "private_key": "k", "host_key": "ssh-ed25519 AAAA"});
        let Job::CloneSend {
            port, final_round, ..
        } = serde_json::from_value::<Job>(raw).unwrap()
        else {
            panic!("not a clone_send job");
        };
        assert_eq!((port, final_round), (22, false));
        for (raw, job) in [
            (
                serde_json::json!({"type": "clone_apply", "reboot": true}),
                Job::CloneApply { reboot: true },
            ),
            (
                serde_json::json!({"type": "clone_stop", "disable": false}),
                Job::CloneStop { disable: false },
            ),
            (
                serde_json::json!({"type": "clone_start", "units": ["docker.service"]}),
                Job::CloneStart {
                    units: vec!["docker.service".into()],
                },
            ),
            (
                serde_json::json!({"type": "clone_cleanup", "public_key": "ssh-ed25519 AAAA"}),
                Job::CloneCleanup {
                    public_key: "ssh-ed25519 AAAA".into(),
                },
            ),
        ] {
            assert_eq!(serde_json::from_value::<Job>(raw).unwrap(), job);
        }
    }

    #[test]
    fn docker_jobs_read_the_panel_s_json() {
        let raw = serde_json::json!({"type": "docker_resources"});
        assert_eq!(
            serde_json::from_value::<Job>(raw).unwrap(),
            Job::DockerResources
        );

        let raw = serde_json::json!({"type": "docker_prune", "images": ["sha256:ab"], "build_cache": true});
        assert_eq!(
            serde_json::from_value::<Job>(raw).unwrap(),
            Job::DockerPrune {
                images: vec!["sha256:ab".into()],
                volumes: vec![],
                build_cache: true,
            }
        );

        let raw = serde_json::json!({"type": "image_update", "service": "docker:abc123"});
        assert_eq!(
            serde_json::from_value::<Job>(raw).unwrap(),
            Job::ImageUpdate {
                service: "docker:abc123".into(),
                registries: vec![],
            }
        );

        let raw = serde_json::json!({"type": "image_packages", "image": "sha256:ab"});
        assert_eq!(
            serde_json::from_value::<Job>(raw).unwrap(),
            Job::ImagePackages {
                image: "sha256:ab".into()
            }
        );
    }

    #[test]
    fn network_jobs_read_the_panel_s_json() {
        let raw = serde_json::json!({
            "type": "network",
            "network": "p7k2q9",
            "action": "up",
            "address": "10.88.3.2/24",
            "listen_port": 51831,
            "peers": [
                {"public_key": "aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd28=", "address": "10.88.3.3/32", "endpoint": "203.0.113.5:51831"},
                {"public_key": "d29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGU=", "address": "10.88.3.4/32"}
            ],
            "expose": [{"port": 5432, "target": "127.0.0.1:5432"}]
        });
        let job: Job = serde_json::from_value(raw.clone()).unwrap();
        let Job::Network(spec) = &job else {
            panic!("not a network job: {job:?}");
        };
        assert_eq!(spec.action, NetworkAction::Up);
        assert_eq!(spec.address.as_deref(), Some("10.88.3.2/24"));
        assert_eq!(spec.listen_port, Some(51831));
        assert_eq!(spec.peers[1].endpoint, None);
        assert_eq!(spec.expose[0].target, "127.0.0.1:5432");

        let mut back = serde_json::to_value(&job).unwrap();
        back["peers"][1].as_object_mut().unwrap().remove("endpoint");
        assert_eq!(back, raw);

        let down: Job = serde_json::from_value(
            serde_json::json!({"type": "network", "network": "p7k2q9", "action": "down"}),
        )
        .unwrap();
        assert_eq!(
            down,
            Job::Network(Box::new(NetworkSpec {
                network: "p7k2q9".into(),
                action: NetworkAction::Down,
                address: None,
                listen_port: None,
                peers: vec![],
                expose: vec![],
            }))
        );
    }

    #[test]
    fn there_is_no_shell_job() {
        let raw = serde_json::json!({"type": "shell", "command": "rm -rf /"});

        assert!(serde_json::from_value::<Job>(raw).is_err());
    }

    #[test]
    fn missing_optional_fields_default() {
        let hello: HelloAck = serde_json::from_str(r#"{"major": 1}"#).unwrap();

        assert_eq!(hello.mode, PanelMode::Managed);
        assert_eq!(hello.last_seen_seq, None);

        let facts: MachineFacts = serde_json::from_str(r#"{"hostname":"box","os":"linux","os_version":"","kernel":"","arch":"x86_64","libc":"","cpu_model":"","cpu_cores":1,"memory_bytes":0,"disks":[],"interfaces":[],"timezone":"UTC","boot_ts":0}"#).unwrap();
        assert_eq!(facts.hosting, HostingFacts::default());
    }

    #[test]
    fn reconfigure_reads_what_older_panels_send() {
        let raw = r#"{"type":"reconfigure","updates_channel":null,"pinned_version":null,"mode":"managed","log_ip_masking":"hash"}"#;
        let Control::Reconfigure { mode, settings } = serde_json::from_str(raw).unwrap() else {
            panic!("not a reconfigure");
        };

        assert_eq!(mode, Some(PanelMode::Managed));
        assert_eq!(settings.updates_channel, None);
        assert_eq!(settings.log_ip_masking.as_deref(), Some("hash"));
        assert_eq!(settings.discovery, None);
    }

    #[test]
    fn reconfigure_tells_a_cleared_pin_from_a_missing_one() {
        let cleared: Control =
            serde_json::from_str(r#"{"type":"reconfigure","pinned_version":null}"#).unwrap();
        let missing: Control = serde_json::from_str(r#"{"type":"reconfigure"}"#).unwrap();
        let set: Control =
            serde_json::from_str(r#"{"type":"reconfigure","pinned_version":"0.1.2","discovery":false,"logs":false,"updates_automatic":false}"#)
                .unwrap();

        let pin = |c: Control| match c {
            Control::Reconfigure { settings, .. } => settings,
            _ => panic!("not a reconfigure"),
        };
        assert_eq!(pin(cleared).pinned_version, Some(None));
        assert_eq!(pin(missing).pinned_version, None);
        let set = pin(set);
        assert_eq!(set.pinned_version, Some(Some("0.1.2".into())));
        assert_eq!(
            (set.discovery, set.logs, set.updates_automatic),
            (Some(false), Some(false), Some(false))
        );
    }

    #[test]
    fn hello_always_says_whether_it_is_pinned() {
        let raw = r#"{"machine_id":"m","daemon_version":"v","daemon_commit":"c","channel":"stable","supported_majors":[1],"facts":{"hostname":"h","os":"linux","os_version":"","kernel":"","arch":"x86_64","libc":"","cpu_model":"","cpu_cores":1,"memory_bytes":0,"disks":[],"interfaces":[],"timezone":"UTC","boot_ts":0}}"#;
        let mut hello: Hello = serde_json::from_str(raw).unwrap();
        // An older daemon leaves it out.
        assert_eq!(hello.pinned_version, None);

        hello.pinned_version = Some(None);
        let json = serde_json::to_value(&hello).unwrap();
        assert!(json.get("pinned_version").unwrap().is_null());

        hello.pinned_version = Some(Some("v0.1.1-pre.24".into()));
        let back: Hello = serde_json::from_value(serde_json::to_value(&hello).unwrap()).unwrap();
        assert_eq!(back.pinned_version, Some(Some("v0.1.1-pre.24".into())));
    }

    #[test]
    fn reconfigure_round_trips() {
        let control = Control::Reconfigure {
            mode: None,
            settings: MachineSettings {
                logs: Some(false),
                error_reports: Some(false),
                pinned_version: Some(None),
                ..Default::default()
            },
        };
        let json = serde_json::to_string(&control).unwrap();

        assert_eq!(serde_json::from_str::<Control>(&json).unwrap(), control);
        assert!(json.contains(r#""error_reports":false"#), "{json}");

        // Left out when not set, so older daemons see nothing new.
        let quiet = serde_json::to_string(&MachineSettings::default()).unwrap();
        assert!(!quiet.contains("error_reports"), "{quiet}");
    }

    #[test]
    fn agent_run_reads_as_the_panel_sends_it() {
        let job: Job = serde_json::from_value(serde_json::json!({
            "type": "agent_run",
            "run": "wf-12",
            "service": "docker:abc123",
            "tools": ["/opt/agent"],
            "command": "exec sh -c \"$SERVEROS_AGENT_SCRIPT\"",
            "env": {"SERVEROS_AGENT_KIND": "claude"},
            "service_env": ["PATH", "ANTHROPIC_API_KEY"],
            "checkout": {"repo": "https://github.com/acme/shop.git", "branch": "main", "token": "ghs_x"},
            "timeout_secs": 1200,
            "cpus": 2,
            "memory_mb": 4096,
            "allow_hosts": ["api.anthropic.com", "*.npmjs.org"],
        }))
        .unwrap();
        let Job::AgentRun {
            run,
            checkout: Some(checkout),
            allow_hosts,
            ..
        } = &job
        else {
            panic!("{job:?}");
        };
        assert_eq!(run, "wf-12");
        assert_eq!(checkout.token, Some(RepoToken("ghs_x".into())));
        assert_eq!(allow_hosts.len(), 2);
        assert!(!format!("{job:?}").contains("ghs_x"));
        let back: Job = serde_json::from_value(serde_json::to_value(&job).unwrap()).unwrap();
        assert_eq!(back, job);

        // The least a panel can send.
        let least: Job = serde_json::from_value(serde_json::json!({
            "type": "agent_run", "run": "r", "service": "docker:a", "command": "true",
        }))
        .unwrap();
        assert!(
            matches!(least, Job::AgentRun { checkout: None, ref allow_hosts, .. } if allow_hosts.is_empty())
        );
    }

    #[test]
    fn serverless_build_reads_as_the_panel_sends_it() {
        let job: Job = serde_json::from_value(serde_json::json!({
            "type": "serverless_build",
            "run": "app-12-build-7",
            "image": "node:22-bookworm",
            "command": "npm ci && npm run build",
            "env": {"CLOUDFLARE_API_TOKEN": "cf-secret-token", "NODE_ENV": "production"},
            "checkout": {"repo": "https://github.com/acme/shop.git", "branch": "main", "token": "ghs_x"},
            "commit": "0123456789abcdef0123456789abcdef01234567",
            "base_dir": "apps/web",
            "timeout_secs": 1800,
            "cpus": 4,
            "memory_mb": 8192,
            "cache": "app-12",
        }))
        .unwrap();
        let Job::ServerlessBuild(spec) = &job else {
            panic!("{job:?}");
        };
        assert_eq!(spec.run, "app-12-build-7");
        assert_eq!(spec.image, "node:22-bookworm");
        assert_eq!(spec.checkout.token, Some(RepoToken("ghs_x".into())));
        assert_eq!(spec.base_dir.as_deref(), Some("apps/web"));
        assert_eq!(spec.cache.as_deref(), Some("app-12"));
        assert_eq!(spec.memory_mb, Some(8192));
        // Neither the token nor a setting's value is in its Debug.
        let debug = format!("{job:?}");
        assert!(!debug.contains("ghs_x"), "{debug}");
        assert!(!debug.contains("cf-secret-token"), "{debug}");
        assert!(debug.contains("CLOUDFLARE_API_TOKEN"), "{debug}");
        let json = serde_json::to_value(&job).unwrap();
        assert_eq!(json["type"], "serverless_build");
        assert_eq!(serde_json::from_value::<Job>(json).unwrap(), job);

        // The least a panel can send, and nothing it didn't is sent back.
        let least: Job = serde_json::from_value(serde_json::json!({
            "type": "serverless_build",
            "run": "r",
            "image": "node:22",
            "command": "true",
            "checkout": {"repo": "https://github.com/acme/site.git", "branch": "main"},
        }))
        .unwrap();
        let Job::ServerlessBuild(spec) = &least else {
            panic!("{least:?}");
        };
        assert!(spec.env.is_empty() && spec.checkout.token.is_none());
        assert!(spec.commit.is_none() && spec.base_dir.is_none() && spec.cache.is_none());
        assert!(spec.timeout_secs.is_none() && spec.cpus.is_none() && spec.memory_mb.is_none());
        let json = serde_json::to_value(&least).unwrap();
        assert_eq!(json.as_object().unwrap().len(), 5, "{json}");

        // Fields a newer panel adds are left alone, as for every job.
        let newer: Job = serde_json::from_value(serde_json::json!({
            "type": "serverless_build", "run": "r", "image": "node:22", "command": "true",
            "checkout": {"repo": "https://github.com/acme/site.git", "branch": "main"},
            "something_new": true,
        }))
        .unwrap();
        assert_eq!(newer, least);

        // There's nothing to build without a repository, an image or a script.
        for missing in ["checkout", "image", "command", "run"] {
            let mut json = serde_json::json!({
                "type": "serverless_build", "run": "r", "image": "node:22", "command": "true",
                "checkout": {"repo": "https://github.com/acme/site.git", "branch": "main"},
            });
            json.as_object_mut().unwrap().remove(missing);
            assert!(serde_json::from_value::<Job>(json).is_err(), "{missing}");
        }
    }

    #[test]
    fn service_exec_settings_round_trip_and_are_optional() {
        // An older panel sends no settings.
        let old: Job = serde_json::from_value(serde_json::json!({
            "type": "service_exec",
            "service": "docker:abc123",
            "command": "psql -c 'select 1'",
        }))
        .unwrap();
        assert_eq!(
            old,
            Job::ServiceExec {
                service: "docker:abc123".into(),
                command: "psql -c 'select 1'".into(),
                timeout_secs: None,
                env: BTreeMap::new(),
            }
        );
        // And none are sent back out, so an older daemon reads it too.
        let json = serde_json::to_value(&old).unwrap();
        assert!(json.get("env").is_none(), "{json}");

        let job = Job::ServiceExec {
            service: "docker:abc123".into(),
            command: "pg_dump".into(),
            timeout_secs: Some(3600),
            env: BTreeMap::from([
                ("SOURCE_HOST".to_string(), "10.64.1.3".to_string()),
                ("SOURCE_PASSWORD".to_string(), "p@ss \"w0rd\"".to_string()),
            ]),
        };
        let json = serde_json::to_value(&job).unwrap();
        assert_eq!(json["type"], "service_exec");
        assert_eq!(json["env"]["SOURCE_HOST"], "10.64.1.3");
        assert_eq!(serde_json::from_value::<Job>(json).unwrap(), job);

        // The panel sends an empty object as {} when there are none.
        let empty: Job = serde_json::from_value(serde_json::json!({
            "type": "service_exec", "service": "x", "command": "true", "env": {},
        }))
        .unwrap();
        assert!(matches!(empty, Job::ServiceExec { env, .. } if env.is_empty()));
    }

    #[test]
    fn terminal_states_are_terminal() {
        assert!(JobState::Failed.is_terminal());
        assert!(!JobState::Running.is_terminal());
    }
}
