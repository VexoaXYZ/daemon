use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operation {
    Machine(MachineOp),
    Service(ServiceOp),
    Deploy(DeployOp),
    Data(DataOp),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MachineOp {
    ReadFacts,
    ReadMetrics,
    ListUnits,
    ListContainers,
    QueryPackageUpdates,
    ApplyPackageUpdates {
        security_only: bool,
    },
    HoldPackages {
        hold: bool,
        packages: Vec<String>,
    },
    AddPackages {
        packages: Vec<String>,
    },
    RestartStaleServices {
        units: Vec<String>,
    },
    Reboot,
    ReadFirewall,
    WriteFirewall {
        rule: String,
    },
    ManageSshKeys {
        user: String,
    },
    WriteNetwork {
        network: String,
    },
    WriteTunnel,
    ReadJournal {
        unit: Option<String>,
    },
    ReadNamedLog {
        path: PathBuf,
    },
    /// Pull a container's image again and recreate it on a newer one.
    UpdateImage {
        container: String,
    },
    /// Remove images, volumes and build cache no container uses.
    PruneDocker,
    /// Install Docker Engine and its Compose and Buildx plugins from
    /// Docker's own package repository.
    InstallDocker,
    /// Let one key write a copy of another machine into this one's
    /// staging folder, or take that away again (`open: false`).
    CloneReceive {
        open: bool,
    },
    /// Copy this machine's whole root to another one; `stop_writers` for
    /// the final copy, which stops the services that write first.
    CloneSend {
        host: String,
        stop_writers: bool,
    },
    /// Put a copy of another machine in place over this one's root.
    CloneApply,
    /// Stop (and maybe disable) or start the services that write.
    CloneUnits {
        units: Vec<String>,
        start: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceOp {
    Start { service: String },
    Stop { service: String },
    Restart { service: String },
    Reload { service: String },
    ReadLogs { service: String },
    Inspect { service: String },
    ReadUsage { service: String },
    ReadConfig { service: String, path: PathBuf },
    Create { service: String },
    Update { service: String },
    Remove { service: String },
    Repair { service: String },
    Adopt { service: String },
    Unadopt { service: String },
    Exec { service: String },
    AgentRun { service: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeployOp {
    FetchSource {
        service: String,
        workspace: PathBuf,
    },
    /// Read a repository's files into a throwaway folder, to tell what
    /// kind of app it is. Nothing is built or kept.
    InspectSource {
        service: String,
        workspace: PathBuf,
    },
    Build {
        service: String,
        workspace: PathBuf,
    },
    SwapContainers {
        service: String,
    },
    WriteProxyConfig {
        service: String,
    },
    ObtainCertificate {
        domains: Vec<String>,
    },
    WriteEnvFile {
        service: String,
        path: PathBuf,
    },
    Rollback {
        service: String,
    },
    /// Starting or stopping copies of an app's live release.
    Scale {
        service: String,
    },
    Release {
        service: String,
        path: PathBuf,
    },
    /// Fetch a deploy's secret settings from the OpenBao the panel named,
    /// by unwrapping the single-use tokens it sent. `settings` are their
    /// names, never a value.
    ReadSecrets {
        service: String,
        host: String,
        settings: Vec<String>,
    },
    /// Running the panel's build script for an app that runs somewhere
    /// else, in a throwaway container from `image`, in `workspace`.
    ServerlessBuild {
        run: String,
        image: String,
        workspace: PathBuf,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataOp {
    Snapshot { service: String },
    Restore { service: String, snapshot: String },
    UploadSnapshot { service: String },
    Browse { path: PathBuf },
    ReadFile { path: PathBuf },
    WriteFile { path: PathBuf },
    DeleteFile { path: PathBuf },
    Chmod { path: PathBuf },
    Chown { path: PathBuf },
    OpenTerminal { user: String },
}

impl Operation {
    pub fn verb(&self) -> &'static str {
        match self {
            Operation::Machine(m) => match m {
                MachineOp::ReadFacts => "machine.facts",
                MachineOp::ReadMetrics => "machine.metrics",
                MachineOp::ListUnits => "machine.units",
                MachineOp::ListContainers => "machine.containers",
                MachineOp::QueryPackageUpdates => "packages.query",
                MachineOp::ApplyPackageUpdates { .. } => "packages.apply",
                MachineOp::HoldPackages { .. } => "packages.hold",
                // Installing what isn't there yet, from the machine's own repositories.
                MachineOp::AddPackages { .. } => "packages.add",
                // Restarting what still runs files an update replaced.
                MachineOp::RestartStaleServices { .. } => "packages.restart",
                MachineOp::Reboot => "machine.reboot",
                MachineOp::ReadFirewall => "firewall.read",
                MachineOp::WriteFirewall { .. } => "firewall.write",
                MachineOp::ManageSshKeys { .. } => "ssh.keys",
                MachineOp::WriteNetwork { .. } => "network.write",
                MachineOp::WriteTunnel => "tunnel.write",
                MachineOp::ReadJournal { .. } => "journal.read",
                MachineOp::ReadNamedLog { .. } => "log.read",
                MachineOp::UpdateImage { .. } => "container.update_image",
                MachineOp::PruneDocker => "docker.prune",
                MachineOp::InstallDocker => "docker.install",
                MachineOp::CloneReceive { open: true } => "clone.receive",
                MachineOp::CloneReceive { open: false } => "clone.cleanup",
                MachineOp::CloneSend { .. } => "clone.send",
                MachineOp::CloneApply => "clone.apply",
                MachineOp::CloneUnits { start: false, .. } => "clone.stop",
                MachineOp::CloneUnits { start: true, .. } => "clone.start",
            },
            Operation::Service(s) => match s {
                ServiceOp::Start { .. } => "service.start",
                ServiceOp::Stop { .. } => "service.stop",
                ServiceOp::Restart { .. } => "service.restart",
                ServiceOp::Reload { .. } => "service.reload",
                ServiceOp::ReadLogs { .. } => "service.logs",
                ServiceOp::Inspect { .. } => "service.inspect",
                ServiceOp::ReadUsage { .. } => "service.usage",
                ServiceOp::ReadConfig { .. } => "service.config",
                ServiceOp::Create { .. } => "service.create",
                ServiceOp::Update { .. } => "service.update",
                ServiceOp::Remove { .. } => "service.remove",
                ServiceOp::Repair { .. } => "service.repair",
                ServiceOp::Adopt { .. } => "service.adopt",
                ServiceOp::Unadopt { .. } => "service.unadopt",
                ServiceOp::Exec { .. } => "service.exec",
                ServiceOp::AgentRun { .. } => "service.agent_run",
            },
            Operation::Deploy(d) => match d {
                DeployOp::FetchSource { .. } => "deploy.fetch",
                DeployOp::InspectSource { .. } => "deploy.inspect",
                DeployOp::Build { .. } => "deploy.build",
                DeployOp::SwapContainers { .. } => "deploy.swap",
                DeployOp::WriteProxyConfig { .. } => "deploy.proxy",
                DeployOp::ObtainCertificate { .. } => "deploy.tls",
                DeployOp::WriteEnvFile { .. } => "deploy.env",
                DeployOp::Rollback { .. } => "deploy.rollback",
                DeployOp::Scale { .. } => "deploy.scale",
                DeployOp::Release { .. } => "deploy.release",
                DeployOp::ReadSecrets { .. } => "deploy.secrets",
                DeployOp::ServerlessBuild { .. } => "deploy.serverless_build",
            },
            Operation::Data(d) => match d {
                DataOp::Snapshot { .. } => "backup.create",
                DataOp::Restore { .. } => "backup.restore",
                DataOp::UploadSnapshot { .. } => "backup.upload",
                DataOp::Browse { .. } => "file.browse",
                DataOp::ReadFile { .. } => "file.read",
                DataOp::WriteFile { .. } => "file.write",
                DataOp::DeleteFile { .. } => "file.delete",
                DataOp::Chmod { .. } => "file.chmod",
                DataOp::Chown { .. } => "file.chown",
                DataOp::OpenTerminal { .. } => "terminal.open",
            },
        }
    }

    pub fn target(&self) -> String {
        match self {
            Operation::Machine(m) => match m {
                MachineOp::ApplyPackageUpdates {
                    security_only: true,
                } => "security updates".into(),
                MachineOp::ApplyPackageUpdates {
                    security_only: false,
                } => "all updates".into(),
                MachineOp::HoldPackages { hold, packages } => format!(
                    "{} {}",
                    if *hold { "hold" } else { "unhold" },
                    packages.join(",")
                ),
                MachineOp::AddPackages { packages } => packages.join(","),
                MachineOp::RestartStaleServices { units } => units.join(","),
                MachineOp::WriteFirewall { rule } => rule.clone(),
                MachineOp::ManageSshKeys { user } => user.clone(),
                MachineOp::WriteNetwork { network } => network.clone(),
                MachineOp::WriteTunnel => "cloudflare".into(),
                MachineOp::ReadJournal { unit } => unit.clone().unwrap_or_else(|| "system".into()),
                MachineOp::ReadNamedLog { path } => path.display().to_string(),
                MachineOp::UpdateImage { container } => container.clone(),
                MachineOp::PruneDocker | MachineOp::InstallDocker => "docker".into(),
                MachineOp::CloneSend { host, stop_writers } => {
                    format!("{host}{}", if *stop_writers { " (final)" } else { "" })
                }
                MachineOp::CloneUnits { units, .. } if !units.is_empty() => units.join(","),
                _ => "machine".into(),
            },
            Operation::Service(s) => match s {
                ServiceOp::Start { service }
                | ServiceOp::Stop { service }
                | ServiceOp::Restart { service }
                | ServiceOp::Reload { service }
                | ServiceOp::ReadLogs { service }
                | ServiceOp::Inspect { service }
                | ServiceOp::ReadUsage { service }
                | ServiceOp::Create { service }
                | ServiceOp::Update { service }
                | ServiceOp::Remove { service }
                | ServiceOp::Repair { service }
                | ServiceOp::Adopt { service }
                | ServiceOp::Unadopt { service }
                | ServiceOp::Exec { service }
                | ServiceOp::AgentRun { service } => service.clone(),
                ServiceOp::ReadConfig { service, path } => format!("{service} {}", path.display()),
            },
            Operation::Deploy(d) => match d {
                DeployOp::FetchSource { service, .. }
                | DeployOp::InspectSource { service, .. }
                | DeployOp::Build { service, .. }
                | DeployOp::SwapContainers { service }
                | DeployOp::WriteProxyConfig { service }
                | DeployOp::Rollback { service }
                | DeployOp::Scale { service } => service.clone(),
                DeployOp::WriteEnvFile { service, path } | DeployOp::Release { service, path } => {
                    format!("{service} {}", path.display())
                }
                DeployOp::ObtainCertificate { domains } => domains.join(","),
                DeployOp::ReadSecrets {
                    service,
                    host,
                    settings,
                } => format!("{service} {} from {host}", settings.join(",")),
                DeployOp::ServerlessBuild { run, image, .. } => format!("{run} {image}"),
            },
            Operation::Data(d) => match d {
                DataOp::Snapshot { service } | DataOp::UploadSnapshot { service } => {
                    service.clone()
                }
                DataOp::Restore { service, snapshot } => format!("{service} {snapshot}"),
                DataOp::Browse { path }
                | DataOp::ReadFile { path }
                | DataOp::WriteFile { path }
                | DataOp::DeleteFile { path }
                | DataOp::Chmod { path }
                | DataOp::Chown { path } => path.display().to_string(),
                DataOp::OpenTerminal { user } => user.clone(),
            },
        }
    }

    pub fn mutates(&self) -> bool {
        match self {
            Operation::Machine(m) => matches!(
                m,
                MachineOp::ApplyPackageUpdates { .. }
                    | MachineOp::HoldPackages { .. }
                    | MachineOp::AddPackages { .. }
                    | MachineOp::RestartStaleServices { .. }
                    | MachineOp::Reboot
                    | MachineOp::WriteFirewall { .. }
                    | MachineOp::ManageSshKeys { .. }
                    | MachineOp::WriteNetwork { .. }
                    | MachineOp::WriteTunnel
                    | MachineOp::UpdateImage { .. }
                    | MachineOp::PruneDocker
                    | MachineOp::InstallDocker
                    | MachineOp::CloneReceive { .. }
                    | MachineOp::CloneSend { .. }
                    | MachineOp::CloneApply
                    | MachineOp::CloneUnits { .. }
            ),
            Operation::Service(s) => !matches!(
                s,
                ServiceOp::ReadLogs { .. }
                    | ServiceOp::Inspect { .. }
                    | ServiceOp::ReadUsage { .. }
                    | ServiceOp::ReadConfig { .. }
            ),
            Operation::Deploy(d) => !matches!(d, DeployOp::InspectSource { .. }),
            Operation::Data(d) => !matches!(d, DataOp::Browse { .. } | DataOp::ReadFile { .. }),
        }
    }

    pub fn requires_confirmation(&self) -> bool {
        matches!(
            self,
            Operation::Machine(MachineOp::ApplyPackageUpdates { .. })
                | Operation::Machine(MachineOp::HoldPackages { .. })
                | Operation::Machine(MachineOp::AddPackages { .. })
                | Operation::Machine(MachineOp::RestartStaleServices { .. })
                | Operation::Machine(MachineOp::Reboot)
                | Operation::Machine(MachineOp::UpdateImage { .. })
                | Operation::Machine(MachineOp::PruneDocker)
                | Operation::Machine(MachineOp::InstallDocker)
                | Operation::Machine(MachineOp::CloneReceive { .. })
                | Operation::Machine(MachineOp::CloneSend { .. })
                | Operation::Machine(MachineOp::CloneApply)
                | Operation::Machine(MachineOp::CloneUnits { .. })
                | Operation::Data(DataOp::Restore { .. })
                | Operation::Service(ServiceOp::Remove { .. })
                | Operation::Service(ServiceOp::Repair { .. })
                | Operation::Service(ServiceOp::Exec { .. })
                | Operation::Service(ServiceOp::AgentRun { .. })
                | Operation::Data(DataOp::DeleteFile { .. })
        )
    }

    pub fn path(&self) -> Option<&std::path::Path> {
        match self {
            Operation::Machine(MachineOp::ReadNamedLog { path }) => Some(path),
            Operation::Service(ServiceOp::ReadConfig { path, .. }) => Some(path),
            Operation::Deploy(DeployOp::FetchSource { workspace, .. }) => Some(workspace),
            Operation::Deploy(DeployOp::InspectSource { workspace, .. }) => Some(workspace),
            Operation::Deploy(DeployOp::Build { workspace, .. }) => Some(workspace),
            Operation::Deploy(DeployOp::WriteEnvFile { path, .. }) => Some(path),
            Operation::Deploy(DeployOp::Release { path, .. }) => Some(path),
            Operation::Deploy(DeployOp::ServerlessBuild { workspace, .. }) => Some(workspace),
            Operation::Data(DataOp::Browse { path })
            | Operation::Data(DataOp::ReadFile { path })
            | Operation::Data(DataOp::WriteFile { path })
            | Operation::Data(DataOp::DeleteFile { path })
            | Operation::Data(DataOp::Chmod { path })
            | Operation::Data(DataOp::Chown { path }) => Some(path),
            _ => None,
        }
    }
}
