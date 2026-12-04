use std::sync::Arc;
use std::time::Duration;

use daemon_protocol::driver::Outbound;
use daemon_protocol::{
    Event, EventKind, JobUpdate, Severity, StreamFrame, StreamKind, TelemetryBatch,
};
use daemon_selfupdate::install;
use daemon_telemetry::{Collector, SignalState, Signals};
use tokio::sync::mpsc;
use tracing::{error, info, warn};

use super::app::App;
use super::EXIT_RESTART;

pub fn spawn_all(app: Arc<App>) {
    tokio::spawn(super::scaling::run(Arc::clone(&app)));
    tokio::spawn(telemetry(Arc::clone(&app)));
    tokio::spawn(discovery(Arc::clone(&app)));
    tokio::spawn(super::service_stats::run(Arc::clone(&app)));
    tokio::spawn(super::log_shipper::run(Arc::clone(&app)));
    tokio::spawn(super::traffic::run(Arc::clone(&app)));
    tokio::spawn({
        let app = Arc::clone(&app);
        async move {
            let count = super::service_ops::register_earlier_deploys(&app).await;
            if count > 0 {
                info!(count, "registered containers from earlier deploys");
            }
        }
    });
    tokio::spawn(security_watch(Arc::clone(&app)));
    tokio::spawn(self_health(Arc::clone(&app)));
    tokio::spawn(updates(Arc::clone(&app)));
    tokio::spawn(update_checks(Arc::clone(&app)));
    tokio::spawn(certificates(Arc::clone(&app)));
    tokio::spawn(housekeeping(app));
}

pub fn forward_job_updates(app: Arc<App>, mut updates: mpsc::Receiver<JobUpdate>) {
    tokio::spawn(async move {
        while let Some(update) = updates.recv().await {
            app.send(Outbound::JobUpdate(update)).await;
        }
    });
}

pub fn forward_streams(app: Arc<App>) {
    let Some(mut frames) = app.take_stream_receiver() else {
        return;
    };

    tokio::spawn(async move {
        while let Some(frame) = frames.recv().await {
            if frame.eof {
                close_stream(&app, &frame).await;
            }
            app.send(Outbound::Stream(frame)).await;
        }
    });
}

async fn close_stream(app: &App, frame: &StreamFrame) {
    match frame.kind {
        StreamKind::PtyOutput => {
            if let Some(session) = app.sessions.take(frame.session) {
                let actor = daemon_audit::Actor::user(&session.actor);
                let _ = app.audit.record(daemon_audit::Entry {
                    actor: &actor,
                    action: "terminal.close",
                    target: &session.user,
                    outcome: daemon_audit::Outcome::Ok,
                    duration: Some(session.duration()),
                    note: Some(&format!("session {}", session.id)),
                });
            }
        }
        StreamKind::LogLine => {
            let tail = app
                .tails
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&frame.session);
            if let Some(tail) = tail {
                tail.stop().await;
            }
        }
        _ => {}
    }
}

async fn telemetry(app: Arc<App>) {
    let (sample_every, transmit_every, retention) = {
        let c = app.config.read().unwrap();
        (
            c.sample_interval(),
            c.transmit_interval(),
            Duration::from_secs(c.telemetry.retention_hours * 3600),
        )
    };
    let mut collector = Collector::new();
    let mut signals_state = SignalState::default();
    let signals = Signals {
        cores: app.facts.read().unwrap().cpu_cores.max(1),
        ..Default::default()
    };
    let mut sample_tick = tokio::time::interval(sample_every);
    let mut transmit_tick = tokio::time::interval(transmit_every);
    let mut pending: Vec<daemon_protocol::Sample> = Vec::new();

    loop {
        tokio::select! {
            _ = sample_tick.tick() => {
                app.supervisor.tick("telemetry");
                let now = daemon_state::State::now();
                match collector.sample(now) {
                    Ok(sample) => {
                        if let Ok(json) = serde_json::to_string(&sample) {
                            let _ = app.state.push_sample(now, None, &json);
                        }
                        for event in signals.evaluate(&mut signals_state, &sample, collector.memory_pressure()) {
                            app.raise(event).await;
                        }
                        pending.push(sample);
                    }
                    Err(daemon_telemetry::TelemetryError::Unsupported) => return,
                    Err(e) => warn!(error = %e, "telemetry sample failed"),
                }
            }
            _ = transmit_tick.tick() => {
                if pending.is_empty() {
                    continue;
                }
                let samples = daemon_telemetry::aggregate::downsample(&std::mem::take(&mut pending), 60);
                if app.status.read().unwrap().connected {
                    app.send(Outbound::Telemetry(TelemetryBatch { samples, backfill: false, gap_before: false, traffic: Vec::new(), traffic_sites: None })).await;
                }
                let _ = app.state.prune_samples(daemon_state::State::now() - retention.as_secs() as i64);
            }
        }
    }
}

async fn discovery(app: Arc<App>) {
    let interval = app.config.read().unwrap().discovery_interval();

    for _ in 0..60 {
        if app.status.read().unwrap().connected {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    loop {
        app.supervisor.tick("discovery");

        // Turned off, by daemon.toml or the panel: look for nothing until
        // it's turned back on. A scan someone asks for still runs.
        if !app.config.read().unwrap().discovery.enabled {
            tokio::select! {
                _ = app.discovery_wake.notified() => {}
                _ = tokio::time::sleep(DISCOVERY_OFF_CHECK) => {}
            }
            continue;
        }

        match app.importer.scan().await {
            Ok((report, events)) => {
                app.sync_adopted();
                app.add_mount_roots(&report);
                for event in events {
                    app.raise(event).await;
                }
                app.send(Outbound::Inventory(report)).await;
            }
            Err(e) => warn!(error = %e, "discovery scan failed"),
        }

        let mut fresh = daemon_telemetry::gather_facts();
        // The security watch keeps its own part up to date.
        fresh.security = app.facts.read().unwrap().security.clone();
        let changed = *app.facts.read().unwrap() != fresh;
        if changed {
            *app.facts.write().unwrap() = fresh.clone();
            app.send(Outbound::Facts(fresh)).await;
        }

        tokio::select! {
            _ = app.supervisor.idle("discovery", interval) => {}
            _ = app.discovery_wake.notified() => {}
        }
    }
}

/// How often discovery, while off, checks whether it's been turned on
/// (the panel also wakes it straight away).
const DISCOVERY_OFF_CHECK: Duration = Duration::from_secs(30);

/// How often the security watch reads SSH settings and failed sign-ins.
const SECURITY_INTERVAL: Duration = Duration::from_secs(5 * 60);

async fn security_watch(app: Arc<App>) {
    loop {
        app.supervisor.tick("security");
        refresh_security(&app).await;
        app.supervisor.idle("security", SECURITY_INTERVAL).await;
    }
}

/// Read what the security watch reads, or clear it while the watch is off,
/// and send the facts when that changed them.
pub(super) async fn refresh_security(app: &Arc<App>) {
    let watch = app.config.read().unwrap().security.watch;
    let security = if watch {
        tokio::task::spawn_blocking(daemon_telemetry::facts::security::gather)
            .await
            .ok()
    } else {
        None
    };

    let fresh = {
        let mut facts = app.facts.write().unwrap();
        if facts.security == security {
            return;
        }
        facts.security = security;
        facts.clone()
    };
    app.send(Outbound::Facts(fresh)).await;
}

async fn self_health(app: Arc<App>) {
    let mut tick = tokio::time::interval(Duration::from_secs(30));
    let mut last_events: Option<i64> = None;

    loop {
        tick.tick().await;
        let rss = daemon_supervisor::own_rss().unwrap_or(0);

        match app.supervisor.assess(rss) {
            daemon_supervisor::Verdict::Fine => {}
            daemon_supervisor::Verdict::RestartWorker(name) => warn!(
                worker = name,
                "worker stalled; it will be restarted with the process on the next health strike"
            ),
            daemon_supervisor::Verdict::RestartProcess(reason) => {
                error!(reason, "restarting the daemon (systemd brings it back); customer services are unaffected");
                app.raise(Event {
                    kind: EventKind::DaemonRestarted,
                    severity: Severity::Warning,
                    summary: "serverosd restarted itself".into(),
                    detail: Some(reason),
                    service: None,
                    data: Default::default(),
                    suggested_action: None,
                })
                .await;
                tokio::time::sleep(Duration::from_secs(2)).await;
                daemon_core::error_reports::flush(Duration::from_secs(2));
                std::process::exit(EXIT_RESTART);
            }
        }

        let now = daemon_state::State::now();
        if last_events.is_none_or(|t| now - t > 6 * 3600) {
            let panel_ts = app.status.read().unwrap().last_panel_ts;
            let events = app.supervisor.events(rss, panel_ts, now);
            if !events.is_empty() {
                last_events = Some(now);
                for event in events {
                    app.raise(event).await;
                }
            }
        }
    }
}

async fn updates(app: Arc<App>) {
    let mut tick = tokio::time::interval(Duration::from_secs(60));

    loop {
        tick.tick().await;
        app.supervisor.tick("updates");

        let pending = app.pending_update.lock().unwrap().clone();
        let Some((candidate, _approved)) = pending else {
            continue;
        };

        if app.running_jobs() > 0 || app.stopping() {
            continue;
        }

        let (panel_host, updates) = {
            let config = app.config.read().unwrap();
            (config.panel.host.clone(), config.updates.clone())
        };
        let _ = app.audit.record(daemon_audit::Entry {
            actor: &daemon_audit::Actor::daemon(),
            action: "daemon.update",
            target: &candidate.version,
            outcome: daemon_audit::Outcome::Started,
            duration: None,
            note: None,
        });

        // A download on a slow line takes minutes (it has ten of its own):
        // the heartbeat goes on, or the daemon would restart mid-download
        // and never finish updating.
        let installing = install(
            &app.paths.binary,
            &app.paths.state_dir,
            app.build.version,
            &candidate,
            |host| updates.permits_host(&panel_host, host),
        );
        match app.supervisor.during("updates", installing).await {
            Ok(installed) => {
                *app.pending_update.lock().unwrap() = None;
                let _ = app.audit.record(daemon_audit::Entry {
                    actor: &daemon_audit::Actor::daemon(),
                    action: "daemon.update",
                    target: &installed.to,
                    outcome: daemon_audit::Outcome::Ok,
                    duration: None,
                    note: Some("restarting to apply; previous binary kept for rollback"),
                });
                info!(
                    from = installed.from,
                    to = installed.to,
                    "restarting into the new release"
                );
                tokio::time::sleep(Duration::from_secs(2)).await;
                daemon_core::error_reports::flush(Duration::from_secs(2));
                std::process::exit(EXIT_RESTART);
            }
            Err(e) => {
                *app.pending_update.lock().unwrap() = None;
                let note = e.to_string();
                let _ = app.audit.record(daemon_audit::Entry {
                    actor: &daemon_audit::Actor::daemon(),
                    action: "daemon.update",
                    target: &candidate.version,
                    outcome: daemon_audit::Outcome::Failed,
                    duration: None,
                    note: Some(&note),
                });
                app.raise(Event {
                    kind: EventKind::UpdateRolledBack,
                    severity: Severity::Warning,
                    summary: format!("serverosd {} was not installed", candidate.version),
                    detail: Some(note),
                    service: None,
                    data: Default::default(),
                    suggested_action: None,
                })
                .await;
            }
        }
    }
}

async fn update_checks(app: Arc<App>) {
    tokio::time::sleep(Duration::from_secs(300 + jitter(600))).await;
    let mut last_offered: Option<String> = None;

    loop {
        let (automatic, interval, url) = {
            let config = app.config.read().unwrap();
            (
                config.updates.automatic,
                config.updates.check_interval_secs.max(15 * 60),
                format!(
                    "https://{}/api/daemon/releases/latest?channel={}&arch={}",
                    config.panel.host,
                    config.updates.channel,
                    std::env::consts::ARCH
                ),
            )
        };

        if automatic && !app.stopping() && app.pending_update.lock().unwrap().is_none() {
            match check_once(&app, &url).await {
                Ok(Some(candidate))
                    if last_offered.as_deref() != Some(candidate.version.as_str()) =>
                {
                    last_offered = Some(candidate.version.clone());
                    info!(version = %candidate.version, "a newer release is available");
                    super::control::consider_update(&app, candidate, false).await;
                }
                Ok(_) => {}
                Err(e) => warn!(error = %e, "update check failed; trying again later"),
            }
        }

        tokio::time::sleep(Duration::from_secs(interval + jitter(interval / 10))).await;
    }
}

async fn check_once(app: &App, url: &str) -> anyhow::Result<Option<daemon_selfupdate::Candidate>> {
    let client = daemon_http::Client::new(
        daemon_identity::panel_trust(&app.paths)?,
        format!("serverosd/{} (update-check)", app.build.version),
    );
    let response = client.get(url).await?;
    match response.status {
        200 => {}
        404 => return Ok(None),
        status => anyhow::bail!("the release feed answered HTTP {status}"),
    }
    let candidate: daemon_selfupdate::Candidate = response
        .json()
        .map_err(|e| anyhow::anyhow!("release feed was not understood: {e}"))?;

    let newer = daemon_core::buildinfo::compare_versions(&candidate.version, app.build.version)
        == Some(std::cmp::Ordering::Greater);
    Ok(newer.then_some(candidate))
}

fn jitter(max: u64) -> u64 {
    if max == 0 {
        return 0;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    nanos % max
}

/// nginx and Apache don't keep trying for a certificate the way Caddy and
/// Traefik do, so a site deployed before its domain pointed here would
/// stay on plain HTTP. Try again for those every 15 minutes. At start-up,
/// first rewrite site files an update changed, like the challenge folder
/// moving out of /var/lib/serveros.
async fn certificates(app: Arc<App>) {
    tokio::time::sleep(Duration::from_secs(30)).await;
    let refreshed = app.deployer.proxy().refresh_sites().await;
    if refreshed > 0 {
        info!(
            sites = refreshed,
            "rewrote site files this version writes differently"
        );
    }
    let mut tick = tokio::time::interval(Duration::from_secs(15 * 60));
    loop {
        tick.tick().await;
        let done = app.deployer.proxy().retry_certificates().await;
        if done > 0 {
            info!(
                sites = done,
                "got certificates on a retry: those sites are on HTTPS now"
            );
        }
    }
}

async fn housekeeping(app: Arc<App>) {
    let mut tick = tokio::time::interval(Duration::from_secs(6 * 3600));

    loop {
        tick.tick().await;
        let now = daemon_state::State::now();
        let _ = app.state.prune_jobs(now - 30 * 86_400);
        let _ = app.state.outbox_trim(5_000);

        if app.on_trial.is_none() && app.guard.confirm().is_none() {
            let previous = app.paths.binary.with_extension("previous");
            if let Ok(meta) = std::fs::metadata(&previous) {
                if meta
                    .modified()
                    .ok()
                    .and_then(|m| m.elapsed().ok())
                    .is_some_and(|age| age > Duration::from_secs(86_400))
                {
                    app.guard.prune_previous();
                }
            }
        }
    }
}
