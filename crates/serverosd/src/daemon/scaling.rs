use std::sync::Arc;
use std::time::Duration;

use daemon_protocol::{Actor, ActorKind, Command, Job};
use uuid::Uuid;

use super::app::App;

/// Reuse the job runner so automatic actions obey read-only mode and are audited.
pub async fn run(app: Arc<App>) {
    let mut tick = tokio::time::interval(Duration::from_secs(15));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        app.supervisor.tick("scaling");
        if app.stopping() {
            return;
        }
        // Do not pile evaluations up behind a long deploy or draining request.
        if app.running_jobs() != 0 {
            continue;
        }
        let services = match app.deployer.scaling_services() {
            Ok(services) => services,
            Err(error) => {
                tracing::warn!(%error, "could not read scaling settings; holding replicas steady");
                continue;
            }
        };
        for service in services {
            app.runner()
                .submit(
                    Uuid::new_v4(),
                    Command {
                        actor: Actor {
                            kind: ActorKind::Daemon,
                            name: "autoscaler".into(),
                            id: None,
                            via: Some("daemon".into()),
                            client: None,
                            tool: Some("autoscale".into()),
                            call: None,
                        },
                        confirmed: false,
                        timeout_secs: Some(120),
                        job: Job::Autoscale { service },
                    },
                )
                .await;
        }
    }
}
