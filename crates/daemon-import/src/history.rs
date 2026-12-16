use std::collections::BTreeMap;

use daemon_protocol::{Event, EventKind, InventoryReport, Severity};
use daemon_state::State;

use crate::Result;

const OOM_EXITS: &str = "import.oom_exits";
const LAST_REPORT: &str = "import.last_report";
const CERTIFICATE_ALERTS: &str = "import.certificate_alerts";
const DAY: i64 = 24 * 60 * 60;
const PORT_OWNERS: &str = "import.port_owners";

pub struct History<'a> {
    state: &'a State,
}

impl<'a> History<'a> {
    pub fn new(state: &'a State) -> Self {
        Self { state }
    }

    pub fn last_report(&self) -> Result<Option<InventoryReport>> {
        Ok(match self.state.kv_get(LAST_REPORT)? {
            Some(json) => serde_json::from_str(&json).ok(),
            None => None,
        })
    }

    pub fn remember_report(&self, report: &InventoryReport) -> Result<()> {
        self.state
            .kv_set(LAST_REPORT, &serde_json::to_string(report)?)?;

        let mut owners = self.port_owners()?;
        for service in &report.services {
            for port in &service.ports {
                owners.insert(*port, service.name.clone());
            }
        }
        self.state
            .kv_set(PORT_OWNERS, &serde_json::to_string(&owners)?)?;

        Ok(())
    }

    pub(crate) fn service_events(
        &self,
        previous: Option<&InventoryReport>,
        current: &InventoryReport,
        docker_listed: bool,
        oom_since: i64,
    ) -> Result<(Vec<Event>, Option<String>)> {
        let mut events = daemon_inventory::diff(previous, current);
        if !docker_listed {
            return Ok((events, None));
        }

        // Docker keeps OOMKilled set until restart. An inspect failure leaves
        // the container in the listing, so retain its last reported exit.
        let mut reported: BTreeMap<String, String> = self
            .state
            .kv_get(OOM_EXITS)?
            .map(|json| serde_json::from_str(&json))
            .transpose()?
            .unwrap_or_default();
        let previous_count = reported.len();
        let mut present = std::collections::BTreeSet::new();
        let mut changed = false;
        for service in &current.services {
            if !service.key.starts_with("docker:") {
                continue;
            }
            present.insert(&service.key);
            let Some(at) = service.details.get("oom_killed_at") else {
                continue;
            };
            if reported.get(&service.key) == Some(at) {
                continue;
            }
            let recent =
                time::OffsetDateTime::parse(at, &time::format_description::well_known::Rfc3339)
                    .is_ok_and(|t| t.unix_timestamp() >= oom_since);
            if !recent {
                continue;
            }
            reported.insert(service.key.clone(), at.clone());
            changed = true;
            events.push(Event {
                kind: EventKind::OomKill,
                severity: Severity::Critical,
                summary: format!("{} was killed because it ran out of memory", service.name),
                detail: None,
                service: Some(service.key.clone()),
                data: BTreeMap::from([
                    ("finished_at".into(), at.clone()),
                    ("name".into(), service.name.chars().take(255).collect()),
                ]),
                suggested_action: Some(
                    "Check the container's memory limit and the machine's memory usage.".into(),
                ),
            });
        }
        reported.retain(|key, _| present.contains(key));
        // The caller saves this with remember_oom_exits once the rest of the scan has
        // succeeded, so a later failure reports the exit again instead of losing it.
        let oom_exits = (changed || reported.len() != previous_count)
            .then(|| serde_json::to_string(&reported))
            .transpose()?;
        Ok((events, oom_exits))
    }

    pub(crate) fn remember_oom_exits(&self, json: &str) -> Result<()> {
        self.state.kv_set(OOM_EXITS, json)?;
        Ok(())
    }

    pub(crate) fn certificate_events(&self, report: &InventoryReport) -> Result<Vec<Event>> {
        let now = report.scanned_at;
        // Keep the expiry and last alert per leaf across restarts and incomplete scans.
        let mut alerts: BTreeMap<String, (i64, i64)> = self
            .state
            .kv_get(CERTIFICATE_ALERTS)?
            .map(|json| serde_json::from_str(&json))
            .transpose()?
            .unwrap_or_default();
        let previous_count = alerts.len();
        alerts.retain(|_, (_, raised)| now.saturating_sub(*raised) < DAY);
        let mut events = Vec::new();
        for cert in &report.certificates {
            let remaining = cert.not_after.saturating_sub(now);
            if remaining > 14 * DAY {
                alerts.remove(&cert.leaf_sha256);
                continue;
            }
            // A warning raised before expiry must not delay the first critical alert.
            if alerts
                .get(&cert.leaf_sha256)
                .is_some_and(|(expiry, raised)| {
                    *expiry == cert.not_after && (remaining > 0 || *raised >= *expiry)
                })
            {
                continue;
            }
            alerts.insert(cert.leaf_sha256.clone(), (cert.not_after, now));
            let name = cert
                .names
                .first()
                .filter(|s| !s.is_empty())
                .unwrap_or(&cert.path);
            let expired = remaining <= 0;
            events.push(Event {
                kind: EventKind::CertificateExpiring,
                severity: if expired {
                    Severity::Critical
                } else {
                    Severity::Warning
                },
                summary: if expired {
                    format!("The certificate for {name} has expired")
                } else {
                    format!("The certificate for {name} expires within 14 days")
                },
                detail: Some(cert.path.clone()),
                service: None,
                data: BTreeMap::from([
                    ("path".into(), cert.path.clone()),
                    ("leaf_sha256".into(), cert.leaf_sha256.clone()),
                    ("not_after".into(), cert.not_after.to_string()),
                ]),
                suggested_action: Some("Check certificate renewal.".into()),
            });
        }
        if !events.is_empty() || alerts.len() != previous_count {
            self.state
                .kv_set(CERTIFICATE_ALERTS, &serde_json::to_string(&alerts)?)?;
        }
        Ok(events)
    }

    pub fn port_owners(&self) -> Result<BTreeMap<u16, String>> {
        Ok(match self.state.kv_get(PORT_OWNERS)? {
            Some(json) => serde_json::from_str(&json).unwrap_or_default(),
            None => BTreeMap::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use daemon_protocol::{
        DiscoveredService, ServiceKind, ServiceManager, ServiceOrigin, ServiceStatus,
    };

    use super::*;

    fn report(name: &str, port: u16) -> InventoryReport {
        InventoryReport {
            scanned_at: 1,
            duration_ms: 1,
            complete: true,
            services: vec![DiscoveredService {
                key: format!("systemd:{name}"),
                name: name.into(),
                kind: ServiceKind::Other,
                manager: ServiceManager::Systemd,
                status: ServiceStatus::Running,
                version: None,
                ports: vec![port],
                working_dir: None,
                user: None,
                exec: None,
                config_paths: vec![],
                data_dir: None,
                confidence: 90,
                details: Default::default(),
                capabilities: vec![],
                origin: ServiceOrigin::Discovered,
            }],
            listeners: vec![],
            certificates: vec![],
            scheduled: vec![],
            unknown: vec![],
            warnings: vec![],
            firewall: None,
        }
    }

    fn docker_report() -> InventoryReport {
        let mut scan = report("shop", 8080);
        scan.scanned_at = 1_780_319_700;
        let service = &mut scan.services[0];
        service.key = "docker:abcdef123456".into();
        service.manager = ServiceManager::Docker;
        service.status = ServiceStatus::Restarting;
        service.details.insert(
            "oom_killed_at".into(),
            "2026-06-01T13:14:15.123456789Z".into(),
        );
        scan
    }

    fn scan_events(
        history: &History<'_>,
        previous: Option<&InventoryReport>,
        current: &InventoryReport,
        listed: bool,
        oom_since: i64,
    ) -> Vec<Event> {
        let (events, oom_exits) = history
            .service_events(previous, current, listed, oom_since)
            .unwrap();
        if let Some(json) = oom_exits {
            history.remember_oom_exits(&json).unwrap();
        }
        events
    }

    #[test]
    fn an_oom_exit_is_reported_again_when_its_scan_did_not_finish() {
        let state = State::in_memory().unwrap();
        let history = History::new(&state);
        let scan = docker_report();
        let oom = |events: Vec<Event>| {
            events
                .iter()
                .filter(|e| e.kind == EventKind::OomKill)
                .count()
        };

        let (first, _unsaved) = history
            .service_events(None, &scan, true, 1_780_319_600)
            .unwrap();
        assert_eq!(oom(first), 1);
        assert_eq!(
            oom(scan_events(&history, None, &scan, true, 1_780_319_600)),
            1
        );
        assert_eq!(
            oom(scan_events(&history, None, &scan, true, 1_780_319_600)),
            0
        );
    }

    #[test]
    fn recent_oom_survives_failed_inspects_and_unavailable_docker() {
        let state = State::in_memory().unwrap();
        let history = History::new(&state);
        let scan = docker_report();
        let mut failed = scan.clone();
        failed.services[0].details.clear();
        let mut missing = scan.clone();
        missing.services.clear();
        let count = |previous, current: &InventoryReport, listed| {
            scan_events(&history, previous, current, listed, 1_780_319_600)
                .iter()
                .filter(|e| e.kind == EventKind::OomKill)
                .count()
        };
        assert!(scan_events(&history, None, &scan, true, scan.scanned_at).is_empty());
        assert_eq!(count(None, &scan, true), 1);
        assert_eq!(count(Some(&scan), &failed, true), 0);
        assert_eq!(count(Some(&failed), &scan, true), 0);
        assert_eq!(count(Some(&scan), &missing, false), 0);
        assert_eq!(count(Some(&missing), &scan, true), 0);
        assert_eq!(count(Some(&scan), &missing, true), 0);
        assert_eq!(count(Some(&missing), &failed, true), 0);
        assert_eq!(count(Some(&failed), &scan, true), 1);
        let mut later = scan.clone();
        later.services[0]
            .details
            .insert("oom_killed_at".into(), "2026-06-01T13:15:00Z".into());
        assert_eq!(count(Some(&scan), &later, true), 1);
    }

    #[test]
    fn oom_also_reports_a_restart_loop() {
        let state = State::in_memory().unwrap();
        let mut before = docker_report();
        before.scanned_at -= 60;
        before.services[0].status = ServiceStatus::Running;
        before.services[0].details.clear();
        let events = scan_events(
            &History::new(&state),
            Some(&before),
            &docker_report(),
            true,
            before.scanned_at,
        );
        let oom = events
            .iter()
            .find(|e| e.kind == EventKind::OomKill)
            .unwrap();
        assert_eq!(oom.severity, Severity::Critical);
        assert_eq!(oom.service.as_deref(), Some("docker:abcdef123456"));
        assert!(oom.summary.contains("shop"));
        assert_eq!(oom.data["name"], "shop");
        assert!(events.iter().any(|e| e.kind == EventKind::RestartLoop));
    }

    #[test]
    fn oom_names_are_bounded_before_inventory_arrives() {
        let state = State::in_memory().unwrap();
        let mut scan = docker_report();
        scan.services[0].name = "a".repeat(256);
        let events = scan_events(&History::new(&state), None, &scan, true, 1_780_319_600);
        let oom = events
            .iter()
            .find(|e| e.kind == EventKind::OomKill)
            .unwrap();
        assert_eq!(oom.data["name"], "a".repeat(255));
    }

    #[test]
    fn expiry_starts_a_new_daily_reminder_period() {
        let state = State::in_memory().unwrap();
        let history = History::new(&state);
        let mut scan = report("web", 443);
        scan.certificates.push(daemon_protocol::CertificateInfo {
            leaf_sha256: "a".into(),
            path: "/a.pem".into(),
            subject: String::new(),
            issuer: String::new(),
            not_after: scan.scanned_at + 3600,
            names: vec![],
            renewal: None,
        });
        let events = history.certificate_events(&scan).unwrap();
        assert_eq!(events[0].severity, Severity::Warning);
        scan.scanned_at += 3599;
        assert!(history.certificate_events(&scan).unwrap().is_empty());
        scan.scanned_at += 1;
        let events = history.certificate_events(&scan).unwrap();
        assert_eq!(events[0].severity, Severity::Critical);
        scan.scanned_at += DAY - 1;
        assert!(history.certificate_events(&scan).unwrap().is_empty());
        scan.scanned_at += 1;
        let events = history.certificate_events(&scan).unwrap();
        assert_eq!(events[0].severity, Severity::Critical);
    }

    #[test]
    fn certificate_alerts_follow_the_leaf_across_paths() {
        let state = State::in_memory().unwrap();
        let history = History::new(&state);
        let mut scan = report("shop", 443);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["shop.test".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let pem = cert.pem();
        let parse = daemon_inventory::tls::parse_certificate;
        let leaf = parse(pem.as_bytes(), "/cert.pem").unwrap();
        scan.scanned_at = leaf.not_after - DAY;
        scan.certificates = vec![
            leaf,
            parse(format!("{pem}{pem}").as_bytes(), "/fullchain.pem").unwrap(),
        ];
        let events = history.certificate_events(&scan).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data["path"], "/cert.pem");
        assert_eq!(
            events[0].data["leaf_sha256"],
            scan.certificates[0].leaf_sha256
        );
        scan.certificates.remove(0);
        assert!(history.certificate_events(&scan).unwrap().is_empty());
    }

    #[test]
    fn certificate_alerts_survive_missing_scans_and_repeat_after_a_day() {
        let state = State::in_memory().unwrap();
        let history = History::new(&state);
        let mut scan = report("web", 443);
        let cert = daemon_protocol::CertificateInfo {
            leaf_sha256: "a".into(),
            path: "/a.pem".into(),
            subject: String::new(),
            issuer: String::new(),
            not_after: scan.scanned_at + 14 * DAY,
            names: vec!["shop.test".into()],
            renewal: None,
        };
        scan.certificates.push(cert.clone());
        scan.certificates.push(daemon_protocol::CertificateInfo {
            leaf_sha256: "b".into(),
            path: "/b.pem".into(),
            not_after: scan.scanned_at,
            ..cert
        });
        let events = history.certificate_events(&scan).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].kind, EventKind::CertificateExpiring);
        assert_eq!(events[0].severity, Severity::Warning);
        assert!(events[0].summary.contains("shop.test"));
        assert_eq!(events[1].severity, Severity::Critical);
        assert_eq!(events[1].data["path"], "/b.pem");
        assert_eq!(events[1].data["not_after"], "1");
        history.certificate_events(&report("web", 443)).unwrap();
        scan.scanned_at += DAY - 1;
        assert!(History::new(&state)
            .certificate_events(&scan)
            .unwrap()
            .is_empty());
        scan.scanned_at += 1;
        assert_eq!(history.certificate_events(&scan).unwrap().len(), 2);

        scan.certificates[1].not_after = scan.scanned_at + 14 * DAY + 1;
        assert!(history.certificate_events(&scan).unwrap().is_empty());
        scan.scanned_at += 1;
        let renewed = history.certificate_events(&scan).unwrap();
        assert_eq!(renewed.len(), 1);
        assert_eq!(renewed[0].severity, Severity::Warning);
        assert_eq!(renewed[0].data["path"], "/b.pem");
    }

    #[test]
    fn remembers_the_last_report_and_port_owners_across_scans() {
        let state = State::in_memory().unwrap();
        let history = History::new(&state);

        assert!(history.last_report().unwrap().is_none());

        history
            .remember_report(&report("postgresql", 5432))
            .unwrap();
        history.remember_report(&report("thing", 9000)).unwrap();

        let owners = history.port_owners().unwrap();
        assert_eq!(owners[&5432], "postgresql");
        assert_eq!(owners[&9000], "thing");
        assert_eq!(
            history.last_report().unwrap().unwrap().services[0].name,
            "thing"
        );
    }
}
