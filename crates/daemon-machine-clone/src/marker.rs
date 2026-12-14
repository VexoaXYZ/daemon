//! The marker a final copy ends with: which machine it came from, and
//! what of the daemon's own files comes along without being copied as
//! they are. The settings in daemon.toml apart from the daemon's identity
//! (`[panel]` and `[machine]`), and what state.db holds about the apps
//! rather than the machine: deploys and their releases, the services
//! ServerOS manages, project networks, traffic settings, backups kept.

use std::collections::BTreeMap;

use daemon_core::config::Config;
use daemon_state::State;
use serde::{Deserialize, Serialize};

use crate::OsRelease;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Marker {
    pub os: OsRelease,
    pub arch: String,
    pub hostname: String,
    /// When the copy finished, in seconds since 1970.
    pub time: i64,
    /// The id the panel gave the machine the copy came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    /// Its daemon.toml.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<String>,
    /// Its state.db entries about the apps.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub state: BTreeMap<String, String>,
}

impl Marker {
    /// Whether a copy of that machine can be put in place on this one: the
    /// same OS release and architecture.
    pub fn check(&self, os: &OsRelease, arch: &str) -> Result<(), String> {
        if self.os.id != os.id || self.os.version_id != os.version_id {
            return Err(format!(
                "the copy is of {} {} and this machine runs {} {}",
                self.os.id, self.os.version_id, os.id, os.version_id
            ));
        }
        if self.arch != arch {
            return Err(format!(
                "the copy is of an {} machine and this one is {arch}",
                self.arch
            ));
        }
        Ok(())
    }
}

/// state.db keys about the apps, which come along.
const APP_KEYS: &[&str] = &[
    "services.registry",
    "import.last_report",
    "import.port_owners",
    "traffic.existing",
    "traffic.manual",
    "networks",
];
/// Every key under these too: each deploy's releases, domains and builds.
const APP_PREFIXES: &[&str] = &["deploy."];

/// `backup.{service}.keep.{machine}`: the backups kept for a service, for
/// the machine id they were sent to.
fn backup_keep(key: &str) -> Option<(&str, &str)> {
    let rest = key.strip_prefix("backup.")?;
    let (service, machine) = rest.rsplit_once(".keep.")?;
    Some((service, machine))
}

/// What this machine's state.db holds about its apps.
pub fn export_state(state: &State, machine: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for key in APP_KEYS {
        if let Ok(Some(value)) = state.kv_get(key) {
            out.insert(key.to_string(), value);
        }
    }
    let keys = APP_PREFIXES
        .iter()
        .flat_map(|p| state.kv_keys(p).unwrap_or_default())
        .chain(
            state
                .kv_keys("backup.")
                .unwrap_or_default()
                .into_iter()
                .filter(|k| backup_keep(k).is_some_and(|(_, m)| m == machine)),
        );
    for key in keys {
        if let Ok(Some(value)) = state.kv_get(&key) {
            out.insert(key, value);
        }
    }
    out
}

/// Takes in the source's app state, in place of this machine's: the
/// backups kept move from the source's machine id to this one's, the id
/// this daemon goes by. How many entries came in.
pub fn import_state(
    state: &State,
    from: &BTreeMap<String, String>,
    source_machine: Option<&str>,
    this_machine: &str,
) -> Result<usize, String> {
    let fail = |e: daemon_state::StateError| e.to_string();
    let mine: Vec<String> = APP_KEYS
        .iter()
        .map(|k| k.to_string())
        .chain(
            APP_PREFIXES
                .iter()
                .flat_map(|p| state.kv_keys(p).unwrap_or_default()),
        )
        .chain(
            state
                .kv_keys("backup.")
                .unwrap_or_default()
                .into_iter()
                .filter(|k| backup_keep(k).is_some_and(|(_, m)| m == this_machine)),
        )
        .collect();
    for key in mine {
        state.kv_delete(&key).map_err(fail)?;
    }
    let mut count = 0;
    for (key, value) in from {
        let key = match backup_keep(key) {
            Some((service, machine)) if Some(machine) == source_machine => {
                format!("backup.{service}.keep.{this_machine}")
            }
            Some(_) => continue,
            None if APP_KEYS.contains(&key.as_str())
                || APP_PREFIXES.iter().any(|p| key.starts_with(p)) =>
            {
                key.clone()
            }
            None => continue,
        };
        state.kv_set(&key, value).map_err(fail)?;
        count += 1;
    }
    Ok(count)
}

/// This machine's daemon.toml with the source's settings: everything but
/// the daemon's identity (`version`, `[panel]`, `[machine]`), which stays
/// this machine's. A source whose settings this daemon can't read (a newer
/// one's) gives only its integrations and file roots.
pub fn merge_config(this: &str, source: &str) -> Result<String, String> {
    let this: toml::Table = this
        .parse()
        .map_err(|e| format!("this machine's daemon.toml: {e}"))?;
    let source: toml::Table = source
        .parse()
        .map_err(|e| format!("the copy's daemon.toml: {e}"))?;
    let identity = ["version", "panel", "machine"];

    let mut whole = source.clone();
    for key in identity {
        match this.get(key) {
            Some(value) => whole.insert(key.to_string(), value.clone()),
            None => whole.remove(key),
        };
    }
    let mut partial = this.clone();
    for key in ["integrations", "files"] {
        if let Some(value) = source.get(key) {
            partial.insert(key.to_string(), value.clone());
        }
    }
    let read = |table: toml::Table| -> Result<Config, String> {
        let config: Config = toml::Value::Table(table)
            .try_into()
            .map_err(|e: toml::de::Error| e.to_string())?;
        config.validate().map_err(|e| e.to_string())?;
        Ok(config)
    };
    let config = read(whole).or_else(|_| read(partial))?;
    toml::to_string_pretty(&config).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(id: &str, version: &str) -> OsRelease {
        OsRelease {
            id: id.into(),
            version_id: version.into(),
        }
    }

    #[test]
    fn a_copy_goes_only_onto_the_same_release_and_architecture() {
        let marker = Marker {
            os: os("ubuntu", "24.04"),
            arch: "x86_64".into(),
            hostname: "move-test-a".into(),
            time: 1,
            machine: None,
            config: None,
            state: BTreeMap::new(),
        };
        assert!(marker.check(&os("ubuntu", "24.04"), "x86_64").is_ok());
        assert!(marker
            .check(&os("ubuntu", "22.04"), "x86_64")
            .unwrap_err()
            .contains("ubuntu 24.04"));
        assert!(marker.check(&os("debian", "24.04"), "x86_64").is_err());
        assert!(marker
            .check(&os("ubuntu", "24.04"), "aarch64")
            .unwrap_err()
            .contains("aarch64"));
        // What an older daemon's marker would lack is optional.
        let json = r#"{"os":{"id":"ubuntu","version_id":"24.04"},"arch":"x86_64","hostname":"a","time":5}"#;
        assert_eq!(
            serde_json::from_str::<Marker>(json).unwrap().state,
            BTreeMap::new()
        );
    }

    #[test]
    fn app_state_moves_and_machine_state_stays() {
        let source = State::in_memory().unwrap();
        for (key, value) in [
            ("services.registry", "[1]"),
            ("deploy.web", "{\"releases\":[]}"),
            ("deploy.web.domains", "[\"shop.test\"]"),
            ("networks", "{}"),
            ("traffic.existing", "on"),
            ("traffic.existing.marks", "{\"x\":1}"),
            ("telemetry.last_sent_ts", "99"),
            ("backup.db.keep.src-1", "14"),
            ("backup.db.keep.older-panel", "3"),
        ] {
            source.kv_set(key, value).unwrap();
        }
        let exported = export_state(&source, "src-1");
        assert_eq!(
            exported.keys().map(String::as_str).collect::<Vec<_>>(),
            vec![
                "backup.db.keep.src-1",
                "deploy.web",
                "deploy.web.domains",
                "networks",
                "services.registry",
                "traffic.existing",
            ]
        );

        let dest = State::in_memory().unwrap();
        dest.kv_set("deploy.old", "{}").unwrap();
        dest.kv_set("telemetry.last_sent_ts", "7").unwrap();
        dest.kv_set("services.registry", "[]").unwrap();
        assert_eq!(
            import_state(&dest, &exported, Some("src-1"), "dst-2").unwrap(),
            6
        );
        assert_eq!(dest.kv_get("deploy.old").unwrap(), None);
        assert_eq!(
            dest.kv_get("services.registry").unwrap().as_deref(),
            Some("[1]")
        );
        assert_eq!(
            dest.kv_get("backup.db.keep.dst-2").unwrap().as_deref(),
            Some("14")
        );
        assert_eq!(dest.kv_get("backup.db.keep.src-1").unwrap(), None);
        assert_eq!(
            dest.kv_get("telemetry.last_sent_ts").unwrap().as_deref(),
            Some("7")
        );
        assert_eq!(dest.kv_get("traffic.existing.marks").unwrap(), None);
    }

    const THIS: &str = "version = 1\n\n[panel]\nhost = \"serveros.com\"\nport = 443\n\n[machine]\nid = \"dst-2\"\n";
    const SOURCE: &str = "version = 1\n\n[panel]\nhost = \"serveros.com\"\nport = 443\n\n[machine]\nid = \"src-1\"\nlabel = \"move-test-a\"\n\n[integrations]\nproxy = \"nginx\"\nfirewall = \"nftables\"\n\n[logs]\nenabled = false\nlines_per_second = 10\n";

    #[test]
    fn the_copy_s_settings_come_and_this_machine_s_identity_stays() {
        let merged: Config = toml::from_str(&merge_config(THIS, SOURCE).unwrap()).unwrap();
        assert_eq!(merged.machine.id, "dst-2");
        assert_eq!(merged.machine.label, None);
        assert_eq!(
            merged.integrations.proxy,
            daemon_core::config::ProxyBackend::Nginx
        );
        assert!(!merged.logs.enabled);

        // A newer daemon's setting this one doesn't know: only its
        // integrations come.
        let newer = format!("{SOURCE}\n[shiny]\nnew = true\n");
        let merged: Config = toml::from_str(&merge_config(THIS, &newer).unwrap()).unwrap();
        assert_eq!(merged.machine.id, "dst-2");
        assert_eq!(
            merged.integrations.firewall,
            daemon_core::config::FirewallBackend::Nftables
        );
        assert!(merged.logs.enabled);

        assert!(merge_config(THIS, "not = [toml").is_err());
    }
}
