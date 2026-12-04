use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::{Result, State};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ScalingRecord {
    pub id: i64,
    pub service: String,
    pub at: i64,
    pub decision: serde_json::Value,
}

impl State {
    pub fn record_scaling_decision(
        &self,
        service: &str,
        decision: &serde_json::Value,
    ) -> Result<i64> {
        let payload = serde_json::to_string(decision)?;
        self.with(|conn| {
            conn.execute(
                "INSERT INTO scaling_decisions (service, at, payload) VALUES (?1, ?2, ?3)",
                params![service, Self::now(), payload],
            )?;
            Ok(conn.last_insert_rowid())
        })
    }

    pub fn scaling_decisions(
        &self,
        service: &str,
        before: Option<i64>,
        limit: u32,
    ) -> Result<Vec<ScalingRecord>> {
        self.with(|conn| {
            let mut query = conn.prepare(
                "SELECT id, service, at, payload FROM scaling_decisions
                 WHERE service = ?1 AND (?2 IS NULL OR id < ?2)
                 ORDER BY id DESC LIMIT ?3",
            )?;
            let rows = query.query_map(params![service, before, limit.clamp(1, 200)], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })?;
            rows.map(|row| {
                let (id, service, at, payload) = row?;
                Ok(ScalingRecord {
                    id,
                    service,
                    at,
                    decision: serde_json::from_str(&payload)?,
                })
            })
            .collect()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decisions_are_append_only_and_paginate_per_app() {
        let state = State::in_memory().unwrap();
        let first = state
            .record_scaling_decision("web", &serde_json::json!({"reason":"cpu_high"}))
            .unwrap();
        state
            .record_scaling_decision("other", &serde_json::json!({"reason":"disabled"}))
            .unwrap();
        let last = state
            .record_scaling_decision("web", &serde_json::json!({"reason":"missing_metrics"}))
            .unwrap();
        let page = state.scaling_decisions("web", None, 1).unwrap();
        assert_eq!(page[0].id, last);
        assert_eq!(page[0].decision["reason"], "missing_metrics");
        let older = state.scaling_decisions("web", Some(last), 200).unwrap();
        assert_eq!(older.len(), 1);
        assert_eq!(older[0].id, first);
    }

    #[test]
    fn journal_survives_reopen_without_a_schema_version_change() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("state.db");
        {
            let state = State::open(&path).unwrap();
            state
                .record_scaling_decision("web", &serde_json::json!({"reason":"manual"}))
                .unwrap();
        }
        let state = State::open(&path).unwrap();
        assert_eq!(state.scaling_decisions("web", None, 10).unwrap().len(), 1);
    }
}
