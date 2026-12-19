use crate::detector::{Finding, Severity};
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("metadata database error: {0}")]
    Database(#[from] rusqlite::Error),
}

pub struct FindingStore {
    connection: Connection,
}

impl FindingStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let connection = Connection::open(path)?;
        Self::initialize(connection)
    }

    pub fn in_memory() -> Result<Self, StoreError> {
        Self::initialize(Connection::open_in_memory()?)
    }

    fn initialize(connection: Connection) -> Result<Self, StoreError> {
        connection.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE IF NOT EXISTS findings (
                 fingerprint TEXT PRIMARY KEY,
                 path TEXT NOT NULL,
                 line INTEGER NOT NULL,
                 key_name TEXT NOT NULL,
                 rule_id TEXT NOT NULL,
                 severity TEXT NOT NULL,
                 masked_preview TEXT NOT NULL,
                 snoozed INTEGER NOT NULL DEFAULT 0
             );",
        )?;
        Ok(Self { connection })
    }

    pub fn upsert(&self, finding: &Finding) -> Result<bool, StoreError> {
        let snoozed = self
            .connection
            .query_row(
                "SELECT snoozed FROM findings WHERE fingerprint = ?1",
                [&finding.fingerprint],
                |row| row.get::<_, bool>(0),
            )
            .optional()?
            .unwrap_or(finding.snoozed);
        self.connection.execute(
            "INSERT INTO findings
             (fingerprint, path, line, key_name, rule_id, severity, masked_preview, snoozed)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(fingerprint) DO UPDATE SET
               path = excluded.path,
               line = excluded.line,
               key_name = excluded.key_name,
               rule_id = excluded.rule_id,
               severity = excluded.severity,
               masked_preview = excluded.masked_preview",
            params![
                finding.fingerprint,
                finding.path,
                finding.line,
                finding.key_name,
                finding.rule_id,
                severity_to_str(&finding.severity),
                finding.masked_preview,
                snoozed
            ],
        )?;
        Ok(snoozed)
    }

    pub fn snooze(&self, fingerprint: &str, snoozed: bool) -> Result<(), StoreError> {
        self.connection.execute(
            "UPDATE findings SET snoozed = ?1 WHERE fingerprint = ?2",
            params![snoozed, fingerprint],
        )?;
        Ok(())
    }

    pub fn findings(&self) -> Result<Vec<Finding>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT path, line, key_name, rule_id, severity, masked_preview, fingerprint, snoozed
             FROM findings ORDER BY path, line",
        )?;
        let rows = statement.query_map([], |row| {
            let severity: String = row.get(4)?;
            Ok(Finding {
                path: row.get(0)?,
                line: row.get(1)?,
                key_name: row.get(2)?,
                rule_id: row.get(3)?,
                severity: severity_from_str(&severity),
                masked_preview: row.get(5)?,
                fingerprint: row.get(6)?,
                snoozed: row.get(7)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }
}

fn severity_to_str(severity: &Severity) -> &'static str {
    match severity {
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
    }
}

fn severity_from_str(severity: &str) -> Severity {
    match severity {
        "high" => Severity::High,
        "low" => Severity::Low,
        _ => Severity::Medium,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detector::detect_line;
    use std::path::Path;

    #[test]
    fn stores_only_masked_metadata_and_persists_snooze_state() {
        let store = FindingStore::in_memory().unwrap();
        let finding = detect_line("API_KEY=sk_live_1234567890abcdef", Path::new(".env")).remove(0);
        store.upsert(&finding).unwrap();
        store.snooze(&finding.fingerprint, true).unwrap();
        assert!(store.upsert(&finding).unwrap());

        let stored = store.findings().unwrap().remove(0);
        assert!(stored.snoozed);
        assert!(!stored.masked_preview.contains("1234567890abcdef"));
    }
}
