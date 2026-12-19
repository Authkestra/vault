//! Local SQLite metadata store.
//!
//! Only non-sensitive metadata is persisted here: finding identifiers, secret
//! SHA-256 fingerprints, snooze state and timestamps. Raw secret values must
//! never be written to this database.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use thiserror::Error;

use crate::models::Finding;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("metadata database error: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("local data directory is unavailable")]
    DataDirectoryUnavailable,
    #[error("cannot create metadata directory {path}: {source}")]
    CreateDirectory {
        path: PathBuf,
        source: std::io::Error,
    },
}

/// Path of the default local metadata database.
///
/// The database lives under the platform's local data directory in
/// `authkestra-vault/vault.db`. Missing parent directories are created when
/// this helper is called.
pub fn default_db_path() -> Result<PathBuf, StoreError> {
    let data_dir = dirs::data_local_dir().ok_or(StoreError::DataDirectoryUnavailable)?;
    let metadata_dir = data_dir.join("authkestra-vault");
    fs::create_dir_all(&metadata_dir).map_err(|source| StoreError::CreateDirectory {
        path: metadata_dir.clone(),
        source,
    })?;
    Ok(metadata_dir.join("vault.db"))
}

pub struct FindingStore {
    connection: Connection,
}

impl FindingStore {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let connection = Connection::open(path)?;
        Self::initialize(connection)
    }

    pub fn open_default() -> Result<Self, StoreError> {
        let path = default_db_path()?;
        Self::open(&path)
    }

    pub fn in_memory() -> Result<Self, StoreError> {
        Self::initialize(Connection::open_in_memory()?)
    }

    fn initialize(connection: Connection) -> Result<Self, StoreError> {
        connection.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE IF NOT EXISTS findings_state (
                 id TEXT PRIMARY KEY,
                 fingerprint TEXT NOT NULL,
                 snoozed INTEGER NOT NULL DEFAULT 0,
                 updated_at TEXT NOT NULL
             );",
        )?;
        Ok(Self { connection })
    }

    /// Persist the snooze state for a finding.
    ///
    /// `fingerprint` is the SHA-256 fingerprint of the matched secret; raw
    /// secret values are never stored.
    pub fn set_snoozed(
        &self,
        id: &str,
        fingerprint: &str,
        snoozed: bool,
    ) -> Result<(), StoreError> {
        self.connection.execute(
            "INSERT INTO findings_state (id, fingerprint, snoozed, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
                 fingerprint = excluded.fingerprint,
                 snoozed = excluded.snoozed,
                 updated_at = excluded.updated_at",
            params![id, fingerprint, snoozed, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn is_snoozed(&self, id: &str) -> Result<bool, StoreError> {
        let snoozed = self
            .connection
            .query_row(
                "SELECT snoozed FROM findings_state WHERE id = ?1",
                [id],
                |row| row.get::<_, bool>(0),
            )
            .optional()?;
        Ok(snoozed.unwrap_or(false))
    }

    /// Mark every finding whose id is snoozed in the store.
    pub fn hydrate_findings(&self, findings: &mut [Finding]) -> Result<(), StoreError> {
        let mut statement = self
            .connection
            .prepare("SELECT id FROM findings_state WHERE snoozed = 1")?;
        let snoozed_ids = statement
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<Result<HashSet<_>, _>>()?;
        for finding in findings {
            if snoozed_ids.contains(&finding.id) {
                finding.snoozed = true;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{FindingCategory, Severity};

    fn finding(id: &str) -> Finding {
        Finding {
            id: id.to_owned(),
            fingerprint: format!("fingerprint-{id}"),
            file_path: "/repo/.env".to_owned(),
            line_number: Some(1),
            key_name: Some("API_KEY".to_owned()),
            masked_preview: "sk-p...8f2a".to_owned(),
            rule_id: "generic-env-secret".to_owned(),
            severity: Severity::High,
            category: FindingCategory::HardcodedSecret,
            is_git_ignored: false,
            snoozed: false,
        }
    }

    #[test]
    fn persists_snooze_metadata_and_hydrates_findings() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault.db");
        let store = FindingStore::open(&path).unwrap();

        assert!(!store.is_snoozed("finding-1").unwrap());
        store
            .set_snoozed("finding-1", "fingerprint-finding-1", true)
            .unwrap();
        assert!(store.is_snoozed("finding-1").unwrap());

        let mut findings = vec![finding("finding-1"), finding("finding-2")];
        store.hydrate_findings(&mut findings).unwrap();
        assert!(findings[0].snoozed);
        assert!(!findings[1].snoozed);

        drop(store);
        let reopened = FindingStore::open(&path).unwrap();
        assert!(reopened.is_snoozed("finding-1").unwrap());
        reopened
            .set_snoozed("finding-1", "fingerprint-finding-1", false)
            .unwrap();
        assert!(!reopened.is_snoozed("finding-1").unwrap());
    }

    #[test]
    fn findings_state_schema_contains_only_metadata_columns() {
        let store = FindingStore::in_memory().unwrap();
        let mut statement = store
            .connection
            .prepare("PRAGMA table_info(findings_state)")
            .unwrap();
        let columns = statement
            .query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(columns, ["id", "fingerprint", "snoozed", "updated_at"]);
    }

    #[test]
    fn does_not_store_raw_secret_values() {
        let store = FindingStore::in_memory().unwrap();
        let finding = finding("finding-1");
        store
            .set_snoozed(&finding.id, &finding.fingerprint, true)
            .unwrap();

        let stored: (String, String, bool) = store
            .connection
            .query_row(
                "SELECT id, fingerprint, snoozed FROM findings_state WHERE id = ?1",
                [&finding.id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(stored, (finding.id, finding.fingerprint, true));
    }
}
