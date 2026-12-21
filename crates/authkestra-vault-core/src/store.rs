//! Local SQLite metadata store.
//!
//! Only non-sensitive metadata is persisted here: finding identifiers, secret
//! SHA-256 fingerprints, snooze state and timestamps. Raw secret values must
//! never be written to this database.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OptionalExtension, params};
use thiserror::Error;

use crate::models::{Finding, VaultSecretMeta};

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
        connection.execute_batch("PRAGMA journal_mode = WAL;")?;
        let has_legacy_schema = connection
            .query_row(
                "SELECT 1 FROM pragma_table_info('findings_state') WHERE name = 'id'",
                [],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if has_legacy_schema {
            // The old schema was keyed by a line-dependent finding id and had
            // no file_path, so existing rows cannot be mapped to the new key.
            connection.execute_batch(
                "BEGIN;
                 DROP TABLE findings_state;
                 CREATE TABLE findings_state (
                     fingerprint TEXT NOT NULL,
                     file_path TEXT NOT NULL,
                     snoozed INTEGER NOT NULL DEFAULT 0,
                     updated_at TEXT NOT NULL,
                     PRIMARY KEY (fingerprint, file_path)
                 );
                 COMMIT;",
            )?;
        } else {
            connection.execute_batch(
                "CREATE TABLE IF NOT EXISTS findings_state (
                     fingerprint TEXT NOT NULL,
                     file_path TEXT NOT NULL,
                     snoozed INTEGER NOT NULL DEFAULT 0,
                     updated_at TEXT NOT NULL,
                     PRIMARY KEY (fingerprint, file_path)
                 );",
            )?;
        }
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS vault_secrets (
                 service TEXT NOT NULL,
                 account TEXT NOT NULL,
                 description TEXT,
                 source_file TEXT,
                 updated_at TEXT NOT NULL,
                 PRIMARY KEY (service, account)
             );",
        )?;
        Ok(Self { connection })
    }

    /// Persist the snooze state for a finding.
    ///
    /// Snooze state follows the secret value (`fingerprint`) in a given
    /// `file_path`, so moving the line does not unsnooze it while replacing the
    /// secret value does. Raw secret values are never stored.
    pub fn set_snoozed(
        &self,
        fingerprint: &str,
        file_path: &str,
        snoozed: bool,
    ) -> Result<(), StoreError> {
        self.connection.execute(
            "INSERT INTO findings_state (fingerprint, file_path, snoozed, updated_at)
             VALUES (?1, ?2, ?3, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
             ON CONFLICT(fingerprint, file_path) DO UPDATE SET
                 snoozed = excluded.snoozed,
                 updated_at = excluded.updated_at",
            params![fingerprint, file_path, snoozed],
        )?;
        Ok(())
    }

    pub fn is_snoozed(&self, fingerprint: &str, file_path: &str) -> Result<bool, StoreError> {
        let snoozed = self
            .connection
            .query_row(
                "SELECT snoozed FROM findings_state
                 WHERE fingerprint = ?1 AND file_path = ?2",
                params![fingerprint, file_path],
                |row| row.get::<_, bool>(0),
            )
            .optional()?;
        Ok(snoozed.unwrap_or(false))
    }

    /// Mark every finding whose `(fingerprint, file_path)` key is snoozed.
    pub fn hydrate_findings(&self, findings: &mut [Finding]) -> Result<(), StoreError> {
        let mut statement = self
            .connection
            .prepare("SELECT fingerprint, file_path FROM findings_state WHERE snoozed = 1")?;
        let snoozed_keys = statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<Result<HashSet<_>, _>>()?;
        for finding in findings {
            finding.snoozed =
                snoozed_keys.contains(&(finding.fingerprint.clone(), finding.file_path.clone()));
        }
        Ok(())
    }

    /// Insert or update non-sensitive metadata for a secret in the OS keyring
    /// and return the persisted row atomically.
    ///
    /// When `meta.updated_at` is empty or whitespace-only, SQLite assigns the
    /// current UTC ISO-8601 timestamp. Raw secret values are never stored here.
    pub fn upsert_secret_meta_returning(
        &self,
        meta: &VaultSecretMeta,
    ) -> Result<VaultSecretMeta, StoreError> {
        self.connection
            .query_row(
                "INSERT INTO vault_secrets (service, account, description, source_file, updated_at)
                 VALUES (?1, ?2, ?3, ?4, COALESCE(NULLIF(?5, ''), strftime('%Y-%m-%dT%H:%M:%SZ', 'now')))
                 ON CONFLICT(service, account) DO UPDATE SET
                     description = excluded.description,
                     source_file = excluded.source_file,
                     updated_at = excluded.updated_at
                 RETURNING service, account, description, source_file, updated_at",
                params![
                    meta.service,
                    meta.account,
                    meta.description,
                    meta.source_file,
                    meta.updated_at.trim(),
                ],
                |row| {
                    Ok(VaultSecretMeta {
                        service: row.get(0)?,
                        account: row.get(1)?,
                        description: row.get(2)?,
                        source_file: row.get(3)?,
                        updated_at: row.get(4)?,
                    })
                },
            )
            .map_err(StoreError::from)
    }

    /// Insert or update non-sensitive metadata for a secret in the OS keyring.
    ///
    /// When `meta.updated_at` is empty or whitespace-only, SQLite assigns the
    /// current UTC ISO-8601 timestamp. Raw secret values are never stored here.
    pub fn upsert_secret_meta(&self, meta: &VaultSecretMeta) -> Result<(), StoreError> {
        self.upsert_secret_meta_returning(meta).map(|_| ())
    }

    /// Fetch metadata for a single OS keyring entry if it exists.
    pub fn get_secret_meta(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<VaultSecretMeta>, StoreError> {
        self.connection
            .query_row(
                "SELECT service, account, description, source_file, updated_at
                 FROM vault_secrets
                 WHERE service = ?1 AND account = ?2",
                params![service, account],
                |row| {
                    Ok(VaultSecretMeta {
                        service: row.get(0)?,
                        account: row.get(1)?,
                        description: row.get(2)?,
                        source_file: row.get(3)?,
                        updated_at: row.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// List all OS keyring metadata entries ordered by most recently updated.
    pub fn list_secrets_meta(&self) -> Result<Vec<VaultSecretMeta>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT service, account, description, source_file, updated_at
             FROM vault_secrets
             ORDER BY updated_at DESC, service ASC, account ASC",
        )?;
        let rows = statement
            .query_map([], |row| {
                Ok(VaultSecretMeta {
                    service: row.get(0)?,
                    account: row.get(1)?,
                    description: row.get(2)?,
                    source_file: row.get(3)?,
                    updated_at: row.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Delete metadata for an OS keyring entry. Missing entries are ignored.
    pub fn delete_secret_meta(&self, service: &str, account: &str) -> Result<(), StoreError> {
        self.connection.execute(
            "DELETE FROM vault_secrets WHERE service = ?1 AND account = ?2",
            params![service, account],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{FindingCategory, Severity};

    fn finding(id: &str) -> Finding {
        finding_at(id, &format!("fingerprint-{id}"), "/repo/.env", 1)
    }

    fn finding_at(id: &str, fingerprint: &str, file_path: &str, line_number: usize) -> Finding {
        Finding {
            id: id.to_owned(),
            fingerprint: fingerprint.to_owned(),
            file_path: file_path.to_owned(),
            line_number: Some(line_number),
            key_name: Some("API_KEY".to_owned()),
            masked_preview: "sk-p...8f2a".to_owned(),
            rule_id: "generic-env-secret".to_owned(),
            severity: Severity::High,
            category: FindingCategory::HardcodedSecret,
            is_git_ignored: false,
            is_git_tracked: false,
            snoozed: false,
        }
    }

    #[test]
    fn persists_snooze_metadata_and_hydrates_findings() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault.db");
        let store = FindingStore::open(&path).unwrap();

        let first = finding("finding-1");
        let second = finding("finding-2");
        assert!(
            !store
                .is_snoozed(&first.fingerprint, &first.file_path)
                .unwrap()
        );
        store
            .set_snoozed(&first.fingerprint, &first.file_path, true)
            .unwrap();
        assert!(
            store
                .is_snoozed(&first.fingerprint, &first.file_path)
                .unwrap()
        );

        let mut findings = vec![first.clone(), second];
        store.hydrate_findings(&mut findings).unwrap();
        assert!(findings[0].snoozed);
        assert!(!findings[1].snoozed);

        drop(store);
        let reopened = FindingStore::open(&path).unwrap();
        assert!(
            reopened
                .is_snoozed(&first.fingerprint, &first.file_path)
                .unwrap()
        );
        reopened
            .set_snoozed(&first.fingerprint, &first.file_path, false)
            .unwrap();
        assert!(
            !reopened
                .is_snoozed(&first.fingerprint, &first.file_path)
                .unwrap()
        );
    }

    #[test]
    fn line_shift_stays_snoozed_but_changed_secret_unsnoozes() {
        let store = FindingStore::in_memory().unwrap();
        let original = finding_at("finding-line-1", "secret-v1", "/repo/.env", 1);
        store
            .set_snoozed(&original.fingerprint, &original.file_path, true)
            .unwrap();

        // Moving the same secret to another line changes the finding id, but
        // keeps the same (fingerprint, file_path) snooze key.
        let mut shifted = finding_at("finding-line-2", "secret-v1", "/repo/.env", 2);
        assert!(
            store
                .is_snoozed(&shifted.fingerprint, &shifted.file_path)
                .unwrap()
        );
        store
            .hydrate_findings(std::slice::from_mut(&mut shifted))
            .unwrap();
        assert!(shifted.snoozed);

        // Replacing the secret at the same line changes only its fingerprint,
        // so the new value must not inherit the snooze state.
        let mut changed_secret = finding_at("finding-line-1", "secret-v2", "/repo/.env", 1);
        assert!(
            !store
                .is_snoozed(&changed_secret.fingerprint, &changed_secret.file_path)
                .unwrap()
        );
        store
            .hydrate_findings(std::slice::from_mut(&mut changed_secret))
            .unwrap();
        assert!(!changed_secret.snoozed);
    }

    #[test]
    fn migrates_legacy_id_keyed_schema() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault.db");
        {
            let connection = Connection::open(&path).unwrap();
            connection
                .execute_batch(
                    "CREATE TABLE findings_state (
                         id TEXT PRIMARY KEY,
                         fingerprint TEXT NOT NULL,
                         snoozed INTEGER NOT NULL DEFAULT 0,
                         updated_at TEXT NOT NULL
                     );
                     INSERT INTO findings_state (id, fingerprint, snoozed, updated_at)
                     VALUES ('legacy-id', 'fp', 1, '2026-01-01T00:00:00Z');",
                )
                .unwrap();
        }

        let store = FindingStore::open(&path).unwrap();
        let mut statement = store
            .connection
            .prepare("PRAGMA table_info(findings_state)")
            .unwrap();
        let columns = statement
            .query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(
            columns,
            ["fingerprint", "file_path", "snoozed", "updated_at"]
        );
        assert!(!store.is_snoozed("fp", "/repo/.env").unwrap());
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
        assert_eq!(
            columns,
            ["fingerprint", "file_path", "snoozed", "updated_at"]
        );
    }

    #[test]
    fn does_not_store_raw_secret_values() {
        let store = FindingStore::in_memory().unwrap();
        let finding = finding("finding-1");
        store
            .set_snoozed(&finding.fingerprint, &finding.file_path, true)
            .unwrap();

        let stored: (String, String, bool) = store
            .connection
            .query_row(
                "SELECT fingerprint, file_path, snoozed FROM findings_state
                 WHERE fingerprint = ?1 AND file_path = ?2",
                params![finding.fingerprint, finding.file_path],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(stored, (finding.fingerprint, finding.file_path, true));
    }

    #[test]
    fn vault_secrets_crud_persists_lists_updates_and_deletes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault.db");
        let store = FindingStore::open(&path).unwrap();

        assert!(store.list_secrets_meta().unwrap().is_empty());
        assert!(
            store
                .get_secret_meta("akv", "OPENAI_API_KEY")
                .unwrap()
                .is_none()
        );

        let first = VaultSecretMeta {
            service: "akv".to_owned(),
            account: "OPENAI_API_KEY".to_owned(),
            description: Some("Local dev key".to_owned()),
            source_file: Some("/repo/.env".to_owned()),
            updated_at: String::new(),
        };
        store.upsert_secret_meta(&first).unwrap();

        let stored_first = store
            .get_secret_meta("akv", "OPENAI_API_KEY")
            .unwrap()
            .expect("inserted metadata should exist");
        assert_eq!(stored_first.service, "akv");
        assert_eq!(stored_first.account, "OPENAI_API_KEY");
        assert_eq!(stored_first.description.as_deref(), Some("Local dev key"));
        assert_eq!(stored_first.source_file.as_deref(), Some("/repo/.env"));
        assert!(!stored_first.updated_at.is_empty());

        let second = VaultSecretMeta {
            service: "custom".to_owned(),
            account: "STRIPE_KEY".to_owned(),
            description: None,
            source_file: None,
            updated_at: "2099-01-01T00:00:00Z".to_owned(),
        };
        store.upsert_secret_meta(&second).unwrap();

        let listed = store.list_secrets_meta().unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].account, "STRIPE_KEY");
        assert_eq!(listed[1].account, "OPENAI_API_KEY");

        let updated_first = VaultSecretMeta {
            description: Some("Rotated key".to_owned()),
            source_file: Some("/repo/.env.local".to_owned()),
            updated_at: "2099-02-01T00:00:00Z".to_owned(),
            ..first
        };
        store.upsert_secret_meta(&updated_first).unwrap();

        drop(store);
        let reopened = FindingStore::open(&path).unwrap();
        let reloaded = reopened
            .get_secret_meta("akv", "OPENAI_API_KEY")
            .unwrap()
            .expect("updated metadata should persist after reopen");
        assert_eq!(reloaded, updated_first);

        let listed_after_reopen = reopened.list_secrets_meta().unwrap();
        assert_eq!(listed_after_reopen.len(), 2);
        assert_eq!(listed_after_reopen[0].account, "OPENAI_API_KEY");

        reopened
            .delete_secret_meta("akv", "OPENAI_API_KEY")
            .unwrap();
        assert!(
            reopened
                .get_secret_meta("akv", "OPENAI_API_KEY")
                .unwrap()
                .is_none()
        );
        // Deleting a missing entry is idempotent.
        reopened.delete_secret_meta("akv", "NON_EXISTENT").unwrap();
        assert_eq!(reopened.list_secrets_meta().unwrap().len(), 1);
    }

    #[test]
    fn upsert_secret_meta_returning_returns_persisted_row() {
        let store = FindingStore::in_memory().unwrap();
        let inserted = store
            .upsert_secret_meta_returning(&VaultSecretMeta {
                service: "akv".to_owned(),
                account: "RETURNING_KEY".to_owned(),
                description: Some("initial".to_owned()),
                source_file: Some("/repo/.env".to_owned()),
                updated_at: String::new(),
            })
            .unwrap();
        assert_eq!(inserted.service, "akv");
        assert_eq!(inserted.account, "RETURNING_KEY");
        assert_eq!(inserted.description.as_deref(), Some("initial"));
        assert_eq!(inserted.source_file.as_deref(), Some("/repo/.env"));
        assert!(!inserted.updated_at.is_empty());

        let updated = store
            .upsert_secret_meta_returning(&VaultSecretMeta {
                service: "akv".to_owned(),
                account: "RETURNING_KEY".to_owned(),
                description: Some("rotated".to_owned()),
                source_file: Some("/repo/.env.local".to_owned()),
                updated_at: "2099-03-01T00:00:00Z".to_owned(),
            })
            .unwrap();
        assert_eq!(updated.description.as_deref(), Some("rotated"));
        assert_eq!(updated.source_file.as_deref(), Some("/repo/.env.local"));
        assert_eq!(updated.updated_at, "2099-03-01T00:00:00Z");
    }

    #[test]
    fn vault_secrets_schema_contains_no_raw_secret_column() {
        let store = FindingStore::in_memory().unwrap();
        let mut statement = store
            .connection
            .prepare("PRAGMA table_info(vault_secrets)")
            .unwrap();
        let columns = statement
            .query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(
            columns,
            [
                "service",
                "account",
                "description",
                "source_file",
                "updated_at"
            ]
        );
        for column in &columns {
            let lower = column.to_lowercase();
            assert!(!lower.contains("secret"));
            assert!(!lower.contains("value"));
            assert!(!lower.contains("password"));
            assert!(!lower.contains("token"));
        }
    }
}
