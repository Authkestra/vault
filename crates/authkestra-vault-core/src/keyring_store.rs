//! Thin wrapper around the OS keyring for storing secret values.
//!
//! Secrets stored through this module never touch SQLite or logs. Unit tests
//! install `keyring`'s mock credential builder so they pass in headless/CI
//! environments without talking to a real OS keyring.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum KeyringError {
    #[error("OS keyring error: {0}")]
    Keyring(#[from] keyring::Error),
}

pub fn set_secret(service: &str, account: &str, secret: &str) -> Result<(), KeyringError> {
    let entry = keyring::Entry::new(service, account)?;
    entry.set_password(secret)?;
    Ok(())
}

pub fn get_secret(service: &str, account: &str) -> Result<Option<String>, KeyringError> {
    let entry = keyring::Entry::new(service, account)?;
    match entry.get_password() {
        Ok(secret) => Ok(Some(secret)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(error) => Err(KeyringError::from(error)),
    }
}

pub fn delete_secret(service: &str, account: &str) -> Result<(), KeyringError> {
    let entry = keyring::Entry::new(service, account)?;
    match entry.delete_credential() {
        Ok(()) => Ok(()),
        Err(keyring::Error::NoEntry) => Ok(()),
        Err(error) => Err(KeyringError::from(error)),
    }
}

#[cfg(any(test, feature = "mock-keyring"))]
pub mod test_support {
    //! Persistent in-memory keyring builder for unit tests.
    //!
    //! `keyring::mock` stores secrets inside each entry, so a second
    //! `Entry::new` cannot read back what the first one wrote. This builder
    //! keeps the same mock semantics while sharing one process-local store so
    //! tests can verify that a migration actually persisted the secret.

    use std::any::Any;
    use std::collections::HashMap;
    use std::fmt;
    use std::sync::{Mutex, OnceLock};

    use keyring::credential::{
        Credential, CredentialApi, CredentialBuilderApi, CredentialPersistence,
    };
    use keyring::{Error, Result};

    type Store = Mutex<HashMap<(String, String), Vec<u8>>>;

    fn store() -> &'static Store {
        static STORE: OnceLock<Store> = OnceLock::new();
        STORE.get_or_init(|| Mutex::new(HashMap::new()))
    }

    struct MockEntry {
        key: (String, String),
    }

    impl fmt::Debug for MockEntry {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.debug_struct("MockEntry").finish_non_exhaustive()
        }
    }

    impl CredentialApi for MockEntry {
        fn set_secret(&self, secret: &[u8]) -> Result<()> {
            store()
                .lock()
                .expect("mock keyring store is not poisoned")
                .insert(self.key.clone(), secret.to_vec());
            Ok(())
        }

        fn get_secret(&self) -> Result<Vec<u8>> {
            store()
                .lock()
                .expect("mock keyring store is not poisoned")
                .get(&self.key)
                .cloned()
                .ok_or(Error::NoEntry)
        }

        fn delete_credential(&self) -> Result<()> {
            store()
                .lock()
                .expect("mock keyring store is not poisoned")
                .remove(&self.key)
                .map(|_| ())
                .ok_or(Error::NoEntry)
        }

        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    struct MockBuilder;

    impl fmt::Debug for MockBuilder {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter
                .debug_struct("MockBuilder")
                .finish_non_exhaustive()
        }
    }

    impl CredentialBuilderApi for MockBuilder {
        fn build(
            &self,
            _target: Option<&str>,
            service: &str,
            user: &str,
        ) -> Result<Box<Credential>> {
            Ok(Box::new(MockEntry {
                key: (service.to_owned(), user.to_owned()),
            }))
        }

        fn as_any(&self) -> &dyn Any {
            self
        }

        fn persistence(&self) -> CredentialPersistence {
            CredentialPersistence::ProcessOnly
        }
    }

    pub fn use_mock_keyring() {
        static INIT: OnceLock<()> = OnceLock::new();
        INIT.get_or_init(|| {
            keyring::set_default_credential_builder(Box::new(MockBuilder));
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_support::use_mock_keyring;

    #[test]
    fn setting_a_secret_succeeds_with_the_mock_backend() {
        use_mock_keyring();
        set_secret("authkestra-vault-test", "set-account", "fixture-secret").unwrap();
        assert_eq!(
            get_secret("authkestra-vault-test", "set-account").unwrap(),
            Some("fixture-secret".to_owned())
        );
    }

    #[test]
    fn missing_secret_maps_no_entry_to_none() {
        use_mock_keyring();
        assert_eq!(
            get_secret("authkestra-vault-test", "missing-account").unwrap(),
            None
        );
    }

    #[test]
    fn deleting_a_missing_secret_maps_no_entry_to_ok() {
        use_mock_keyring();
        delete_secret("authkestra-vault-test", "missing-account").unwrap();
    }
}
