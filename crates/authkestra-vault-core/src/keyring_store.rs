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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Once;

    static MOCK_KEYRING: Once = Once::new();

    fn use_mock_keyring() {
        MOCK_KEYRING.call_once(|| {
            keyring::set_default_credential_builder(keyring::mock::default_credential_builder());
        });
    }

    #[test]
    fn setting_a_secret_succeeds_with_the_mock_backend() {
        use_mock_keyring();
        set_secret("authkestra-vault-test", "set-account", "fixture-secret").unwrap();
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
