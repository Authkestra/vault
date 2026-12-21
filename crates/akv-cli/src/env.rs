//! `.env` loading and transient OS keyring reference resolution.
//!
//! Zero-leakage invariant: raw secret values live only in the returned
//! environment map and are never formatted into errors or logs.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use authkestra_vault_core::KeyringError;
use thiserror::Error;

/// Parsed reference pointing to an entry in the OS keyring.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecretRef {
    pub service: String,
    pub account: String,
}

#[derive(Debug, Error)]
pub enum EnvError {
    #[error("cannot read env file {path}: {source}")]
    EnvFileRead {
        path: PathBuf,
        source: dotenvy::Error,
    },
    #[error(
        "environment variable '{env_var}' has an invalid keyring reference; expected keyring://<service>/<account> or akv://<service>/<account>"
    )]
    InvalidReference { env_var: String },
    #[error(
        "missing OS keyring entry for '{env_var}' (service '{service}', account '{account}'). Store it with: akv set {account} --service {service}"
    )]
    MissingSecret {
        env_var: String,
        service: String,
        account: String,
    },
    #[error(
        "cannot read OS keyring entry for '{env_var}' (service '{service}', account '{account}'): {source}"
    )]
    Keyring {
        env_var: String,
        service: String,
        account: String,
        source: KeyringError,
    },
}

/// Parse a `keyring://<service>/<account>` or `akv://<service>/<account>` URI.
///
/// Returns `Ok(None)` when `value` does not start with a supported scheme, and
/// `Err(())` when it uses a supported scheme with a missing service or account.
pub fn parse_secret_ref(value: &str) -> Result<Option<SecretRef>, ()> {
    let Some(rest) = value
        .strip_prefix("keyring://")
        .or_else(|| value.strip_prefix("akv://"))
    else {
        return Ok(None);
    };

    let Some((service, account)) = rest.split_once('/') else {
        return Err(());
    };

    if service.trim().is_empty() || account.trim().is_empty() {
        return Err(());
    }

    Ok(Some(SecretRef {
        service: service.to_owned(),
        account: account.to_owned(),
    }))
}

/// Load key/value pairs from an explicit `--env-file` or from `default_path`
/// when present.
pub fn load_dotenv_entries(
    env_file: Option<&Path>,
    default_path: &Path,
) -> Result<Vec<(String, String)>, EnvError> {
    let path = match env_file {
        Some(explicit) => explicit,
        None if default_path.exists() => default_path,
        None => return Ok(Vec::new()),
    };

    let iter = dotenvy::from_path_iter(path).map_err(|source| EnvError::EnvFileRead {
        path: path.to_path_buf(),
        source,
    })?;

    let mut entries = Vec::new();
    for item in iter {
        let pair = item.map_err(|source| EnvError::EnvFileRead {
            path: path.to_path_buf(),
            source,
        })?;
        entries.push(pair);
    }
    Ok(entries)
}

/// Merge `base_env` and `dotenv_entries` (with `.env` entries taking
/// precedence) and resolve every `keyring://` or `akv://` value from the OS
/// keyring in memory.
pub fn resolve_env<I>(
    base_env: I,
    dotenv_entries: Vec<(String, String)>,
) -> Result<BTreeMap<String, String>, EnvError>
where
    I: IntoIterator<Item = (String, String)>,
{
    let mut merged: BTreeMap<String, String> = base_env.into_iter().collect();
    for (key, value) in dotenv_entries {
        merged.insert(key, value);
    }

    let mut resolved = BTreeMap::new();
    for (key, value) in merged {
        match parse_secret_ref(&value) {
            Ok(None) => {
                resolved.insert(key, value);
            }
            Err(()) => return Err(EnvError::InvalidReference { env_var: key }),
            Ok(Some(secret_ref)) => {
                let secret = authkestra_vault_core::keyring_store::get_secret(
                    &secret_ref.service,
                    &secret_ref.account,
                )
                .map_err(|source| EnvError::Keyring {
                    env_var: key.clone(),
                    service: secret_ref.service.clone(),
                    account: secret_ref.account.clone(),
                    source,
                })?;

                match secret {
                    Some(secret_value) => {
                        resolved.insert(key, secret_value);
                    }
                    None => {
                        return Err(EnvError::MissingSecret {
                            env_var: key,
                            service: secret_ref.service,
                            account: secret_ref.account,
                        });
                    }
                }
            }
        }
    }

    Ok(resolved)
}
