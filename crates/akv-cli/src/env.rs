//! `.env` loading and transient OS keyring reference resolution.
//!
//! Zero-leakage invariant: raw secret values live only in the returned
//! environment map and are never formatted into errors or logs.

use std::collections::BTreeMap;
use std::ffi::OsString;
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
    #[error("cannot read env file {path}: {reason}")]
    EnvFileRead { path: PathBuf, reason: String },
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

/// Convert `dotenvy::Error` into a redacted message that never prints raw env
/// file lines or secret values.
fn sanitize_dotenv_error(error: dotenvy::Error) -> String {
    match error {
        dotenvy::Error::LineParse(_, index) => {
            format!("syntax error near character offset {index} (line content redacted)")
        }
        dotenvy::Error::Io(io_err) => io_err.to_string(),
        dotenvy::Error::EnvVar(_) => "environment variable substitution error".to_owned(),
        _ => "invalid env file syntax (content redacted)".to_owned(),
    }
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
/// when present. Passing `None` for `default_path` disables implicit dotenv
/// loading.
pub fn load_dotenv_entries(
    env_file: Option<&Path>,
    default_path: Option<&Path>,
) -> Result<Vec<(String, String)>, EnvError> {
    let path = match env_file {
        Some(explicit) => explicit,
        None => match default_path {
            Some(path) if path.exists() => path,
            _ => return Ok(Vec::new()),
        },
    };

    let iter = dotenvy::from_path_iter(path).map_err(|source| EnvError::EnvFileRead {
        path: path.to_path_buf(),
        reason: sanitize_dotenv_error(source),
    })?;

    let mut entries = Vec::new();
    for item in iter {
        let pair = item.map_err(|source| EnvError::EnvFileRead {
            path: path.to_path_buf(),
            reason: sanitize_dotenv_error(source),
        })?;
        entries.push(pair);
    }
    Ok(entries)
}

/// Merge `base_env` and `dotenv_entries` (with `.env` entries taking
/// precedence) and resolve every UTF-8 `keyring://` or `akv://` value from the
/// OS keyring in memory. Non-UTF-8 inherited entries are preserved untouched.
pub fn resolve_env_os<I>(
    base_env: I,
    dotenv_entries: Vec<(String, String)>,
) -> Result<BTreeMap<OsString, OsString>, EnvError>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    let mut merged: BTreeMap<OsString, OsString> = base_env.into_iter().collect();
    for (key, value) in dotenv_entries {
        merged.insert(OsString::from(key), OsString::from(value));
    }

    let mut resolved = BTreeMap::new();
    for (key, value) in merged {
        let Some(text) = value.to_str() else {
            resolved.insert(key, value);
            continue;
        };

        let env_var = || key.to_string_lossy().into_owned();
        match parse_secret_ref(text) {
            Ok(None) => {
                resolved.insert(key, value);
            }
            Err(()) => return Err(EnvError::InvalidReference { env_var: env_var() }),
            Ok(Some(secret_ref)) => {
                let secret = authkestra_vault_core::keyring_store::get_secret(
                    &secret_ref.service,
                    &secret_ref.account,
                )
                .map_err(|source| EnvError::Keyring {
                    env_var: env_var(),
                    service: secret_ref.service.clone(),
                    account: secret_ref.account.clone(),
                    source,
                })?;

                match secret {
                    Some(secret_value) => {
                        resolved.insert(key, OsString::from(secret_value));
                    }
                    None => {
                        return Err(EnvError::MissingSecret {
                            env_var: env_var(),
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

#[cfg(test)]
pub fn resolve_env<I>(
    base_env: I,
    dotenv_entries: Vec<(String, String)>,
) -> Result<BTreeMap<String, String>, EnvError>
where
    I: IntoIterator<Item = (String, String)>,
{
    let os_base = base_env
        .into_iter()
        .map(|(key, value)| (OsString::from(key), OsString::from(value)));
    resolve_env_os(os_base, dotenv_entries).map(|map| {
        map.into_iter()
            .map(|(key, value)| {
                (
                    key.into_string().expect("UTF-8 test key"),
                    value.into_string().expect("UTF-8 test value"),
                )
            })
            .collect()
    })
}
