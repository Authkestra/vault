//! `akv` CLI runner: injects OS keyring secrets into child processes in
//! memory, manages keyring entries, and runs masked secret scans.

mod env;
mod tty;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use authkestra_vault_core::{DEFAULT_KEYRING_SERVICE, Finding, ScanConfig, Severity};
use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(name = "akv", version, about = "Local secret manager and env runner")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run a command with keyring:// and akv:// references resolved in memory.
    Run {
        /// Path to a .env file (defaults to ./.env if present).
        #[arg(long, value_name = "PATH")]
        env_file: Option<PathBuf>,
        /// Do not load the default ./.env file; explicit --env-file still applies.
        #[arg(long)]
        no_dotenv: bool,
        /// Command and arguments to execute.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Store a secret in the OS keyring from stdin or a hidden prompt.
    Set {
        /// Keyring account name (for example, OPENAI_API_KEY).
        account: String,
        /// OS keyring service name.
        #[arg(long, default_value = DEFAULT_KEYRING_SERVICE)]
        service: String,
    },
    /// Delete a secret entry from the OS keyring.
    Delete {
        /// Keyring account name.
        account: String,
        /// OS keyring service name.
        #[arg(long, default_value = DEFAULT_KEYRING_SERVICE)]
        service: String,
    },
    /// Scan directories for exposed secrets and print a masked summary.
    Scan {
        /// Directories to scan (defaults to the current directory).
        paths: Vec<PathBuf>,
    },
}

fn main() {
    let cli = Cli::parse();
    let code = match dispatch(cli.command) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("akv: {error}");
            1
        }
    };
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    if code != 0 {
        std::process::exit(code);
    }
}

fn dispatch(command: Commands) -> Result<i32, Box<dyn std::error::Error>> {
    match command {
        Commands::Run {
            env_file,
            no_dotenv,
            command,
        } => run_command(env_file.as_deref(), no_dotenv, &command),
        Commands::Set { account, service } => {
            set_command(&service, &account)?;
            Ok(0)
        }
        Commands::Delete { account, service } => {
            delete_command(&service, &account)?;
            Ok(0)
        }
        Commands::Scan { paths } => {
            scan_command(paths)?;
            Ok(0)
        }
    }
}

fn run_command(
    env_file: Option<&Path>,
    no_dotenv: bool,
    command: &[String],
) -> Result<i32, Box<dyn std::error::Error>> {
    let (program, args) = command
        .split_first()
        .ok_or("missing command to execute after '--'")?;

    let default_env = (!no_dotenv).then_some(Path::new(".env"));
    let dotenv_entries = env::load_dotenv_entries(env_file, default_env)?;
    let resolved = env::resolve_env_os(std::env::vars_os(), dotenv_entries)?;

    let status = Command::new(program)
        .args(args)
        .envs(&resolved)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .map_err(|error| format!("failed to execute '{program}': {error}"))?;

    Ok(exit_code_from_status(status))
}

fn exit_code_from_status(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }

    1
}

fn set_command(service: &str, account: &str) -> Result<(), Box<dyn std::error::Error>> {
    let secret = tty::read_secret(service, account)?;
    authkestra_vault_core::keyring_store::set_secret(service, account, &secret)?;
    println!("Stored secret in OS keyring: keyring://{service}/{account}");
    Ok(())
}

fn delete_command(service: &str, account: &str) -> Result<(), Box<dyn std::error::Error>> {
    authkestra_vault_core::keyring_store::delete_secret(service, account)?;
    println!("Deleted keyring entry: keyring://{service}/{account}");
    Ok(())
}

fn scan_command(paths: Vec<PathBuf>) -> Result<(), Box<dyn std::error::Error>> {
    let roots = if paths.is_empty() {
        vec![".".to_owned()]
    } else {
        paths
            .into_iter()
            .map(|path| path.to_string_lossy().into_owned())
            .collect()
    };

    let config = ScanConfig {
        roots,
        ..ScanConfig::default()
    };

    let mut high = 0usize;
    let mut medium = 0usize;
    let mut low = 0usize;

    let total = authkestra_vault_core::scanner::scan_directories(&config, |finding| {
        match finding.severity {
            Severity::High => high += 1,
            Severity::Medium => medium += 1,
            Severity::Low => low += 1,
        }
        println!("{}", format_finding_line(&finding));
    })?;

    if total == 0 {
        println!("No exposed secrets found.");
    } else {
        println!("Found {total} exposed secret(s) ({high} high, {medium} medium, {low} low).");
    }
    Ok(())
}

fn format_finding_line(finding: &Finding) -> String {
    let severity = match finding.severity {
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Low => "LOW",
    };

    let location = match finding.line_number {
        Some(line) => format!("{}:{line}", finding.file_path),
        None => finding.file_path.clone(),
    };

    let mut parts = vec![format!("[{severity}]"), location];
    if let Some(key_name) = &finding.key_name {
        parts.push(key_name.clone());
    }
    parts.push(format!("({})", finding.rule_id));
    parts.push(finding.masked_preview.clone());

    if finding.is_git_tracked {
        parts.push("[git-tracked]".to_owned());
    } else if !finding.is_git_ignored {
        parts.push("[unignored]".to_owned());
    }

    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use authkestra_vault_core::FindingCategory;
    use authkestra_vault_core::keyring_store::set_secret;
    use authkestra_vault_core::keyring_store::test_support::use_mock_keyring;
    use env::{EnvError, load_dotenv_entries, parse_secret_ref, resolve_env};
    use std::fs;
    use std::io::Cursor;

    #[test]
    fn resolves_akv_and_legacy_authkestra_vault_refs_from_dotenv() {
        use_mock_keyring();
        set_secret("akv", "TEST_KEY", "akv-secret-value-1").unwrap();
        set_secret("authkestra-vault", "TEST_KEY", "legacy-secret-value-2").unwrap();
        set_secret("akv", "AKV_SCHEME_KEY", "akv-scheme-secret-3").unwrap();

        let directory = tempfile::tempdir().unwrap();
        let env_file = directory.path().join(".env");
        fs::write(
            &env_file,
            concat!(
                "NEW_KEY=keyring://akv/TEST_KEY\n",
                "LEGACY_KEY=keyring://authkestra-vault/TEST_KEY\n",
                "AKV_SCHEME=akv://akv/AKV_SCHEME_KEY\n",
                "PLAIN_VAR=hello-world\n",
                "QUOTED_VAR=\"keep me\"\n",
            ),
        )
        .unwrap();

        let entries = load_dotenv_entries(Some(&env_file), Some(Path::new(".env"))).unwrap();
        let base_env = vec![("BASE_PLAIN".to_owned(), "stays-untouched".to_owned())];
        let resolved = resolve_env(base_env, entries).unwrap();

        assert_eq!(
            resolved.get("NEW_KEY").map(String::as_str),
            Some("akv-secret-value-1")
        );
        assert_eq!(
            resolved.get("LEGACY_KEY").map(String::as_str),
            Some("legacy-secret-value-2")
        );
        assert_eq!(
            resolved.get("AKV_SCHEME").map(String::as_str),
            Some("akv-scheme-secret-3")
        );
        assert_eq!(
            resolved.get("PLAIN_VAR").map(String::as_str),
            Some("hello-world")
        );
        assert_eq!(
            resolved.get("QUOTED_VAR").map(String::as_str),
            Some("keep me")
        );
        assert_eq!(
            resolved.get("BASE_PLAIN").map(String::as_str),
            Some("stays-untouched")
        );
    }

    #[test]
    fn resolves_existing_process_env_vars_and_leaves_plain_vars_alone() {
        use_mock_keyring();
        set_secret("akv", "ENV_KEY", "process-env-secret").unwrap();

        let base_env = vec![
            (
                "EXISTING_SECRET".to_owned(),
                "keyring://akv/ENV_KEY".to_owned(),
            ),
            ("EXISTING_PLAIN".to_owned(), "unchanged".to_owned()),
        ];

        let resolved = resolve_env(base_env, Vec::new()).unwrap();
        assert_eq!(
            resolved.get("EXISTING_SECRET").map(String::as_str),
            Some("process-env-secret")
        );
        assert_eq!(
            resolved.get("EXISTING_PLAIN").map(String::as_str),
            Some("unchanged")
        );
    }

    #[test]
    fn missing_keyring_entry_returns_clear_error_without_leaking_values() {
        use_mock_keyring();
        let known_secret = "super-sensitive-value-9999";
        set_secret("akv", "KNOWN_KEY", known_secret).unwrap();

        let directory = tempfile::tempdir().unwrap();
        let env_file = directory.path().join(".env");
        fs::write(
            &env_file,
            "KNOWN_SECRET=keyring://akv/KNOWN_KEY\nMISSING_KEY=keyring://akv/DOES_NOT_EXIST\n",
        )
        .unwrap();

        let entries = load_dotenv_entries(Some(&env_file), Some(Path::new(".env"))).unwrap();
        let error = resolve_env(Vec::new(), entries).unwrap_err();

        match &error {
            EnvError::MissingSecret {
                env_var,
                service,
                account,
            } => {
                assert_eq!(env_var, "MISSING_KEY");
                assert_eq!(service, "akv");
                assert_eq!(account, "DOES_NOT_EXIST");
            }
            other => panic!("expected MissingSecret, got {other:?}"),
        }

        let message = error.to_string();
        assert!(message.contains("MISSING_KEY"));
        assert!(message.contains("akv"));
        assert!(message.contains("DOES_NOT_EXIST"));
        assert!(!message.contains(known_secret));
    }

    #[test]
    fn rejects_malformed_secret_references() {
        assert_eq!(parse_secret_ref("keyring://akv/"), Err(()));
        assert_eq!(parse_secret_ref("akv://only-service"), Err(()));
        assert_eq!(parse_secret_ref("keyring:///ACCOUNT"), Err(()));
        assert_eq!(parse_secret_ref("plain-value"), Ok(None));

        let error = resolve_env(
            vec![("BAD_REF".to_owned(), "keyring://akv/".to_owned())],
            Vec::new(),
        )
        .unwrap_err();
        assert!(matches!(error, EnvError::InvalidReference { .. }));
        assert!(error.to_string().contains("BAD_REF"));
    }

    #[test]
    fn load_dotenv_handles_missing_default_vs_explicit_env_file() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("does-not-exist.env");

        let default_entries = load_dotenv_entries(None, Some(&missing)).unwrap();
        assert!(default_entries.is_empty());

        let disabled_entries = load_dotenv_entries(None, None).unwrap();
        assert!(disabled_entries.is_empty());

        let explicit_error = load_dotenv_entries(Some(&missing), Some(&missing)).unwrap_err();
        assert!(matches!(explicit_error, EnvError::EnvFileRead { .. }));
    }

    #[test]
    fn parses_cli_subcommands_with_akv_defaults() {
        let run_cli = Cli::try_parse_from([
            "akv",
            "run",
            "--env-file",
            "custom.env",
            "--",
            "cmd",
            "--flag",
            "val",
        ])
        .unwrap();
        match run_cli.command {
            Commands::Run {
                env_file,
                no_dotenv,
                command,
            } => {
                assert_eq!(env_file, Some(PathBuf::from("custom.env")));
                assert!(!no_dotenv);
                assert_eq!(command, vec!["cmd", "--flag", "val"]);
            }
            other => panic!("expected Run, got {other:?}"),
        }

        let no_dotenv_cli =
            Cli::try_parse_from(["akv", "run", "--no-dotenv", "--", "cmd"]).unwrap();
        match no_dotenv_cli.command {
            Commands::Run {
                env_file,
                no_dotenv,
                command,
            } => {
                assert_eq!(env_file, None);
                assert!(no_dotenv);
                assert_eq!(command, vec!["cmd"]);
            }
            other => panic!("expected Run, got {other:?}"),
        }

        let set_cli = Cli::try_parse_from(["akv", "set", "MY_KEY"]).unwrap();
        match set_cli.command {
            Commands::Set { account, service } => {
                assert_eq!(account, "MY_KEY");
                assert_eq!(service, "akv");
            }
            other => panic!("expected Set, got {other:?}"),
        }

        let delete_cli =
            Cli::try_parse_from(["akv", "delete", "MY_KEY", "--service", "custom"]).unwrap();
        match delete_cli.command {
            Commands::Delete { account, service } => {
                assert_eq!(account, "MY_KEY");
                assert_eq!(service, "custom");
            }
            other => panic!("expected Delete, got {other:?}"),
        }

        let scan_cli = Cli::try_parse_from(["akv", "scan", "path1", "path2"]).unwrap();
        match scan_cli.command {
            Commands::Scan { paths } => {
                assert_eq!(paths, vec![PathBuf::from("path1"), PathBuf::from("path2")]);
            }
            other => panic!("expected Scan, got {other:?}"),
        }
    }

    #[test]
    fn read_secret_from_reader_trims_newline_and_rejects_empty() {
        let secret = tty::read_secret_from_reader(Cursor::new("my-secret\r\n")).unwrap();
        assert_eq!(secret, "my-secret");

        let error = tty::read_secret_from_reader(Cursor::new("\n")).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn format_finding_line_includes_metadata_and_only_masked_preview() {
        let raw_secret = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx";
        let finding = Finding {
            id: "finding-1".to_owned(),
            fingerprint: "deadbeef".to_owned(),
            file_path: ".env".to_owned(),
            line_number: Some(4),
            key_name: Some("OPENAI_API_KEY".to_owned()),
            masked_preview: "sk-proj...UvWx".to_owned(),
            rule_id: "openai-key".to_owned(),
            severity: Severity::High,
            category: FindingCategory::HardcodedSecret,
            is_git_ignored: false,
            is_git_tracked: false,
            snoozed: false,
        };

        let line = format_finding_line(&finding);
        assert!(line.contains("[HIGH]"));
        assert!(line.contains(".env:4"));
        assert!(line.contains("OPENAI_API_KEY"));
        assert!(line.contains("(openai-key)"));
        assert!(line.contains("sk-proj...UvWx"));
        assert!(line.contains("[unignored]"));
        assert!(!line.contains(raw_secret));
    }

    #[test]
    fn dotenv_parse_error_redacts_raw_secret_value() {
        let directory = tempfile::tempdir().unwrap();
        let env_file = directory.path().join(".env");
        let leaked_secret = "super-secret-syntax-leak";
        fs::write(&env_file, format!("API_KEY={leaked_secret} trailing\n")).unwrap();

        let error = load_dotenv_entries(Some(&env_file), Some(Path::new(".env"))).unwrap_err();
        assert!(matches!(error, EnvError::EnvFileRead { .. }));
        let message = error.to_string();
        assert!(message.contains(&env_file.to_string_lossy().into_owned()));
        assert!(message.contains("offset"));
        assert!(!message.contains(leaked_secret));
    }

    #[cfg(unix)]
    #[test]
    fn resolve_env_os_preserves_non_utf8_inherited_entries() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        use_mock_keyring();
        set_secret("akv", "OS_ENV_TEST_KEY", "resolved-os-secret").unwrap();

        let raw_non_utf8 = OsString::from_vec(vec![0xff, 0xfe, b'x']);
        let base_env = vec![
            (OsString::from("RAW_BYTES"), raw_non_utf8.clone()),
            (
                OsString::from("RESOLVED_KEY"),
                OsString::from("keyring://akv/OS_ENV_TEST_KEY"),
            ),
        ];

        let resolved = env::resolve_env_os(base_env, Vec::new()).unwrap();
        assert_eq!(
            resolved.get(&OsString::from("RAW_BYTES")),
            Some(&raw_non_utf8)
        );
        assert_eq!(
            resolved.get(&OsString::from("RESOLVED_KEY")),
            Some(&OsString::from("resolved-os-secret"))
        );
    }
}
