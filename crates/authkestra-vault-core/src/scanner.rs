//! Scoped directory scanner.
//!
//! The scanner walks only the roots the user selected, includes hidden files
//! (`.env`, `.claude`, `.mcp.json`, `~/.ssh`) and deliberately ignores Git's
//! own ignore rules so that exposed `.env` files are still reported. Noisy
//! generated directories, oversized files and binaries are skipped.
//!
//! The legacy [`scan`] / [`ScanOptions`] / [`ScanError`] API is retained for
//! the pre-plan desktop shell until Phase 5 migrates it to
//! [`scan_directories`].

use std::collections::HashSet;
use std::fs;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;

use ignore::WalkBuilder;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::detector::{
    Finding as LegacyFinding, detect_line as legacy_detect_line, make_env_finding,
    scope_fingerprint,
};
use crate::models::{Finding, ScanConfig, Severity};
use crate::rules::FileKind;

/// Directories that are never worth scanning: generated output, dependency
/// trees and tool caches. The comparison is case-insensitive.
const SKIP_DIRECTORIES: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    ".venv",
    "venv",
    "__pycache__",
    ".cache",
];

const LEGACY_MAX_FILE_SIZE: u64 = 2 * 1024 * 1024;
const TEXT_EXTENSIONS: &[&str] = &[
    "env",
    "json",
    "toml",
    "yaml",
    "yml",
    "ini",
    "conf",
    "properties",
    "pem",
    "txt",
    "sh",
    "bash",
    "zsh",
    "js",
    "jsx",
    "ts",
    "tsx",
    "py",
    "rb",
    "go",
    "rs",
    "java",
    "php",
];

#[derive(Clone, Debug)]
pub struct ScanOptions {
    pub roots: Vec<PathBuf>,
    pub max_file_size: u64,
}

impl ScanOptions {
    pub fn new(roots: Vec<PathBuf>) -> Self {
        Self {
            roots,
            max_file_size: LEGACY_MAX_FILE_SIZE,
        }
    }
}

#[derive(Debug, Error)]
pub enum ScanError {
    #[error("scan requires at least one root directory")]
    NoRoots,
    #[error("scan root does not exist or is not a directory: {0}")]
    InvalidRoot(PathBuf),
    #[error("cannot walk scan root: {0}")]
    Walk(#[from] ignore::Error),
    #[error("cannot read file {path}: {source}")]
    ReadFile {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("cannot check whether environment file is ignored by Git: {0}")]
    GitCheck(std::io::Error),
    #[error(
        "Git could not determine ignore status for environment file: {path} (exit code {status:?})"
    )]
    GitCheckStatus { path: PathBuf, status: Option<i32> },
}

/// Classify a path as one of the file kinds the detection rules understand.
///
/// Returns `None` for files the scanner should not inspect.
pub fn classify_file(path: &Path) -> Option<FileKind> {
    let file_name = path.file_name()?.to_string_lossy().to_ascii_lowercase();

    if file_name.starts_with(".env") {
        let is_example = ["example", "sample", "template"]
            .iter()
            .any(|marker| file_name.contains(marker));
        return Some(if is_example {
            FileKind::EnvExample
        } else {
            FileKind::Env
        });
    }

    if file_name == ".mcp.json"
        || file_name == "claude_desktop_config.json"
        || (file_name == "settings.json" && has_ancestor_directory(path, ".claude"))
    {
        return Some(FileKind::AgentConfig);
    }

    if (file_name == "credentials" && has_ancestor_directory(path, ".aws")) {
        return Some(FileKind::Generic);
    }

    // Extensionless SSH private keys (`~/.ssh/id_rsa`, `id_ed25519`,
    // `id_ecdsa`, `id_dsa`); their `.pub` companions are public material.
    if file_name.starts_with("id_") && !file_name.ends_with(".pub") {
        return Some(FileKind::Generic);
    }

    let extension = path.extension()?.to_string_lossy().to_ascii_lowercase();
    if matches!(
        extension.as_str(),
        "json" | "toml" | "yaml" | "yml" | "pem" | "key"
    ) {
        return Some(FileKind::Generic);
    }

    None
}

/// Scan every configured root and stream each finding to `on_finding`.
///
/// Returns the total number of findings. Individual unreadable, oversized and
/// binary files are skipped instead of aborting the scan; configuration
/// problems (no roots, missing roots) are reported as [`ScanError`].
pub fn scan_directories<F>(config: &ScanConfig, mut on_finding: F) -> Result<usize, ScanError>
where
    F: FnMut(Finding),
{
    if config.roots.is_empty() {
        return Err(ScanError::NoRoots);
    }

    let roots: Vec<PathBuf> = config.roots.iter().map(PathBuf::from).collect();
    for root in &roots {
        if !root.is_dir() {
            return Err(ScanError::InvalidRoot(root.clone()));
        }
    }

    let mut total = 0usize;
    let mut seen_files = HashSet::new();

    for root in &roots {
        let walker = WalkBuilder::new(root)
            .hidden(false)
            .git_ignore(false)
            .git_global(false)
            .git_exclude(false)
            .ignore(false)
            .filter_entry(|entry| {
                !entry
                    .file_type()
                    .is_some_and(|file_type| file_type.is_dir())
                    || !is_skipped_directory(entry.file_name())
            })
            .build();

        for entry in walker {
            // A permission error in one subtree should not abort the scan.
            let Ok(entry) = entry else {
                continue;
            };
            if !entry
                .file_type()
                .is_some_and(|file_type| file_type.is_file())
            {
                continue;
            }

            let path = entry.path();
            let Some(file_kind) = classify_file(path) else {
                continue;
            };
            if !seen_files.insert(path.to_path_buf()) {
                continue;
            }

            let Ok(metadata) = fs::metadata(path) else {
                continue;
            };
            if metadata.len() > config.max_file_size_bytes {
                continue;
            }

            let Ok(file) = fs::File::open(path) else {
                continue;
            };
            let mut reader = BufReader::new(file);

            // Binary files are detected with the same 512-byte prefix rule as
            // most text tools: a NUL byte means "not a text secret store".
            let mut prefix = [0u8; 512];
            let Ok(bytes_read) = reader.read(&mut prefix) else {
                continue;
            };
            if prefix[..bytes_read].contains(&0) {
                continue;
            }
            if reader.seek(SeekFrom::Start(0)).is_err() {
                continue;
            }

            let file_path = path.to_string_lossy().into_owned();
            let mut git_ignored = None;
            for (index, line) in reader.lines().enumerate() {
                let Ok(line) = line else {
                    continue;
                };

                for rule_match in crate::rules::detect_line(&line, file_kind) {
                    let line_number = index + 1;
                    let id = sha256_hex(&format!(
                        "{}:{}:{}",
                        file_path, line_number, rule_match.rule_id
                    ));
                    let is_git_ignored =
                        *git_ignored.get_or_insert_with(|| crate::git::check_git_ignored(path));

                    // An unignored `.env` file is materially worse than the
                    // same secret in a scratch file: it is one `git add` away
                    // from being published.
                    let severity = if file_kind == FileKind::Env && !is_git_ignored {
                        Severity::High
                    } else {
                        rule_match.severity
                    };

                    on_finding(Finding {
                        id,
                        fingerprint: rule_match.fingerprint,
                        file_path: file_path.clone(),
                        line_number: Some(line_number),
                        key_name: rule_match.key_name,
                        masked_preview: rule_match.masked_preview,
                        rule_id: rule_match.rule_id.to_owned(),
                        severity,
                        category: rule_match.category,
                        is_git_ignored,
                        snoozed: false,
                    });
                    total += 1;
                }
            }
        }
    }

    Ok(total)
}

/// Legacy scanner used by the pre-plan desktop shell.
///
/// It emits a dedicated `unignored-env-file` finding for exposed `.env`
/// files. New code should use [`scan_directories`].
pub fn scan<F>(options: &ScanOptions, mut on_finding: F) -> Result<(), ScanError>
where
    F: FnMut(LegacyFinding),
{
    if options.roots.is_empty() {
        return Err(ScanError::NoRoots);
    }
    for root in &options.roots {
        if !root.is_dir() {
            return Err(ScanError::InvalidRoot(root.clone()));
        }
    }

    let mut seen_files = std::collections::HashSet::new();
    for root in &options.roots {
        let walker = WalkBuilder::new(root)
            .hidden(false)
            .git_ignore(false)
            .git_global(false)
            .git_exclude(false)
            .ignore(false)
            .filter_entry(|entry| {
                let name = entry.file_name().to_string_lossy();
                !entry.file_type().is_some_and(|kind| kind.is_dir())
                    || !matches!(name.as_ref(), ".git" | "node_modules" | "target" | ".venv")
            })
            .build();

        for entry in walker {
            let entry = entry?;
            let path = entry.path();
            if !entry.file_type().is_some_and(|kind| kind.is_file())
                || !is_legacy_candidate(path)
                || !seen_files.insert(path.to_path_buf())
            {
                continue;
            }
            let metadata = fs::metadata(path).map_err(|source| ScanError::ReadFile {
                path: path.to_path_buf(),
                source,
            })?;
            if metadata.len() > options.max_file_size {
                continue;
            }
            let contents = match fs::read_to_string(path) {
                Ok(contents) => contents,
                Err(error) if error.kind() == std::io::ErrorKind::InvalidData => continue,
                Err(source) => {
                    return Err(ScanError::ReadFile {
                        path: path.to_path_buf(),
                        source,
                    });
                }
            };
            if is_environment_file(path) && is_unignored_env_in_repo(path)? {
                on_finding(make_env_finding(path));
            }
            for (index, line) in contents.lines().enumerate() {
                for mut finding in legacy_detect_line(line, path) {
                    finding.line = index as u64 + 1;
                    finding.fingerprint =
                        scope_fingerprint(&finding.fingerprint, path, finding.line);
                    on_finding(finding);
                }
            }
        }
    }
    Ok(())
}

fn sha256_hex(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

fn is_skipped_directory(name: &std::ffi::OsStr) -> bool {
    let name = name.to_string_lossy().to_ascii_lowercase();
    SKIP_DIRECTORIES.contains(&name.as_str())
}

fn has_ancestor_directory(path: &Path, directory_name: &str) -> bool {
    path.ancestors().skip(1).any(|ancestor| {
        ancestor
            .file_name()
            .is_some_and(|name| name.to_string_lossy().eq_ignore_ascii_case(directory_name))
    })
}

fn is_legacy_candidate(path: &Path) -> bool {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let lower = name.to_ascii_lowercase();
    lower.starts_with(".env")
        || matches!(
            lower.as_str(),
            ".mcp.json" | "claude_desktop_config.json" | "settings.json"
        )
        || path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|extension| {
                TEXT_EXTENSIONS.contains(&extension.to_ascii_lowercase().as_str())
            })
}

fn is_environment_file(path: &Path) -> bool {
    let name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    name.starts_with(".env")
        && ![".env.example", ".env.sample", ".env.template"]
            .iter()
            .any(|suffix| name == *suffix || name.starts_with(&format!("{suffix}.")))
}

fn is_unignored_env_in_repo(path: &Path) -> Result<bool, ScanError> {
    let Some(repo_root) = path
        .ancestors()
        .find(|ancestor| ancestor.join(".git").exists())
    else {
        return Ok(false);
    };
    let relative_path = path.strip_prefix(repo_root).unwrap_or(path);
    let status = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .arg("check-ignore")
        .arg("-q")
        .arg("--")
        .arg(relative_path)
        .status()
        .map_err(ScanError::GitCheck)?;
    match status.code() {
        Some(0) => Ok(false),
        Some(1) => Ok(true),
        status => Err(ScanError::GitCheckStatus {
            path: path.to_path_buf(),
            status,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan_config(root: &Path, max_file_size_bytes: u64) -> ScanConfig {
        ScanConfig {
            roots: vec![root.to_string_lossy().into_owned()],
            max_file_size_bytes,
        }
    }

    fn collect(config: &ScanConfig) -> (usize, Vec<Finding>) {
        let mut findings = Vec::new();
        let count = scan_directories(config, |finding| findings.push(finding)).unwrap();
        (count, findings)
    }

    #[test]
    fn classifies_env_example_agent_config_and_generic_files() {
        assert_eq!(classify_file(Path::new("/repo/.env")), Some(FileKind::Env));
        assert_eq!(
            classify_file(Path::new("/repo/.env.example")),
            Some(FileKind::EnvExample)
        );
        assert_eq!(
            classify_file(Path::new("/repo/.env.sample")),
            Some(FileKind::EnvExample)
        );
        assert_eq!(
            classify_file(Path::new("/repo/.env.TEMPLATE")),
            Some(FileKind::EnvExample)
        );
        assert_eq!(
            classify_file(Path::new("/repo/.mcp.json")),
            Some(FileKind::AgentConfig)
        );
        assert_eq!(
            classify_file(Path::new("/repo/claude_desktop_config.json")),
            Some(FileKind::AgentConfig)
        );
        assert_eq!(
            classify_file(Path::new("/home/user/.claude/settings.json")),
            Some(FileKind::AgentConfig)
        );
        assert_eq!(
            classify_file(Path::new("/home/user/.aws/credentials")),
            Some(FileKind::Generic)
        );
        assert_eq!(
            classify_file(Path::new("/home/user/.ssh/id_rsa")),
            Some(FileKind::Generic)
        );
        assert_eq!(
            classify_file(Path::new("/home/user/.ssh/id_ed25519")),
            Some(FileKind::Generic)
        );
        assert_eq!(
            classify_file(Path::new("/home/user/.ssh/id_ecdsa")),
            Some(FileKind::Generic)
        );
        assert_eq!(
            classify_file(Path::new("/home/user/.ssh/id_dsa")),
            Some(FileKind::Generic)
        );
        assert_eq!(
            classify_file(Path::new("/home/user/.ssh/id_ed25519.pub")),
            None
        );
        assert_eq!(
            classify_file(Path::new("/repo/config.yaml")),
            Some(FileKind::Generic)
        );
        assert_eq!(
            classify_file(Path::new("/repo/key.pem")),
            Some(FileKind::Generic)
        );
        assert_eq!(
            classify_file(Path::new("/repo/settings.json")),
            Some(FileKind::Generic)
        );
        assert_eq!(classify_file(Path::new("/repo/README.md")), None);
    }

    #[test]
    fn detects_extensionless_ssh_private_keys_and_ignores_public_keys() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let ssh_dir = root.join(".ssh");
        fs::create_dir_all(&ssh_dir).unwrap();

        let private_key = ssh_dir.join("id_ed25519");
        fs::write(
            &private_key,
            "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKEKEYDATA\n-----END OPENSSH PRIVATE KEY-----\n",
        )
        .unwrap();

        // Even if a `.pub` file contained a private-key header, it must be
        // ignored because public keys are not secret material.
        let public_key = ssh_dir.join("id_ed25519.pub");
        fs::write(&public_key, "-----BEGIN OPENSSH PRIVATE KEY-----\n").unwrap();

        assert_eq!(classify_file(&private_key), Some(FileKind::Generic));
        assert_eq!(classify_file(&public_key), None);

        let (count, findings) = collect(&scan_config(root, 1_048_576));

        assert_eq!(count, 1);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "private-key-header");
        assert_eq!(
            findings[0].category,
            crate::models::FindingCategory::PrivateKeyFile
        );
        assert_eq!(findings[0].file_path, private_key.to_string_lossy());
    }

    #[test]
    fn detects_unignored_env_files_in_git_repositories_with_high_severity() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        fs::create_dir(root.join(".git")).unwrap();
        fs::write(root.join(".env"), "CUSTOM_API_KEY=Ab9Kx3Qw8Lm2Tz6R5Vp8Yc\n").unwrap();

        let (count, findings) = collect(&scan_config(root, 1_048_576));

        assert_eq!(count, 1);
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert_eq!(finding.rule_id, "generic-env-secret");
        assert_eq!(
            finding.category,
            crate::models::FindingCategory::ExposedEnvFile
        );
        assert_eq!(finding.severity, Severity::High);
        assert!(!finding.is_git_ignored);
        assert!(!finding.snoozed);
        assert_eq!(finding.line_number, Some(1));
        assert_eq!(finding.key_name.as_deref(), Some("CUSTOM_API_KEY"));
        assert_eq!(finding.file_path, root.join(".env").to_string_lossy());
        assert_eq!(
            finding.id,
            sha256_hex(&format!("{}:1:generic-env-secret", finding.file_path))
        );
        assert_eq!(finding.id.len(), 64);
        assert!(!finding.masked_preview.contains("Ab9Kx3Qw8Lm2Tz6R5Vp8Yc"));
    }

    #[test]
    fn marks_gitignored_env_files_as_ignored() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        fs::create_dir(root.join(".git")).unwrap();
        fs::write(root.join(".gitignore"), ".env\n").unwrap();
        fs::write(root.join(".env"), "CUSTOM_API_KEY=Ab9Kx3Qw8Lm2Tz6R5Vp8Yc\n").unwrap();

        let (count, findings) = collect(&scan_config(root, 1_048_576));

        assert_eq!(count, 1);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].is_git_ignored);
        assert_eq!(findings[0].severity, Severity::Medium);
    }

    #[test]
    fn detects_hardcoded_tokens_in_mcp_json_as_agent_config_tokens() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        fs::write(
            root.join(".mcp.json"),
            r#"{"api_key": "Ab9Kx3Qw8Lm2Tz6R5Vp8Yc"}"#,
        )
        .unwrap();

        let (count, findings) = collect(&scan_config(root, 1_048_576));

        assert_eq!(count, 1);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "generic-env-secret");
        assert_eq!(
            findings[0].category,
            crate::models::FindingCategory::AgentConfigToken
        );
        assert_eq!(findings[0].severity, Severity::Medium);
    }

    #[test]
    fn skips_node_modules_directories() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let nested = root.join("node_modules").join("pkg");
        fs::create_dir_all(&nested).unwrap();
        fs::write(
            nested.join(".env"),
            "CUSTOM_API_KEY=Ab9Kx3Qw8Lm2Tz6R5Vp8Yc\n",
        )
        .unwrap();

        let (count, findings) = collect(&scan_config(root, 1_048_576));

        assert_eq!(count, 0);
        assert!(findings.is_empty());
    }

    #[test]
    fn skips_binary_files_without_error() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        fs::write(
            root.join("secrets.json"),
            b"\0{\"api_key\": \"Ab9Kx3Qw8Lm2Tz6R5Vp8Yc\"}\n",
        )
        .unwrap();

        let (count, findings) = collect(&scan_config(root, 1_048_576));

        assert_eq!(count, 0);
        assert!(findings.is_empty());
    }

    #[test]
    fn skips_files_larger_than_the_configured_limit() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        fs::write(root.join(".env"), "CUSTOM_API_KEY=Ab9Kx3Qw8Lm2Tz6R5Vp8Yc\n").unwrap();

        let (count, findings) = collect(&scan_config(root, 8));

        assert_eq!(count, 0);
        assert!(findings.is_empty());
    }

    #[test]
    fn scans_hidden_env_files_and_reports_each_finding_as_found() {
        let directory = tempfile::tempdir().unwrap();
        let env_path = directory.path().join(".env");
        fs::write(&env_path, "API_KEY=sk_live_1234567890abcdef\n").unwrap();

        let mut findings = Vec::new();
        scan(
            &ScanOptions::new(vec![directory.path().to_path_buf()]),
            |finding| {
                findings.push(finding);
            },
        )
        .unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 1);
        assert_eq!(findings[0].severity, crate::detector::Severity::High);
    }

    #[test]
    fn legacy_scan_emits_unignored_env_file_finding_for_git_repositories() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        Command::new("git")
            .arg("init")
            .arg("-q")
            .arg(root)
            .status()
            .unwrap();
        fs::write(root.join(".env"), "PORT=8080\n").unwrap();
        fs::write(root.join(".gitignore"), ".env\n").unwrap();

        let mut findings = Vec::new();
        scan(&ScanOptions::new(vec![root.to_path_buf()]), |finding| {
            findings.push(finding);
        })
        .unwrap();
        assert!(findings.is_empty());

        fs::write(root.join(".gitignore"), "target/\n").unwrap();
        scan(&ScanOptions::new(vec![root.to_path_buf()]), |finding| {
            findings.push(finding);
        })
        .unwrap();
        assert!(
            findings
                .iter()
                .any(|finding| finding.rule_id == "unignored-env-file")
        );
    }

    #[test]
    fn legacy_scan_does_not_report_example_env_files_as_exposed() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        Command::new("git")
            .arg("init")
            .arg("-q")
            .arg(root)
            .status()
            .unwrap();
        fs::write(root.join(".env.example"), "PORT=8080\n").unwrap();

        let mut findings = Vec::new();
        scan(&ScanOptions::new(vec![root.to_path_buf()]), |finding| {
            findings.push(finding);
        })
        .unwrap();
        assert!(
            findings
                .iter()
                .all(|finding| finding.rule_id != "unignored-env-file")
        );
    }
}
