//! Scoped directory scanner.
//!
//! The scanner walks only the roots the user selected, includes hidden files
//! (`.env`, `.claude`, `.mcp.json`, `~/.ssh`) and deliberately ignores Git's
//! own ignore rules so that exposed `.env` files are still reported. Noisy
//! generated directories, oversized files and binaries are skipped.

use std::collections::HashSet;
use std::fs;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use ignore::WalkBuilder;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::models::{Finding, ScanConfig, Severity};
use crate::rules::FileKind;

/// Directories that are never worth scanning: generated output, dependency
/// trees and tool caches. The comparison is case-insensitive.
const SKIP_DIRECTORIES: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".turbo",
    ".next",
    ".nuxt",
    ".cache",
    ".parcel-cache",
    ".vite",
    ".svelte-kit",
    ".gradle",
    "dist",
    "build",
    "out",
    "coverage",
    "__pycache__",
    ".venv",
    "venv",
];

#[derive(Debug, Error)]
pub enum ScanError {
    #[error("scan requires at least one root directory")]
    NoRoots,
    #[error("scan root does not exist or is not a directory: {0}")]
    InvalidRoot(PathBuf),
    #[error("scan confinement root does not exist or is not a directory: {0}")]
    InvalidConfinementRoot(PathBuf),
    #[error("scan root is outside the confinement boundary: {0}")]
    RootOutsideConfinement(PathBuf),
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
    let raw_name = path.file_name()?.to_string_lossy().to_ascii_lowercase();
    let file_name = raw_name.strip_suffix(".bak").unwrap_or(&raw_name);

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

    if file_name == "credentials" && has_ancestor_directory(path, ".aws") {
        return Some(FileKind::Generic);
    }

    // Extensionless SSH private keys (`~/.ssh/id_rsa`, `id_ed25519`,
    // `id_ecdsa`, `id_dsa`); their `.pub` companions are public material.
    if file_name.starts_with("id_") && !file_name.ends_with(".pub") {
        return Some(FileKind::Generic);
    }

    let extension = Path::new(file_name)
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or_default();
    if matches!(extension, "json" | "toml" | "yaml" | "yml" | "pem" | "key") {
        return Some(FileKind::Generic);
    }

    None
}

/// Scan every configured root and stream each finding to `on_finding`.
///
/// Returns the total number of findings. Individual unreadable, oversized and
/// binary files are skipped instead of aborting the scan; configuration
/// problems (no roots, missing roots) are reported as [`ScanError`].
pub fn scan_directories<F>(config: &ScanConfig, on_finding: F) -> Result<usize, ScanError>
where
    F: FnMut(Finding),
{
    scan_directories_impl(config, None, on_finding)
}

/// Scan every configured root while restricting filesystem reads (including
/// Git ignore files) to `confinement_root`.
pub fn scan_directories_confined<F>(
    config: &ScanConfig,
    confinement_root: &Path,
    on_finding: F,
) -> Result<usize, ScanError>
where
    F: FnMut(Finding),
{
    let canonical_boundary = fs::canonicalize(confinement_root)
        .map_err(|_| ScanError::InvalidConfinementRoot(confinement_root.to_path_buf()))?;
    if !canonical_boundary.is_dir() {
        return Err(ScanError::InvalidConfinementRoot(
            confinement_root.to_path_buf(),
        ));
    }
    scan_directories_impl(config, Some(&canonical_boundary), on_finding)
}

fn scan_directories_impl<F>(
    config: &ScanConfig,
    confinement_root: Option<&Path>,
    mut on_finding: F,
) -> Result<usize, ScanError>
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
        let canonical_root =
            fs::canonicalize(root).map_err(|_| ScanError::InvalidRoot(root.clone()))?;
        let boundary = match confinement_root {
            Some(boundary) => {
                if !canonical_root.starts_with(boundary) {
                    return Err(ScanError::RootOutsideConfinement(root.clone()));
                }
                boundary.to_path_buf()
            }
            None => crate::git::find_git_root(&canonical_root)
                .and_then(|repo_root| fs::canonicalize(repo_root).ok())
                .filter(|repo_root| canonical_root.starts_with(repo_root))
                .unwrap_or_else(|| canonical_root.clone()),
        };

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
            let Ok(canonical_path) = fs::canonicalize(path) else {
                continue;
            };
            if !canonical_path.starts_with(&boundary) {
                continue;
            }
            if !seen_files.insert(path.to_path_buf()) {
                continue;
            }

            let Ok(metadata) = fs::metadata(&canonical_path) else {
                continue;
            };
            if !metadata.is_file() || metadata.len() > config.max_file_size_bytes {
                continue;
            }

            let Ok(file) = fs::File::open(&canonical_path) else {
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
            let mut git_tracked = None;
            for (index, line) in reader.lines().enumerate() {
                let Ok(line) = line else {
                    continue;
                };

                for (match_index, rule_match) in crate::rules::detect_line(&line, file_kind)
                    .into_iter()
                    .enumerate()
                {
                    let line_number = index + 1;
                    let id = sha256_hex(&format!(
                        "{}:{}:{}:{}:{}",
                        file_path,
                        line_number,
                        rule_match.rule_id,
                        rule_match.fingerprint,
                        match_index
                    ));
                    let is_git_ignored = *git_ignored.get_or_insert_with(|| {
                        crate::git::check_git_ignored(&canonical_path, &boundary)
                    });
                    let is_git_tracked = *git_tracked.get_or_insert_with(|| {
                        crate::git::check_git_tracked(&canonical_path, &boundary)
                    });

                    // An unignored `.env` file is materially worse than the
                    // same secret in a scratch file: it is one `git add` away
                    // from being published. A tracked secret is already in
                    // Git history even if a later `.gitignore` rule hides it,
                    // so it always stays High severity.
                    let severity =
                        if is_git_tracked || (file_kind == FileKind::Env && !is_git_ignored) {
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
                        is_git_tracked,
                        snoozed: false,
                    });
                    total += 1;
                }
            }
        }
    }

    Ok(total)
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
    fn classifies_bak_files_like_their_original_names() {
        assert_eq!(
            classify_file(Path::new("/repo/.env.bak")),
            Some(FileKind::Env)
        );
        assert_eq!(
            classify_file(Path::new("/repo/.env.example.bak")),
            Some(FileKind::EnvExample)
        );
        assert_eq!(
            classify_file(Path::new("/repo/.mcp.json.bak")),
            Some(FileKind::AgentConfig)
        );
        assert_eq!(
            classify_file(Path::new("/home/user/.claude/settings.json.bak")),
            Some(FileKind::AgentConfig)
        );
        assert_eq!(
            classify_file(Path::new("/home/user/.aws/credentials.bak")),
            Some(FileKind::Generic)
        );
        assert_eq!(
            classify_file(Path::new("/home/user/.ssh/id_rsa.bak")),
            Some(FileKind::Generic)
        );
        assert_eq!(
            classify_file(Path::new("/repo/config.yaml.bak")),
            Some(FileKind::Generic)
        );
        assert_eq!(
            classify_file(Path::new("/home/user/.ssh/id_ed25519.pub.bak")),
            None
        );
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
            "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKEKEYDATA\n-----END OPENSSH PRIVATE KEY-----\n", // gitleaks:allow
        )
        .unwrap();

        // Even if a `.pub` file contained a private-key header, it must be
        // ignored because public keys are not secret material.
        let public_key = ssh_dir.join("id_ed25519.pub");
        fs::write(&public_key, "-----BEGIN OPENSSH PRIVATE KEY-----\n").unwrap(); // gitleaks:allow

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
        fs::write(root.join(".env"), "CUSTOM_API_KEY=Ab9Kx3Qw8Lm2Tz6R5Vp8Yc\n").unwrap(); // gitleaks:allow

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
            sha256_hex(&format!(
                "{}:1:generic-env-secret:{}:0",
                finding.file_path, finding.fingerprint
            ))
        );
        assert_eq!(finding.id.len(), 64);
        assert!(!finding.masked_preview.contains("Ab9Kx3Qw8Lm2Tz6R5Vp8Yc")); // gitleaks:allow
    }

    #[test]
    fn marks_gitignored_env_files_as_ignored() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        fs::create_dir(root.join(".git")).unwrap();
        fs::write(root.join(".gitignore"), ".env\n").unwrap();
        fs::write(root.join(".env"), "CUSTOM_API_KEY=Ab9Kx3Qw8Lm2Tz6R5Vp8Yc\n").unwrap(); // gitleaks:allow

        let (count, findings) = collect(&scan_config(root, 1_048_576));

        assert_eq!(count, 1);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].is_git_ignored);
        assert_eq!(findings[0].severity, Severity::Medium);
    }

    #[test]
    fn elevates_git_tracked_env_files_even_when_ignored() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .arg("-C")
                .arg(root)
                .args(args)
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed: {status}");
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "test@example.com"]);
        git(&["config", "user.name", "Authkestra Test"]);
        git(&["config", "commit.gpgsign", "false"]);
        fs::write(
            root.join(".env"),
            "CUSTOM_API_KEY=Ab9Kx3Qw8Lm2Tz6R5Vp8Yc\n", // gitleaks:allow
        )
        .unwrap();
        git(&["add", ".env"]);
        git(&["commit", "-q", "-m", "track .env"]);
        fs::write(root.join(".gitignore"), ".env\n").unwrap();

        let (count, findings) = collect(&scan_config(root, 1_048_576));

        assert_eq!(count, 1);
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert!(finding.is_git_ignored);
        assert!(finding.is_git_tracked);
        assert_eq!(finding.severity, Severity::High);
    }

    #[test]
    fn detects_hardcoded_tokens_in_mcp_json_as_agent_config_tokens() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        fs::write(
            root.join(".mcp.json"),
            r#"{"api_key": "Ab9Kx3Qw8Lm2Tz6R5Vp8Yc"}"#, // gitleaks:allow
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
            "CUSTOM_API_KEY=Ab9Kx3Qw8Lm2Tz6R5Vp8Yc\n", // gitleaks:allow
        )
        .unwrap();

        let (count, findings) = collect(&scan_config(root, 1_048_576));

        assert_eq!(count, 0);
        assert!(findings.is_empty());
    }

    #[test]
    fn skips_common_build_and_cache_directories() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        for dir in [
            ".turbo",
            ".next",
            ".nuxt",
            ".cache",
            ".parcel-cache",
            ".vite",
            ".svelte-kit",
            ".gradle",
            "dist",
            "build",
            "out",
            "coverage",
            "__pycache__",
            ".venv",
            "venv",
        ] {
            let nested = root.join(dir).join("sub");
            fs::create_dir_all(&nested).unwrap();
            fs::write(
                nested.join(".env"),
                "CUSTOM_API_KEY=Ab9Kx3Qw8Lm2Tz6R5Vp8Yc\n", // gitleaks:allow
            )
            .unwrap();
        }

        let (count, findings) = collect(&scan_config(root, 1_048_576));

        assert_eq!(count, 0);
        assert!(findings.is_empty());
    }

    #[test]
    fn assigns_unique_ids_to_multiple_findings_on_same_minified_line() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let key_a = "sk-proj-Ab9Kx3Qw8Lm2Tz6R5Vp8Yc12"; // gitleaks:allow
        let key_b = "sk-proj-Zz4Mn7Pq2Rs8Tv1W6Xy9Bc34"; // gitleaks:allow
        let content = format!(r#"{{"a":"{key_a}","b":"{key_b}","c":"{key_a}"}}"#);
        fs::write(root.join("config.json"), content).unwrap();

        let (count, findings) = collect(&scan_config(root, 1_048_576));

        assert_eq!(count, 3);
        assert_eq!(findings.len(), 3);
        let unique_ids: HashSet<&str> = findings.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(unique_ids.len(), 3);
        for finding in &findings {
            assert_eq!(finding.id.len(), 64);
            assert_eq!(finding.line_number, Some(1));
        }
    }

    #[test]
    fn skips_binary_files_without_error() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        fs::write(
            root.join("secrets.json"),
            b"\0{\"api_key\": \"Ab9Kx3Qw8Lm2Tz6R5Vp8Yc\"}\n", // gitleaks:allow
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
        fs::write(root.join(".env"), "CUSTOM_API_KEY=Ab9Kx3Qw8Lm2Tz6R5Vp8Yc\n").unwrap(); // gitleaks:allow

        let (count, findings) = collect(&scan_config(root, 8));

        assert_eq!(count, 0);
        assert!(findings.is_empty());
    }
}
