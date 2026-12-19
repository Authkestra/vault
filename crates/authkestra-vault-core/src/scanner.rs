use crate::detector::{Finding, detect_line, make_env_finding, scope_fingerprint};
use ignore::WalkBuilder;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use thiserror::Error;

const MAX_FILE_SIZE: u64 = 2 * 1024 * 1024;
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
            max_file_size: MAX_FILE_SIZE,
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

pub fn scan<F>(options: &ScanOptions, mut on_finding: F) -> Result<(), ScanError>
where
    F: FnMut(Finding),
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
                || !is_candidate(path)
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
                for mut finding in detect_line(line, path) {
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

fn is_candidate(path: &Path) -> bool {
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
    use std::fs;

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
    fn emits_unignored_env_file_finding_for_git_repositories() {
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
    fn example_env_files_are_not_reported_as_exposed_environment_files() {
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
