//! Secret scan command: working-tree and staged-content scanning.

use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use authkestra_vault_core::{Finding, ScanConfig, Severity};
use clap::ValueEnum;

/// Minimum finding severity that makes `akv scan` exit with status `1`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum FailOn {
    Low,
    Medium,
    High,
}

pub fn scan_command(
    paths: Vec<PathBuf>,
    fail_on: Option<FailOn>,
    staged: bool,
) -> Result<i32, Box<dyn std::error::Error>> {
    let working_dir = std::env::current_dir()?;
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    run_scan_in(&working_dir, paths, fail_on, staged, &mut out)
}

fn run_scan_in<W: Write>(
    working_dir: &Path,
    paths: Vec<PathBuf>,
    fail_on: Option<FailOn>,
    staged: bool,
    out: &mut W,
) -> Result<i32, Box<dyn std::error::Error>> {
    if staged {
        if !paths.is_empty() {
            return Err("--staged cannot be combined with explicit paths".into());
        }
        return scan_staged_in(working_dir, fail_on, out);
    }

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

    report_scan(&config, fail_on, None, out)
}

fn scan_staged_in<W: Write>(
    working_dir: &Path,
    fail_on: Option<FailOn>,
    out: &mut W,
) -> Result<i32, Box<dyn std::error::Error>> {
    let repo_root = git_repo_root(working_dir)?;
    let staged_files = list_staged_files(&repo_root)?;
    let temp = staged_tempdir()?;

    for relative_path in &staged_files {
        let content = read_staged_file(&repo_root, relative_path)?;
        let destination = temp.path().join(relative_path);
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&destination, content)?;
    }

    let config = ScanConfig {
        roots: vec![temp.path().to_string_lossy().into_owned()],
        ..ScanConfig::default()
    };

    report_scan(&config, fail_on, Some(temp.path()), out)
}

#[cfg(unix)]
fn staged_tempdir() -> std::io::Result<tempfile::TempDir> {
    use std::os::unix::fs::PermissionsExt;

    let mut builder = tempfile::Builder::new();
    builder.permissions(fs::Permissions::from_mode(0o700));
    builder.tempdir()
}

#[cfg(not(unix))]
fn staged_tempdir() -> std::io::Result<tempfile::TempDir> {
    tempfile::tempdir()
}

fn report_scan<W: Write>(
    config: &ScanConfig,
    fail_on: Option<FailOn>,
    strip_root: Option<&Path>,
    out: &mut W,
) -> Result<i32, Box<dyn std::error::Error>> {
    let mut high = 0usize;
    let mut medium = 0usize;
    let mut low = 0usize;
    let mut has_failing_finding = false;
    let mut write_error: Option<std::io::Error> = None;

    let total = authkestra_vault_core::scanner::scan_directories(config, |mut finding| {
        if let Some(root) = strip_root
            && let Ok(relative) = Path::new(&finding.file_path).strip_prefix(root)
        {
            finding.file_path = relative.to_string_lossy().into_owned();
        }

        if strip_root.is_some() {
            finding.severity = Severity::High;
            finding.is_git_tracked = true;
        }

        match finding.severity {
            Severity::High => high += 1,
            Severity::Medium => medium += 1,
            Severity::Low => low += 1,
        }

        if fail_on.is_some_and(|threshold| severity_meets_threshold(finding.severity, threshold)) {
            has_failing_finding = true;
        }

        if write_error.is_none()
            && let Err(error) = writeln!(out, "{}", format_finding_line(&finding))
        {
            write_error = Some(error);
        }
    })?;

    if let Some(error) = write_error {
        return Err(error.into());
    }

    if total == 0 {
        writeln!(out, "No exposed secrets found.")?;
    } else {
        writeln!(
            out,
            "Found {total} exposed secret(s) ({high} high, {medium} medium, {low} low)."
        )?;
    }

    if has_failing_finding { Ok(1) } else { Ok(0) }
}

fn severity_meets_threshold(severity: Severity, threshold: FailOn) -> bool {
    severity_rank(severity) >= fail_on_rank(threshold)
}

fn severity_rank(severity: Severity) -> u8 {
    match severity {
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
    }
}

fn fail_on_rank(threshold: FailOn) -> u8 {
    match threshold {
        FailOn::Low => 1,
        FailOn::Medium => 2,
        FailOn::High => 3,
    }
}

fn git_repo_root(working_dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let output = Command::new("git")
        .current_dir(working_dir)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .map_err(|error| format!("failed to run git: {error}"))?;

    if !output.status.success() {
        return Err("not inside a Git repository".into());
    }

    let mut bytes = output.stdout.as_slice();
    while bytes
        .last()
        .is_some_and(|byte| *byte == b'\n' || *byte == b'\r')
    {
        bytes = &bytes[..bytes.len() - 1];
    }
    if bytes.is_empty() {
        return Err("not inside a Git repository".into());
    }

    Ok(PathBuf::from(os_string_from_bytes(bytes)))
}

fn list_staged_files(repo_root: &Path) -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    let output = Command::new("git")
        .current_dir(repo_root)
        .args([
            "diff",
            "--cached",
            "--name-only",
            "--diff-filter=ACMRT",
            "-z",
        ])
        .output()
        .map_err(|error| format!("failed to run git: {error}"))?;

    if !output.status.success() {
        return Err(format!(
            "git diff --cached failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }

    Ok(output
        .stdout
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
        .map(|entry| PathBuf::from(os_string_from_bytes(entry)))
        .collect())
}

fn read_staged_file(
    repo_root: &Path,
    relative_path: &Path,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let spec = staged_path_spec(relative_path);
    let output = Command::new("git")
        .current_dir(repo_root)
        .arg("show")
        .arg(&spec)
        .output()
        .map_err(|error| format!("failed to run git: {error}"))?;

    if !output.status.success() {
        return Err(format!(
            "git show failed for {}: {}",
            relative_path.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }

    Ok(output.stdout)
}

#[cfg(unix)]
fn staged_path_spec(relative_path: &Path) -> OsString {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    let mut bytes = Vec::with_capacity(1 + relative_path.as_os_str().len());
    bytes.push(b':');
    bytes.extend_from_slice(relative_path.as_os_str().as_bytes());
    OsString::from_vec(bytes)
}

#[cfg(not(unix))]
fn staged_path_spec(relative_path: &Path) -> OsString {
    OsString::from(format!(":{}", relative_path.to_string_lossy()))
}

#[cfg(unix)]
fn os_string_from_bytes(bytes: &[u8]) -> OsString {
    use std::os::unix::ffi::OsStringExt;
    OsString::from_vec(bytes.to_vec())
}

#[cfg(not(unix))]
fn os_string_from_bytes(bytes: &[u8]) -> OsString {
    OsString::from(String::from_utf8_lossy(bytes).into_owned())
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
    use authkestra_vault_core::{FindingCategory, Severity};
    use std::fs;
    use std::process::Command;

    const RAW_SECRET: &str = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx"; // gitleaks:allow
    const GENERIC_SECRET: &str = "Ab9Kx3Qw8Lm2Tz6R5Vp8Yc"; // gitleaks:allow

    fn git_output(dir: &Path, args: &[&str]) -> String {
        let output = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn run_git(dir: &Path, args: &[&str]) {
        let _ = git_output(dir, args);
    }

    fn init_git_repo() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        run_git(dir.path(), &["init", "-q"]);
        run_git(dir.path(), &["config", "user.email", "test@example.com"]);
        run_git(dir.path(), &["config", "user.name", "Authkestra Test"]);
        run_git(dir.path(), &["config", "commit.gpgsign", "false"]);
        fs::write(dir.path().join("README.md"), "test repository\n").unwrap();
        run_git(dir.path(), &["add", "README.md"]);
        run_git(dir.path(), &["commit", "-q", "-m", "initial"]);
        dir
    }

    fn scan_code(dir: &Path, fail_on: Option<FailOn>) -> (i32, String) {
        let mut out = Vec::new();
        let code = run_scan_in(dir, vec![dir.to_path_buf()], fail_on, false, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        (code, text)
    }

    #[test]
    fn exit_code_respects_fail_on_threshold_for_low_medium_high_and_omitted() {
        let low = tempfile::tempdir().unwrap();
        fs::write(
            low.path().join(".env.example"),
            format!("CUSTOM_API_KEY={GENERIC_SECRET}\n"),
        )
        .unwrap();
        let (code, output) = scan_code(low.path(), None);
        assert_eq!(code, 0);
        assert!(output.contains("[LOW]"), "output: {output}");
        assert_eq!(scan_code(low.path(), Some(FailOn::Low)).0, 1);
        assert_eq!(scan_code(low.path(), Some(FailOn::Medium)).0, 0);
        assert_eq!(scan_code(low.path(), Some(FailOn::High)).0, 0);

        let medium = tempfile::tempdir().unwrap();
        fs::write(
            medium.path().join(".mcp.json"),
            format!("{{\"api_key\": \"{GENERIC_SECRET}\"}}\n"),
        )
        .unwrap();
        let (code, output) = scan_code(medium.path(), None);
        assert_eq!(code, 0);
        assert!(output.contains("[MEDIUM]"), "output: {output}");
        assert_eq!(scan_code(medium.path(), Some(FailOn::Low)).0, 1);
        assert_eq!(scan_code(medium.path(), Some(FailOn::Medium)).0, 1);
        assert_eq!(scan_code(medium.path(), Some(FailOn::High)).0, 0);

        let high = tempfile::tempdir().unwrap();
        fs::write(
            high.path().join(".env"),
            format!("OPENAI_API_KEY={RAW_SECRET}\n"),
        )
        .unwrap();
        let (code, output) = scan_code(high.path(), None);
        assert_eq!(code, 0);
        assert!(output.contains("[HIGH]"), "output: {output}");
        assert_eq!(scan_code(high.path(), Some(FailOn::Low)).0, 1);
        assert_eq!(scan_code(high.path(), Some(FailOn::Medium)).0, 1);
        assert_eq!(scan_code(high.path(), Some(FailOn::High)).0, 1);
        assert!(!output.contains(RAW_SECRET));
    }

    #[test]
    fn staged_scan_reports_secret_removed_from_working_tree() {
        let repo = init_git_repo();
        fs::write(
            repo.path().join(".env"),
            format!("OPENAI_API_KEY={RAW_SECRET}\n"),
        )
        .unwrap();
        run_git(repo.path(), &["add", ".env"]);
        fs::write(
            repo.path().join(".env"),
            "OPENAI_API_KEY=keyring://akv/OPENAI_API_KEY\n",
        )
        .unwrap();

        let mut out = Vec::new();
        let code =
            run_scan_in(repo.path(), Vec::new(), Some(FailOn::High), true, &mut out).unwrap();
        let output = String::from_utf8(out).unwrap();
        assert_eq!(code, 1);
        assert!(output.contains(".env:1"), "output: {output}");
        assert!(output.contains("OPENAI_API_KEY"), "output: {output}");
        assert!(!output.contains(RAW_SECRET), "raw secret leaked: {output}");
    }

    #[test]
    fn staged_scan_ignores_unstaged_secret() {
        let repo = init_git_repo();
        fs::write(
            repo.path().join(".env"),
            format!("OPENAI_API_KEY={RAW_SECRET}\n"),
        )
        .unwrap();

        let mut out = Vec::new();
        let code =
            run_scan_in(repo.path(), Vec::new(), Some(FailOn::High), true, &mut out).unwrap();
        let output = String::from_utf8(out).unwrap();
        assert_eq!(code, 0);
        assert!(
            output.contains("No exposed secrets found."),
            "output: {output}"
        );
        assert!(!output.contains(RAW_SECRET));
    }

    #[test]
    fn staged_scan_handles_nested_paths_spaces_and_binary_files() {
        let repo = init_git_repo();
        let nested_dir = repo.path().join("nested dir").join("deeper");
        fs::create_dir_all(&nested_dir).unwrap();
        fs::write(
            nested_dir.join(".env with spaces"),
            format!("OPENAI_API_KEY={RAW_SECRET}\n"),
        )
        .unwrap();

        let mut binary = vec![0u8, 1, 2, 0xff, 0xfe];
        binary.extend_from_slice(format!("OPENAI_API_KEY={RAW_SECRET}\n").as_bytes());
        fs::write(nested_dir.join(".env.binary"), binary).unwrap();

        run_git(repo.path(), &["add", "--", "nested dir"]);

        let mut out = Vec::new();
        let code = run_scan_in(repo.path(), Vec::new(), None, true, &mut out).unwrap();
        let output = String::from_utf8(out).unwrap();
        assert_eq!(code, 0);
        let expected_location = Path::new("nested dir")
            .join("deeper")
            .join(".env with spaces");
        assert!(
            output.contains(&format!("{}:1", expected_location.to_string_lossy())),
            "output: {output}"
        );
        assert!(
            output.contains("Found 1 exposed secret(s)"),
            "output: {output}"
        );
        assert!(!output.contains(RAW_SECRET), "raw secret leaked: {output}");
    }

    #[test]
    fn staged_scan_reports_generic_secret_as_high_and_git_tracked() {
        let repo = init_git_repo();
        fs::write(
            repo.path().join(".env"),
            format!("CUSTOM_API_KEY={GENERIC_SECRET}\n"),
        )
        .unwrap();
        run_git(repo.path(), &["add", ".env"]);

        let mut out = Vec::new();
        let code =
            run_scan_in(repo.path(), Vec::new(), Some(FailOn::High), true, &mut out).unwrap();
        let output = String::from_utf8(out).unwrap();
        assert_eq!(code, 1);
        assert!(output.contains("[HIGH]"), "output: {output}");
        assert!(output.contains("[git-tracked]"), "output: {output}");
        assert!(output.contains("CUSTOM_API_KEY"), "output: {output}");
        assert!(
            !output.contains(GENERIC_SECRET),
            "raw secret leaked: {output}"
        );
    }

    #[test]
    fn staged_scan_detects_type_changed_file() {
        let repo = init_git_repo();
        let blob = git_output(repo.path(), &["hash-object", "-w", "README.md"]);
        let cacheinfo = format!("120000,{},.env", blob.trim());
        run_git(
            repo.path(),
            &["update-index", "--add", "--cacheinfo", &cacheinfo],
        );
        run_git(repo.path(), &["commit", "-q", "-m", "track symlink"]);

        fs::write(
            repo.path().join(".env"),
            format!("CUSTOM_API_KEY={GENERIC_SECRET}\n"),
        )
        .unwrap();
        run_git(repo.path(), &["add", ".env"]);

        let mut out = Vec::new();
        let code =
            run_scan_in(repo.path(), Vec::new(), Some(FailOn::High), true, &mut out).unwrap();
        let output = String::from_utf8(out).unwrap();
        assert_eq!(code, 1);
        assert!(output.contains(".env:1"), "output: {output}");
        assert!(
            !output.contains(GENERIC_SECRET),
            "raw secret leaked: {output}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn staged_tempdir_is_private_to_owner() {
        use std::os::unix::fs::PermissionsExt;

        let temp = staged_tempdir().unwrap();
        let mode = fs::metadata(temp.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[test]
    fn staged_scan_rejects_explicit_paths() {
        let repo = init_git_repo();
        let mut out = Vec::new();
        let error =
            run_scan_in(repo.path(), vec![PathBuf::from(".")], None, true, &mut out).unwrap_err();
        assert!(error.to_string().contains("--staged"));
    }

    #[test]
    fn staged_scan_outside_git_repository_returns_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut out = Vec::new();
        let error = run_scan_in(dir.path(), Vec::new(), None, true, &mut out).unwrap_err();
        assert!(error.to_string().contains("Git repository"));
    }

    #[test]
    fn format_finding_line_includes_metadata_and_only_masked_preview() {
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
        assert!(!line.contains(RAW_SECRET));
    }
}
