//! Git hygiene helpers: repository discovery, ignore checks and tracked-file
//! detection.
//!
//! The scanner uses [`check_git_ignored`] to distinguish environment files
//! that are safely ignored by Git from files that are exposed to a commit, and
//! [`check_git_tracked`] to detect secrets that are already tracked even after
//! a later `.gitignore` rule was added. Ignore checks are resolved locally
//! without spawning `git`, so they also work for bare `.git` directories
//! created in tests and for worktrees whose `.git` is a pointer file.
//! Tracked-file detection delegates to `git ls-files`.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use ignore::gitignore::GitignoreBuilder;

/// Walk up from `path` looking for a `.git` directory or file.
///
/// A `.git` file is used by Git worktrees and submodules, so both forms count
/// as a repository root. Returns `None` when no ancestor contains `.git`.
pub fn find_git_root(path: &Path) -> Option<PathBuf> {
    let start = if path.is_dir() { path } else { path.parent()? };
    start
        .ancestors()
        .find(|ancestor| ancestor.join(".git").exists())
        .map(Path::to_path_buf)
}

/// Return `true` when `path` is ignored by Git, or when it is not inside a Git
/// repository at all (there is no repository to expose it to).
///
/// `.gitignore` files are evaluated from the deepest directory up to the
/// repository root, matching Git's precedence for nested ignore files.
/// `.git/info/exclude` is checked last. Every ignore file is resolved and must
/// stay within `confinement_root` before it is read, so a symlink cannot make
/// Git ignore evaluation read files outside the scan boundary.
pub fn check_git_ignored(path: &Path, confinement_root: &Path) -> bool {
    let Some(root) = find_git_root(path) else {
        return true;
    };
    let Ok(canonical_boundary) = fs::canonicalize(confinement_root) else {
        return false;
    };
    if !path.starts_with(&root) {
        return false;
    }

    // Deepest `.gitignore` first: a more specific file wins over its parents.
    if let Some(parent) = path.parent() {
        for directory in parent
            .ancestors()
            .take_while(|ancestor| ancestor.starts_with(&root))
        {
            let candidate = directory.join(".gitignore");
            if let Some(ignore_file) = confined_ignore_file(&candidate, &canonical_boundary)
                && let Some(ignored) = gitignore_verdict(&ignore_file, directory, path)
            {
                return ignored;
            }
        }
    }

    // Repository-level fallback rules.
    let exclude = root.join(".git").join("info").join("exclude");
    if let Some(exclude_file) = confined_ignore_file(&exclude, &canonical_boundary)
        && let Some(ignored) = gitignore_verdict(&exclude_file, &root, path)
    {
        return ignored;
    }

    false
}

/// Canonicalize an ignore file and allow reading it only inside the boundary.
fn confined_ignore_file(candidate: &Path, canonical_boundary: &Path) -> Option<PathBuf> {
    let canonical = fs::canonicalize(candidate).ok()?;
    if !canonical.starts_with(canonical_boundary) {
        return None;
    }
    fs::metadata(&canonical)
        .is_ok_and(|metadata| metadata.is_file())
        .then_some(canonical)
}

/// Return `true` when `path` is currently tracked by Git.
///
/// A file can remain tracked even after it is added to `.gitignore`: ignore
/// rules only affect untracked files. Returns `false` outside a repository,
/// outside the confinement boundary, for untracked paths, or when `git` cannot
/// be run.
pub fn check_git_tracked(path: &Path, confinement_root: &Path) -> bool {
    let Some(root) = find_git_root(path) else {
        return false;
    };
    let Ok(canonical_boundary) = fs::canonicalize(confinement_root) else {
        return false;
    };
    let Ok(canonical_root) = fs::canonicalize(&root) else {
        return false;
    };
    if !canonical_root.starts_with(&canonical_boundary) {
        return false;
    }
    let Ok(relative) = path.strip_prefix(&root) else {
        return false;
    };
    if relative.as_os_str().is_empty() {
        return false;
    }

    Command::new("git")
        .arg("-C")
        .arg(&root)
        .arg("--literal-pathspecs")
        .arg("ls-files")
        .arg("--error-unmatch")
        .arg("--")
        .arg(relative)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.code() == Some(0))
}

/// Evaluate one ignore file against `path`.
///
/// Returns `Some(true)` for an ignore match, `Some(false)` for a whitelist
/// (`!pattern`) match, and `None` when the file does not decide the path.
fn gitignore_verdict(gitignore_path: &Path, directory: &Path, path: &Path) -> Option<bool> {
    let relative = path.strip_prefix(directory).ok()?;
    let file = fs::File::open(gitignore_path).ok()?;
    let mut builder = GitignoreBuilder::new(directory);
    // Partial errors (for example one malformed glob) are not fatal: every
    // other rule in the file still applies.
    for (index, line) in BufReader::new(file).lines().enumerate() {
        let line = match line {
            Ok(line) => line,
            Err(error) if error.kind() == std::io::ErrorKind::InvalidData => continue,
            Err(_) => break,
        };
        let line = if index == 0 {
            line.trim_start_matches('\u{feff}').to_owned()
        } else {
            line
        };
        let _ = builder.add_line(Some(gitignore_path.to_path_buf()), &line);
    }
    let matcher = builder.build().ok()?;
    let matched = matcher.matched_path_or_any_parents(relative, path.is_dir());

    if matched.is_ignore() {
        Some(true)
    } else if matched.is_whitelist() {
        Some(false)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn finds_git_root_from_nested_paths() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        fs::create_dir(root.join(".git")).unwrap();
        let nested = root.join("src").join("deep");
        fs::create_dir_all(&nested).unwrap();
        let file = nested.join(".env");
        fs::write(&file, "SECRET=1\n").unwrap();

        assert_eq!(find_git_root(&file), Some(root.to_path_buf()));
        assert_eq!(find_git_root(&nested), Some(root.to_path_buf()));
    }

    #[test]
    fn recognizes_git_worktree_pointer_files() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        fs::write(root.join(".git"), "gitdir: /elsewhere\n").unwrap();
        let file = root.join(".env");
        fs::write(&file, "SECRET=1\n").unwrap();

        assert_eq!(find_git_root(&file), Some(root.to_path_buf()));
    }

    #[test]
    fn treats_paths_outside_a_repository_as_ignored() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join(".env");
        fs::write(&file, "SECRET=1\n").unwrap();

        assert_eq!(find_git_root(&file), None);
        assert!(check_git_ignored(&file, directory.path()));
    }

    #[test]
    fn reports_unignored_and_ignored_files_in_a_repository() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        fs::create_dir(root.join(".git")).unwrap();
        let file = root.join(".env");
        fs::write(&file, "SECRET=1\n").unwrap();

        assert!(!check_git_ignored(&file, root));

        fs::write(root.join(".gitignore"), ".env\n").unwrap();
        assert!(check_git_ignored(&file, root));
    }

    #[test]
    fn detects_tracked_files_even_after_they_are_gitignored() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let run = |args: &[&str]| {
            let status = Command::new("git")
                .arg("-C")
                .arg(root)
                .args(args)
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed: {status}");
        };

        run(&["init", "-q"]);
        run(&["config", "user.email", "test@example.com"]);
        run(&["config", "user.name", "Authkestra Test"]);
        run(&["config", "commit.gpgsign", "false"]);

        let file = root.join(".env");
        fs::write(&file, "SECRET=1\n").unwrap();
        run(&["add", ".env"]);
        run(&["commit", "-q", "-m", "add env"]);
        assert!(check_git_tracked(&file, root));

        fs::write(root.join(".gitignore"), ".env\n").unwrap();
        assert!(check_git_ignored(&file, root));
        assert!(check_git_tracked(&file, root));

        let untracked = root.join("untracked.env");
        fs::write(&untracked, "SECRET=2\n").unwrap();
        assert!(!check_git_tracked(&untracked, root));
    }

    #[test]
    fn honors_nested_gitignore_negation() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        fs::create_dir(root.join(".git")).unwrap();
        fs::create_dir_all(root.join("config")).unwrap();
        fs::write(root.join(".gitignore"), "*.env\n").unwrap();
        let file = root.join("config").join("app.env");
        fs::write(&file, "SECRET=1\n").unwrap();

        assert!(check_git_ignored(&file, root));

        fs::write(root.join("config").join(".gitignore"), "!app.env\n").unwrap();
        assert!(!check_git_ignored(&file, root));
    }

    #[test]
    fn handles_leading_dash_and_glob_metacharacters_literally() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let run = |args: &[&str]| {
            let status = Command::new("git")
                .arg("-C")
                .arg(root)
                .args(args)
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed: {status}");
        };

        run(&["init", "-q"]);
        run(&["config", "user.email", "test@example.com"]);
        run(&["config", "user.name", "Authkestra Test"]);
        run(&["config", "commit.gpgsign", "false"]);

        let dash_file = root.join("-config.json");
        fs::write(&dash_file, "{}\n").unwrap();
        let plain_file = root.join("config1.json");
        fs::write(&plain_file, "{}\n").unwrap();
        let glob_file = root.join("config[1].json");
        fs::write(&glob_file, "{}\n").unwrap();

        run(&["add", "--", "-config.json", "config1.json"]);
        run(&["commit", "-q", "-m", "track dash and plain config"]);

        assert!(check_git_tracked(&dash_file, root));
        assert!(check_git_tracked(&plain_file, root));
        assert!(!check_git_tracked(&glob_file, root));

        run(&["--literal-pathspecs", "add", "--", "config[1].json"]);
        run(&["commit", "-q", "-m", "track literal glob file"]);

        assert!(check_git_tracked(&glob_file, root));
    }

    #[test]
    fn honors_repository_info_exclude_inside_confinement() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        fs::create_dir_all(root.join(".git").join("info")).unwrap();
        fs::write(root.join(".git").join("info").join("exclude"), ".env\n").unwrap();
        let file = root.join(".env");
        fs::write(&file, "SECRET=1\n").unwrap();

        assert!(check_git_ignored(&file, root));
    }

    #[test]
    fn does_not_read_ignore_files_outside_confinement_boundary() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        fs::create_dir(root.join(".git")).unwrap();
        let nested = root.join("nested");
        fs::create_dir(&nested).unwrap();
        fs::write(root.join(".gitignore"), ".env\n").unwrap();
        let file = nested.join(".env");
        fs::write(&file, "SECRET=1\n").unwrap();

        assert!(!check_git_ignored(&file, &nested));
        assert!(check_git_ignored(&file, root));
    }

    #[cfg(unix)]
    #[test]
    fn refuses_gitignore_symlink_outside_confinement() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("repo");
        fs::create_dir_all(root.join(".git")).unwrap();
        let outside = directory.path().join("outside.gitignore");
        fs::write(&outside, ".env\n").unwrap();
        symlink(&outside, root.join(".gitignore")).unwrap();
        let file = root.join(".env");
        fs::write(&file, "SECRET=1\n").unwrap();

        assert!(!check_git_ignored(&file, &root));
    }

    #[cfg(unix)]
    #[test]
    fn refuses_ancestor_gitignore_symlink_outside_confinement() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("repo");
        let nested = root.join("nested");
        fs::create_dir_all(&nested).unwrap();
        fs::create_dir(root.join(".git")).unwrap();
        let outside = directory.path().join("outside.gitignore");
        fs::write(&outside, ".env\n").unwrap();
        symlink(&outside, root.join(".gitignore")).unwrap();
        let file = nested.join(".env");
        fs::write(&file, "SECRET=1\n").unwrap();

        assert!(!check_git_ignored(&file, &root));
    }

    #[cfg(unix)]
    #[test]
    fn refuses_exclude_symlink_outside_confinement() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("repo");
        fs::create_dir_all(root.join(".git").join("info")).unwrap();
        let outside = directory.path().join("outside.exclude");
        fs::write(&outside, ".env\n").unwrap();
        symlink(&outside, root.join(".git").join("info").join("exclude")).unwrap();
        let file = root.join(".env");
        fs::write(&file, "SECRET=1\n").unwrap();

        assert!(!check_git_ignored(&file, &root));
    }
}
