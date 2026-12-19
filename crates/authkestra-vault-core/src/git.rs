//! Git hygiene helpers: repository discovery and ignore checks.
//!
//! The scanner uses [`check_git_ignored`] to distinguish environment files
//! that are safely ignored by Git from files that are exposed to a commit.
//! Everything is resolved locally: no `git` process is spawned, so the check
//! also works for bare `.git` directories created in tests and for worktrees
//! whose `.git` is a pointer file.

use std::path::{Path, PathBuf};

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
/// `.git/info/exclude` is checked last.
pub fn check_git_ignored(path: &Path) -> bool {
    let Some(root) = find_git_root(path) else {
        return true;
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
            if candidate.is_file()
                && let Some(ignored) = gitignore_verdict(&candidate, directory, path)
            {
                return ignored;
            }
        }
    }

    // Repository-level fallback rules.
    let exclude = root.join(".git").join("info").join("exclude");
    if exclude.is_file()
        && let Some(ignored) = gitignore_verdict(&exclude, &root, path)
    {
        return ignored;
    }

    false
}

/// Evaluate one ignore file against `path`.
///
/// Returns `Some(true)` for an ignore match, `Some(false)` for a whitelist
/// (`!pattern`) match, and `None` when the file does not decide the path.
fn gitignore_verdict(gitignore_path: &Path, directory: &Path, path: &Path) -> Option<bool> {
    let relative = path.strip_prefix(directory).ok()?;
    let mut builder = GitignoreBuilder::new(directory);
    // Partial errors (for example one malformed glob) are not fatal: every
    // other rule in the file still applies.
    let _ = builder.add(gitignore_path);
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
        assert!(check_git_ignored(&file));
    }

    #[test]
    fn reports_unignored_and_ignored_files_in_a_repository() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        fs::create_dir(root.join(".git")).unwrap();
        let file = root.join(".env");
        fs::write(&file, "SECRET=1\n").unwrap();

        assert!(!check_git_ignored(&file));

        fs::write(root.join(".gitignore"), ".env\n").unwrap();
        assert!(check_git_ignored(&file));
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

        assert!(check_git_ignored(&file));

        fs::write(root.join("config").join(".gitignore"), "!app.env\n").unwrap();
        assert!(!check_git_ignored(&file));
    }
}
