use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;
use thiserror::Error;

const ENV_RULES: [&str; 3] = [".env", ".env.*", "!.env.example"];
const DENY_RULES: [&str; 2] = ["Read(.env*)", "Read(~/.ssh/*)"];

#[derive(Clone, Debug)]
pub struct FixPreview {
    pub path: PathBuf,
    pub additions: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct FixResult {
    pub path: PathBuf,
    pub backup_path: Option<PathBuf>,
}

#[derive(Debug, Error)]
pub enum FixError {
    #[error("cannot read {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("cannot update {path}: {source}")]
    Write {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("invalid JSON in {path}: {source}")]
    InvalidJson {
        path: PathBuf,
        source: serde_json::Error,
    },
    #[error("Claude settings must be a JSON object: {0}")]
    InvalidSettings(PathBuf),
    #[error("Claude settings permissions.deny must be an array: {0}")]
    InvalidDenyRules(PathBuf),
    #[error("cannot safely patch Claude settings without changing unrelated formatting: {0}")]
    UnsupportedSettings(PathBuf),
}

pub fn preview_gitignore_fix(path: impl AsRef<Path>) -> Result<FixPreview, FixError> {
    let path = path.as_ref();
    let contents = match fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(source) => {
            return Err(FixError::Read {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let existing: Vec<&str> = contents
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    let additions = ENV_RULES
        .iter()
        .filter(|rule| !existing.contains(rule))
        .map(|rule| (*rule).to_owned())
        .collect();
    Ok(FixPreview {
        path: path.to_path_buf(),
        additions,
    })
}

pub fn apply_gitignore_fix(path: impl AsRef<Path>) -> Result<FixResult, FixError> {
    let path = path.as_ref();
    let preview = preview_gitignore_fix(path)?;
    if preview.additions.is_empty() {
        return Ok(FixResult {
            path: path.to_path_buf(),
            backup_path: None,
        });
    }

    let mut contents = match fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(source) => {
            return Err(FixError::Read {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    if !contents.is_empty() && !contents.ends_with('\n') {
        contents.push('\n');
    }
    for rule in preview.additions {
        contents.push_str(&rule);
        contents.push('\n');
    }
    let backup_path = replace_with_backup(path, contents.as_bytes())?;
    Ok(FixResult {
        path: path.to_path_buf(),
        backup_path,
    })
}

pub fn harden_claude_permissions(path: impl AsRef<Path>) -> Result<FixResult, FixError> {
    let path = path.as_ref();
    let contents = fs::read_to_string(path).map_err(|source| FixError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    let document: Value =
        serde_json::from_str(&contents).map_err(|source| FixError::InvalidJson {
            path: path.to_path_buf(),
            source,
        })?;
    let root = document
        .as_object()
        .ok_or_else(|| FixError::InvalidSettings(path.to_path_buf()))?;

    let additions: Vec<String> = if let Some(permissions) = root.get("permissions") {
        let permissions_object = permissions
            .as_object()
            .ok_or_else(|| FixError::InvalidSettings(path.to_path_buf()))?;
        match permissions_object.get("deny") {
            Some(deny) => {
                let deny_array = deny
                    .as_array()
                    .ok_or_else(|| FixError::InvalidDenyRules(path.to_path_buf()))?;
                DENY_RULES
                    .iter()
                    .filter(|rule| {
                        !deny_array
                            .iter()
                            .any(|existing| existing.as_str() == Some(**rule))
                    })
                    .map(|rule| (*rule).to_owned())
                    .collect()
            }
            None => DENY_RULES.iter().map(|rule| (*rule).to_owned()).collect(),
        }
    } else {
        DENY_RULES.iter().map(|rule| (*rule).to_owned()).collect()
    };

    if additions.is_empty() {
        return Ok(FixResult {
            path: path.to_path_buf(),
            backup_path: None,
        });
    }
    let updated = patch_json_text(&contents, &document, &additions)
        .ok_or_else(|| FixError::UnsupportedSettings(path.to_path_buf()))?;
    let backup_path = replace_with_backup(path, updated.as_bytes())?;
    Ok(FixResult {
        path: path.to_path_buf(),
        backup_path,
    })
}

fn patch_json_text(contents: &str, original: &Value, additions: &[String]) -> Option<String> {
    let original_root = original.as_object()?;

    if !original_root.contains_key("permissions") {
        let close = find_object_close(contents, 0)?;
        let has_members = original_root.keys().next().is_some();
        let insert = format!(
            "{}\"permissions\":{{\"deny\":[\"Read(.env*)\",\"Read(~/.ssh/*)\"]}}",
            if has_members { "," } else { "" }
        );
        let position = insertion_position(contents, close);
        return Some(format!(
            "{}{}{}",
            &contents[..position],
            insert,
            &contents[position..]
        ));
    }

    let permissions_start = find_member_value(contents, 0, "permissions")?;
    let permissions_original = original_root.get("permissions")?.as_object()?;
    if !permissions_original.contains_key("deny") {
        let close = find_object_close(contents, permissions_start)?;
        let has_members = !permissions_original.is_empty();
        let deny_values = additions
            .iter()
            .map(|rule| serde_json::to_string(rule).ok())
            .collect::<Option<Vec<_>>>()?
            .join(",");
        let insert = format!(
            "{}{}:[{}]",
            if has_members { "," } else { "" },
            serde_json::to_string("deny").ok()?,
            deny_values
        );
        let position = insertion_position(contents, close);
        return Some(format!(
            "{}{}{}",
            &contents[..position],
            insert,
            &contents[position..]
        ));
    }

    let deny_start = find_member_value(contents, permissions_start, "deny")?;
    let deny_end = find_value_end(contents, deny_start)?;
    let deny_original = permissions_original.get("deny")?.as_array()?;
    if deny_original.is_empty() {
        return Some(format!(
            "{}{}{}",
            &contents[..deny_start + 1],
            additions
                .iter()
                .map(|rule| serde_json::to_string(rule).ok())
                .collect::<Option<Vec<_>>>()?
                .join(", "),
            &contents[deny_end - 1..]
        ));
    }
    let position = insertion_position(contents, deny_end - 1);
    let values = additions
        .iter()
        .map(|rule| serde_json::to_string(rule).ok())
        .collect::<Option<Vec<_>>>()?
        .join(", ");
    Some(format!(
        "{}{}{}{}",
        &contents[..position],
        ", ",
        values,
        &contents[position..]
    ))
}

fn insertion_position(contents: &str, closing_delimiter: usize) -> usize {
    let before_close = &contents[..closing_delimiter];
    let trimmed = before_close.trim_end();
    trimmed.len()
}

fn find_member_value(contents: &str, object_start: usize, member: &str) -> Option<usize> {
    let bytes = contents.as_bytes();
    let mut cursor = object_start;
    if *bytes.get(cursor)? != b'{' {
        return None;
    }
    cursor += 1;
    loop {
        skip_whitespace(bytes, &mut cursor);
        if *bytes.get(cursor)? == b'}' {
            return None;
        }
        let key_start = cursor;
        cursor = find_string_end(bytes, cursor)?;
        let key: String = serde_json::from_slice(&bytes[key_start..cursor]).ok()?;
        skip_whitespace(bytes, &mut cursor);
        if *bytes.get(cursor)? != b':' {
            return None;
        }
        cursor += 1;
        skip_whitespace(bytes, &mut cursor);
        if key == member {
            return Some(cursor);
        }
        cursor = find_value_end(contents, cursor)?;
        skip_whitespace(bytes, &mut cursor);
        if *bytes.get(cursor)? == b',' {
            cursor += 1;
        } else if *bytes.get(cursor)? != b'}' {
            return None;
        }
    }
}

fn find_object_close(contents: &str, object_start: usize) -> Option<usize> {
    let bytes = contents.as_bytes();
    let mut cursor = object_start;
    if *bytes.get(cursor)? != b'{' {
        return None;
    }
    let mut depth = 0usize;
    while cursor < bytes.len() {
        match bytes[cursor] {
            b'"' => cursor = find_string_end(bytes, cursor)?,
            b'{' => {
                depth += 1;
                cursor += 1;
            }
            b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(cursor);
                }
                cursor += 1;
            }
            _ => cursor += 1,
        }
    }
    None
}

fn find_value_end(contents: &str, start: usize) -> Option<usize> {
    let bytes = contents.as_bytes();
    match *bytes.get(start)? {
        b'"' => find_string_end(bytes, start),
        b'{' => find_object_close(contents, start).map(|close| close + 1),
        b'[' => {
            let mut cursor = start + 1;
            let mut depth = 1usize;
            while cursor < bytes.len() {
                match bytes[cursor] {
                    b'"' => cursor = find_string_end(bytes, cursor)?,
                    b'[' => {
                        depth += 1;
                        cursor += 1;
                    }
                    b']' => {
                        depth -= 1;
                        cursor += 1;
                        if depth == 0 {
                            return Some(cursor);
                        }
                    }
                    _ => cursor += 1,
                }
            }
            None
        }
        _ => {
            let mut cursor = start;
            while cursor < bytes.len() && !matches!(bytes[cursor], b',' | b'}' | b']') {
                cursor += 1;
            }
            Some(cursor)
        }
    }
}

fn find_string_end(bytes: &[u8], start: usize) -> Option<usize> {
    if *bytes.get(start)? != b'"' {
        return None;
    }
    let mut cursor = start + 1;
    while cursor < bytes.len() {
        match bytes[cursor] {
            b'\\' => cursor += 2,
            b'"' => return Some(cursor + 1),
            _ => cursor += 1,
        }
    }
    None
}

fn skip_whitespace(bytes: &[u8], cursor: &mut usize) {
    while bytes.get(*cursor).is_some_and(u8::is_ascii_whitespace) {
        *cursor += 1;
    }
}

fn replace_with_backup(path: &Path, contents: &[u8]) -> Result<Option<PathBuf>, FixError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut temporary = NamedTempFile::new_in(parent).map_err(|source| FixError::Write {
        path: path.to_path_buf(),
        source,
    })?;
    if let Ok(metadata) = fs::metadata(path) {
        temporary
            .as_file()
            .set_permissions(metadata.permissions())
            .map_err(|source| FixError::Write {
                path: path.to_path_buf(),
                source,
            })?;
    }
    temporary
        .write_all(contents)
        .map_err(|source| FixError::Write {
            path: path.to_path_buf(),
            source,
        })?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|source| FixError::Write {
            path: path.to_path_buf(),
            source,
        })?;

    let backup_path = if path.exists() {
        let backup_path = next_backup_path(path);
        fs::copy(path, &backup_path).map_err(|source| FixError::Write {
            path: backup_path.clone(),
            source,
        })?;
        Some(backup_path)
    } else {
        None
    };
    temporary.persist(path).map_err(|error| FixError::Write {
        path: path.to_path_buf(),
        source: error.error,
    })?;
    Ok(backup_path)
}

fn next_backup_path(path: &Path) -> PathBuf {
    let mut backup = path.as_os_str().to_os_string();
    backup.push(".authkestra.bak");
    let backup = PathBuf::from(backup);
    if !backup.exists() {
        return backup;
    }
    let mut index = 1;
    loop {
        let mut candidate = path.as_os_str().to_os_string();
        candidate.push(format!(".authkestra.{index}.bak"));
        let candidate = PathBuf::from(candidate);
        if !candidate.exists() {
            return candidate;
        }
        index += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gitignore_fix_shows_preview_and_creates_reversible_backup() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(".gitignore");
        fs::write(&path, "target/\n").unwrap();

        let preview = preview_gitignore_fix(&path).unwrap();
        assert_eq!(preview.additions, ENV_RULES.map(str::to_owned));
        let result = apply_gitignore_fix(&path).unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "target/\n.env\n.env.*\n!.env.example\n"
        );
        assert_eq!(
            fs::read_to_string(result.backup_path.unwrap()).unwrap(),
            "target/\n"
        );
    }

    #[test]
    fn gitignore_fix_does_not_duplicate_existing_rules() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(".gitignore");
        fs::write(&path, ".env\n.env.*\n!.env.example\n").unwrap();
        assert!(preview_gitignore_fix(&path).unwrap().additions.is_empty());
    }

    #[test]
    fn settings_fix_preserves_existing_json_formatting_and_values() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("settings.json");
        let original = "{\n  \"permissions\": {\n    \"allow\": [\"Read(src/**)\"]\n  }\n}\n";
        fs::write(&path, original).unwrap();

        let result = harden_claude_permissions(&path).unwrap();
        let changed = fs::read_to_string(&path).unwrap();
        let parsed: Value = serde_json::from_str(&changed).unwrap();
        let deny = parsed["permissions"]["deny"].as_array().unwrap();
        assert_eq!(deny.len(), 2);
        assert!(changed.contains("\"allow\": [\"Read(src/**)\"]"));
        assert!(!changed.contains("Read(src/**)\"],\n    \"deny"));
        assert_eq!(
            fs::read_to_string(result.backup_path.unwrap()).unwrap(),
            original
        );
    }

    #[test]
    fn settings_fix_extends_existing_deny_array_without_overwriting() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("settings.json");
        fs::write(&path, r#"{"permissions":{"deny":["Read(secrets/**)"]}}"#).unwrap();
        harden_claude_permissions(&path).unwrap();
        let parsed: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(parsed["permissions"]["deny"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn settings_fix_adds_permissions_when_missing() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("settings.json");
        fs::write(&path, "{\n  \"theme\": \"dark\"\n}\n").unwrap();

        harden_claude_permissions(&path).unwrap();
        let changed = fs::read_to_string(path).unwrap();
        let parsed: Value = serde_json::from_str(&changed).unwrap();
        assert_eq!(
            parsed["permissions"]["deny"].as_array().unwrap().len(),
            DENY_RULES.len()
        );
        assert!(changed.contains("\"theme\": \"dark\""));
    }
}
