use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;
use thiserror::Error;

use crate::rules::{extract_secret_candidates, fingerprint_secret};

pub use crate::models::{FixAction, FixPreview};

/// Default OS keyring service name used when migrating secrets with `akv`.
pub const DEFAULT_KEYRING_SERVICE: &str = "akv";

fn resolve_keyring_service(service: &str) -> &str {
    let trimmed = service.trim();
    if trimmed.is_empty() {
        DEFAULT_KEYRING_SERVICE
    } else {
        trimmed
    }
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
    #[error("cannot serialize JSON for {path}: {source}")]
    SerializeJson {
        path: PathBuf,
        source: serde_json::Error,
    },
    #[error("Claude settings must be a JSON object: {0}")]
    InvalidSettings(PathBuf),
    #[error("Claude settings permissions.deny must be an array: {0}")]
    InvalidDenyRules(PathBuf),
    #[error("cannot safely patch Claude settings without changing unrelated formatting: {0}")]
    UnsupportedSettings(PathBuf),
    #[error("unsupported fix: {0}")]
    Unsupported(String),
    #[error("finding {finding_id} has no line number for keyring migration")]
    MissingLineNumber { finding_id: String },
    #[error("file changed since the scan: {path} has no line {line_number}")]
    LineOutOfRange { path: PathBuf, line_number: usize },
    #[error(
        "file changed since the scan: secret at {path}:{line_number} no longer matches finding {finding_id}; re-scan before applying this fix"
    )]
    FileChangedSinceScan {
        path: PathBuf,
        line_number: usize,
        finding_id: String,
    },
    #[error(
        "OS keyring entry '{service}/{account}' already holds a different secret; choose a distinct account to avoid overwriting it"
    )]
    KeyringAccountConflict { service: String, account: String },
    #[error("cannot store secret in the OS keyring: {0}")]
    Keyring(#[from] crate::keyring_store::KeyringError),
    #[error(
        "OS keyring verification failed for '{service}/{account}': the stored secret could not be read back or did not match; the file was left unchanged"
    )]
    KeyringVerification { service: String, account: String },
}

/// Build a preview for a V1 [`FixAction`] without modifying disk.
pub fn preview_fix(action: &FixAction) -> Result<FixPreview, FixError> {
    match action {
        FixAction::AddToGitignore { repo_root, pattern } => {
            let plan = plan_gitignore_fix(repo_root, pattern)?;
            Ok(FixPreview {
                target_file: plan.path.to_string_lossy().into_owned(),
                before_snippet: plan.before,
                after_snippet: plan.after,
            })
        }
        FixAction::AddClaudeDenyRule {
            settings_path,
            rule,
        } => {
            let plan = plan_claude_deny_fix(Path::new(settings_path), rule)?;
            Ok(FixPreview {
                target_file: plan.path.to_string_lossy().into_owned(),
                before_snippet: plan.before,
                after_snippet: plan.after,
            })
        }
        FixAction::MoveToKeyring {
            finding_id,
            service,
            account,
            ..
        } => {
            let service = resolve_keyring_service(service);
            Ok(FixPreview {
                target_file: format!("keyring://{service}/{account}"),
                before_snippet: format!(
                    "Secret for finding {finding_id} is not stored in the OS keyring"
                ),
                after_snippet: format!(
                    "Store secret for service '{service}' account '{account}' in the OS keyring (finding {finding_id})"
                ),
            })
        }
    }
}

/// Apply a V1 [`FixAction`].
///
/// File edits create a `.bak` backup and write atomically. Keyring migration
/// writes atomically without a backup because the value is recoverable from
/// the OS keyring.
pub fn apply_fix(action: &FixAction) -> Result<(), FixError> {
    match action {
        FixAction::AddToGitignore { repo_root, pattern } => {
            let plan = plan_gitignore_fix(repo_root, pattern)?;
            if plan.changed {
                apply_planned_fix(&plan)?;
            }
            Ok(())
        }
        FixAction::AddClaudeDenyRule {
            settings_path,
            rule,
        } => {
            let plan = plan_claude_deny_fix(Path::new(settings_path), rule)?;
            if plan.changed {
                apply_planned_fix(&plan)?;
            }
            Ok(())
        }
        FixAction::MoveToKeyring {
            finding_id,
            file_path,
            line_number,
            fingerprint,
            service,
            account,
        } => {
            let line_number = line_number.ok_or_else(|| FixError::MissingLineNumber {
                finding_id: finding_id.clone(),
            })?;
            apply_move_to_keyring(
                finding_id,
                Path::new(file_path),
                line_number,
                fingerprint,
                service,
                account,
            )
        }
    }
}

/// Migrate one finding's secret into the OS keyring and replace it in place.
///
/// The raw secret is read from disk transiently, verified against the
/// finding's fingerprint, stored in the keyring, and then replaced by a
/// `keyring://<service>/<account>` reference. Raw values never enter errors,
/// logs, SQLite, or the returned finding model.
fn apply_move_to_keyring(
    finding_id: &str,
    path: &Path,
    line_number: usize,
    fingerprint: &str,
    service: &str,
    account: &str,
) -> Result<(), FixError> {
    let contents = fs::read_to_string(path).map_err(|source| FixError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    let line_index = line_number
        .checked_sub(1)
        .ok_or_else(|| FixError::LineOutOfRange {
            path: path.to_path_buf(),
            line_number,
        })?;
    let target_line = contents
        .split_inclusive('\n')
        .nth(line_index)
        .ok_or_else(|| FixError::LineOutOfRange {
            path: path.to_path_buf(),
            line_number,
        })?;
    let (line_body, _) = split_line_ending(target_line);
    if crate::rules::is_private_key_header_match(line_body, fingerprint) {
        return Err(FixError::Unsupported(
            "migrating private key files to the OS keyring is not supported; protect the file with .gitignore or Claude deny rules instead"
                .to_owned(),
        ));
    }
    let file_kind = crate::scanner::classify_file(path);
    let candidate = extract_secret_candidates(line_body, file_kind)
        .into_iter()
        .find(|candidate| fingerprint_secret(&candidate.value) == fingerprint)
        .ok_or_else(|| FixError::FileChangedSinceScan {
            path: path.to_path_buf(),
            line_number,
            finding_id: finding_id.to_owned(),
        })?;

    if matches!(
        file_kind,
        Some(crate::rules::FileKind::Env | crate::rules::FileKind::EnvExample)
    ) && dotenv_value_span(line_body) != Some((candidate.start, candidate.end))
    {
        return Err(FixError::Unsupported(
            "cannot migrate an embedded or escaped secret inside a composite .env value; move the full value manually with `akv set`"
                .to_owned(),
        ));
    }

    let service = resolve_keyring_service(service);
    let placeholder = format!("keyring://{service}/{account}");
    // Checked before the keyring is touched, so an unsupported entry changes nothing.
    let mut probe = contents.clone();
    let line_start: usize = contents
        .split_inclusive('\n')
        .take(line_index)
        .map(str::len)
        .sum();
    probe.replace_range(
        line_start + candidate.start..line_start + candidate.end,
        &placeholder,
    );
    let rewired = rewire_mcp_servers(path, &probe, &placeholder)?;

    if let Some(existing) = crate::keyring_store::get_secret(service, account)?
        && fingerprint_secret(&existing) != fingerprint
    {
        return Err(FixError::KeyringAccountConflict {
            service: service.to_owned(),
            account: account.to_owned(),
        });
    }

    crate::keyring_store::set_secret(service, account, &candidate.value)?;
    match crate::keyring_store::get_secret(service, account)? {
        Some(stored) if fingerprint_secret(&stored) == fingerprint => {}
        _ => {
            return Err(FixError::KeyringVerification {
                service: service.to_owned(),
                account: account.to_owned(),
            });
        }
    }

    let after = rewired.unwrap_or(probe);

    let current = fs::read_to_string(path).map_err(|source| FixError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    if current != contents {
        return Err(FixError::FileChangedSinceScan {
            path: path.to_path_buf(),
            line_number,
            finding_id: finding_id.to_owned(),
        });
    }

    write_atomic(path, after.as_bytes())
}

/// Wrap every stdio MCP server that uses `placeholder` in `akv run --`, so the
/// reference is resolved before the server starts.
///
/// The rewrite edits only the affected server's `command` and `args` tokens in
/// place, keeping every other line untouched so findings in the same file keep
/// their scanned locations.
///
/// Returns `Ok(None)` when no rewrite is needed. Fails when the reference sits
/// somewhere `akv run` cannot resolve it (arguments, headers, remote servers).
fn rewire_mcp_servers(
    path: &Path,
    contents: &str,
    placeholder: &str,
) -> Result<Option<String>, FixError> {
    let Ok(document) = serde_json::from_str::<Value>(contents) else {
        return Ok(None);
    };
    let Some(servers) = document.get("mcpServers").and_then(Value::as_object) else {
        return Ok(None);
    };
    let Some(spanned) = parse_spanned_json(contents) else {
        return Ok(None);
    };
    let Some(mcp_span) = spanned.member("mcpServers") else {
        return Ok(None);
    };

    let unsupported = || {
        FixError::Unsupported(
            "only secrets in the `env` block of a command-based MCP server can be migrated"
                .to_owned(),
        )
    };
    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    for (server_name, server) in servers {
        let Some(entry) = server.as_object() else {
            if value_contains_reference(server, placeholder) {
                return Err(unsupported());
            }
            continue;
        };

        let mut uses_reference = false;
        let mut has_invalid_reference = false;
        for (key, value) in entry {
            if key == "env" {
                match value {
                    Value::Object(env) => {
                        for (env_key, env_value) in env {
                            if contains_complete_reference(env_key, placeholder) {
                                has_invalid_reference = true;
                            }
                            match env_value {
                                Value::String(text) if text == placeholder => {
                                    uses_reference = true;
                                }
                                Value::String(text)
                                    if contains_complete_reference(text, placeholder) =>
                                {
                                    has_invalid_reference = true;
                                }
                                Value::String(_) => {}
                                other if value_contains_reference(other, placeholder) => {
                                    has_invalid_reference = true;
                                }
                                _ => {}
                            }
                        }
                    }
                    other => {
                        if contains_complete_reference(key, placeholder)
                            || value_contains_reference(other, placeholder)
                        {
                            has_invalid_reference = true;
                        }
                    }
                }
            } else if contains_complete_reference(key, placeholder)
                || value_contains_reference(value, placeholder)
            {
                has_invalid_reference = true;
            }
        }
        if has_invalid_reference {
            return Err(unsupported());
        }
        if !uses_reference {
            continue;
        }

        let Some(command) = entry.get("command").and_then(Value::as_str) else {
            return Err(unsupported());
        };
        let existing_args = match entry.get("args") {
            Some(Value::Array(existing)) => Some(existing),
            None => None,
            Some(_) => return Err(unsupported()),
        };
        if command == "akv"
            && existing_args
                .and_then(|args| args.first())
                .and_then(Value::as_str)
                == Some("run")
        {
            continue;
        }

        let Some(server_span) = mcp_span.member(server_name) else {
            return Ok(None);
        };
        if server_span.object_members().is_none() {
            return Err(unsupported());
        }
        let Some(command_span) = server_span.member("command") else {
            return Err(unsupported());
        };
        let new_command =
            serde_json::to_string("akv").map_err(|source| FixError::SerializeJson {
                path: path.to_path_buf(),
                source,
            })?;
        edits.push((command_span.start, command_span.end, new_command));

        let prefix_args = [
            json!("run"),
            json!("--no-dotenv"),
            json!("--"),
            json!(command),
        ];
        match existing_args {
            Some(_) => {
                let Some(args_span) = server_span.member("args") else {
                    return Err(unsupported());
                };
                let SpannedKind::Array(elements) = &args_span.kind else {
                    return Err(unsupported());
                };
                let mut serialized = String::new();
                for (index, arg) in prefix_args.iter().enumerate() {
                    if index > 0 {
                        serialized.push(',');
                    }
                    serialized.push_str(&serde_json::to_string(arg).map_err(|source| {
                        FixError::SerializeJson {
                            path: path.to_path_buf(),
                            source,
                        }
                    })?);
                }
                if !elements.is_empty() {
                    serialized.push(',');
                }
                let insert_at = args_span.start + 1;
                edits.push((insert_at, insert_at, serialized));
            }
            None => {
                let serialized = serde_json::to_string(&Value::Array(prefix_args.to_vec()))
                    .map_err(|source| FixError::SerializeJson {
                        path: path.to_path_buf(),
                        source,
                    })?;
                let insert_at = server_span.end.saturating_sub(1);
                edits.push((insert_at, insert_at, format!(r#","args":{serialized}"#)));
            }
        }
    }

    if edits.is_empty() {
        return Ok(None);
    }
    edits.sort_by_key(|edit| std::cmp::Reverse(edit.0));
    let mut after = contents.to_owned();
    for (start, end, replacement) in edits {
        after.replace_range(start..end, &replacement);
    }
    Ok(Some(after))
}

fn value_contains_reference(value: &Value, reference: &str) -> bool {
    match value {
        Value::String(text) => contains_complete_reference(text, reference),
        Value::Array(items) => items
            .iter()
            .any(|item| value_contains_reference(item, reference)),
        Value::Object(entries) => entries.iter().any(|(key, value)| {
            contains_complete_reference(key, reference)
                || value_contains_reference(value, reference)
        }),
        _ => false,
    }
}

/// Return whether `value` contains `reference` as a complete URI rather than
/// as a prefix of a longer account name (for example `.../KEY_REMOTE`).
fn contains_complete_reference(value: &str, reference: &str) -> bool {
    let mut offset = 0;
    while let Some(relative) = value[offset..].find(reference) {
        let start = offset + relative;
        let end = start + reference.len();
        let before_complete = value[..start]
            .chars()
            .next_back()
            .is_none_or(|ch| !is_reference_continuation(ch));
        let after_complete = value[end..]
            .chars()
            .next()
            .is_none_or(|ch| !is_reference_continuation(ch));
        if before_complete && after_complete {
            return true;
        }
        offset = end;
    }
    false
}

fn is_reference_continuation(ch: char) -> bool {
    ch.is_alphanumeric() || matches!(ch, '_' | '-' | '.' | '/' | '\\' | '%' | ':' | '@')
}

struct SpannedValue {
    start: usize,
    end: usize,
    kind: SpannedKind,
}

enum SpannedKind {
    Null,
    Bool,
    Number,
    String,
    Array(Vec<SpannedValue>),
    Object(Vec<(String, SpannedValue)>),
}

impl SpannedValue {
    fn object_members(&self) -> Option<&[(String, SpannedValue)]> {
        match &self.kind {
            SpannedKind::Object(members) => Some(members),
            _ => None,
        }
    }

    fn member(&self, key: &str) -> Option<&SpannedValue> {
        self.object_members()?
            .iter()
            .rev()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }
}

fn parse_spanned_json(source: &str) -> Option<SpannedValue> {
    let mut parser = SpannedJsonParser {
        source,
        bytes: source.as_bytes(),
        position: 0,
    };
    let value = parser.parse_value()?;
    parser.skip_whitespace();
    (parser.position == parser.bytes.len()).then_some(value)
}

struct SpannedJsonParser<'a> {
    source: &'a str,
    bytes: &'a [u8],
    position: usize,
}

impl SpannedJsonParser<'_> {
    fn parse_value(&mut self) -> Option<SpannedValue> {
        self.skip_whitespace();
        let start = self.position;
        let kind = match *self.bytes.get(self.position)? {
            b'{' => self.parse_object()?,
            b'[' => self.parse_array()?,
            b'"' => {
                self.parse_string()?;
                SpannedKind::String
            }
            b't' => {
                self.expect_literal("true")?;
                SpannedKind::Bool
            }
            b'f' => {
                self.expect_literal("false")?;
                SpannedKind::Bool
            }
            b'n' => {
                self.expect_literal("null")?;
                SpannedKind::Null
            }
            b'-' | b'0'..=b'9' => {
                self.skip_number();
                SpannedKind::Number
            }
            _ => return None,
        };
        Some(SpannedValue {
            start,
            end: self.position,
            kind,
        })
    }

    fn parse_object(&mut self) -> Option<SpannedKind> {
        self.position += 1;
        self.skip_whitespace();
        let mut members = Vec::new();
        if self.bytes.get(self.position) == Some(&b'}') {
            self.position += 1;
            return Some(SpannedKind::Object(members));
        }
        loop {
            self.skip_whitespace();
            let key = self.parse_string()?;
            self.skip_whitespace();
            if self.bytes.get(self.position) != Some(&b':') {
                return None;
            }
            self.position += 1;
            let value = self.parse_value()?;
            members.push((key, value));
            self.skip_whitespace();
            match self.bytes.get(self.position) {
                Some(b',') => self.position += 1,
                Some(b'}') => {
                    self.position += 1;
                    break;
                }
                _ => return None,
            }
        }
        Some(SpannedKind::Object(members))
    }

    fn parse_array(&mut self) -> Option<SpannedKind> {
        self.position += 1;
        self.skip_whitespace();
        let mut items = Vec::new();
        if self.bytes.get(self.position) == Some(&b']') {
            self.position += 1;
            return Some(SpannedKind::Array(items));
        }
        loop {
            let value = self.parse_value()?;
            items.push(value);
            self.skip_whitespace();
            match self.bytes.get(self.position) {
                Some(b',') => self.position += 1,
                Some(b']') => {
                    self.position += 1;
                    break;
                }
                _ => return None,
            }
        }
        Some(SpannedKind::Array(items))
    }

    fn parse_string(&mut self) -> Option<String> {
        let start = self.position;
        if self.bytes.get(self.position) != Some(&b'"') {
            return None;
        }
        self.position += 1;
        loop {
            let byte = *self.bytes.get(self.position)?;
            match byte {
                b'"' => {
                    self.position += 1;
                    break;
                }
                b'\\' => {
                    self.position += 1;
                    self.bytes.get(self.position)?;
                    self.position += 1;
                }
                0..=0x1f => return None,
                _ => self.position += 1,
            }
        }
        serde_json::from_str(&self.source[start..self.position]).ok()
    }

    fn skip_number(&mut self) {
        while let Some(byte) = self.bytes.get(self.position) {
            if matches!(byte, b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9') {
                self.position += 1;
            } else {
                break;
            }
        }
    }

    fn expect_literal(&mut self, literal: &str) -> Option<()> {
        if self
            .source
            .get(self.position..self.position + literal.len())
            == Some(literal)
        {
            self.position += literal.len();
            Some(())
        } else {
            None
        }
    }

    fn skip_whitespace(&mut self) {
        while self
            .bytes
            .get(self.position)
            .is_some_and(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
        {
            self.position += 1;
        }
    }
}

/// Return the byte span `(start, end)` of the complete value in a single-line
/// `.env` assignment, or `None` if the line is not a simple unescaped value
/// that can be replaced safely with `keyring://<service>/<account>`.
fn dotenv_value_span(line: &str) -> Option<(usize, usize)> {
    let bytes = line.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() && matches!(bytes[idx], b' ' | b'\t') {
        idx += 1;
    }

    if let Some(after_export) = line[idx..].strip_prefix("export")
        && after_export.starts_with([' ', '\t'])
    {
        idx += "export".len();
        while idx < bytes.len() && matches!(bytes[idx], b' ' | b'\t') {
            idx += 1;
        }
    }

    let eq_rel = line[idx..].find('=')?;
    let key = line[idx..idx + eq_rel].trim_end_matches([' ', '\t']);
    if key.is_empty() || key.contains(char::is_whitespace) {
        return None;
    }

    let mut val_idx = idx + eq_rel + 1;
    while val_idx < bytes.len() && matches!(bytes[val_idx], b' ' | b'\t') {
        val_idx += 1;
    }

    if val_idx >= bytes.len() {
        return None;
    }

    match bytes[val_idx] {
        b'"' => {
            let start = val_idx + 1;
            let mut cursor = start;
            while cursor < bytes.len() {
                match bytes[cursor] {
                    b'\\' => return None,
                    b'"' => {
                        let trailing = line[cursor + 1..].trim_start_matches([' ', '\t']);
                        if trailing.is_empty() || trailing.starts_with('#') {
                            return (start < cursor).then_some((start, cursor));
                        }
                        return None;
                    }
                    _ => cursor += 1,
                }
            }
            None
        }
        b'\'' => {
            let start = val_idx + 1;
            let close_rel = line[start..].find('\'')?;
            let end = start + close_rel;
            let trailing = line[end + 1..].trim_start_matches([' ', '\t']);
            if (trailing.is_empty() || trailing.starts_with('#')) && start < end {
                Some((start, end))
            } else {
                None
            }
        }
        _ => {
            let start = val_idx;
            let mut end = bytes.len();
            for cursor in start..bytes.len() {
                if bytes[cursor] == b'#'
                    && cursor > start
                    && matches!(bytes[cursor - 1], b' ' | b'\t')
                {
                    end = cursor;
                    break;
                }
            }
            while end > start && matches!(bytes[end - 1], b' ' | b'\t') {
                end -= 1;
            }
            (start < end).then_some((start, end))
        }
    }
}

fn split_line_ending(line: &str) -> (&str, &str) {
    if let Some(body) = line.strip_suffix("\r\n") {
        (body, "\r\n")
    } else if let Some(body) = line.strip_suffix('\n') {
        (body, "\n")
    } else {
        (line, "")
    }
}

struct PlannedFix {
    path: PathBuf,
    before: String,
    after: String,
    changed: bool,
}

fn plan_gitignore_fix(repo_root: &str, pattern: &str) -> Result<PlannedFix, FixError> {
    let path = Path::new(repo_root).join(".gitignore");
    let (before, _) = read_optional_string(&path)?;
    let entry = pattern.trim();
    let already_present = before
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .any(|line| line == entry);
    if entry.is_empty() || already_present {
        return Ok(PlannedFix {
            path,
            after: before.clone(),
            before,
            changed: false,
        });
    }

    let mut after = before.clone();
    if !after.is_empty() && !after.ends_with('\n') {
        after.push('\n');
    }
    after.push_str(entry);
    after.push('\n');
    Ok(PlannedFix {
        path,
        before,
        after,
        changed: true,
    })
}

fn plan_claude_deny_fix(path: &Path, rule: &str) -> Result<PlannedFix, FixError> {
    let (before, existed) = read_optional_string(path)?;
    let mut document: Value = if existed {
        serde_json::from_str(&before).map_err(|source| FixError::InvalidJson {
            path: path.to_path_buf(),
            source,
        })?
    } else {
        json!({})
    };
    let root = document
        .as_object_mut()
        .ok_or_else(|| FixError::InvalidSettings(path.to_path_buf()))?;
    let permissions = root
        .entry("permissions".to_owned())
        .or_insert_with(|| json!({}));
    let permissions_object = permissions
        .as_object_mut()
        .ok_or_else(|| FixError::InvalidSettings(path.to_path_buf()))?;
    let deny = permissions_object
        .entry("deny".to_owned())
        .or_insert_with(|| json!([]));
    let deny_array = deny
        .as_array_mut()
        .ok_or_else(|| FixError::InvalidDenyRules(path.to_path_buf()))?;

    if deny_array
        .iter()
        .any(|existing| existing.as_str() == Some(rule))
    {
        return Ok(PlannedFix {
            path: path.to_path_buf(),
            after: before.clone(),
            before,
            changed: false,
        });
    }

    deny_array.push(Value::String(rule.to_owned()));
    let mut after =
        serde_json::to_string_pretty(&document).map_err(|source| FixError::SerializeJson {
            path: path.to_path_buf(),
            source,
        })?;
    after.push('\n');
    Ok(PlannedFix {
        path: path.to_path_buf(),
        before,
        after,
        changed: true,
    })
}

fn read_optional_string(path: &Path) -> Result<(String, bool), FixError> {
    match fs::read_to_string(path) {
        Ok(contents) => Ok((contents, true)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok((String::new(), false)),
        Err(source) => Err(FixError::Read {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn apply_planned_fix(plan: &PlannedFix) -> Result<(), FixError> {
    ensure_parent_directory(&plan.path)?;
    if plan.path.exists() {
        let backup_path = unused_backup_path(&plan.path);
        fs::copy(&plan.path, &backup_path).map_err(|source| FixError::Write {
            path: backup_path,
            source,
        })?;
    }
    write_atomic(&plan.path, plan.after.as_bytes())
}

fn ensure_parent_directory(path: &Path) -> Result<(), FixError> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).map_err(|source| FixError::Write {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    Ok(())
}

fn exact_backup_path(path: &Path) -> PathBuf {
    let mut backup = path.as_os_str().to_os_string();
    backup.push(".bak");
    PathBuf::from(backup)
}

fn unused_backup_path(path: &Path) -> PathBuf {
    let base = exact_backup_path(path);
    if !base.exists() {
        return base;
    }
    for suffix in 1u32.. {
        let mut candidate = base.as_os_str().to_os_string();
        candidate.push(format!(".{suffix}"));
        let candidate = PathBuf::from(candidate);
        if !candidate.exists() {
            return candidate;
        }
    }
    unreachable!("u32 exhausted while selecting a backup path")
}

fn write_atomic(path: &Path, contents: &[u8]) -> Result<(), FixError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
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
    temporary.persist(path).map_err(|error| FixError::Write {
        path: path.to_path_buf(),
        source: error.error,
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keyring_store::test_support::use_mock_keyring;

    #[test]
    fn v1_gitignore_preview_and_apply_are_reversible_and_idempotent() {
        let directory = tempfile::tempdir().unwrap();
        let repo_root = directory.path();
        let gitignore = repo_root.join(".gitignore");
        fs::write(&gitignore, "target/\n").unwrap();
        let action = FixAction::AddToGitignore {
            repo_root: repo_root.to_string_lossy().into_owned(),
            pattern: ".env*".to_owned(),
        };

        let preview = preview_fix(&action).unwrap();
        assert_eq!(preview.target_file, gitignore.to_string_lossy());
        assert_eq!(preview.before_snippet, "target/\n");
        assert_eq!(preview.after_snippet, "target/\n.env*\n");
        assert_eq!(fs::read_to_string(&gitignore).unwrap(), "target/\n");

        apply_fix(&action).unwrap();
        assert_eq!(
            fs::read_to_string(&gitignore).unwrap(),
            preview.after_snippet
        );
        assert_eq!(
            fs::read_to_string(repo_root.join(".gitignore.bak")).unwrap(),
            "target/\n"
        );

        apply_fix(&action).unwrap();
        assert_eq!(fs::read_to_string(&gitignore).unwrap(), "target/\n.env*\n");
    }

    #[test]
    fn v1_claude_deny_preview_and_apply_create_missing_file() {
        let directory = tempfile::tempdir().unwrap();
        let settings = directory.path().join(".claude").join("settings.json");
        let action = FixAction::AddClaudeDenyRule {
            settings_path: settings.to_string_lossy().into_owned(),
            rule: "Read(.env*)".to_owned(),
        };

        let preview = preview_fix(&action).unwrap();
        assert_eq!(preview.target_file, settings.to_string_lossy());
        assert_eq!(preview.before_snippet, "");
        let preview_json: Value = serde_json::from_str(&preview.after_snippet).unwrap();
        assert_eq!(
            preview_json["permissions"]["deny"],
            serde_json::json!(["Read(.env*)"])
        );
        assert!(!settings.exists());

        apply_fix(&action).unwrap();
        let applied: Value = serde_json::from_str(&fs::read_to_string(&settings).unwrap()).unwrap();
        assert_eq!(
            applied["permissions"]["deny"],
            serde_json::json!(["Read(.env*)"])
        );
        assert!(
            !directory
                .path()
                .join(".claude")
                .join("settings.json.bak")
                .exists()
        );

        apply_fix(&action).unwrap();
        let reapplied: Value =
            serde_json::from_str(&fs::read_to_string(&settings).unwrap()).unwrap();
        assert_eq!(
            reapplied["permissions"]["deny"].as_array().unwrap().len(),
            1
        );
    }

    #[test]
    fn v1_claude_deny_preserves_existing_keys_and_creates_backup() {
        let directory = tempfile::tempdir().unwrap();
        let settings = directory.path().join("settings.json");
        let original = r#"{"theme":"dark","permissions":{"allow":["Read(src/**)"],"deny":["Read(secrets/**)"]}}"#;
        fs::write(&settings, original).unwrap();
        let action = FixAction::AddClaudeDenyRule {
            settings_path: settings.to_string_lossy().into_owned(),
            rule: "Read(.env*)".to_owned(),
        };

        let preview = preview_fix(&action).unwrap();
        assert_eq!(preview.before_snippet, original);
        let preview_json: Value = serde_json::from_str(&preview.after_snippet).unwrap();
        assert_eq!(preview_json["theme"], "dark");
        assert_eq!(
            preview_json["permissions"]["allow"],
            serde_json::json!(["Read(src/**)"])
        );
        assert_eq!(
            preview_json["permissions"]["deny"],
            serde_json::json!(["Read(secrets/**)", "Read(.env*)"])
        );

        apply_fix(&action).unwrap();
        assert_eq!(
            fs::read_to_string(directory.path().join("settings.json.bak")).unwrap(),
            original
        );
        let applied: Value = serde_json::from_str(&fs::read_to_string(&settings).unwrap()).unwrap();
        assert_eq!(applied["theme"], "dark");
        assert_eq!(
            applied["permissions"]["allow"],
            serde_json::json!(["Read(src/**)"])
        );
        assert_eq!(
            applied["permissions"]["deny"],
            serde_json::json!(["Read(secrets/**)", "Read(.env*)"])
        );

        apply_fix(&action).unwrap();
        let reapplied: Value =
            serde_json::from_str(&fs::read_to_string(&settings).unwrap()).unwrap();
        assert_eq!(
            reapplied["permissions"]["deny"].as_array().unwrap().len(),
            2
        );
    }

    #[test]
    fn v1_claude_deny_preserves_existing_backup_when_bak_exists() {
        let directory = tempfile::tempdir().unwrap();
        let settings = directory.path().join("settings.json");
        let backup = directory.path().join("settings.json.bak");
        let original = "{\"permissions\":{\"deny\":[]}}\n";
        let older_backup = "{\"permissions\":{\"deny\":[\"Read(old/**)\"]}}\n";
        fs::write(&settings, original).unwrap();
        fs::write(&backup, older_backup).unwrap();
        let action = FixAction::AddClaudeDenyRule {
            settings_path: settings.to_string_lossy().into_owned(),
            rule: "Read(.env*)".to_owned(),
        };

        apply_fix(&action).unwrap();

        assert_eq!(fs::read_to_string(&backup).unwrap(), older_backup);
        assert_eq!(
            fs::read_to_string(directory.path().join("settings.json.bak.1")).unwrap(),
            original
        );
        let applied: Value = serde_json::from_str(&fs::read_to_string(&settings).unwrap()).unwrap();
        assert_eq!(
            applied["permissions"]["deny"],
            serde_json::json!(["Read(.env*)"])
        );
    }

    #[test]
    fn move_to_keyring_preview_is_clear_and_apply_migrates_secret() {
        use_mock_keyring();
        let directory = tempfile::tempdir().unwrap();
        let env_file = directory.path().join(".env");
        let secret = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx";
        let original = format!("OTHER=keep\nOPENAI_API_KEY={secret}\nTRAILING=value\n");
        fs::write(&env_file, &original).unwrap();

        let service = "authkestra-vault-test-move";
        let account = "openai-work";
        let action = FixAction::MoveToKeyring {
            finding_id: "finding-1".to_owned(),
            file_path: env_file.to_string_lossy().into_owned(),
            line_number: Some(2),
            fingerprint: fingerprint_secret(secret),
            service: service.to_owned(),
            account: account.to_owned(),
        };

        let preview = preview_fix(&action).unwrap();
        assert!(preview.target_file.contains(service));
        assert!(preview.target_file.contains(account));
        assert!(preview.after_snippet.contains(service));
        assert!(preview.after_snippet.contains(account));
        assert!(!preview.after_snippet.contains(secret));
        assert_eq!(fs::read_to_string(&env_file).unwrap(), original);

        apply_fix(&action).unwrap();

        assert_eq!(
            crate::keyring_store::get_secret(service, account)
                .unwrap()
                .as_deref(),
            Some(secret)
        );
        let updated = fs::read_to_string(&env_file).unwrap();
        assert_eq!(
            updated,
            format!("OTHER=keep\nOPENAI_API_KEY=keyring://{service}/{account}\nTRAILING=value\n")
        );
        assert!(!updated.contains(secret));
        assert!(!directory.path().join(".env.bak").exists());
    }

    #[test]
    fn move_to_keyring_leaves_existing_backup_files_untouched() {
        use_mock_keyring();
        let directory = tempfile::tempdir().unwrap();
        let env_file = directory.path().join(".env");
        let backup = directory.path().join(".env.bak");
        let secret = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx";
        fs::write(&env_file, format!("OPENAI_API_KEY={secret}\n")).unwrap();
        fs::write(&backup, "OLDER BACKUP\n").unwrap();

        let service = "akv-test-existing-backup";
        let account = "openai-existing-backup";
        let action = FixAction::MoveToKeyring {
            finding_id: "finding-existing-backup".to_owned(),
            file_path: env_file.to_string_lossy().into_owned(),
            line_number: Some(1),
            fingerprint: fingerprint_secret(secret),
            service: service.to_owned(),
            account: account.to_owned(),
        };

        apply_fix(&action).unwrap();

        assert_eq!(
            crate::keyring_store::get_secret(service, account)
                .unwrap()
                .as_deref(),
            Some(secret)
        );
        assert_eq!(fs::read_to_string(&backup).unwrap(), "OLDER BACKUP\n");
    }

    #[test]
    fn move_to_keyring_rejects_a_file_changed_since_the_scan() {
        use_mock_keyring();
        let directory = tempfile::tempdir().unwrap();
        let env_file = directory.path().join(".env");
        let scanned_secret = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx";
        let current_secret = "sk-proj-ZyXwVuTsRqPoNmLkJiHgFeDc";
        fs::write(&env_file, format!("OPENAI_API_KEY={current_secret}\n")).unwrap();

        let service = "authkestra-vault-test-changed";
        let account = "openai-work";
        let action = FixAction::MoveToKeyring {
            finding_id: "finding-1".to_owned(),
            file_path: env_file.to_string_lossy().into_owned(),
            line_number: Some(1),
            fingerprint: fingerprint_secret(scanned_secret),
            service: service.to_owned(),
            account: account.to_owned(),
        };

        let error = apply_fix(&action).unwrap_err();
        assert!(matches!(error, FixError::FileChangedSinceScan { .. }));
        let message = error.to_string();
        assert!(message.contains("changed since the scan"));
        assert!(!message.contains(scanned_secret));
        assert!(!message.contains(current_secret));
        assert_eq!(
            fs::read_to_string(&env_file).unwrap(),
            format!("OPENAI_API_KEY={current_secret}\n")
        );
        assert!(!directory.path().join(".env.bak").exists());
        assert_eq!(
            crate::keyring_store::get_secret(service, account).unwrap(),
            None
        );
    }

    #[test]
    fn move_to_keyring_defaults_empty_service_to_akv() {
        use_mock_keyring();
        let directory = tempfile::tempdir().unwrap();
        let env_file = directory.path().join(".env");
        let secret = "sk-proj-AkvDefaultTestSecret12345"; // gitleaks:allow
        let original = format!("OPENAI_API_KEY={secret}\n");
        fs::write(&env_file, &original).unwrap();

        let account = "openai-akv-default";
        let action = FixAction::MoveToKeyring {
            finding_id: "finding-akv".to_owned(),
            file_path: env_file.to_string_lossy().into_owned(),
            line_number: Some(1),
            fingerprint: fingerprint_secret(secret),
            service: String::new(),
            account: account.to_owned(),
        };

        let preview = preview_fix(&action).unwrap();
        assert_eq!(preview.target_file, format!("keyring://akv/{account}"));
        assert!(preview.after_snippet.contains("service 'akv'"));

        apply_fix(&action).unwrap();

        assert_eq!(
            crate::keyring_store::get_secret(DEFAULT_KEYRING_SERVICE, account)
                .unwrap()
                .as_deref(),
            Some(secret)
        );
        let updated = fs::read_to_string(&env_file).unwrap();
        assert_eq!(updated, format!("OPENAI_API_KEY=keyring://akv/{account}\n"));
    }

    #[test]
    fn move_to_keyring_rejects_conflicting_existing_keyring_entry() {
        use_mock_keyring();
        let directory = tempfile::tempdir().unwrap();
        let env_file = directory.path().join(".env");
        let existing_secret = "sk-proj-ExistingProjectASecret1234";
        let new_secret = "sk-proj-DifferentProjectBSecret567";
        let service = "akv-test-conflict";
        let account = "OPENAI_API_KEY";
        crate::keyring_store::set_secret(service, account, existing_secret).unwrap();

        let original = format!("OPENAI_API_KEY={new_secret}\n");
        fs::write(&env_file, &original).unwrap();

        let action = FixAction::MoveToKeyring {
            finding_id: "finding-conflict".to_owned(),
            file_path: env_file.to_string_lossy().into_owned(),
            line_number: Some(1),
            fingerprint: fingerprint_secret(new_secret),
            service: service.to_owned(),
            account: account.to_owned(),
        };

        let error = apply_fix(&action).unwrap_err();
        assert!(matches!(error, FixError::KeyringAccountConflict { .. }));
        let message = error.to_string();
        assert!(message.contains(service));
        assert!(message.contains(account));
        assert!(!message.contains(existing_secret));
        assert!(!message.contains(new_secret));

        assert_eq!(
            crate::keyring_store::get_secret(service, account)
                .unwrap()
                .as_deref(),
            Some(existing_secret)
        );
        assert_eq!(fs::read_to_string(&env_file).unwrap(), original);
    }

    #[test]
    fn move_to_keyring_replaces_value_span_not_key_name() {
        use_mock_keyring();
        let directory = tempfile::tempdir().unwrap();
        let env_file = directory.path().join(".env");
        let secret = "Ab9Kx3Qw8Lm2Tz6R5Vp8Yc"; // gitleaks:allow
        let original = format!("TOKEN_{secret}={secret}\n");
        fs::write(&env_file, &original).unwrap();

        let service = "akv-test-span";
        let account = "token-span";
        let action = FixAction::MoveToKeyring {
            finding_id: "finding-span".to_owned(),
            file_path: env_file.to_string_lossy().into_owned(),
            line_number: Some(1),
            fingerprint: fingerprint_secret(secret),
            service: service.to_owned(),
            account: account.to_owned(),
        };

        apply_fix(&action).unwrap();

        assert_eq!(
            crate::keyring_store::get_secret(service, account)
                .unwrap()
                .as_deref(),
            Some(secret)
        );
        let updated = fs::read_to_string(&env_file).unwrap();
        assert_eq!(
            updated,
            format!("TOKEN_{secret}=keyring://{service}/{account}\n")
        );
    }

    #[test]
    fn move_to_keyring_rejects_embedded_dotenv_values() {
        use_mock_keyring();
        let directory = tempfile::tempdir().unwrap();
        let env_file = directory.path().join(".env");
        let embedded = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx";
        let original = format!("DATABASE_URL=postgres://user:{embedded}@host/db\n");
        fs::write(&env_file, &original).unwrap();

        let service = "akv-test-embedded";
        let account = "db-embedded";
        let action = FixAction::MoveToKeyring {
            finding_id: "finding-embedded".to_owned(),
            file_path: env_file.to_string_lossy().into_owned(),
            line_number: Some(1),
            fingerprint: fingerprint_secret(embedded),
            service: service.to_owned(),
            account: account.to_owned(),
        };

        let error = apply_fix(&action).unwrap_err();
        assert!(matches!(error, FixError::Unsupported(_)));
        assert_eq!(fs::read_to_string(&env_file).unwrap(), original);
        assert_eq!(
            crate::keyring_store::get_secret(service, account).unwrap(),
            None
        );
    }

    #[test]
    fn move_to_keyring_rejects_escaped_dotenv_values() {
        use_mock_keyring();
        let directory = tempfile::tempdir().unwrap();
        let env_file = directory.path().join(".env");
        let value = r"Ab9Kx3Qw8Lm2Tz6\nR5Vp8Yc"; // gitleaks:allow
        let original = format!("CUSTOM_API_KEY=\"{value}\"\n");
        fs::write(&env_file, &original).unwrap();

        let service = "akv-test-escaped";
        let account = "escaped-key";
        let action = FixAction::MoveToKeyring {
            finding_id: "finding-escaped".to_owned(),
            file_path: env_file.to_string_lossy().into_owned(),
            line_number: Some(1),
            fingerprint: fingerprint_secret(value),
            service: service.to_owned(),
            account: account.to_owned(),
        };

        let error = apply_fix(&action).unwrap_err();
        assert!(matches!(error, FixError::Unsupported(_)));
        assert_eq!(fs::read_to_string(&env_file).unwrap(), original);
        assert_eq!(
            crate::keyring_store::get_secret(service, account).unwrap(),
            None
        );
    }

    #[test]
    fn move_to_keyring_rejects_private_key_headers() {
        use_mock_keyring();
        let directory = tempfile::tempdir().unwrap();
        let key_file = directory.path().join("id_ed25519");
        let header = "-----BEGIN OPENSSH PRIVATE KEY-----"; // gitleaks:allow
        let original = format!("{header}\nFAKEKEYDATA\n-----END OPENSSH PRIVATE KEY-----\n"); // gitleaks:allow
        fs::write(&key_file, &original).unwrap();

        let service = "akv-test-privkey";
        let account = "id-ed25519";
        let action = FixAction::MoveToKeyring {
            finding_id: "finding-privkey".to_owned(),
            file_path: key_file.to_string_lossy().into_owned(),
            line_number: Some(1),
            fingerprint: fingerprint_secret(header),
            service: service.to_owned(),
            account: account.to_owned(),
        };

        let error = apply_fix(&action).unwrap_err();
        assert!(matches!(error, FixError::Unsupported(_)));
        assert_eq!(fs::read_to_string(&key_file).unwrap(), original);
        assert_eq!(
            crate::keyring_store::get_secret(service, account).unwrap(),
            None
        );
    }
}

#[cfg(test)]
mod mcp_rewire_tests {
    use super::*;

    const REF: &str = "keyring://akv/KEY";

    fn rewire(input: &str) -> Result<Option<String>, FixError> {
        rewire_mcp_servers(Path::new(".mcp.json"), input, REF)
    }

    #[test]
    fn wraps_the_server_command_once() {
        let input = r#"{"mcpServers":{"docs":{"command":"npx","args":["-y","docs"],"env":{"KEY":"keyring://akv/KEY"}}}}"#;
        let output = rewire(input).unwrap().unwrap();
        let value: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(value["mcpServers"]["docs"]["command"], "akv");
        assert_eq!(
            value["mcpServers"]["docs"]["args"],
            json!(["run", "--no-dotenv", "--", "npx", "-y", "docs"])
        );
        assert!(rewire(&output).unwrap().is_none());
    }

    #[test]
    fn wraps_server_without_args_and_preserves_key_order() {
        let input =
            r#"{"z":1,"mcpServers":{"docs":{"env":{"KEY":"keyring://akv/KEY"},"command":"node"}}}"#;
        let output = rewire(input).unwrap().unwrap();
        let value: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(value["mcpServers"]["docs"]["command"], "akv");
        assert_eq!(
            value["mcpServers"]["docs"]["args"],
            json!(["run", "--no-dotenv", "--", "node"])
        );
        let z = output.find(r#""z":1"#).unwrap();
        let mcp = output.find(r#""mcpServers""#).unwrap();
        let env = output.find(r#""env""#).unwrap();
        let command = output.find(r#""command""#).unwrap();
        assert!(z < mcp && mcp < env && env < command);
    }

    #[test]
    fn rejects_references_akv_run_cannot_resolve() {
        let header =
            r#"{"mcpServers":{"a":{"url":"https://x","headers":{"k":"keyring://akv/KEY"}}}}"#;
        let arg = r#"{"mcpServers":{"a":{"command":"x","args":["keyring://akv/KEY"]}}}"#;
        let composite_env =
            r#"{"mcpServers":{"a":{"command":"x","env":{"K":"Bearer keyring://akv/KEY"}}}}"#;
        assert!(rewire(header).is_err());
        assert!(rewire(arg).is_err());
        assert!(rewire(composite_env).is_err());
    }

    #[test]
    fn ignores_similarly_prefixed_account_references() {
        let input = r#"{"mcpServers":{"docs":{"command":"npx","args":["-y","docs"],"env":{"KEY":"keyring://akv/KEY"}},"remote":{"url":"https://x","headers":{"k":"Bearer keyring://akv/KEY_REMOTE"}},"other":{"command":"node","env":{"OTHER":"keyring://akv/KEY_REMOTE"}}}}"#;
        let output = rewire(input).unwrap().unwrap();
        let value: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(value["mcpServers"]["docs"]["command"], "akv");
        assert_eq!(value["mcpServers"]["remote"]["url"], "https://x");
        assert!(value["mcpServers"]["remote"].get("commands").is_none());
        assert_eq!(value["mcpServers"]["other"]["command"], "node");
        assert_eq!(
            value["mcpServers"]["other"]["env"]["OTHER"],
            "keyring://akv/KEY_REMOTE"
        );
    }

    #[test]
    fn preserves_line_layout_for_other_findings() {
        let input = concat!(
            "{\n",
            "  \"mcpServers\": {\n",
            "    \"one\": {\n",
            "      \"command\": \"npx\",\n",
            "      \"args\": [\"-y\", \"one\"],\n",
            "      \"env\": { \"KEY\": \"keyring://akv/KEY\" }\n",
            "    },\n",
            "    \"two\": {\n",
            "      \"command\": \"node\",\n",
            "      \"env\": { \"OTHER\": \"keep\" }\n",
            "    }\n",
            "  }\n",
            "}\n",
        );
        let output = rewire(input).unwrap().unwrap();
        assert_eq!(output.lines().count(), input.lines().count());
        let line_of = |text: &str, needle: &str| {
            text.lines().position(|line| line.contains(needle)).unwrap() + 1
        };
        assert_eq!(line_of(&output, "\"two\""), line_of(input, "\"two\""));
        assert_eq!(line_of(&output, "\"OTHER\""), line_of(input, "\"OTHER\""));
        let value: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(
            value["mcpServers"]["one"]["args"],
            json!(["run", "--no-dotenv", "--", "npx", "-y", "one"])
        );
    }

    #[test]
    fn move_to_keyring_keeps_remaining_mcp_findings_applicable() {
        use crate::keyring_store::test_support::use_mock_keyring;

        use_mock_keyring();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(".mcp.json");
        let first = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx";
        let second = "sk-proj-ZyXwVuTsRqPoNmLkJiHgFeDc";
        let original = format!(
            r#"{{"mcpServers":{{"one":{{"command":"npx","args":["-y","one"],"env":{{"OPENAI_API_KEY":"{first}"}}}},"two":{{"command":"node","args":["two.js"],"env":{{"SECOND_KEY":"{second}"}}}}}}}}"#
        );
        fs::write(&path, &original).unwrap();

        let first_action = FixAction::MoveToKeyring {
            finding_id: "finding-first".to_owned(),
            file_path: path.to_string_lossy().into_owned(),
            line_number: Some(1),
            fingerprint: fingerprint_secret(first),
            service: "akv".to_owned(),
            account: "first-account".to_owned(),
        };
        apply_fix(&first_action).unwrap();

        let after_first = fs::read_to_string(&path).unwrap();
        assert_eq!(after_first.lines().count(), 1);
        assert!(after_first.contains(second));

        let second_action = FixAction::MoveToKeyring {
            finding_id: "finding-second".to_owned(),
            file_path: path.to_string_lossy().into_owned(),
            line_number: Some(1),
            fingerprint: fingerprint_secret(second),
            service: "akv".to_owned(),
            account: "second-account".to_owned(),
        };
        apply_fix(&second_action).unwrap();

        let after_second = fs::read_to_string(&path).unwrap();
        assert_eq!(after_second.lines().count(), 1);
        assert!(!after_second.contains(first));
        assert!(!after_second.contains(second));
        let value: Value = serde_json::from_str(&after_second).unwrap();
        assert_eq!(value["mcpServers"]["one"]["command"], "akv");
        assert_eq!(value["mcpServers"]["two"]["command"], "akv");
        assert_eq!(
            value["mcpServers"]["one"]["args"],
            json!(["run", "--no-dotenv", "--", "npx", "-y", "one"])
        );
        assert_eq!(
            value["mcpServers"]["two"]["args"],
            json!(["run", "--no-dotenv", "--", "node", "two.js"])
        );
    }
}
