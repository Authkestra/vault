//! Phase 2 detection rules and false-positive engine.
//!
//! Zero-leakage invariant: this module never stores, logs, or returns the raw
//! secret value. [`RuleMatch`] carries only metadata, a SHA-256 fingerprint,
//! and a masked preview.

use std::collections::HashMap;
use std::sync::OnceLock;

use regex::Regex;
use sha2::{Digest, Sha256};

use crate::models::{FindingCategory, Severity};

/// A single rule match containing only non-sensitive metadata.
///
/// The matched raw secret is intentionally absent from this type: callers get
/// a SHA-256 [`fingerprint`](Self::fingerprint) and a
/// [`masked_preview`](Self::masked_preview) only.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuleMatch {
    pub rule_id: &'static str,
    pub severity: Severity,
    pub category: FindingCategory,
    pub key_name: Option<String>,
    pub fingerprint: String,
    pub masked_preview: String,
}

/// The kind of file a line comes from, used to tune severity/category and
/// whether generic key/value detection applies.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileKind {
    Env,
    EnvExample,
    AgentConfig,
    Generic,
}

struct CompiledRule {
    rule_id: &'static str,
    regex: Regex,
    severity: Severity,
    category: FindingCategory,
    fixed_preview: Option<&'static str>,
}

/// Compile the specific regex rules once per process.
fn compiled_rules() -> &'static [CompiledRule] {
    static RULES: OnceLock<Vec<CompiledRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            // Anthropic before OpenAI: the OpenAI pattern is broad enough to
            // also match `sk-ant-api03-...`, so claim the more specific span
            // first.
            CompiledRule {
                rule_id: "anthropic-key",
                regex: Regex::new(r"sk-ant-api03-[A-Za-z0-9_-]{20,}")
                    .expect("static anthropic regex is valid"),
                severity: Severity::High,
                category: FindingCategory::HardcodedSecret,
                fixed_preview: None,
            },
            CompiledRule {
                rule_id: "openai-key",
                regex: Regex::new(r"sk-(?:proj-|svcacct-|admin-|live-)?[A-Za-z0-9_-]{20,}")
                    .expect("static openai regex is valid"),
                severity: Severity::High,
                category: FindingCategory::HardcodedSecret,
                fixed_preview: None,
            },
            CompiledRule {
                rule_id: "stripe-live",
                regex: Regex::new(r"sk_live_[0-9a-zA-Z]{24,}")
                    .expect("static stripe regex is valid"),
                severity: Severity::High,
                category: FindingCategory::HardcodedSecret,
                fixed_preview: None,
            },
            CompiledRule {
                rule_id: "aws-access-key",
                regex: Regex::new(r"AKIA[0-9A-Z]{16}")
                    .expect("static aws access key regex is valid"),
                severity: Severity::High,
                category: FindingCategory::CloudCredential,
                fixed_preview: None,
            },
            CompiledRule {
                rule_id: "github-pat",
                regex: Regex::new(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}")
                    .expect("static github pat regex is valid"),
                severity: Severity::High,
                category: FindingCategory::HardcodedSecret,
                fixed_preview: None,
            },
            CompiledRule {
                rule_id: "slack-token",
                regex: Regex::new(r"xox[baprs]-[0-9A-Za-z-]{10,}")
                    .expect("static slack regex is valid"),
                severity: Severity::High,
                category: FindingCategory::HardcodedSecret,
                fixed_preview: None,
            },
            CompiledRule {
                rule_id: "private-key-header",
                regex: Regex::new(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")
                    .expect("static private key regex is valid"),
                severity: Severity::High,
                category: FindingCategory::PrivateKeyFile,
                fixed_preview: Some("[PRIVATE KEY]"),
            },
        ]
    })
}

/// Inspect one line and return all rule matches without ever exposing the raw
/// secret value.
pub fn detect_line(line: &str, file_kind: FileKind) -> Vec<RuleMatch> {
    let mut matches = Vec::new();
    let mut claimed_spans: Vec<(usize, usize)> = Vec::new();

    for rule in compiled_rules() {
        for found in rule.regex.find_iter(line) {
            let span = (found.start(), found.end());
            if claimed_spans
                .iter()
                .any(|&(start, end)| span.0 < end && start < span.1)
            {
                continue;
            }

            let raw = found.as_str();
            if is_placeholder(raw) || !is_valid_rule_match(rule.rule_id, line, found.start(), raw) {
                continue;
            }

            claimed_spans.push(span);
            let masked_preview = rule
                .fixed_preview
                .map(str::to_owned)
                .unwrap_or_else(|| mask_secret(raw));

            matches.push(RuleMatch {
                rule_id: rule.rule_id,
                severity: rule.severity,
                category: rule.category,
                key_name: extract_key_name(line, found.start()),
                fingerprint: fingerprint_secret(raw),
                masked_preview,
            });
        }
    }

    if matches.is_empty()
        && let Some(generic) = detect_generic_assignment(line, file_kind)
    {
        matches.push(generic);
    }

    matches
}

/// Parse a generic `KEY=VALUE` / `"KEY": "VALUE"` assignment.
///
/// Returns the key name and raw value for internal rule/fix processing. The
/// raw value must not leave the caller's transient scope.
fn parse_generic_assignment(line: &str) -> Option<(String, String, usize, usize)> {
    static ASSIGNMENT: OnceLock<Regex> = OnceLock::new();
    let assignment = ASSIGNMENT.get_or_init(|| {
        Regex::new(
            r#"(?:^|[\s{,])["']?([A-Za-z_][A-Za-z0-9_.-]*)["']?\s*[:=]\s*(?:"([^"]*)"|'([^']*)'|([^\s#,;}]+))"#,
        )
        .expect("static generic assignment regex is valid")
    });

    let captures = assignment.captures(line)?;
    let key = captures.get(1)?.as_str();
    let key_lower = key.to_ascii_lowercase();
    if !["key", "secret", "token", "password"]
        .iter()
        .any(|needle| key_lower.contains(needle))
    {
        return None;
    }

    let value_match = captures
        .get(2)
        .or_else(|| captures.get(3))
        .or_else(|| captures.get(4))?;
    let raw_slice = value_match.as_str();
    let leading_ws = raw_slice.len() - raw_slice.trim_start().len();
    let trimmed_ws = raw_slice.trim();
    let leading_q = trimmed_ws.len() - trimmed_ws.trim_start_matches(['"', '\'']).len();
    let value = trimmed_ws.trim_matches(['"', '\'']);
    let start = value_match.start() + leading_ws + leading_q;
    let end = start + value.len();

    if value.len() < 16 || is_placeholder(value) || shannon_entropy(value) < 3.5 {
        return None;
    }

    Some((key.to_owned(), value.to_owned(), start, end))
}

/// Generic `KEY=VALUE` / `"KEY": "VALUE"` detection for env and agent configs.
fn detect_generic_assignment(line: &str, file_kind: FileKind) -> Option<RuleMatch> {
    let (category, severity) = match file_kind {
        FileKind::Env => (FindingCategory::ExposedEnvFile, Severity::Medium),
        FileKind::EnvExample => (FindingCategory::ExposedEnvFile, Severity::Low),
        FileKind::AgentConfig => (FindingCategory::AgentConfigToken, Severity::Medium),
        FileKind::Generic => return None,
    };
    let (key, value, _, _) = parse_generic_assignment(line)?;

    Some(RuleMatch {
        rule_id: "generic-env-secret",
        severity,
        category,
        key_name: Some(key),
        fingerprint: fingerprint_secret(&value),
        masked_preview: mask_secret(&value),
    })
}

pub(crate) struct SecretCandidate {
    pub value: String,
    pub start: usize,
    pub end: usize,
}

/// Returns `true` when `fingerprint` matches a private-key BEGIN header on
/// `line`.
///
/// Private keys span multiple lines; migrating only the header line would leave
/// the key body on disk while reporting success.
pub(crate) fn is_private_key_header_match(line: &str, fingerprint: &str) -> bool {
    compiled_rules()
        .iter()
        .filter(|rule| rule.rule_id == "private-key-header")
        .flat_map(|rule| rule.regex.find_iter(line))
        .map(|found| found.as_str())
        .filter(|raw| !is_placeholder(raw))
        .any(|raw| fingerprint_secret(raw) == fingerprint)
}

/// Transiently extract raw secret candidates and their source spans from a line
/// for fixes.
///
/// This is crate-internal and exists only so `apply_fix` can verify a
/// finding fingerprint before moving the exact matched value into the OS
/// keyring. Callers must never persist, log, or include the returned values in
/// error messages.
pub(crate) fn extract_secret_candidates(
    line: &str,
    file_kind: Option<FileKind>,
) -> Vec<SecretCandidate> {
    let mut candidates = Vec::new();
    for rule in compiled_rules() {
        if rule.rule_id == "private-key-header" {
            continue;
        }
        for found in rule.regex.find_iter(line) {
            let raw = found.as_str();
            if !is_placeholder(raw) && is_valid_rule_match(rule.rule_id, line, found.start(), raw) {
                candidates.push(SecretCandidate {
                    value: raw.to_owned(),
                    start: found.start(),
                    end: found.end(),
                });
            }
        }
    }
    if let Some(file_kind) = file_kind
        && !matches!(file_kind, FileKind::Generic)
        && let Some((_, value, start, end)) = parse_generic_assignment(line)
    {
        candidates.push(SecretCandidate { value, start, end });
    }
    candidates
}

fn is_valid_rule_match(rule_id: &str, line: &str, match_start: usize, raw: &str) -> bool {
    if rule_id != "openai-key" {
        return true;
    }

    if let Some(prev) = line[..match_start].chars().next_back()
        && (prev.is_ascii_alphanumeric() || prev == '_' || prev == '-')
    {
        return false;
    }

    is_valid_openai_key(raw)
}

fn is_valid_openai_key(raw: &str) -> bool {
    let body = raw
        .strip_prefix("sk-proj-")
        .or_else(|| raw.strip_prefix("sk-svcacct-"))
        .or_else(|| raw.strip_prefix("sk-admin-"))
        .or_else(|| raw.strip_prefix("sk-live-"))
        .or_else(|| raw.strip_prefix("sk-"))
        .unwrap_or(raw);

    let has_digit = body.chars().any(|c| c.is_ascii_digit());
    let has_upper = body.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = body.chars().any(|c| c.is_ascii_lowercase());

    (has_digit || (has_upper && has_lower)) && shannon_entropy(body) >= 3.2
}

/// Extract a nearby assignment/JSON key name for display, if any.
fn extract_key_name(line: &str, match_start: usize) -> Option<String> {
    let prefix = line.get(..match_start)?;
    let separator = prefix.rfind(['=', ':'])?;
    let before = &prefix[..separator];
    let candidate = before
        .rsplit(|c: char| c.is_whitespace() || matches!(c, '{' | ',' | ';'))
        .next()?
        .trim_matches(['"', '\'', '`'])
        .trim();

    if candidate.is_empty()
        || !candidate
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return None;
    }

    Some(candidate.to_owned())
}

/// Metadata redaction marker used instead of detected credential text.
const REDACTED: &str = "[REDACTED]";

/// Replace detected credential values embedded in metadata strings.
///
/// File paths and extracted key names are display metadata, but an untrusted
/// workspace can place a credential pattern in a filename or JSON key. Every
/// rule match (excluding placeholders) is replaced with `[REDACTED]`.
pub fn redact_secrets(input: &str) -> String {
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for rule in compiled_rules() {
        for found in rule.regex.find_iter(input) {
            let raw = found.as_str();
            if is_placeholder(raw) || (rule.rule_id == "openai-key" && !is_valid_openai_key(raw)) {
                continue;
            }
            spans.push((found.start(), found.end()));
        }
    }
    if spans.is_empty() {
        return input.to_owned();
    }

    spans.sort_unstable_by_key(|&(start, _)| start);
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (start, end) in spans {
        if let Some(last) = merged.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
        } else {
            merged.push((start, end));
        }
    }

    let mut output = String::with_capacity(input.len());
    let mut cursor = 0;
    for (start, end) in merged {
        output.push_str(&input[cursor..start]);
        output.push_str(REDACTED);
        cursor = end;
    }
    output.push_str(&input[cursor..]);
    output
}

/// Mask a secret for display, never returning the raw input.
///
/// Values shorter than 16 characters are fully hidden (`"****"`): revealing a
/// prefix and suffix of a short secret leaks most of it. Longer values keep a
/// prefix (up to the first `-`/`_` when that is 4–8 characters, else 7) and the
/// last 4 characters, but the revealed part is capped at 40% of the secret.
pub fn mask_secret(raw: &str) -> String {
    const MIN_MASKABLE_LEN: usize = 16;
    const SUFFIX_LEN: usize = 4;

    let chars: Vec<char> = raw.chars().collect();
    let len = chars.len();
    if len < MIN_MASKABLE_LEN {
        return "****".to_owned();
    }

    let preferred_prefix = chars
        .iter()
        .position(|&c| c == '-' || c == '_')
        .filter(|&index| (4..=8).contains(&index))
        .unwrap_or(7);
    let max_revealed = len * 2 / 5;
    let prefix_len = preferred_prefix.min(max_revealed.saturating_sub(SUFFIX_LEN));

    let prefix: String = chars[..prefix_len].iter().collect();
    let suffix: String = chars[len - SUFFIX_LEN..].iter().collect();
    format!("{prefix}...{suffix}")
}

/// Return the lowercase SHA-256 hex digest of the raw secret.
pub fn fingerprint_secret(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}

/// Standard Shannon entropy in bits per character; empty input yields `0.0`.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }

    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut total = 0usize;
    for ch in s.chars() {
        *counts.entry(ch).or_insert(0) += 1;
        total += 1;
    }

    let total = total as f64;
    counts
        .values()
        .map(|&count| {
            let probability = count as f64 / total;
            -probability * probability.log2()
        })
        .sum()
}

/// Case-insensitive placeholder/false-positive filter.
pub fn is_placeholder(val: &str) -> bool {
    let lower = val.to_lowercase();
    if lower.starts_with("keyring://") || lower.starts_with("akv://") {
        return true;
    }
    [
        "example",
        "placeholder",
        "changeme",
        "your_api_key",
        "xxxx",
        "dummy",
        "test_key",
        "<",
        ">",
        "${",
        "process.env",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_specific_detection(
        line: &str,
        file_kind: FileKind,
        expected_rule: &str,
        expected_category: FindingCategory,
        raw_secret: &str,
    ) -> RuleMatch {
        let matches = detect_line(line, file_kind);
        assert_eq!(matches.len(), 1, "expected one match for {expected_rule}");
        let matched = matches[0].clone();
        assert_eq!(matched.rule_id, expected_rule);
        assert_eq!(matched.severity, Severity::High);
        assert_eq!(matched.category, expected_category);
        assert_eq!(matched.fingerprint, fingerprint_secret(raw_secret));
        assert_eq!(matched.fingerprint.len(), 64);
        assert!(
            matched
                .fingerprint
                .chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        );
        assert_ne!(matched.masked_preview, raw_secret);
        assert!(!matched.masked_preview.contains(raw_secret));
        // Even the debug representation must not leak the raw token.
        assert!(!format!("{matched:?}").contains(raw_secret));
        matched
    }

    #[test]
    fn detects_each_specific_pattern_without_leaking_the_secret() {
        let openai = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx";
        let matched = assert_specific_detection(
            &format!("OPENAI_API_KEY={openai}"),
            FileKind::Env,
            "openai-key",
            FindingCategory::HardcodedSecret,
            openai,
        );
        assert_eq!(matched.key_name.as_deref(), Some("OPENAI_API_KEY"));
        assert!(matched.masked_preview.starts_with("sk-proj"));
        assert!(matched.masked_preview.contains("..."));
        assert!(matched.masked_preview.ends_with("UvWx"));

        let anthropic = "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWx";
        let matched = assert_specific_detection(
            &format!("ANTHROPIC_API_KEY={anthropic}"),
            FileKind::Env,
            "anthropic-key",
            FindingCategory::HardcodedSecret,
            anthropic,
        );
        assert_eq!(matched.key_name.as_deref(), Some("ANTHROPIC_API_KEY"));

        let stripe = format!("sk_live_{}", "AbCdEfGh0123456789IjKlMn");
        assert_specific_detection(
            &format!("STRIPE_SECRET_KEY={stripe}"),
            FileKind::Env,
            "stripe-live",
            FindingCategory::HardcodedSecret,
            &stripe,
        );

        let aws = "AKIAABCDEFGHIJKLMNOP"; // gitleaks:allow
        let matched = assert_specific_detection(
            &format!("AWS_ACCESS_KEY_ID={aws}"),
            FileKind::Env,
            "aws-access-key",
            FindingCategory::CloudCredential,
            aws,
        );
        assert_eq!(matched.key_name.as_deref(), Some("AWS_ACCESS_KEY_ID"));

        let github = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"; // gitleaks:allow
        assert_specific_detection(
            &format!("GITHUB_TOKEN={github}"),
            FileKind::Env,
            "github-pat",
            FindingCategory::HardcodedSecret,
            github,
        );

        let slack = "xoxb-1234567890AbCdEfGh"; // gitleaks:allow
        let matched = assert_specific_detection(
            &format!("SLACK_TOKEN={slack}"),
            FileKind::Env,
            "slack-token",
            FindingCategory::HardcodedSecret,
            slack,
        );
        assert!(matched.masked_preview.starts_with("xoxb"));
    }

    #[test]
    fn detects_private_key_headers_with_fixed_preview() {
        for header in [
            "-----BEGIN PRIVATE KEY-----",         // gitleaks:allow
            "-----BEGIN RSA PRIVATE KEY-----",     // gitleaks:allow
            "-----BEGIN EC PRIVATE KEY-----",      // gitleaks:allow
            "-----BEGIN OPENSSH PRIVATE KEY-----", // gitleaks:allow
        ] {
            let matched = assert_specific_detection(
                header,
                FileKind::Generic,
                "private-key-header",
                FindingCategory::PrivateKeyFile,
                header,
            );
            assert_eq!(matched.masked_preview, "[PRIVATE KEY]");
        }
    }

    #[test]
    fn rejects_placeholder_assignments() {
        assert!(detect_line("OPENAI_API_KEY=your_api_key_here", FileKind::Env).is_empty());
        assert!(detect_line("TOKEN=${MY_TOKEN}", FileKind::Env).is_empty());
        assert!(
            detect_line(
                "OPENAI_API_KEY=sk-proj-exampleexampleexampleexample",
                FileKind::Env
            )
            .is_empty()
        );
        assert!(
            detect_line("OPENAI_API_KEY=keyring://akv/OPENAI_API_KEY", FileKind::Env).is_empty()
        );
        assert!(detect_line("OPENAI_API_KEY=akv://akv/OPENAI_API_KEY", FileKind::Env).is_empty());
    }

    #[test]
    fn placeholder_filter_is_case_insensitive() {
        for value in [
            "EXAMPLE",
            "Placeholder",
            "ChangeMe",
            "YOUR_API_KEY",
            "xxxx",
            "Dummy",
            "TEST_KEY",
            "<secret>",
            "${SECRET}",
            "process.env.API_KEY",
        ] {
            assert!(is_placeholder(value), "expected placeholder: {value}");
        }
        assert!(!is_placeholder("Ab9Kx3Qw8Lm2Tz6R5Vp8Yc")); // gitleaks:allow
    }

    #[test]
    fn generic_env_secret_is_medium_in_env_and_low_in_env_example() {
        let secret = "Ab9Kx3Qw8Lm2Tz6R5Vp8Yc"; // gitleaks:allow
        assert!(shannon_entropy(secret) >= 3.5);
        let line = format!("CUSTOM_API_KEY={secret}");

        let env_matches = detect_line(&line, FileKind::Env);
        assert_eq!(env_matches.len(), 1);
        assert_eq!(env_matches[0].rule_id, "generic-env-secret");
        assert_eq!(env_matches[0].severity, Severity::Medium);
        assert_eq!(env_matches[0].category, FindingCategory::ExposedEnvFile);
        assert_eq!(env_matches[0].key_name.as_deref(), Some("CUSTOM_API_KEY"));
        assert_eq!(env_matches[0].fingerprint, fingerprint_secret(secret));
        assert!(!env_matches[0].masked_preview.contains(secret));
        assert!(!format!("{:?}", env_matches[0]).contains(secret));

        let example_matches = detect_line(&line, FileKind::EnvExample);
        assert_eq!(example_matches.len(), 1);
        assert_eq!(example_matches[0].rule_id, "generic-env-secret");
        assert_eq!(example_matches[0].severity, Severity::Low);
        assert_eq!(example_matches[0].category, FindingCategory::ExposedEnvFile);
        assert_eq!(example_matches[0].fingerprint, fingerprint_secret(secret));
        assert!(!example_matches[0].masked_preview.contains(secret));
    }

    #[test]
    fn generic_json_assignment_in_agent_config_is_agent_config_token() {
        let secret = "Ab9Kx3Qw8Lm2Tz6R5Vp8Yc"; // gitleaks:allow
        let line = format!(r#"{{"api_key": "{secret}"}}"#);
        let matches = detect_line(&line, FileKind::AgentConfig);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].rule_id, "generic-env-secret");
        assert_eq!(matches[0].severity, Severity::Medium);
        assert_eq!(matches[0].category, FindingCategory::AgentConfigToken);
        assert_eq!(matches[0].key_name.as_deref(), Some("api_key"));
        assert_eq!(matches[0].fingerprint, fingerprint_secret(secret));
        assert!(!matches[0].masked_preview.contains(secret));
    }

    #[test]
    fn generic_rule_is_disabled_for_generic_files() {
        let secret = "Ab9Kx3Qw8Lm2Tz6R5Vp8Yc"; // gitleaks:allow
        assert!(detect_line(&format!("CUSTOM_API_KEY={secret}"), FileKind::Generic).is_empty());
    }

    #[test]
    fn generic_rule_rejects_low_entropy_and_short_values() {
        assert!(detect_line("API_KEY=aaaaaaaaaaaaaaaaaaaa", FileKind::Env).is_empty());
        assert!(detect_line("API_KEY=abababababababababab", FileKind::Env).is_empty());
        assert!(detect_line("API_KEY=Ab3dE5fG7hI9", FileKind::Env).is_empty()); // gitleaks:allow
    }

    #[test]
    fn mask_secret_masks_short_and_long_values() {
        for raw in [
            "",
            "a",
            "short",
            "12345678",
            "123456789",
            "AbCdEfGhIjK",
            "123456789012345",
        ] {
            assert_eq!(mask_secret(raw), "****");
            assert_ne!(mask_secret(raw), raw);
        }

        let raw = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx";
        let masked = mask_secret(raw);
        assert_ne!(masked, raw);
        assert!(!masked.contains(raw));
        assert!(masked.starts_with("sk-proj"));
        assert!(masked.contains("..."));
        assert!(masked.ends_with("UvWx"));

        // The revealed part never exceeds 40% of the secret.
        for len in 16..=64 {
            let raw: String = (0..len).map(|i| (b'a' + (i % 26) as u8) as char).collect();
            let masked = mask_secret(&raw);
            let revealed = masked.chars().filter(|&c| c != '.').count();
            assert!(
                revealed * 5 <= len * 2,
                "len {len} reveals {revealed}: {masked}"
            );
        }
        assert_eq!(mask_secret("AKIAABCDEFGHIJKLMNOP"), "AKIA...MNOP"); // gitleaks:allow
    }

    #[test]
    fn redact_secrets_removes_credentials_from_metadata_strings() {
        let aws = "AKIAABCDEFGHIJKLMNOP"; // gitleaks:allow
        let openai = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx"; // gitleaks:allow
        let github = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"; // gitleaks:allow

        assert_eq!(redact_secrets(aws), "[REDACTED]");
        assert_eq!(redact_secrets(&format!(".env.{openai}")), ".env.[REDACTED]");
        assert_eq!(
            redact_secrets(&format!("nested/{aws}.json")),
            "nested/[REDACTED].json"
        );
        assert_eq!(
            redact_secrets(&format!("prefix.{openai}.suffix")),
            "prefix.[REDACTED].suffix"
        );
        assert_eq!(
            redact_secrets(&format!("{github}:{aws}")),
            "[REDACTED]:[REDACTED]"
        );
        assert_eq!(redact_secrets("OPENAI_API_KEY"), "OPENAI_API_KEY");
        assert_eq!(redact_secrets(".env.local"), ".env.local");
        assert_eq!(
            redact_secrets("sk-proj-exampleexampleexampleexample"),
            "sk-proj-exampleexampleexampleexample"
        );
        assert_eq!(
            redact_secrets("task-async-maintenance-package-name"),
            "task-async-maintenance-package-name"
        );
    }

    #[test]
    fn fingerprint_is_lowercase_sha256() {
        let fingerprint = fingerprint_secret("abc");
        assert_eq!(
            fingerprint,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(fingerprint.len(), 64);
        assert!(
            fingerprint
                .chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        );
        assert_eq!(fingerprint_secret("abc"), fingerprint);
        assert_ne!(fingerprint_secret("def"), fingerprint);
    }

    #[test]
    fn openai_rule_rejects_word_fragments_and_lowercase_slugs_but_matches_keys() {
        for non_secret in [
            "task-async-maintenance-package-name",
            r#""name": "task-async-maintenance-package-name""#,
            "sk-async-maintenance-package-name",
            "my-sk-proj-Ab9Kx3Qw8Lm2Tz6R5Vp8Yc12", // gitleaks:allow
        ] {
            assert!(
                detect_line(non_secret, FileKind::Generic).is_empty(),
                "expected no match for {non_secret:?}"
            );
        }

        for secret in [
            "sk-proj-Ab9Kx3Qw8Lm2Tz6R5Vp8Yc12",    // gitleaks:allow
            "sk-svcacct-Ab9Kx3Qw8Lm2Tz6R5Vp8Yc12", // gitleaks:allow
            "sk-admin-Ab9Kx3Qw8Lm2Tz6R5Vp8Yc12",   // gitleaks:allow
            "sk-Ab9Kx3Qw8Lm2Tz6R5Vp8Yc12",         // gitleaks:allow
        ] {
            assert_specific_detection(
                &format!("OPENAI_API_KEY={secret}"),
                FileKind::Env,
                "openai-key",
                FindingCategory::HardcodedSecret,
                secret,
            );
        }
    }

    #[test]
    fn shannon_entropy_matches_expected_values() {
        assert_eq!(shannon_entropy(""), 0.0);
        assert_eq!(shannon_entropy("aaaa"), 0.0);
        assert!((shannon_entropy("ab") - 1.0).abs() < 1e-12);
        assert!((shannon_entropy("abcd") - 2.0).abs() < 1e-12);
    }
}
