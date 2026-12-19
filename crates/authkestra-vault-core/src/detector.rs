use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::OnceLock;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    High,
    Medium,
    Low,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Finding {
    pub path: String,
    pub line: u64,
    pub key_name: String,
    pub rule_id: String,
    pub severity: Severity,
    pub masked_preview: String,
    pub fingerprint: String,
    pub snoozed: bool,
}

struct SecretMatch {
    value: String,
    key_name: String,
    rule_id: String,
}

pub(crate) fn detect_line(line: &str, path: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let path_label = path.to_string_lossy();
    let is_low_context = is_example_or_test(path);
    for (pattern, rule_id) in known_patterns() {
        for matched in pattern.find_iter(line) {
            let value = matched.as_str();
            if is_placeholder(value) {
                continue;
            }
            let key_name =
                assignment_key(&line[..matched.start()]).unwrap_or_else(|| "CREDENTIAL".to_owned());
            let mut secret = SecretMatch {
                value: value.to_owned(),
                key_name,
                rule_id: (*rule_id).to_owned(),
            };
            push_finding(&mut findings, &path_label, &mut secret, is_low_context);
        }
    }

    if let Some((key_name, value)) = sensitive_assignment(line) {
        if !is_placeholder(&value) && value.len() >= 8 {
            let rule_id = if entropy(&value) >= 3.2 && value.len() >= 16 {
                "high-entropy-assignment"
            } else {
                "sensitive-assignment"
            };
            let mut secret = SecretMatch {
                value,
                key_name,
                rule_id: rule_id.to_owned(),
            };
            push_finding(&mut findings, &path_label, &mut secret, is_low_context);
        }
    }

    findings.sort_by(|left, right| left.fingerprint.cmp(&right.fingerprint));
    findings.dedup_by(|left, right| left.fingerprint == right.fingerprint);
    findings
}

pub(crate) fn make_env_finding(path: &Path) -> Finding {
    let path_label = path.to_string_lossy().to_string();
    let fingerprint = fingerprint(&format!("{path_label}:unignored-env-file"));
    Finding {
        path: path_label,
        line: 0,
        key_name: "ENV_FILE".to_owned(),
        rule_id: "unignored-env-file".to_owned(),
        severity: Severity::High,
        masked_preview: "Sensitive environment file is not ignored by Git".to_owned(),
        fingerprint,
        snoozed: false,
    }
}

fn push_finding(
    findings: &mut Vec<Finding>,
    path: &str,
    secret: &mut SecretMatch,
    low_context: bool,
) {
    let preview = masked_preview(&secret.key_name, &secret.value);
    let severity = if low_context {
        Severity::Low
    } else if matches!(
        secret.rule_id.as_str(),
        "production-key" | "private-key-material"
    ) {
        Severity::High
    } else {
        Severity::Medium
    };
    findings.push(Finding {
        path: path.to_owned(),
        line: 0,
        key_name: secret.key_name.clone(),
        rule_id: secret.rule_id.clone(),
        severity,
        masked_preview: preview,
        fingerprint: fingerprint(&secret.value),
        snoozed: false,
    });
}

fn known_patterns() -> &'static [(Regex, &'static str)] {
    static PATTERNS: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        [
            (r"sk_live_[A-Za-z0-9]{12,}", "production-key"),
            (r"AKIA[0-9A-Z]{16}", "production-key"),
            (r"gh[pousr]_[A-Za-z0-9]{20,}", "production-key"),
            (r"github_pat_[A-Za-z0-9_]{20,}", "production-key"),
            (r"xox[baprs]-[A-Za-z0-9-]{10,}", "production-key"),
            (
                r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
                "private-key-material",
            ),
        ]
        .into_iter()
        .map(|(pattern, rule)| (Regex::new(pattern).expect("static regex is valid"), rule))
        .collect()
    })
}

fn sensitive_assignment(line: &str) -> Option<(String, String)> {
    static ASSIGNMENT: OnceLock<Regex> = OnceLock::new();
    static SENSITIVE_KEY: OnceLock<Regex> = OnceLock::new();
    let assignment = ASSIGNMENT.get_or_init(|| {
        Regex::new(r#"(?i)["']?([A-Z0-9_.-]*(?:API[_-]?KEY|TOKEN|SECRET|PASSWORD|PRIVATE[_-]?KEY|ACCESS[_-]?KEY)[A-Z0-9_.-]*)["']?\s*[:=]\s*["']?([^"'\s,;}]{1,512})["']?"#)
            .expect("static regex is valid")
    });
    let key_filter = SENSITIVE_KEY.get_or_init(|| {
        Regex::new(r"(?i)(API[_-]?KEY|TOKEN|SECRET|PASSWORD|PRIVATE[_-]?KEY|ACCESS[_-]?KEY)")
            .expect("static regex is valid")
    });
    let captures = assignment.captures(line)?;
    let key = captures.get(1)?.as_str();
    if !key_filter.is_match(key) {
        return None;
    }
    Some((key.to_owned(), captures.get(2)?.as_str().to_owned()))
}

fn assignment_key(prefix: &str) -> Option<String> {
    let (_, key) = prefix.rsplit_once(['=', ':'])?;
    let key = key.trim().trim_matches(['"', '\'']);
    if key.is_empty() {
        None
    } else {
        Some(key.to_owned())
    }
}

fn masked_preview(key: &str, secret: &str) -> String {
    format!("{key}={}", mask(secret))
}

fn mask(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 8 {
        return "••••••••".to_owned();
    }
    let prefix: String = chars.iter().take(7).collect();
    let suffix: String = chars
        .iter()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{prefix}...{suffix}")
}

fn fingerprint(secret: &str) -> String {
    let digest = Sha256::digest(secret.as_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn scope_fingerprint(fingerprint: &str, path: &Path, line: u64) -> String {
    let mut digest = Sha256::new();
    digest.update(fingerprint.as_bytes());
    digest.update([0]);
    digest.update(path.to_string_lossy().as_bytes());
    digest.update(line.to_le_bytes());
    digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn entropy(value: &str) -> f64 {
    let mut counts = [0usize; 256];
    for byte in value.bytes() {
        counts[byte as usize] += 1;
    }
    let len = value.len() as f64;
    counts
        .into_iter()
        .filter(|count| *count > 0)
        .map(|count| {
            let probability = count as f64 / len;
            -probability * probability.log2()
        })
        .sum()
}

fn is_placeholder(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    [
        "your_",
        "your-",
        "example",
        "changeme",
        "change_me",
        "placeholder",
        "dummy",
        "fake",
        "test",
        "xxx",
        "localhost",
        "127.0.0.1",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn is_example_or_test(path: &Path) -> bool {
    let name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_lowercase();
    name.contains(".example")
        || name.contains(".sample")
        || name.contains(".template")
        || name.contains("test")
        || path.components().any(|component| {
            let component = component.as_os_str().to_string_lossy().to_ascii_lowercase();
            matches!(component.as_str(), "tests" | "fixtures" | "mocks")
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_and_masks_production_keys() {
        let finding = detect_line(
            "STRIPE_KEY=sk_live_1234567890abcdef",
            Path::new("/work/.env"),
        )
        .remove(0);
        assert_eq!(finding.rule_id, "production-key");
        assert_eq!(finding.severity, Severity::High);
        assert!(finding.masked_preview.contains("sk_live...cdef"));
        assert!(!finding.masked_preview.contains("1234567890abcdef"));
    }

    #[test]
    fn detects_plaintext_json_secret_fields() {
        let findings = detect_line(
            r#"{"api_key":"a8Fh2J7k9Lm3Np5Qr6St"}"#,
            Path::new("/work/.mcp.json"),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Medium);
        assert!(!findings[0].masked_preview.contains("a8Fh2J7k9Lm3Np5Qr6St"));
    }

    #[test]
    fn filters_placeholders_and_marks_examples_low() {
        assert!(detect_line("API_KEY=your_example_key", Path::new(".env")).is_empty());
        let finding = detect_line(
            "API_KEY=sk_live_1234567890abcdef",
            Path::new(".env.example"),
        )
        .remove(0);
        assert_eq!(finding.severity, Severity::Low);
    }

    #[test]
    fn entropy_is_used_for_sensitive_assignments() {
        let finding =
            detect_line("SERVICE_TOKEN=Ab9Kx3Qw8Lm2Tz6R", Path::new("config.toml")).remove(0);
        assert_eq!(finding.rule_id, "high-entropy-assignment");
    }

    #[test]
    fn masks_secrets_with_colons_without_leaking_prefixes() {
        let secret = "abc:defghijklmnop";
        let finding =
            detect_line(&format!("SERVICE_TOKEN={secret}"), Path::new("config.json")).remove(0);
        assert!(!finding.masked_preview.contains(secret));
        assert_eq!(finding.masked_preview, "SERVICE_TOKEN=abc:def...mnop");
    }
}
