//! Stdio Model Context Protocol (MCP) server exposing the scanner as a tool.

use std::fs;
use std::io::{self, BufRead, Write};
use std::path::Path;

use authkestra_vault_core::rules::redact_secrets;
use authkestra_vault_core::{ScanConfig, Severity};
use serde_json::{Value, json};

const PROTOCOL_VERSION_FALLBACK: &str = "2025-03-26";
const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-03-26", "2024-11-05"];

pub fn serve_stdio() -> Result<(), Box<dyn std::error::Error>> {
    let working_dir = std::env::current_dir()?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    let input = stdin.lock();
    let mut output = stdout.lock();
    serve(&working_dir, input, &mut output)?;
    Ok(())
}

pub fn serve<R: BufRead, W: Write>(
    working_dir: &Path,
    mut reader: R,
    writer: &mut W,
) -> io::Result<()> {
    let mut line = Vec::new();
    loop {
        line.clear();
        let bytes = reader.read_until(b'\n', &mut line)?;
        if bytes == 0 {
            break;
        }
        if let Some(response) = handle_line(working_dir, &line) {
            let serialized = serde_json::to_string(&response)
                .map_err(|error| io::Error::other(error.to_string()))?;
            writeln!(writer, "{serialized}")?;
            writer.flush()?;
        }
    }
    Ok(())
}

fn handle_line(working_dir: &Path, line: &[u8]) -> Option<Value> {
    let message: Value = match serde_json::from_slice(line) {
        Ok(value) => value,
        Err(_) => return Some(error_response(Value::Null, -32700, "Parse error")),
    };
    if let Some(batch) = message.as_array() {
        if batch.is_empty() {
            return Some(error_response(Value::Null, -32600, "Invalid Request"));
        }
        let responses: Vec<Value> = batch
            .iter()
            .filter_map(|item| handle_message(working_dir, item))
            .collect();
        return if responses.is_empty() {
            None
        } else {
            Some(Value::Array(responses))
        };
    }
    handle_message(working_dir, &message)
}

fn handle_message(working_dir: &Path, message: &Value) -> Option<Value> {
    let Some(object) = message.as_object() else {
        return Some(error_response(Value::Null, -32600, "Invalid Request"));
    };
    let id = object.get("id").cloned();
    let Some(method) = object.get("method").and_then(Value::as_str) else {
        return Some(error_response(
            id.unwrap_or(Value::Null),
            -32600,
            "Invalid Request",
        ));
    };
    if method == "notifications/initialized" {
        return None;
    }
    let id = id?;
    let params = object.get("params").cloned().unwrap_or(Value::Null);
    match method {
        "initialize" => Some(success_response(id, initialize_result(&params))),
        "ping" => Some(success_response(id, json!({}))),
        "tools/list" => Some(success_response(id, tools_list_result())),
        "tools/call" => Some(match handle_tools_call(working_dir, &params) {
            Ok(result) => success_response(id, result),
            Err(message) => error_response(id, -32602, &redact_secrets(&message)),
        }),
        _ => Some(error_response(id, -32601, "Method not found")),
    }
}

fn success_response(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn error_response(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code, "message": message}
    })
}

fn initialize_result(params: &Value) -> Value {
    let protocol_version = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .filter(|version| SUPPORTED_PROTOCOL_VERSIONS.contains(version))
        .unwrap_or(PROTOCOL_VERSION_FALLBACK);
    json!({
        "protocolVersion": protocol_version,
        "capabilities": {"tools": {}},
        "serverInfo": {"name": "akv", "version": env!("CARGO_PKG_VERSION")}
    })
}

fn tools_list_result() -> Value {
    json!({
        "tools": [{
            "name": "scan",
            "description": "Scan files for exposed secrets and return finding metadata.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Directory to scan, relative to the server working directory.",
                        "default": "."
                    }
                },
                "additionalProperties": false
            }
        }]
    })
}

fn handle_tools_call(working_dir: &Path, params: &Value) -> Result<Value, String> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing tool name".to_owned())?;
    if name != "scan" {
        return Err(format!("unknown tool: {name}"));
    }

    let arguments = params.get("arguments").unwrap_or(&Value::Null);
    let requested_path = match arguments {
        Value::Null => ".",
        Value::Object(map) => match map.get("path") {
            None | Some(Value::Null) => ".",
            Some(Value::String(path)) => path.as_str(),
            Some(_) => return Err("scan argument 'path' must be a string".to_owned()),
        },
        _ => return Err("scan arguments must be an object".to_owned()),
    };

    match scan_directory(working_dir, requested_path) {
        Ok(findings) => {
            let values: Vec<Value> = findings.iter().map(ScanFinding::to_json).collect();
            let text =
                serde_json::to_string(&Value::Array(values)).unwrap_or_else(|_| "[]".to_owned());
            Ok(json!({
                "content": [{"type": "text", "text": text}],
                "isError": false
            }))
        }
        Err(message) => Ok(tool_error(&redact_secrets(&message))),
    }
}

fn tool_error(message: &str) -> Value {
    json!({
        "content": [{"type": "text", "text": message}],
        "isError": true
    })
}

struct ScanFinding {
    file_path: String,
    line: Option<usize>,
    key_name: Option<String>,
    rule_id: String,
    severity: &'static str,
}

impl ScanFinding {
    fn to_json(&self) -> Value {
        json!({
            "file_path": &self.file_path,
            "line": self.line,
            "key_name": &self.key_name,
            "rule_id": &self.rule_id,
            "severity": self.severity
        })
    }
}

fn scan_directory(working_dir: &Path, requested_path: &str) -> Result<Vec<ScanFinding>, String> {
    let canonical_working_dir = fs::canonicalize(working_dir)
        .map_err(|error| format!("cannot resolve working directory: {error}"))?;
    let path_unavailable =
        || format!("path is not available within the working directory: {requested_path}");
    let canonical_requested =
        fs::canonicalize(working_dir.join(requested_path)).map_err(|_| path_unavailable())?;
    if !canonical_requested.starts_with(&canonical_working_dir) {
        return Err(path_unavailable());
    }
    let root = canonical_requested.to_str().ok_or_else(path_unavailable)?;

    let config = ScanConfig {
        roots: vec![root.to_owned()],
        ..ScanConfig::default()
    };
    let mut findings = Vec::new();
    authkestra_vault_core::scanner::scan_directories_confined(
        &config,
        &canonical_working_dir,
        |finding| {
            let relative_path = Path::new(&finding.file_path)
                .strip_prefix(&canonical_working_dir)
                .map(|path| path.to_string_lossy().into_owned())
                .unwrap_or_else(|_| finding.file_path.clone());
            findings.push(ScanFinding {
                file_path: redact_secrets(&relative_path),
                line: finding.line_number,
                key_name: finding.key_name.as_deref().map(redact_secrets),
                rule_id: finding.rule_id,
                severity: severity_label(finding.severity),
            });
        },
    )
    .map_err(|error| error.to_string())?;

    Ok(findings)
}

fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use authkestra_vault_core::ScanConfig;
    use serde_json::{Value, json};
    use std::fs;
    use std::io::Cursor;
    use std::path::Path;

    const RAW_SECRET: &str = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx"; // gitleaks:allow
    const GENERIC_SECRET: &str = "Ab9Kx3Qw8Lm2Tz6R5Vp8Yc"; // gitleaks:allow

    fn run_session(working_dir: &Path, lines: &[String]) -> Vec<Value> {
        let input: String = lines.iter().map(|line| format!("{line}\n")).collect();
        let mut out = Vec::new();
        serve(working_dir, Cursor::new(input.into_bytes()), &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        text.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn request(id: u64, method: &str, params: Value) -> String {
        json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string()
    }

    fn scan_call(id: u64, arguments: Value) -> String {
        request(
            id,
            "tools/call",
            json!({"name": "scan", "arguments": arguments}),
        )
    }

    fn write_file(dir: &Path, relative: &str, content: &str) {
        let path = dir.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    fn fingerprint_for(dir: &Path) -> String {
        let config = ScanConfig {
            roots: vec![dir.to_string_lossy().into_owned()],
            ..ScanConfig::default()
        };
        let mut fingerprints = Vec::new();
        authkestra_vault_core::scanner::scan_directories(&config, |finding| {
            fingerprints.push(finding.fingerprint);
        })
        .unwrap();
        assert_eq!(fingerprints.len(), 1);
        fingerprints.remove(0)
    }

    #[test]
    fn handles_initialize_notification_ping_and_tools_list() {
        let dir = tempfile::tempdir().unwrap();
        let responses = run_session(
            dir.path(),
            &[
                request(1, "initialize", json!({"protocolVersion": "2025-03-26"})),
                json!({"jsonrpc": "2.0", "method": "notifications/initialized"}).to_string(),
                request(2, "ping", json!({})),
                request(3, "tools/list", json!({})),
            ],
        );

        assert_eq!(
            responses.len(),
            3,
            "notifications must not get a reply: {responses:?}"
        );
        assert_eq!(responses[0]["id"], 1);
        assert_eq!(responses[0]["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(responses[0]["result"]["capabilities"], json!({"tools": {}}));
        assert_eq!(responses[0]["result"]["serverInfo"]["name"], "akv");
        assert_eq!(
            responses[0]["result"]["serverInfo"]["version"],
            env!("CARGO_PKG_VERSION")
        );

        assert_eq!(responses[1]["id"], 2);
        assert_eq!(responses[1]["result"], json!({}));

        assert_eq!(responses[2]["id"], 3);
        let tools = responses[2]["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "scan");
        assert_eq!(tools[0]["inputSchema"]["type"], "object");
        assert_eq!(
            tools[0]["inputSchema"]["properties"]["path"]["type"],
            "string"
        );
        assert!(
            tools[0]["inputSchema"]
                .get("required")
                .and_then(Value::as_array)
                .is_none_or(|required| !required.contains(&json!("path"))),
            "path must be optional: {tools:?}"
        );
    }

    #[test]
    fn initialize_negotiates_only_supported_protocol_versions() {
        let dir = tempfile::tempdir().unwrap();
        let responses = run_session(
            dir.path(),
            &[
                json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}).to_string(),
                request(2, "initialize", json!({})),
                request(3, "initialize", json!({"protocolVersion": "1999-01-01"})),
                request(4, "initialize", json!({"protocolVersion": "2024-11-05"})),
            ],
        );

        assert_eq!(responses.len(), 4);
        assert_eq!(responses[0]["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(responses[1]["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(responses[2]["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(responses[3]["result"]["protocolVersion"], "2024-11-05");
    }

    #[test]
    fn scan_tool_returns_only_safe_fields_and_never_leaks_secret_or_fingerprint() {
        let dir = tempfile::tempdir().unwrap();
        write_file(
            dir.path(),
            ".env",
            &format!("OPENAI_API_KEY={RAW_SECRET}\n"),
        );
        let fingerprint = fingerprint_for(dir.path());

        let responses = run_session(dir.path(), &[scan_call(1, json!({}))]);
        assert_eq!(responses.len(), 1);
        let result = &responses[0]["result"];
        assert_eq!(result["isError"], false);
        let content = result["content"].as_array().unwrap();
        assert_eq!(content.len(), 1);
        assert_eq!(content[0]["type"], "text");
        let text = content[0]["text"].as_str().unwrap();
        let findings: Value = serde_json::from_str(text).unwrap();
        let findings = findings.as_array().unwrap();
        assert_eq!(findings.len(), 1);

        let mut keys: Vec<&str> = findings[0]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec!["file_path", "key_name", "line", "rule_id", "severity"]
        );
        assert_eq!(findings[0]["file_path"], ".env");
        assert_eq!(findings[0]["line"], 1);
        assert_eq!(findings[0]["key_name"], "OPENAI_API_KEY");
        assert_eq!(findings[0]["rule_id"], "openai-key");
        assert_eq!(findings[0]["severity"], "high");

        let entire = serde_json::to_string(&responses).unwrap();
        assert!(!entire.contains(RAW_SECRET), "raw secret leaked: {entire}");
        assert!(
            !entire.contains(&fingerprint),
            "fingerprint leaked: {entire}"
        );
        assert!(!entire.contains("masked_preview"));
        assert!(!entire.contains("fingerprint"));
    }

    #[test]
    fn scan_tool_accepts_relative_subdirectory_and_reports_relative_path() {
        let dir = tempfile::tempdir().unwrap();
        write_file(
            dir.path(),
            "nested/.env",
            &format!("CUSTOM_API_KEY={GENERIC_SECRET}\n"),
        );

        let responses = run_session(dir.path(), &[scan_call(1, json!({"path": "nested"}))]);
        let result = &responses[0]["result"];
        assert_eq!(result["isError"], false);
        let text = result["content"][0]["text"].as_str().unwrap();
        let findings: Value = serde_json::from_str(text).unwrap();
        let expected_path = Path::new("nested").join(".env");
        assert_eq!(
            findings[0]["file_path"],
            expected_path.to_string_lossy().as_ref()
        );
        assert_eq!(findings[0]["key_name"], "CUSTOM_API_KEY");
        assert_eq!(findings[0]["rule_id"], "generic-env-secret");
        assert!(!text.contains(GENERIC_SECRET));
    }

    #[test]
    fn rejects_path_escape_with_parent_directory_and_keeps_serving() {
        let root = tempfile::tempdir().unwrap();
        let working = root.path().join("work");
        let outside = root.path().join("outside");
        fs::create_dir_all(&working).unwrap();
        fs::create_dir_all(&outside).unwrap();
        write_file(&outside, ".env", &format!("OPENAI_API_KEY={RAW_SECRET}\n"));

        let responses = run_session(
            &working,
            &[
                scan_call(1, json!({"path": "../outside"})),
                request(2, "ping", json!({})),
            ],
        );

        assert_eq!(responses.len(), 2);
        let result = &responses[0]["result"];
        assert_eq!(result["isError"], true);
        let message = result["content"][0]["text"].as_str().unwrap();
        assert_eq!(
            message,
            "path is not available within the working directory: ../outside"
        );
        assert!(!message.contains(RAW_SECRET));
        assert_eq!(responses[1]["result"], json!({}));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_pointing_outside_working_directory() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let working = root.path().join("work");
        let outside = root.path().join("outside");
        fs::create_dir_all(&working).unwrap();
        fs::create_dir_all(&outside).unwrap();
        write_file(&outside, ".env", &format!("OPENAI_API_KEY={RAW_SECRET}\n"));
        symlink(&outside, working.join("escape")).unwrap();

        let responses = run_session(&working, &[scan_call(1, json!({"path": "escape"}))]);
        let result = &responses[0]["result"];
        assert_eq!(result["isError"], true);
        let message = result["content"][0]["text"].as_str().unwrap();
        assert_eq!(
            message,
            "path is not available within the working directory: escape"
        );
        assert!(!message.contains(RAW_SECRET));
    }

    #[test]
    fn rejects_missing_path_as_tool_error_and_keeps_serving() {
        let dir = tempfile::tempdir().unwrap();
        let responses = run_session(
            dir.path(),
            &[
                scan_call(1, json!({"path": "missing"})),
                request(2, "ping", json!({})),
            ],
        );

        assert_eq!(responses.len(), 2);
        let result = &responses[0]["result"];
        assert_eq!(result["isError"], true);
        let message = result["content"][0]["text"].as_str().unwrap();
        assert_eq!(
            message,
            "path is not available within the working directory: missing"
        );
        assert_eq!(responses[1]["result"], json!({}));
    }

    #[test]
    fn rejects_unknown_tool_and_invalid_arguments_as_jsonrpc_errors() {
        let dir = tempfile::tempdir().unwrap();
        let responses = run_session(
            dir.path(),
            &[
                request(1, "tools/call", json!({"name": "write", "arguments": {}})),
                scan_call(2, json!({"path": 123})),
                request(3, "tools/call", json!({})),
                scan_call(4, json!("not-an-object")),
                request(5, "ping", json!({})),
            ],
        );

        assert_eq!(responses.len(), 5);
        for (index, response) in responses[..4].iter().enumerate() {
            assert_eq!(response["jsonrpc"], "2.0");
            assert_eq!(response["id"], (index + 1) as u64);
            assert_eq!(response["error"]["code"], -32602, "response: {response}");
            assert!(response.get("result").is_none());
        }
        assert!(
            responses[2]["error"]["message"]
                .as_str()
                .unwrap()
                .contains("missing tool name")
        );
        assert_eq!(responses[4]["result"], json!({}));
    }

    #[test]
    fn handles_batch_requests_and_excludes_notifications() {
        let dir = tempfile::tempdir().unwrap();
        let batch = format!(
            "[{}, {}, {}]",
            request(2, "tools/list", json!({})),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            request(3, "ping", json!({}))
        );
        let responses = run_session(dir.path(), &[batch]);

        assert_eq!(responses.len(), 1);
        let items = responses[0].as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["id"], 2);
        assert_eq!(items[0]["result"]["tools"][0]["name"], "scan");
        assert_eq!(items[1]["id"], 3);
        assert_eq!(items[1]["result"], json!({}));
    }

    #[test]
    fn rejects_empty_batch_and_ignores_notification_only_batch() {
        let dir = tempfile::tempdir().unwrap();
        let responses = run_session(
            dir.path(),
            &[
                "[]".to_owned(),
                format!("[{}]", json!({"jsonrpc": "2.0", "method": "ping"})),
                request(1, "ping", json!({})),
            ],
        );

        assert_eq!(responses.len(), 2);
        assert!(responses[0]["id"].is_null());
        assert_eq!(responses[0]["error"]["code"], -32600);
        assert_eq!(responses[1]["id"], 1);
        assert_eq!(responses[1]["result"], json!({}));
    }

    #[test]
    fn scan_tool_redacts_credentials_from_key_name_and_file_path() {
        const AWS_KEY: &str = "AKIAABCDEFGHIJKLMNOP"; // gitleaks:allow
        let dir = tempfile::tempdir().unwrap();
        write_file(
            dir.path(),
            "config.json",
            &format!("{{\"{AWS_KEY}\":\"{RAW_SECRET}\"}}\n"),
        );

        let responses = run_session(dir.path(), &[scan_call(1, json!({}))]);
        let result = &responses[0]["result"];
        assert_eq!(result["isError"], false);
        let findings: Value =
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        let findings = findings.as_array().unwrap();
        assert_eq!(findings.len(), 2);
        let openai = findings
            .iter()
            .find(|finding| finding["rule_id"] == "openai-key")
            .unwrap();
        assert_eq!(openai["key_name"], "[REDACTED]");
        let entire = serde_json::to_string(&responses).unwrap();
        assert!(!entire.contains(AWS_KEY), "AWS credential leaked: {entire}");
        assert!(!entire.contains(RAW_SECRET), "raw secret leaked: {entire}");

        let file_dir = tempfile::tempdir().unwrap();
        let file_name = format!(".env.{RAW_SECRET}");
        write_file(
            file_dir.path(),
            &file_name,
            &format!("CUSTOM_API_KEY={GENERIC_SECRET}\n"),
        );
        let responses = run_session(file_dir.path(), &[scan_call(1, json!({}))]);
        let result = &responses[0]["result"];
        assert_eq!(result["isError"], false);
        let findings: Value =
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(findings[0]["file_path"], ".env.[REDACTED]");
        let entire = serde_json::to_string(&responses).unwrap();
        assert!(!entire.contains(RAW_SECRET), "raw secret leaked: {entire}");
        assert!(
            !entire.contains(GENERIC_SECRET),
            "generic secret leaked: {entire}"
        );
    }

    #[test]
    fn redacts_credentials_from_tool_and_protocol_error_messages() {
        let dir = tempfile::tempdir().unwrap();
        let missing_path = format!("missing-{RAW_SECRET}");
        let responses = run_session(
            dir.path(),
            &[
                scan_call(1, json!({"path": missing_path})),
                request(2, "tools/call", json!({"name": RAW_SECRET})),
            ],
        );

        let result = &responses[0]["result"];
        assert_eq!(result["isError"], true);
        assert_eq!(
            result["content"][0]["text"],
            "path is not available within the working directory: missing-[REDACTED]"
        );
        assert_eq!(responses[1]["error"]["code"], -32602);
        assert_eq!(responses[1]["error"]["message"], "unknown tool: [REDACTED]");
        let entire = serde_json::to_string(&responses).unwrap();
        assert!(!entire.contains(RAW_SECRET), "raw secret leaked: {entire}");
    }

    #[cfg(unix)]
    #[test]
    fn confines_git_ignore_reads_to_the_working_directory() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let working = root.path().join("work");
        let outside = root.path().join("outside");
        fs::create_dir_all(working.join(".git").join("info")).unwrap();
        write_file(&working, ".env", &format!("OPENAI_API_KEY={RAW_SECRET}\n"));

        let outside_ignore = outside.join("ignore");
        write_file(&outside, "ignore", ".env\n");
        symlink(&outside_ignore, working.join(".gitignore")).unwrap();

        let responses = run_session(&working, &[scan_call(1, json!({}))]);
        let result = &responses[0]["result"];
        assert_eq!(result["isError"], false);
        let findings: Value =
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(findings.as_array().unwrap().len(), 1);
        assert_eq!(findings[0]["severity"], "high");

        fs::remove_file(working.join(".gitignore")).unwrap();
        symlink(
            &outside_ignore,
            working.join(".git").join("info").join("exclude"),
        )
        .unwrap();

        let responses = run_session(&working, &[scan_call(1, json!({}))]);
        let result = &responses[0]["result"];
        assert_eq!(result["isError"], false);
        let findings: Value =
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(findings.as_array().unwrap().len(), 1);
        assert_eq!(findings[0]["severity"], "high");
        let entire = serde_json::to_string(&responses).unwrap();
        assert!(!entire.contains(RAW_SECRET), "raw secret leaked: {entire}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rejects_non_utf8_canonical_path_instead_of_lossy_rewrite() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let working = root.path().join("work");
        let outside = root.path().join("outside");
        fs::create_dir_all(&working).unwrap();
        fs::create_dir_all(&outside).unwrap();
        write_file(&outside, ".env", &format!("OPENAI_API_KEY={RAW_SECRET}\n"));
        symlink(&outside, working.join("real-\u{fffd}")).unwrap();
        let real = working.join(OsString::from_vec(b"real-\xff".to_vec()));
        fs::create_dir(&real).unwrap();
        symlink(&real, working.join("entry")).unwrap();

        let responses = run_session(&working, &[scan_call(1, json!({"path": "entry"}))]);
        let result = &responses[0]["result"];
        assert_eq!(result["isError"], true);
        assert_eq!(
            result["content"][0]["text"],
            "path is not available within the working directory: entry"
        );
        let entire = serde_json::to_string(&responses).unwrap();
        assert!(!entire.contains(RAW_SECRET), "raw secret leaked: {entire}");

        let non_utf8_working = root.path().join(OsString::from_vec(b"work-\xff".to_vec()));
        fs::create_dir(&non_utf8_working).unwrap();
        write_file(
            &non_utf8_working,
            ".env",
            &format!("OPENAI_API_KEY={RAW_SECRET}\n"),
        );
        let responses = run_session(&non_utf8_working, &[scan_call(1, json!({}))]);
        let result = &responses[0]["result"];
        assert_eq!(result["isError"], true);
        assert_eq!(
            result["content"][0]["text"],
            "path is not available within the working directory: ."
        );
        let entire = serde_json::to_string(&responses).unwrap();
        assert!(!entire.contains(RAW_SECRET), "raw secret leaked: {entire}");
    }

    #[test]
    fn unknown_method_and_bad_json_return_jsonrpc_errors_without_terminating() {
        let dir = tempfile::tempdir().unwrap();
        let responses = run_session(
            dir.path(),
            &[
                request(1, "does/not/exist", json!({})),
                "{not valid json".to_owned(),
                request(2, "ping", json!({})),
            ],
        );

        assert_eq!(responses.len(), 3);
        assert_eq!(responses[0]["jsonrpc"], "2.0");
        assert_eq!(responses[0]["id"], 1);
        assert_eq!(responses[0]["error"]["code"], -32601);
        assert_eq!(responses[1]["jsonrpc"], "2.0");
        assert!(responses[1]["id"].is_null());
        assert_eq!(responses[1]["error"]["code"], -32700);
        assert_eq!(responses[2]["id"], 2);
        assert_eq!(responses[2]["result"], json!({}));
    }
}
