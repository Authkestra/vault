//! Agent tool hooks that block reading likely secret files.
//!
//! This is best-effort protection for agent tool calls: it inspects the
//! structured tool input only and never prints or logs file contents.

use std::io::{Read, Write};
use std::path::Path;

use authkestra_vault_core::rules::FileKind;
use authkestra_vault_core::scanner::classify_file;
use serde_json::{Map, Value};

const INVALID_INPUT: &str = "akv hook: invalid input";
const BLOCKED_FILE: &str = "blocked access to a secret file";
const BLOCKED_SHELL: &str = "blocked shell command referencing a secret file";

enum Decision {
    Allow,
    Block(&'static str),
}

/// Read a PreToolUse hook payload from stdin and return the process exit code.
///
/// Exit code `2` blocks the tool call and writes a short reason to stderr;
/// exit code `0` allows it. Errors never echo the input or its contents.
pub fn run_pre_tool_use<R: Read, W: Write>(mut input: R, stderr: &mut W) -> i32 {
    let mut raw = String::new();
    if input.read_to_string(&mut raw).is_err() {
        return write_invalid_input(stderr);
    }

    let Ok(payload) = serde_json::from_str::<Value>(&raw) else {
        return write_invalid_input(stderr);
    };
    let Some(tool_name) = payload.get("tool_name").and_then(Value::as_str) else {
        return write_invalid_input(stderr);
    };
    let Some(tool_input) = payload.get("tool_input").and_then(Value::as_object) else {
        return write_invalid_input(stderr);
    };

    let decision = match evaluate(tool_name, tool_input) {
        Ok(decision) => decision,
        Err(()) => return write_invalid_input(stderr),
    };

    match decision {
        Decision::Allow => 0,
        Decision::Block(reason) => {
            let _ = writeln!(stderr, "akv hook: {reason}");
            2
        }
    }
}

fn write_invalid_input<W: Write>(stderr: &mut W) -> i32 {
    let _ = writeln!(stderr, "{INVALID_INPUT}");
    2
}

fn evaluate(tool_name: &str, tool_input: &Map<String, Value>) -> Result<Decision, ()> {
    match tool_name {
        "Read" | "Edit" | "Write" => {
            let path = required_string(tool_input, "file_path")?;
            Ok(check_file_path(Path::new(path)))
        }
        "Grep" | "Glob" => {
            if tool_name == "Grep"
                && let Some(glob) = optional_string(tool_input, "glob")?
                && is_secret_file_path(Path::new(glob))
            {
                return Ok(Decision::Block(BLOCKED_FILE));
            }
            let Some(path) = optional_string(tool_input, "path")? else {
                return Ok(Decision::Allow);
            };
            Ok(check_file_path(Path::new(path)))
        }
        "Bash" => {
            let command = required_string(tool_input, "command")?;
            Ok(check_shell_command(command))
        }
        _ => Ok(Decision::Allow),
    }
}

fn required_string<'a>(input: &'a Map<String, Value>, key: &str) -> Result<&'a str, ()> {
    input.get(key).and_then(Value::as_str).ok_or(())
}

fn optional_string<'a>(input: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>, ()> {
    match input.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        Some(_) => Err(()),
    }
}

fn check_file_path(path: &Path) -> Decision {
    if is_secret_file_path(path) {
        Decision::Block(BLOCKED_FILE)
    } else {
        Decision::Allow
    }
}

fn is_secret_file_path(path: &Path) -> bool {
    if matches!(classify_file(path), Some(FileKind::Env)) {
        return true;
    }
    is_private_key_path(path)
}

fn is_private_key_path(path: &Path) -> bool {
    let Some(raw_name) = path.file_name() else {
        return false;
    };
    let raw_name = raw_name.to_string_lossy().to_ascii_lowercase();
    let name = raw_name.strip_suffix(".bak").unwrap_or(&raw_name);

    if name.ends_with(".pub") {
        return false;
    }
    let standard_key = matches!(
        name,
        "id_rsa" | "id_dsa" | "id_ecdsa" | "id_ed25519" | "id_ecdsa_sk" | "id_ed25519_sk"
    );
    if standard_key || (name.starts_with("id_") && has_ancestor_directory(path, ".ssh")) {
        return true;
    }
    if name == "credentials" && has_ancestor_directory(path, ".aws") {
        return true;
    }

    let extension = Path::new(name)
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or_default();
    matches!(
        extension,
        "pem" | "key" | "p12" | "pfx" | "jks" | "keystore"
    )
}

fn has_ancestor_directory(path: &Path, directory_name: &str) -> bool {
    path.ancestors().skip(1).any(|ancestor| {
        ancestor
            .file_name()
            .is_some_and(|name| name.to_string_lossy().eq_ignore_ascii_case(directory_name))
    })
}

fn check_shell_command(command: &str) -> Decision {
    if shell_tokens(command)
        .iter()
        .any(|token| token_references_secret(token))
    {
        Decision::Block(BLOCKED_SHELL)
    } else {
        Decision::Allow
    }
}

fn shell_tokens(command: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut chars = command.chars();
    let mut in_single = false;
    let mut in_double = false;

    while let Some(ch) = chars.next() {
        if ch == '\\' && !in_single {
            if let Some(escaped) = chars.next() {
                current.push(escaped);
            }
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if !in_single
            && !in_double
            && (ch.is_whitespace() || matches!(ch, ';' | '|' | '&' | '(' | ')' | '<' | '>' | '`'))
        {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            continue;
        }
        current.push(ch);
    }

    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn token_references_secret(token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    if path_references_secret(token) {
        return true;
    }
    if let Some(rest) = token.strip_prefix('@')
        && path_references_secret(rest)
    {
        return true;
    }
    token.split('=').skip(1).any(path_references_secret)
        || token.split(':').skip(1).any(path_references_secret)
}

fn path_references_secret(candidate: &str) -> bool {
    !candidate.is_empty() && is_secret_file_path(Path::new(candidate))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn run(json: &str) -> (i32, String) {
        let mut stderr = Vec::new();
        let code = run_pre_tool_use(Cursor::new(json), &mut stderr);
        (code, String::from_utf8(stderr).unwrap())
    }

    fn file_call(tool: &str, field: &str, path: &str) -> String {
        let mut tool_input = Map::new();
        tool_input.insert(field.to_owned(), Value::String(path.to_owned()));
        serde_json::json!({
            "tool_name": tool,
            "tool_input": Value::Object(tool_input),
        })
        .to_string()
    }

    fn shell_call(command: &str) -> String {
        serde_json::json!({
            "tool_name": "Bash",
            "tool_input": { "command": command },
        })
        .to_string()
    }

    #[test]
    fn blocks_file_tools_targeting_env_and_private_keys() {
        for (tool, field, path) in [
            ("Read", "file_path", ".env"),
            ("Read", "file_path", ".env.local"),
            ("Edit", "file_path", ".env.bak"),
            ("Write", "file_path", "id_rsa"),
            ("Read", "file_path", "/home/user/.ssh/id_ed25519"),
            ("Read", "file_path", "certs/server.pem"),
            ("Grep", "path", ".env"),
            ("Glob", "path", "~/.ssh/id_rsa"),
        ] {
            let (code, stderr) = run(&file_call(tool, field, path));
            assert_eq!(code, 2, "{tool} {field}={path} should be blocked");
            assert!(
                stderr.starts_with("akv hook: "),
                "stderr should contain a hook reason: {stderr:?}"
            );
        }
    }

    #[test]
    fn allows_env_example_normal_sources_and_public_keys() {
        for (tool, field, path) in [
            ("Read", "file_path", ".env.example"),
            ("Read", "file_path", ".env.sample"),
            ("Edit", "file_path", "src/main.rs"),
            ("Write", "file_path", "README.md"),
            ("Read", "file_path", "/home/user/.ssh/id_ed25519.pub"),
            ("Grep", "path", "src"),
            ("Glob", "path", "."),
        ] {
            let (code, stderr) = run(&file_call(tool, field, path));
            assert_eq!(code, 0, "{tool} {field}={path} should be allowed");
            assert!(
                stderr.is_empty(),
                "allowed call wrote to stderr: {stderr:?}"
            );
        }
    }

    #[test]
    fn blocks_shell_commands_referencing_secret_files() {
        for command in [
            "cat .env",
            "cat ./.env.local",
            "cat .env.bak",
            "cat ~/.ssh/id_rsa",
            "cat ~/.ssh/id_ed25519",
            "cat certs/server.pem",
            "grep -R SECRET .env",
            "echo ok && cat .env",
            "cat \"./.env\"",
            "cat .env.example > .env",
        ] {
            let (code, stderr) = run(&shell_call(command));
            assert_eq!(code, 2, "command {command:?} should be blocked");
            assert!(
                stderr.starts_with("akv hook: "),
                "stderr should contain a hook reason: {stderr:?}"
            );
        }
    }

    #[test]
    fn allows_safe_shell_commands() {
        for command in [
            "cat .env.example",
            "cat .env.example && ls",
            "cat src/main.rs",
            "echo \"safe .env.example reference\"",
            "cat ~/.ssh/id_ed25519.pub",
        ] {
            let (code, stderr) = run(&shell_call(command));
            assert_eq!(code, 0, "command {command:?} should be allowed");
            assert!(
                stderr.is_empty(),
                "allowed call wrote to stderr: {stderr:?}"
            );
        }
    }

    #[test]
    fn malformed_or_missing_input_exits_two_with_reason() {
        for input in [
            "",
            "not json",
            r#"{"tool_input":{}}"#,
            r#"{"tool_name":"Read"}"#,
            r#"{"tool_name":"Read","tool_input":"oops"}"#,
            r#"{"tool_name":"Read","tool_input":{"file_path":42}}"#,
        ] {
            let (code, stderr) = run(input);
            assert_eq!(code, 2, "input {input:?} should be rejected");
            assert!(
                stderr.starts_with("akv hook: "),
                "stderr should contain a reason: {stderr:?}"
            );
        }

        let (code, stderr) = run("not json");
        assert_eq!(code, 2);
        assert_eq!(stderr.trim(), "akv hook: invalid input");
    }

    #[test]
    fn blocks_grep_globs_targeting_secret_files() {
        for glob in [".env*", "**/*.pem", "**/.env.local", "**/id_rsa"] {
            let input = serde_json::json!({
                "tool_name": "Grep",
                "tool_input": {
                    "pattern": "SECRET",
                    "path": ".",
                    "glob": glob,
                },
            })
            .to_string();
            let (code, stderr) = run(&input);
            assert_eq!(code, 2, "Grep glob {glob:?} should be blocked");
            assert!(
                stderr.starts_with("akv hook: "),
                "stderr should contain a hook reason: {stderr:?}"
            );
        }
    }

    #[test]
    fn allows_safe_grep_globs_and_glob_tool_patterns() {
        for glob in ["*.rs", ".env.example", "src/**/*.ts"] {
            let input = serde_json::json!({
                "tool_name": "Grep",
                "tool_input": {
                    "pattern": "SECRET",
                    "path": ".",
                    "glob": glob,
                },
            })
            .to_string();
            let (code, stderr) = run(&input);
            assert_eq!(code, 0, "Grep glob {glob:?} should be allowed");
            assert!(
                stderr.is_empty(),
                "allowed call wrote to stderr: {stderr:?}"
            );
        }

        let glob_tool = serde_json::json!({
            "tool_name": "Glob",
            "tool_input": {
                "pattern": ".env*",
                "path": ".",
            },
        })
        .to_string();
        let (code, stderr) = run(&glob_tool);
        assert_eq!(code, 0, "Glob only lists names and should be allowed");
        assert!(
            stderr.is_empty(),
            "allowed call wrote to stderr: {stderr:?}"
        );
    }

    #[test]
    fn allows_non_key_id_prefixes_in_file_and_shell_tools() {
        for path in ["src/id_generator.rs", "tests/id_generator_test.rs"] {
            let (code, stderr) = run(&file_call("Read", "file_path", path));
            assert_eq!(code, 0, "Read {path} should be allowed");
            assert!(
                stderr.is_empty(),
                "allowed call wrote to stderr: {stderr:?}"
            );
        }

        for command in ["pytest -k id_lookup", "grep -R id_lookup src"] {
            let (code, stderr) = run(&shell_call(command));
            assert_eq!(code, 0, "command {command:?} should be allowed");
            assert!(
                stderr.is_empty(),
                "allowed call wrote to stderr: {stderr:?}"
            );
        }
    }

    #[test]
    fn still_blocks_standard_ssh_key_names_and_custom_ids_under_ssh() {
        for path in [
            "id_rsa",
            "id_dsa",
            "id_ecdsa",
            "id_ed25519",
            "id_ecdsa_sk",
            "id_ed25519_sk",
            "/home/user/.ssh/id_custom",
        ] {
            let (code, stderr) = run(&file_call("Read", "file_path", path));
            assert_eq!(code, 2, "Read {path} should be blocked");
            assert!(
                stderr.starts_with("akv hook: "),
                "stderr should contain a hook reason: {stderr:?}"
            );
        }

        let (code, stderr) = run(&shell_call("cat ~/.ssh/id_custom"));
        assert_eq!(code, 2, "custom id under .ssh should be blocked");
        assert!(
            stderr.starts_with("akv hook: "),
            "stderr should contain a hook reason: {stderr:?}"
        );
    }

    #[test]
    fn unknown_tools_are_allowed() {
        let (code, stderr) =
            run(r#"{"tool_name":"WebFetch","tool_input":{"url":"https://example.com"}}"#);
        assert_eq!(code, 0);
        assert!(stderr.is_empty());
    }

    #[test]
    fn blocked_output_never_echoes_command_content() {
        let secret = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx";
        let input = shell_call(&format!("cat .env # {secret}"));
        let (code, stderr) = run(&input);
        assert_eq!(code, 2);
        assert!(!stderr.contains(secret), "raw secret leaked: {stderr}");
        assert!(!stderr.contains(".env"), "command echoed: {stderr}");
    }
}
