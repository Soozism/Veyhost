//! AI command generation with the user's own API key (issue #28,
//! BYOK). Pure request/response shaping for an OpenAI-compatible
//! chat endpoint; the app owns the HTTP call and the key (stored
//! in the encrypted vault, never sent anywhere except the
//! endpoint the user configured). A generated command is inert
//! data until the user explicitly confirms it — there is no code
//! path from a model response to execution without that gate.

use serde_json::{Value, json};

pub const SYSTEM_PROMPT: &str = "You generate exactly one POSIX shell command for the user's request. \
Reply with the command only: no markdown fences, no explanation. \
Prefer read-only, non-destructive commands. If the request is ambiguous, \
choose the safest interpretation.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiEndpoint {
    /// e.g. `https://api.openai.com/v1` (no trailing slash needed).
    pub base_url: String,
    pub model: String,
}

impl AiEndpoint {
    pub fn chat_completions_url(&self) -> String {
        format!("{}/chat/completions", self.base_url.trim_end_matches('/'))
    }
    /// Only https endpoints, except loopback for local models
    /// (Ollama/LM Studio) where http never leaves the machine.
    pub fn validate(&self) -> Result<(), String> {
        let url = self.base_url.trim();
        let loopback = url.starts_with("http://127.0.0.1")
            || url.starts_with("http://localhost")
            || url.starts_with("http://[::1]");
        if url.starts_with("https://") || loopback {
            if self.model.trim().is_empty() {
                return Err("model name is empty".into());
            }
            Ok(())
        } else {
            Err("AI endpoint must be https (or http on loopback for a local model)".into())
        }
    }
}

pub fn build_chat_request(
    endpoint: &AiEndpoint,
    prompt: &str,
    host_context: Option<&str>,
) -> Value {
    let mut user = prompt.trim().to_string();
    if let Some(context) = host_context.filter(|c| !c.trim().is_empty()) {
        // Context is the read-only pack (OS/uptime/exceptions);
        // credentials are never part of it.
        user = format!("Host context:\n{}\n\nRequest: {user}", context.trim());
    }
    json!({
        "model": endpoint.model,
        "temperature": 0,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user},
        ],
    })
}

/// Extract the command from a chat-completions response. Markdown
/// fences are stripped; anything that is not a single command
/// (multi-line prose, empty) is refused rather than guessed at.
pub fn parse_chat_response(body: &Value) -> Result<String, String> {
    let content = body
        .pointer("/choices/0/message/content")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            body.pointer("/error/message")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| "AI response had no message content".into())
        })?;
    extract_command(content)
}

pub fn extract_command(content: &str) -> Result<String, String> {
    let mut text = content.trim();
    if let Some(rest) = text.strip_prefix("```") {
        // ```sh ... ``` or ``` ... ```
        let rest = rest
            .strip_prefix("sh")
            .or_else(|| rest.strip_prefix("bash"))
            .unwrap_or(rest);
        text = rest.trim().strip_suffix("```").unwrap_or(rest).trim();
    }
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    match lines.len() {
        0 => Err("AI returned an empty command".into()),
        1 => Ok(lines[0].to_string()),
        _ => Err("AI returned more than one line; refusing to guess which to run".into()),
    }
}

/// A generated command awaiting explicit user confirmation.
/// `confirm()` is the only way to get an executable string out,
/// and it consumes the value so approval cannot be replayed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAiCommand {
    command: String,
    pub prompt: String,
}

impl PendingAiCommand {
    pub fn new(command: String, prompt: String) -> Self {
        Self { command, prompt }
    }
    pub fn preview(&self) -> &str {
        &self.command
    }
    pub fn confirm(self) -> String {
        self.command
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_validation() {
        let ok = AiEndpoint {
            base_url: "https://api.example.com/v1/".into(),
            model: "m".into(),
        };
        assert!(ok.validate().is_ok());
        assert_eq!(
            ok.chat_completions_url(),
            "https://api.example.com/v1/chat/completions"
        );
        let local = AiEndpoint {
            base_url: "http://127.0.0.1:11434/v1".into(),
            model: "llama".into(),
        };
        assert!(local.validate().is_ok());
        let bad = AiEndpoint {
            base_url: "http://api.example.com/v1".into(),
            model: "m".into(),
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn response_parsing_and_confirmation_gate() {
        let body = json!({"choices":[{"message":{"content":"```sh\ndf -h /\n```"}}]});
        let cmd = parse_chat_response(&body).unwrap();
        assert_eq!(cmd, "df -h /");
        let pending = PendingAiCommand::new(cmd, "disk space".into());
        assert_eq!(pending.preview(), "df -h /");
        assert_eq!(pending.confirm(), "df -h /");
        assert!(extract_command("ls\nrm -rf /").is_err());
        assert!(extract_command("").is_err());
        let err = json!({"error":{"message":"bad key"}});
        assert_eq!(parse_chat_response(&err).unwrap_err(), "bad key");
    }
}
