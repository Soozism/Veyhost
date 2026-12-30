//! MCP server core and companion-CLI logic (issue #29).
//!
//! Transport is stdio JSON-RPC 2.0 (the MCP local transport): the
//! CLI binary owns stdin/stdout, this module owns the protocol.
//! Permission levels are explicit and read-only by default; a
//! write tool call without approval is refused with a JSON-RPC
//! error, never executed. There is no network listener, so there
//! is no unauthenticated remote access surface.

use serde_json::{Value, json};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum McpPermission {
    /// List hosts, read monitoring/context. Default.
    #[default]
    ReadOnly,
    /// Read plus operations the user approves per call.
    ApproveWrites,
    /// Read plus writes without per-call approval. Opt-in only.
    Full,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpHost {
    pub id: String,
    pub name: String,
    pub hostname: String,
    pub port: u16,
    pub username: Option<String>,
    pub read_only: bool,
}

/// What the host application supplies. Implementations must not
/// expose credentials through any of these.
pub trait McpBackend {
    fn list_hosts(&self) -> Vec<McpHost>;
    /// Read-only monitoring context for one host, if available.
    fn host_context(&self, host_id: &str) -> Option<String>;
    /// Run a command. Only called after the permission check in
    /// [`handle_request`] passes.
    fn run_command(&mut self, host_id: &str, command: &str) -> Result<String, String>;
}

pub const PROTOCOL_VERSION: &str = "2024-11-05";

fn result(id: &Value, value: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": value})
}

fn error(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn tool_text(text: String) -> Value {
    json!({"content": [{"type": "text", "text": text}], "isError": false})
}

fn tool_error(text: String) -> Value {
    json!({"content": [{"type": "text", "text": text}], "isError": true})
}

pub fn tools_list() -> Value {
    json!({"tools": [
        {
            "name": "list_hosts",
            "description": "List configured hosts (no credentials).",
            "inputSchema": {"type": "object", "properties": {}}
        },
        {
            "name": "host_context",
            "description": "Read-only monitoring context for one host.",
            "inputSchema": {"type": "object", "properties": {
                "host_id": {"type": "string"}}, "required": ["host_id"]}
        },
        {
            "name": "run_command",
            "description": "Run a command on a host. Requires write permission; refused in read-only mode and without approval in approve mode.",
            "inputSchema": {"type": "object", "properties": {
                "host_id": {"type": "string"},
                "command": {"type": "string"},
                "approved": {"type": "boolean"}},
                "required": ["host_id", "command"]}
        }
    ]})
}

/// Handle one JSON-RPC request. `None` for notifications.
/// `approve` is the app's per-call approval callback, consulted
/// only in `ApproveWrites` mode; the `approved` argument inside
/// the request itself is never trusted as approval.
pub fn handle_request(
    request: &Value,
    permission: McpPermission,
    backend: &mut dyn McpBackend,
    approve: &mut dyn FnMut(&str, &str) -> bool,
) -> Option<Value> {
    let method = request.get("method").and_then(Value::as_str).unwrap_or("");
    let id = request.get("id").cloned();
    if id.is_none() {
        return None; // notification
    }
    let id = id.unwrap_or(Value::Null);
    match method {
        "initialize" => Some(result(
            &id,
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "veyhost", "version": env!("CARGO_PKG_VERSION")},
            }),
        )),
        "ping" => Some(result(&id, json!({}))),
        "tools/list" => Some(result(&id, tools_list())),
        "tools/call" => {
            let params = request.get("params").cloned().unwrap_or(Value::Null);
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            Some(result(
                &id,
                call_tool(name, &args, permission, backend, approve),
            ))
        }
        _ => Some(error(&id, -32601, "method not found")),
    }
}

fn call_tool(
    name: &str,
    args: &Value,
    permission: McpPermission,
    backend: &mut dyn McpBackend,
    approve: &mut dyn FnMut(&str, &str) -> bool,
) -> Value {
    match name {
        "list_hosts" => {
            let hosts: Vec<Value> = backend
                .list_hosts()
                .iter()
                .map(|h| {
                    json!({
                        "id": h.id, "name": h.name, "hostname": h.hostname,
                        "port": h.port, "username": h.username,
                        "read_only": h.read_only,
                    })
                })
                .collect();
            tool_text(Value::Array(hosts).to_string())
        }
        "host_context" => {
            let host_id = args.get("host_id").and_then(Value::as_str).unwrap_or("");
            match backend.host_context(host_id) {
                Some(context) => tool_text(context),
                None => tool_error(format!("no context available for host {host_id:?}")),
            }
        }
        "run_command" => {
            let host_id = args.get("host_id").and_then(Value::as_str).unwrap_or("");
            let command = args.get("command").and_then(Value::as_str).unwrap_or("");
            if host_id.is_empty() || command.trim().is_empty() {
                return tool_error("host_id and command are required".into());
            }
            // A read-only host refuses writes at every level.
            if backend
                .list_hosts()
                .iter()
                .any(|h| h.id == host_id && h.read_only)
            {
                return tool_error(format!("host {host_id:?} is read-only; command refused"));
            }
            let allowed = match permission {
                McpPermission::ReadOnly => false,
                McpPermission::ApproveWrites => approve(host_id, command),
                McpPermission::Full => true,
            };
            if !allowed {
                return tool_error(
                    "write operation refused: MCP permission does not allow it without user approval"
                        .into(),
                );
            }
            match backend.run_command(host_id, command) {
                Ok(output) => tool_text(output),
                Err(e) => tool_error(e),
            }
        }
        _ => tool_error(format!("unknown tool {name:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        ran: Vec<String>,
    }
    impl McpBackend for Fake {
        fn list_hosts(&self) -> Vec<McpHost> {
            vec![
                McpHost {
                    id: "h1".into(),
                    name: "web".into(),
                    hostname: "web.example.com".into(),
                    port: 22,
                    username: Some("sooz".into()),
                    read_only: false,
                },
                McpHost {
                    id: "h2".into(),
                    name: "prod".into(),
                    hostname: "prod.example.com".into(),
                    port: 22,
                    username: None,
                    read_only: true,
                },
            ]
        }
        fn host_context(&self, host_id: &str) -> Option<String> {
            (host_id == "h1").then(|| "Host: web\nCPU: 10%\n".into())
        }
        fn run_command(&mut self, _host_id: &str, command: &str) -> Result<String, String> {
            self.ran.push(command.into());
            Ok("ok".into())
        }
    }

    fn call(name: &str, args: Value) -> Value {
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}})
    }

    #[test]
    fn read_only_lists_and_refuses_writes() {
        let mut fake = Fake { ran: vec![] };
        let mut no = |_: &str, _: &str| false;
        let resp = handle_request(
            &call("list_hosts", json!({})),
            McpPermission::ReadOnly,
            &mut fake,
            &mut no,
        )
        .unwrap();
        assert!(
            resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("web")
        );
        // Even with "approved": true in the request, read-only refuses.
        let resp = handle_request(
            &call(
                "run_command",
                json!({"host_id":"h1","command":"reboot","approved":true}),
            ),
            McpPermission::ReadOnly,
            &mut fake,
            &mut no,
        )
        .unwrap();
        assert_eq!(resp["result"]["isError"], json!(true));
        assert!(fake.ran.is_empty());
    }

    #[test]
    fn approve_mode_and_read_only_host() {
        let mut fake = Fake { ran: vec![] };
        let mut yes = |_: &str, _: &str| true;
        let resp = handle_request(
            &call("run_command", json!({"host_id":"h1","command":"uptime"})),
            McpPermission::ApproveWrites,
            &mut fake,
            &mut yes,
        )
        .unwrap();
        assert_eq!(resp["result"]["isError"], json!(false));
        // Read-only host refuses even at Full permission.
        let resp = handle_request(
            &call("run_command", json!({"host_id":"h2","command":"uptime"})),
            McpPermission::Full,
            &mut fake,
            &mut yes,
        )
        .unwrap();
        assert_eq!(resp["result"]["isError"], json!(true));
        assert_eq!(fake.ran, ["uptime"]);
    }

    #[test]
    fn initialize_and_notifications() {
        let mut fake = Fake { ran: vec![] };
        let mut no = |_: &str, _: &str| false;
        let resp = handle_request(
            &json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{}}),
            McpPermission::default(),
            &mut fake,
            &mut no,
        )
        .unwrap();
        assert_eq!(resp["result"]["serverInfo"]["name"], json!("veyhost"));
        assert!(
            handle_request(
                &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
                McpPermission::default(),
                &mut fake,
                &mut no,
            )
            .is_none()
        );
    }
}
