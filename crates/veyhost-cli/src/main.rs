//! Veyhost companion CLI (issue #29): list hosts/snippets from the
//! encrypted vault, expand a snippet, quick-connect via the system
//! `ssh`, and serve MCP over stdio (read-only by default).
//!
//! The master password comes from `VEYHOST_MASTER_PASSWORD` or an
//! interactive prompt on stderr; it is never taken from argv
//! (visible in process lists) and never printed.

use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::process::ExitCode;

use veyhost_ops::mcp::{McpBackend, McpHost, McpPermission, handle_request};
use veyhost_store::{UnlockedVault, VAULT_FILE_NAME, data_dir, unlock_vault};
use zeroize::Zeroizing;

fn unlock() -> Result<UnlockedVault, String> {
    let path = data_dir().join(VAULT_FILE_NAME);
    let password = match std::env::var("VEYHOST_MASTER_PASSWORD") {
        Ok(p) if !p.is_empty() => Zeroizing::new(p),
        _ => {
            eprint!("Master password: ");
            let _ = std::io::stderr().flush();
            let mut line = String::new();
            std::io::stdin()
                .read_line(&mut line)
                .map_err(|e| e.to_string())?;
            Zeroizing::new(line.trim_end_matches(['\n', '\r']).to_string())
        }
    };
    unlock_vault(&path, &password).map_err(|e| e.to_string())
}

struct CliBackend {
    hosts: Vec<McpHost>,
}

impl McpBackend for CliBackend {
    fn list_hosts(&self) -> Vec<McpHost> {
        self.hosts.clone()
    }
    fn host_context(&self, host_id: &str) -> Option<String> {
        // The CLI has no live SSH session, so there is no fresh
        // monitoring data; say so instead of inventing numbers.
        self.hosts
            .iter()
            .find(|h| h.id == host_id)
            .map(|h| {
                format!(
                    "Host: {} ({}:{})\nNote: no live session in the CLI; open Veyhost for monitoring data.\n",
                    h.name, h.hostname, h.port
                )
            })
    }
    fn run_command(&mut self, host_id: &str, command: &str) -> Result<String, String> {
        // Only reached after the permission check in veyhost-ops
        // (read-only refuses, approve-writes asked on the tty,
        // full is the user's opt-in; read-only hosts always
        // refuse). Runs via the system ssh with the stored
        // address/user/port only — vault credentials are never
        // extracted; ssh-agent / the user's keys authenticate.
        let host = self
            .hosts
            .iter()
            .find(|h| h.id == host_id)
            .ok_or_else(|| format!("no host {host_id:?}"))?;
        if host.hostname.starts_with('-')
            || host
                .username
                .as_deref()
                .is_some_and(|u| u.starts_with('-') || u.contains('@'))
        {
            return Err("host address/user would be read as an ssh flag; refusing".into());
        }
        let target = match &host.username {
            Some(user) => format!("{user}@{}", host.hostname),
            None => host.hostname.clone(),
        };
        let output = std::process::Command::new("ssh")
            .arg("-p")
            .arg(host.port.to_string())
            .arg("-o")
            .arg("BatchMode=yes")
            .arg("--")
            .arg(&target)
            .arg(command)
            .output()
            .map_err(|e| format!("could not run ssh: {e}"))?;
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        if output.status.success() {
            Ok(stdout)
        } else {
            Err(format!(
                "ssh/command exited with {}: {}{}",
                output.status,
                stdout,
                String::from_utf8_lossy(&output.stderr)
            ))
        }
    }
}

fn mcp_hosts(vault: &UnlockedVault) -> Vec<McpHost> {
    vault
        .data
        .hosts
        .iter()
        .map(|h| McpHost {
            id: h.id.to_string(),
            name: h.name.clone(),
            hostname: h.hostname.clone(),
            port: h.port,
            username: h.username.clone(),
            read_only: h.read_only,
        })
        .collect()
}

fn serve_mcp(vault: &UnlockedVault, permission: McpPermission) -> Result<(), String> {
    let mut backend = CliBackend {
        hosts: mcp_hosts(vault),
    };
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    // Approval is asked on the controlling terminal, never on
    // stdin: stdin is the JSON-RPC stream, so reading y/N there
    // would consume the client's next request. No tty = refuse.
    let mut approve = |host_id: &str, command: &str| -> bool {
        ask_on_tty(&format!(
            "MCP write on host {host_id}: {command}\nApprove? [y/N] "
        ))
    };
    for line in stdin.lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        if line.trim().is_empty() {
            continue;
        }
        let request: serde_json::Value =
            serde_json::from_str(&line).map_err(|e| format!("invalid JSON-RPC: {e}"))?;
        if let Some(response) = handle_request(&request, permission, &mut backend, &mut approve) {
            writeln!(stdout, "{response}").map_err(|e| e.to_string())?;
            stdout.flush().map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// Prompt on the controlling terminal (`/dev/tty`, `CONIN$`/
/// `CONOUT$` on Windows) and read one line. Any failure — no
/// terminal attached, EOF — is a refusal, never an approval.
fn ask_on_tty(prompt: &str) -> bool {
    #[cfg(unix)]
    let (read_path, write_path) = ("/dev/tty", "/dev/tty");
    #[cfg(windows)]
    let (read_path, write_path) = ("CONIN$", "CONOUT$");
    #[cfg(not(any(unix, windows)))]
    let (read_path, write_path) = ("", "");
    let Ok(mut out) = std::fs::OpenOptions::new().write(true).open(write_path) else {
        return false;
    };
    if out.write_all(prompt.as_bytes()).is_err() || out.flush().is_err() {
        return false;
    }
    let Ok(input) = std::fs::File::open(read_path) else {
        return false;
    };
    let mut line = String::new();
    if std::io::BufReader::new(input).read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim(), "y" | "Y" | "yes")
}

fn usage() -> &'static str {
    "veyhost-cli — companion CLI (issue #29)\n\
     \n\
     USAGE:\n\
     \x20 veyhost-cli hosts                 list hosts (no credentials)\n\
     \x20 veyhost-cli snippets              list snippets\n\
     \x20 veyhost-cli snippet <name> [k=v]  print the expanded command\n\
     \x20 veyhost-cli connect <host>        quick-connect via system ssh\n\
     \x20 veyhost-cli mcp [--approve]       MCP server on stdio (read-only by default;\n\
     \x20                                   --approve prompts per write on stderr)\n\
     \n\
     Master password: VEYHOST_MASTER_PASSWORD or interactive prompt."
}

fn run(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("hosts") => {
            let vault = unlock()?;
            for host in &vault.data.hosts {
                println!(
                    "{}\t{}:{}\t{}{}",
                    host.name,
                    host.hostname,
                    host.port,
                    host.username.as_deref().unwrap_or("-"),
                    if host.read_only { "\tread-only" } else { "" }
                );
            }
            Ok(())
        }
        Some("snippets") => {
            let vault = unlock()?;
            for snippet in &vault.data.snippets {
                println!("{}\t{}", snippet.name, snippet.description);
            }
            Ok(())
        }
        Some("snippet") => {
            let name = args.get(1).ok_or("usage: snippet <name> [k=v ...]")?;
            let vault = unlock()?;
            let snippet = vault
                .data
                .snippets
                .iter()
                .find(|s| &s.name == name)
                .ok_or_else(|| format!("no snippet named {name:?}"))?;
            let mut values = HashMap::new();
            for pair in &args[2..] {
                let (k, v) = pair
                    .split_once('=')
                    .ok_or_else(|| format!("expected k=v, got {pair:?}"))?;
                values.insert(k.to_string(), v.to_string());
            }
            let expanded = veyhost_ops::snippets::expand_snippet(snippet, &values)
                .map_err(|e| e.to_string())?;
            println!("{expanded}");
            Ok(())
        }
        Some("connect") => {
            let name = args.get(1).ok_or("usage: connect <host>")?;
            let vault = unlock()?;
            let host = vault
                .data
                .hosts
                .iter()
                .find(|h| &h.name == name || h.id.to_string() == *name)
                .ok_or_else(|| format!("no host named {name:?}"))?;
            // System ssh with the stored address/user/port only.
            // Vault credentials are never extracted to disk or argv;
            // ssh-agent / the user's own keys authenticate.
            if host.hostname.starts_with('-')
                || host
                    .username
                    .as_deref()
                    .is_some_and(|u| u.starts_with('-') || u.contains('@'))
            {
                return Err(format!(
                    "host {:?} has an address/user ssh would read as a flag; refusing",
                    host.name
                ));
            }
            let target = match &host.username {
                Some(user) => format!("{user}@{}", host.hostname),
                None => host.hostname.clone(),
            };
            let status = std::process::Command::new("ssh")
                .arg("-p")
                .arg(host.port.to_string())
                .arg("--")
                .arg(&target)
                .status()
                .map_err(|e| format!("could not run ssh: {e}"))?;
            if status.success() {
                Ok(())
            } else {
                Err(format!("ssh exited with {status}"))
            }
        }
        Some("mcp") => {
            let vault = unlock()?;
            // Configured in the app (Ops → Automation, issue #29);
            // --approve can only raise read-only to approve-writes
            // for this run, never silently to full.
            let permission = if args.iter().any(|a| a == "--approve") {
                McpPermission::ApproveWrites
            } else {
                match vault.data.settings.mcp_permission.as_str() {
                    "approve_writes" => McpPermission::ApproveWrites,
                    "full" => McpPermission::Full,
                    _ => McpPermission::ReadOnly,
                }
            };
            serve_mcp(&vault, permission)
        }
        _ => {
            println!("{}", usage());
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
