//! Local terminal: the system shell in a real PTY (issue #5).
//!
//! `portable-pty` (wezterm's crate) owns the platform split —
//! ConPTY on Windows, openpty on Unix — so the app gets one
//! reader/writer/resize/kill surface. The shell choice mirrors what
//! a user expects from "local terminal" in Termius: PowerShell on
//! Windows when present (pwsh first, then Windows PowerShell, then
//! cmd), `$SHELL` on Unix with `/bin/sh` as the floor. Nothing is
//! recorded or synced; the process is a child of the app and dies
//! with its tab.

use std::io::{Read, Write};
use std::path::PathBuf;

use portable_pty::{ChildKiller, CommandBuilder, MasterPty, PtySize, native_pty_system};

/// A spawned local shell: read output from `reader`, write input to
/// `writer`, resize/kill through the handle methods. Dropping the
/// writer sends EOF; [`LocalPty::kill`] terminates the child.
pub struct LocalPty {
    master: Box<dyn MasterPty + Send>,
    pub reader: Box<dyn Read + Send>,
    pub writer: Box<dyn Write + Send>,
    killer: Box<dyn ChildKiller + Send + Sync>,
    /// Display name of the shell that was started ("PowerShell",
    /// "bash", …) for the tab/pane label.
    pub shell_name: String,
}

impl LocalPty {
    pub fn resize(&self, cols: u32, rows: u32) {
        let _ = self.master.resize(PtySize {
            rows: rows.clamp(1, u16::MAX as u32) as u16,
            cols: cols.clamp(2, u16::MAX as u32) as u16,
            pixel_width: 0,
            pixel_height: 0,
        });
    }

    pub fn kill(&mut self) {
        let _ = self.killer.kill();
    }
}

/// The shell a local terminal starts, as `(program, display name)`.
/// Pure apart from reading the environment / PATH, so the choice is
/// testable and documented in one place.
pub fn default_shell() -> (String, String) {
    #[cfg(windows)]
    {
        for (program, name) in [
            ("pwsh.exe", "PowerShell"),
            ("powershell.exe", "Windows PowerShell"),
        ] {
            if find_on_path(program).is_some() {
                return (program.to_string(), name.to_string());
            }
        }
        (
            std::env::var("COMSPEC").unwrap_or_else(|_| "cmd.exe".into()),
            "Command Prompt".to_string(),
        )
    }
    #[cfg(not(windows))]
    {
        let shell = std::env::var("SHELL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "/bin/sh".into());
        let name = PathBuf::from(&shell)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| shell.clone());
        (shell, name)
    }
}

#[cfg(windows)]
fn find_on_path(program: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(program))
        .find(|candidate| candidate.is_file())
}

fn home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE").map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME").map(PathBuf::from)
    }
}

/// Spawn the default local shell at the given grid size.
pub fn spawn_local_shell(cols: u32, rows: u32) -> Result<LocalPty, String> {
    let (program, name) = default_shell();
    spawn_local_command(&program, &[], &name, cols, rows)
}

/// Spawn one program in a fresh PTY. The app uses
/// [`spawn_local_shell`]; tests drive a known shell through here so
/// the live PTY path (echo, resize, kill) is verified headless.
pub fn spawn_local_command(
    program: &str,
    args: &[&str],
    shell_name: &str,
    cols: u32,
    rows: u32,
) -> Result<LocalPty, String> {
    let pair = native_pty_system()
        .openpty(PtySize {
            rows: rows.clamp(1, u16::MAX as u32) as u16,
            cols: cols.clamp(2, u16::MAX as u32) as u16,
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|e| format!("Could not open a local terminal: {e}"))?;
    let mut command = CommandBuilder::new(program);
    command.args(args);
    command.env("TERM", "xterm-256color");
    command.env("COLORTERM", "truecolor");
    if let Some(home) = home_dir() {
        command.cwd(home);
    }
    let child = pair
        .slave
        .spawn_command(command)
        .map_err(|e| format!("Could not start {shell_name} ({program}): {e}"))?;
    let killer = child.clone_killer();
    // The slave end must close in this process or reads never see
    // EOF when the shell exits.
    drop(pair.slave);
    let reader = pair
        .master
        .try_clone_reader()
        .map_err(|e| format!("Could not read from the local terminal: {e}"))?;
    let writer = pair
        .master
        .take_writer()
        .map_err(|e| format!("Could not write to the local terminal: {e}"))?;
    // Reap the child on a detached thread so an exited shell never
    // lingers as a zombie; exit itself is reported through reader
    // EOF, which the session worker already handles.
    std::thread::spawn(move || {
        let mut child = child;
        let _ = child.wait();
    });
    Ok(LocalPty {
        master: pair.master,
        reader,
        writer,
        killer,
        shell_name: shell_name.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// Read until `needle` appears or the deadline passes. A
    /// blocking read on a live PTY returns as data arrives, so the
    /// deadline is only checked between chunks.
    fn read_until(reader: &mut (dyn Read + Send), needle: &str) -> String {
        let mut seen = String::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut buf = [0u8; 4096];
        while Instant::now() < deadline && !seen.contains(needle) {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => seen.push_str(&String::from_utf8_lossy(&buf[..n])),
                Err(_) => break,
            }
        }
        seen
    }

    #[cfg(unix)]
    #[test]
    fn local_shell_echoes_and_resizes() {
        let mut pty = spawn_local_command("/bin/sh", &[], "sh", 80, 24).expect("spawn sh");
        pty.writer
            .write_all(b"echo local-$((6*7))\n")
            .expect("write");
        let out = read_until(&mut *pty.reader, "local-42");
        assert!(out.contains("local-42"), "shell output: {out:?}");
        pty.resize(100, 30);
        pty.writer.write_all(b"stty size\n").expect("write");
        let out = read_until(&mut *pty.reader, "30 100");
        assert!(out.contains("30 100"), "stty size after resize: {out:?}");
        pty.kill();
    }

    #[cfg(windows)]
    #[test]
    fn local_shell_echoes() {
        let mut pty = spawn_local_command("cmd.exe", &[], "cmd", 80, 24).expect("spawn cmd");
        pty.writer.write_all(b"echo local-42\r\n").expect("write");
        let out = read_until(&mut *pty.reader, "local-42");
        assert!(out.contains("local-42"), "shell output: {out:?}");
        pty.kill();
    }

    #[test]
    fn default_shell_is_named() {
        let (program, name) = default_shell();
        assert!(!program.is_empty());
        assert!(!name.is_empty());
    }
}
