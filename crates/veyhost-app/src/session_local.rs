//! Local-filesystem operations and editor launching, split out
//! of `session.rs` (issue #79 god-object ratchet). These run on
//! blocking workers and report through the session event channel.

use futures::channel::mpsc;
use uuid::Uuid;

use crate::session::{LocalFilesOp, SessionEvent, runtime};

/// The app is a GUI-subsystem process with no console of its own:
/// spawning a console program without `CREATE_NO_WINDOW` makes
/// Windows allocate a brand-new visible cmd window for the child,
/// which flashes open and shut on every call.
fn no_console_window(cmd: &mut std::process::Command) -> &mut std::process::Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd
}

/// Open a file in the user's editor: `$VISUAL`, then `$EDITOR`
/// (split on whitespace — no shell quoting, documented), else the
/// platform default opener. Returns the editor name for display.
pub(crate) fn open_in_editor(path: &std::path::Path) -> Result<String, String> {
    for var in ["VISUAL", "EDITOR"] {
        if let Ok(editor) = std::env::var(var)
            && !editor.trim().is_empty()
        {
            let mut parts = editor.split_whitespace();
            let program = parts.next().unwrap_or_default();
            let args: Vec<&str> = parts.collect();
            return std::process::Command::new(program)
                .args(&args)
                .arg(path)
                .spawn()
                .map(|_| editor.clone())
                .map_err(|e| format!("Could not start editor {editor}: {e}"));
        }
    }
    #[cfg(target_os = "windows")]
    let (program, args): (&str, Vec<&str>) = ("cmd", vec!["/C", "start", ""]);
    #[cfg(target_os = "macos")]
    let (program, args): (&str, Vec<&str>) = ("open", vec![]);
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let (program, args): (&str, Vec<&str>) = ("xdg-open", vec![]);
    // `cmd /C start` without CREATE_NO_WINDOW flashes a cmd
    // window from this GUI process before the editor appears.
    let mut cmd = std::process::Command::new(program);
    no_console_window(&mut cmd);
    cmd.args(&args)
        .arg(path)
        .spawn()
        .map(|_| "the system editor".to_string())
        .map_err(|e| format!("Could not open the system editor: {e}"))
}

/// Run one local filesystem operation on a blocking worker and
/// report through the same event channel as session events.
pub fn run_local_files_op(
    event_tx: mpsc::UnboundedSender<SessionEvent>,
    host_id: Uuid,
    op: u64,
    kind: LocalFilesOp,
) {
    runtime().spawn_blocking(move || match kind {
        LocalFilesOp::List { path } => {
            let result = veyhost_sftp::list_local(&path).map_err(|e| e.user_message());
            let _ = event_tx.unbounded_send(SessionEvent::LocalFilesList {
                host_id,
                op,
                path,
                result,
            });
        }
        LocalFilesOp::Mkdir { path } => {
            let message = veyhost_sftp::mkdir_local(&path)
                .map(|()| format!("Created folder {path}"))
                .map_err(|e| e.user_message());
            let _ = event_tx.unbounded_send(SessionEvent::LocalFilesOpDone { host_id, message });
        }
        LocalFilesOp::Rename { old, new } => {
            let message = veyhost_sftp::rename_local(&old, &new)
                .map(|()| format!("Renamed to {new}"))
                .map_err(|e| e.user_message());
            let _ = event_tx.unbounded_send(SessionEvent::LocalFilesOpDone { host_id, message });
        }
        LocalFilesOp::Delete { paths } => {
            let mut removed = 0usize;
            let mut message = None;
            for path in &paths {
                match veyhost_sftp::delete_local(path) {
                    Ok(count) => removed += count,
                    Err(e) => {
                        message = Some(Err(format!(
                            "Deleted {removed} item(s), then failed: {}",
                            e.user_message()
                        )));
                        break;
                    }
                }
            }
            let message = message.unwrap_or_else(|| {
                Ok(format!(
                    "Deleted {removed} item{} from this computer",
                    if removed == 1 { "" } else { "s" }
                ))
            });
            let _ = event_tx.unbounded_send(SessionEvent::LocalFilesOpDone { host_id, message });
        }
        LocalFilesOp::Chmod { path, mode } => {
            let message = veyhost_sftp::chmod_local(&path, mode)
                .map(|()| format!("Permissions of {path} set to {mode:03o}"))
                .map_err(|e| e.user_message());
            let _ = event_tx.unbounded_send(SessionEvent::LocalFilesOpDone { host_id, message });
        }
    });
}
