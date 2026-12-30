//! Snippets (issue #8): saved commands with `{{variable}}`
//! placeholders, stored in the encrypted vault, runnable in the
//! current terminal, as a captured exec on the current host, or
//! across several hosts at once with a result per host.
//!
//! The panel opens from the top-bar Zap button. Built-in
//! variables (`{{host}}`, `{{hostname}}`, `{{port}}`, `{{user}}`,
//! `{{date}}`, `{{time}}`) resolve per target host and are never
//! prompted; every other variable is prompted with its default
//! prefilled, and the expanded command is previewed before it
//! runs — expansion is plain substitution into the user's own
//! command (see `veyhost-ops::snippets`), so what is previewed
//! is exactly what the shell receives.
//!
//! Multi-host runs never auto-connect and never silently skip:
//! a selected host without a live session gets an explicit
//! "not connected" result beside the hosts that ran.

use std::collections::{HashMap, HashSet};

use gpui::{Context, Div, FontWeight, Role, SharedString, Stateful, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;
use uuid::Uuid;
use veyhost_store::SnippetDraft;

use crate::components::*;
use crate::forms::{choice_chip, form_field};
use crate::session::{SessionState, SnippetOutput};
use crate::shell::{Confirm, HostInfo, MainView, Shell, Tab};
use crate::theme::*;

/// Variables the app fills in per target host instead of
/// prompting (documented on `veyhost_core::Snippet`).
const BUILTINS: [&str; 6] = ["host", "hostname", "port", "user", "date", "time"];

#[derive(Default)]
pub(crate) struct SnippetsUi {
    pub query: String,
    pub query_cursor: usize,
    pub form: Option<SnippetForm>,
    pub run: Option<SnippetRunDialog>,
    pub results: Vec<SnippetResult>,
    /// Name of the snippet the current results belong to.
    pub results_for: Option<String>,
}

/// New/edit form. Fields: name, command, description, tags.
pub(crate) struct SnippetForm {
    pub editing: Option<Uuid>,
    pub fields: [String; 4],
    pub active: usize,
    pub cursor: usize,
    pub cursor_field: usize,
    pub error: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SnippetTarget {
    /// Type the expanded command into the active terminal.
    Terminal,
    /// Insert into the active terminal without pressing Enter
    /// (issue #8): the user reviews/edits, then runs it.
    Insert,
    /// Exec on the selected host, capture the output.
    ExecCurrent,
    /// Exec on every checked host, one result each.
    Multiple,
}

pub(crate) struct SnippetRunDialog {
    pub name: String,
    pub command: String,
    /// Prompted variables (built-ins excluded), defaults
    /// prefilled, in first-appearance order.
    pub vars: Vec<(String, String)>,
    pub active: usize,
    pub cursor: usize,
    pub cursor_field: usize,
    pub target: SnippetTarget,
    pub selected: HashSet<Uuid>,
    pub error: Option<String>,
}

pub(crate) struct SnippetResult {
    pub op: u64,
    pub host_id: Option<Uuid>,
    /// Session carrying the run; its death fails the row
    /// instead of leaving it "Running" forever.
    pub owner_session: Option<u64>,
    pub host_name: String,
    pub state: SnippetResultState,
    pub expanded: bool,
}

pub(crate) enum SnippetResultState {
    Running,
    NotConnected,
    Done {
        exit_code: Option<i32>,
        stdout: String,
        stderr: String,
        timed_out: bool,
        truncated: bool,
    },
    Error(String),
}

fn builtin_value(name: &str, host: Option<&HostInfo>) -> Option<String> {
    let now = chrono::Local::now();
    match name {
        "host" => Some(
            host.map(|h| h.name.clone())
                .unwrap_or_else(|| "<host name>".into()),
        ),
        "hostname" => Some(
            host.map(|h| h.address.clone())
                .unwrap_or_else(|| "<hostname>".into()),
        ),
        "port" => Some(
            host.map(|h| h.port.to_string())
                .unwrap_or_else(|| "<port>".into()),
        ),
        "user" => Some(
            host.map(|h| h.username.clone())
                .unwrap_or_else(|| "<user>".into()),
        ),
        "date" => Some(now.format("%Y-%m-%d").to_string()),
        "time" => Some(now.format("%H:%M:%S").to_string()),
        _ => None,
    }
}

/// Expand `command` for one target host: prompted values plus
/// the per-host built-ins.
fn expand_for_host(
    command: &str,
    vars: &[(String, String)],
    host: Option<&HostInfo>,
) -> Result<String, String> {
    let mut values: HashMap<String, String> = vars.iter().cloned().collect();
    for builtin in BUILTINS {
        if let Some(value) = builtin_value(builtin, host) {
            values.insert(builtin.to_string(), value);
        }
    }
    veyhost_ops::snippets::expand(command, &values).map_err(|e| e.to_string())
}

impl Shell {
    // ---------- form / run lifecycle ----------

    pub(crate) fn open_new_snippet(&mut self) {
        if self.vault.is_none() {
            self.status_message = Some("Unlock your vault first".into());
            return;
        }
        self.snippets_ui.form = Some(SnippetForm {
            editing: None,
            fields: Default::default(),
            active: 0,
            cursor: 0,
            cursor_field: usize::MAX,
            error: None,
        });
    }

    pub(crate) fn open_edit_snippet(&mut self, id: Uuid) {
        let Some(snippet) = self
            .vault
            .as_ref()
            .and_then(|vault| vault.data.snippet(id).cloned())
        else {
            return;
        };
        if self
            .vault
            .as_ref()
            .is_some_and(|vault| !vault.data.can_edit_vault(snippet.vault_id))
        {
            self.status_message = Some(format!(
                "Snippet “{}” is shared with you read-only; editing needs Editor access.",
                snippet.name
            ));
            return;
        }
        let draft = SnippetDraft::from_snippet(&snippet);
        self.snippets_ui.form = Some(SnippetForm {
            editing: Some(id),
            fields: [draft.name, draft.command, draft.description, draft.tags],
            active: 0,
            cursor: 0,
            cursor_field: usize::MAX,
            error: None,
        });
    }

    pub(crate) fn submit_snippet_form(&mut self) {
        let Some(form) = &self.snippets_ui.form else {
            return;
        };
        let draft = SnippetDraft {
            name: form.fields[0].clone(),
            command: form.fields[1].clone(),
            description: form.fields[2].clone(),
            tags: form.fields[3].clone(),
        };
        let editing = form.editing;
        let Some(vault) = &mut self.vault else {
            return;
        };
        let result = match editing {
            Some(id) => vault.data.update_snippet(id, &draft),
            None => vault.data.add_snippet(&draft).map(|_| ()),
        };
        match result {
            Ok(()) => {
                self.save_vault();
                self.snippets_ui.form = None;
                self.status_message = Some(format!(
                    "Snippet “{}” saved in your vault",
                    draft.name.trim()
                ));
            }
            Err(e) => {
                if let Some(form) = &mut self.snippets_ui.form {
                    form.error = Some(e.to_string());
                }
            }
        }
    }

    pub(crate) fn delete_snippet(&mut self, id: Uuid, name: &str) {
        if let Some(vault) = &mut self.vault {
            match vault.data.delete_snippet(id) {
                Ok(()) => {
                    self.save_vault();
                    self.status_message = Some(format!("Snippet “{name}” deleted"));
                }
                Err(e) => self.status_message = Some(e.to_string()),
            }
        }
    }

    pub(crate) fn open_run_snippet(&mut self, id: Uuid) {
        let Some(snippet) = self
            .vault
            .as_ref()
            .and_then(|vault| vault.data.snippet(id).cloned())
        else {
            return;
        };
        let vars: Vec<(String, String)> = snippet
            .variables()
            .into_iter()
            .filter(|variable| !BUILTINS.contains(&variable.name.as_str()))
            .map(|variable| {
                let value = variable.default.clone().unwrap_or_default();
                (variable.name, value)
            })
            .collect();
        let mut selected = HashSet::new();
        if let Some(host_id) = self.selected_host_id() {
            selected.insert(host_id);
        }
        self.snippets_ui.run = Some(SnippetRunDialog {
            name: snippet.name.clone(),
            command: snippet.command.clone(),
            vars,
            active: 0,
            cursor: 0,
            cursor_field: usize::MAX,
            target: SnippetTarget::ExecCurrent,
            selected,
            error: None,
        });
    }

    fn snippet_owner(&self, host_id: Uuid) -> Option<u64> {
        self.term_sessions
            .iter()
            .find(|s| s.host_id == host_id && s.is_shell() && s.state == SessionState::Connected)
            .map(|s| s.id)
    }

    /// Dispatch one exec run and record its result row. A host
    /// without a live session is reported, never skipped and
    /// never auto-connected (it may need a password prompt).
    fn dispatch_snippet_exec(&mut self, host: &HostInfo, command: String) {
        self.dispatch_exec(host, command, false);
    }

    /// `allow_read_only` is for the read-only file/process tools
    /// (preview, disk usage, ports); snippets and mutating
    /// actions are refused on read-only hosts (#103).
    fn dispatch_exec(&mut self, host: &HostInfo, command: String, allow_read_only: bool) {
        let host_id = host.id.expect("vault host");
        if !allow_read_only && self.host_read_only(host_id) {
            self.refuse_read_only(host_id, "snippet/command run");
            self.snippets_ui.results.push(SnippetResult {
                op: 0,
                host_id: Some(host_id),
                owner_session: None,
                host_name: host.name.clone(),
                state: SnippetResultState::Error("Read-only host: command refused.".into()),
                expanded: true,
            });
            return;
        }
        match self.snippet_owner(host_id) {
            Some(owner) => {
                self.next_ops_op += 1;
                let op = self.next_ops_op;
                if let Some(session) = self.term_sessions.iter().find(|s| s.id == owner) {
                    session.snippet_run(op, command);
                }
                self.snippets_ui.results.push(SnippetResult {
                    op,
                    host_id: Some(host_id),
                    owner_session: Some(owner),
                    host_name: host.name.clone(),
                    state: SnippetResultState::Running,
                    expanded: false,
                });
            }
            None => {
                self.snippets_ui.results.push(SnippetResult {
                    op: 0,
                    host_id: Some(host_id),
                    owner_session: None,
                    host_name: host.name.clone(),
                    state: SnippetResultState::NotConnected,
                    expanded: false,
                });
            }
        }
    }

    /// Run one built-in remote command (file tools #99, process
    /// actions #100) and show its captured output in the results
    /// panel, reusing the snippet exec path. Mutating commands
    /// are refused on read-only hosts.
    pub(crate) fn run_remote_command(
        &mut self,
        host_id: Uuid,
        label: &str,
        command: String,
        mutating: bool,
    ) {
        let Some(host) = self.hosts().iter().find(|h| h.id == Some(host_id)).cloned() else {
            self.status_message = Some("Host not found.".into());
            return;
        };
        self.snippets_ui.results.clear();
        self.snippets_ui.results_for = Some(label.to_string());
        self.dispatch_exec(&host, command, !mutating);
        if let Some(result) = self.snippets_ui.results.first_mut() {
            result.expanded = true;
        }
        self.snippets_open = true;
        let dispatched = self
            .snippets_ui
            .results
            .first()
            .is_some_and(|r| matches!(r.state, SnippetResultState::Running));
        if mutating && dispatched {
            self.audit(
                veyhost_core::resilience::AuditAction::DestructiveOp,
                Some(host_id),
                label,
            );
        }
    }

    pub(crate) fn submit_snippet_run(&mut self) {
        let Some(run) = &self.snippets_ui.run else {
            return;
        };
        // Every prompted variable needs a value (defaults were
        // prefilled; an emptied field is a missing value, not a
        // silent empty substitution).
        let missing: Vec<String> = run
            .vars
            .iter()
            .filter(|(_, value)| value.trim().is_empty())
            .map(|(name, _)| name.clone())
            .collect();
        if !missing.is_empty() {
            if let Some(run) = &mut self.snippets_ui.run {
                run.error = Some(format!("Enter a value for: {}", missing.join(", ")));
            }
            return;
        }
        let run = self.snippets_ui.run.take().expect("checked above");
        match run.target {
            SnippetTarget::Terminal | SnippetTarget::Insert => {
                let insert_only = run.target == SnippetTarget::Insert;
                let Some(session) = self
                    .active_session()
                    .filter(|s| s.is_terminal_transport() && s.state == SessionState::Connected)
                else {
                    self.snippets_ui.run = Some(SnippetRunDialog {
                        error: Some(
                            "No connected terminal — connect to a host first, or run as exec."
                                .into(),
                        ),
                        ..run
                    });
                    return;
                };
                let session_id = session.id;
                let host_id = session.host_id;
                if self.host_read_only(host_id) {
                    self.refuse_read_only(host_id, "snippet run");
                    return;
                }
                let host = self.hosts().iter().find(|h| h.id == Some(host_id)).cloned();
                match expand_for_host(&run.command, &run.vars, host.as_ref()) {
                    Ok(expanded) => {
                        if let Some(session) =
                            self.term_sessions.iter().find(|s| s.id == session_id)
                        {
                            session.send_input(if insert_only {
                                expanded.into_bytes()
                            } else {
                                format!("{expanded}\n").into_bytes()
                            });
                        }
                        self.snippets_open = false;
                        self.nav = 0;
                        self.main_view = MainView::Workspace;
                        self.tab = Tab::Terminal;
                        self.show_session(session_id);
                        if let Some(i) = self.hosts().iter().position(|h| h.id == Some(host_id)) {
                            self.host = i;
                        }
                        self.status_message = Some(if insert_only {
                            format!("Snippet “{}” inserted — press Enter to run", run.name)
                        } else {
                            format!("Snippet “{}” sent to the terminal", run.name)
                        });
                    }
                    Err(message) => {
                        self.snippets_ui.run = Some(SnippetRunDialog {
                            error: Some(message),
                            ..run
                        });
                    }
                }
            }
            SnippetTarget::ExecCurrent => {
                let Some(host) = self.host() else {
                    self.snippets_ui.run = Some(SnippetRunDialog {
                        error: Some("Select a host first, or choose multiple hosts.".into()),
                        ..run
                    });
                    return;
                };
                match expand_for_host(&run.command, &run.vars, Some(&host)) {
                    Ok(expanded) => {
                        self.snippets_ui.results.clear();
                        self.snippets_ui.results_for = Some(run.name.clone());
                        self.dispatch_snippet_exec(&host, expanded);
                        if let Some(result) = self.snippets_ui.results.first_mut() {
                            result.expanded = true;
                        }
                    }
                    Err(message) => {
                        self.snippets_ui.run = Some(SnippetRunDialog {
                            error: Some(message),
                            ..run
                        });
                    }
                }
            }
            SnippetTarget::Multiple => {
                let hosts: Vec<HostInfo> = self
                    .hosts()
                    .iter()
                    .filter(|h| h.id.is_some_and(|id| run.selected.contains(&id)))
                    .cloned()
                    .collect();
                if hosts.is_empty() {
                    self.snippets_ui.run = Some(SnippetRunDialog {
                        error: Some("Check at least one host to run on.".into()),
                        ..run
                    });
                    return;
                }
                self.snippets_ui.results.clear();
                self.snippets_ui.results_for = Some(run.name.clone());
                for host in &hosts {
                    match expand_for_host(&run.command, &run.vars, Some(host)) {
                        Ok(expanded) => self.dispatch_snippet_exec(host, expanded),
                        Err(message) => self.snippets_ui.results.push(SnippetResult {
                            op: 0,
                            host_id: host.id,
                            owner_session: None,
                            host_name: host.name.clone(),
                            state: SnippetResultState::Error(message),
                            expanded: false,
                        }),
                    }
                }
                if self.snippets_ui.results.len() == 1
                    && let Some(result) = self.snippets_ui.results.first_mut()
                {
                    result.expanded = true;
                }
            }
        }
    }

    pub(crate) fn on_snippet_run_done(
        &mut self,
        session_id: u64,
        host_id: Uuid,
        op: u64,
        result: Result<Box<SnippetOutput>, String>,
    ) {
        let label = self.snippets_ui.results_for.clone();
        let mut outcome: Option<String> = None;
        if let Some(row) = self.snippets_ui.results.iter_mut().find(|row| {
            row.op == op
                && op != 0
                && row.host_id == Some(host_id)
                && row.owner_session == Some(session_id)
        }) {
            outcome = Some(match &result {
                Ok(output) if output.timed_out => "timed out".to_string(),
                Ok(output) => match output.exit_code {
                    Some(code) => format!("exit {code}"),
                    None => "no exit code".to_string(),
                },
                Err(message) => format!("failed: {message}"),
            });
            row.state = match result {
                Ok(output) => SnippetResultState::Done {
                    exit_code: output.exit_code,
                    stdout: output.stdout,
                    stderr: output.stderr,
                    timed_out: output.timed_out,
                    truncated: output.truncated,
                },
                Err(message) => SnippetResultState::Error(message),
            };
        }
        if let (Some(label), Some(outcome)) = (label, outcome) {
            self.audit_result(host_id, &label, outcome);
        }
    }

    /// A session died mid-run: its snippet rows fail honestly
    /// instead of spinning forever.
    pub(crate) fn release_snippet_runs(&mut self, session_id: u64) {
        for row in &mut self.snippets_ui.results {
            if row.owner_session == Some(session_id)
                && matches!(row.state, SnippetResultState::Running)
            {
                row.state = SnippetResultState::Error(
                    "Connection closed while the snippet was running.".into(),
                );
            }
        }
    }

    /// Keyboard for the snippet form / run dialogs. Returns true
    /// when a dialog claimed the key. A confirm dialog above
    /// them keeps its keys.
    pub(crate) fn snippet_dialog_on_key(&mut self, key: &str, text: Option<&str>) -> bool {
        if self.confirm.is_some() {
            return false;
        }
        if self.snippets_ui.form.is_some() {
            match key {
                "escape" => self.snippets_ui.form = None,
                "enter" => {
                    let active = self.snippets_ui.form.as_ref().expect("checked").active;
                    if active < 3 {
                        if let Some(form) = &mut self.snippets_ui.form {
                            form.active += 1;
                        }
                    } else {
                        self.submit_snippet_form();
                    }
                }
                "tab" | "down" => {
                    if let Some(form) = &mut self.snippets_ui.form {
                        form.active = (form.active + 1).min(3);
                    }
                }
                "up" => {
                    if let Some(form) = &mut self.snippets_ui.form {
                        form.active = form.active.saturating_sub(1);
                    }
                }
                _ => {
                    if let Some(form) = &mut self.snippets_ui.form {
                        let active = form.active;
                        let mut cursor = field_caret(
                            form.cursor,
                            form.cursor_field,
                            active,
                            &form.fields[active],
                        );
                        text_edit(&mut form.fields[active], &mut cursor, key, text);
                        form.cursor = cursor;
                        form.cursor_field = active;
                    }
                }
            }
            return true;
        }
        if self.snippets_ui.run.is_some() {
            match key {
                "escape" => self.snippets_ui.run = None,
                "enter" => {
                    let (active, count) = {
                        let run = self.snippets_ui.run.as_ref().expect("checked");
                        (run.active, run.vars.len())
                    };
                    if count > 0 && active + 1 < count {
                        if let Some(run) = &mut self.snippets_ui.run {
                            run.active += 1;
                        }
                    } else {
                        self.submit_snippet_run();
                    }
                }
                "tab" | "down" => {
                    if let Some(run) = &mut self.snippets_ui.run
                        && !run.vars.is_empty()
                    {
                        run.active = (run.active + 1).min(run.vars.len() - 1);
                    }
                }
                "up" => {
                    if let Some(run) = &mut self.snippets_ui.run {
                        run.active = run.active.saturating_sub(1);
                    }
                }
                _ => {
                    if let Some(run) = &mut self.snippets_ui.run {
                        let active = run.active;
                        let mut cursor = run.cursor;
                        let cursor_field = run.cursor_field;
                        if let Some((_, value)) = run.vars.get_mut(active) {
                            let mut pos = field_caret(cursor, cursor_field, active, value);
                            text_edit(value, &mut pos, key, text);
                            cursor = pos;
                        }
                        run.cursor = cursor;
                        run.cursor_field = active;
                    }
                }
            }
            return true;
        }
        false
    }
}

fn dialog_shell(width: f32, body: Div) -> Div {
    div()
        .absolute()
        .inset_0()
        .flex()
        .items_center()
        .justify_center()
        .bg(scrim())
        .child(
            body.w(px(width))
                .max_h(px(760.))
                .p_5()
                .rounded(px(radius::PANEL))
                .bg(rgb(popover()))
                .border_1()
                .border_color(stroke_strong()),
        )
}

fn error_line(error: &Option<String>) -> Option<Div> {
    error.as_ref().map(|message| {
        div()
            .flex()
            .items_center()
            .gap_2()
            .px_3()
            .py_2()
            .rounded(px(radius::CONTROL))
            .bg(tint(danger(), 0.14))
            .text_size(px(scaled(type_scale::META)))
            .text_color(rgb(danger()))
            .child(icon(IconName::CircleAlert, 14., danger()))
            .child(message.clone())
    })
}

fn output_block(state: &ScrollState, label: &'static str, text: &str) -> Div {
    let mut block = div()
        .flex()
        .flex_col()
        .gap_1()
        .child(caption(label))
        .child(scroll_area(
            state,
            div()
                .max_h(px(180.))
                .rounded(px(radius::CONTROL))
                .bg(rgb(inset()))
                .border_1()
                .border_color(stroke()),
            div()
                .flex()
                .flex_col()
                .px_3()
                .py_2()
                .font_family(MONO_FONT)
                .text_size(px(11.5))
                .text_color(rgb(text_secondary()))
                .children(if text.is_empty() {
                    vec![div().child("(empty)")]
                } else {
                    text.lines()
                        .take(200)
                        .map(|line| div().child(line.to_string()))
                        .collect()
                }),
        ));
    if text.lines().count() > 200 {
        block = block.child(
            div()
                .text_size(px(scaled(type_scale::META)))
                .text_color(rgb(text_muted()))
                .child(format!("… {} lines total", text.lines().count())),
        );
    }
    block
}

impl Shell {
    /// Snippets panel (Zap button in the title bar and the
    /// focus bar): search, the vault's saved commands, and the
    /// last run's per-host results. A root-level overlay, so it
    /// renders above the focus view as well as the normal
    /// shell; only the vault gate covers it.
    pub(crate) fn snippets_panel(&self, cx: &mut Context<Self>) -> Option<Stateful<Div>> {
        if !self.snippets_open || self.gate_visible() {
            return None;
        }
        let snippets: Vec<veyhost_core::Snippet> = self
            .vault
            .as_ref()
            .map(|vault| {
                vault
                    .data
                    .search_snippets(&self.snippets_ui.query)
                    .into_iter()
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let total = self
            .vault
            .as_ref()
            .map(|vault| vault.data.snippets.len())
            .unwrap_or(0);

        let mut list = div().flex().flex_col().gap_1();
        if snippets.is_empty() {
            list = list.child(
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap_2()
                    .py_6()
                    .px_3()
                    .child(icon(IconName::Zap, 28., text_faint()))
                    .child(
                        div()
                            .text_size(px(scaled(type_scale::BODY_STRONG)))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(if total == 0 {
                                "No snippets yet"
                            } else {
                                "No snippets match"
                            }),
                    )
                    .child(
                        div()
                            .text_size(px(scaled(type_scale::BODY)))
                            .text_color(rgb(text_muted()))
                            .text_center()
                            .child(if total == 0 {
                                "Save a command once — with {{variables}} — and run it in a terminal, on one host, or across many."
                            } else {
                                "Try a different search; name, command, description and tags are searched."
                            }),
                    ),
            );
        }
        for (index, snippet) in snippets.iter().enumerate() {
            let id = snippet.id;
            let name = snippet.name.clone();
            let mut row = div()
                .flex()
                .items_start()
                .gap_2()
                .px_3()
                .py_2()
                .rounded(px(radius::CONTROL))
                .border_1()
                .border_color(stroke())
                .bg(rgb(surface()))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .flex_1()
                        .min_w(px(0.))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(
                                    div()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_size(px(13.))
                                        .truncate()
                                        .child(snippet.name.clone()),
                                )
                                .children(
                                    snippet
                                        .tags
                                        .iter()
                                        .take(3)
                                        .map(|tag| chip(tag.clone(), info())),
                                ),
                        )
                        .child(
                            div()
                                .font_family(MONO_FONT)
                                .text_size(px(11.5))
                                .text_color(rgb(text_muted()))
                                .truncate()
                                .child(snippet.command.clone()),
                        )
                        .when(!snippet.description.is_empty(), |el| {
                            el.child(
                                div()
                                    .text_size(px(scaled(type_scale::META)))
                                    .text_color(rgb(text_muted()))
                                    .truncate()
                                    .child(snippet.description.clone()),
                            )
                        }),
                )
                .child(
                    row_action(
                        ("snippet-run", index),
                        IconName::Play,
                        &format!("Run {}", snippet.name),
                        false,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.open_run_snippet(id);
                        cx.notify();
                    })),
                )
                .child(
                    row_action(
                        ("snippet-edit", index),
                        IconName::Pencil,
                        &format!("Edit {}", snippet.name),
                        false,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.open_edit_snippet(id);
                        cx.notify();
                    })),
                )
                .child(
                    row_action(
                        ("snippet-delete", index),
                        IconName::Trash,
                        &format!("Delete {}", snippet.name),
                        true,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.confirm = Some(Confirm::DeleteSnippet(id, name.clone()));
                        cx.notify();
                    })),
                );
            row = row.hover(|el| el.bg(rgb(raised())));
            list = list.child(row);
        }

        let mut panel = div()
            .id("snippets-panel")
            .absolute()
            .top(px(54.))
            .right(px(12.))
            .flex()
            .flex_col()
            .gap_3()
            .w(px(460.))
            .max_h(px((self.viewport_h - 66.).clamp(320., 860.)))
            .p_4()
            .rounded(px(radius::PANEL))
            .bg(rgb(popover()))
            .border_1()
            .border_color(stroke_strong())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(icon(IconName::Zap, 16., accent()))
                    .child(
                        div()
                            .flex_1()
                            .text_size(px(14.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("Snippets"),
                    )
                    .child(
                        action_button(
                            "snippets-new",
                            IconName::Plus,
                            "New snippet",
                            ButtonVariant::Primary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.open_new_snippet();
                            cx.notify();
                        })),
                    )
                    .child(focus_ring(
                        icon_button("snippets-close", IconName::X, "Close snippets (Esc)", 28.)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.snippets_open = false;
                                cx.notify();
                            })),
                        &self.snippets_close_focus,
                    )),
            )
            .child(search_field(
                "snippets-search",
                &self.snippets_search_focus,
                &self.snippets_ui.query,
                "Search snippets…",
                428.,
                false,
                self.input_caret(
                    "snippets-search",
                    &self.snippets_ui.query,
                    self.snippets_ui.query_cursor,
                ),
            ))
            .when(!self.snippets_ui.query.trim().is_empty(), |el| {
                // Local autocomplete (#101): snippet names/commands
                // and host names, prefix-ranked by the core helper.
                let (snippet_names, host_names): (Vec<String>, Vec<String>) = self
                    .vault
                    .as_ref()
                    .map(|vault| {
                        (
                            vault
                                .data
                                .snippets
                                .iter()
                                .flat_map(|s| [s.name.clone(), s.command.clone()])
                                .collect(),
                            vault.data.hosts.iter().map(|h| h.name.clone()).collect(),
                        )
                    })
                    .unwrap_or_default();
                let suggestions = veyhost_core::resilience::autocomplete(
                    &self.snippets_ui.query,
                    &[],
                    &snippet_names,
                    &host_names,
                    5,
                );
                let mut chips = div().flex().flex_wrap().gap_1();
                for (index, suggestion) in suggestions.into_iter().enumerate() {
                    let value = suggestion.clone();
                    chips = chips.child(
                        choice_chip(("snippet-suggestion", index), suggestion, false).on_click(
                            cx.listener(move |this, _, _, cx| {
                                this.snippets_ui.query_cursor = value.len();
                                this.snippets_ui.query = value.clone();
                                cx.notify();
                            }),
                        ),
                    );
                }
                el.child(chips)
            })
            .child(scroll_area(
                &self.scroll_state("snippets-list"),
                div().flex_1().min_h(px(0.)),
                list,
            ));

        // Last run's results, one row per host.
        if !self.snippets_ui.results.is_empty() {
            let mut results = div().flex().flex_col().gap_1().child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(caption(&format!(
                        "Results{}",
                        self.snippets_ui
                            .results_for
                            .as_ref()
                            .map(|name| format!(" — {name}"))
                            .unwrap_or_default()
                    )))
                    .child(div().flex_1())
                    .child(
                        tool_button("snippets-results-clear", IconName::X, "Clear").on_click(
                            cx.listener(|this, _, _, cx| {
                                this.snippets_ui.results.clear();
                                this.snippets_ui.results_for = None;
                                cx.notify();
                            }),
                        ),
                    ),
            );
            let mut rows = div().flex().flex_col().gap_1();
            for (index, result) in self.snippets_ui.results.iter().enumerate() {
                rows = rows.child(self.snippet_result_row(cx, index, result));
            }
            results = results.child(scroll_area(
                &self.scroll_state("snippets-results"),
                div().max_h(px(320.)),
                rows,
            ));
            panel = panel.child(results);
        }
        Some(panel)
    }

    fn snippet_result_row(
        &self,
        cx: &mut Context<Self>,
        index: usize,
        result: &SnippetResult,
    ) -> Div {
        let (state_chip, detail): (gpui::AnyElement, Option<Div>) = match &result.state {
            SnippetResultState::Running => (busy_chip(("snippet-result-busy", index), "Running…").into_any_element(), None),
            SnippetResultState::NotConnected => (
                chip("○ Not connected", warning()).into_any_element(),
                Some(
                    div()
                        .text_size(px(scaled(type_scale::META)))
                        .text_color(rgb(text_muted()))
                        .child(
                            "Not run: this host has no live session. Connect to it first — snippets never auto-connect.",
                        ),
                ),
            ),
            SnippetResultState::Error(message) => (
                chip("✕ Failed", danger()).into_any_element(),
                Some(
                    div()
                        .text_size(px(scaled(type_scale::META)))
                        .text_color(rgb(danger()))
                        .child(message.clone()),
                ),
            ),
            SnippetResultState::Done {
                exit_code,
                stdout,
                stderr,
                timed_out,
                truncated,
            } => {
                let (label, color) = if *timed_out {
                    ("⏱ Timed out".to_string(), warning())
                } else {
                    match exit_code {
                        Some(0) => ("✓ Exit 0".to_string(), success()),
                        Some(code) => (format!("✕ Exit {code}"), danger()),
                        None => ("No exit code".to_string(), warning()),
                    }
                };
                let mut detail = div().flex().flex_col().gap_2();
                if *timed_out {
                    detail = detail.child(
                        div()
                            .text_size(px(scaled(type_scale::META)))
                            .text_color(rgb(warning()))
                            .child("Stopped after 60 seconds; partial output below."),
                    );
                }
                if *truncated {
                    detail = detail.child(
                        div()
                            .text_size(px(scaled(type_scale::META)))
                            .text_color(rgb(warning()))
                            .child("Output truncated at 256 KiB per stream."),
                    );
                }
                detail = detail
                    .child(output_block(
                        &self.scroll_state(&format!("snippet-output-{}", index * 2)),
                        "stdout",
                        stdout,
                    ))
                    .when(!stderr.is_empty(), |el| {
                        el.child(output_block(
                            &self.scroll_state(&format!("snippet-output-{}", index * 2 + 1)),
                            "stderr",
                            stderr,
                        ))
                    });
                (chip(label, color).into_any_element(), Some(detail))
            }
        };
        let expanded = result.expanded;
        let mut row = div()
            .flex()
            .flex_col()
            .gap_2()
            .px_3()
            .py_2()
            .rounded(px(radius::CONTROL))
            .border_1()
            .border_color(stroke())
            .bg(rgb(surface()))
            .child(
                div()
                    .id(("snippet-result-toggle", index))
                    .role(Role::Button)
                    .aria_label(SharedString::from(format!(
                        "{} result for {}",
                        if expanded { "Collapse" } else { "Expand" },
                        result.host_name
                    )))
                    .flex()
                    .items_center()
                    .gap_2()
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(row) = this.snippets_ui.results.get_mut(index) {
                            row.expanded = !row.expanded;
                        }
                        cx.notify();
                    }))
                    .child(icon(
                        if expanded {
                            IconName::ChevronDown
                        } else {
                            IconName::ChevronRight
                        },
                        14.,
                        text_muted(),
                    ))
                    .child(
                        div()
                            .flex_1()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_size(px(12.5))
                            .truncate()
                            .child(result.host_name.clone()),
                    )
                    .child(state_chip),
            );
        if expanded && let Some(detail) = detail {
            row = row.child(detail);
        }
        row
    }

    /// New/edit snippet dialog.
    pub(crate) fn snippet_form_dialog(&self, cx: &mut Context<Self>) -> Option<Div> {
        let form = self.snippets_ui.form.as_ref()?;
        let labels: [(&str, &str); 4] = [
            ("Name", "e.g. Disk usage"),
            ("Command", "e.g. df -h {{path=/}}"),
            ("Description", "What this does (optional)"),
            ("Tags", "Comma-separated, e.g. system, disk"),
        ];
        let mut body = div().flex().flex_col().gap_3().child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(icon(IconName::Zap, 18., accent()))
                .child(
                    div()
                        .text_size(px(15.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(if form.editing.is_some() {
                            "Edit snippet"
                        } else {
                            "New snippet"
                        }),
                ),
        );
        for (index, (label, placeholder_text)) in labels.iter().enumerate() {
            body = body.child(
                form_field(
                    ("snippet-form-field", index),
                    label,
                    &form.fields[index],
                    placeholder_text,
                    form.active == index,
                    false,
                    (form.active == index).then(|| {
                        field_caret(form.cursor, form.cursor_field, index, &form.fields[index])
                    }),
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    if let Some(form) = &mut this.snippets_ui.form {
                        form.active = index;
                    }
                    cx.notify();
                })),
            );
        }
        body = body
            .child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child(
                        "Variables: {{name}} is prompted at run time, {{name=default}} prefills the default. Built-ins {{host}}, {{hostname}}, {{port}}, {{user}}, {{date}} and {{time}} resolve per target host and are never prompted.",
                    ),
            )
            .children(error_line(&form.error))
            .child(
                div()
                    .flex()
                    .justify_end()
                    .gap_2()
                    .pt_1()
                    .child(
                        action_button(
                            "snippet-form-cancel",
                            IconName::X,
                            "Cancel",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.snippets_ui.form = None;
                            cx.notify();
                        })),
                    )
                    .child(
                        action_button(
                            "snippet-form-save",
                            IconName::Check,
                            "Save snippet",
                            ButtonVariant::Primary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.submit_snippet_form();
                            cx.notify();
                        })),
                    ),
            );
        Some(dialog_shell(520., body))
    }

    /// Run dialog: variable prompts, expanded preview, target.
    pub(crate) fn snippet_run_dialog(&self, cx: &mut Context<Self>) -> Option<Div> {
        let run = self.snippets_ui.run.as_ref()?;
        let current_host = self.host();
        let preview = expand_for_host(&run.command, &run.vars, current_host.as_ref());
        let hosts = self.hosts();

        let mut body = div().flex().flex_col().gap_3().child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(icon(IconName::Play, 18., accent()))
                .child(
                    div()
                        .text_size(px(15.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(format!("Run “{}”", run.name)),
                ),
        );
        if run.vars.is_empty() {
            body = body.child(
                div()
                    .text_size(px(scaled(type_scale::BODY)))
                    .text_color(rgb(text_muted()))
                    .child("No variables to fill in."),
            );
        }
        for (index, (name, value)) in run.vars.iter().enumerate() {
            body = body.child(
                form_field(
                    ("snippet-var-field", index),
                    name.as_str(),
                    value,
                    "Value",
                    run.active == index,
                    false,
                    (run.active == index)
                        .then(|| field_caret(run.cursor, run.cursor_field, index, value)),
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    if let Some(run) = &mut this.snippets_ui.run {
                        run.active = index;
                    }
                    cx.notify();
                })),
            );
        }
        // Expanded preview: exactly what the shell receives
        // (built-ins shown for the current host).
        body = body.child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(caption("Expanded command"))
                .child(
                    div()
                        .px_3()
                        .py_2()
                        .rounded(px(radius::CONTROL))
                        .bg(rgb(inset()))
                        .border_1()
                        .border_color(stroke())
                        .font_family(MONO_FONT)
                        .text_size(px(12.))
                        .child(match &preview {
                            Ok(expanded) => expanded.clone(),
                            Err(message) => message.clone(),
                        }),
                )
                .when(run.command.contains("{{host") || run.command.contains("{{hostname"), |el| {
                    el.child(
                        div()
                            .text_size(px(scaled(type_scale::META)))
                            .text_color(rgb(text_muted()))
                            .child(
                                "Built-ins are previewed for the current host and resolve per target host when running on several.",
                            ),
                    )
                }),
        );

        // Target choice.
        let targets: [(SnippetTarget, &str, IconName); 4] = [
            (
                SnippetTarget::Terminal,
                "Current terminal",
                IconName::SquareTerminal,
            ),
            (SnippetTarget::Insert, "Insert only", IconName::Pencil),
            (
                SnippetTarget::ExecCurrent,
                "Exec on current host",
                IconName::Play,
            ),
            (SnippetTarget::Multiple, "Multiple hosts", IconName::Server),
        ];
        let mut target_row = div().flex().flex_wrap().gap_1().child(caption("Run on"));
        for (index, (target, label, ic)) in targets.iter().enumerate() {
            let target = *target;
            let active = run.target == target;
            target_row = target_row.child(
                div()
                    .id(("snippet-target", index))
                    .role(Role::Button)
                    .aria_label(*label)
                    .flex()
                    .items_center()
                    .gap_2()
                    .px(px(10.))
                    .py(px(6.))
                    .rounded_full()
                    .cursor_pointer()
                    .border_1()
                    .text_size(px(12.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .when(active, |el| {
                        el.bg(rgb(accent_deep()))
                            .border_color(rgb(accent_deep()))
                            .text_color(rgb(on_accent()))
                    })
                    .when(!active, |el| {
                        el.bg(rgb(surface()))
                            .border_color(stroke())
                            .text_color(rgb(text_secondary()))
                    })
                    .hover(|el| el.bg(rgb(raised())))
                    .child(icon(
                        *ic,
                        14.,
                        if active {
                            on_accent()
                        } else {
                            text_secondary()
                        },
                    ))
                    .child(label.to_string())
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(run) = &mut this.snippets_ui.run {
                            run.target = target;
                            run.error = None;
                        }
                        cx.notify();
                    })),
            );
        }
        body = body.child(target_row);

        match run.target {
            SnippetTarget::Terminal | SnippetTarget::Insert => {
                let insert_only = run.target == SnippetTarget::Insert;
                let label = match self
                    .active_session()
                    .filter(|s| s.state == SessionState::Connected)
                {
                    Some(session) => format!(
                        "Types the command into the terminal on {}{}.",
                        session.host_name,
                        if insert_only {
                            " without pressing Enter"
                        } else {
                            " and presses Enter"
                        }
                    ),
                    None => "No connected terminal right now — connect first, or choose exec."
                        .to_string(),
                };
                body = body.child(
                    div()
                        .text_size(px(scaled(type_scale::META)))
                        .text_color(rgb(text_muted()))
                        .child(label),
                );
            }
            SnippetTarget::ExecCurrent => {
                let label = match &current_host {
                    Some(host) => format!(
                        "Runs on {} over its SSH connection and captures stdout, stderr and the exit code.{}",
                        host.name,
                        if host.id.is_some_and(|id| self.snippet_owner(id).is_some()) {
                            ""
                        } else {
                            " It is not connected, so the result will say so — snippets never auto-connect."
                        }
                    ),
                    None => "No host selected — pick one, or choose multiple hosts.".to_string(),
                };
                body = body.child(
                    div()
                        .text_size(px(scaled(type_scale::META)))
                        .text_color(rgb(text_muted()))
                        .child(label),
                );
            }
            SnippetTarget::Multiple => {
                let mut host_rows = div().flex().flex_col().gap_1();
                if hosts.is_empty() {
                    host_rows = host_rows.child(
                        div()
                            .text_size(px(scaled(type_scale::BODY)))
                            .text_color(rgb(text_muted()))
                            .child("No hosts in your vault yet."),
                    );
                }
                for (index, host) in hosts.iter().enumerate() {
                    let Some(host_id) = host.id else { continue };
                    let checked = run.selected.contains(&host_id);
                    let connected = self.snippet_owner(host_id).is_some();
                    host_rows = host_rows.child(
                        div()
                            .id(("snippet-run-host", index))
                            .role(Role::Button)
                            .aria_label(SharedString::from(format!(
                                "{} {}",
                                if checked { "Uncheck" } else { "Check" },
                                host.name
                            )))
                            .flex()
                            .items_center()
                            .gap_2()
                            .px_3()
                            .py_2()
                            .rounded(px(radius::CONTROL))
                            .border_1()
                            .border_color(stroke())
                            .bg(rgb(surface()))
                            .cursor_pointer()
                            .hover(|el| el.bg(rgb(raised())))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if let Some(run) = &mut this.snippets_ui.run
                                    && !run.selected.remove(&host_id)
                                {
                                    run.selected.insert(host_id);
                                }
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .size(px(18.))
                                    .rounded(px(5.))
                                    .border_1()
                                    .when(checked, |el| {
                                        el.bg(rgb(accent_deep()))
                                            .border_color(rgb(accent_deep()))
                                            .child(icon(IconName::Check, 12., on_accent()))
                                    })
                                    .when(!checked, |el| el.border_color(stroke_strong())),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .truncate()
                                    .text_size(px(12.5))
                                    .child(host.name.clone()),
                            )
                            .child(if connected {
                                chip("● Connected", success())
                            } else {
                                chip("○ Not connected", warning())
                            }),
                    );
                }
                body = body
                    .child(scroll_area(
                        &self.scroll_state("snippet-run-hosts"),
                        div().max_h(px(200.)),
                        host_rows,
                    ))
                    .child(
                        div()
                            .text_size(px(scaled(type_scale::META)))
                            .text_color(rgb(text_muted()))
                            .child(
                                "Hosts without a live session are reported as not connected in the results — never skipped, never auto-connected.",
                            ),
                    );
            }
        }

        body = body.children(error_line(&run.error)).child(
            div()
                .flex()
                .justify_end()
                .gap_2()
                .pt_1()
                .child(
                    action_button(
                        "snippet-run-cancel",
                        IconName::X,
                        "Cancel",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.snippets_ui.run = None;
                        cx.notify();
                    })),
                )
                .child(
                    action_button(
                        "snippet-run-go",
                        IconName::Play,
                        "Run snippet",
                        ButtonVariant::Primary,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.submit_snippet_run();
                        cx.notify();
                    })),
                ),
        );
        Some(dialog_shell(560., body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host() -> HostInfo {
        HostInfo {
            id: Some(Uuid::new_v4()),
            name: "prod-1".into(),
            address: "example.com".into(),
            port: 2222,
            username: "deploy".into(),
            group: "Production".into(),
            tags: Vec::new(),
            identity_name: None,
            online: true,
            last_connected_at: None,
            distro: None,
            team_badge: None,
            can_edit: true,
        }
    }

    #[test]
    fn expand_resolves_builtins_per_host_and_prompted_vars() {
        let host = host();
        let expanded = expand_for_host(
            "echo {{user}}@{{host}} {{hostname}}:{{port}} {{path=/srv}}",
            &[("path".to_string(), "/var/log".to_string())],
            Some(&host),
        )
        .unwrap();
        assert_eq!(expanded, "echo deploy@prod-1 example.com:2222 /var/log");
    }

    #[test]
    fn expand_preview_without_host_uses_placeholders() {
        let expanded = expand_for_host("echo {{host}}", &[], None).unwrap();
        assert_eq!(expanded, "echo <host name>");
    }
}
