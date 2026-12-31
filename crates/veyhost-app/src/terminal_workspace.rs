//! Stage 4 terminal workspace (issue #5 remaining): split panes,
//! broadcast input, scrollback search, local terminal, session
//! recording (asciinema cast) and the replay viewer.
//!
//! Model: `term_sessions` is every open session (the title-bar
//! tabs); `term_layout` is the tree of *visible* panes, each leaf a
//! session id. The focused pane is `active_session`. Clicking a tab
//! whose session is not visible swaps it into the focused pane —
//! the swapped-out session stays open as a tab. Splitting creates a
//! new session (same host for SSH, a fresh shell for local) in the
//! new pane. Every pane paints its own geometry, so each PTY is
//! resized to its pane, never to the whole surface.
//!
//! Broadcast: while on, keystrokes and paste from the focused pane
//! go to every marked session (tabs carry the mark toggle, a banner
//! and pane badges make the state unmissable, the focused pane is
//! always a recipient). Mouse reporting stays single-session —
//! coordinates are per-pane and broadcasting them would be noise.
//!
//! Recording captures output only (see `veyhost_terminal::cast`):
//! keystrokes, and therefore passwords typed at prompts, are never
//! in a cast. Stopping a recording offers the `.cast` export and
//! keeps the cast in memory for instant replay; locking the vault
//! drops recordings and casts with the sessions.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::rc::Rc;
use std::time::Instant;

use gpui::{
    Context, Div, Render, Role, SharedString, Stateful, Window, canvas, div, prelude::*, px, rgb,
};
use gpui_kit_assets::IconName;
use veyhost_terminal::cast::{Cast, CastHeader, CastPlayer, CastRecorder};

use crate::components::*;
use crate::session::{SessionState, spawn_local_session};
use crate::shell::{Shell, Tab};
use crate::terminal_view::TermGeometry;
use crate::theme::*;

/// Hard cap on visible panes: beyond this the panes are too small
/// to read and the focus-handle pool would need to grow. Splitting
/// past the cap says so instead of silently doing nothing.
pub(crate) const MAX_PANES: usize = 16;

/// Connecting-screen progress as its own GPUI entity.
///
/// The sweep animation used to `cx.notify()` the whole shell at
/// 10 fps for the entire connect attempt: every frame rebuilt
/// the sidebar, tab bar and workspace just to move a 3 px bar,
/// and on Windows (glass/acrylic, debug profile) one such frame
/// could exceed the 100 ms tick, starving input — the window
/// felt frozen until the connection landed. Like the monitor
/// charts (issue #86), only this entity repaints now; the shell
/// re-renders on real state changes (log lines, connected,
/// failed) and user input.
pub(crate) struct ConnectProgress {
    started: Option<Instant>,
    failed: bool,
    reduced_motion: bool,
}

impl ConnectProgress {
    pub(crate) fn new() -> Self {
        Self {
            started: None,
            failed: false,
            reduced_motion: false,
        }
    }

    /// Sync from the session being shown; notify only on change
    /// of the discrete state (the ticker calls this at frame
    /// cadence while connecting, and the sweep itself is derived
    /// from `started` at render time).
    pub(crate) fn sync(
        &mut self,
        started: Option<Instant>,
        failed: bool,
        reduced_motion: bool,
        cx: &mut Context<Self>,
    ) {
        let changed = self.started != started
            || self.failed != failed
            || self.reduced_motion != reduced_motion;
        self.started = started;
        self.failed = failed;
        self.reduced_motion = reduced_motion;
        if changed || (started.is_some() && !failed && !reduced_motion) {
            cx.notify();
        }
    }
}

impl Render for ConnectProgress {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let elapsed = self
            .started
            .map(|at| at.elapsed().as_secs_f32())
            .unwrap_or(0.0);
        let (seg_left, seg_width) =
            connect_progress_segment(elapsed, self.reduced_motion, self.failed);
        let accent_color = if self.failed { danger() } else { accent() };
        div()
            .flex()
            .flex_col()
            .items_center()
            .gap_3()
            .w_full()
            .child(
                div()
                    .text_size(px(scaled(type_scale::BODY)))
                    .text_color(rgb(if self.failed {
                        danger()
                    } else {
                        text_secondary()
                    }))
                    .child(if self.failed {
                        "Connection failed".to_string()
                    } else if elapsed >= 1.0 {
                        format!("Connecting\u{2026} {elapsed:.0}s")
                    } else {
                        "Connecting\u{2026}".to_string()
                    }),
            )
            .child(
                div()
                    .relative()
                    .w_full()
                    .max_w(px(420.))
                    .h(px(3.))
                    .rounded_full()
                    .bg(pressed())
                    .overflow_hidden()
                    .child(
                        div()
                            .absolute()
                            .left(gpui::relative(seg_left))
                            .top(px(0.))
                            .w(gpui::relative(seg_width))
                            .h_full()
                            .rounded_full()
                            .bg(rgb(accent_color)),
                    ),
            )
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum SplitDir {
    /// Panes side by side (vertical divider).
    Right,
    /// Panes stacked (horizontal divider).
    Down,
}

/// Visible-pane tree. `ratio` is the first child's share of the
/// split axis, clamped so neither side can vanish.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum PaneNode {
    Leaf(u64),
    Split {
        dir: SplitDir,
        ratio: f32,
        first: Box<PaneNode>,
        second: Box<PaneNode>,
    },
}

pub(crate) const MIN_RATIO: f32 = 0.12;
pub(crate) const MAX_RATIO: f32 = 0.88;

impl PaneNode {
    pub fn leaves(&self) -> Vec<u64> {
        let mut leaves = Vec::new();
        self.leaves_into(&mut leaves);
        leaves
    }

    /// Leaf ids in order, appended to `out` without the
    /// per-node Vec allocations of a recursive collect (this
    /// runs in the ticker and every render).
    pub fn leaves_into(&self, out: &mut Vec<u64>) {
        match self {
            PaneNode::Leaf(id) => out.push(*id),
            PaneNode::Split { first, second, .. } => {
                first.leaves_into(out);
                second.leaves_into(out);
            }
        }
    }

    pub fn contains(&self, id: u64) -> bool {
        match self {
            PaneNode::Leaf(leaf) => *leaf == id,
            PaneNode::Split { first, second, .. } => first.contains(id) || second.contains(id),
        }
    }

    /// Replace leaf `target` with a split of itself and `new_id`.
    pub fn split_leaf(&mut self, target: u64, dir: SplitDir, new_id: u64) -> bool {
        match self {
            PaneNode::Leaf(id) if *id == target => {
                *self = PaneNode::Split {
                    dir,
                    ratio: 0.5,
                    first: Box::new(PaneNode::Leaf(target)),
                    second: Box::new(PaneNode::Leaf(new_id)),
                };
                true
            }
            PaneNode::Leaf(_) => false,
            PaneNode::Split { first, second, .. } => {
                first.split_leaf(target, dir, new_id) || second.split_leaf(target, dir, new_id)
            }
        }
    }

    /// Swap the session shown in leaf `old` for `new` (tab click on
    /// a hidden session, reconnect in place).
    pub fn replace(&mut self, old: u64, new: u64) -> bool {
        match self {
            PaneNode::Leaf(id) if *id == old => {
                *id = new;
                true
            }
            PaneNode::Leaf(_) => false,
            PaneNode::Split { first, second, .. } => {
                first.replace(old, new) || second.replace(old, new)
            }
        }
    }

    /// Remove a leaf, collapsing its parent split into the sibling.
    /// `None` when the tree becomes empty.
    pub fn remove(self, id: u64) -> Option<PaneNode> {
        match self {
            PaneNode::Leaf(leaf) => (leaf != id).then_some(PaneNode::Leaf(leaf)),
            PaneNode::Split {
                dir,
                ratio,
                first,
                second,
            } => {
                if matches!(&*first, PaneNode::Leaf(leaf) if *leaf == id) {
                    return Some(*second);
                }
                if matches!(&*second, PaneNode::Leaf(leaf) if *leaf == id) {
                    return Some(*first);
                }
                match (first.remove(id), second.remove(id)) {
                    (Some(first), Some(second)) => Some(PaneNode::Split {
                        dir,
                        ratio,
                        first: Box::new(first),
                        second: Box::new(second),
                    }),
                    (Some(only), None) | (None, Some(only)) => Some(only),
                    (None, None) => None,
                }
            }
        }
    }

    /// Path of turns (false = first, true = second) to a leaf.
    pub fn path_to(&self, id: u64) -> Option<Vec<bool>> {
        match self {
            PaneNode::Leaf(leaf) => (*leaf == id).then(Vec::new),
            PaneNode::Split { first, second, .. } => {
                if let Some(mut path) = first.path_to(id) {
                    path.insert(0, false);
                    Some(path)
                } else if let Some(mut path) = second.path_to(id) {
                    path.insert(0, true);
                    Some(path)
                } else {
                    None
                }
            }
        }
    }

    pub fn node_at(&self, path: &[bool]) -> Option<&PaneNode> {
        let mut node = self;
        for turn in path {
            match node {
                PaneNode::Split { first, second, .. } => {
                    node = if *turn { second } else { first };
                }
                PaneNode::Leaf(_) => return None,
            }
        }
        Some(node)
    }

    pub fn set_ratio_at(&mut self, path: &[bool], ratio: f32) -> bool {
        let mut node = self;
        for turn in path {
            match node {
                PaneNode::Split { first, second, .. } => {
                    node = if *turn { second } else { first };
                }
                PaneNode::Leaf(_) => return false,
            }
        }
        match node {
            PaneNode::Split { ratio: slot, .. } => {
                *slot = ratio.clamp(MIN_RATIO, MAX_RATIO);
                true
            }
            PaneNode::Leaf(_) => false,
        }
    }

    pub fn ratio_at(&self, path: &[bool]) -> Option<f32> {
        match self.node_at(path) {
            Some(PaneNode::Split { ratio, .. }) => Some(*ratio),
            _ => None,
        }
    }
}

/// One in-progress recording, keyed by session id in the shell.
pub(crate) struct ActiveRecording {
    pub recorder: CastRecorder,
    pub started: Instant,
    pub title: String,
}

/// Divider drag in progress (mouse captured by the layout container
/// so the drag survives leaving the 6px divider).
pub(crate) struct DividerDrag {
    pub path: Vec<bool>,
    pub dir: SplitDir,
    pub start_pos: f32,
    pub start_ratio: f32,
    /// Pixel extent of the split along its axis at drag start.
    pub extent: f32,
}

/// Directional pane focus: pick the leaf whose center lies in
/// `dir` from the focused leaf's center, nearest first. Pure over
/// painted rects `(id, x, y, w, h)` so it is unit-testable.
pub(crate) fn pane_in_direction(
    rects: &[(u64, f32, f32, f32, f32)],
    from: u64,
    dir: (i32, i32),
) -> Option<u64> {
    let (_, fx, fy, fw, fh) = rects.iter().find(|(id, ..)| *id == from)?;
    let (fcx, fcy) = (fx + fw / 2.0, fy + fh / 2.0);
    rects
        .iter()
        .filter(|(id, ..)| *id != from)
        .filter_map(|(id, x, y, w, h)| {
            let (cx, cy) = (x + w / 2.0, y + h / 2.0);
            let (dx, dy) = (cx - fcx, cy - fcy);
            let along = dx * dir.0 as f32 + dy * dir.1 as f32;
            if along <= 1.0 {
                return None;
            }
            let across = (dx * dir.1 as f32 - dy * dir.0 as f32).abs();
            // Prefer aligned panes, then near ones.
            Some((*id, across * 2.0 + along))
        })
        .min_by(|a, b| a.1.total_cmp(&b.1))
        .map(|(id, _)| id)
}

pub(crate) fn fmt_clock(seconds: f64) -> String {
    let total = seconds.max(0.0) as u64;
    format!("{}:{:02}", total / 60, total % 60)
}

impl Shell {
    // ---------- layout bookkeeping ----------

    pub fn layout_leaves(&self) -> Vec<u64> {
        self.term_layout
            .as_ref()
            .map(|layout| layout.leaves())
            .unwrap_or_default()
    }

    /// Keep the layout honest against the session list: drop leaves
    /// whose session closed, and make sure the active session is
    /// visible (swapping it into the last focused pane when some
    /// other path — tab click, cycle, docker exec — activated a
    /// hidden session). Runs every render; cheap at pane scale.
    pub fn reconcile_layout(&mut self) {
        // Runs every render: leaves on the stack, no Vec alloc.
        if let Some(layout) = self.term_layout.take() {
            let (leaves, leaf_count) = crate::shell_idle::collect_leaves::<MAX_PANES>(&layout);
            let mut layout = Some(layout);
            for leaf in leaves[..leaf_count].iter().copied() {
                if !self.term_sessions.iter().any(|s| s.id == leaf) {
                    layout = layout.and_then(|l| l.remove(leaf));
                }
            }
            self.term_layout = layout;
        }
        if let Some(active) = self.active_session
            && self.term_sessions.iter().any(|s| s.id == active)
            && !self
                .term_layout
                .as_ref()
                .is_some_and(|layout| layout.contains(active))
        {
            match &mut self.term_layout {
                None => self.term_layout = Some(PaneNode::Leaf(active)),
                Some(layout) => {
                    let target = self
                        .term_layout_focus
                        .filter(|id| layout.contains(*id))
                        .unwrap_or_else(|| crate::shell_idle::first_leaf(layout));
                    layout.replace(target, active);
                }
            }
        }
        if let Some(active) = self.active_session
            && self
                .term_layout
                .as_ref()
                .is_some_and(|layout| layout.contains(active))
        {
            self.term_layout_focus = Some(active);
        }
        // Broadcast marks and per-pane paint caches follow sessions.
        self.broadcast_targets
            .retain(|id| self.term_sessions.iter().any(|s| s.id == *id));
        if self.broadcast_on && self.broadcast_targets.len() < 2 {
            // One marked session is not a broadcast; say so by
            // turning the mode off rather than lying in the banner.
            self.broadcast_on = false;
            self.broadcast_targets.clear();
        }
        // Pane-scale caches: tree walk per entry, no HashSet.
        let layout = &self.term_layout;
        let in_layout = |id: &u64| layout.as_ref().is_some_and(|l| l.contains(*id));
        self.term_geometries
            .borrow_mut()
            .retain(|id, _| in_layout(id));
        self.term_snapshots
            .borrow_mut()
            .retain(|id, _| in_layout(id));
    }

    /// Focus handle of the focused pane (pool index = leaf order).
    pub fn term_focus_handle(&self) -> gpui::FocusHandle {
        let index = self
            .active_session
            .and_then(|active| self.layout_leaves().iter().position(|id| *id == active))
            .unwrap_or(0);
        // Leaf count is capped at MAX_PANES = pool size.
        debug_assert!(index < self.term_pane_focus.len());
        // While connecting/failed the pane renders the connecting
        // screen, which tracks the connect pool — focusing the
        // terminal handle then targets an element that is not in
        // the tree (the GPUI a11y crash class, issue #33).
        let connecting = self.active_session().is_some_and(|s| {
            s.is_shell() && matches!(s.state, SessionState::Connecting | SessionState::Failed(_))
        });
        if connecting {
            self.connect_pane_focus[index].clone()
        } else {
            self.term_pane_focus[index].clone()
        }
    }

    pub fn focus_terminal_pane(&self, window: &mut Window, cx: &mut Context<Self>) {
        let handle = self.term_focus_handle();
        window.focus(&handle, cx);
    }

    /// Make `id` the focused pane, swapping it into view when it
    /// was a hidden tab. Also follows the session's host for the
    /// workspace header/inspector (local sessions keep the current
    /// host selection — they have none).
    pub fn show_session(&mut self, id: u64) {
        if !self.term_sessions.iter().any(|s| s.id == id) {
            return;
        }
        self.active_session = Some(id);
        self.reconcile_layout();
        if let Some(session) = self.term_sessions.iter().find(|s| s.id == id) {
            let host_id = session.host_id;
            if let Some(i) = self.hosts().iter().position(|h| h.id == Some(host_id)) {
                self.host = i;
            }
        }
        if self.broadcast_on {
            self.broadcast_targets.insert(id);
        }
        if self.term_search_open {
            self.apply_search();
        }
    }

    // ---------- local terminal & splits ----------

    pub(crate) fn create_local_session(&mut self) -> u64 {
        let (cols, rows) = self
            .active_session()
            .map(|s| (s.term.cols() as u32, s.term.rows() as u32))
            .unwrap_or((100, 30));
        let id = self.next_session_id;
        self.next_session_id += 1;
        let session = spawn_local_session(id, cols, rows, self.session_event_tx.clone());
        self.term_sessions.push(session);
        id
    }

    /// Open a local terminal tab (toolbar, new-tab page, empty
    /// state, Ctrl+Shift+T). Lands on the Terminal view focused.
    pub fn open_local_terminal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let id = self.create_local_session();
        self.nav = 0;
        self.main_view = crate::shell::MainView::Workspace;
        self.tab = Tab::Terminal;
        self.show_session(id);
        self.status_message = Some("Local terminal opened".into());
        self.focus_terminal_pane(window, cx);
        cx.notify();
    }

    /// Split the focused pane: the new pane is a fresh session to
    /// the same place (same host over a new SSH connection, or a
    /// new local shell). Container-exec panes split into a shell on
    /// their host. A connect that needs a password prompt aborts
    /// the split — the prompt is the next step, not a half-pane.
    pub fn split_focused(&mut self, dir: SplitDir, window: &mut Window, cx: &mut Context<Self>) {
        let Some(source) = self.active_session() else {
            self.status_message = Some("Open a session before splitting".into());
            return;
        };
        if self.layout_leaves().len() >= MAX_PANES {
            self.status_message = Some(format!("At most {MAX_PANES} panes"));
            return;
        }
        let (source_id, source_local, source_host) = (source.id, source.is_local(), source.host_id);
        // The source must be visible to split from it.
        self.show_session(source_id);
        let new_id = if source_local {
            Some(self.create_local_session())
        } else {
            self.connect_host_id(source_host, window, cx)
        };
        let Some(new_id) = new_id else {
            return;
        };
        match &mut self.term_layout {
            Some(layout) if layout.contains(source_id) => {
                layout.split_leaf(source_id, dir, new_id);
            }
            Some(layout) if layout.contains(new_id) => {
                // Connecting the new session reconciled it into the
                // source's pane (tab-swap rule); put the source back
                // beside it instead of losing the split.
                fn restore(node: &mut PaneNode, source: u64, new: u64, dir: SplitDir) {
                    match node {
                        PaneNode::Leaf(id) if *id == new => {
                            *node = PaneNode::Split {
                                dir,
                                ratio: 0.5,
                                first: Box::new(PaneNode::Leaf(source)),
                                second: Box::new(PaneNode::Leaf(new)),
                            };
                        }
                        PaneNode::Leaf(_) => {}
                        PaneNode::Split { first, second, .. } => {
                            restore(first, source, new, dir);
                            restore(second, source, new, dir);
                        }
                    }
                }
                restore(layout, source_id, new_id, dir);
            }
            Some(_) => {
                self.term_layout = Some(PaneNode::Split {
                    dir,
                    ratio: 0.5,
                    first: Box::new(PaneNode::Leaf(source_id)),
                    second: Box::new(PaneNode::Leaf(new_id)),
                });
            }
            None => {
                self.term_layout = Some(PaneNode::Leaf(new_id));
            }
        }
        self.active_session = Some(new_id);
        self.term_layout_focus = Some(new_id);
        if self.broadcast_on {
            self.broadcast_targets.insert(new_id);
        }
        self.tab = Tab::Terminal;
        self.main_view = crate::shell::MainView::Workspace;
        self.focus_terminal_pane(window, cx);
        cx.notify();
    }

    /// Alt+Arrow: move pane focus directionally (only intercepted
    /// when more than one pane is visible).
    pub fn focus_pane_direction(
        &mut self,
        dir: (i32, i32),
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(active) = self.active_session else {
            return;
        };
        let rects: Vec<(u64, f32, f32, f32, f32)> = self
            .layout_leaves()
            .into_iter()
            .filter_map(|id| {
                let geometry = self.pane_geometry(id)?;
                Some((
                    id,
                    geometry.origin_x,
                    geometry.origin_y,
                    geometry.width,
                    geometry.height,
                ))
            })
            .collect();
        if let Some(next) = pane_in_direction(&rects, active, dir) {
            self.show_session(next);
            self.focus_terminal_pane(window, cx);
            cx.notify();
        }
    }

    /// Ctrl+Alt+Arrow: grow/shrink the focused pane along the
    /// nearest ancestor split with a matching orientation.
    pub fn resize_focused_split(&mut self, dir: (i32, i32), cx: &mut Context<Self>) {
        let (Some(active), Some(layout)) = (self.active_session, &mut self.term_layout) else {
            return;
        };
        let Some(path) = layout.path_to(active) else {
            return;
        };
        // Walk ancestors from nearest to root; the first split whose
        // axis matches the arrow direction absorbs the resize. The
        // sign flips when the focused pane is the second child.
        for depth in (0..path.len()).rev() {
            let ancestor = &path[..depth];
            let Some(PaneNode::Split {
                dir: split_dir,
                ratio,
                ..
            }) = layout.node_at(ancestor)
            else {
                continue;
            };
            let (split_dir, ratio) = (*split_dir, *ratio);
            let axis_matches = matches!(
                (split_dir, dir),
                (SplitDir::Right, (1, 0) | (-1, 0)) | (SplitDir::Down, (0, 1) | (0, -1))
            );
            if !axis_matches {
                continue;
            }
            let step = 0.03 * (dir.0 + dir.1) as f32;
            let step = if path[depth] { -step } else { step };
            layout.set_ratio_at(ancestor, ratio + step);
            cx.notify();
            return;
        }
    }

    pub fn pane_geometry(&self, id: u64) -> Option<TermGeometry> {
        self.term_geometries
            .borrow()
            .get(&id)
            .and_then(|geometry| *geometry.borrow())
    }

    // ---------- broadcast ----------

    pub fn toggle_broadcast(&mut self, cx: &mut Context<Self>) {
        if self.broadcast_on {
            self.broadcast_on = false;
            self.broadcast_targets.clear();
            self.status_message = Some("Broadcast off — input goes to the focused pane".into());
        } else {
            let live: Vec<u64> = self
                .term_sessions
                .iter()
                .filter(|s| s.state == SessionState::Connected)
                .map(|s| s.id)
                .collect();
            if live.len() < 2 {
                self.status_message =
                    Some("Broadcast needs at least two connected sessions".into());
                cx.notify();
                return;
            }
            self.broadcast_targets = live.into_iter().collect();
            if let Some(active) = self.active_session {
                self.broadcast_targets.insert(active);
            }
            self.broadcast_on = true;
            self.status_message = Some(format!(
                "Broadcasting input to {} sessions",
                self.broadcast_targets.len()
            ));
        }
        cx.notify();
    }

    pub fn toggle_broadcast_target(&mut self, id: u64, cx: &mut Context<Self>) {
        if !self.broadcast_on {
            return;
        }
        if self.broadcast_targets.contains(&id) {
            if self.active_session == Some(id) {
                self.status_message =
                    Some("The focused pane always receives broadcast input".into());
            } else {
                self.broadcast_targets.remove(&id);
            }
        } else {
            self.broadcast_targets.insert(id);
        }
        cx.notify();
    }

    /// Sessions that receive keyboard/paste input right now: the
    /// marked set while broadcasting, else just the focused pane.
    fn input_recipients(&self) -> Vec<u64> {
        if self.broadcast_on {
            let mut recipients: Vec<u64> = self
                .term_sessions
                .iter()
                .filter(|s| {
                    self.broadcast_targets.contains(&s.id) && s.state == SessionState::Connected
                })
                .map(|s| s.id)
                .collect();
            if let Some(active) = self.active_session
                && !recipients.contains(&active)
                && self
                    .term_sessions
                    .iter()
                    .any(|s| s.id == active && s.state == SessionState::Connected)
            {
                recipients.push(active);
            }
            recipients
        } else {
            self.active_session.into_iter().collect()
        }
    }

    /// Keyboard input, encoded per recipient (app-cursor mode is a
    /// per-session fact, so one byte string cannot serve all).
    pub fn send_terminal_key(&mut self, input: &veyhost_terminal::KeyInput<'_>) {
        // Read-only hosts (#103) receive no input at all.
        let recipients: Vec<u64> = self
            .input_recipients()
            .into_iter()
            .filter(|id| {
                let host_id = self
                    .term_sessions
                    .iter()
                    .find(|s| s.id == *id)
                    .map(|s| s.host_id);
                match host_id {
                    Some(host_id) if self.host_read_only(host_id) => {
                        self.refuse_read_only(host_id, "terminal input");
                        false
                    }
                    _ => true,
                }
            })
            .collect();
        for id in recipients {
            if let Some(session) = self.term_sessions.iter_mut().find(|s| s.id == id)
                && session.state == SessionState::Connected
                && let Some(bytes) = veyhost_terminal::encode_key(input, session.term.app_cursor())
            {
                session.term.scroll_to_bottom();
                session.term.selection_clear();
                session.send_input(bytes);
            }
        }
    }

    /// Raw bytes to every recipient (dev-send affordance, debug
    /// builds only; real typing/paste go through the
    /// per-recipient encoders above).
    #[cfg(debug_assertions)]
    pub fn send_terminal_bytes(&mut self, bytes: &[u8]) {
        for id in self.input_recipients() {
            if let Some(session) = self.term_sessions.iter_mut().find(|s| s.id == id)
                && session.state == SessionState::Connected
            {
                session.term.scroll_to_bottom();
                session.send_input(bytes.to_vec());
            }
        }
    }

    /// Paste, encoded per recipient (bracketed-paste mode differs).
    pub fn send_terminal_paste(&mut self, text: &str) {
        let recipients: Vec<u64> = self
            .input_recipients()
            .into_iter()
            .filter(|id| {
                let host_id = self
                    .term_sessions
                    .iter()
                    .find(|s| s.id == *id)
                    .map(|s| s.host_id);
                match host_id {
                    Some(host_id) if self.host_read_only(host_id) => {
                        self.refuse_read_only(host_id, "paste");
                        false
                    }
                    _ => true,
                }
            })
            .collect();
        for id in recipients {
            if let Some(session) = self.term_sessions.iter_mut().find(|s| s.id == id)
                && session.state == SessionState::Connected
            {
                let bytes = veyhost_terminal::encode_paste(text, session.term.bracketed_paste());
                session.term.scroll_to_bottom();
                session.send_input(bytes);
            }
        }
    }

    // ---------- scrollback search ----------

    pub fn open_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.active_session().is_none() {
            return;
        }
        self.term_search_open = true;
        self.term_search_cursor = self.term_search_query.len();
        self.apply_search();
        let handle = self.term_search_focus.clone();
        window.focus(&handle, cx);
        cx.notify();
    }

    pub fn close_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.term_search_open = false;
        for session in &mut self.term_sessions {
            session.term.clear_search();
        }
        self.focus_terminal_pane(window, cx);
        cx.notify();
    }

    /// (Re)apply the query to the focused pane only; other panes
    /// keep clean grids so highlights always mean "this pane".
    pub fn apply_search(&mut self) {
        let query = self.term_search_query.clone();
        let active = self.active_session;
        for session in &mut self.term_sessions {
            if Some(session.id) == active {
                session.term.set_search(&query);
            } else {
                session.term.clear_search();
            }
        }
    }

    pub fn search_step(&mut self, forward: bool, cx: &mut Context<Self>) {
        if let Some(session) = self.active_session_mut() {
            if forward {
                session.term.search_next();
            } else {
                session.term.search_prev();
            }
        }
        cx.notify();
    }

    // ---------- recording & replay ----------

    pub fn is_recording(&self, id: u64) -> bool {
        self.recordings.contains_key(&id)
    }

    pub fn toggle_recording(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(session) = self.active_session() else {
            return;
        };
        let id = session.id;
        if self.recordings.contains_key(&id) {
            self.stop_recording(id, window, cx);
        } else {
            self.start_recording(id);
        }
        cx.notify();
    }

    pub fn start_recording(&mut self, id: u64) {
        let Some(session) = self.term_sessions.iter().find(|s| s.id == id) else {
            return;
        };
        let title = format!("{} — {}", session.host_name, session.address_label);
        let mut header = CastHeader::new(session.term.cols(), session.term.rows());
        header.title = Some(title.clone());
        header.timestamp = Some(chrono::Utc::now().timestamp());
        self.recordings.insert(
            id,
            ActiveRecording {
                recorder: CastRecorder::new(header),
                started: Instant::now(),
                title,
            },
        );
        self.status_message =
            Some("Recording session output (keystrokes are never recorded)".into());
    }

    /// Stop and export: the cast stays in memory for replay, and a
    /// save dialog offers the `.cast` file. Cancelling the dialog
    /// keeps the in-memory cast (toolbar Export/Replay remain).
    pub fn stop_recording(&mut self, id: u64, window: &mut Window, cx: &mut Context<Self>) {
        let Some(recording) = self.recordings.remove(&id) else {
            return;
        };
        let cast = recording.recorder.finish();
        let events = cast.events.len();
        self.last_cast = Some((recording.title, cast));
        self.status_message = Some(format!(
            "Recording stopped ({events} events) — choose where to save the .cast file"
        ));
        self.export_last_cast(window, cx);
    }

    /// Finalize a recording whose session went away (close /
    /// disconnect): keep the cast, never lose it silently.
    pub fn finalize_recording(&mut self, id: u64) {
        if let Some(recording) = self.recordings.remove(&id) {
            let cast = recording.recorder.finish();
            self.last_cast = Some((recording.title, cast));
            self.status_message =
                Some("Recording kept — Export or Replay it from the terminal toolbar".into());
        }
    }

    pub fn record_output(&mut self, id: u64, bytes: &[u8]) {
        if let Some(recording) = self.recordings.get_mut(&id) {
            let elapsed = recording.started.elapsed().as_secs_f64();
            recording.recorder.record_output(elapsed, bytes);
        }
    }

    pub fn record_resize(&mut self, id: u64, cols: usize, rows: usize) {
        if let Some(recording) = self.recordings.get_mut(&id) {
            let elapsed = recording.started.elapsed().as_secs_f64();
            recording.recorder.record_resize(elapsed, cols, rows);
        }
    }

    pub fn export_last_cast(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((title, cast)) = &self.last_cast else {
            return;
        };
        let text = cast.to_cast_string();
        let suggested = format!(
            "veyhost-{}.cast",
            title
                .chars()
                .map(|c| if c.is_alphanumeric() { c } else { '-' })
                .collect::<String>()
                .trim_matches('-')
                .to_lowercase()
        );
        let directory = self
            .vault_path
            .parent()
            .map(|dir| dir.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        let receiver = cx.prompt_for_new_path(&directory, Some(&suggested));
        cx.spawn_in(window, async move |this, cx| {
            let message = match receiver.await {
                Ok(Ok(Some(path))) => {
                    let written = cx
                        .background_executor()
                        .spawn(async move {
                            std::fs::write(&path, text)
                                .map(|_| path)
                                .map_err(|e| format!("Could not save cast: {e}"))
                        })
                        .await;
                    match written {
                        Ok(path) => format!("Cast saved to {}", path.display()),
                        Err(message) => message,
                    }
                }
                Ok(Ok(None)) => "Export cancelled — the cast is kept for replay".into(),
                Ok(Err(error)) => format!("Could not open save dialog: {error}"),
                Err(_) => "Save dialog closed — the cast is kept for replay".into(),
            };
            let _ = this.update_in(cx, |this, _, cx| {
                this.status_message = Some(message);
                cx.notify();
            });
        })
        .detach();
    }

    pub fn replay_last_cast(&mut self, cx: &mut Context<Self>) {
        if let Some((title, cast)) = &self.last_cast {
            self.replay = Some(CastPlayer::new(cast.clone()));
            self.replay_name = title.clone();
            self.replay_last_tick = None;
            self.status_message = Some(format!("Replaying {title}"));
        }
        cx.notify();
    }

    pub fn open_cast_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let receiver = cx.prompt_for_paths(gpui::PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(SharedString::from("Open asciinema cast")),
        });
        cx.spawn_in(window, async move |this, cx| {
            let picked = receiver.await;
            let path = match picked {
                Ok(Ok(Some(paths))) => paths.into_iter().next(),
                Ok(Ok(None)) => None,
                Ok(Err(error)) => {
                    let _ = this.update_in(cx, |this, _, cx| {
                        this.status_message = Some(format!("Could not open file dialog: {error}"));
                        cx.notify();
                    });
                    return;
                }
                Err(_) => return,
            };
            let Some(path) = path else { return };
            let loaded = cx
                .background_executor()
                .spawn(async move {
                    let text = std::fs::read_to_string(&path)
                        .map_err(|e| format!("Could not read {}: {e}", path.display()))?;
                    let cast = Cast::parse(&text)
                        .map_err(|e| format!("{} is not a cast file: {e}", path.display()))?;
                    Ok::<_, String>((
                        path.file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "cast".into()),
                        cast,
                    ))
                })
                .await;
            let _ = this.update_in(cx, |this, _, cx| {
                match loaded {
                    Ok((name, cast)) => {
                        this.replay_name =
                            cast.header.title.clone().unwrap_or_else(|| name.clone());
                        this.replay = Some(CastPlayer::new(cast));
                        this.replay_last_tick = None;
                        this.status_message = Some(format!("Replaying {name}"));
                    }
                    Err(message) => this.status_message = Some(message),
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn close_replay(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.replay = None;
        self.replay_last_tick = None;
        self.focus_terminal_pane(window, cx);
        cx.notify();
    }

    /// Advance the replay from the shell ticker; true = repaint.
    pub fn replay_tick(&mut self) -> bool {
        if !self.window_active {
            // Paused while away: no repaint is possible and the
            // cast must not jump by the inactive span on return.
            self.replay_last_tick = None;
            return false;
        }
        let Some(player) = &mut self.replay else {
            return false;
        };
        if !player.is_playing() {
            self.replay_last_tick = None;
            return false;
        }
        let now = Instant::now();
        let dt = self
            .replay_last_tick
            .map(|last| now.duration_since(last).as_secs_f64())
            .unwrap_or(0.0);
        self.replay_last_tick = Some(now);
        player.advance(dt)
    }

    /// Dev/screenshot affordances (throwaway vaults, debug
    /// builds only — audit #46 item 3):
    /// `VEYHOST_DEV_LOCAL=1`, `VEYHOST_DEV_SPLIT=right|down`,
    /// `VEYHOST_DEV_BROADCAST=1`, `VEYHOST_DEV_SEARCH=<query>`,
    /// `VEYHOST_DEV_RECORD=1`, `VEYHOST_DEV_REPLAY=<path>`. Runs
    /// after unlock, after any dev auto-connect.
    #[cfg(debug_assertions)]
    pub fn dev_terminal_setup(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if std::env::var("VEYHOST_DEV_LOCAL").as_deref() == Ok("1")
            && !self.term_sessions.iter().any(|s| s.is_local())
        {
            self.open_local_terminal(window, cx);
        }
        if let Ok(split) = std::env::var("VEYHOST_DEV_SPLIT")
            && self.active_session().is_some()
            && self.layout_leaves().len() < 2
        {
            let dir = if split == "down" {
                SplitDir::Down
            } else {
                SplitDir::Right
            };
            self.split_focused(dir, window, cx);
        }
        if std::env::var("VEYHOST_DEV_BROADCAST").as_deref() == Ok("1") && !self.broadcast_on {
            // Sessions may still be connecting; mark them all so the
            // banner/pane badges render for the screenshot, input
            // routing still filters to connected recipients.
            let ids: Vec<u64> = self.term_sessions.iter().map(|s| s.id).collect();
            if ids.len() >= 2 {
                self.broadcast_targets = ids.into_iter().collect();
                self.broadcast_on = true;
            }
        }
        if std::env::var("VEYHOST_DEV_RECORD").as_deref() == Ok("1")
            && let Some(id) = self.active_session
            && !self.is_recording(id)
        {
            self.start_recording(id);
        }
        if let Ok(query) = std::env::var("VEYHOST_DEV_SEARCH")
            && !query.is_empty()
        {
            self.term_search_query = query;
            self.open_search(window, cx);
        }
        if let Ok(path) = std::env::var("VEYHOST_DEV_REPLAY")
            && let Ok(text) = std::fs::read_to_string(&path)
            && let Ok(cast) = Cast::parse(&text)
        {
            let mut player = CastPlayer::new(cast);
            // Land near the end so the screenshot shows content.
            player.seek(player.duration() * 0.99);
            self.replay_name = PathBuf::from(&path)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "cast".into());
            self.replay = Some(player);
            self.tab = Tab::Terminal;
            self.main_view = crate::shell::MainView::Workspace;
        }
    }

    /// Release builds: the `VEYHOST_DEV_*` terminal hooks above are
    /// compiled out entirely (audit #46 item 3), so this is a no-op
    /// and none of the env names exist in the binary.
    #[cfg(not(debug_assertions))]
    pub fn dev_terminal_setup(&mut self, _window: &mut Window, _cx: &mut Context<Self>) {}
}

// Keep the geometry/snapshot cache types named in one place for the
// shell fields.
pub(crate) type GeometryCache = RefCell<HashMap<u64, Rc<RefCell<Option<TermGeometry>>>>>;
pub(crate) type SnapshotCache =
    RefCell<HashMap<u64, Rc<RefCell<crate::terminal_view::PaneSnapshot>>>>;
pub(crate) type BroadcastSet = HashSet<u64>;
pub(crate) type Recordings = HashMap<u64, ActiveRecording>;

// ---------- rendering ----------

impl Shell {
    /// The whole Terminal view content: toolbar, broadcast banner,
    /// search bar, then the split layout (or the replay viewer).
    /// `focus` tightens padding like the old single-pane surface.
    pub(crate) fn terminal_workspace_view(&self, cx: &mut Context<Self>, focus: bool) -> Div {
        let pad = if focus { 8. } else { 20. };
        let mut wrap = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.))
            .min_w(px(0.))
            .px(px(pad))
            .pb(px(pad))
            .gap_2()
            .child(self.terminal_toolbar(cx));
        if self.broadcast_on {
            wrap = wrap.child(self.broadcast_banner(cx));
        }
        if self.term_search_open && self.replay.is_none() {
            wrap = wrap.child(self.terminal_search_bar(cx));
        }
        if self.replay.is_some() {
            return wrap.child(self.replay_view(cx));
        }
        // Failure/disconnect banner for the focused pane (the old
        // single-pane banner, now above the layout).
        if let Some(session) = self.active_session() {
            let banner = match &session.state {
                // A visible failed pane shows the error screen
                // (issue #119) with the log and actions; the
                // banner only covers a failed session hidden
                // behind another pane.
                SessionState::Failed(message) if !self.layout_leaves().contains(&session.id) => {
                    Some((message.clone(), danger()))
                }
                SessionState::Disconnected(Some(reason)) => Some((reason.clone(), warning())),
                _ => None,
            };
            if let Some((message, color)) = banner {
                wrap = wrap.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .px_4()
                        .py_2()
                        .rounded(px(radius::CONTROL))
                        .bg(tint(color, 0.12))
                        .border_1()
                        .border_color(tint(color, 0.4))
                        .text_size(px(scaled(type_scale::BODY)))
                        .text_color(rgb(text()))
                        .child(icon(IconName::TriangleAlert, 15., color))
                        .child(message),
                );
            }
        }
        let mut counter = 0usize;
        let layout = self
            .term_layout
            .as_ref()
            .map(|node| self.render_pane_node(cx, node, &[], &mut counter));
        wrap.child(
            div()
                .id("terminal-layout")
                .flex()
                .flex_col()
                .flex_1()
                .min_h(px(0.))
                .min_w(px(0.))
                .on_mouse_move(cx.listener(|this, event: &gpui::MouseMoveEvent, _, cx| {
                    this.divider_drag_move(event, cx);
                }))
                .on_mouse_up(
                    gpui::MouseButton::Left,
                    cx.listener(|this, _, _, cx| {
                        if this.divider_drag.take().is_some() {
                            cx.notify();
                        }
                    }),
                )
                .when_some(layout, |el, layout| el.child(layout)),
        )
    }

    fn render_pane_node(
        &self,
        cx: &mut Context<Self>,
        node: &PaneNode,
        path: &[bool],
        counter: &mut usize,
    ) -> Div {
        match node {
            PaneNode::Leaf(id) => {
                let pane_index = *counter;
                *counter += 1;
                let Some(session) = self.term_sessions.iter().find(|s| s.id == *id) else {
                    return div().flex_1();
                };
                let focused = self.active_session == Some(*id);
                let multi = self.layout_leaves().len() > 1;
                let mut pane = div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h(px(0.))
                    .min_w(px(0.))
                    .gap_1();
                if multi || self.is_recording(*id) || self.broadcast_on {
                    pane = pane.child(self.pane_header(cx, session, focused));
                }
                if session.is_shell()
                    && matches!(
                        session.state,
                        SessionState::Connecting | SessionState::Failed(_)
                    )
                {
                    pane.child(self.connecting_screen(cx, session, pane_index))
                } else {
                    pane.child(self.terminal_pane(cx, session, pane_index, focused, !multi))
                }
            }
            PaneNode::Split {
                dir,
                ratio,
                first,
                second,
            } => {
                let mut first_path = path.to_vec();
                first_path.push(false);
                let mut second_path = path.to_vec();
                second_path.push(true);
                let first_el = self.render_pane_node(cx, first, &first_path, counter);
                let second_el = self.render_pane_node(cx, second, &second_path, counter);
                let divider = self.split_divider(cx, path.to_vec(), *dir);
                let row = *dir == SplitDir::Right;
                div()
                    .flex()
                    .when(row, |el| el.flex_row())
                    .when(!row, |el| el.flex_col())
                    .flex_1()
                    .min_h(px(0.))
                    .min_w(px(0.))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_grow(*ratio * 100.0)
                            .flex_basis(px(0.))
                            .min_h(px(0.))
                            .min_w(px(0.))
                            .child(first_el),
                    )
                    .child(divider)
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_grow((1.0 - *ratio) * 100.0)
                            .flex_basis(px(0.))
                            .min_h(px(0.))
                            .min_w(px(0.))
                            .child(second_el),
                    )
            }
        }
    }

    fn split_divider(
        &self,
        cx: &mut Context<Self>,
        path: Vec<bool>,
        dir: SplitDir,
    ) -> gpui::Stateful<Div> {
        let row = dir == SplitDir::Right;
        let drag_path = path.clone();
        div()
            .id(SharedString::from(format!(
                "split-divider-{}",
                path.iter()
                    .map(|turn| if *turn { '1' } else { '0' })
                    .collect::<String>()
            )))
            .role(Role::Slider)
            .aria_label(if row {
                "Resize split (drag, or Ctrl+Alt+Left/Right)"
            } else {
                "Resize split (drag, or Ctrl+Alt+Up/Down)"
            })
            .flex_shrink_0()
            .when(row, |el| {
                el.w(px(6.)).cursor(gpui::CursorStyle::ResizeColumn)
            })
            .when(!row, |el| el.h(px(6.)).cursor(gpui::CursorStyle::ResizeRow))
            .rounded(px(3.))
            .hover(|el| el.bg(tint(accent(), 0.35)))
            .on_mouse_down(
                gpui::MouseButton::Left,
                cx.listener(move |this, event: &gpui::MouseDownEvent, _, cx| {
                    if event.click_count >= 2 {
                        // Double-click resets to an even split.
                        if let Some(layout) = &mut this.term_layout {
                            layout.set_ratio_at(&drag_path, 0.5);
                        }
                        cx.notify();
                        return;
                    }
                    this.divider_drag_start(drag_path.clone(), dir, event);
                    cx.notify();
                }),
            )
    }

    fn divider_drag_start(&mut self, path: Vec<bool>, dir: SplitDir, event: &gpui::MouseDownEvent) {
        let Some(layout) = &self.term_layout else {
            return;
        };
        let Some(ratio) = layout.ratio_at(&path) else {
            return;
        };
        // Extent along the axis from the painted pane rects of this
        // split's subtree (bounding box), falling back to the
        // viewport before first paint.
        let leaves = layout
            .node_at(&path)
            .map(|node| node.leaves())
            .unwrap_or_default();
        let mut extent = 0.0f32;
        let mut min = f32::MAX;
        let mut max = f32::MIN;
        for id in leaves {
            if let Some(geometry) = self.pane_geometry(id) {
                let (start, size) = match dir {
                    SplitDir::Right => (geometry.origin_x, geometry.width),
                    SplitDir::Down => (geometry.origin_y, geometry.height),
                };
                min = min.min(start);
                max = max.max(start + size);
            }
        }
        if max > min {
            extent = max - min + 6.0;
        }
        if extent <= 0.0 {
            extent = match dir {
                SplitDir::Right => self.viewport_w,
                SplitDir::Down => self.viewport_h,
            };
        }
        self.divider_drag = Some(DividerDrag {
            path,
            dir,
            start_pos: match dir {
                SplitDir::Right => event.position.x.as_f32(),
                SplitDir::Down => event.position.y.as_f32(),
            },
            start_ratio: ratio,
            extent,
        });
    }

    fn divider_drag_move(&mut self, event: &gpui::MouseMoveEvent, cx: &mut Context<Self>) {
        if event.pressed_button != Some(gpui::MouseButton::Left) {
            return;
        }
        let Some(drag) = &self.divider_drag else {
            return;
        };
        let pos = match drag.dir {
            SplitDir::Right => event.position.x.as_f32(),
            SplitDir::Down => event.position.y.as_f32(),
        };
        let ratio = drag.start_ratio + (pos - drag.start_pos) / drag.extent.max(1.0);
        let path = drag.path.clone();
        if let Some(layout) = &mut self.term_layout {
            layout.set_ratio_at(&path, ratio);
        }
        cx.notify();
    }

    /// Termius-like connecting screen (issue #119), shown in the
    /// pane while a shell attempt is live and kept as the error
    /// state when it fails: host identity, an animated progress
    /// line, "Show logs" for the real connection log, and — on
    /// failure — the log plus Close / Edit host / Start over.
    /// Lightweight: one centered column, no extra state beyond
    /// the session's capped log lines.
    fn connecting_screen(
        &self,
        cx: &mut Context<Self>,
        session: &crate::session::TermSession,
        pane_index: usize,
    ) -> Stateful<Div> {
        let id = session.id;
        let host_id = session.host_id;
        let (failed, message) = match &session.state {
            SessionState::Failed(message) => (true, Some(message.clone())),
            _ => (false, None),
        };
        let show_logs = failed || session.show_connect_logs;
        let accent_color = if failed { danger() } else { accent() };

        let mut column = div()
            .flex()
            .flex_col()
            .items_center()
            .gap_3()
            .w_full()
            .max_w(px(560.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .size(px(56.))
                    .rounded(px(14.))
                    .bg(tint(accent_color, 0.14))
                    .border_1()
                    .border_color(tint(accent_color, 0.35))
                    .child(icon(
                        if failed {
                            IconName::TriangleAlert
                        } else {
                            IconName::Server
                        },
                        28.,
                        accent_color,
                    )),
            )
            .child(
                div()
                    .w_full()
                    .text_center()
                    .truncate()
                    .text_size(px(scaled(type_scale::TITLE)))
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .text_color(rgb(text()))
                    .child(session.host_name.clone()),
            )
            .child(
                div()
                    .w_full()
                    .text_center()
                    .truncate()
                    .font_family(MONO_FONT)
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child(session.address_label.clone()),
            )
            // Elapsed text + progress sweep live in their own
            // entity so the animation never re-renders the shell.
            .child(self.connect_progress[pane_index].clone());
        if let Some(message) = message {
            column = column.child(
                div()
                    .w_full()
                    .px_4()
                    .py_3()
                    .rounded(px(radius::CONTROL))
                    .bg(tint(danger(), 0.10))
                    .border_1()
                    .border_color(tint(danger(), 0.35))
                    .text_size(px(scaled(type_scale::BODY)))
                    .text_color(rgb(text()))
                    .text_center()
                    .child(message),
            );
        }
        // Actions. Connecting: Show/Hide logs + Close (cancel).
        // Failed: Start over (primary), Edit host, Close; the log
        // is always visible there, so no toggle.
        let mut actions = div()
            .flex()
            .flex_wrap()
            .items_center()
            .justify_center()
            .gap_2();
        if failed {
            actions = actions
                .child(
                    action_button(
                        ("connect-start-over", id as usize),
                        IconName::RotateCw,
                        "Start over",
                        ButtonVariant::Primary,
                    )
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.reconnect_session(id, window, cx);
                        cx.notify();
                    })),
                )
                .child(
                    action_button(
                        ("connect-edit-host", id as usize),
                        IconName::Pencil,
                        "Edit host",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.open_edit_host(host_id);
                        cx.notify();
                    })),
                );
        } else {
            actions = actions.child(
                action_button(
                    ("connect-toggle-logs", id as usize),
                    IconName::ScrollText,
                    if session.show_connect_logs {
                        "Hide logs"
                    } else {
                        "Show logs"
                    },
                    ButtonVariant::Secondary,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    if let Some(session) = this.term_sessions.iter_mut().find(|t| t.id == id) {
                        session.show_connect_logs = !session.show_connect_logs;
                    }
                    cx.notify();
                })),
            );
        }
        actions = actions.child(
            action_button(
                ("connect-close", id as usize),
                IconName::X,
                "Close",
                ButtonVariant::Secondary,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.close_session(id);
                cx.notify();
            })),
        );
        column = column.child(actions);
        if show_logs {
            let mut log_lines = div()
                .flex()
                .flex_col()
                .gap_1()
                .px_4()
                .py_3()
                .font_family(MONO_FONT)
                .text_size(px(11.5))
                .text_color(rgb(text_secondary()));
            if session.connect_log.is_empty() {
                log_lines = log_lines.child(div().child("No connection log yet."));
            }
            for line in &session.connect_log {
                log_lines = log_lines.child(div().child(line.clone()));
            }
            column = column.child(scroll_area(
                &self.scroll_state(&format!("connect-log-{id}")),
                div()
                    .w_full()
                    .max_h(px(220.))
                    .rounded(px(radius::CONTROL))
                    .bg(rgb(inset()))
                    .border_1()
                    .border_color(stroke())
                    .overflow_hidden(),
                log_lines,
            ));
        }
        // Track the pane's focus handle here too: connect calls
        // window.focus() on it immediately, and focusing a handle
        // no rendered element tracks is the GPUI a11y panic class
        // from issue #33 (set_focus on a missing node). The
        // connecting pane previously rendered without it.
        div()
            .id(("connecting-pane", id as usize))
            .track_focus(&self.connect_pane_focus[pane_index])
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.))
            .min_w(px(0.))
            .items_center()
            .justify_center()
            .px_5()
            .py_5()
            .rounded(px(radius::PANEL))
            .overflow_hidden()
            .bg(surface_bg())
            .border_1()
            .border_color(stroke())
            .child(column)
    }

    /// Slim per-pane header (split panes, broadcast, recording):
    /// who this pane is, its state, and the badges that must never
    /// be color-only. Clicking focuses the pane.
    fn pane_header(
        &self,
        cx: &mut Context<Self>,
        session: &crate::session::TermSession,
        focused: bool,
    ) -> gpui::Stateful<Div> {
        let id = session.id;
        let dot_color = match session.state {
            SessionState::Connected => success(),
            SessionState::Connecting => warning(),
            SessionState::Failed(_) => danger(),
            SessionState::Disconnected(_) => text_faint(),
        };
        let mut header = div()
            .id(("pane-header", id as usize))
            .flex()
            .items_center()
            .gap_2()
            .px_3()
            .py(px(4.))
            .rounded(px(radius::CONTROL))
            .cursor_pointer()
            .text_size(px(11.5))
            .text_color(rgb(if focused { text() } else { text_muted() }))
            .when(focused, |el| el.bg(rgb(raised())))
            .hover(|el| el.bg(rgb(surface())))
            .on_click(cx.listener(move |this, _, window, cx| {
                this.show_session(id);
                this.focus_terminal_pane(window, cx);
                cx.notify();
            }))
            .child(dot(dot_color, 7.))
            .child(
                div()
                    .font_weight(if focused {
                        gpui::FontWeight::SEMIBOLD
                    } else {
                        gpui::FontWeight::NORMAL
                    })
                    .child(session.host_name.clone()),
            )
            .child(
                div()
                    .text_color(rgb(text_faint()))
                    .child(session.address_label.clone()),
            );
        if self.broadcast_on && self.broadcast_targets.contains(&id) {
            header = header.child(chip("Broadcast", danger()));
        }
        if let Some(recording) = self.recordings.get(&id) {
            header = header.child(chip(
                format!(
                    "● REC {}",
                    fmt_clock(recording.started.elapsed().as_secs_f64())
                ),
                danger(),
            ));
        }
        header
            .child(div().flex_1())
            .child(div().text_color(rgb(text_faint())).child(format!(
                "{}×{}",
                session.term.cols(),
                session.term.rows()
            )))
            .child(
                div()
                    .id(("pane-close", id as usize))
                    .role(Role::Button)
                    .aria_label(SharedString::from(format!(
                        "Close pane {}",
                        session.host_name
                    )))
                    .flex()
                    .items_center()
                    .justify_center()
                    .size(px(18.))
                    .rounded(px(5.))
                    .hover(|el| el.bg(pressed()))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.close_session(id);
                        cx.notify();
                    }))
                    .child(icon(IconName::X, 12., text_faint())),
            )
    }

    fn broadcast_banner(&self, cx: &mut Context<Self>) -> Div {
        div()
            .flex()
            .items_center()
            .gap_2()
            .px_4()
            .py_2()
            .rounded(px(radius::CONTROL))
            .bg(tint(danger(), 0.14))
            .border_1()
            .border_color(tint(danger(), 0.5))
            .text_size(px(scaled(type_scale::BODY)))
            .text_color(rgb(text()))
            .child(icon(IconName::Radio, 16., danger()))
            .child(format!(
                "Broadcasting input to {} sessions — keystrokes and paste go to every marked session (toggle marks on the tabs)",
                self.broadcast_targets.len()
            ))
            .child(div().flex_1())
            .child(
                tool_button("broadcast-off", IconName::X, "Turn off (Ctrl+Shift+B)").on_click(
                    cx.listener(|this, _, _, cx| {
                        this.toggle_broadcast(cx);
                    }),
                ),
            )
    }

    fn terminal_toolbar(&self, cx: &mut Context<Self>) -> Div {
        let active = self.active_session();
        let recording = active.is_some_and(|s| self.is_recording(s.id));
        let mut bar = div()
            .flex()
            .items_center()
            .gap_1()
            .flex_wrap()
            .child(
                icon_button(
                    "term-split-right",
                    IconName::Columns2,
                    "Split right (Ctrl+Shift+Right)",
                    28.,
                )
                .on_click(cx.listener(|this, _, window, cx| {
                    this.split_focused(SplitDir::Right, window, cx);
                })),
            )
            .child(
                icon_button(
                    "term-split-down",
                    IconName::Rows2,
                    "Split down (Ctrl+Shift+Down)",
                    28.,
                )
                .on_click(cx.listener(|this, _, window, cx| {
                    this.split_focused(SplitDir::Down, window, cx);
                })),
            )
            .child(
                icon_button(
                    "term-local",
                    IconName::SquareTerminal,
                    "Local terminal (Ctrl+Shift+T)",
                    28.,
                )
                .on_click(cx.listener(|this, _, window, cx| {
                    this.open_local_terminal(window, cx);
                })),
            )
            .child(div().w(px(1.)).h(px(18.)).bg(stroke_strong()))
            .child(
                div()
                    .id("term-broadcast-toggle")
                    .role(Role::Button)
                    .aria_label("Broadcast input to multiple sessions (Ctrl+Shift+B)")
                    .tooltip(tooltip_view(SharedString::from(
                        "Broadcast input to multiple sessions (Ctrl+Shift+B)",
                    )))
                    .flex()
                    .items_center()
                    .gap_2()
                    .px(px(8.))
                    .py(px(5.))
                    .rounded(px(radius::CONTROL))
                    .cursor_pointer()
                    .text_size(px(12.))
                    .when(self.broadcast_on, |el| {
                        el.bg(tint(danger(), 0.16))
                            .border_1()
                            .border_color(tint(danger(), 0.5))
                            .text_color(rgb(danger()))
                    })
                    .when(!self.broadcast_on, |el| {
                        el.text_color(rgb(text_secondary()))
                            .hover(|el| el.bg(rgb(surface())))
                    })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.toggle_broadcast(cx);
                    }))
                    .child(icon(
                        IconName::Radio,
                        15.,
                        if self.broadcast_on {
                            danger()
                        } else {
                            text_secondary()
                        },
                    ))
                    .child(if self.broadcast_on {
                        format!("Broadcast · {}", self.broadcast_targets.len())
                    } else {
                        "Broadcast".to_string()
                    }),
            )
            .child(
                icon_button(
                    "term-search-open",
                    IconName::Search,
                    "Search scrollback (Ctrl+Shift+S)",
                    28.,
                )
                .on_click(cx.listener(|this, _, window, cx| {
                    this.open_search(window, cx);
                })),
            )
            .child(div().w(px(1.)).h(px(18.)).bg(stroke_strong()));
        // Recording controls for the focused pane.
        if recording {
            let elapsed = active
                .and_then(|s| self.recordings.get(&s.id))
                .map(|r| fmt_clock(r.started.elapsed().as_secs_f64()))
                .unwrap_or_default();
            bar = bar.child(
                div()
                    .id("term-record-stop")
                    .role(Role::Button)
                    .aria_label("Stop recording and export .cast (Ctrl+Shift+R)")
                    .tooltip(tooltip_view(SharedString::from(
                        "Stop recording and export .cast (Ctrl+Shift+R)",
                    )))
                    .flex()
                    .items_center()
                    .gap_2()
                    .px(px(8.))
                    .py(px(5.))
                    .rounded(px(radius::CONTROL))
                    .cursor_pointer()
                    .text_size(px(12.))
                    .bg(tint(danger(), 0.16))
                    .border_1()
                    .border_color(tint(danger(), 0.5))
                    .text_color(rgb(danger()))
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.toggle_recording(window, cx);
                    }))
                    .child(dot(danger(), 8.))
                    .child(format!("REC {elapsed} · Stop")),
            );
        } else {
            bar = bar.child(
                icon_button(
                    "term-record-start",
                    IconName::Circle,
                    "Record session output as asciinema cast (Ctrl+Shift+R)",
                    28.,
                )
                .on_click(cx.listener(|this, _, window, cx| {
                    this.toggle_recording(window, cx);
                })),
            );
        }
        if self.last_cast.is_some() && !recording {
            bar = bar
                .child(
                    icon_button(
                        "term-cast-export",
                        IconName::Download,
                        "Export last recording as .cast",
                        28.,
                    )
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.export_last_cast(window, cx);
                    })),
                )
                .child(
                    icon_button(
                        "term-cast-replay-last",
                        IconName::Play,
                        "Replay last recording",
                        28.,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.replay_last_cast(cx);
                    })),
                );
        }
        bar.child(
            icon_button(
                "term-cast-open",
                IconName::FolderOpen,
                "Open a .cast file to replay",
                28.,
            )
            .on_click(cx.listener(|this, _, window, cx| {
                this.open_cast_file(window, cx);
            })),
        )
        .child(div().flex_1())
        .when(self.layout_leaves().len() > 1, |el| {
            el.child(
                div()
                    .text_size(px(11.))
                    .text_color(rgb(text_faint()))
                    .child("Alt+←→↑↓ focus pane · Ctrl+Alt+←→↑↓ resize · drag divider"),
            )
        })
    }

    fn terminal_search_bar(&self, cx: &mut Context<Self>) -> Div {
        let state = self
            .active_session()
            .and_then(|session| session.term.search_state());
        let count_label = if self.term_search_query.is_empty() {
            "Type to search scrollback".to_string()
        } else {
            match state {
                Some((current, total)) => format!("{current} / {total}"),
                None => "No matches".to_string(),
            }
        };
        div()
            .flex()
            .items_center()
            .gap_2()
            .px_3()
            .py(px(6.))
            .rounded(px(radius::CONTROL))
            .bg(rgb(inset()))
            .border_1()
            .border_color(stroke_strong())
            .child(icon(IconName::Search, 15., text_muted()))
            .child(focus_ring(
                div()
                    .id("term-search-input")
                    .role(Role::TextInput)
                    .aria_label("Search scrollback")
                    .flex()
                    .items_center()
                    .flex_1()
                    .min_w(px(0.))
                    .text_size(px(13.))
                    .cursor_text()
                    .child(input_text(
                        &self.term_search_query,
                        "Search scrollback…",
                        self.input_caret(
                            "term-search",
                            &self.term_search_query,
                            self.term_search_cursor,
                        ),
                    )),
                &self.term_search_focus,
            ))
            .child(
                div()
                    .text_size(px(12.))
                    .text_color(rgb(if state.is_some() {
                        text_secondary()
                    } else {
                        text_faint()
                    }))
                    .child(count_label),
            )
            .child(
                icon_button(
                    "term-search-prev",
                    IconName::ChevronUp,
                    "Previous match (Shift+Enter)",
                    26.,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.search_step(false, cx);
                })),
            )
            .child(
                icon_button(
                    "term-search-next",
                    IconName::ChevronDown,
                    "Next match (Enter)",
                    26.,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.search_step(true, cx);
                })),
            )
            .child(
                icon_button("term-search-close", IconName::X, "Close search (Esc)", 26.).on_click(
                    cx.listener(|this, _, window, cx| {
                        this.close_search(window, cx);
                    }),
                ),
            )
    }

    fn replay_view(&self, cx: &mut Context<Self>) -> Div {
        let Some(player) = &self.replay else {
            return div();
        };
        let (position, duration, playing, speed) = (
            player.position(),
            player.duration(),
            player.is_playing(),
            player.speed(),
        );
        let fraction = if duration > 0.0 {
            (position / duration) as f32
        } else {
            0.0
        };
        let bar_bounds = self.replay_bar_bounds.clone();
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.))
            .gap_2()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_3()
                    .py(px(6.))
                    .rounded(px(radius::CONTROL))
                    .bg(tint(accent(), 0.10))
                    .border_1()
                    .border_color(tint(accent(), 0.4))
                    .child(icon(IconName::Play, 15., accent()))
                    .child(
                        div()
                            .text_size(px(12.5))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .child(format!("Replay · {}", self.replay_name)),
                    )
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(rgb(text_muted()))
                            .child(format!(
                                "{} / {} · {}×{}",
                                fmt_clock(position),
                                fmt_clock(duration),
                                player.cast().header.width,
                                player.cast().header.height
                            )),
                    )
                    .child(div().flex_1())
                    .child(
                        icon_button("replay-restart", IconName::Rewind, "Restart", 26.).on_click(
                            cx.listener(|this, _, _, cx| {
                                if let Some(player) = &mut this.replay {
                                    player.restart();
                                }
                                cx.notify();
                            }),
                        ),
                    )
                    .child(
                        icon_button("replay-back", IconName::ChevronUp, "Back 10 seconds", 26.)
                            .on_click(cx.listener(|this, _, _, cx| {
                                if let Some(player) = &mut this.replay {
                                    let at = player.position();
                                    player.seek(at - 10.0);
                                }
                                cx.notify();
                            })),
                    )
                    .child(
                        icon_button(
                            "replay-play-pause",
                            if playing {
                                IconName::Pause
                            } else {
                                IconName::Play
                            },
                            if playing { "Pause" } else { "Play" },
                            28.,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(player) = &mut this.replay {
                                player.toggle();
                            }
                            this.replay_last_tick = None;
                            cx.notify();
                        })),
                    )
                    .child(
                        icon_button(
                            "replay-forward",
                            IconName::ChevronDown,
                            "Forward 10 seconds",
                            26.,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(player) = &mut this.replay {
                                let at = player.position();
                                player.seek(at + 10.0);
                            }
                            cx.notify();
                        })),
                    )
                    .child(
                        tool_button(
                            "replay-speed",
                            IconName::Gauge,
                            &format!("{}×", trim_speed(speed)),
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(player) = &mut this.replay {
                                player.cycle_speed();
                            }
                            cx.notify();
                        })),
                    )
                    .child(
                        icon_button("replay-close", IconName::X, "Close replay", 26.).on_click(
                            cx.listener(|this, _, window, cx| {
                                this.close_replay(window, cx);
                            }),
                        ),
                    ),
            )
            .child(self.replay_canvas())
            .child(
                // Seek bar: canvas records its bounds so a click
                // maps to a fraction of the duration.
                div()
                    .id("replay-seek")
                    .role(Role::Slider)
                    .aria_label("Seek in replay")
                    .relative()
                    .h(px(14.))
                    .cursor_pointer()
                    .on_mouse_down(
                        gpui::MouseButton::Left,
                        cx.listener(move |this, event: &gpui::MouseDownEvent, _, cx| {
                            if let Some((x, width)) = *bar_bounds.borrow()
                                && width > 0.0
                                && let Some(player) = &mut this.replay
                            {
                                let fraction =
                                    ((event.position.x.as_f32() - x) / width).clamp(0.0, 1.0);
                                player.seek(fraction as f64 * player.duration());
                            }
                            cx.notify();
                        }),
                    )
                    .child(
                        canvas(|_, _, _| (), {
                            let bar_bounds = self.replay_bar_bounds.clone();
                            move |bounds, _, window, _| {
                                *bar_bounds.borrow_mut() =
                                    Some((bounds.origin.x.as_f32(), bounds.size.width.as_f32()));
                                let track = gpui::Bounds::new(
                                    gpui::point(bounds.origin.x, px(bounds.origin.y.as_f32() + 5.)),
                                    gpui::size(bounds.size.width, px(4.)),
                                );
                                window.paint_quad(gpui::fill(track, stroke_strong()));
                                let filled = gpui::Bounds::new(
                                    track.origin,
                                    gpui::size(px(bounds.size.width.as_f32() * fraction), px(4.)),
                                );
                                window.paint_quad(gpui::fill(filled, rgb(accent())));
                            }
                        })
                        .size_full(),
                    ),
            )
    }
}

fn trim_speed(speed: f64) -> String {
    if speed == speed.trunc() {
        format!("{}", speed as u64)
    } else {
        format!("{speed}")
    }
}

/// Connecting-screen progress segment (issue #119): `(left,
/// width)` as track fractions. Connecting sweeps a 35% segment
/// back and forth on a 1.4 s cycle; reduced motion parks it at
/// the start; failure fills the track.
pub(crate) fn connect_progress_segment(
    elapsed_secs: f32,
    reduced_motion: bool,
    failed: bool,
) -> (f32, f32) {
    const WIDTH: f32 = 0.35;
    if failed {
        return (0.0, 1.0);
    }
    if reduced_motion {
        return (0.0, WIDTH);
    }
    let phase = (elapsed_secs.max(0.0) % 1.4) / 1.4;
    let triangle = if phase < 0.5 {
        phase * 2.0
    } else {
        2.0 - phase * 2.0
    };
    (triangle * (1.0 - WIDTH), WIDTH)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree() -> PaneNode {
        // ((1 | 2) / 3)
        PaneNode::Split {
            dir: SplitDir::Down,
            ratio: 0.6,
            first: Box::new(PaneNode::Split {
                dir: SplitDir::Right,
                ratio: 0.5,
                first: Box::new(PaneNode::Leaf(1)),
                second: Box::new(PaneNode::Leaf(2)),
            }),
            second: Box::new(PaneNode::Leaf(3)),
        }
    }

    #[test]
    fn split_replace_remove_collapse() {
        let mut layout = PaneNode::Leaf(1);
        assert!(layout.split_leaf(1, SplitDir::Right, 2));
        assert_eq!(layout.leaves(), vec![1, 2]);
        assert!(layout.split_leaf(2, SplitDir::Down, 3));
        assert_eq!(layout.leaves(), vec![1, 2, 3]);
        assert!(!layout.split_leaf(99, SplitDir::Right, 4));
        assert!(layout.replace(3, 7));
        assert!(layout.contains(7) && !layout.contains(3));
        let layout = layout.remove(1).expect("tree remains");
        assert_eq!(layout.leaves(), vec![2, 7]);
        let layout = layout.remove(2).expect("one leaf remains");
        assert_eq!(layout, PaneNode::Leaf(7));
        assert_eq!(layout.remove(7), None);
    }

    #[test]
    fn paths_and_ratios() {
        let mut layout = tree();
        assert_eq!(layout.path_to(2), Some(vec![false, true]));
        assert_eq!(layout.path_to(3), Some(vec![true]));
        assert_eq!(layout.path_to(9), None);
        assert_eq!(layout.ratio_at(&[]), Some(0.6));
        assert!(layout.set_ratio_at(&[false], 0.95));
        assert_eq!(layout.ratio_at(&[false]), Some(MAX_RATIO));
        assert!(!layout.set_ratio_at(&[true], 0.5), "leaf has no ratio");
    }

    #[test]
    fn directional_focus_picks_aligned_neighbor() {
        // 1 | 2 over 3 (full width below).
        let rects = vec![
            (1, 0.0, 0.0, 400.0, 300.0),
            (2, 400.0, 0.0, 400.0, 300.0),
            (3, 0.0, 300.0, 800.0, 300.0),
        ];
        assert_eq!(pane_in_direction(&rects, 1, (1, 0)), Some(2));
        assert_eq!(pane_in_direction(&rects, 2, (-1, 0)), Some(1));
        assert_eq!(pane_in_direction(&rects, 1, (0, 1)), Some(3));
        assert_eq!(pane_in_direction(&rects, 3, (0, -1)), Some(1));
        assert_eq!(pane_in_direction(&rects, 1, (-1, 0)), None);
        assert_eq!(pane_in_direction(&rects, 9, (1, 0)), None);
    }

    #[test]
    fn clock_format() {
        assert_eq!(fmt_clock(0.0), "0:00");
        assert_eq!(fmt_clock(65.9), "1:05");
        assert_eq!(fmt_clock(3600.0), "60:00");
    }

    #[test]
    fn connect_progress_segment_sweeps_parks_and_fills() {
        // Start of cycle: segment at the left edge.
        assert_eq!(connect_progress_segment(0.0, false, false), (0.0, 0.35));
        // Half cycle: segment at the right edge, never past it.
        let (left, width) = connect_progress_segment(0.7, false, false);
        assert!((left + width - 1.0).abs() < 0.001, "{left}+{width}");
        // Full cycle wraps back to the start.
        assert_eq!(connect_progress_segment(1.4, false, false), (0.0, 0.35));
        // Reduced motion parks; failure fills the track.
        assert_eq!(connect_progress_segment(9.9, true, false), (0.0, 0.35));
        assert_eq!(connect_progress_segment(9.9, false, true), (0.0, 1.0));
    }
}
