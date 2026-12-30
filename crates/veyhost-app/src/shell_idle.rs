//! Idle/startup discipline for the shell: how long the ticker may
//! sleep before its next check, and allocation-free pane-tree
//! walks for the ticker/render hot paths.
//!
//! The ticker used to wake at a fixed rate per surface — 10 Hz
//! whenever any session was live, 4 Hz on Docker/Files, 1 Hz
//! while the window was inactive — even when nothing it checks
//! could have changed. Session output, monitor samples and every
//! other stream arrive on the session-event channel, not via the
//! ticker; the ticker only drains result channels, fires due
//! reconnects, polls visible counters and refreshes age text.
//! So the delay is now the minimum over the deadlines that
//! actually exist, capped at the old fully-idle 5 s (auto-lock,
//! the 60 s sync cadence and the 30 s scheduled-run check all
//! stay well inside their tolerances).

use crate::terminal_workspace::PaneNode;

/// Fully-idle ticker period: the cap every deadline is clamped
/// to, and the delay when no deadline exists at all.
pub(crate) const IDLE_TICK_MS: u64 = 5_000;

/// Everything the ticker delay depends on, gathered by the shell
/// each loop. Plain data so the policy is unit-testable without
/// constructing a `Shell`.
#[derive(Default)]
pub(crate) struct TickerWork {
    pub window_active: bool,
    /// Queued terminal output waiting for the drain budget:
    /// drain at frame rate even while inactive so the pending
    /// cap never drops bytes.
    pub pending_output: bool,
    /// Milliseconds until the earliest queued auto-reconnect.
    pub reconnect_due_in_ms: Option<u64>,
    /// Milliseconds until the debounced window-geometry save.
    pub window_save_due_in_ms: Option<u64>,
    /// Cast replay is playing (visible surface only).
    pub replay_playing: bool,
    /// A painted pane's geometry disagrees with its PTY grid.
    pub geometry_pending: bool,
    /// Monitor chart interpolation is flowing.
    pub monitor_flow: bool,
    /// Connecting-screen progress line is animating.
    pub connecting_animating: bool,
    /// A result channel the ticker drains has work in flight
    /// (sync / AI / update / ops-center AI).
    pub drain_busy: bool,
    /// Terminal search is open over a live session: the 150 ms
    /// search-refresh debounce flushes from the ticker.
    pub search_refresh_pending: bool,
    /// Docker/Files tab is showing an unlocked vault: the
    /// ensure/poll backstop (docker poll itself is 5 s).
    pub docker_files_tab: bool,
    /// Services/Logs/Network/Ops tab showing: ensure backstop.
    /// Without this the ticker slept the full idle 5 s on those
    /// tabs and a host switch waited that long before fetching.
    pub ops_tab: bool,
    /// Monitor tab age text counts seconds, or a collector
    /// cadence change is still settling.
    pub monitor_age_tick: bool,
    /// A recording's REC clock counts seconds.
    pub recording: bool,
    /// Tunnel traffic counters are on screen (tunnels page).
    pub tunnel_poll_visible: bool,
    /// Milliseconds until the launch update auto-check.
    pub update_autocheck_due_in_ms: Option<u64>,
    /// Milliseconds until a dev/screenshot auto-send (debug only).
    pub dev_send_due_in_ms: Option<u64>,
}

/// How long the ticker may sleep before its next check.
pub(crate) fn ticker_delay_ms(work: &TickerWork) -> u64 {
    let mut delay = IDLE_TICK_MS;
    let mut sooner = |candidate: u64| delay = delay.min(candidate);
    if work.pending_output {
        sooner(16);
    }
    if let Some(due) = work.reconnect_due_in_ms {
        sooner(due.clamp(16, IDLE_TICK_MS));
    }
    if let Some(due) = work.window_save_due_in_ms {
        sooner(due.clamp(50, IDLE_TICK_MS));
    }
    if !work.window_active {
        // Nothing visible can change while inactive: no chart
        // flow, age text, counters or result repaints. Output
        // drain, reconnects and the geometry save above are the
        // only deadlines that still matter; activation repaints
        // and the next tick (<= 5 s) reconciles the rest.
        return delay;
    }
    if work.replay_playing {
        sooner(50);
    }
    if work.geometry_pending || work.monitor_flow || work.connecting_animating {
        sooner(crate::theme::motion::CHART_FRAME_MS);
    }
    if work.drain_busy || work.search_refresh_pending {
        sooner(250);
    }
    if work.docker_files_tab
        || work.ops_tab
        || work.monitor_age_tick
        || work.recording
        || work.tunnel_poll_visible
    {
        sooner(1_000);
    }
    if let Some(due) = work.update_autocheck_due_in_ms {
        sooner(due.clamp(50, IDLE_TICK_MS));
    }
    if let Some(due) = work.dev_send_due_in_ms {
        sooner(due.clamp(16, IDLE_TICK_MS));
    }
    delay
}

/// Visit every leaf of a pane tree in order, without allocating.
/// `PaneNode::leaves` builds a `Vec` (one per split level); the
/// ticker and render paths only need to test/iterate leaves.
pub(crate) fn for_each_leaf(node: &PaneNode, visit: &mut impl FnMut(u64)) {
    match node {
        PaneNode::Leaf(id) => visit(*id),
        PaneNode::Split { first, second, .. } => {
            for_each_leaf(first, visit);
            for_each_leaf(second, visit);
        }
    }
}

/// Leaf ids copied onto the stack (for callers that then need
/// `&mut` shell state), capped at `N`.
pub(crate) fn collect_leaves<const N: usize>(node: &PaneNode) -> ([u64; N], usize) {
    let mut leaves = [0u64; N];
    let mut count = 0;
    for_each_leaf(node, &mut |id| {
        if count < N {
            leaves[count] = id;
            count += 1;
        }
    });
    (leaves, count)
}

/// First leaf of a pane tree (the layout always has one).
pub(crate) fn first_leaf(node: &PaneNode) -> u64 {
    match node {
        PaneNode::Leaf(id) => *id,
        PaneNode::Split { first, .. } => first_leaf(first),
    }
}

#[cfg(test)]
mod tests {
    use super::{TickerWork, first_leaf, for_each_leaf, ticker_delay_ms};
    use crate::terminal_workspace::{PaneNode, SplitDir};

    fn active() -> TickerWork {
        TickerWork {
            window_active: true,
            ..Default::default()
        }
    }

    #[test]
    fn fully_idle_sleeps_five_seconds() {
        assert_eq!(ticker_delay_ms(&active()), 5_000);
        // A live-but-quiet session is not work: output arrives on
        // the session-event channel. (Regression: this used to be
        // a fixed 100 ms whenever any session was live.)
        assert_eq!(ticker_delay_ms(&TickerWork::default()), 5_000);
    }

    #[test]
    fn inactive_window_only_honours_hard_deadlines() {
        let mut work = TickerWork {
            monitor_flow: true,
            monitor_age_tick: true,
            drain_busy: true,
            docker_files_tab: true,
            recording: true,
            tunnel_poll_visible: true,
            replay_playing: true,
            ..Default::default()
        };
        assert_eq!(ticker_delay_ms(&work), 5_000);
        work.pending_output = true;
        assert_eq!(ticker_delay_ms(&work), 16);
        work.pending_output = false;
        work.reconnect_due_in_ms = Some(800);
        assert_eq!(ticker_delay_ms(&work), 800);
        work.reconnect_due_in_ms = Some(0);
        assert_eq!(ticker_delay_ms(&work), 16);
    }

    #[test]
    fn animation_and_drain_rates() {
        let mut work = active();
        work.monitor_flow = true;
        assert_eq!(ticker_delay_ms(&work), 100);
        work.monitor_flow = false;
        work.replay_playing = true;
        assert_eq!(ticker_delay_ms(&work), 50);
        work.replay_playing = false;
        work.drain_busy = true;
        assert_eq!(ticker_delay_ms(&work), 250);
        work.drain_busy = false;
        work.docker_files_tab = true;
        assert_eq!(ticker_delay_ms(&work), 1_000);
        work.docker_files_tab = false;
        work.monitor_age_tick = true;
        assert_eq!(ticker_delay_ms(&work), 1_000);
        work.monitor_age_tick = false;
        // Services/Logs/Network/Ops ensure backstop: a host switch
        // there must not wait out the 5 s idle sleep.
        work.ops_tab = true;
        assert_eq!(ticker_delay_ms(&work), 1_000);
    }

    #[test]
    fn deadlines_clamp_to_idle_cap() {
        let mut work = active();
        work.update_autocheck_due_in_ms = Some(60_000);
        assert_eq!(ticker_delay_ms(&work), 5_000);
        work.update_autocheck_due_in_ms = Some(1_200);
        assert_eq!(ticker_delay_ms(&work), 1_200);
        work.window_save_due_in_ms = Some(10);
        assert_eq!(ticker_delay_ms(&work), 50);
    }

    #[test]
    fn leaf_walks_are_in_order() {
        let tree = PaneNode::Split {
            dir: SplitDir::Right,
            ratio: 0.5,
            first: Box::new(PaneNode::Leaf(1)),
            second: Box::new(PaneNode::Split {
                dir: SplitDir::Down,
                ratio: 0.5,
                first: Box::new(PaneNode::Leaf(2)),
                second: Box::new(PaneNode::Leaf(3)),
            }),
        };
        let mut seen = Vec::new();
        for_each_leaf(&tree, &mut |id| seen.push(id));
        assert_eq!(seen, [1, 2, 3]);
        assert_eq!(first_leaf(&tree), 1);
        assert_eq!(first_leaf(&PaneNode::Leaf(9)), 9);
    }
}
