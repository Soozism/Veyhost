//! Connecting-screen progress entity (issue #119), extracted
//! from terminal_workspace.rs (issue #79 file-size guard).

use std::time::{Duration, Instant};

use gpui::{Context, Render, Window, div, prelude::*, px, rgb};

use crate::theme::*;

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
    /// Self-animation task: the sweep repaints this entity every
    /// 100 ms while connecting, independent of the shell ticker.
    /// The ticker may legitimately sleep up to 5 s (fully idle
    /// before the user clicked Connect, or another tab showing),
    /// and a sweep driven only by it froze for that whole sleep —
    /// the stuck loading bar users reported. The task starts on
    /// the first sync that shows a live attempt and exits by
    /// itself once the attempt ends.
    animation: Option<gpui::Task<()>>,
}

impl ConnectProgress {
    pub(crate) fn new() -> Self {
        Self {
            started: None,
            failed: false,
            reduced_motion: false,
            animation: None,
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
        if changed {
            cx.notify();
        }
        if started.is_some() && !failed && !reduced_motion && self.animation.is_none() {
            self.animation = Some(cx.spawn(async move |this, cx| {
                loop {
                    cx.background_executor()
                        .timer(Duration::from_millis(100))
                        .await;
                    let alive = this.update(cx, |progress, cx| {
                        let animating = progress.started.is_some()
                            && !progress.failed
                            && !progress.reduced_motion;
                        if animating {
                            cx.notify();
                        } else {
                            progress.animation = None;
                        }
                        animating
                    });
                    if !matches!(alive, Ok(true)) {
                        break;
                    }
                }
            }));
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
    use super::connect_progress_segment;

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
