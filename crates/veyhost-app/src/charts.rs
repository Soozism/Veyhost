//! Live metric charts drawn directly in GPUI.
//!
//! Argus's signature is a chart that flows continuously and fades out
//! beneath the numeric reading. We reproduce that with a canvas element:
//! a soft area fill under a smooth line, repainted on every data tick.

use gpui::{
    Bounds, Context, PathBuilder, Pixels, Point, Render, Window, canvas, point, prelude::*, px, rgb,
};

use crate::theme;

/// One live chart as its own GPUI entity (issue #86).
///
/// Before this, chart interpolation repainted the whole shell at
/// 10 fps: every frame rebuilt the sidebar, process table and
/// detail cards just to move five chart lines. Now the ticker
/// updates only these entities between samples and GPUI repaints
/// only them; the shell itself re-renders on new samples (2 s),
/// the 1 s data-age tick, and real interactions.
pub struct FlowChart {
    /// Shared with the canvas closure so render clones an Rc,
    /// not the series; the buffer itself is refilled in place.
    series: std::rc::Rc<std::cell::RefCell<Vec<Option<f32>>>>,
    color: u32,
    height: f32,
}

impl FlowChart {
    pub fn new(height: f32) -> Self {
        Self {
            series: std::rc::Rc::new(std::cell::RefCell::new(Vec::new())),
            color: 0,
            height,
        }
    }

    /// Replace series/color; returns whether anything changed.
    /// Pure so the change detection is testable without GPUI.
    /// Takes a slice so the caller can reuse one scratch buffer
    /// for every chart instead of allocating per chart per frame.
    pub fn apply(&mut self, series: &[Option<f32>], color: u32) -> bool {
        let mut current = self.series.borrow_mut();
        if *current == series && self.color == color {
            return false;
        }
        current.clear();
        current.extend_from_slice(series);
        self.color = color;
        true
    }

    /// Apply and notify only on change (ticker path).
    pub fn set(&mut self, series: &[Option<f32>], color: u32, cx: &mut Context<Self>) {
        if self.apply(series, color) {
            cx.notify();
        }
    }
}

impl Render for FlowChart {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        // `series` values are in `0.0..=1.0`; `None` points are
        // gaps — history before monitoring started is empty
        // space, never a fabricated flat line.
        let series = self.series.clone();
        let color = self.color;
        canvas(
            |_, _, _| (),
            move |bounds, _, window, _| {
                paint_series(bounds, &series.borrow(), color, window);
            },
        )
        .w_full()
        .h(px(self.height))
    }
}

fn paint_series(
    bounds: Bounds<Pixels>,
    series: &[Option<f32>],
    color: u32,
    window: &mut gpui::Window,
) {
    // Runs are scanned in place: the previous points()/segments()
    // helpers allocated a Vec<Option<Point>> plus a Vec per run
    // on every paint of every chart.
    if series.len() < 2 {
        return;
    }
    let w = bounds.size.width.as_f32();
    let h = bounds.size.height.as_f32();
    let step = w / (series.len() - 1) as f32;
    let point_at = |i: usize, v: f32| {
        point(
            bounds.origin.x + px(i as f32 * step),
            // Leave headroom so peaks do not clip the card edge.
            bounds.origin.y + px(h - 2.0 - v.clamp(0.0, 1.0) * (h - 8.0)),
        )
    };
    let bottom = bounds.origin.y + bounds.size.height;
    let mut head: Option<Point<Pixels>> = None;

    let mut i = 0;
    while i < series.len() {
        if series[i].is_none() {
            i += 1;
            continue;
        }
        let start = i;
        while i < series.len() && series[i].is_some() {
            i += 1;
        }
        let run = start..i;
        if run.len() < 2 {
            continue;
        }
        let first = point_at(run.start, series[run.start].unwrap());
        let last = point_at(run.end - 1, series[run.end - 1].unwrap());
        head = Some(last);

        // Area fill, fading toward the baseline via two stacked alphas.
        for (alpha, lift) in [(0.10_f32, 0.0_f32), (0.14, 0.45)] {
            let mut fill = PathBuilder::fill();
            fill.move_to(point(first.x, bottom));
            for j in run.clone() {
                let p = point_at(j, series[j].unwrap());
                let y = p.y + px((bottom - p.y).as_f32() * lift);
                fill.line_to(point(p.x, y));
            }
            fill.line_to(point(last.x, bottom));
            fill.line_to(point(first.x, bottom));
            if let Ok(path) = fill.build() {
                window.paint_path(path, theme::tint(color, alpha));
            }
        }

        // Smooth line through midpoints (quadratic segments).
        let mut line = PathBuilder::stroke(px(1.8));
        line.move_to(first);
        for j in run.start..run.end - 1 {
            let a = point_at(j, series[j].unwrap());
            let b = point_at(j + 1, series[j + 1].unwrap());
            let mid = point((a.x + b.x) / 2.0, (a.y + b.y) / 2.0);
            line.curve_to(mid, b);
        }
        if let Ok(path) = line.build() {
            window.paint_path(path, rgb(color));
        }
    }

    // Head dot on the newest sample of the last painted run.
    let Some(head) = head else { return };
    let r = px(3.0);
    window.paint_quad(gpui::quad(
        Bounds::new(point(head.x - r, head.y - r), gpui::size(r * 2.0, r * 2.0)),
        r,
        rgb(color),
        px(1.5),
        rgb(theme::surface()),
        gpui::BorderStyle::Solid,
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_reports_only_real_changes() {
        // Series colours come from theme tokens, even in tests:
        // raw hex lives only in theme.rs (check-tokens.sh).
        let cpu = theme::cpu();
        let memory = theme::memory();
        assert_ne!(cpu, memory);
        let mut chart = FlowChart::new(38.);
        assert!(chart.apply(&[Some(0.5), None], cpu));
        assert!(!chart.apply(&[Some(0.5), None], cpu));
        assert!(chart.apply(&[Some(0.5), None], memory));
        assert!(chart.apply(&[Some(0.6), None], memory));
        assert!(chart.apply(&[], memory));
    }
}
