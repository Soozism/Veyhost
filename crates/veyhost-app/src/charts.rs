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
    series: Vec<Option<f32>>,
    color: u32,
    height: f32,
}

impl FlowChart {
    pub fn new(height: f32) -> Self {
        Self {
            series: Vec::new(),
            color: 0,
            height,
        }
    }

    /// Replace series/color; returns whether anything changed.
    /// Pure so the change detection is testable without GPUI.
    pub fn apply(&mut self, series: Vec<Option<f32>>, color: u32) -> bool {
        if self.series == series && self.color == color {
            return false;
        }
        self.series = series;
        self.color = color;
        true
    }

    /// Apply and notify only on change (ticker path).
    pub fn set(&mut self, series: Vec<Option<f32>>, color: u32, cx: &mut Context<Self>) {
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
                paint_series(bounds, &series, color, window);
            },
        )
        .w_full()
        .h(px(self.height))
    }
}

fn points(bounds: Bounds<Pixels>, series: &[Option<f32>]) -> Vec<Option<Point<Pixels>>> {
    if series.len() < 2 {
        return Vec::new();
    }
    let w = bounds.size.width.as_f32();
    let h = bounds.size.height.as_f32();
    let step = w / (series.len() - 1) as f32;
    series
        .iter()
        .enumerate()
        .map(|(i, v)| {
            v.map(|v| {
                point(
                    bounds.origin.x + px(i as f32 * step),
                    // Leave headroom so peaks do not clip the card edge.
                    bounds.origin.y + px(h - 2.0 - v.clamp(0.0, 1.0) * (h - 8.0)),
                )
            })
        })
        .collect()
}

/// Contiguous runs of present points, for gap-aware painting.
fn segments(pts: &[Option<Point<Pixels>>]) -> Vec<Vec<Point<Pixels>>> {
    let mut runs: Vec<Vec<Point<Pixels>>> = Vec::new();
    for point in pts {
        match point {
            Some(p) => match runs.last_mut() {
                Some(run) if !run.is_empty() => run.push(*p),
                _ => runs.push(vec![*p]),
            },
            None => runs.push(Vec::new()),
        }
    }
    runs.into_iter().filter(|run| run.len() >= 2).collect()
}

fn paint_series(
    bounds: Bounds<Pixels>,
    series: &[Option<f32>],
    color: u32,
    window: &mut gpui::Window,
) {
    let pts = points(bounds, series);
    let runs = segments(&pts);
    if runs.is_empty() {
        return;
    }
    let bottom = bounds.origin.y + bounds.size.height;

    for pts in &runs {
        // Area fill, fading toward the baseline via two stacked alphas.
        for (alpha, lift) in [(0.10_f32, 0.0_f32), (0.14, 0.45)] {
            let mut fill = PathBuilder::fill();
            fill.move_to(point(pts[0].x, bottom));
            for p in pts {
                let y = p.y + px((bottom - p.y).as_f32() * lift);
                fill.line_to(point(p.x, y));
            }
            fill.line_to(point(pts[pts.len() - 1].x, bottom));
            fill.line_to(point(pts[0].x, bottom));
            if let Ok(path) = fill.build() {
                window.paint_path(path, theme::tint(color, alpha));
            }
        }

        // Smooth line through midpoints (quadratic segments).
        let mut line = PathBuilder::stroke(px(1.8));
        line.move_to(pts[0]);
        for pair in pts.windows(2) {
            let mid = point((pair[0].x + pair[1].x) / 2.0, (pair[0].y + pair[1].y) / 2.0);
            line.curve_to(mid, pair[1]);
        }
        if let Ok(path) = line.build() {
            window.paint_path(path, rgb(color));
        }
    }

    // Head dot on the newest sample.
    let head = runs[runs.len() - 1].last().copied().unwrap();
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
        assert!(chart.apply(vec![Some(0.5), None], cpu));
        assert!(!chart.apply(vec![Some(0.5), None], cpu));
        assert!(chart.apply(vec![Some(0.5), None], memory));
        assert!(chart.apply(vec![Some(0.6), None], memory));
        assert!(chart.apply(Vec::new(), memory));
    }
}
