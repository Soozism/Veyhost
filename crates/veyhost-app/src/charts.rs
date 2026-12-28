//! Live metric charts drawn directly in GPUI.
//!
//! Argus's signature is a chart that flows continuously and fades out
//! beneath the numeric reading. We reproduce that with a canvas element:
//! a soft area fill under a smooth line, repainted on every data tick.

use gpui::{Bounds, PathBuilder, Pixels, Point, canvas, point, prelude::*, px, rgb};

use crate::theme;

/// A flowing area/line chart over `series` (values in `0.0..=1.0`).
/// `None` points are gaps — history before monitoring started is
/// empty space, never a fabricated flat line. `height` is the canvas
/// height; width follows the parent.
pub fn flow_chart(series: Vec<Option<f32>>, color: u32, height: f32) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            paint_series(bounds, &series, color, window);
        },
    )
    .w_full()
    .h(px(height))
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

/// Deterministic demo signal: layered sines plus a hash wobble, so the
/// shell can be evaluated with flowing charts before real collectors land.
/// Only ever shown behind the visible Demo-data badge.
pub fn demo_value(seed: f32, tick: f64, base: f32, swing: f32) -> f32 {
    let t = tick as f32;
    let v = base
        + swing * (0.55 * (t * 0.11 + seed).sin() + 0.30 * (t * 0.031 + seed * 2.7).sin())
        + swing * 0.15 * ((t * 12.9898 + seed * 78.233).sin() * 43758.547).fract();
    v.clamp(0.03, 0.97)
}

/// Series ending at fractional `phase`: the newest sample interpolates
/// between data ticks, so the curve flows (Argus) instead of jumping.
pub fn demo_series(seed: f32, phase: f64, base: f32, swing: f32, len: usize) -> Vec<Option<f32>> {
    (0..len)
        .map(|i| Some(demo_value(seed, phase - (len - 1 - i) as f64, base, swing)))
        .collect()
}
