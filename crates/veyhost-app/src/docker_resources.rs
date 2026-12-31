//! Stage F Docker sub-views: Images, Volumes, Networks and
//! Compose projects (issues #17/#18), plus the pull-progress /
//! report banners, create + prune-preview dialogs and the
//! per-sub-view inspectors.
//!
//! Design rules carried from the design skills and Stage E:
//! semantic tokens only, one primary action per view, destructive
//! actions confirm with consequences named (prune shows the exact
//! preview list first), in-use objects are blocked with the users
//! named instead of force-removed, secret env values are masked
//! in the model and revealed per row, and every control is wired
//! to a real Engine API call — no fake buttons. Element ids name
//! the instance (index-based in lists), never the label.

use gpui::{Context, Div, FontWeight, Role, SharedString, Stateful, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;
use uuid::Uuid;
use veyhost_docker::{
    ComposeAction, ComposeProject, ComposeService, ImageSummary, NetworkSummary, PruneKind,
    VolumeSummary, image_prune_preview, network_prune_preview, volume_prune_preview,
};

use crate::components::*;
use crate::docker::{
    DockerCreateDialog, DockerCreateKind, DockerPruneDialog, DockerSubview, HostDocker,
    health_chip, inspector_row, inspector_section, state_chip,
};
use crate::monitor::fmt_bytes;
use crate::session::DockerResourceAction;
use crate::shell::{Confirm, Shell};
use crate::theme::*;
use crate::workspace_ui::*;

/// Render cap like the containers table (a Div per row):
/// resource tables render a window; switcher counts stay true.
const MAX_RESOURCE_ROWS: usize = 200;

fn capped_footer(total: usize, noun: &str) -> Option<Div> {
    (total > MAX_RESOURCE_ROWS).then(|| {
        div()
            .px_4()
            .py_2()
            .text_size(px(scaled(type_scale::CAPTION)))
            .text_color(rgb(text_muted()))
            .child(format!(
                "Showing first {MAX_RESOURCE_ROWS} of {total} {noun} — filter to narrow."
            ))
    })
}

fn fmt_created_unix(created: i64) -> String {
    if created <= 0 {
        return "—".into();
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(created);
    let age = (now - created).max(0);
    let relative = if age < 3600 {
        format!("{}m ago", (age / 60).max(1))
    } else if age < 86_400 {
        format!("{}h ago", age / 3600)
    } else if age < 86_400 * 30 {
        format!("{}d ago", age / 86_400)
    } else if age < 86_400 * 365 {
        format!("{}mo ago", age / (86_400 * 30))
    } else {
        format!("{}y ago", age / (86_400 * 365))
    };
    match chrono::DateTime::from_timestamp(created, 0) {
        Some(date) => format!("{relative} · {}", date.format("%Y-%m-%d")),
        None => relative,
    }
}

fn fmt_date(value: &str) -> String {
    if value.is_empty() || value.starts_with("0001-") {
        "—".into()
    } else {
        value.chars().take(10).collect()
    }
}

/// In-use chip that fits its column: names when few, a count
/// when many (the inspector lists every user).
fn in_use_chip(users: &[String]) -> Div {
    if users.len() <= 2 {
        chip(format!("● {}", users.join(", ")), success())
    } else {
        chip(format!("● In use · {} containers", users.len()), success())
    }
}

fn empty_row(message: String) -> Div {
    ws_table_empty(message)
}

impl Shell {
    /// Pull progress + exact-report + resources-error banners,
    /// shared by every Docker sub-view.
    pub(crate) fn docker_banners(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
        docker: &HostDocker,
    ) -> Div {
        let mut banners = div().flex().flex_col().gap_2();
        let mut has_banner = false;

        if let Some(pull) = &docker.pull {
            has_banner = true;
            let mut card = card()
                .flex()
                .flex_col()
                .gap_2()
                .mx(px(space::PAGE))
                .mb_3()
                .px_4()
                .py_3()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(icon(IconName::Download, icon_size::MEDIUM, accent()))
                        .child(
                            div()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_size(px(scaled(type_scale::BODY)))
                                .child(if pull.busy {
                                    format!("Pulling {}…", pull.label)
                                } else if pull.error.is_some() {
                                    format!("Pull failed · {}", pull.label)
                                } else {
                                    format!("Pulled {}", pull.label)
                                }),
                        )
                        .when(pull.busy, |el| {
                            el.child(busy_chip("docker-pull-busy", "Working…"))
                        })
                        .child(div().flex_1())
                        .when_some(pull.percent, |el, percent| {
                            el.child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(meter((percent / 100.0) as f32, accent(), px(180.)))
                                    .child(
                                        div()
                                            .text_size(px(scaled(type_scale::META)))
                                            .text_color(rgb(text_muted()))
                                            .child(format!("{percent:.0}%")),
                                    ),
                            )
                        })
                        .when(!pull.busy, |el| {
                            el.child(
                                row_action(
                                    "docker-pull-dismiss",
                                    IconName::X,
                                    "Dismiss pull result",
                                    false,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        if let Some(docker) = this.docker.get_mut(&host_id) {
                                            docker.pull = None;
                                        }
                                        cx.notify();
                                    },
                                )),
                            )
                        }),
                );
            for line in &pull.lines {
                card = card.child(
                    div()
                        .font_family(MONO_FONT)
                        .text_size(px(scaled(type_scale::CAPTION)))
                        .text_color(rgb(text_muted()))
                        .truncate()
                        .child(line.clone()),
                );
            }
            if let Some(error) = &pull.error {
                card = card.child(
                    div()
                        .text_size(px(scaled(type_scale::BODY)))
                        .text_color(rgb(danger()))
                        .child(error.clone()),
                );
            }
            banners = banners.child(card);
        }

        if let Some(report) = &docker.last_report {
            has_banner = true;
            let mut card = card()
                .flex()
                .flex_col()
                .gap_1()
                .mx(px(space::PAGE))
                .mb_3()
                .px_4()
                .py_3()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(icon(IconName::ListChecks, icon_size::MEDIUM, success()))
                        .child(
                            div()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_size(px(scaled(type_scale::BODY)))
                                .child("Result"),
                        )
                        .child(div().flex_1())
                        .child(
                            row_action(
                                "docker-report-dismiss",
                                IconName::X,
                                "Dismiss result",
                                false,
                            )
                            .on_click(cx.listener(
                                move |this, _, _, cx| {
                                    if let Some(docker) = this.docker.get_mut(&host_id) {
                                        docker.last_report = None;
                                    }
                                    cx.notify();
                                },
                            )),
                        ),
                );
            for line in report.lines() {
                card = card.child(
                    div()
                        .text_size(px(scaled(type_scale::BODY)))
                        .text_color(rgb(text_secondary()))
                        .child(line.to_string()),
                );
            }
            banners = banners.child(card);
        }

        if let Some(error) = &docker.resources_error {
            has_banner = true;
            banners = banners.child(
                ws_banner(
                    danger(),
                    IconName::TriangleAlert,
                    format!("Could not load images/volumes/networks: {error}"),
                )
                .mx(px(space::PAGE))
                .mb_3()
                .child(
                    tool_button("docker-resources-retry", IconName::RefreshCw, "Retry").on_click(
                        cx.listener(move |this, _, _, cx| {
                            this.docker_resources_refresh(host_id);
                            cx.notify();
                        }),
                    ),
                ),
            );
        }

        if has_banner { banners } else { div() }
    }

    /// Images/Volumes/Networks/Compose body. The `switcher`
    /// (pills + slim daemon line) is built by the containers
    /// view so every sub-view shares the same header.
    pub(crate) fn docker_resources_view(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
        docker: &HostDocker,
        switcher: Div,
    ) -> Div {
        let subview = self.docker_subview;
        let placeholder = match subview {
            DockerSubview::Images => "Filter images…",
            DockerSubview::Volumes => "Filter volumes…",
            DockerSubview::Networks => "Filter networks…",
            DockerSubview::Compose => "Filter projects…",
            DockerSubview::Containers => "Filter containers…",
        };
        let mut toolbar = ws_toolbar()
            .px(px(space::PAGE))
            .pb_2()
            .child(search_field(
                "docker-search-resources",
                &self.docker_search_focus_resources,
                &self.docker_query,
                placeholder,
                240.,
                false,
                self.input_caret("docker", &self.docker_query, self.docker_cursor),
            ))
            .child(
                tool_button("docker-refresh", IconName::RefreshCw, "Refresh").on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.docker_refresh(host_id);
                        this.docker_resources_refresh(host_id);
                        cx.notify();
                    }),
                ),
            );
        match subview {
            DockerSubview::Images => {
                toolbar = toolbar
                    .child(search_field(
                        "docker-pull-input",
                        &self.docker_pull_focus,
                        &self.docker_pull_query,
                        "image:tag to pull…",
                        220.,
                        false,
                        self.input_caret(
                            "docker-pull",
                            &self.docker_pull_query,
                            self.docker_pull_cursor,
                        ),
                    ))
                    .child(
                        action_button(
                            "docker-pull",
                            IconName::Download,
                            "Pull",
                            ButtonVariant::Primary,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let reference = this.docker_pull_query.trim().to_string();
                            if reference.is_empty() {
                                this.status_message = Some(
                                    "Type an image reference to pull (e.g. nginx:1.27).".into(),
                                );
                            } else if reference.contains(char::is_whitespace) {
                                this.status_message = Some(
                                    "Image reference must not contain spaces (e.g. nginx:1.27)."
                                        .into(),
                                );
                            } else {
                                this.docker_pull_query.clear();
                                this.docker_pull_cursor = 0;
                                this.docker_pull(host_id, reference);
                            }
                            cx.notify();
                        })),
                    )
                    .child(
                        tool_button("docker-prune-images", IconName::Trash, "Prune…").on_click(
                            cx.listener(move |this, _, _, cx| {
                                this.docker_prune = Some(DockerPruneDialog {
                                    host_id,
                                    kind: PruneKind::Images,
                                    all_unused: false,
                                });
                                cx.notify();
                            }),
                        ),
                    );
            }
            DockerSubview::Volumes => {
                toolbar = toolbar
                    .child(
                        action_button(
                            "docker-new-volume",
                            IconName::Plus,
                            "New volume",
                            ButtonVariant::Primary,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.docker_create = Some(DockerCreateDialog {
                                host_id,
                                kind: DockerCreateKind::Volume,
                                fields: [String::new(), "local".into(), String::new()],
                                active: 0,
                                cursor: 0,
                                cursor_field: usize::MAX,
                                internal: false,
                                error: None,
                            });
                            cx.notify();
                        })),
                    )
                    .child(
                        tool_button("docker-prune-volumes", IconName::Trash, "Prune…").on_click(
                            cx.listener(move |this, _, _, cx| {
                                this.docker_prune = Some(DockerPruneDialog {
                                    host_id,
                                    kind: PruneKind::Volumes,
                                    all_unused: true,
                                });
                                cx.notify();
                            }),
                        ),
                    );
            }
            DockerSubview::Networks => {
                toolbar = toolbar
                    .child(
                        action_button(
                            "docker-new-network",
                            IconName::Plus,
                            "New network",
                            ButtonVariant::Primary,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.docker_create = Some(DockerCreateDialog {
                                host_id,
                                kind: DockerCreateKind::Network,
                                fields: [String::new(), "bridge".into(), String::new()],
                                active: 0,
                                cursor: 0,
                                cursor_field: usize::MAX,
                                internal: false,
                                error: None,
                            });
                            cx.notify();
                        })),
                    )
                    .child(
                        tool_button("docker-prune-networks", IconName::Trash, "Prune…").on_click(
                            cx.listener(move |this, _, _, cx| {
                                this.docker_prune = Some(DockerPruneDialog {
                                    host_id,
                                    kind: PruneKind::Networks,
                                    all_unused: true,
                                });
                                cx.notify();
                            }),
                        ),
                    );
            }
            _ => {}
        }
        toolbar = toolbar.child(div().flex_1());
        if let Some(event) = &docker.last_event {
            toolbar = toolbar.child(chip(format!("Last event: {event}"), info()));
        }
        if subview == DockerSubview::Compose {
            toolbar = toolbar.child(self.docker_logs_toggle(cx, host_id));
        }
        toolbar = toolbar.child(self.docker_details_toggle(cx));

        let body = match subview {
            DockerSubview::Images => self.docker_images_body(cx, host_id, docker),
            DockerSubview::Volumes => self.docker_volumes_body(cx, host_id, docker),
            DockerSubview::Networks => self.docker_networks_body(cx, host_id, docker),
            DockerSubview::Compose => self.docker_compose_body(cx, host_id, docker),
            DockerSubview::Containers => div(),
        };

        let mut view = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.))
            .child(switcher)
            .child(toolbar)
            .child(self.docker_banners(cx, host_id, docker))
            .child(body);
        // Same logs drawer as containers: closed by default,
        // Compose only (issue 3).
        if subview == DockerSubview::Compose && self.docker_logs_open {
            view = view.child(self.docker_logs_pane(cx, host_id, docker));
        } else {
            view = view.child(div().h(px(16.)));
        }
        view
    }

    fn resources_loading_body(&self, docker: &HostDocker) -> Option<Div> {
        if docker.resources.is_some() {
            return None;
        }
        Some(ws_state(
            IconName::Container,
            if docker.resources_error.is_some() {
                danger()
            } else {
                info()
            },
            if docker.resources_loading {
                "Loading from the daemon…"
            } else if docker.resources_error.is_some() {
                "Couldn't load resources"
            } else {
                "Resources not loaded yet"
            },
            if let Some(error) = &docker.resources_error {
                error.clone()
            } else {
                "Refresh loads images, volumes and networks from the daemon.".to_string()
            },
        ))
    }

    // ---------- images ----------

    fn docker_images_body(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
        docker: &HostDocker,
    ) -> Div {
        if let Some(loading) = self.resources_loading_body(docker) {
            return loading;
        }
        let resources = docker.resources.as_ref().expect("checked");
        let query = self.docker_query.to_lowercase();
        let images: Vec<(usize, &ImageSummary)> = resources
            .images
            .iter()
            .enumerate()
            .filter(|(_, image)| {
                query.is_empty()
                    || crate::docker::contains_ci(&image.display_name(), &query)
                    || crate::docker::contains_ci(&image.id, &query)
            })
            .collect();
        let wide = self.viewport_w >= breakpoints::WIDE;
        let mut cols: Vec<(&str, f32)> = vec![("Image", 0.), ("State", 170.), ("Size", 100.)];
        if wide {
            cols.push(("Created", 170.));
        }
        cols.push(("Actions", 80.));
        let mut table = card()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.))
            .mx(px(space::PAGE))
            .overflow_hidden()
            .child(table_header(&cols));
        let mut rows = div().flex().flex_col();
        if images.is_empty() {
            rows = rows.child(empty_row(if resources.images.is_empty() {
                "No images on this daemon yet. Pull one above.".to_string()
            } else {
                format!("No images match “{}”.", self.docker_query)
            }));
        }
        let total = images.len();
        for (index, image) in images.into_iter().take(MAX_RESOURCE_ROWS) {
            rows = rows.child(self.docker_image_row(cx, host_id, index, image, docker, wide));
        }
        if let Some(footer) = capped_footer(total, "images") {
            rows = rows.child(footer);
        }
        table = table.child(scroll_area(
            &self.scroll_state("docker-image-rows"),
            div().flex_1().min_h(px(0.)),
            rows,
        ));
        table
    }

    fn docker_image_row(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
        index: usize,
        image: &ImageSummary,
        docker: &HostDocker,
        wide: bool,
    ) -> Stateful<Div> {
        let selected = docker.selected_image.as_deref() == Some(&image.id);
        let image_id = image.id.clone();
        let tags = image
            .repo_tags
            .iter()
            .filter(|t| *t != "<none>:<none>")
            .cloned()
            .collect::<Vec<_>>();
        let state = if image.in_use() {
            in_use_chip(&image.in_use_by)
        } else if image.dangling() {
            chip("○ Dangling", warning())
        } else {
            chip("○ Unused", text_muted())
        };
        let mut row = div()
            .id(("docker-image-row", index))
            .role(Role::Button)
            .aria_label(SharedString::from(format!(
                "Image {}",
                image.display_name()
            )))
            .flex()
            .items_center()
            .px_4()
            .py(px(space::TIGHT))
            .border_b_1()
            .border_color(stroke())
            .cursor_pointer()
            .text_size(px(scaled(type_scale::BODY)))
            .when(selected, |el| el.bg(tint(accent(), 0.10)))
            .hover(|el| el.bg(rgb(surface())))
            .on_click(cx.listener(move |this, _, _, cx| {
                this.docker_select_image(host_id, image_id.clone());
                cx.notify();
            }))
            .child(
                div()
                    .flex_1()
                    .min_w(px(150.))
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .truncate()
                                    .child(image.display_name()),
                            )
                            .child(
                                div()
                                    .text_size(px(scaled(type_scale::CAPTION)))
                                    .text_color(rgb(text_faint()))
                                    .child(image.short_id().to_string()),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(scaled(type_scale::META)))
                            .text_color(rgb(text_muted()))
                            .truncate()
                            .child(if tags.len() > 1 {
                                format!("also tagged {}", tags[1..].join(", "))
                            } else if let Some(digest) = image.repo_digests.first() {
                                digest.clone()
                            } else {
                                "no tag".to_string()
                            }),
                    ),
            )
            .child(
                div()
                    .w(px(170.))
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .child(state),
            )
            .child(cell(fmt_bytes(image.size), 100., text()));
        if wide {
            row = row.child(cell(fmt_created_unix(image.created), 170., text_muted()));
        }
        // Actions: update-pull (tagged only) + remove with confirm.
        let mut actions = div()
            .w(px(80.))
            .flex_shrink_0()
            .flex()
            .items_center()
            .gap_1();
        if let Some(tag) = tags.first() {
            let pull_tag = tag.clone();
            actions = actions.child(
                row_action(
                    ("docker-image-pull", index),
                    IconName::Download,
                    &format!("Pull latest {tag}"),
                    false,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.docker_pull(host_id, pull_tag.clone());
                    cx.notify();
                })),
            );
        }
        let reference = tags.first().cloned().unwrap_or_else(|| image.id.clone());
        let label = image.display_name();
        let in_use_by = image.in_use_by.clone();
        let other_tags: Vec<String> = tags.iter().skip(1).cloned().collect();
        actions = actions.child(
            row_action(
                ("docker-image-remove", index),
                IconName::Trash,
                &format!("Remove {label}"),
                true,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.confirm = Some(Confirm::DockerRemoveImage {
                    host_id,
                    reference: reference.clone(),
                    label: label.clone(),
                    in_use_by: in_use_by.clone(),
                    other_tags: other_tags.clone(),
                });
                cx.notify();
            })),
        );
        row.child(actions)
    }

    // ---------- volumes ----------

    fn docker_volumes_body(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
        docker: &HostDocker,
    ) -> Div {
        if let Some(loading) = self.resources_loading_body(docker) {
            return loading;
        }
        let resources = docker.resources.as_ref().expect("checked");
        let query = self.docker_query.to_lowercase();
        let volumes: Vec<(usize, &VolumeSummary)> = resources
            .volumes
            .iter()
            .enumerate()
            .filter(|(_, volume)| {
                query.is_empty() || crate::docker::contains_ci(&volume.name, &query)
            })
            .collect();
        let wide = self.viewport_w >= breakpoints::WIDE;
        let mut cols: Vec<(&str, f32)> = vec![("Volume", 0.), ("Driver", 90.), ("In use", 190.)];
        if wide {
            cols.push(("Created", 120.));
        }
        cols.push(("Actions", 50.));
        let mut table = card()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.))
            .mx(px(space::PAGE))
            .overflow_hidden()
            .child(table_header(&cols));
        let mut rows = div().flex().flex_col();
        if volumes.is_empty() {
            rows = rows.child(empty_row(if resources.volumes.is_empty() {
                "No volumes on this daemon yet.".to_string()
            } else {
                format!("No volumes match “{}”.", self.docker_query)
            }));
        }
        let total = volumes.len();
        for (index, volume) in volumes.into_iter().take(MAX_RESOURCE_ROWS) {
            let selected = docker.selected_volume.as_deref() == Some(&volume.name);
            let name = volume.name.clone();
            let remove_name = volume.name.clone();
            let mountpoint = volume.mountpoint.clone();
            let in_use_by = volume.in_use_by.clone();
            let mut row = div()
                .id(("docker-volume-row", index))
                .role(Role::Button)
                .aria_label(SharedString::from(format!("Volume {}", volume.name)))
                .flex()
                .items_center()
                .px_4()
                .py(px(space::TIGHT))
                .border_b_1()
                .border_color(stroke())
                .cursor_pointer()
                .text_size(px(scaled(type_scale::BODY)))
                .when(selected, |el| el.bg(tint(accent(), 0.10)))
                .hover(|el| el.bg(rgb(surface())))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.docker_select_volume(host_id, name.clone());
                    cx.notify();
                }))
                .child(
                    div()
                        .flex_1()
                        .min_w(px(150.))
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(
                                    div()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .truncate()
                                        .child(volume.name.clone()),
                                )
                                .when(volume.anonymous(), |el| {
                                    el.child(chip("anonymous", warning()))
                                }),
                        )
                        .child(
                            div()
                                .text_size(px(scaled(type_scale::META)))
                                .text_color(rgb(text_muted()))
                                .truncate()
                                .child(volume.mountpoint.clone()),
                        ),
                )
                .child(cell(volume.driver.clone(), 90., text_muted()))
                .child(
                    div()
                        .w(px(190.))
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .child(if volume.in_use() {
                            chip(format!("● {}", volume.in_use_by.join(", ")), success())
                        } else {
                            chip("○ Unused", text_muted())
                        }),
                );
            if wide {
                row = row.child(cell(fmt_date(&volume.created_at), 120., text_muted()));
            }
            rows = rows.child(
                row.child(
                    div()
                        .w(px(50.))
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .child(
                            row_action(
                                ("docker-volume-remove", index),
                                IconName::Trash,
                                &format!("Remove volume {}", volume.name),
                                true,
                            )
                            .on_click(cx.listener(
                                move |this, _, _, cx| {
                                    this.confirm = Some(Confirm::DockerRemoveVolume {
                                        host_id,
                                        name: remove_name.clone(),
                                        mountpoint: mountpoint.clone(),
                                        in_use_by: in_use_by.clone(),
                                    });
                                    cx.notify();
                                },
                            )),
                        ),
                ),
            );
        }
        if let Some(footer) = capped_footer(total, "volumes") {
            rows = rows.child(footer);
        }
        table = table.child(scroll_area(
            &self.scroll_state("docker-volume-rows"),
            div().flex_1().min_h(px(0.)),
            rows,
        ));
        table
    }

    // ---------- networks ----------

    fn docker_networks_body(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
        docker: &HostDocker,
    ) -> Div {
        if let Some(loading) = self.resources_loading_body(docker) {
            return loading;
        }
        let resources = docker.resources.as_ref().expect("checked");
        let query = self.docker_query.to_lowercase();
        let networks: Vec<(usize, &NetworkSummary)> = resources
            .networks
            .iter()
            .enumerate()
            .filter(|(_, network)| {
                query.is_empty()
                    || crate::docker::contains_ci(&network.name, &query)
                    || crate::docker::contains_ci(&network.driver, &query)
            })
            .collect();
        let wide = self.viewport_w >= breakpoints::WIDE;
        let mut cols: Vec<(&str, f32)> = vec![
            ("Network", 0.),
            ("Driver", 90.),
            ("Subnet", 160.),
            ("Attached", 190.),
        ];
        if wide {
            cols.push(("Created", 120.));
        }
        cols.push(("Actions", 50.));
        let mut table = card()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.))
            .mx(px(space::PAGE))
            .overflow_hidden()
            .child(table_header(&cols));
        let mut rows = div().flex().flex_col();
        if networks.is_empty() {
            rows = rows.child(empty_row(if resources.networks.is_empty() {
                "No networks reported by this daemon.".to_string()
            } else {
                format!("No networks match “{}”.", self.docker_query)
            }));
        }
        let total = networks.len();
        for (index, network) in networks.into_iter().take(MAX_RESOURCE_ROWS) {
            let selected = docker.selected_network.as_deref() == Some(&network.id);
            let network_id = network.id.clone();
            let remove_id = network.id.clone();
            let remove_name = network.name.clone();
            let in_use_by = network.in_use_by.clone();
            let subnet = network
                .ipam
                .first()
                .map(|(subnet, _)| subnet.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "—".into());
            let mut row = div()
                .id(("docker-network-row", index))
                .role(Role::Button)
                .aria_label(SharedString::from(format!("Network {}", network.name)))
                .flex()
                .items_center()
                .px_4()
                .py(px(space::TIGHT))
                .border_b_1()
                .border_color(stroke())
                .cursor_pointer()
                .text_size(px(scaled(type_scale::BODY)))
                .when(selected, |el| el.bg(tint(accent(), 0.10)))
                .hover(|el| el.bg(rgb(surface())))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.docker_select_network(host_id, network_id.clone());
                    cx.notify();
                }))
                .child(
                    div()
                        .flex_1()
                        .min_w(px(150.))
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(
                                    div()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .truncate()
                                        .child(network.name.clone()),
                                )
                                .when(network.predefined(), |el| {
                                    el.child(chip("predefined", info()))
                                })
                                .when(network.internal, |el| el.child(chip("internal", warning()))),
                        )
                        .child(
                            div()
                                .text_size(px(scaled(type_scale::META)))
                                .text_color(rgb(text_muted()))
                                .truncate()
                                .child(format!("{} · {}", network.scope, network.driver)),
                        ),
                )
                .child(cell(network.driver.clone(), 90., text_muted()))
                .child(cell(subnet, 160., text_muted()))
                .child(
                    div()
                        .w(px(190.))
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .child(if network.in_use() {
                            chip(format!("● {}", network.in_use_by.join(", ")), success())
                        } else {
                            chip("○ Unused", text_muted())
                        }),
                );
            if wide {
                row = row.child(cell(fmt_date(&network.created), 120., text_muted()));
            }
            let mut actions = div().w(px(50.)).flex_shrink_0().flex().items_center();
            if !network.predefined() {
                actions = actions.child(
                    row_action(
                        ("docker-network-remove", index),
                        IconName::Trash,
                        &format!("Remove network {}", network.name),
                        true,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.confirm = Some(Confirm::DockerRemoveNetwork {
                            host_id,
                            id: remove_id.clone(),
                            name: remove_name.clone(),
                            in_use_by: in_use_by.clone(),
                        });
                        cx.notify();
                    })),
                );
            }
            rows = rows.child(row.child(actions));
        }
        if let Some(footer) = capped_footer(total, "networks") {
            rows = rows.child(footer);
        }
        table = table.child(scroll_area(
            &self.scroll_state("docker-network-rows"),
            div().flex_1().min_h(px(0.)),
            rows,
        ));
        table
    }

    // ---------- compose ----------

    /// Containers for a Compose project/service, resolved at
    /// click time (render used to clone them into every button
    /// on every frame).
    fn compose_containers(
        &self,
        host_id: Uuid,
        project: &str,
        service: Option<&str>,
    ) -> Vec<veyhost_docker::ContainerSummary> {
        let Some(docker) = self.docker.get(&host_id) else {
            return Vec::new();
        };
        let Some(project) = docker.projects().iter().find(|p| p.name == project) else {
            return Vec::new();
        };
        match service {
            Some(service) => project
                .service(service)
                .map(|service| service.containers.clone())
                .unwrap_or_default(),
            None => project.containers().into_iter().cloned().collect(),
        }
    }

    /// Project networks for Compose down, resolved at click
    /// time (labelled, or `<project>_default`/`-default`).
    fn compose_project_networks(&self, host_id: Uuid, project: &str) -> Vec<(String, String)> {
        let default_underscore = format!("{project}_default");
        let default_dash = format!("{project}-default");
        self.docker
            .get(&host_id)
            .and_then(|docker| docker.resources.as_ref())
            .map(|resources| {
                resources
                    .networks
                    .iter()
                    .filter(|network| {
                        network
                            .labels
                            .get("com.docker.compose.project")
                            .is_some_and(|owner| owner == project)
                            || network.name == default_underscore
                            || network.name == default_dash
                    })
                    .map(|network| (network.id.clone(), network.name.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn compose_action_buttons(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
        index: usize,
        label: String,
        project: String,
        service: Option<String>,
    ) -> Div {
        let mut actions = div().flex_shrink_0().flex().items_center().gap_1();
        {
            let (label, project, service) = (label.clone(), project.clone(), service.clone());
            actions = actions.child(
                row_action(
                    ("compose-up", index),
                    IconName::Play,
                    &format!("Up {label} (start existing containers)"),
                    false,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    let containers = this.compose_containers(host_id, &project, service.as_deref());
                    this.docker_run_resource_action(
                        host_id,
                        format!("Up {label}…"),
                        DockerResourceAction::Compose {
                            label: label.clone(),
                            containers,
                            action: ComposeAction::Up,
                            project_networks: Vec::new(),
                        },
                    );
                    cx.notify();
                })),
            );
        }
        {
            let (label, project, service) = (label.clone(), project.clone(), service.clone());
            actions = actions.child(
                row_action(
                    ("compose-restart", index),
                    IconName::RotateCw,
                    &format!("Restart {label}"),
                    false,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    let containers = this.compose_containers(host_id, &project, service.as_deref());
                    this.confirm = Some(Confirm::DockerCompose {
                        host_id,
                        label: label.clone(),
                        containers,
                        action: ComposeAction::Restart,
                        project_networks: Vec::new(),
                    });
                    cx.notify();
                })),
            );
        }
        {
            let (label, project, service) = (label.clone(), project.clone(), service.clone());
            actions = actions.child(
                row_action(
                    ("compose-pull", index),
                    IconName::Download,
                    &format!("Pull images for {label}"),
                    false,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    let containers = this.compose_containers(host_id, &project, service.as_deref());
                    this.docker_compose_pull(host_id, label.clone(), containers);
                    cx.notify();
                })),
            );
        }
        actions = actions.child(
            row_action(
                ("compose-down", index),
                IconName::Square,
                &format!("Down {label} (stop and remove containers)"),
                true,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                let containers = this.compose_containers(host_id, &project, service.as_deref());
                // Project networks: project-level down only.
                let project_networks = if service.is_none() {
                    this.compose_project_networks(host_id, &project)
                } else {
                    Vec::new()
                };
                this.confirm = Some(Confirm::DockerCompose {
                    host_id,
                    label: label.clone(),
                    containers,
                    action: ComposeAction::Down,
                    project_networks,
                });
                cx.notify();
            })),
        );
        actions
    }

    fn docker_compose_body(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
        docker: &HostDocker,
    ) -> Div {
        let projects = docker.projects();
        let query = self.docker_query.to_lowercase();
        let visible: Vec<(usize, &ComposeProject)> = projects
            .iter()
            .enumerate()
            .filter(|(_, project)| {
                query.is_empty()
                    || crate::docker::contains_ci(&project.name, &query)
                    || project
                        .services
                        .iter()
                        .any(|s| crate::docker::contains_ci(&s.name, &query))
            })
            .collect();

        let mut table = card()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.))
            .mx(px(space::PAGE))
            .overflow_hidden()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_4()
                    .py_2()
                    .bg(rgb(inset()))
                    .border_b_1()
                    .border_color(stroke())
                    .child(icon(IconName::Info, icon_size::SMALL, info()))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .text_size(px(scaled(type_scale::META)))
                            .text_color(rgb(text_muted()))
                            .child(
                                "Projects are discovered from container labels. Up starts existing containers; creating containers from a compose file needs Compose tooling and is not done via the Engine API. Down removes containers and project networks — volumes are kept.",
                            ),
                    ),
            );
        let mut rows = div().flex().flex_col();
        if visible.is_empty() {
            rows = rows.child(empty_row(if projects.is_empty() {
                "No Compose projects discovered. Containers created by Docker Compose carry com.docker.compose labels and appear here grouped by project.".to_string()
            } else {
                format!("No Compose projects match “{}”.", self.docker_query)
            }));
        }
        let total = visible.len();
        let mut action_index = 0usize;
        for (_, project) in visible.into_iter().take(MAX_RESOURCE_ROWS) {
            let project_selected = docker.selected_project.as_deref() == Some(&project.name)
                && docker.selected_service.is_none();
            let project_name = project.name.clone();
            let header_index = action_index;
            action_index += 1;
            rows = rows.child(
                div()
                    .id(("compose-project-row", header_index))
                    .role(Role::Button)
                    .aria_label(SharedString::from(format!(
                        "Compose project {}",
                        project.name
                    )))
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_4()
                    .py(px(space::TIGHT))
                    .border_b_1()
                    .border_color(stroke())
                    .cursor_pointer()
                    .text_size(px(scaled(type_scale::BODY)))
                    .bg(rgb(inset()))
                    .when(project_selected, |el| el.bg(tint(accent(), 0.10)))
                    .hover(|el| el.bg(rgb(surface())))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.docker_select_project(host_id, project_name.clone());
                        cx.notify();
                    }))
                    .child(icon(IconName::Layers, icon_size::LARGE, accent()))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(150.))
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .truncate()
                                            .child(project.name.clone()),
                                    )
                                    .child(chip(
                                        project.state_label(),
                                        if project.running() > 0
                                            && project.running() == project.total()
                                        {
                                            success()
                                        } else if project.running() > 0 {
                                            warning()
                                        } else {
                                            text_muted()
                                        },
                                    )),
                            )
                            .child(
                                div()
                                    .text_size(px(scaled(type_scale::META)))
                                    .text_color(rgb(text_muted()))
                                    .truncate()
                                    .child(format!(
                                        "{} services · {}/{} containers{}",
                                        project.services.len(),
                                        project.running(),
                                        project.total(),
                                        project
                                            .working_dir
                                            .as_ref()
                                            .map(|dir| format!(" · {dir}"))
                                            .unwrap_or_default()
                                    )),
                            ),
                    )
                    .child(
                        row_action(
                            ("compose-project-logs", header_index),
                            IconName::ScrollText,
                            &format!("Aggregated logs of {}", project.name),
                            false,
                        )
                        .on_click({
                            let project_name = project.name.clone();
                            cx.listener(move |this, _, _, cx| {
                                this.docker_logs_open = true;
                                this.docker_select_project(host_id, project_name.clone());
                                cx.notify();
                            })
                        }),
                    )
                    .child(self.compose_action_buttons(
                        cx,
                        host_id,
                        header_index,
                        project.name.clone(),
                        project.name.clone(),
                        None,
                    )),
            );
            for service in &project.services {
                rows = rows.child(self.docker_compose_service_row(
                    cx,
                    host_id,
                    action_index,
                    project,
                    service,
                    docker,
                ));
                action_index += 1;
            }
        }
        if let Some(footer) = capped_footer(total, "projects") {
            rows = rows.child(footer);
        }
        table = table.child(scroll_area(
            &self.scroll_state("docker-compose-rows"),
            div().flex_1().min_h(px(0.)),
            rows,
        ));
        table
    }

    fn docker_compose_service_row(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
        index: usize,
        project: &ComposeProject,
        service: &ComposeService,
        docker: &HostDocker,
    ) -> Stateful<Div> {
        let selected = docker
            .selected_service
            .as_ref()
            .is_some_and(|(p, s)| p == &project.name && s == &service.name);
        let project_name = project.name.clone();
        let service_name = service.name.clone();
        let mut container_chips = div().flex().items_center().gap_1().flex_wrap();
        for container in &service.containers {
            container_chips = container_chips
                .child(chip(container.name.clone(), text_muted()))
                .child(state_chip(container.state));
            if let Some(health) = health_chip(container.health) {
                container_chips = container_chips.child(health);
            }
        }
        div()
            .id(("compose-service-row", index))
            .role(Role::Button)
            .aria_label(SharedString::from(format!(
                "Compose service {} in {}",
                service.name, project.name
            )))
            .flex()
            .items_center()
            .gap_2()
            .pl(px(44.))
            .pr_4()
            .py(px(space::TIGHT))
            .border_b_1()
            .border_color(stroke())
            .cursor_pointer()
            .text_size(px(scaled(type_scale::BODY)))
            .when(selected, |el| el.bg(tint(accent(), 0.10)))
            .hover(|el| el.bg(rgb(surface())))
            .on_click(cx.listener(move |this, _, _, cx| {
                this.docker_select_service(host_id, project_name.clone(), service_name.clone());
                cx.notify();
            }))
            .child(
                div()
                    .flex_1()
                    .min_w(px(150.))
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .truncate()
                                    .child(service.name.clone()),
                            )
                            .child(
                                div()
                                    .text_size(px(scaled(type_scale::META)))
                                    .text_color(rgb(text_muted()))
                                    .truncate()
                                    .child(service.image().to_string()),
                            )
                            .child(chip(
                                service.state_label(),
                                if service.running() == service.containers.len()
                                    && service.running() > 0
                                {
                                    success()
                                } else if service.running() > 0 {
                                    warning()
                                } else {
                                    text_muted()
                                },
                            )),
                    )
                    .child(container_chips),
            )
            .child(
                row_action(
                    ("compose-service-logs", index),
                    IconName::ScrollText,
                    &format!("Logs of {} / {}", project.name, service.name),
                    false,
                )
                .on_click({
                    let project_name = project.name.clone();
                    let service_name = service.name.clone();
                    cx.listener(move |this, _, _, cx| {
                        this.docker_logs_open = true;
                        this.docker_select_service(
                            host_id,
                            project_name.clone(),
                            service_name.clone(),
                        );
                        cx.notify();
                    })
                }),
            )
            .child(self.compose_action_buttons(
                cx,
                host_id,
                index,
                format!("{} / {}", project.name, service.name),
                project.name.clone(),
                Some(service.name.clone()),
            ))
    }

    // ---------- dialogs ----------

    pub(crate) fn docker_dialogs(&self, cx: &mut Context<Self>) -> Option<Div> {
        if let Some(dialog) = &self.docker_create {
            return Some(self.docker_create_dialog(cx, dialog));
        }
        if let Some(dialog) = &self.docker_prune {
            return Some(self.docker_prune_dialog(cx, dialog));
        }
        None
    }

    fn docker_create_dialog(&self, cx: &mut Context<Self>, dialog: &DockerCreateDialog) -> Div {
        let (title, field_labels): (&str, Vec<(&str, &str)>) = match dialog.kind {
            DockerCreateKind::Volume => (
                "New volume",
                vec![("Name", "e.g. app-data"), ("Driver", "local")],
            ),
            DockerCreateKind::Network => (
                "New network",
                vec![
                    ("Name", "e.g. app-net"),
                    ("Driver", "bridge"),
                    ("Subnet (optional)", "e.g. 172.30.0.0/16"),
                ],
            ),
        };
        let mut card = div()
            .flex()
            .flex_col()
            .gap_3()
            .w(px(420.))
            .p(px(space::PAGE))
            .rounded(px(radius::PANEL))
            .bg(rgb(popover()))
            .border_1()
            .border_color(stroke_strong())
            .child(
                div()
                    .text_size(px(scaled(type_scale::HEADING)))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(title),
            );
        for (index, (label, hint)) in field_labels.iter().enumerate() {
            let value = dialog.fields[index].clone();
            let active = dialog.active == index;
            card = card.child(
                div().flex().flex_col().gap_1().child(caption(label)).child(
                    div()
                        .id(("docker-create-field", index))
                        .role(Role::TextInput)
                        .aria_label(SharedString::from(label.to_string()))
                        .flex()
                        .items_center()
                        .px_3()
                        .py(px(space::TIGHT))
                        .rounded(px(radius::CONTROL))
                        .bg(rgb(inset()))
                        .border_1()
                        .border_color(if active {
                            tint(accent(), 0.65)
                        } else {
                            stroke()
                        })
                        .text_size(px(scaled(type_scale::BODY)))
                        .cursor_text()
                        .child(div().flex_1().min_w(px(0.)).child(input_text(
                            &value,
                            hint,
                            active.then(|| {
                                field_caret(dialog.cursor, dialog.cursor_field, index, &value)
                            }),
                        )))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(dialog) = &mut this.docker_create {
                                dialog.active = index;
                            }
                            cx.notify();
                        })),
                ),
            );
        }
        if dialog.kind == DockerCreateKind::Network {
            let internal = dialog.internal;
            card = card.child(
                div()
                    .id("docker-create-internal")
                    .role(Role::Button)
                    .aria_label("Internal network (no external access)")
                    .flex()
                    .items_center()
                    .gap_2()
                    .cursor_pointer()
                    .text_size(px(scaled(type_scale::BODY)))
                    .child(chip(
                        if internal {
                            "✓ Internal"
                        } else {
                            "○ Internal"
                        },
                        if internal { warning() } else { text_muted() },
                    ))
                    .child(
                        div()
                            .text_color(rgb(text_muted()))
                            .child("No external access from this network"),
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(dialog) = &mut this.docker_create {
                            dialog.internal = !dialog.internal;
                        }
                        cx.notify();
                    })),
            );
        }
        if let Some(error) = &dialog.error {
            card = card.child(
                div()
                    .text_size(px(scaled(type_scale::BODY)))
                    .text_color(rgb(danger()))
                    .child(error.clone()),
            );
        }
        card = card.child(
            div()
                .flex()
                .justify_end()
                .gap_2()
                .pt_2()
                .child(
                    action_button(
                        "docker-create-cancel",
                        IconName::X,
                        "Cancel",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.docker_create = None;
                        cx.notify();
                    })),
                )
                .child(
                    action_button(
                        "docker-create-submit",
                        IconName::Plus,
                        title,
                        ButtonVariant::Primary,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.docker_submit_create();
                        cx.notify();
                    })),
                ),
        );
        div()
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .justify_center()
            .bg(scrim())
            .child(card)
    }

    fn docker_prune_dialog(&self, cx: &mut Context<Self>, dialog: &DockerPruneDialog) -> Div {
        let docker = self.docker.get(&dialog.host_id);
        let preview = docker.and_then(|docker| {
            let resources = docker.resources.as_ref()?;
            Some(match dialog.kind {
                PruneKind::Images => image_prune_preview(&resources.images, dialog.all_unused),
                PruneKind::Volumes => volume_prune_preview(&resources.volumes),
                PruneKind::Networks => network_prune_preview(&resources.networks),
            })
        });
        let title = format!("Prune {}", dialog.kind.label());
        let mut card = div()
            .flex()
            .flex_col()
            .gap_3()
            .w(px(520.))
            .max_h(px(640.))
            .p(px(space::PAGE))
            .rounded(px(radius::PANEL))
            .bg(rgb(popover()))
            .border_1()
            .border_color(stroke_strong())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(icon(IconName::TriangleAlert, icon_size::LARGE, danger()))
                    .child(
                        div()
                            .text_size(px(scaled(type_scale::HEADING)))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(title.clone()),
                    ),
            );
        if dialog.kind == PruneKind::Images {
            let mut modes = div().flex().gap_1();
            for (index, (label, all_unused)) in [("Dangling only", false), ("All unused", true)]
                .into_iter()
                .enumerate()
            {
                let selected = dialog.all_unused == all_unused;
                modes = modes.child(
                    div()
                        .id(("docker-prune-mode", index))
                        .role(Role::Button)
                        .aria_label(SharedString::from(format!("Prune mode {label}")))
                        .px(px(space::INSET))
                        .py(px(space::TIGHT))
                        .rounded(px(radius::CONTROL))
                        .cursor_pointer()
                        .text_size(px(scaled(type_scale::META)))
                        .when(selected, |el| {
                            el.bg(tint(accent(), 0.14))
                                .border_1()
                                .border_color(tint(accent(), 0.45))
                                .text_color(rgb(text()))
                        })
                        .when(!selected, |el| {
                            el.bg(rgb(surface()))
                                .border_1()
                                .border_color(stroke())
                                .text_color(rgb(text_secondary()))
                        })
                        .child(label)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(dialog) = &mut this.docker_prune {
                                dialog.all_unused = all_unused;
                            }
                            cx.notify();
                        })),
                );
            }
            card = card.child(modes);
        }
        match &preview {
            None => {
                card = card.child(
                    div()
                        .text_size(px(scaled(type_scale::BODY)))
                        .text_color(rgb(text_muted()))
                        .child("Resources are still loading — the preview appears once the daemon answers. Nothing is pruned without a preview."),
                );
            }
            Some(preview) if preview.items.is_empty() => {
                card = card.child(
                    div()
                        .text_size(px(scaled(type_scale::BODY)))
                        .text_color(rgb(text_muted()))
                        .child(format!(
                            "Nothing to prune: no unused {} right now. In-use {} are never pruned.",
                            dialog.kind.label(),
                            dialog.kind.label()
                        )),
                );
            }
            Some(preview) => {
                card = card.child(
                    div()
                        .text_size(px(scaled(type_scale::BODY)))
                        .text_color(rgb(text_secondary()))
                        .child(format!(
                            "Exactly these {} {} will be permanently deleted{}:",
                            preview.items.len(),
                            dialog.kind.label(),
                            match preview.reclaimable_bytes {
                                Some(bytes) => format!(
                                    " (about {} reclaimable; shared layers can change the actual amount)",
                                    fmt_bytes(bytes)
                                ),
                                None => String::new(),
                            }
                        )),
                );
                let mut list = div().flex().flex_col();
                for item in &preview.items {
                    list = list.child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .px_3()
                            .py(px(space::TIGHT))
                            .border_b_1()
                            .border_color(stroke())
                            .text_size(px(scaled(type_scale::BODY)))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .flex()
                                    .flex_col()
                                    .child(div().truncate().child(item.name.clone()))
                                    .child(
                                        div()
                                            .text_size(px(scaled(type_scale::META)))
                                            .text_color(rgb(text_muted()))
                                            .truncate()
                                            .child(item.detail.clone()),
                                    ),
                            )
                            .when_some(item.size_bytes, |el, size| {
                                el.child(cell(fmt_bytes(size), 90., text_muted()))
                            }),
                    );
                }
                card = card.child(scroll_area(
                    &self.scroll_state("docker-prune-preview-list"),
                    div()
                        .max_h(px(300.))
                        .rounded(px(radius::CONTROL))
                        .border_1()
                        .border_color(stroke()),
                    list,
                ));
                if dialog.kind == PruneKind::Volumes {
                    card = card.child(
                        div()
                            .text_size(px(scaled(type_scale::META)))
                            .text_color(rgb(warning()))
                            .child("Volume data is deleted with the volume. This includes named volumes that no container mounts."),
                    );
                }
            }
        }
        let can_prune = preview
            .as_ref()
            .is_some_and(|preview| !preview.items.is_empty());
        let mut buttons = div().flex().justify_end().gap_2().pt_2().child(
            action_button(
                "docker-prune-cancel",
                IconName::X,
                if can_prune { "Cancel" } else { "Close" },
                ButtonVariant::Secondary,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.docker_prune = None;
                cx.notify();
            })),
        );
        if can_prune {
            buttons = buttons.child(
                action_button(
                    "docker-prune-apply",
                    IconName::Trash,
                    &title,
                    ButtonVariant::Danger,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.docker_apply_prune();
                    cx.notify();
                })),
            );
        }
        card = card.child(buttons);
        div()
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .justify_center()
            .bg(scrim())
            .child(card)
    }

    pub(crate) fn docker_apply_prune(&mut self) {
        let Some(dialog) = self.docker_prune.take() else {
            return;
        };
        let (busy, action) = match dialog.kind {
            PruneKind::Images => (
                "Pruning images…".to_string(),
                DockerResourceAction::PruneImages {
                    all_unused: dialog.all_unused,
                },
            ),
            PruneKind::Volumes => (
                "Pruning volumes…".to_string(),
                DockerResourceAction::PruneVolumes,
            ),
            PruneKind::Networks => (
                "Pruning networks…".to_string(),
                DockerResourceAction::PruneNetworks,
            ),
        };
        self.docker_run_resource_action(dialog.host_id, busy, action);
    }

    // ---------- inspectors ----------

    fn resource_inspect_state(&self, docker: &HostDocker) -> Option<Div> {
        if docker.resource_inspect_loading {
            return Some(
                div()
                    .text_size(px(scaled(type_scale::BODY)))
                    .text_color(rgb(text_muted()))
                    .child("Loading inspect…"),
            );
        }
        if let Some(error) = &docker.resource_inspect_error {
            return Some(
                div()
                    .text_size(px(scaled(type_scale::BODY)))
                    .text_color(rgb(danger()))
                    .child(format!("Inspect failed: {error}")),
            );
        }
        None
    }

    pub(crate) fn docker_image_inspector(
        &self,
        cx: &mut Context<Self>,
        host_id: Uuid,
    ) -> Option<Div> {
        let docker = self.docker.get(&host_id)?;
        let image = docker.selected_image_summary()?;
        let mut panel = div().flex().flex_col().gap_3().flex_shrink_0();
        let mut meta = card().flex().flex_col().py_1().flex_shrink_0();
        for (key, value) in [
            ("Id", image.short_id().to_string()),
            ("Size", fmt_bytes(image.size)),
            ("Virtual size", fmt_bytes(image.virtual_size)),
            ("Created", fmt_created_unix(image.created)),
            (
                "State",
                if image.in_use() {
                    format!("In use by {}", image.in_use_by.join(", "))
                } else if image.dangling() {
                    "Dangling (no tag)".into()
                } else {
                    "Unused".into()
                },
            ),
        ] {
            meta = meta.child(inspector_row(key, value));
        }
        panel = panel.child(meta);

        // Tags with per-tag removal (untag semantics named).
        // Prefer inspect tags: Podman's list endpoint collapses
        // multiple tags of one image into a single RepoTags entry.
        let inspect_tags: Vec<String> = docker
            .image_inspect
            .as_ref()
            .map(|inspect| {
                inspect
                    .repo_tags
                    .iter()
                    .filter(|t| *t != "<none>:<none>")
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let tags: Vec<String> = if inspect_tags.is_empty() {
            image
                .repo_tags
                .iter()
                .filter(|t| *t != "<none>:<none>")
                .cloned()
                .collect()
        } else {
            inspect_tags
        };
        if !tags.is_empty() {
            let mut tag_card = card().flex().flex_col().py_1().flex_shrink_0();
            tag_card = tag_card.child(div().px_3().pt_2().pb_1().child(caption("Tags")));
            for (index, tag) in tags.iter().enumerate() {
                let reference = tag.clone();
                let label = tag.clone();
                let in_use_by = image.in_use_by.clone();
                let other_tags: Vec<String> = tags.iter().filter(|t| *t != tag).cloned().collect();
                tag_card = tag_card.child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .px_3()
                        .py(px(space::TIGHT))
                        .text_size(px(scaled(type_scale::META)))
                        .child(div().truncate().child(tag.clone()))
                        .child(
                            row_action(
                                ("docker-image-tag-remove", index),
                                IconName::Trash,
                                &format!("Remove tag {tag}"),
                                true,
                            )
                            .on_click(cx.listener(
                                move |this, _, _, cx| {
                                    this.confirm = Some(Confirm::DockerRemoveImage {
                                        host_id,
                                        reference: reference.clone(),
                                        label: label.clone(),
                                        in_use_by: in_use_by.clone(),
                                        other_tags: other_tags.clone(),
                                    });
                                    cx.notify();
                                },
                            )),
                        ),
                );
            }
            panel = panel.child(tag_card);
        }
        if !image.repo_digests.is_empty() {
            panel = panel.child(inspector_section(
                "Digests",
                image
                    .repo_digests
                    .iter()
                    .map(|digest| ("digest".to_string(), digest.clone()))
                    .collect(),
            ));
        }

        if let Some(state) = self.resource_inspect_state(docker) {
            panel = panel.child(state);
            return Some(panel);
        }
        let inspect = docker.image_inspect.as_ref()?;
        let mut detail = card().flex().flex_col().py_1().flex_shrink_0();
        let command = [inspect.entrypoint.join(" "), inspect.cmd.join(" ")]
            .into_iter()
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        for (key, value) in [
            ("Architecture", inspect.architecture.clone()),
            ("OS", inspect.os.clone()),
            ("Author", inspect.author.clone()),
            (
                "User",
                if inspect.user.is_empty() {
                    "root (default)".into()
                } else {
                    inspect.user.clone()
                },
            ),
            ("Working dir", inspect.working_dir.clone()),
            ("Command", command),
            ("Layers", format!("{}", inspect.layers.len())),
            ("Exposed ports", inspect.exposed_ports.join(", ")),
            ("Volumes", inspect.volumes.join(", ")),
        ] {
            if !value.is_empty() {
                detail = detail.child(inspector_row(key, value));
            }
        }
        panel = panel.child(detail);
        if !inspect.layers.is_empty() {
            let mut layers: Vec<(String, String)> = inspect
                .layers
                .iter()
                .take(12)
                .enumerate()
                .map(|(index, layer)| {
                    let short: String = layer.chars().take(19).collect();
                    (format!("Layer {}", index + 1), short)
                })
                .collect();
            if inspect.layers.len() > 12 {
                layers.push((
                    "…".into(),
                    format!("{} more layers", inspect.layers.len() - 12),
                ));
            }
            panel = panel.child(inspector_section("Layers", layers));
        }
        if !inspect.labels.is_empty() {
            panel = panel.child(inspector_section(
                "Labels",
                inspect
                    .labels
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            ));
        }
        if !inspect.env.is_empty() {
            let mut env_card = card().flex().flex_col().py_1().flex_shrink_0();
            env_card = env_card.child(
                div()
                    .px_3()
                    .pt_2()
                    .pb_1()
                    .child(caption("Environment (secrets masked)")),
            );
            for (index, env) in inspect.env.iter().enumerate() {
                let revealed = docker.revealed_image_env.contains(&env.key);
                let key = env.key.clone();
                let mut row = div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .px_3()
                    .py(px(space::TIGHT))
                    .text_size(px(scaled(type_scale::META)))
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_color(rgb(text_muted()))
                            .truncate()
                            .child(env.key.clone()),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_right()
                            .truncate()
                            .child(env.display_value(revealed).to_string()),
                    );
                if env.masked {
                    row = row.child(
                        row_action(
                            ("docker-image-env-reveal", index),
                            if revealed {
                                IconName::EyeOff
                            } else {
                                IconName::Eye
                            },
                            if revealed {
                                "Hide value"
                            } else {
                                "Reveal value"
                            },
                            false,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(docker) = this.docker.get_mut(&host_id)
                                && !docker.revealed_image_env.remove(&key)
                            {
                                docker.revealed_image_env.insert(key.clone());
                            }
                            cx.notify();
                        })),
                    );
                }
                env_card = env_card.child(row);
            }
            panel = panel.child(env_card);
        }
        Some(panel)
    }

    pub(crate) fn docker_volume_inspector(
        &self,
        _cx: &mut Context<Self>,
        host_id: Uuid,
    ) -> Option<Div> {
        let docker = self.docker.get(&host_id)?;
        let summary = docker.selected_volume_summary()?;
        let volume = docker.volume_inspect.as_ref().unwrap_or(summary);
        let mut panel = div().flex().flex_col().gap_3().flex_shrink_0();
        let mut meta = card().flex().flex_col().py_1().flex_shrink_0();
        for (key, value) in [
            ("Driver", volume.driver.clone()),
            ("Scope", volume.scope.clone()),
            ("Mountpoint", volume.mountpoint.clone()),
            ("Created", fmt_date(&volume.created_at)),
            (
                "Size",
                volume
                    .size_bytes
                    .map(fmt_bytes)
                    .unwrap_or_else(|| "not reported".into()),
            ),
            (
                "In use by",
                if summary.in_use_by.is_empty() {
                    "—".into()
                } else {
                    summary.in_use_by.join(", ")
                },
            ),
            (
                "Kind",
                if volume.anonymous() {
                    "Anonymous".into()
                } else {
                    "Named".into()
                },
            ),
        ] {
            if !value.is_empty() {
                meta = meta.child(inspector_row(key, value));
            }
        }
        panel = panel.child(meta);
        if let Some(state) = self.resource_inspect_state(docker) {
            panel = panel.child(state);
        }
        if !volume.labels.is_empty() {
            panel = panel.child(inspector_section(
                "Labels",
                volume
                    .labels
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            ));
        }
        if !volume.options.is_empty() {
            panel = panel.child(inspector_section(
                "Options",
                volume
                    .options
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            ));
        }
        Some(panel)
    }

    pub(crate) fn docker_network_inspector(
        &self,
        _cx: &mut Context<Self>,
        host_id: Uuid,
    ) -> Option<Div> {
        let docker = self.docker.get(&host_id)?;
        let summary = docker.selected_network_summary()?;
        let network = docker.network_inspect.as_ref().unwrap_or(summary);
        let mut panel = div().flex().flex_col().gap_3().flex_shrink_0();
        let mut meta = card().flex().flex_col().py_1().flex_shrink_0();
        for (key, value) in [
            ("Id", network.short_id().to_string()),
            ("Driver", network.driver.clone()),
            ("Scope", network.scope.clone()),
            ("Created", fmt_date(&network.created)),
            (
                "Internal",
                if network.internal { "yes" } else { "no" }.into(),
            ),
            (
                "Attachable",
                if network.attachable { "yes" } else { "no" }.into(),
            ),
            (
                "IPv6",
                if network.enable_ipv6 { "yes" } else { "no" }.into(),
            ),
            (
                "Predefined",
                if network.predefined() || summary.predefined() {
                    "yes — cannot be removed".into()
                } else {
                    "no".into()
                },
            ),
        ] {
            if !value.is_empty() {
                meta = meta.child(inspector_row(key, value));
            }
        }
        panel = panel.child(meta);
        if let Some(state) = self.resource_inspect_state(docker) {
            panel = panel.child(state);
        }
        if !network.ipam.is_empty() {
            panel = panel.child(inspector_section(
                "IPAM",
                network
                    .ipam
                    .iter()
                    .map(|(subnet, gateway)| {
                        (
                            if subnet.is_empty() {
                                "subnet".to_string()
                            } else {
                                subnet.clone()
                            },
                            if gateway.is_empty() {
                                "—".to_string()
                            } else {
                                format!("gateway {gateway}")
                            },
                        )
                    })
                    .collect(),
            ));
        }
        if !network.containers.is_empty() {
            panel = panel.child(inspector_section(
                "Attached containers",
                network
                    .containers
                    .iter()
                    .map(|(name, ip)| (name.clone(), ip.clone()))
                    .collect(),
            ));
        } else if !summary.in_use_by.is_empty() {
            panel = panel.child(inspector_section(
                "Attached containers",
                summary
                    .in_use_by
                    .iter()
                    .map(|name| (name.clone(), String::new()))
                    .collect(),
            ));
        }
        if !network.labels.is_empty() {
            panel = panel.child(inspector_section(
                "Labels",
                network
                    .labels
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            ));
        }
        Some(panel)
    }

    pub(crate) fn docker_compose_inspector(
        &self,
        _cx: &mut Context<Self>,
        host_id: Uuid,
    ) -> Option<Div> {
        let docker = self.docker.get(&host_id)?;
        let projects = docker.projects();
        let project_name = docker.selected_project.as_ref()?;
        let project = projects.iter().find(|p| &p.name == project_name)?;
        let mut panel = div().flex().flex_col().gap_3().flex_shrink_0();
        let mut meta = card().flex().flex_col().py_1().flex_shrink_0();
        for (key, value) in [
            ("Project", project.name.clone()),
            ("State", project.state_label()),
            ("Services", format!("{}", project.services.len())),
            (
                "Containers",
                format!("{}/{} running", project.running(), project.total()),
            ),
            (
                "Working dir",
                project.working_dir.clone().unwrap_or_else(|| "—".into()),
            ),
            (
                "Config files",
                if project.config_files.is_empty() {
                    "—".into()
                } else {
                    project.config_files.join(", ")
                },
            ),
        ] {
            meta = meta.child(inspector_row(key, value));
        }
        panel = panel.child(meta);

        if let Some((_, service_name)) = &docker.selected_service
            && let Some(service) = project.service(service_name)
        {
            let mut rows: Vec<(String, String)> = vec![
                ("Service".into(), service.name.clone()),
                ("Image".into(), service.image().to_string()),
                ("State".into(), service.state_label()),
            ];
            for container in &service.containers {
                rows.push((
                    container.name.clone(),
                    format!("{} · {}", container.state.label(), container.uptime_label()),
                ));
            }
            panel = panel.child(inspector_section("Selected service", rows));
        } else {
            panel = panel.child(inspector_section(
                "Services",
                project
                    .services
                    .iter()
                    .map(|service| {
                        (
                            service.name.clone(),
                            format!("{} · {}", service.image(), service.state_label()),
                        )
                    })
                    .collect(),
            ));
        }

        panel = panel.child(
            card()
                .flex()
                .flex_col()
                .gap_1()
                .px_3()
                .py_3()
                .flex_shrink_0()
                .child(caption("Engine API boundary"))
                .child(
                    div()
                        .text_size(px(scaled(type_scale::META)))
                        .text_color(rgb(text_muted()))
                        .child(
                            "Up starts existing containers in depends_on order. Recreating containers from the compose file (build, interpolation, reconciliation) needs Compose tooling on the server; Veyhost does not shell out to it. Down removes containers and project networks, keeps volumes.",
                        ),
                ),
        );
        Some(panel)
    }
}
