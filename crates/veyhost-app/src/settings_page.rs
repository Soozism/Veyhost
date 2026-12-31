//! Settings page (appearance, shortcuts, vault cards), split out
//! of the `shell.rs` god object (issue #79). Rendering only; all
//! state stays on `Shell`.

use std::time::Instant;

use gpui::{Context, Div, FontWeight, Role, SharedString, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;

use crate::components::*;
use crate::i18n::Language;
use crate::settings::ThemePref;
use crate::shell::Shell;
use crate::theme::*;

impl Shell {
    /// One alert-threshold picker row (issue #13): preset
    /// percentages, persisted with the appearance settings.
    fn alert_threshold_row(
        &self,
        label: &'static str,
        hint: &'static str,
        current: u8,
        set: fn(&mut Self, u8),
        cx: &mut Context<Self>,
    ) -> Div {
        div()
            .flex()
            .items_center()
            .gap_4()
            .child(
                div()
                    .flex_1()
                    .child(div().text_size(px(13.)).child(self.t(label).to_string()))
                    .child(
                        div()
                            .text_size(px(11.5))
                            .text_color(rgb(text_muted()))
                            .child(hint),
                    ),
            )
            .child(
                div()
                    .flex()
                    .gap_2()
                    .children([70_u8, 80, 85, 90, 95].into_iter().enumerate().map(
                        |(index, value)| {
                            let active = current == value;
                            div()
                                .id((label, index))
                                .role(Role::Button)
                                .aria_selected(active)
                                .aria_label(format!("{label} {value} percent"))
                                .px(px(12.))
                                .py(px(6.))
                                .rounded(px(radius::CONTROL))
                                .cursor_pointer()
                                .text_size(px(12.5))
                                .font_weight(FontWeight::SEMIBOLD)
                                .when(active, |el| {
                                    el.bg(rgb(accent_deep())).text_color(rgb(on_accent()))
                                })
                                .when(!active, |el| {
                                    el.bg(rgb(surface()))
                                        .border_1()
                                        .border_color(stroke())
                                        .text_color(rgb(text_secondary()))
                                        .hover(|el| el.bg(rgb(raised())))
                                })
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    set(this, value);
                                    this.save_appearance();
                                    cx.notify();
                                }))
                                .child(format!("{value}%"))
                        },
                    )),
            )
    }

    pub(crate) fn settings_page(&self, cx: &mut Context<Self>) -> Div {
        let theme_btn = |label: &'static str, pref: ThemePref, cx: &mut Context<Self>| {
            let active = self.theme_pref == pref;
            div()
                .id(("settings-theme", pref as usize))
                .role(Role::Button)
                .aria_selected(active)
                .aria_label(label)
                .px(px(12.))
                .py(px(6.))
                .rounded(px(radius::CONTROL))
                .cursor_pointer()
                .text_size(px(12.5))
                .font_weight(FontWeight::SEMIBOLD)
                .when(active, |el| {
                    el.bg(rgb(accent_deep())).text_color(rgb(on_accent()))
                })
                .when(!active, |el| {
                    el.bg(rgb(surface()))
                        .border_1()
                        .border_color(stroke())
                        .text_color(rgb(text_secondary()))
                        .hover(|el| el.bg(rgb(raised())))
                })
                .when(active, |el| el.hover(|el| el.bg(rgb(accent_hover()))))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.theme_pref = pref;
                    this.save_appearance();
                    cx.notify();
                }))
                .child(label)
        };
        let switch = |id: &'static str,
                      label: &'static str,
                      on: bool,
                      on_click: fn(&mut Shell),
                      cx: &mut Context<Self>| {
            div()
                .id(id)
                .role(Role::Switch)
                .aria_toggled(if on {
                    gpui::Toggled::True
                } else {
                    gpui::Toggled::False
                })
                .aria_label(label)
                .flex()
                .items_center()
                .gap_3()
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    on_click(this);
                    cx.notify();
                }))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .w(px(40.))
                        .h(px(22.))
                        .rounded_full()
                        .px(px(3.))
                        .when(on, |el| el.bg(rgb(accent_deep())).justify_end())
                        .when(!on, |el| {
                            el.bg(rgb(inset())).border_1().border_color(stroke())
                        })
                        .child(div().size(px(16.)).rounded_full().bg(rgb(on_accent()))),
                )
                .child(div().text_size(px(scaled(type_scale::BODY))).child(label))
        };

        // Theme preset cards (issue #36): each card previews its own
        // tokens; clicking previews live across the whole window,
        // and only Apply persists. Cancel restores the applied one.
        let fluent_kind = match self.theme_pref {
            ThemePref::Light => ThemeKind::Light,
            _ => ThemeKind::Dark,
        };
        let mut preset_cards = div().flex().gap_3().flex_wrap();
        for (index, preset) in ThemePreset::ALL.into_iter().enumerate() {
            let tokens = preset.theme(fluent_kind);
            let applied = self.preset == preset;
            let previewing = self.preview_preset == Some(preset);
            preset_cards = preset_cards.child(
                div()
                    .id(("settings-preset", index))
                    .role(Role::Button)
                    .aria_selected(previewing || (applied && self.preview_preset.is_none()))
                    .aria_label(SharedString::from(format!(
                        "Preview {} theme{}",
                        preset.label(),
                        if applied { " (applied)" } else { "" }
                    )))
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p_2()
                    .rounded(px(radius::CARD))
                    .cursor_pointer()
                    .border_1()
                    .when(
                        previewing || (applied && self.preview_preset.is_none()),
                        |el| el.border_color(rgb(accent())),
                    )
                    .when(
                        !previewing && !(applied && self.preview_preset.is_none()),
                        |el| el.border_color(stroke()),
                    )
                    .hover(|el| el.bg(rgb(raised())))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.preview_preset = Some(preset);
                        cx.notify();
                    }))
                    .child(
                        // Miniature of the preset: sidebar strip,
                        // surface card, text lines, accent dot.
                        div()
                            .flex()
                            .w(px(132.))
                            .h(px(76.))
                            .rounded(px(radius::CONTROL))
                            .overflow_hidden()
                            .bg(rgb(tokens.canvas))
                            .child(div().w(px(30.)).h_full().bg(rgb(tokens.sidebar)))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .flex_1()
                                    .p_2()
                                    .child(
                                        div()
                                            .h(px(7.))
                                            .w(px(56.))
                                            .rounded_full()
                                            .bg(rgb(tokens.text)),
                                    )
                                    .child(
                                        div()
                                            .h(px(7.))
                                            .w(px(78.))
                                            .rounded_full()
                                            .bg(rgb(tokens.text_muted)),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_1()
                                            .mt_1()
                                            .child(dot(tokens.accent, 9.))
                                            .child(
                                                div()
                                                    .h(px(7.))
                                                    .w(px(40.))
                                                    .rounded_full()
                                                    .bg(rgb(tokens.surface)),
                                            ),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_size(px(scaled(type_scale::BODY)))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(preset.label()),
                            )
                            .when(applied, |el| el.child(chip("Applied", success())))
                            .when(previewing && !applied, |el| {
                                el.child(chip("Previewing", info()))
                            }),
                    ),
            );
        }

        // Terminal scheme rows (issue #36): sample prompt rendered
        // in the scheme itself; same preview/apply contract.
        let mut scheme_rows = div().flex().flex_col().gap_2();
        for (index, scheme) in TerminalScheme::ALL.into_iter().enumerate() {
            let palette = scheme.palette();
            let applied = self.terminal_scheme == scheme;
            let previewing = self.preview_terminal == Some(scheme);
            scheme_rows = scheme_rows.child(
                div()
                    .id(("settings-terminal-scheme", index))
                    .role(Role::Button)
                    .aria_selected(previewing || (applied && self.preview_terminal.is_none()))
                    .aria_label(SharedString::from(format!(
                        "Preview {} terminal scheme{}",
                        scheme.label(),
                        if applied { " (applied)" } else { "" }
                    )))
                    .flex()
                    .items_center()
                    .gap_3()
                    .px_3()
                    .py_2()
                    .rounded(px(radius::CONTROL))
                    .cursor_pointer()
                    .border_1()
                    .bg(rgb(palette.background))
                    .when(
                        previewing || (applied && self.preview_terminal.is_none()),
                        |el| el.border_color(rgb(accent())),
                    )
                    .when(
                        !previewing && !(applied && self.preview_terminal.is_none()),
                        |el| el.border_color(stroke()),
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.preview_terminal = Some(scheme);
                        cx.notify();
                    }))
                    .child(
                        div()
                            .w(px(130.))
                            .flex_shrink_0()
                            .text_size(px(scaled(type_scale::BODY)))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(palette.text))
                            .child(scheme.label()),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .font_family(MONO_FONT)
                            .text_size(px(12.))
                            .child(div().text_color(rgb(palette.accent)).child("user@host:~$"))
                            .child(div().text_color(rgb(palette.text)).child("ls -la"))
                            .child(div().text_color(rgb(palette.ansi[4])).child("src/"))
                            .child(div().text_color(rgb(palette.ansi[2])).child("run.sh"))
                            .child(div().text_color(rgb(palette.muted)).child("# ok")),
                    )
                    .child(chip(
                        if scheme.is_light() { "Light" } else { "Dark" },
                        info(),
                    ))
                    .when(applied, |el| el.child(chip("Applied", success())))
                    .when(previewing && !applied, |el| {
                        el.child(chip("Previewing", info()))
                    }),
            );
        }

        let preview_actions = |cx: &mut Context<Self>| {
            div()
                .flex()
                .gap_2()
                .child(
                    action_button(
                        "settings-appearance-apply",
                        IconName::Check,
                        "Apply preview",
                        ButtonVariant::Primary,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Some(preset) = this.preview_preset.take() {
                            this.preset = preset;
                        }
                        if let Some(scheme) = this.preview_terminal.take() {
                            this.terminal_scheme = scheme;
                        }
                        this.save_appearance();
                        this.status_message = Some("Appearance applied".into());
                        cx.notify();
                    })),
                )
                .child(
                    action_button(
                        "settings-appearance-cancel",
                        IconName::X,
                        "Cancel preview",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.preview_preset = None;
                        this.preview_terminal = None;
                        cx.notify();
                    })),
                )
        };
        let previewing = self.preview_preset.is_some() || self.preview_terminal.is_some();

        // One simple Appearance box (sooz, 2026-12-28): mode,
        // preset, terminal scheme, glass and motion grouped in a
        // single card with label-left / control-right rows and one
        // preview footer. The Vault card stays separate below.
        let row = |label: &'static str, hint: &'static str| {
            div()
                .flex()
                .flex_col()
                .gap_1()
                .w(px(220.))
                .flex_shrink_0()
                .child(
                    div()
                        .text_size(px(scaled(type_scale::BODY)))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(label),
                )
                .child(
                    div()
                        .text_size(px(scaled(type_scale::META)))
                        .text_color(rgb(text_muted()))
                        .child(hint),
                )
        };
        let divider = || div().h(px(1.)).bg(stroke());

        let page = div()
            .flex()
            .flex_col()
            .gap_4()
            .p_6()
            .child(
                div()
                    .text_size(px(scaled(type_scale::TITLE)))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(self.t("Settings")),
            )
            .child(
                card()
                    .flex()
                    .flex_col()
                    .gap_4()
                    .p_5()
                    .max_w(px(820.))
                    .child(caption(self.t("Appearance")))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_4()
                            .child(row(
                                self.t("Mode"),
                                "Fluent preset follows this. Ctrl+Shift+L toggles.",
                            ))
                            .child(
                                div()
                                    .flex()
                                    .gap_2()
                                    .child(theme_btn(self.t("Dark"), ThemePref::Dark, cx))
                                    .child(theme_btn(self.t("Light"), ThemePref::Light, cx))
                                    .child(theme_btn(self.t("System"), ThemePref::System, cx)),
                            ),
                    )
                    .child(divider())
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .child(caption(self.t("Theme")))
                            .child(preset_cards),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .child(caption(self.t("Terminal colors")))
                            .child(scheme_rows),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_4()
                            .child(row(
                                self.t("Terminal font"),
                                "Falls back if the family is not installed.",
                            ))
                            .child(div().flex().flex_wrap().gap_2().children(
                                TerminalFont::ALL.into_iter().enumerate().map(|(index, font)| {
                                    let active = self.terminal_font == font;
                                    div()
                                        .id(("settings-terminal-font", index))
                                        .role(Role::Button)
                                        .aria_selected(active)
                                        .aria_label(font.label())
                                        .px(px(10.))
                                        .py(px(5.))
                                        .rounded(px(radius::CONTROL))
                                        .cursor_pointer()
                                        .font_family(font.family())
                                        .text_size(px(12.))
                                        .when(active, |el| {
                                            el.bg(rgb(accent_deep())).text_color(rgb(on_accent()))
                                        })
                                        .when(!active, |el| {
                                            el.bg(rgb(surface()))
                                                .border_1()
                                                .border_color(stroke())
                                                .text_color(rgb(text_secondary()))
                                                .hover(|el| el.bg(rgb(raised())))
                                        })
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.terminal_font = font;
                                            this.save_appearance();
                                            cx.notify();
                                        }))
                                        .child(font.label())
                                }),
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_4()
                            .child(row(
                                self.t("Terminal font size"),
                                "10–20 px; the PTY grid follows.",
                            ))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        icon_button(
                                            "settings-terminal-size-down",
                                            IconName::Minus,
                                            "Decrease terminal font size",
                                            28.,
                                        )
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.terminal_font_size =
                                                this.terminal_font_size.saturating_sub(1).max(10);
                                            this.save_appearance();
                                            cx.notify();
                                        })),
                                    )
                                    .child(
                                        div()
                                            .w(px(44.))
                                            .text_center()
                                            .text_size(px(scaled(type_scale::BODY)))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .child(format!("{} px", self.terminal_font_size)),
                                    )
                                    .child(
                                        icon_button(
                                            "settings-terminal-size-up",
                                            IconName::Plus,
                                            "Increase terminal font size",
                                            28.,
                                        )
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.terminal_font_size =
                                                (this.terminal_font_size + 1).min(20);
                                            this.save_appearance();
                                            cx.notify();
                                        })),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_4()
                            .child(row(
                                self.t("Terminal cursor"),
                                "Auto follows the remote program.",
                            ))
                            .child(div().flex().gap_2().children(
                                TerminalCursor::ALL.into_iter().enumerate().map(|(index, cursor)| {
                                    let active = self.terminal_cursor == cursor;
                                    div()
                                        .id(("settings-terminal-cursor", index))
                                        .role(Role::Button)
                                        .aria_selected(active)
                                        .aria_label(cursor.label())
                                        .px(px(10.))
                                        .py(px(5.))
                                        .rounded(px(radius::CONTROL))
                                        .cursor_pointer()
                                        .text_size(px(12.))
                                        .when(active, |el| {
                                            el.bg(rgb(accent_deep())).text_color(rgb(on_accent()))
                                        })
                                        .when(!active, |el| {
                                            el.bg(rgb(surface()))
                                                .border_1()
                                                .border_color(stroke())
                                                .text_color(rgb(text_secondary()))
                                                .hover(|el| el.bg(rgb(raised())))
                                        })
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.terminal_cursor = cursor;
                                            this.save_appearance();
                                            cx.notify();
                                        }))
                                        .child(cursor.label())
                                }),
                            )),
                    )
                    .child(divider())
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_4()
                            .child(row(
                                self.t("Glass"),
                                "Translucent chrome over a blurred backdrop (acrylic on Windows).",
                            ))
                            .child(switch(
                                "settings-glass",
                                "Glass material",
                                self.glass,
                                |s| {
                                    s.glass = !s.glass;
                                    s.save_appearance();
                                },
                                cx,
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_4()
                            .child(row(
                                self.t("UI scale"),
                                "Scales text and chrome; terminal has its own size.",
                            ))
                            .child(div().flex().gap_2().children(
                                [90_u8, 100, 110, 125].into_iter().enumerate().map(
                                    |(index, scale)| {
                                        let active = self.ui_scale == scale;
                                        div()
                                            .id(("settings-ui-scale", index))
                                            .role(Role::Button)
                                            .aria_selected(active)
                                            .aria_label(format!("UI scale {scale} percent"))
                                            .px(px(12.))
                                            .py(px(6.))
                                            .rounded(px(radius::CONTROL))
                                            .cursor_pointer()
                                            .text_size(px(12.5))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .when(active, |el| {
                                                el.bg(rgb(accent_deep()))
                                                    .text_color(rgb(on_accent()))
                                            })
                                            .when(!active, |el| {
                                                el.bg(rgb(surface()))
                                                    .border_1()
                                                    .border_color(stroke())
                                                    .text_color(rgb(text_secondary()))
                                                    .hover(|el| el.bg(rgb(raised())))
                                            })
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.ui_scale = scale;
                                                this.save_appearance();
                                                cx.notify();
                                            }))
                                            .child(format!("{scale}%"))
                                    },
                                ),
                            )),
                    )
                    .child(self.alert_threshold_row(
                        "CPU alert",
                        "Notify when a host's CPU stays above this.",
                        self.alert_cpu_percent,
                        |s, v| s.alert_cpu_percent = v,
                        cx,
                    ))
                    .child(self.alert_threshold_row(
                        "Memory alert",
                        "Notify when a host's memory stays above this.",
                        self.alert_memory_percent,
                        |s, v| s.alert_memory_percent = v,
                        cx,
                    ))
                    .child(self.alert_threshold_row(
                        "Disk alert",
                        "Notify when a host's fullest disk passes this.",
                        self.alert_disk_percent,
                        |s, v| s.alert_disk_percent = v,
                        cx,
                    ))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_4()
                            .child(row(
                                self.t("Reduce motion"),
                                "Stops chart flow; values still update.",
                            ))
                            .child(switch(
                                "settings-reduce-motion",
                                "Reduce motion",
                                self.reduced_motion,
                                |s| s.reduced_motion = !s.reduced_motion,
                                cx,
                            )),
                    )
                    .child(divider())
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_4()
                            .child(row(
                                self.t("Language"),
                                "Persian mirrors the chrome right-to-left; terminal and host data stay LTR.",
                            ))
                            .child(div().flex().gap_2().children(
                                Language::ALL.into_iter().enumerate().map(|(index, lang)| {
                                    let active = self.language == lang;
                                    div()
                                        .id(("settings-language", index))
                                        .role(Role::Button)
                                        .aria_selected(active)
                                        .aria_label(lang.label())
                                        .px(px(12.))
                                        .py(px(6.))
                                        .rounded(px(radius::CONTROL))
                                        .cursor_pointer()
                                        .text_size(px(12.5))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .when(active, |el| {
                                            el.bg(rgb(accent_deep())).text_color(rgb(on_accent()))
                                        })
                                        .when(!active, |el| {
                                            el.bg(rgb(surface()))
                                                .border_1()
                                                .border_color(stroke())
                                                .text_color(rgb(text_secondary()))
                                                .hover(|el| el.bg(rgb(raised())))
                                        })
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.language = lang;
                                            this.save_appearance();
                                            cx.notify();
                                        }))
                                        .child(lang.label())
                                }),
                            )),
                    )
                    .child(divider())
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_4()
                            .child(
                                div()
                                    .text_size(px(scaled(type_scale::META)))
                                    .text_color(rgb(text_muted()))
                                    .child(if previewing {
                                        "Previewing — apply to save, cancel to restore."
                                    } else {
                                        "Click a theme or terminal color to preview it live."
                                    }),
                            )
                            .when(previewing, |el| el.child(preview_actions(cx))),
                    ),
            )
            .child(self.shortcuts_card(cx))
            .child(self.vault_settings_card(cx))
            .child(self.audit_log_card())
            .child(self.ai_settings_card(cx))
            .child(self.update_settings_card(cx))
            .child(self.sync_settings_card(cx))
            .child(self.team_settings_card(cx));
        scroll_area(
            &self.scroll_state("settings-scroll"),
            div().flex_1().min_h(px(0.)).bg(canvas_bg()),
            page,
        )
    }

    /// Keyboard shortcuts page (issue #75), rendered from the
    /// single registry in `shortcuts.rs`, plus ssh_config
    /// export/import (audit section 3 parity item 8).
    fn shortcuts_card(&self, cx: &mut Context<Self>) -> Div {
        let mut card = card()
            .flex()
            .flex_col()
            .gap_2()
            .p_5()
            .max_w(px(820.))
            .child(caption(self.t("Keyboard shortcuts")))
            .child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child("Ctrl+/ opens this list from anywhere outside the terminal."),
            )
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(
                        action_button(
                            "settings-export-ssh-config",
                            IconName::Upload,
                            "Export ssh_config",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.export_ssh_config();
                            cx.notify();
                        })),
                    )
                    .child(
                        action_button(
                            "settings-export-putty",
                            IconName::Upload,
                            "Export PuTTY .reg",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.export_putty_reg();
                            cx.notify();
                        })),
                    )
                    .child(
                        action_button(
                            "settings-import-putty",
                            IconName::Download,
                            "Import PuTTY .reg",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.import_putty_reg();
                            cx.notify();
                        })),
                    )
                    .child(
                        action_button(
                            "settings-import-ssh-config",
                            IconName::Download,
                            "Import ~/.ssh/config",
                            ButtonVariant::Secondary,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.import_ssh_config();
                            cx.notify();
                        })),
                    ),
            );
        let mut last_category = "";
        for (category, keys, action) in crate::shortcuts::SHORTCUTS {
            if *category != last_category {
                last_category = category;
                card = card.child(div().pt_2().child(caption(category)));
            }
            card = card.child(
                div()
                    .flex()
                    .items_center()
                    .gap_4()
                    .py(px(3.))
                    .child(
                        div().w(px(220.)).flex_shrink_0().child(
                            div()
                                .flex()
                                .px(px(8.))
                                .py(px(2.))
                                .rounded(px(6.))
                                .bg(rgb(inset()))
                                .border_1()
                                .border_color(stroke())
                                .font_family(MONO_FONT)
                                .text_size(px(11.5))
                                .child(*keys),
                        ),
                    )
                    .child(
                        div()
                            .text_size(px(scaled(type_scale::BODY)))
                            .text_color(rgb(text_secondary()))
                            .child(*action),
                    ),
            );
        }
        card
    }

    fn vault_settings_card(&self, cx: &mut Context<Self>) -> Div {
        let mut card = card()
            .flex()
            .flex_col()
            .gap_3()
            .p_4()
            .child(caption("Vault"));
        let Some(vault) = &self.vault else {
            return card.child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child("Vault is locked."),
            );
        };
        let current = vault.data.settings.auto_lock_minutes;
        let options: [(Option<u32>, &str); 5] = [
            (None, "Never"),
            (Some(5), "5 min"),
            (Some(15), "15 min"),
            (Some(30), "30 min"),
            (Some(60), "60 min"),
        ];
        let mut chips = div().flex().gap_2();
        for (index, (value, label)) in options.into_iter().enumerate() {
            let active = current == value;
            chips = chips.child(
                div()
                    .id(("settings-auto-lock", index))
                    .role(Role::Button)
                    .aria_selected(active)
                    .aria_label(SharedString::from(format!("Auto-lock {label}")))
                    .px(px(12.))
                    .py(px(6.))
                    .rounded(px(radius::CONTROL))
                    .cursor_pointer()
                    .text_size(px(12.5))
                    .font_weight(FontWeight::SEMIBOLD)
                    .when(active, |el| {
                        el.bg(rgb(accent_deep())).text_color(rgb(on_accent()))
                    })
                    .when(!active, |el| {
                        el.bg(rgb(surface()))
                            .border_1()
                            .border_color(stroke())
                            .text_color(rgb(text_secondary()))
                            .hover(|el| el.bg(rgb(raised())))
                    })
                    .when(active, |el| el.hover(|el| el.bg(rgb(accent_hover()))))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(vault) = &mut this.vault {
                            vault.data.settings.auto_lock_minutes = value;
                        }
                        this.save_vault();
                        this.last_activity = Instant::now();
                        this.status_message = Some(match value {
                            Some(minutes) => {
                                format!("Vault will auto-lock after {minutes} idle minutes")
                            }
                            None => "Vault auto-lock off".into(),
                        });
                        cx.notify();
                    }))
                    .child(label),
            );
        }
        card = card
            .child(
                div()
                    .text_size(px(scaled(type_scale::BODY)))
                    .child("Auto-lock after inactivity"),
            )
            .child(chips)
            .child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child(format!(
                        "Encrypted vault file: {}. You stay signed in across restarts until you lock (Ctrl+L), which logs this device out; the session secret lives in the OS credential store, never a plain file.",
                        self.vault_path.display()
                    )),
            )
            .child(
                div()
                    .text_size(px(scaled(type_scale::META)))
                    .text_color(rgb(text_muted()))
                    .child(self.biometric_status_line()),
            )
            .child(
                div()
                    .id("settings-stay-signed-in")
                    .role(Role::Button)
                    .aria_label("Stay signed in on this device")
                    .aria_selected(self.stay_signed_in)
                    .flex()
                    .items_center()
                    .gap_2()
                    .cursor_pointer()
                    .text_size(px(scaled(type_scale::BODY)))
                    .rounded(px(radius::CONTROL))
                    .px_2()
                    .py_1()
                    .on_click(cx.listener(|this, _, _, cx| {
                        let on = !this.stay_signed_in;
                        this.set_stay_signed_in(on);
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
                            .border_color(stroke_strong())
                            .when(self.stay_signed_in, |el| {
                                el.bg(rgb(accent_deep()))
                                    .child(icon(IconName::Check, 13., on_accent()))
                            }),
                    )
                    .child("Stay signed in on this device"),
            )
            .child(
                div().flex().child(
                    action_button(
                        "settings-lock-vault",
                        IconName::Lock,
                        "Lock vault now (log out)",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.lock_vault();
                        this.status_message = Some("Vault locked".into());
                        cx.notify();
                    })),
                ),
            );
        card
    }
}
