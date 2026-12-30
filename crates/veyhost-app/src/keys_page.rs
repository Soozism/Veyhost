//! Keys page, split out of the `forms.rs` god object (issue
//! #79). Rendering only; all state stays on `Shell`.

use gpui::{Context, Div, FontWeight, SharedString, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;
use veyhost_store::{
    auth_label, identity_certificate_info, identity_public_key, identity_security_key_info,
};

use crate::components::*;
use crate::shell::{Confirm, Shell};
use crate::theme::*;

impl Shell {
    // ---------- Keys page ----------

    pub(crate) fn keys_page(&self, cx: &mut Context<Self>) -> Div {
        // min_w(0): long unbreakable public-key lines must truncate
        // inside the pane, never push the page past the window edge.
        let page = div()
            .flex_1()
            .min_w(px(0.))
            .flex()
            .flex_col()
            .gap_4()
            .p_6()
            .bg(canvas_bg())
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_size(px(scaled(type_scale::TITLE)))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child("Keys"),
                            )
                            .child(
                                div()
                                    .text_size(px(scaled(type_scale::META)))
                                    .text_color(rgb(text_muted()))
                                    .child(
                                        "Reusable SSH identities, stored only inside your encrypted vault.",
                                    ),
                            ),
                    )
                    .child(
                        action_button("keys-add-identity", IconName::Plus, "Add identity", ButtonVariant::Primary)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.open_add_identity();
                                cx.notify();
                            })),
                    ),
            );

        let Some(vault) = &self.vault else {
            return page.child(
                div()
                    .text_size(px(scaled(type_scale::BODY)))
                    .text_color(rgb(text_muted()))
                    .child("Unlock your vault to see identities."),
            );
        };
        if vault.data.identities.is_empty() {
            return page.child(
                card()
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap_2()
                    .p_6()
                    .child(icon(IconName::KeyRound, 32., text_faint()))
                    .child(
                        div()
                            .text_size(px(15.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("No identities yet"),
                    )
                    .child(
                        div()
                            .text_size(px(scaled(type_scale::BODY)))
                            .text_color(rgb(text_muted()))
                            .child(
                                "Add a password, import a private key or certificate, use a FIDO2 security key, or generate an Ed25519 keypair.",
                            ),
                    ),
            );
        }

        let mut list = div().flex().flex_col().min_w(px(0.)).gap_2();
        for identity in &vault.data.identities {
            let id = identity.id;
            let public = identity_public_key(identity);
            let used_by = vault.data.hosts_using_identity(id);
            let mut row = card()
                .flex()
                .items_center()
                .gap_3()
                .px_4()
                .py_3()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_center()
                        .size(px(38.))
                        .rounded(px(radius::CARD))
                        .bg(tint(accent(), 0.14))
                        .child(icon(IconName::KeyRound, 18., accent())),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_w(px(0.))
                        .gap(px(1.))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(
                                    div()
                                        .text_size(px(scaled(type_scale::BODY_STRONG)))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child(identity.name.clone()),
                                )
                                .child(chip(auth_label(identity), info()))
                                .children(
                                    vault
                                        .data
                                        .team_badge(identity.vault_id)
                                        .map(|badge| chip(badge, warning())),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(12.))
                                .text_color(rgb(text_muted()))
                                .truncate()
                                .child(match &public {
                                    Some(public) => format!("{} · {public}", identity.username),
                                    None => format!(
                                        "{} · used by {used_by} host{}",
                                        identity.username,
                                        if used_by == 1 { "" } else { "s" }
                                    ),
                                })
                                .children(identity_certificate_info(identity).map(|info| {
                                    div()
                                        .text_size(px(12.))
                                        .text_color(rgb(text_muted()))
                                        .truncate()
                                        .child(format!(
                                            "{} · CA {}",
                                            info.summary(),
                                            info.ca_fingerprint
                                        ))
                                }))
                                .children(identity_security_key_info(identity).map(|info| {
                                    div()
                                        .text_size(px(12.))
                                        .text_color(rgb(warning()))
                                        .truncate()
                                        .child(format!(
                                            "{} · signs via ssh-agent + touch (hardware pending)",
                                            info.summary()
                                        ))
                                })),
                        ),
                );
            if let Some(public) = public {
                row = row.child(
                    action_button(
                        SharedString::from(format!("identity-copy-public-{id}")),
                        IconName::Copy,
                        "Copy public key",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        cx.write_to_clipboard(gpui::ClipboardItem::new_string(public.clone()));
                        this.status_message = Some("Public key copied".into());
                        cx.notify();
                    })),
                );
            }
            if vault.data.can_edit_vault(identity.vault_id) {
                row = row
                    .child(
                        row_action(
                            SharedString::from(format!("identity-edit-{id}")),
                            IconName::Pencil,
                            "Edit identity",
                            false,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.open_edit_identity(id);
                            cx.notify();
                        })),
                    )
                    .child(
                        row_action(
                            SharedString::from(format!("identity-delete-{id}")),
                            IconName::Trash,
                            "Delete identity",
                            true,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let Some(vault) = &this.vault
                                && let Some(identity) = vault.data.identity(Some(id))
                            {
                                this.confirm =
                                    Some(Confirm::DeleteIdentity(id, identity.name.clone()));
                            }
                            cx.notify();
                        })),
                    );
            }
            list = list.child(row);
        }
        page.child(scroll_area(
            &self.scroll_state("identity-list"),
            div().flex_1().min_h(px(0.)).min_w(px(0.)),
            list,
        ))
    }
}
