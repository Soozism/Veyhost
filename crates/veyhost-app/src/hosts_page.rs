//! New-tab page (Termius-inspired, our Fluent/Argus language):
//! a centered search over hosts and open tabs, with recent
//! connections from real vault data underneath.
//!
//! Tab model (see `docs/design.md`): there is still ONE session
//! tab strip — in the title bar, or the slim bar in focus mode.
//! The "+" in that strip opens this page as a pseudo-tab in the
//! same strip ("New tab" chip with its own close button); the
//! page replaces the host workspace in the main area while it is
//! open. Picking a host connects (a real session tab takes its
//! place), picking an open tab switches to it, and Escape (or
//! the chip's ×) returns to whatever was showing before. No
//! second tab row is introduced anywhere.

use gpui::{Context, Div, FontWeight, Role, SharedString, Stateful, div, prelude::*, px, rgb};
use gpui_kit_assets::IconName;
use uuid::Uuid;

use crate::components::*;
use crate::session::SessionState;
use crate::shell::{MainView, Shell, Tab};
use crate::theme::*;

/// One selectable row on the new-tab page.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum NewTabItem {
    /// An open real SSH session tab.
    Session(u64),
    /// An open demo host tab (index into the demo hosts).
    DemoSession(usize),
    /// A real vault host: Enter/click connects.
    Host(Uuid),
    /// A demo host: Enter/click opens its demo workspace.
    DemoHost(usize),
}

/// A rendered row: the item plus everything the row shows, so
/// rendering never re-derives identity from a label.
pub(crate) struct NewTabRow {
    pub item: NewTabItem,
    pub section: &'static str,
    pub name: String,
    pub detail: String,
    /// Vault/group label on the right ("Personal · Production").
    pub origin: String,
    pub meta: Option<String>,
    pub connected: bool,
}

/// Human relative time for the recents list ("5m ago"). Pure so
/// it is unit-testable; future timestamps (clock skew) read as
/// "just now" instead of a negative age.
pub(crate) fn relative_time(
    at: chrono::DateTime<chrono::Utc>,
    now: chrono::DateTime<chrono::Utc>,
) -> String {
    let secs = (now - at).num_seconds();
    if secs < 60 {
        "just now".into()
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else if secs < 86_400 {
        format!("{}h ago", secs / 3600)
    } else if secs < 86_400 * 30 {
        format!("{}d ago", secs / 86_400)
    } else {
        at.format("%Y-%m-%d").to_string()
    }
}

/// Move a keyboard selection inside `len` rows, clamped at both
/// ends (no wrap: the list is short and wrap surprises).
pub(crate) fn move_selection(current: usize, delta: isize, len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    (current as isize + delta).clamp(0, len as isize - 1) as usize
}

impl Shell {
    /// Open the new-tab page from the "+" in the one tab strip
    /// (title bar or focus slim bar) or Ctrl+T / Ctrl+Shift+K.
    /// Focus mode stays armed underneath, so Escape returns to
    /// the fullscreen terminal it came from.
    pub fn open_new_tab(&mut self, window: &mut gpui::Window, cx: &mut Context<Self>) {
        if self.gate_visible() {
            return;
        }
        if self.main_view != MainView::NewTab {
            self.prev_view = self.main_view;
        }
        self.main_view = MainView::NewTab;
        self.new_tab_query.clear();
        self.new_tab_selected = 0;
        self.notifications_open = false;
        let handle = self.new_tab_focus.clone();
        window.focus(&handle, cx);
        cx.notify();
    }

    /// Close the new-tab page and return to the previous view.
    pub fn close_new_tab(&mut self, window: &mut gpui::Window, cx: &mut Context<Self>) {
        self.main_view = self.prev_view;
        self.new_tab_query.clear();
        self.new_tab_selected = 0;
        // focus_active() is false while the page is open by
        // design; the armed flag is what Escape returns to.
        if self.focus_mode && self.tab == Tab::Terminal && self.active_session().is_some() {
            let handle = self.term_focus.clone();
            window.focus(&handle, cx);
        } else {
            window.focus(&self.root_focus, cx);
        }
        cx.notify();
    }

    fn vault_label(&self) -> String {
        if self.demo {
            "Demo data".into()
        } else {
            self.vault
                .as_ref()
                .map(|v| v.data.vault.name.clone())
                .unwrap_or_else(|| "Vault".into())
        }
    }

    /// Rows for the current query. Empty query: recent
    /// connections (real `last_connected_at`, most recent
    /// first), or — when nothing has connected yet — every host
    /// under an honest label. With a query: matching open tabs
    /// first, then matching hosts (name/address/user/tags/group).
    pub(crate) fn new_tab_rows(&self) -> Vec<NewTabRow> {
        let query = self.new_tab_query.trim().to_lowercase();
        let hosts = self.hosts();
        let now = chrono::Utc::now();
        let mut rows = Vec::new();

        if !query.is_empty() {
            if self.demo {
                for &i in &self.sessions {
                    if let Some(host) = hosts.get(i)
                        && (host.name.to_lowercase().contains(&query)
                            || host.address.to_lowercase().contains(&query))
                    {
                        rows.push(NewTabRow {
                            item: NewTabItem::DemoSession(i),
                            section: "Open tabs",
                            name: host.name.clone(),
                            detail: host.address.clone(),
                            origin: format!("Demo data · {}", host.group),
                            meta: Some("Open tab".into()),
                            connected: host.online,
                        });
                    }
                }
            } else {
                for session in &self.term_sessions {
                    let title = session.title.clone().unwrap_or_default();
                    if session.host_name.to_lowercase().contains(&query)
                        || title.to_lowercase().contains(&query)
                        || session.address_label.to_lowercase().contains(&query)
                    {
                        rows.push(NewTabRow {
                            item: NewTabItem::Session(session.id),
                            section: "Open tabs",
                            name: session.host_name.clone(),
                            detail: session.address_label.clone(),
                            origin: self.vault_label(),
                            meta: Some(format!("Open tab · {}", session.state.label())),
                            connected: session.state == SessionState::Connected,
                        });
                    }
                }
            }
        }

        let host_row = |host: &crate::shell::HostInfo, section: &'static str| NewTabRow {
            item: match host.id {
                Some(id) => NewTabItem::Host(id),
                None => NewTabItem::DemoHost(
                    hosts.iter().position(|h| h.name == host.name).unwrap_or(0),
                ),
            },
            section,
            name: host.name.clone(),
            detail: if host.demo {
                host.address.clone()
            } else if host.username.is_empty() {
                format!("ssh {}:{}", host.address, host.port)
            } else {
                format!("ssh {}@{}:{}", host.username, host.address, host.port)
            },
            origin: format!("{} · {}", self.vault_label(), host.group),
            meta: host.last_connected_at.map(|at| relative_time(at, now)),
            connected: host.online,
        };

        if query.is_empty() {
            if self.demo {
                for host in &hosts {
                    rows.push(host_row(host, "Demo hosts"));
                }
            } else if let Some(vault) = &self.vault {
                let recents = vault.data.recent_hosts(8);
                if recents.is_empty() {
                    // Honest fallback: no connection history yet,
                    // so show every host and say so in the label.
                    for host in &hosts {
                        rows.push(host_row(host, "All hosts — no connections yet"));
                    }
                } else {
                    for recent in recents {
                        if let Some(host) = hosts.iter().find(|h| h.id == Some(recent.id)) {
                            rows.push(host_row(host, "Recent connections"));
                        }
                    }
                }
            }
        } else {
            for host in hosts.iter().filter(|h| {
                h.name.to_lowercase().contains(&query)
                    || h.address.to_lowercase().contains(&query)
                    || h.username.to_lowercase().contains(&query)
                    || h.group.to_lowercase().contains(&query)
                    || h.tags.iter().any(|t| t.to_lowercase().contains(&query))
            }) {
                rows.push(host_row(host, "Hosts"));
            }
        }
        rows
    }

    /// Activate the selected (or clicked) row: connect a host,
    /// switch to an open tab, open a demo workspace.
    pub(crate) fn activate_new_tab_item(
        &mut self,
        item: NewTabItem,
        window: &mut gpui::Window,
        cx: &mut Context<Self>,
    ) {
        match item {
            NewTabItem::Host(host_id) => {
                // connect_host moves to the workspace when the
                // session spawns; a password prompt keeps this
                // page behind the dialog until it resolves.
                self.connect_host(host_id, window, cx);
            }
            NewTabItem::Session(id) => {
                self.active_session = Some(id);
                self.nav = 0;
                self.tab = Tab::Terminal;
                self.main_view = MainView::Workspace;
                if let Some(session) = self.active_session() {
                    let host_id = session.host_id;
                    if let Some(i) = self.hosts().iter().position(|h| h.id == Some(host_id)) {
                        self.host = i;
                    }
                }
                let handle = self.term_focus.clone();
                window.focus(&handle, cx);
            }
            NewTabItem::DemoSession(i) | NewTabItem::DemoHost(i) => {
                self.host = i.min(self.hosts().len().saturating_sub(1));
                if !self.sessions.contains(&self.host) {
                    self.sessions.push(self.host);
                }
                self.nav = 0;
                self.tab = Tab::Terminal;
                self.main_view = MainView::Workspace;
                self.status_message = Some("Demo host — sample data, no real connection".into());
                window.focus(&self.root_focus, cx);
            }
        }
        cx.notify();
    }

    pub(crate) fn new_tab_page(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let rows = self.new_tab_rows();
        let selected = self.new_tab_selected.min(rows.len().saturating_sub(1));
        let hosts_empty = self.hosts().is_empty();

        // Centered column: search is the one focal point, the
        // list underneath is quiet (design review: hierarchy
        // first, accent spent on selection + primary action).
        let mut column = div()
            .flex()
            .flex_col()
            .w_full()
            .max_w(px(640.))
            .gap_3()
            .child(
                div()
                    .flex()
                    .items_baseline()
                    .gap_3()
                    .child(
                        div()
                            .text_size(px(type_scale::TITLE))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("New tab"),
                    )
                    .child(
                        div()
                            .text_size(px(type_scale::META))
                            .text_color(rgb(text_muted()))
                            .child("Search hosts or open tabs, Enter connects"),
                    ),
            )
            .child(focus_ring(
                div()
                    .id("new-tab-search")
                    .role(Role::TextInput)
                    .aria_label("Search hosts or tabs")
                    .flex()
                    .items_center()
                    .gap_2()
                    .h(px(44.))
                    .px_3()
                    .rounded(px(radius::CARD))
                    .bg(rgb(inset()))
                    .border_1()
                    .border_color(stroke_strong())
                    .text_size(px(14.))
                    .cursor_pointer()
                    .child(icon(IconName::Search, 16., text_muted()))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.))
                            .truncate()
                            .when(self.new_tab_query.is_empty(), |el| {
                                el.text_color(rgb(placeholder()))
                                    .child("Search hosts or tabs")
                            })
                            .when(!self.new_tab_query.is_empty(), |el| {
                                el.text_color(rgb(text())).child(self.new_tab_query.clone())
                            }),
                    )
                    .child(
                        div()
                            .px(px(6.))
                            .py(px(1.))
                            .rounded(px(5.))
                            .bg(pressed())
                            .text_size(px(10.5))
                            .text_color(rgb(text_secondary()))
                            .child("Ctrl K"),
                    ),
                &self.new_tab_focus,
            ));

        if hosts_empty && rows.is_empty() {
            column = column.child(
                card()
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap_2()
                    .px_5()
                    .py_5()
                    .child(icon(IconName::Server, 28., text_faint()))
                    .child(
                        div()
                            .text_size(px(type_scale::BODY_STRONG))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("No hosts yet"),
                    )
                    .child(
                        div()
                            .text_size(px(type_scale::BODY))
                            .text_color(rgb(text_muted()))
                            .text_center()
                            .child(
                                "Add your first host and it will appear here under Recent connections after you connect.",
                            ),
                    ),
            );
        } else if rows.is_empty() {
            column = column.child(
                div()
                    .px_2()
                    .py_4()
                    .text_size(px(type_scale::BODY))
                    .text_color(rgb(text_muted()))
                    .child(format!(
                        "No hosts or open tabs match “{}”.",
                        self.new_tab_query.trim()
                    )),
            );
        } else {
            let mut list = div()
                .id("new-tab-results")
                .role(Role::List)
                .aria_label("Hosts and open tabs")
                .flex()
                .flex_col()
                .gap_1();
            let mut last_section = "";
            for (i, row) in rows.into_iter().enumerate() {
                if row.section != last_section {
                    last_section = row.section;
                    list = list.child(div().px_2().pt_2().pb_1().child(caption(row.section)));
                }
                let item = row.item;
                let is_selected = i == selected;
                let row_id = match item {
                    NewTabItem::Session(id) => SharedString::from(format!("new-tab-session-{id}")),
                    NewTabItem::DemoSession(i) => {
                        SharedString::from(format!("new-tab-demo-session-{i}"))
                    }
                    NewTabItem::Host(id) => SharedString::from(format!("new-tab-host-{id}")),
                    NewTabItem::DemoHost(i) => SharedString::from(format!("new-tab-demo-host-{i}")),
                };
                list = list.child(
                    div()
                        .id(row_id)
                        .role(Role::ListItem)
                        .aria_label(SharedString::from(format!("{} {}", row.name, row.detail)))
                        .relative()
                        .flex()
                        .items_center()
                        .gap_3()
                        .px_3()
                        .py_2()
                        .rounded(px(radius::CARD))
                        .cursor_pointer()
                        .when(is_selected, |el| el.bg(selection()))
                        .hover(|el| el.bg(hover()))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.new_tab_selected = i;
                            this.activate_new_tab_item(item, window, cx);
                        }))
                        .when(is_selected, |el| {
                            el.child(
                                div()
                                    .absolute()
                                    .left(px(0.))
                                    .top(px(8.))
                                    .w(px(3.))
                                    .h(px(32.))
                                    .rounded_full()
                                    .bg(rgb(accent())),
                            )
                        })
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_center()
                                .size(px(36.))
                                .flex_shrink_0()
                                .rounded(px(radius::CONTROL))
                                .bg(tint(accent(), 0.14))
                                .border_1()
                                .border_color(tint(accent(), 0.3))
                                .child(icon(IconName::Server, 18., accent())),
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
                                                .text_size(px(type_scale::BODY_STRONG))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .truncate()
                                                .child(row.name.clone()),
                                        )
                                        .when(row.connected, |el| {
                                            el.child(chip("● Connected", success()))
                                        }),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.5))
                                        .text_color(rgb(text_muted()))
                                        .truncate()
                                        .child(row.detail.clone()),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .items_end()
                                .flex_shrink_0()
                                .gap(px(1.))
                                .child(
                                    div()
                                        .text_size(px(11.5))
                                        .text_color(rgb(text_secondary()))
                                        .child(row.origin.clone()),
                                )
                                .when_some(row.meta.clone(), |el, meta| {
                                    el.child(
                                        div()
                                            .text_size(px(11.))
                                            .text_color(rgb(text_faint()))
                                            .child(meta),
                                    )
                                }),
                        ),
                );
            }
            column = column.child(list);
        }

        column = column.child(
            div()
                .flex()
                .flex_wrap()
                .gap_2()
                .pt_2()
                .child(
                    action_button(
                        "new-tab-add-host",
                        IconName::Plus,
                        "Add host",
                        ButtonVariant::Primary,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.open_add_host();
                        cx.notify();
                    })),
                )
                .child(
                    action_button(
                        "new-tab-import-ssh-config",
                        IconName::Download,
                        "Import from ~/.ssh/config",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.status_message =
                            Some("ssh config import arrives with issue #2".into());
                        cx.notify();
                    })),
                )
                .child(div().flex_1())
                .child(
                    div()
                        .flex()
                        .items_center()
                        .text_size(px(11.5))
                        .text_color(rgb(text_faint()))
                        .child("↑↓ select · Enter connect · Esc back"),
                ),
        );

        div()
            .id("new-tab-page")
            .flex_1()
            .min_w(px(0.))
            .overflow_y_scroll()
            .bg(rgb(canvas()))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .px_5()
                    .pt(px(72.))
                    .pb_5()
                    .child(column),
            )
    }
}

// ---------- hosts page: grid/list + quick-connect ----------
//
// Termius-inspired layout in our Fluent/Argus language: a card
// grid (or list) of hosts in the main area, a top field that
// both finds a host and quick-connects to `ssh user@hostname`,
// and the sidebar list kept for quick switching. Selecting a
// card never connects; double-click, Enter or the Connect
// button does. Edit/delete live on the card, delete confirms.

impl Shell {
    /// Hosts matching the quick field as a filter. An explicit
    /// ssh target (`user@host`, `ssh …`) is not a filter — the
    /// full list stays and the hint line names the target.
    pub(crate) fn hosts_page_filtered(&self) -> Vec<(usize, crate::shell::HostInfo)> {
        let hosts = self.hosts();
        let query = self.quick_query.trim().to_lowercase();
        if query.is_empty()
            || veyhost_store::parse_quick_connect(&self.quick_query)
                .is_ok_and(|target| target.explicit)
        {
            return hosts.into_iter().enumerate().collect();
        }
        hosts
            .into_iter()
            .enumerate()
            .filter(|(_, h)| {
                h.name.to_lowercase().contains(&query)
                    || h.address.to_lowercase().contains(&query)
                    || h.username.to_lowercase().contains(&query)
                    || h.group.to_lowercase().contains(&query)
                    || h.tags.iter().any(|t| t.to_lowercase().contains(&query))
            })
            .collect()
    }

    /// Grid/list toggle: persisted inside the encrypted vault
    /// settings for real hosts; demo keeps it session-only.
    pub(crate) fn set_hosts_view(&mut self, view: veyhost_store::HostsView) {
        self.hosts_view = view;
        if let Some(vault) = &mut self.vault {
            vault.data.settings.hosts_view = view;
            self.save_vault();
        }
    }

    /// Connect the host at `index` in `hosts()` (real connect,
    /// or open the demo workspace — never a fake connection).
    pub(crate) fn connect_host_index(
        &mut self,
        index: usize,
        window: &mut gpui::Window,
        cx: &mut Context<Self>,
    ) {
        let Some(host) = self.hosts().into_iter().nth(index) else {
            return;
        };
        self.host = index;
        match host.id {
            Some(host_id) => self.connect_host(host_id, window, cx),
            None => {
                if !self.sessions.contains(&index) {
                    self.sessions.push(index);
                }
                self.nav = 0;
                self.tab = Tab::Terminal;
                self.main_view = MainView::Workspace;
                self.status_message = Some("Demo host — sample data, no real connection".into());
            }
        }
        cx.notify();
    }

    /// Enter / Connect button in the quick field. A bare word
    /// filters first: Enter connects the first match, and only
    /// quick-connects (creating the host) when nothing matches.
    /// An explicit target (`user@host`, `ssh …`, `host:port`)
    /// always quick-connects, reusing an identical saved host.
    /// Validation errors are inline; nothing fakes success.
    pub(crate) fn submit_quick_connect(
        &mut self,
        window: &mut gpui::Window,
        cx: &mut Context<Self>,
    ) {
        let query = self.quick_query.trim().to_string();
        if query.is_empty() {
            self.quick_error = Some("Type a host name or ssh user@hostname.".into());
            cx.notify();
            return;
        }
        let target = match veyhost_store::parse_quick_connect(&query) {
            Ok(target) => target,
            Err(error) => {
                // Not a target at all: maybe it filters to a host.
                if let Some((index, _)) = self.hosts_page_filtered().first() {
                    let index = *index;
                    self.quick_query.clear();
                    self.quick_error = None;
                    self.connect_host_index(index, window, cx);
                } else {
                    self.quick_error = Some(error);
                    cx.notify();
                }
                return;
            }
        };
        if !target.explicit
            && let Some((index, _)) = self.hosts_page_filtered().first()
        {
            let index = *index;
            self.quick_query.clear();
            self.quick_error = None;
            self.connect_host_index(index, window, cx);
            return;
        }
        if self.demo {
            self.quick_error = Some(
                "Demo data is on — turn it off and unlock your vault to quick-connect.".into(),
            );
            cx.notify();
            return;
        }
        let Some(vault) = &mut self.vault else {
            self.quick_error = Some("Unlock your vault first.".into());
            cx.notify();
            return;
        };
        if let Some(host_id) = vault.data.host_for_quick_connect(&target) {
            self.quick_query.clear();
            self.quick_error = None;
            self.status_message = Some(format!("Connecting to saved host {}", target.label()));
            self.connect_host(host_id, window, cx);
            cx.notify();
            return;
        }
        // New host with sensible defaults; the connect flow then
        // asks for a password (with save-to-vault) because no
        // credential is stored yet.
        let draft = veyhost_store::HostDraft {
            name: target.hostname.clone(),
            hostname: target.hostname.clone(),
            port: target.port.to_string(),
            username: target.username.clone().unwrap_or_default(),
            group: String::new(),
            tags: String::new(),
            identity_id: None,
        };
        match vault.data.add_host(&draft) {
            Ok(host_id) => {
                self.save_vault();
                self.quick_query.clear();
                self.quick_error = None;
                self.status_message = Some(format!(
                    "Saved host {} to your vault — connecting",
                    target.label()
                ));
                self.connect_host(host_id, window, cx);
            }
            Err(error) => {
                self.quick_error = Some(error.to_string());
            }
        }
        cx.notify();
    }

    fn hosts_view_toggle(&self, cx: &mut Context<Self>) -> Div {
        let mut toggle = div()
            .flex()
            .items_center()
            .gap_1()
            .p_1()
            .rounded(px(10.))
            .bg(rgb(inset()))
            .border_1()
            .border_color(stroke());
        for (view, label, ic, id) in [
            (
                veyhost_store::HostsView::Grid,
                "Grid",
                IconName::Columns2,
                "hosts-view-grid",
            ),
            (
                veyhost_store::HostsView::List,
                "List",
                IconName::List,
                "hosts-view-list",
            ),
        ] {
            let active = self.hosts_view == view;
            toggle = toggle.child(
                div()
                    .id(id)
                    .role(Role::Button)
                    .aria_label(SharedString::from(format!("{label} view")))
                    .flex()
                    .items_center()
                    .gap_2()
                    .px(px(10.))
                    .py(px(5.))
                    .rounded(px(7.))
                    .cursor_pointer()
                    .text_size(px(12.5))
                    .font_weight(if active {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::NORMAL
                    })
                    .text_color(rgb(if active { text() } else { text_muted() }))
                    .when(active, |el| {
                        el.bg(rgb(raised()))
                            .border_1()
                            .border_color(stroke_strong())
                    })
                    .hover(|el| el.bg(rgb(surface())))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.set_hosts_view(view);
                        cx.notify();
                    }))
                    .child(icon(ic, 15., if active { accent() } else { text_muted() }))
                    .child(label),
            );
        }
        toggle
    }

    fn host_card(
        &self,
        cx: &mut Context<Self>,
        index: usize,
        host: &crate::shell::HostInfo,
        list: bool,
    ) -> Stateful<Div> {
        let selected = index == self.host;
        let now = chrono::Utc::now();
        let card_id = match host.id {
            Some(id) => SharedString::from(format!("hosts-card-{id}")),
            None => SharedString::from(format!("hosts-card-demo-{index}")),
        };
        let connect_id = match host.id {
            Some(id) => SharedString::from(format!("hosts-card-connect-{id}")),
            None => SharedString::from(format!("hosts-card-connect-demo-{index}")),
        };
        let detail = if host.demo {
            format!("ssh {}", host.address)
        } else if host.username.is_empty() {
            format!("ssh {}:{}", host.address, host.port)
        } else {
            format!("ssh {}@{}:{}", host.username, host.address, host.port)
        };
        if list {
            // Compact single-row list variant: same identity and
            // actions, one alignment spine, no card stacking.
            let mut row = div()
                .id(card_id)
                .role(Role::ListItem)
                .aria_label(SharedString::from(format!("{} {}", host.name, detail)))
                .flex()
                .items_center()
                .gap_3()
                .w_full()
                .px_3()
                .py_2()
                .rounded(px(radius::CARD))
                .cursor_pointer()
                .bg(rgb(surface()))
                .border_1()
                .border_color(if selected && self.hosts_grid_focused {
                    rgb(focus_ring_color())
                } else if selected {
                    tint(accent(), 0.55)
                } else {
                    stroke()
                })
                .when(selected, |el| el.bg(selection()))
                .hover(|el| el.bg(hover()))
                .on_click(
                    cx.listener(move |this, event: &gpui::ClickEvent, window, cx| {
                        this.host = index;
                        if event.click_count() >= 2 {
                            this.connect_host_index(index, window, cx);
                        }
                        cx.notify();
                    }),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_center()
                        .size(px(36.))
                        .flex_shrink_0()
                        .rounded(px(radius::CONTROL))
                        .bg(tint(accent(), 0.14))
                        .border_1()
                        .border_color(tint(accent(), 0.3))
                        .child(icon(IconName::Server, 18., accent())),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .w(px(240.))
                        .min_w(px(0.))
                        .gap(px(1.))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(
                                    div()
                                        .text_size(px(type_scale::BODY_STRONG))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .truncate()
                                        .child(host.name.clone()),
                                )
                                .when(host.online, |el| el.child(chip("● Connected", success()))),
                        )
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(rgb(text_muted()))
                                .truncate()
                                .child(detail.clone()),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap_1()
                        .flex_1()
                        .min_w(px(0.))
                        .child(chip(host.group.clone(), info()))
                        .children(host.tags.iter().map(|tag| chip(tag.clone(), info()))),
                )
                .child(
                    div()
                        .w(px(150.))
                        .flex_shrink_0()
                        .text_size(px(11.))
                        .text_color(rgb(text_faint()))
                        .child(match host.last_connected_at {
                            Some(at) => format!("Last connected {}", relative_time(at, now)),
                            None if host.demo => "Sample host".to_string(),
                            None => "Never connected".to_string(),
                        }),
                )
                .child(
                    action_button(
                        connect_id,
                        IconName::SquareTerminal,
                        "Connect",
                        if selected {
                            ButtonVariant::Primary
                        } else {
                            ButtonVariant::Secondary
                        },
                    )
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.connect_host_index(index, window, cx);
                    })),
                );
            if let Some(host_id) = host.id {
                let host_name = host.name.clone();
                row = row
                    .child(
                        row_action(
                            SharedString::from(format!("hosts-card-edit-{host_id}")),
                            IconName::Pencil,
                            "Edit host",
                            false,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.open_edit_host(host_id);
                            cx.notify();
                        })),
                    )
                    .child(
                        row_action(
                            SharedString::from(format!("hosts-card-delete-{host_id}")),
                            IconName::Trash,
                            "Delete host",
                            true,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.confirm = Some(crate::shell::Confirm::DeleteHost(
                                host_id,
                                host_name.clone(),
                            ));
                            cx.notify();
                        })),
                    );
            }
            return row;
        }
        let mut card = div()
            .id(card_id)
            .role(Role::ListItem)
            .aria_label(SharedString::from(format!("{} {}", host.name, detail)))
            .relative()
            .flex()
            .flex_col()
            .gap_2()
            .p_3()
            .rounded(px(radius::CARD))
            .cursor_pointer()
            .bg(rgb(surface()))
            .border_1()
            .border_color(if selected && self.hosts_grid_focused {
                rgb(focus_ring_color())
            } else if selected {
                tint(accent(), 0.55)
            } else {
                stroke()
            })
            .when(selected, |el| el.bg(selection()))
            .hover(|el| el.bg(hover()))
            .on_click(
                cx.listener(move |this, event: &gpui::ClickEvent, window, cx| {
                    this.host = index;
                    if event.click_count() >= 2 {
                        this.connect_host_index(index, window, cx);
                    }
                    cx.notify();
                }),
            )
            .when(!list, |el| el.w(px(264.)).flex_shrink_0())
            .when(list, |el| el.w_full());
        card = card
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_center()
                            .size(px(40.))
                            .flex_shrink_0()
                            .rounded(px(radius::CONTROL))
                            .bg(tint(accent(), 0.14))
                            .border_1()
                            .border_color(tint(accent(), 0.3))
                            .child(icon(IconName::Server, 20., accent())),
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
                                            .text_size(px(type_scale::BODY_STRONG))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .truncate()
                                            .child(host.name.clone()),
                                    )
                                    .when(host.online, |el| {
                                        el.child(chip("● Connected", success()))
                                    })
                                    .when(host.demo, |el| el.child(chip("Demo", warning()))),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(rgb(text_muted()))
                                    .truncate()
                                    .child(detail),
                            ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_1()
                    .child(chip(host.group.clone(), info()))
                    .children(host.tags.iter().map(|tag| chip(tag.clone(), info()))),
            );
        // Meta line: last connection (or honest absence), full
        // card width so it never truncates against the actions.
        card = card.child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .text_size(px(11.))
                .text_color(rgb(text_faint()))
                .child(icon(IconName::Clock, 12., text_faint()))
                .child(match host.last_connected_at {
                    Some(at) => format!("Last connected {}", relative_time(at, now)),
                    None if host.demo => "Sample host".to_string(),
                    None => "Never connected".to_string(),
                }),
        );
        // Footer actions. Connect is primary only on the
        // selected card — one primary action per view, the rest
        // stay quiet (design-system emphasis budget).
        let mut footer = div()
            .flex()
            .items_center()
            .gap_2()
            .child(div().flex_1())
            .child(
                action_button(
                    connect_id,
                    IconName::SquareTerminal,
                    "Connect",
                    if selected {
                        ButtonVariant::Primary
                    } else {
                        ButtonVariant::Secondary
                    },
                )
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.connect_host_index(index, window, cx);
                })),
            );
        if let Some(host_id) = host.id {
            let host_name = host.name.clone();
            footer = footer
                .child(
                    row_action(
                        SharedString::from(format!("hosts-card-edit-{host_id}")),
                        IconName::Pencil,
                        "Edit host",
                        false,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.open_edit_host(host_id);
                        cx.notify();
                    })),
                )
                .child(
                    row_action(
                        SharedString::from(format!("hosts-card-delete-{host_id}")),
                        IconName::Trash,
                        "Delete host",
                        true,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.confirm = Some(crate::shell::Confirm::DeleteHost(
                            host_id,
                            host_name.clone(),
                        ));
                        cx.notify();
                    })),
                );
        }
        card.child(footer)
    }

    pub(crate) fn hosts_page(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let filtered = self.hosts_page_filtered();
        let total = self.hosts().len();
        let list = self.hosts_view == veyhost_store::HostsView::List;
        // Live hint for an explicit target; inline error after a
        // failed submit. Neither is ever a fake success.
        let hint = if self.quick_error.is_none() {
            veyhost_store::parse_quick_connect(&self.quick_query)
                .ok()
                .filter(|target| target.explicit)
                .map(|target| {
                    let reuse = self
                        .vault
                        .as_ref()
                        .is_some_and(|v| v.data.host_for_quick_connect(&target).is_some());
                    if reuse {
                        format!("Enter connects to saved host {}", target.label())
                    } else if self.demo {
                        "Demo data is on — quick-connect needs your real vault".to_string()
                    } else {
                        format!("Enter saves {} to your vault and connects", target.label())
                    }
                })
        } else {
            None
        };

        let mut page = div()
            .id("hosts-page")
            .flex_1()
            .min_w(px(0.))
            .overflow_y_scroll()
            .bg(rgb(canvas()))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .px_5()
                    .pt_4()
                    .pb_5()
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_3()
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(1.))
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_2()
                                            .child(
                                                div()
                                                    .text_size(px(type_scale::TITLE))
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .child("Hosts"),
                                            )
                                            .child(chip(format!("{total}"), info()))
                                            .when(self.demo, |el| {
                                                el.child(chip("Demo data", warning()))
                                            }),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(type_scale::META))
                                            .text_color(rgb(text_muted()))
                                            .child(
                                                "Click selects · double-click or Enter connects",
                                            ),
                                    ),
                            )
                            .child(div().flex_1())
                            .child(self.hosts_view_toggle(cx))
                            .child(
                                tool_button(
                                    "hosts-serial-issue",
                                    IconName::EthernetPort,
                                    "Serial (#31)",
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.status_message =
                                            Some("Serial console arrives with issue #31".into());
                                        cx.notify();
                                    },
                                )),
                            )
                            .child(
                                action_button(
                                    "hosts-new-host",
                                    IconName::Plus,
                                    "New host",
                                    ButtonVariant::Secondary,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.open_add_host();
                                        cx.notify();
                                    },
                                )),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(focus_ring(
                                div()
                                    .id("hosts-quick-connect")
                                    .role(Role::TextInput)
                                    .aria_label("Find a host or ssh user@hostname")
                                    .flex()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .items_center()
                                    .gap_2()
                                    .h(px(40.))
                                    .px_3()
                                    .rounded(px(radius::CARD))
                                    .bg(rgb(inset()))
                                    .border_1()
                                    .border_color(if self.quick_error.is_some() {
                                        tint(danger(), 0.6)
                                    } else {
                                        stroke_strong()
                                    })
                                    .text_size(px(13.5))
                                    .cursor_pointer()
                                    .child(icon(IconName::Search, 15., text_muted()))
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w(px(0.))
                                            .truncate()
                                            .when(self.quick_query.is_empty(), |el| {
                                                el.text_color(rgb(placeholder()))
                                                    .child("Find a host or ssh user@hostname…")
                                            })
                                            .when(!self.quick_query.is_empty(), |el| {
                                                el.text_color(rgb(text()))
                                                    .child(self.quick_query.clone())
                                            }),
                                    ),
                                &self.quick_focus,
                            ))
                            .child(
                                action_button(
                                    "hosts-quick-connect-button",
                                    IconName::SquareTerminal,
                                    "Connect",
                                    ButtonVariant::Primary,
                                )
                                .on_click(cx.listener(
                                    |this, _, window, cx| {
                                        this.submit_quick_connect(window, cx);
                                    },
                                )),
                            ),
                    )
                    .when_some(self.quick_error.clone(), |el, error| {
                        el.child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .text_size(px(type_scale::META))
                                .text_color(rgb(danger()))
                                .child(icon(IconName::TriangleAlert, 14., danger()))
                                .child(error),
                        )
                    })
                    .when_some(hint, |el, hint| {
                        el.child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .text_size(px(type_scale::META))
                                .text_color(rgb(text_muted()))
                                .child(icon(IconName::Info, 14., info()))
                                .child(hint),
                        )
                    }),
            );

        // Body: empty states are honest, with the next action.
        let body = if total == 0 {
            div()
                .flex()
                .flex_col()
                .items_center()
                .gap_2()
                .px_5()
                .py_6()
                .child(icon(IconName::Server, 32., text_faint()))
                .child(
                    div()
                        .text_size(px(type_scale::BODY_STRONG))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child("No hosts yet"),
                )
                .child(
                    div()
                        .text_size(px(type_scale::BODY))
                        .text_color(rgb(text_muted()))
                        .text_center()
                        .child(
                            "Type ssh user@hostname above to quick-connect, or add a host with full options.",
                        ),
                )
                .child(
                    div()
                        .flex()
                        .gap_2()
                        .pt_2()
                        .child(
                            action_button(
                                "hosts-empty-add-host",
                                IconName::Plus,
                                "Add host",
                                ButtonVariant::Primary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.open_add_host();
                                cx.notify();
                            })),
                        )
                        .child(
                            action_button(
                                "hosts-empty-import-ssh-config",
                                IconName::Download,
                                "Import from ~/.ssh/config",
                                ButtonVariant::Secondary,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.status_message = Some(
                                    "ssh config import arrives with issue #2".into(),
                                );
                                cx.notify();
                            })),
                        ),
                )
        } else if filtered.is_empty() {
            div()
                .px_5()
                .py_4()
                .text_size(px(type_scale::BODY))
                .text_color(rgb(text_muted()))
                .child(format!(
                    "No hosts match “{}”. Press Enter to quick-connect to it as a new host.",
                    self.quick_query.trim()
                ))
        } else {
            let mut grid = focus_ring(
                div()
                    .id("hosts-grid")
                    .role(Role::List)
                    .aria_label("Hosts")
                    .flex()
                    .gap_3()
                    .px_5()
                    .pb_5()
                    .when(!list, |el| el.flex_wrap())
                    .when(list, |el| el.flex_col()),
                &self.hosts_grid_focus,
            );
            for (index, host) in &filtered {
                grid = grid.child(self.host_card(cx, *index, host, list));
            }
            // focus_ring returns Stateful<Div>; wrap to Div.
            div().flex().flex_col().child(grid)
        };
        page = page.child(body);
        page
    }
}

#[cfg(test)]
mod tests {
    use super::{move_selection, relative_time};

    #[test]
    fn relative_time_buckets() {
        let now = chrono::Utc::now();
        let at = |secs: i64| now - chrono::Duration::seconds(secs);
        assert_eq!(relative_time(at(5), now), "just now");
        assert_eq!(relative_time(at(-60), now), "just now");
        assert_eq!(relative_time(at(5 * 60), now), "5m ago");
        assert_eq!(relative_time(at(3 * 3600), now), "3h ago");
        assert_eq!(relative_time(at(2 * 86_400), now), "2d ago");
        assert_eq!(
            relative_time(at(90 * 86_400), now),
            at(90 * 86_400).format("%Y-%m-%d").to_string()
        );
    }

    #[test]
    fn selection_clamps_at_both_ends() {
        assert_eq!(move_selection(0, -1, 3), 0);
        assert_eq!(move_selection(0, 1, 3), 1);
        assert_eq!(move_selection(2, 1, 3), 2);
        assert_eq!(move_selection(5, -1, 3), 2);
        assert_eq!(move_selection(0, 1, 0), 0);
    }
}
