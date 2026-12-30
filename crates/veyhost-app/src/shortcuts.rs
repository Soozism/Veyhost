//! Keyboard shortcut registry (issue #75): the single list the
//! Settings shortcuts page renders. Entries mirror the actual
//! handlers (`main.rs` keybindings and `Shell::on_key`); when a
//! handler changes, change its row here in the same commit.

/// (category, keys, action)
pub const SHORTCUTS: &[(&str, &str, &str)] = &[
    ("General", "Ctrl+K", "Search hosts / command palette"),
    (
        "General",
        "Ctrl+Shift+K",
        "New tab search (works inside the terminal)",
    ),
    ("General", "Ctrl+T", "New tab"),
    ("General", "Ctrl+B", "Collapse / expand sidebar"),
    ("General", "Ctrl+L", "Lock vault"),
    ("General", "Ctrl+Shift+L", "Toggle light / dark theme"),
    ("General", "Ctrl+/", "Keyboard shortcuts (this page)"),
    ("General", "Ctrl+Q", "Quit (asks while sessions are live)"),
    ("General", "Tab / Shift+Tab", "Move keyboard focus"),
    ("General", "Enter / Space", "Activate the focused control"),
    (
        "General",
        "Esc",
        "Close dialog / panel, clear search, leave focus mode",
    ),
    (
        "Workspace",
        "Ctrl+1 … Ctrl+8",
        "Terminal / Files / Monitor / Docker / Services / Logs / Network / Ops",
    ),
    (
        "Workspace",
        "Ctrl+Tab / Ctrl+Shift+Tab",
        "Next / previous session tab",
    ),
    (
        "Workspace",
        "F11 or Ctrl+Shift+F",
        "Focus mode (fullscreen view)",
    ),
    (
        "Workspace",
        "← / →",
        "Move between workspace tabs (while a tab is focused)",
    ),
    (
        "Terminal",
        "Ctrl+Shift+C / Ctrl+Shift+V",
        "Copy selection / paste",
    ),
    ("Terminal", "Ctrl+Shift+S", "Search scrollback"),
    ("Terminal", "F3 / Shift+F3", "Next / previous search match"),
    ("Terminal", "Ctrl+Shift+T", "New local terminal"),
    (
        "Terminal",
        "Ctrl+Shift+→ / Ctrl+Shift+↓",
        "Split pane right / down",
    ),
    ("Terminal", "Alt+←→↑↓", "Move between panes"),
    ("Terminal", "Ctrl+Alt+←→↑↓", "Resize pane"),
    (
        "Terminal",
        "Ctrl+Shift+B",
        "Broadcast input to marked sessions",
    ),
    ("Terminal", "Ctrl+Shift+R", "Record session (.cast)"),
    ("Terminal", "Ctrl+Shift+W", "Close pane / session"),
    (
        "Terminal",
        "Shift+PageUp / Shift+PageDown",
        "Scroll scrollback by page",
    ),
    (
        "Terminal",
        "Esc Esc",
        "Leave focus mode (single Esc reaches the shell)",
    ),
    ("Docker", "I", "Toggle container details"),
    ("Docker", "L", "Toggle container logs"),
];

#[cfg(test)]
mod tests {
    use super::SHORTCUTS;

    #[test]
    fn registry_is_grouped_and_complete() {
        assert!(SHORTCUTS.len() >= 25);
        // Categories are contiguous so the page can group by
        // scanning once.
        let mut seen: Vec<&str> = Vec::new();
        for (category, keys, action) in SHORTCUTS {
            assert!(!keys.is_empty() && !action.is_empty());
            if seen.last() != Some(category) {
                assert!(!seen.contains(category), "category {category} repeats");
                seen.push(category);
            }
        }
        assert!(SHORTCUTS.iter().any(|(_, keys, _)| *keys == "Ctrl+/"));
    }
}
