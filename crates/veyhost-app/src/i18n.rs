//! UI language: English (LTR) and Persian (RTL), issue #73.
//!
//! Scope is the app chrome — navigation, workspace sections,
//! title bar, inspector and Settings labels. Host names,
//! addresses, terminal output, file names and other user/server
//! data are never translated and always render LTR, which is
//! the correct bidi behavior for them. The layout mirrors for
//! Persian: sidebar/inspector swap sides, chrome rows reverse,
//! and text aligns right (see `Shell::render` and the sidebar /
//! title-bar builders).

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Language {
    #[default]
    English,
    Persian,
}

impl Language {
    pub const ALL: [Language; 2] = [Language::English, Language::Persian];

    pub fn id(self) -> &'static str {
        match self {
            Language::English => "en",
            Language::Persian => "fa",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|lang| lang.id() == id)
    }

    /// The language's own name, shown untranslated in the picker.
    pub fn label(self) -> &'static str {
        match self {
            Language::English => "English",
            Language::Persian => "فارسی",
        }
    }

    pub fn is_rtl(self) -> bool {
        matches!(self, Language::Persian)
    }
}

/// Chrome strings by key. Unknown keys fall back to the key
/// itself so a missing translation is visible, never blank.
pub fn tr(lang: Language, key: &'static str) -> &'static str {
    if lang == Language::English {
        return key;
    }
    match key {
        "Hosts" => "هاست‌ها",
        "Keys" => "کلیدها",
        "Tunnels" => "تونل‌ها",
        "Settings" => "تنظیمات",
        "Add host" => "افزودن هاست",
        "Collapse" => "جمع‌کردن",
        "Search hosts, run a command…" => "جستجوی هاست، اجرای دستور…",
        "Search hosts…" => "جستجوی هاست…",
        "New tab" => "زبانهٔ جدید",
        "Snippets" => "اسنیپت‌ها",
        "Lock vault (Ctrl+L)" => "قفل‌کردن گاوصندوق (Ctrl+L)",
        "Terminal" => "ترمینال",
        "Files" => "فایل‌ها",
        "Monitor" => "مانیتور",
        "Docker" => "داکر",
        "Services" => "سرویس‌ها",
        "Logs" => "لاگ‌ها",
        "Network" => "شبکه",
        "Inspector" => "بازرس",
        "Show inspector" => "نمایش بازرس",
        "Hide inspector" => "پنهان‌کردن بازرس",
        "Connect" => "اتصال",
        "Disconnect" => "قطع اتصال",
        "Reconnect" => "اتصال مجدد",
        "New session" => "نشست جدید",
        "Edit host" => "ویرایش هاست",
        "Delete host" => "حذف هاست",
        "Local terminal" => "ترمینال محلی",
        "Appearance" => "ظاهر",
        "Mode" => "حالت",
        "Theme" => "تم",
        "Terminal colors" => "رنگ‌های ترمینال",
        "Glass" => "شیشه‌ای",
        "Reduce motion" => "کاهش حرکت",
        "Language" => "زبان",
        "Dark" => "تیره",
        "Light" => "روشن",
        "System" => "سیستم",
        "Vault unlocked" => "گاوصندوق باز است",
        "Vault locked" => "گاوصندوق قفل است",
        "Not connected" => "متصل نیست",
        "Keyboard shortcuts" => "میان‌برهای صفحه‌کلید",
        "UI scale" => "مقیاس رابط کاربری",
        "Terminal font" => "فونت ترمینال",
        "Terminal font size" => "اندازهٔ فونت ترمینال",
        "Terminal cursor" => "نشانگر ترمینال",
        _ => key,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn language_ids_round_trip_and_rtl_flag() {
        for lang in Language::ALL {
            assert_eq!(Language::from_id(lang.id()), Some(lang));
        }
        assert_eq!(Language::from_id("de"), None);
        assert!(Language::Persian.is_rtl());
        assert!(!Language::English.is_rtl());
    }

    #[test]
    fn persian_translates_chrome_and_falls_back_to_key() {
        assert_eq!(tr(Language::Persian, "Hosts"), "هاست‌ها");
        assert_eq!(tr(Language::Persian, "Settings"), "تنظیمات");
        assert_eq!(tr(Language::English, "Hosts"), "Hosts");
        // Untranslated keys stay visible instead of blank.
        assert_eq!(
            tr(Language::Persian, "Some future label"),
            "Some future label"
        );
    }
}
