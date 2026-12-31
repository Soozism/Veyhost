//! Lightweight in-app editor core (issue #123).
//!
//! Deliberately tiny and dependency-free: a plain `String`
//! buffer with a byte cursor, a size/binary guard, and a
//! stateless per-line tokenizer for basic syntax highlighting.
//! No rope, no tree-sitter, no language server — files are
//! capped at [`MAX_EDITOR_BYTES`], so a `String` plus a saved
//! snapshot (for an exact dirty check) is the whole memory
//! story. Multi-line constructs (block comments, triple-quoted
//! strings) are highlighted per line only; that is the honest
//! limit of "basic" highlighting and is documented in the UI.
//!
//! Line endings: the buffer is normalized to `\n` internally;
//! a file that arrived with CRLF is written back with CRLF
//! ([`EditorBuffer::to_save_text`]), so opening and saving a
//! Windows-style config never rewrites every line.

/// Hard cap for opening (and saving) in the in-app editor.
/// 1 MiB is far beyond hand-edited configs/source and keeps
/// rendering, highlighting and the dirty snapshot trivial.
pub const MAX_EDITOR_BYTES: usize = 1024 * 1024;
/// Companion cap: a 1 MiB file of one-byte lines would still
/// mean half a million rendered rows.
pub const MAX_EDITOR_LINES: usize = 20_000;

/// Refuse a file whose known size already exceeds the cap,
/// before a single byte is downloaded.
pub fn check_editor_size(size: u64, path: &str) -> std::result::Result<(), String> {
    if size > MAX_EDITOR_BYTES as u64 {
        return Err(format!(
            "{path} is {} — the in-app editor opens files up to {} to stay light. \
             Download it or use the system editor instead.",
            crate::format_size(size),
            crate::format_size(MAX_EDITOR_BYTES as u64),
        ));
    }
    Ok(())
}

/// Validate downloaded bytes as editable text: size cap (the
/// file may have grown since it was listed), no NUL bytes
/// (binary), valid UTF-8, line cap. The error names the
/// reason; nothing is lossy-decoded behind the user's back.
pub fn decode_editor_text(bytes: &[u8], path: &str) -> std::result::Result<String, String> {
    check_editor_size(bytes.len() as u64, path)?;
    if bytes.contains(&0) {
        return Err(format!(
            "{path} looks like a binary file (it contains NUL bytes) — \
             the in-app editor only opens text. Download it instead."
        ));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| {
        format!(
            "{path} is not valid UTF-8 text — the in-app editor will not \
             guess an encoding and corrupt it on save."
        )
    })?;
    let lines = text.bytes().filter(|b| *b == b'\n').count() + 1;
    if lines > MAX_EDITOR_LINES {
        return Err(format!(
            "{path} has {lines} lines — the in-app editor opens up to \
             {MAX_EDITOR_LINES} lines to stay light. Download it or use \
             the system editor instead."
        ));
    }
    Ok(text.to_string())
}

// ---------- language + highlighting ----------

/// Coarse language family, picked from the file name. Only
/// drives keyword/comment/string rules for highlighting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Language {
    #[default]
    Plain,
    Rust,
    Python,
    Go,
    JavaScript,
    Shell,
    CLike,
    Sql,
    Css,
    Html,
    Json,
    Yaml,
    Toml,
    Ini,
    Markdown,
    Dockerfile,
}

impl Language {
    pub fn detect(path: &str) -> Self {
        let name = crate::base_name_remote(path).to_ascii_lowercase();
        match name.as_str() {
            "dockerfile" | "containerfile" => return Language::Dockerfile,
            "makefile" | "gnumakefile" => return Language::Shell,
            ".env" | ".gitignore" | ".dockerignore" => return Language::Ini,
            _ => {}
        }
        let ext = name.rsplit('.').next().unwrap_or_default();
        // A leading-dot name with no other dot has no extension.
        let ext = if name.starts_with('.') && name.matches('.').count() == 1 {
            ""
        } else {
            ext
        };
        match ext {
            "rs" => Language::Rust,
            "py" | "pyw" => Language::Python,
            "go" => Language::Go,
            "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" => Language::JavaScript,
            "sh" | "bash" | "zsh" | "fish" => Language::Shell,
            "c" | "h" | "cpp" | "cc" | "cxx" | "hpp" | "java" | "kt" | "kts" | "swift" | "cs"
            | "php" | "rb" | "lua" | "pl" => Language::CLike,
            "sql" => Language::Sql,
            "css" | "scss" | "less" => Language::Css,
            "html" | "htm" | "xml" | "svg" | "vue" => Language::Html,
            "json" | "jsonc" => Language::Json,
            "yaml" | "yml" => Language::Yaml,
            "toml" => Language::Toml,
            "ini" | "conf" | "cfg" | "env" | "properties" | "service" | "timer" | "socket"
            | "mount" => Language::Ini,
            "md" | "markdown" => Language::Markdown,
            _ => Language::Plain,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Language::Plain => "Text",
            Language::Rust => "Rust",
            Language::Python => "Python",
            Language::Go => "Go",
            Language::JavaScript => "JavaScript",
            Language::Shell => "Shell",
            Language::CLike => "Code",
            Language::Sql => "SQL",
            Language::Css => "CSS",
            Language::Html => "HTML",
            Language::Json => "JSON",
            Language::Yaml => "YAML",
            Language::Toml => "TOML",
            Language::Ini => "Config",
            Language::Markdown => "Markdown",
            Language::Dockerfile => "Dockerfile",
        }
    }

    /// Line-comment markers for toggle-comment (Ctrl+/):
    /// `(prefix, suffix)`; suffix is empty except HTML.
    /// `None` for languages without a comment syntax here
    /// (JSON, plain text) — the UI says so instead of guessing.
    pub fn comment_markers(self) -> Option<(&'static str, &'static str)> {
        match self {
            Language::Rust
            | Language::Go
            | Language::JavaScript
            | Language::CLike
            | Language::Css => Some(("//", "")),
            Language::Python
            | Language::Shell
            | Language::Yaml
            | Language::Toml
            | Language::Ini
            | Language::Dockerfile => Some(("#", "")),
            Language::Sql => Some(("--", "")),
            Language::Html => Some(("<!--", "-->")),
            Language::Plain | Language::Json | Language::Markdown => None,
        }
    }

    fn hash_comments(self) -> bool {
        matches!(
            self,
            Language::Python
                | Language::Shell
                | Language::Yaml
                | Language::Toml
                | Language::Ini
                | Language::Dockerfile
                | Language::Markdown
        )
    }

    fn slash_comments(self) -> bool {
        matches!(
            self,
            Language::Rust | Language::Go | Language::JavaScript | Language::CLike | Language::Css
        )
    }

    fn keywords(self) -> &'static [&'static str] {
        match self {
            Language::Rust => &[
                "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else",
                "enum", "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop", "match",
                "mod", "move", "mut", "pub", "ref", "return", "self", "Self", "static", "struct",
                "super", "trait", "true", "type", "unsafe", "use", "where", "while",
            ],
            Language::Python => &[
                "and", "as", "assert", "async", "await", "break", "class", "continue", "def",
                "del", "elif", "else", "except", "False", "finally", "for", "from", "global", "if",
                "import", "in", "is", "lambda", "None", "nonlocal", "not", "or", "pass", "raise",
                "return", "True", "try", "while", "with", "yield",
            ],
            Language::Go => &[
                "break",
                "case",
                "chan",
                "const",
                "continue",
                "default",
                "defer",
                "else",
                "fallthrough",
                "for",
                "func",
                "go",
                "goto",
                "if",
                "import",
                "interface",
                "map",
                "package",
                "range",
                "return",
                "select",
                "struct",
                "switch",
                "type",
                "var",
                "true",
                "false",
                "nil",
            ],
            Language::JavaScript => &[
                "async",
                "await",
                "break",
                "case",
                "catch",
                "class",
                "const",
                "continue",
                "default",
                "delete",
                "do",
                "else",
                "export",
                "extends",
                "false",
                "finally",
                "for",
                "from",
                "function",
                "if",
                "import",
                "in",
                "instanceof",
                "let",
                "new",
                "null",
                "of",
                "return",
                "static",
                "super",
                "switch",
                "this",
                "throw",
                "true",
                "try",
                "typeof",
                "undefined",
                "var",
                "void",
                "while",
                "yield",
            ],
            Language::Shell => &[
                "case", "do", "done", "elif", "else", "esac", "export", "fi", "for", "function",
                "if", "in", "local", "return", "select", "then", "until", "while",
            ],
            Language::CLike => &[
                "break",
                "case",
                "catch",
                "class",
                "const",
                "continue",
                "default",
                "do",
                "else",
                "enum",
                "extends",
                "false",
                "final",
                "finally",
                "for",
                "function",
                "if",
                "implements",
                "import",
                "instanceof",
                "interface",
                "namespace",
                "new",
                "null",
                "private",
                "protected",
                "public",
                "return",
                "static",
                "struct",
                "super",
                "switch",
                "this",
                "throw",
                "throws",
                "true",
                "try",
                "typeof",
                "using",
                "var",
                "virtual",
                "void",
                "while",
            ],
            Language::Sql => &[
                "alter", "and", "as", "between", "by", "create", "delete", "distinct", "drop",
                "else", "end", "exists", "from", "group", "having", "in", "index", "insert",
                "into", "is", "join", "left", "like", "limit", "not", "null", "offset", "on", "or",
                "order", "outer", "primary", "right", "select", "set", "table", "then", "union",
                "update", "values", "when", "where",
            ],
            Language::Dockerfile => &[
                "ADD",
                "ARG",
                "CMD",
                "COPY",
                "ENTRYPOINT",
                "ENV",
                "EXPOSE",
                "FROM",
                "HEALTHCHECK",
                "LABEL",
                "RUN",
                "SHELL",
                "USER",
                "VOLUME",
                "WORKDIR",
            ],
            Language::Json | Language::Yaml | Language::Toml => {
                &["true", "false", "null", "yes", "no", "on", "off"]
            }
            _ => &[],
        }
    }
}

/// What a highlighted span is. The UI maps these to theme
/// colors; the core never names a color.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    Plain,
    Keyword,
    Str,
    Number,
    Comment,
    Type,
    Property,
    Variable,
    Heading,
}

/// One span of a line, as byte offsets into that line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Token {
    pub start: usize,
    pub end: usize,
    pub kind: TokenKind,
}

/// Tokenize one line. The returned spans cover the whole line
/// exactly (plain spans included, adjacent plains merged), so
/// the UI can render them back to back without gaps. Stateless:
/// a block comment or string opened on an earlier line is not
/// tracked — basic highlighting by design.
pub fn highlight_line(language: Language, line: &str) -> Vec<Token> {
    let mut out: Vec<Token> = Vec::new();
    let push = |out: &mut Vec<Token>, start: usize, end: usize, kind: TokenKind| {
        if start >= end {
            return;
        }
        if let Some(last) = out.last_mut()
            && last.kind == kind
            && last.end == start
        {
            last.end = end;
            return;
        }
        out.push(Token { start, end, kind });
    };

    if language == Language::Plain {
        push(&mut out, 0, line.len(), TokenKind::Plain);
        return out;
    }
    if language == Language::Markdown && line.trim_start().starts_with('#') {
        push(&mut out, 0, line.len(), TokenKind::Heading);
        return out;
    }
    // INI/systemd section headers: [section].
    if language == Language::Ini {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            push(&mut out, 0, line.len(), TokenKind::Heading);
            return out;
        }
    }

    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let rest = &line[i..];
        let c = rest.chars().next().unwrap_or('\0');

        // Comments run to end of line (or */ on the same line).
        if language.hash_comments()
            && c == '#'
            && (language != Language::Markdown || i == 0 || bytes[i - 1] == b' ')
        {
            push(&mut out, i, line.len(), TokenKind::Comment);
            break;
        }
        if language.slash_comments() && rest.starts_with("//") {
            push(&mut out, i, line.len(), TokenKind::Comment);
            break;
        }
        if language.slash_comments() && rest.starts_with("/*") {
            let end = rest[2..]
                .find("*/")
                .map(|j| i + 2 + j + 2)
                .unwrap_or(line.len());
            push(&mut out, i, end, TokenKind::Comment);
            i = end;
            continue;
        }
        if language == Language::Sql && rest.starts_with("--") {
            push(&mut out, i, line.len(), TokenKind::Comment);
            break;
        }
        if language == Language::Html && rest.starts_with("<!--") {
            let end = rest[4..]
                .find("-->")
                .map(|j| i + 4 + j + 3)
                .unwrap_or(line.len());
            push(&mut out, i, end, TokenKind::Comment);
            i = end;
            continue;
        }
        if language == Language::Ini && c == ';' {
            push(&mut out, i, line.len(), TokenKind::Comment);
            break;
        }

        // Strings: single, double, backtick. Backslash escapes
        // the next char (except in shell single quotes, where
        // it does not — close enough for basic highlighting,
        // and the span still ends at the next quote).
        if matches!(c, '"' | '\'' | '`') {
            let mut j = i + c.len_utf8();
            while j < bytes.len() {
                let ch = line[j..].chars().next().unwrap_or('\0');
                j += ch.len_utf8();
                if ch == '\\' && j < bytes.len() {
                    j += line[j..].chars().next().map_or(0, |n| n.len_utf8());
                } else if ch == c {
                    break;
                }
            }
            // A JSON/YAML string key ("name":) is a property.
            let after = line[j..].trim_start();
            let kind =
                if matches!(language, Language::Json | Language::Yaml) && after.starts_with(':') {
                    TokenKind::Property
                } else {
                    TokenKind::Str
                };
            push(&mut out, i, j, kind);
            i = j;
            continue;
        }

        // Shell / template variables: $NAME, ${NAME}, $1, $@.
        if c == '$'
            && matches!(
                language,
                Language::Shell | Language::Dockerfile | Language::Yaml | Language::Ini
            )
        {
            let mut j = i + 1;
            if rest[1..].starts_with('{') {
                j = rest.find('}').map(|k| i + k + 1).unwrap_or(line.len());
            } else {
                while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                    j += 1;
                }
                if j == i + 1 && j < bytes.len() {
                    j += 1; // $@, $#, $$ …
                }
            }
            push(&mut out, i, j, TokenKind::Variable);
            i = j;
            continue;
        }

        // Numbers: 42, 3.14, 0xFF, 1_000, 10s, 50%.
        if c.is_ascii_digit()
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let mut j = i;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'.' | b'_' | b'%'))
            {
                // A trailing dot is punctuation, not part of it.
                if bytes[j] == b'.' && !bytes.get(j + 1).is_some_and(|n| n.is_ascii_digit()) {
                    break;
                }
                j += 1;
            }
            push(&mut out, i, j, TokenKind::Number);
            i = j;
            continue;
        }

        // Identifiers / keywords / properties / types.
        if c.is_alphabetic() || c == '_' {
            let mut j = i;
            while j < bytes.len() {
                let ch = line[j..].chars().next().unwrap_or('\0');
                if ch.is_alphanumeric() || ch == '_' || (language == Language::Css && ch == '-') {
                    j += ch.len_utf8();
                } else {
                    break;
                }
            }
            let word = &line[i..j];
            let after = line[j..].trim_start();
            let is_property = matches!(
                language,
                Language::Yaml | Language::Toml | Language::Ini | Language::Css
            ) && (after.starts_with(':') || after.starts_with('='))
                // Only the key side: the word starts the line
                // (after indent) or follows '{' / ',' / ';'.
                && line[..i].trim_end().chars().last().is_none_or(|p| matches!(p, '{' | ',' | ';'));
            let kind = if is_property {
                TokenKind::Property
            } else if language.keywords().contains(&word)
                || (language == Language::Sql
                    && language
                        .keywords()
                        .contains(&word.to_ascii_lowercase().as_str()))
            {
                TokenKind::Keyword
            } else if matches!(
                language,
                Language::Rust
                    | Language::Go
                    | Language::JavaScript
                    | Language::CLike
                    | Language::Python
            ) && c.is_uppercase()
            {
                TokenKind::Type
            } else {
                TokenKind::Plain
            };
            push(&mut out, i, j, kind);
            i = j;
            continue;
        }

        // Anything else: one char of plain text (merged).
        let j = i + c.len_utf8();
        push(&mut out, i, j, TokenKind::Plain);
        i = j;
    }
    out
}

// ---------- buffer ----------

/// One undoable edit as a diff (not a document snapshot):
/// at `start`, `removed` was replaced by `inserted`. A
/// 1 MiB file therefore costs only the bytes actually
/// changed per undo step — the light-editor memory story.
#[derive(Debug, Clone)]
struct EditRecord {
    start: usize,
    removed: String,
    inserted: String,
    cursor_before: usize,
    anchor_before: Option<usize>,
    cursor_after: usize,
    anchor_after: Option<usize>,
}

/// Consecutive typing / backspacing coalesces into one undo
/// step (VS Code behaviour); any other action breaks the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditRun {
    None,
    Insert,
    Backspace,
}

/// Undo history caps: steps and total diff bytes. Oldest
/// steps drop first; the document itself is never touched.
const MAX_UNDO_STEPS: usize = 200;
const MAX_UNDO_BYTES: usize = 4 * 1024 * 1024;

/// The editable document: normalized text, the last saved
/// snapshot, a byte cursor that always sits on a char
/// boundary, an optional selection anchor (selection is
/// anchor..cursor, either direction), and diff-based
/// undo/redo.
#[derive(Debug, Clone)]
pub struct EditorBuffer {
    text: String,
    saved: String,
    cursor: usize,
    anchor: Option<usize>,
    undo: Vec<EditRecord>,
    redo: Vec<EditRecord>,
    run: EditRun,
    crlf: bool,
    /// Cached newline count: `line_count`/`save_len` are asked
    /// every render frame and used to rescan the whole document.
    newlines: usize,
}

impl EditorBuffer {
    /// Open downloaded text. CRLF is remembered and normalized
    /// away internally; see [`Self::to_save_text`].
    pub fn new(raw: &str) -> Self {
        let crlf = raw.contains("\r\n");
        let text = raw.replace("\r\n", "\n");
        let newlines = text.bytes().filter(|b| *b == b'\n').count();
        Self {
            saved: text.clone(),
            text,
            cursor: 0,
            anchor: None,
            undo: Vec::new(),
            redo: Vec::new(),
            run: EditRun::None,
            crlf,
            newlines,
        }
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    /// Bytes to write back: CRLF restored when the file came
    /// with CRLF, so a save never rewrites untouched lines.
    pub fn to_save_text(&self) -> String {
        if self.crlf {
            self.text.replace('\n', "\r\n")
        } else {
            self.text.clone()
        }
    }

    /// Exact dirty check against the saved snapshot: editing
    /// back to the original text clears the indicator.
    pub fn is_dirty(&self) -> bool {
        self.text != self.saved
    }

    /// The save landed: the current text is the new snapshot.
    pub fn mark_saved(&mut self) {
        self.saved = self.text.clone();
    }

    /// A save of `saved_text` (as sent, CRLF included) landed,
    /// but the user may have kept typing meanwhile: the
    /// snapshot becomes what was actually written, so the
    /// buffer stays dirty exactly when it differs from disk.
    pub fn mark_saved_text(&mut self, saved_text: &str) {
        self.saved = saved_text.replace("\r\n", "\n");
    }

    /// Length of [`Self::to_save_text`] without building it
    /// (the status strip shows it every frame).
    pub fn save_len(&self) -> usize {
        if self.crlf {
            self.text.len() + self.newlines
        } else {
            self.text.len()
        }
    }

    /// `"CRLF"` when the file arrived with Windows endings
    /// (and will be written back that way), else `"LF"`.
    pub fn line_ending_label(&self) -> &'static str {
        if self.crlf { "CRLF" } else { "LF" }
    }

    pub fn cursor(&self) -> usize {
        self.cursor
    }

    pub fn line_count(&self) -> usize {
        self.newlines + 1
    }

    /// 1-based (line, column in chars) of the cursor.
    pub fn line_col(&self) -> (usize, usize) {
        let before = &self.text[..self.cursor];
        let line = before.bytes().filter(|b| *b == b'\n').count() + 1;
        let col = before
            .rsplit('\n')
            .next()
            .map(|l| l.chars().count())
            .unwrap_or(0)
            + 1;
        (line, col)
    }

    fn clamp_boundary(&self, byte: usize) -> usize {
        let mut pos = byte.min(self.text.len());
        while pos > 0 && !self.text.is_char_boundary(pos) {
            pos -= 1;
        }
        pos
    }

    pub fn set_cursor(&mut self, byte: usize) {
        self.set_cursor_ext(byte, false);
    }

    /// Place the cursor; with `extend`, the selection anchor
    /// stays (or starts at the old cursor) — Shift+click /
    /// Shift+arrows. Without it the selection collapses.
    pub fn set_cursor_ext(&mut self, byte: usize, extend: bool) {
        let pos = self.clamp_boundary(byte);
        if extend {
            if self.anchor.is_none() {
                self.anchor = Some(self.cursor);
            }
        } else {
            self.anchor = None;
        }
        self.cursor = pos;
        self.run = EditRun::None;
    }

    /// Byte offset of 0-based `line` start (clamped).
    fn line_start_byte(&self, line: usize) -> usize {
        let mut start = 0usize;
        for _ in 0..line {
            match self.text[start..].find('\n') {
                Some(j) => start += j + 1,
                None => return self.text.len(),
            }
        }
        start
    }

    fn byte_at_line_col(&self, line: usize, col_chars: usize) -> usize {
        let start = self.line_start_byte(line);
        let line_text = self.text[start..].split('\n').next().unwrap_or_default();
        let offset = line_text
            .char_indices()
            .nth(col_chars)
            .map(|(i, _)| i)
            .unwrap_or(line_text.len());
        start + offset
    }

    /// Place the cursor by 0-based line and char column
    /// (mouse clicks); both clamp to the document.
    pub fn set_cursor_line_col(&mut self, line: usize, col_chars: usize) {
        self.set_cursor_line_col_ext(line, col_chars, false);
    }

    pub fn set_cursor_line_col_ext(&mut self, line: usize, col_chars: usize, extend: bool) {
        let pos = self.byte_at_line_col(line, col_chars);
        self.set_cursor_ext(pos, extend);
    }

    /// Go to 1-based line (Ctrl+G), clamped; column kept.
    pub fn goto_line(&mut self, line_1based: usize) {
        let (_, col) = self.line_col();
        let line = line_1based.saturating_sub(1).min(self.newlines);
        self.set_cursor_line_col(line, col - 1);
    }

    // ---------- selection ----------

    /// Selected byte range `(start, end)`, start < end, or
    /// `None` when nothing (or an empty range) is selected.
    pub fn selection_range(&self) -> Option<(usize, usize)> {
        let anchor = self.anchor?;
        if anchor == self.cursor {
            return None;
        }
        Some((anchor.min(self.cursor), anchor.max(self.cursor)))
    }

    pub fn selected_text(&self) -> Option<&str> {
        self.selection_range().map(|(s, e)| &self.text[s..e])
    }

    pub fn has_selection(&self) -> bool {
        self.selection_range().is_some()
    }

    pub fn clear_selection(&mut self) {
        self.anchor = None;
    }

    pub fn select_all(&mut self) {
        self.anchor = Some(0);
        self.cursor = self.text.len();
        self.run = EditRun::None;
    }

    /// Select the word at the cursor (double-click / Ctrl+D
    /// seed). Word chars are alphanumeric + `_`; on other
    /// characters selects that single character.
    pub fn select_word_at_cursor(&mut self) {
        if self.text.is_empty() {
            return;
        }
        let is_word = |c: char| c.is_alphanumeric() || c == '_';
        let mut start = self.cursor.min(self.text.len());
        // At end of a word, select that word, not the next.
        if (start == self.text.len() || !self.text[start..].chars().next().is_some_and(is_word))
            && start > 0
            && self.text[..start].chars().next_back().is_some_and(is_word)
        {
            start = self.text[..start]
                .char_indices()
                .next_back()
                .map(|(i, _)| i)
                .unwrap_or(0);
        }
        let Some(first) = self.text[start..].chars().next() else {
            return;
        };
        if !is_word(first) {
            self.anchor = Some(start);
            self.cursor = start + first.len_utf8();
            self.run = EditRun::None;
            return;
        }
        let mut lo = start;
        while lo > 0 {
            let (i, c) = self.text[..lo].char_indices().next_back().unwrap();
            if !is_word(c) {
                break;
            }
            lo = i;
        }
        let mut hi = start;
        while hi < self.text.len() {
            let c = self.text[hi..].chars().next().unwrap();
            if !is_word(c) {
                break;
            }
            hi += c.len_utf8();
        }
        self.anchor = Some(lo);
        self.cursor = hi;
        self.run = EditRun::None;
    }

    /// Select the cursor's whole line including its newline
    /// (Ctrl+L in VS Code).
    pub fn select_line(&mut self) {
        let start = self.line_start_of(self.cursor);
        let end = self.line_end_of(self.cursor);
        let end = if end < self.text.len() { end + 1 } else { end };
        self.anchor = Some(start);
        self.cursor = end;
        self.run = EditRun::None;
    }

    fn line_start_of(&self, byte: usize) -> usize {
        self.text[..byte.min(self.text.len())]
            .rfind('\n')
            .map(|i| i + 1)
            .unwrap_or(0)
    }

    fn line_end_of(&self, byte: usize) -> usize {
        let byte = byte.min(self.text.len());
        self.text[byte..]
            .find('\n')
            .map(|i| byte + i)
            .unwrap_or(self.text.len())
    }

    // ---------- recorded edits / undo ----------

    /// The one mutation path: replace `start..end` with
    /// `replacement`, land the cursor/anchor, record the
    /// diff for undo (coalescing typing runs), clear redo.
    fn apply_edit(
        &mut self,
        start: usize,
        end: usize,
        replacement: &str,
        cursor_after: usize,
        anchor_after: Option<usize>,
        run: EditRun,
    ) {
        let removed = self.text[start..end].to_string();
        if removed == replacement && start == end && replacement.is_empty() {
            return;
        }
        let record = EditRecord {
            start,
            removed,
            inserted: replacement.to_string(),
            cursor_before: self.cursor,
            anchor_before: self.anchor,
            cursor_after,
            anchor_after,
        };
        self.splice(start, end, replacement);
        self.cursor = cursor_after;
        self.anchor = anchor_after;
        self.redo.clear();
        // Coalesce a typing/backspace run into the last step.
        let coalesced = run != EditRun::None
            && run == self.run
            && self.undo.last().is_some_and(|last| match run {
                EditRun::Insert => {
                    last.removed.is_empty()
                        && last.start + last.inserted.len() == record.start
                        && !record.inserted.contains('\n')
                }
                EditRun::Backspace => {
                    last.inserted.is_empty()
                        && record.start + record.removed.len() == last.start
                        && !record.removed.contains('\n')
                }
                EditRun::None => false,
            });
        if coalesced {
            let last = self.undo.last_mut().expect("checked");
            match run {
                EditRun::Insert => last.inserted.push_str(&record.inserted),
                EditRun::Backspace => {
                    last.start = record.start;
                    last.removed = format!("{}{}", record.removed, last.removed);
                }
                EditRun::None => unreachable!(),
            }
            last.cursor_after = record.cursor_after;
            last.anchor_after = record.anchor_after;
        } else {
            self.undo.push(record);
        }
        self.run = run;
        // Caps: drop oldest steps past the budget.
        while self.undo.len() > MAX_UNDO_STEPS
            || self
                .undo
                .iter()
                .map(|r| r.removed.len() + r.inserted.len())
                .sum::<usize>()
                > MAX_UNDO_BYTES
        {
            if self.undo.is_empty() {
                break;
            }
            self.undo.remove(0);
        }
    }

    fn splice(&mut self, start: usize, end: usize, replacement: &str) {
        let removed_newlines = self.text[start..end]
            .bytes()
            .filter(|b| *b == b'\n')
            .count();
        let added_newlines = replacement.bytes().filter(|b| *b == b'\n').count();
        self.newlines = self.newlines - removed_newlines + added_newlines;
        self.text.replace_range(start..end, replacement);
    }

    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }

    pub fn can_redo(&self) -> bool {
        !self.redo.is_empty()
    }

    /// Ctrl+Z. Returns false when there is nothing to undo.
    pub fn undo(&mut self) -> bool {
        let Some(record) = self.undo.pop() else {
            return false;
        };
        let end = record.start + record.inserted.len();
        let removed = record.removed.clone();
        self.splice(record.start, end, &removed);
        self.cursor = record.cursor_before;
        self.anchor = record.anchor_before;
        self.redo.push(record);
        self.run = EditRun::None;
        true
    }

    /// Ctrl+Y / Ctrl+Shift+Z.
    pub fn redo(&mut self) -> bool {
        let Some(record) = self.redo.pop() else {
            return false;
        };
        let end = record.start + record.removed.len();
        let inserted = record.inserted.clone();
        self.splice(record.start, end, &inserted);
        self.cursor = record.cursor_after;
        self.anchor = record.anchor_after;
        self.undo.push(record);
        self.run = EditRun::None;
        true
    }

    /// Delete the selection if any (one undo step).
    fn delete_selection(&mut self) -> bool {
        let Some((start, end)) = self.selection_range() else {
            return false;
        };
        self.apply_edit(start, end, "", start, None, EditRun::None);
        true
    }

    // ---------- typing ----------

    /// Insert typed/pasted text at the cursor, replacing any
    /// selection. CRLF folds to LF; control characters other
    /// than tab/newline are dropped (a paste must not smuggle
    /// NULs into the file).
    pub fn insert(&mut self, insert: &str) {
        let cleaned: String = insert
            .replace("\r\n", "\n")
            .chars()
            .filter(|c| *c == '\n' || *c == '\t' || !c.is_control())
            .collect();
        if cleaned.is_empty() {
            return;
        }
        let (start, end) = self.selection_range().unwrap_or((self.cursor, self.cursor));
        let run = if cleaned.chars().count() == 1 && !cleaned.contains('\n') {
            EditRun::Insert
        } else {
            EditRun::None
        };
        let after = start + cleaned.len();
        self.apply_edit(start, end, &cleaned, after, None, run);
    }

    /// Enter: newline plus the current line's leading indent,
    /// so config/code blocks keep their shape. With a
    /// selection, the selection is replaced first.
    pub fn insert_newline(&mut self) {
        let (start, _) = self.selection_range().unwrap_or((self.cursor, self.cursor));
        let line_start = self.line_start_of(start);
        let indent: String = self.text[line_start..start]
            .chars()
            .take_while(|c| *c == ' ' || *c == '\t')
            .collect();
        // insert() replaces the selection; indent was read
        // from before it, which is what VS Code keeps.
        self.insert(&format!("\n{indent}"));
    }

    /// Tab: indent every selected line when the selection
    /// spans lines (or starts at a line start), else insert
    /// spaces to the next multiple of four columns.
    pub fn insert_tab(&mut self) {
        if let Some((start, end)) = self.selection_range()
            && (self.text[start..end].contains('\n') || start == self.line_start_of(start))
        {
            self.indent_lines();
            return;
        }
        let (_, col) = self.line_col();
        let spaces = 4 - ((col - 1) % 4);
        self.insert(&" ".repeat(spaces));
    }

    /// Lines touched by the selection (or the cursor line):
    /// `(first_line_start, last_line_end_excluding_newline)`.
    /// A selection ending exactly at a line start does not
    /// touch that last line (VS Code rule).
    fn touched_lines(&self) -> (usize, usize) {
        let (start, end) = self.selection_range().unwrap_or((self.cursor, self.cursor));
        let first = self.line_start_of(start);
        let last_probe = if end > start && end == self.line_start_of(end) {
            end - 1
        } else {
            end
        };
        (first, self.line_end_of(last_probe))
    }

    /// Indent touched lines by four spaces (one undo step);
    /// selection/cursor shift with their lines.
    pub fn indent_lines(&mut self) {
        let (first, last_end) = self.touched_lines();
        let block = &self.text[first..last_end];
        let indented = block
            .split('\n')
            .map(|line| {
                if line.is_empty() {
                    line.to_string()
                } else {
                    format!("    {line}")
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        if indented == block {
            return;
        }
        let shift = |pos: usize| {
            if pos <= first {
                pos
            } else {
                let lines_before = self.text[first..pos.min(last_end)]
                    .bytes()
                    .filter(|b| *b == b'\n')
                    .count();
                // +4 for the cursor's own line when past its start.
                pos + 4 * (lines_before + usize::from(pos > first))
            }
        };
        let cursor = shift(self.cursor);
        let anchor = self.anchor.map(shift);
        self.apply_edit(first, last_end, &indented, cursor, anchor, EditRun::None);
    }

    /// Shift+Tab: remove up to four leading spaces (or one
    /// tab) from every touched line.
    pub fn dedent(&mut self) {
        let (first, last_end) = self.touched_lines();
        let block = self.text[first..last_end].to_string();
        let mut removed_per_line: Vec<usize> = Vec::new();
        let dedented = block
            .split('\n')
            .map(|line| {
                let remove = if line.starts_with('\t') {
                    1
                } else {
                    line.chars().take(4).take_while(|c| *c == ' ').count()
                };
                removed_per_line.push(remove);
                line[remove..].to_string()
            })
            .collect::<Vec<_>>()
            .join("\n");
        if dedented == block {
            return;
        }
        let shift = |pos: usize| {
            if pos <= first {
                return pos;
            }
            let upto = pos.min(last_end);
            let line_index = self.text[first..upto]
                .bytes()
                .filter(|b| *b == b'\n')
                .count();
            let removed_before: usize = removed_per_line[..line_index].iter().sum();
            let own = removed_per_line.get(line_index).copied().unwrap_or(0);
            let line_start = self.line_start_of(upto);
            let own_removed = own.min(pos - line_start);
            pos - removed_before - own_removed
        };
        let cursor = shift(self.cursor);
        let anchor = self.anchor.map(shift);
        self.apply_edit(first, last_end, &dedented, cursor, anchor, EditRun::None);
    }

    pub fn backspace(&mut self) {
        if self.delete_selection() {
            return;
        }
        if self.cursor == 0 {
            return;
        }
        let start = self.text[..self.cursor]
            .char_indices()
            .next_back()
            .map(|(i, _)| i)
            .unwrap_or(0);
        let run = if self.text[start..self.cursor].contains('\n') {
            EditRun::None
        } else {
            EditRun::Backspace
        };
        self.apply_edit(start, self.cursor, "", start, None, run);
    }

    pub fn delete(&mut self) {
        if self.delete_selection() {
            return;
        }
        if self.cursor >= self.text.len() {
            return;
        }
        let end = self.cursor
            + self.text[self.cursor..]
                .chars()
                .next()
                .map_or(0, |c| c.len_utf8());
        self.apply_edit(self.cursor, end, "", self.cursor, None, EditRun::None);
    }

    /// Ctrl+Backspace: delete to the previous word boundary.
    pub fn delete_word_left(&mut self) {
        if self.delete_selection() {
            return;
        }
        let target = self.word_left_pos(self.cursor);
        if target < self.cursor {
            self.apply_edit(target, self.cursor, "", target, None, EditRun::None);
        }
    }

    /// Ctrl+Delete: delete to the next word boundary.
    pub fn delete_word_right(&mut self) {
        if self.delete_selection() {
            return;
        }
        let target = self.word_right_pos(self.cursor);
        if target > self.cursor {
            self.apply_edit(self.cursor, target, "", self.cursor, None, EditRun::None);
        }
    }

    /// Cut: returns the selected text (or the whole line when
    /// nothing is selected, VS Code style) and removes it.
    pub fn cut(&mut self) -> Option<String> {
        if let Some(text) = self.selected_text().map(str::to_string) {
            self.delete_selection();
            return Some(text);
        }
        let start = self.line_start_of(self.cursor);
        let end = self.line_end_of(self.cursor);
        let end = if end < self.text.len() { end + 1 } else { end };
        if start == end {
            return None;
        }
        let text = self.text[start..end].to_string();
        self.apply_edit(start, end, "", start, None, EditRun::None);
        Some(text)
    }

    /// Copy text: selection, else the whole line (with its
    /// newline) — what Ctrl+C copies in VS Code.
    pub fn copy_text(&self) -> Option<String> {
        if let Some(text) = self.selected_text() {
            return Some(text.to_string());
        }
        let start = self.line_start_of(self.cursor);
        let end = self.line_end_of(self.cursor);
        let end = if end < self.text.len() { end + 1 } else { end };
        if start == end {
            return None;
        }
        Some(self.text[start..end].to_string())
    }

    // ---------- line operations ----------

    /// Shift+Alt+Down / Ctrl+Shift+D: duplicate the selected
    /// lines (or cursor line) below; cursor/selection move
    /// to the copy.
    pub fn duplicate_line(&mut self) {
        let (first, last_end) = self.touched_lines();
        let block = self.text[first..last_end].to_string();
        let insert_at = if last_end < self.text.len() {
            last_end + 1
        } else {
            last_end
        };
        let insertion = if last_end < self.text.len() {
            format!("{block}\n")
        } else {
            format!("\n{block}")
        };
        let shift = insertion.len();
        let cursor = self.cursor + shift;
        let anchor = self.anchor.map(|a| a + shift);
        self.apply_edit(
            insert_at,
            insert_at,
            &insertion,
            cursor,
            anchor,
            EditRun::None,
        );
    }

    /// Ctrl+Shift+K: delete touched lines entirely.
    pub fn delete_line(&mut self) {
        let (first, last_end) = self.touched_lines();
        let end = if last_end < self.text.len() {
            last_end + 1
        } else {
            last_end
        };
        // Last line without trailing newline: also eat the
        // preceding newline so no empty line remains.
        let start = if end == self.text.len() && first > 0 {
            first - 1
        } else {
            first
        };
        if start == end {
            return;
        }
        self.apply_edit(start, end, "", start, None, EditRun::None);
    }

    /// Alt+Up/Down: move touched lines one line up/down.
    pub fn move_line(&mut self, delta: isize) {
        let (first, last_end) = self.touched_lines();
        let block = self.text[first..last_end].to_string();
        if delta < 0 {
            if first == 0 {
                return;
            }
            let prev_start = self.line_start_of(first - 1);
            let prev = self.text[prev_start..first - 1].to_string();
            let replacement = format!("{block}\n{prev}");
            let shift = prev.len() + 1;
            let cursor = self.cursor - shift;
            let anchor = self.anchor.map(|a| a - shift);
            self.apply_edit(
                prev_start,
                last_end,
                &replacement,
                cursor,
                anchor,
                EditRun::None,
            );
        } else {
            if last_end >= self.text.len() {
                return;
            }
            let next_start = last_end + 1;
            let next_end = self.line_end_of(next_start);
            let next = self.text[next_start..next_end].to_string();
            let replacement = format!("{next}\n{block}");
            let shift = next.len() + 1;
            let cursor = self.cursor + shift;
            let anchor = self.anchor.map(|a| a + shift);
            self.apply_edit(first, next_end, &replacement, cursor, anchor, EditRun::None);
        }
    }

    /// Ctrl+/: comment or uncomment touched lines. Comments
    /// go at the shallowest indent; uncommenting requires
    /// every non-empty touched line to carry the marker.
    pub fn toggle_comment(&mut self, prefix: &str, suffix: &str) {
        let (first, last_end) = self.touched_lines();
        let block = self.text[first..last_end].to_string();
        let lines: Vec<&str> = block.split('\n').collect();
        let all_commented = lines.iter().filter(|l| !l.trim().is_empty()).all(|l| {
            let t = l.trim_start();
            t.starts_with(prefix) && (suffix.is_empty() || t.trim_end().ends_with(suffix))
        });
        let mut cursor_shift: isize = 0;
        let mut anchor_shift: isize = 0;
        let mut offset = first;
        let mut out: Vec<String> = Vec::new();
        for line in &lines {
            let indent_len = line.len() - line.trim_start().len();
            let new_line = if line.trim().is_empty() {
                line.to_string()
            } else if all_commented {
                let after = &line[indent_len + prefix.len()..];
                let after = after.strip_prefix(' ').unwrap_or(after);
                let after = if suffix.is_empty() {
                    after.to_string()
                } else {
                    let trimmed = after.trim_end();
                    let stripped = trimmed.strip_suffix(suffix).unwrap_or(trimmed);
                    stripped.strip_suffix(' ').unwrap_or(stripped).to_string()
                };
                format!("{}{after}", &line[..indent_len])
            } else if suffix.is_empty() {
                format!("{}{prefix} {}", &line[..indent_len], &line[indent_len..])
            } else {
                format!(
                    "{}{prefix} {} {suffix}",
                    &line[..indent_len],
                    &line[indent_len..]
                )
            };
            let delta = new_line.len() as isize - line.len() as isize;
            // Positions on this line past the indent shift by
            // the marker delta; earlier lines accumulate.
            let line_end = offset + line.len();
            if self.cursor > offset + indent_len {
                cursor_shift += delta;
            }
            if let Some(anchor) = self.anchor
                && anchor > offset + indent_len
            {
                anchor_shift += delta;
            }
            offset = line_end + 1;
            out.push(new_line);
        }
        let replacement = out.join("\n");
        if replacement == block {
            return;
        }
        let cursor = (self.cursor as isize + cursor_shift).max(first as isize) as usize;
        let anchor = self
            .anchor
            .map(|a| (a as isize + anchor_shift).max(first as isize) as usize);
        self.apply_edit(first, last_end, &replacement, cursor, anchor, EditRun::None);
    }

    // ---------- find / replace ----------

    fn find_from(&self, query: &str, from: usize, case_sensitive: bool) -> Option<usize> {
        if query.is_empty() || query.len() > self.text.len() {
            return None;
        }
        if case_sensitive {
            return self.text[from.min(self.text.len())..]
                .find(query)
                .map(|i| from + i);
        }
        // Case-insensitive without allocating the document:
        // compare char-wise at each char boundary.
        let query_chars: Vec<char> = query.chars().collect();
        let mut pos = self.clamp_boundary(from);
        while pos < self.text.len() {
            let mut matched = true;
            let mut at = pos;
            for qc in &query_chars {
                match self.text[at..].chars().next() {
                    Some(c) if c.to_lowercase().eq(qc.to_lowercase()) => {
                        at += c.len_utf8();
                    }
                    _ => {
                        matched = false;
                        break;
                    }
                }
            }
            if matched {
                return Some(pos);
            }
            pos += self.text[pos..].chars().next().map_or(1, |c| c.len_utf8());
        }
        None
    }

    fn find_before(&self, query: &str, before: usize, case_sensitive: bool) -> Option<usize> {
        let mut last = None;
        let mut from = 0usize;
        while let Some(hit) = self.find_from(query, from, case_sensitive) {
            if hit >= before {
                break;
            }
            last = Some(hit);
            from = hit + 1;
        }
        last
    }

    /// All match ranges (capped, for highlight rendering).
    pub fn find_all(&self, query: &str, case_sensitive: bool, cap: usize) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        let mut from = 0usize;
        while out.len() < cap {
            let Some(hit) = self.find_from(query, from, case_sensitive) else {
                break;
            };
            out.push((hit, hit + query.len()));
            from = hit + query.len().max(1);
        }
        out
    }

    pub fn count_matches(&self, query: &str, case_sensitive: bool) -> usize {
        self.find_all(query, case_sensitive, usize::MAX).len()
    }

    /// Select the next match after the cursor (wrapping).
    /// Returns `(index_1based, total)` for the find bar.
    pub fn find_next(&mut self, query: &str, case_sensitive: bool) -> Option<(usize, usize)> {
        let total = self.count_matches(query, case_sensitive);
        if total == 0 {
            return None;
        }
        let from = self
            .selection_range()
            .map(|(_, end)| end)
            .unwrap_or(self.cursor);
        let hit = self
            .find_from(query, from, case_sensitive)
            .or_else(|| self.find_from(query, 0, case_sensitive))?;
        self.anchor = Some(hit);
        self.cursor = hit + query.len();
        self.run = EditRun::None;
        let index = self.count_matches_before(query, case_sensitive, hit) + 1;
        Some((index, total))
    }

    pub fn find_prev(&mut self, query: &str, case_sensitive: bool) -> Option<(usize, usize)> {
        let total = self.count_matches(query, case_sensitive);
        if total == 0 {
            return None;
        }
        let before = self
            .selection_range()
            .map(|(start, _)| start)
            .unwrap_or(self.cursor);
        let hit = self
            .find_before(query, before, case_sensitive)
            .or_else(|| self.find_before(query, self.text.len() + 1, case_sensitive))?;
        self.anchor = Some(hit);
        self.cursor = hit + query.len();
        self.run = EditRun::None;
        let index = self.count_matches_before(query, case_sensitive, hit) + 1;
        Some((index, total))
    }

    fn count_matches_before(&self, query: &str, case_sensitive: bool, before: usize) -> usize {
        let mut count = 0;
        let mut from = 0usize;
        while let Some(hit) = self.find_from(query, from, case_sensitive) {
            if hit >= before {
                break;
            }
            count += 1;
            from = hit + query.len().max(1);
        }
        count
    }

    /// Replace the current selection when it matches the
    /// query, then select the next match. When the selection
    /// is not a match, just find the next one (VS Code).
    pub fn replace_current(
        &mut self,
        query: &str,
        replacement: &str,
        case_sensitive: bool,
    ) -> Option<(usize, usize)> {
        let is_match = self.selected_text().is_some_and(|selected| {
            if case_sensitive {
                selected == query
            } else {
                selected.to_lowercase() == query.to_lowercase()
            }
        });
        if is_match {
            let (start, end) = self.selection_range().expect("selected");
            let after = start + replacement.len();
            self.apply_edit(start, end, replacement, after, None, EditRun::None);
        }
        self.find_next(query, case_sensitive)
    }

    /// Replace every match as ONE undo step. Returns count.
    pub fn replace_all(&mut self, query: &str, replacement: &str, case_sensitive: bool) -> usize {
        let matches = self.find_all(query, case_sensitive, usize::MAX);
        if matches.is_empty() {
            return 0;
        }
        let mut new_text = String::with_capacity(self.text.len());
        let mut at = 0usize;
        for (start, end) in &matches {
            new_text.push_str(&self.text[at..*start]);
            new_text.push_str(replacement);
            at = *end;
        }
        new_text.push_str(&self.text[at..]);
        let cursor = self.cursor.min(new_text.len());
        let count = matches.len();
        self.apply_edit(0, self.text.len(), &new_text, cursor, None, EditRun::None);
        count
    }

    // ---------- movement ----------

    fn word_left_pos(&self, from: usize) -> usize {
        let is_word = |c: char| c.is_alphanumeric() || c == '_';
        let mut pos = from.min(self.text.len());
        // Skip whitespace/newlines, then the word/punct run.
        while pos > 0 {
            let (i, c) = self.text[..pos].char_indices().next_back().unwrap();
            if !c.is_whitespace() {
                break;
            }
            pos = i;
        }
        if pos == 0 {
            return 0;
        }
        let (_, first) = self.text[..pos].char_indices().next_back().unwrap();
        let word = is_word(first);
        while pos > 0 {
            let (i, c) = self.text[..pos].char_indices().next_back().unwrap();
            if c.is_whitespace() || is_word(c) != word {
                break;
            }
            pos = i;
        }
        pos
    }

    fn word_right_pos(&self, from: usize) -> usize {
        let is_word = |c: char| c.is_alphanumeric() || c == '_';
        let mut pos = from.min(self.text.len());
        while pos < self.text.len() {
            let c = self.text[pos..].chars().next().unwrap();
            if !c.is_whitespace() {
                break;
            }
            pos += c.len_utf8();
        }
        if pos >= self.text.len() {
            return self.text.len();
        }
        let word = is_word(self.text[pos..].chars().next().unwrap());
        while pos < self.text.len() {
            let c = self.text[pos..].chars().next().unwrap();
            if c.is_whitespace() || is_word(c) != word {
                break;
            }
            pos += c.len_utf8();
        }
        pos
    }

    pub fn move_left(&mut self) {
        self.move_left_ext(false);
    }

    pub fn move_left_ext(&mut self, extend: bool) {
        if !extend && let Some((start, _)) = self.selection_range() {
            self.set_cursor(start);
            return;
        }
        let pos = if self.cursor > 0 {
            self.text[..self.cursor]
                .char_indices()
                .next_back()
                .map(|(i, _)| i)
                .unwrap_or(0)
        } else {
            0
        };
        self.set_cursor_ext(pos, extend);
    }

    pub fn move_right(&mut self) {
        self.move_right_ext(false);
    }

    pub fn move_right_ext(&mut self, extend: bool) {
        if !extend && let Some((_, end)) = self.selection_range() {
            self.set_cursor(end);
            return;
        }
        let pos = if self.cursor < self.text.len() {
            self.cursor
                + self.text[self.cursor..]
                    .chars()
                    .next()
                    .map_or(0, |c| c.len_utf8())
        } else {
            self.cursor
        };
        self.set_cursor_ext(pos, extend);
    }

    pub fn move_word_left_ext(&mut self, extend: bool) {
        let pos = self.word_left_pos(self.cursor);
        self.set_cursor_ext(pos, extend);
    }

    pub fn move_word_right_ext(&mut self, extend: bool) {
        let pos = self.word_right_pos(self.cursor);
        self.set_cursor_ext(pos, extend);
    }

    /// Up/down keep the char column, clamping to shorter lines.
    pub fn move_vertical(&mut self, delta_lines: isize) {
        self.move_vertical_ext(delta_lines, false);
    }

    pub fn move_vertical_ext(&mut self, delta_lines: isize, extend: bool) {
        let (line, col) = self.line_col();
        let target = (line as isize + delta_lines).max(1) as usize;
        self.set_cursor_line_col_ext(target - 1, col - 1, extend);
    }

    /// Home: first non-whitespace, toggling to column 0
    /// when already there (VS Code smart home).
    pub fn move_line_start(&mut self) {
        self.move_line_start_ext(false);
    }

    pub fn move_line_start_ext(&mut self, extend: bool) {
        let start = self.line_start_of(self.cursor);
        let line = &self.text[start..self.line_end_of(self.cursor)];
        let first_non_ws = start + (line.len() - line.trim_start().len());
        let target = if self.cursor == first_non_ws {
            start
        } else {
            first_non_ws
        };
        self.set_cursor_ext(target, extend);
    }

    pub fn move_line_end(&mut self) {
        self.move_line_end_ext(false);
    }

    pub fn move_line_end_ext(&mut self, extend: bool) {
        let pos = self.line_end_of(self.cursor);
        self.set_cursor_ext(pos, extend);
    }

    pub fn move_doc_start(&mut self) {
        self.move_doc_start_ext(false);
    }

    pub fn move_doc_start_ext(&mut self, extend: bool) {
        self.set_cursor_ext(0, extend);
    }

    pub fn move_doc_end(&mut self) {
        self.move_doc_end_ext(false);
    }

    pub fn move_doc_end_ext(&mut self, extend: bool) {
        let pos = self.text.len();
        self.set_cursor_ext(pos, extend);
    }
}

#[cfg(test)]
#[path = "editor_tests.rs"]
mod tests;
