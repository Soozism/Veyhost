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

/// The editable document: normalized text, the last saved
/// snapshot, and a byte cursor that always sits on a char
/// boundary. No selection — the light editor edits at the
/// cursor; paste inserts at the cursor.
#[derive(Debug, Clone)]
pub struct EditorBuffer {
    text: String,
    saved: String,
    cursor: usize,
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

    pub fn set_cursor(&mut self, byte: usize) {
        let mut pos = byte.min(self.text.len());
        while pos > 0 && !self.text.is_char_boundary(pos) {
            pos -= 1;
        }
        self.cursor = pos;
    }

    /// Place the cursor by 0-based line and char column
    /// (mouse clicks); both clamp to the document.
    pub fn set_cursor_line_col(&mut self, line: usize, col_chars: usize) {
        let mut start = 0usize;
        for _ in 0..line {
            match self.text[start..].find('\n') {
                Some(j) => start += j + 1,
                None => {
                    start = self.text.len();
                    break;
                }
            }
        }
        let line_text = self.text[start..].split('\n').next().unwrap_or_default();
        let offset = line_text
            .char_indices()
            .nth(col_chars)
            .map(|(i, _)| i)
            .unwrap_or(line_text.len());
        self.cursor = start + offset;
    }

    /// Insert typed/pasted text at the cursor. CRLF folds to
    /// LF; control characters other than tab/newline are
    /// dropped (a paste must not smuggle NULs into the file).
    pub fn insert(&mut self, insert: &str) {
        let cleaned: String = insert
            .replace("\r\n", "\n")
            .chars()
            .filter(|c| *c == '\n' || *c == '\t' || !c.is_control())
            .collect();
        if cleaned.is_empty() {
            return;
        }
        self.newlines += cleaned.bytes().filter(|b| *b == b'\n').count();
        self.text.insert_str(self.cursor, &cleaned);
        self.cursor += cleaned.len();
    }

    /// Enter: newline plus the current line's leading indent,
    /// so config/code blocks keep their shape.
    pub fn insert_newline(&mut self) {
        let line_start = self.text[..self.cursor]
            .rfind('\n')
            .map(|i| i + 1)
            .unwrap_or(0);
        let indent: String = self.text[line_start..self.cursor]
            .chars()
            .take_while(|c| *c == ' ' || *c == '\t')
            .collect();
        self.insert(&format!("\n{indent}"));
    }

    /// Tab inserts spaces to the next multiple of four columns
    /// (rendering a literal tab in GPUI text is unreliable, and
    /// existing tabs in the file are left untouched).
    pub fn insert_tab(&mut self) {
        let (_, col) = self.line_col();
        let spaces = 4 - ((col - 1) % 4);
        self.insert(&" ".repeat(spaces));
    }

    /// Shift+Tab: remove up to four leading spaces (or one tab)
    /// from the cursor's line.
    pub fn dedent(&mut self) {
        let line_start = self.text[..self.cursor]
            .rfind('\n')
            .map(|i| i + 1)
            .unwrap_or(0);
        let rest = &self.text[line_start..];
        let remove = if rest.starts_with('\t') {
            1
        } else {
            rest.chars().take(4).take_while(|c| *c == ' ').count()
        };
        if remove > 0 {
            self.text.replace_range(line_start..line_start + remove, "");
            self.cursor = self.cursor.saturating_sub(remove).max(line_start);
        }
    }

    pub fn backspace(&mut self) {
        if self.cursor == 0 {
            return;
        }
        let start = self.text[..self.cursor]
            .char_indices()
            .next_back()
            .map(|(i, _)| i)
            .unwrap_or(0);
        if self.text[start..self.cursor].starts_with('\n') {
            self.newlines -= 1;
        }
        self.text.replace_range(start..self.cursor, "");
        self.cursor = start;
    }

    pub fn delete(&mut self) {
        if self.cursor >= self.text.len() {
            return;
        }
        let end = self.cursor
            + self.text[self.cursor..]
                .chars()
                .next()
                .map_or(0, |c| c.len_utf8());
        if self.text[self.cursor..end].starts_with('\n') {
            self.newlines -= 1;
        }
        self.text.replace_range(self.cursor..end, "");
    }

    pub fn move_left(&mut self) {
        if self.cursor > 0 {
            self.cursor = self.text[..self.cursor]
                .char_indices()
                .next_back()
                .map(|(i, _)| i)
                .unwrap_or(0);
        }
    }

    pub fn move_right(&mut self) {
        if self.cursor < self.text.len() {
            self.cursor += self.text[self.cursor..]
                .chars()
                .next()
                .map_or(0, |c| c.len_utf8());
        }
    }

    /// Up/down keep the char column, clamping to shorter lines.
    pub fn move_vertical(&mut self, delta_lines: isize) {
        let (line, col) = self.line_col();
        let target = (line as isize + delta_lines).max(1) as usize;
        self.set_cursor_line_col(target - 1, col - 1);
    }

    pub fn move_line_start(&mut self) {
        self.cursor = self.text[..self.cursor]
            .rfind('\n')
            .map(|i| i + 1)
            .unwrap_or(0);
    }

    pub fn move_line_end(&mut self) {
        self.cursor = self.text[self.cursor..]
            .find('\n')
            .map(|i| self.cursor + i)
            .unwrap_or(self.text.len());
    }

    pub fn move_doc_start(&mut self) {
        self.cursor = 0;
    }

    pub fn move_doc_end(&mut self) {
        self.cursor = self.text.len();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(language: Language, line: &str) -> Vec<(String, TokenKind)> {
        highlight_line(language, line)
            .into_iter()
            .map(|t| (line[t.start..t.end].to_string(), t.kind))
            .collect()
    }

    #[test]
    fn guard_refuses_large_binary_and_non_utf8() {
        assert!(check_editor_size(MAX_EDITOR_BYTES as u64, "/a").is_ok());
        let err = check_editor_size(MAX_EDITOR_BYTES as u64 + 1, "/big.log").unwrap_err();
        assert!(
            err.contains("/big.log") && err.contains("system editor"),
            "{err}"
        );
        assert!(decode_editor_text(b"hello\n", "/a").is_ok());
        assert!(
            decode_editor_text(b"a\0b", "/bin")
                .unwrap_err()
                .contains("binary")
        );
        assert!(
            decode_editor_text(&[0xff, 0xfe], "/x")
                .unwrap_err()
                .contains("UTF-8")
        );
        let many = "x\n".repeat(MAX_EDITOR_LINES + 1);
        assert!(
            decode_editor_text(many.as_bytes(), "/x")
                .unwrap_err()
                .contains("lines")
        );
    }

    #[test]
    fn language_detection_by_name_and_extension() {
        assert_eq!(Language::detect("/etc/nginx/nginx.conf"), Language::Ini);
        assert_eq!(Language::detect("/srv/app/main.rs"), Language::Rust);
        assert_eq!(Language::detect("/srv/Dockerfile"), Language::Dockerfile);
        assert_eq!(Language::detect("/srv/.env"), Language::Ini);
        assert_eq!(Language::detect("/srv/data.yaml"), Language::Yaml);
        assert_eq!(Language::detect("/srv/notes"), Language::Plain);
        assert_eq!(Language::detect("/srv/.bashrc"), Language::Plain);
    }

    #[test]
    fn highlight_covers_line_exactly_including_unicode() {
        for (lang, line) in [
            (Language::Rust, "let s = \"héllo\"; // کامنت"),
            (Language::Shell, "echo $HOME/${USER} # hi"),
            (Language::Yaml, "port: 8080 # web"),
            (Language::Json, "\"name\": \"veyhost\","),
            (Language::Plain, "just some text 123"),
            (Language::Python, "def f(x): return x + 1"),
        ] {
            let tokens = highlight_line(lang, line);
            let joined: String = tokens.iter().map(|t| &line[t.start..t.end]).collect();
            assert_eq!(joined, line, "{lang:?}");
            assert!(tokens.iter().all(|t| t.start < t.end));
        }
    }

    #[test]
    fn highlight_classifies_basic_tokens() {
        let rust = kinds(Language::Rust, "pub fn main() { let n = 42; } // go");
        assert!(rust.contains(&("pub".into(), TokenKind::Keyword)));
        assert!(rust.contains(&("42".into(), TokenKind::Number)));
        assert!(rust.contains(&("// go".into(), TokenKind::Comment)));

        let yaml = kinds(Language::Yaml, "port: 8080");
        assert_eq!(yaml[0], ("port".into(), TokenKind::Property));
        assert!(yaml.contains(&("8080".into(), TokenKind::Number)));

        let json = kinds(Language::Json, "\"name\": \"veyhost\"");
        assert_eq!(json[0], ("\"name\"".into(), TokenKind::Property));
        assert!(json.contains(&("\"veyhost\"".into(), TokenKind::Str)));

        let shell = kinds(Language::Shell, "export PATH=$HOME/bin");
        assert!(shell.contains(&("export".into(), TokenKind::Keyword)));
        assert!(shell.contains(&("$HOME".into(), TokenKind::Variable)));

        // A '#' inside a string is not a comment.
        let py = kinds(Language::Python, "x = \"# not comment\"");
        assert!(py.contains(&("\"# not comment\"".into(), TokenKind::Str)));
        assert!(!py.iter().any(|(_, k)| *k == TokenKind::Comment));
    }

    #[test]
    fn buffer_dirty_tracks_saved_snapshot_exactly() {
        let mut buf = EditorBuffer::new("hello\n");
        assert!(!buf.is_dirty());
        buf.move_doc_end();
        buf.insert("!");
        assert!(buf.is_dirty());
        buf.backspace();
        assert!(!buf.is_dirty(), "editing back to original clears dirty");
        buf.insert("?");
        buf.mark_saved();
        assert!(!buf.is_dirty());
    }

    #[test]
    fn buffer_preserves_crlf_on_save() {
        let mut buf = EditorBuffer::new("a\r\nb\r\n");
        assert_eq!(buf.text(), "a\nb\n");
        buf.move_doc_end();
        buf.insert("c");
        assert_eq!(buf.to_save_text(), "a\r\nb\r\nc");
        let lf = EditorBuffer::new("a\nb\n");
        assert_eq!(lf.to_save_text(), "a\nb\n");
    }

    #[test]
    fn buffer_editing_and_cursor_movement() {
        let mut buf = EditorBuffer::new("one\n  two\nthree");
        assert_eq!(buf.line_count(), 3);
        buf.set_cursor_line_col(1, 5);
        assert_eq!(buf.line_col(), (2, 6));
        buf.insert_newline();
        // Auto-indent copies the two leading spaces.
        assert_eq!(buf.text(), "one\n  two\n  \nthree");
        assert_eq!(buf.line_col(), (3, 3));
        buf.insert("x");
        buf.move_vertical(-2);
        assert_eq!(buf.line_col(), (1, 4));
        buf.move_line_start();
        assert_eq!(buf.line_col(), (1, 1));
        buf.move_line_end();
        assert_eq!(buf.line_col(), (1, 4));
        buf.delete(); // the newline
        assert!(buf.text().starts_with("one  two"));
        // Paste folds CRLF and drops control characters.
        buf.move_doc_end();
        buf.insert("a\r\nb\0c");
        assert!(buf.text().ends_with("a\nbc"));
    }

    #[test]
    fn buffer_line_count_tracks_edits() {
        let mut buf = EditorBuffer::new("a\r\nb\r\n");
        assert_eq!(buf.line_count(), 3);
        assert_eq!(buf.save_len(), 6);
        buf.move_doc_end();
        buf.insert("c\nd");
        assert_eq!(buf.line_count(), 4);
        buf.backspace();
        buf.backspace(); // removes the newline
        assert_eq!(buf.line_count(), 3);
        buf.move_doc_start();
        buf.delete(); // 'a'
        buf.delete(); // newline
        assert_eq!(buf.line_count(), 2);
        assert_eq!(buf.text(), "b\nc");
    }

    #[test]
    fn buffer_tab_dedent_and_unicode_cursor() {
        let mut buf = EditorBuffer::new("héllo");
        buf.set_cursor(2); // inside 'é' — clamps to its start
        assert_eq!(buf.cursor(), 1);
        buf.move_right();
        assert_eq!(buf.cursor(), 3);
        buf.backspace();
        assert_eq!(buf.text(), "hllo");

        let mut buf = EditorBuffer::new("    x");
        buf.move_doc_end();
        buf.dedent();
        assert_eq!(buf.text(), "x");
        buf.move_doc_start();
        buf.insert_tab();
        assert_eq!(buf.text(), "    x");
    }
}
