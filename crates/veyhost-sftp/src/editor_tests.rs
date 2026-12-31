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

#[test]
fn selection_extend_replace_and_collapse() {
    let mut buf = EditorBuffer::new("hello world");
    buf.set_cursor(5);
    buf.move_right_ext(true);
    buf.move_right_ext(true);
    assert_eq!(buf.selected_text(), Some(" w"));
    buf.insert("_");
    assert_eq!(buf.text(), "hello_orld");
    assert!(!buf.has_selection());
    // Left collapses to the selection start.
    buf.select_all();
    buf.move_left();
    assert_eq!(buf.cursor(), 0);
    buf.select_all();
    buf.move_right();
    assert_eq!(buf.cursor(), buf.text().len());
    // Word select + smart home.
    let mut buf = EditorBuffer::new("  let answer = 42;");
    buf.set_cursor(8);
    buf.select_word_at_cursor();
    assert_eq!(buf.selected_text(), Some("answer"));
    buf.move_doc_end();
    buf.move_line_start();
    assert_eq!(buf.line_col(), (1, 3));
    buf.move_line_start();
    assert_eq!(buf.line_col(), (1, 1));
}

#[test]
fn undo_redo_coalesces_typing_and_restores_selection() {
    let mut buf = EditorBuffer::new("base");
    buf.move_doc_end();
    for c in [" ", "o", "n", "e"] {
        buf.insert(c);
    }
    assert_eq!(buf.text(), "base one");
    assert!(buf.undo(), "whole typing run is one step");
    assert_eq!(buf.text(), "base");
    assert!(buf.redo());
    assert_eq!(buf.text(), "base one");
    // A fresh edit clears redo.
    assert!(buf.undo());
    buf.insert("!");
    assert!(!buf.can_redo());
    // Selection replace undoes back to the selection.
    let mut buf = EditorBuffer::new("hello world");
    buf.set_cursor(6);
    buf.move_doc_end_ext(true);
    buf.insert("there");
    assert_eq!(buf.text(), "hello there");
    assert!(buf.undo());
    assert_eq!(buf.text(), "hello world");
    assert_eq!(buf.selected_text(), Some("world"));
    // Backspace run coalesces too.
    let mut buf = EditorBuffer::new("abcdef");
    buf.move_doc_end();
    buf.backspace();
    buf.backspace();
    buf.backspace();
    assert_eq!(buf.text(), "abc");
    assert!(buf.undo());
    assert_eq!(buf.text(), "abcdef");
}

#[test]
fn line_operations_duplicate_move_delete_comment_indent() {
    let mut buf = EditorBuffer::new("one\ntwo\nthree");
    buf.set_cursor_line_col(1, 1);
    buf.duplicate_line();
    assert_eq!(buf.text(), "one\ntwo\ntwo\nthree");
    assert_eq!(buf.line_col().0, 3);
    buf.move_line(-1);
    assert_eq!(buf.text(), "one\ntwo\ntwo\nthree");
    buf.set_cursor_line_col(3, 0);
    buf.move_line(-1);
    assert_eq!(buf.text(), "one\ntwo\nthree\ntwo");
    buf.delete_line(); // cursor followed "three" up
    assert_eq!(buf.text(), "one\ntwo\ntwo");
    assert!(buf.undo());
    assert_eq!(buf.text(), "one\ntwo\nthree\ntwo");

    let mut buf = EditorBuffer::new("let x = 1;\n    let y = 2;");
    buf.select_all();
    buf.toggle_comment("//", "");
    assert_eq!(buf.text(), "// let x = 1;\n    // let y = 2;");
    buf.toggle_comment("//", "");
    assert_eq!(buf.text(), "let x = 1;\n    let y = 2;");
    buf.indent_lines();
    assert_eq!(buf.text(), "    let x = 1;\n        let y = 2;");
    buf.dedent();
    assert_eq!(buf.text(), "let x = 1;\n    let y = 2;");
}

#[test]
fn find_replace_next_prev_all_and_case() {
    let mut buf = EditorBuffer::new("Cat cat CAT dog cat");
    assert_eq!(buf.count_matches("cat", false), 4);
    assert_eq!(buf.count_matches("cat", true), 2);
    assert_eq!(buf.find_next("cat", true), Some((1, 2)));
    assert_eq!(buf.selected_text(), Some("cat"));
    assert_eq!(buf.find_next("cat", true), Some((2, 2)));
    assert_eq!(buf.find_next("cat", true), Some((1, 2)), "wraps");
    assert_eq!(buf.find_prev("cat", true), Some((2, 2)), "wraps back");
    // Replace current, then all as one undo step.
    assert_eq!(buf.replace_current("cat", "fox", true), Some((1, 1)));
    assert_eq!(buf.text(), "Cat cat CAT dog fox");
    assert_eq!(buf.replace_all("cat", "fox", false), 3);
    assert_eq!(buf.text(), "fox fox fox dog fox");
    assert!(buf.undo());
    assert_eq!(buf.text(), "Cat cat CAT dog fox");
    assert_eq!(buf.find_next("zebra", false), None);
}

#[test]
fn word_movement_cut_copy_line_and_goto() {
    let mut buf = EditorBuffer::new("alpha beta\ngamma delta");
    buf.move_word_right_ext(false);
    assert_eq!(buf.cursor(), 5);
    buf.move_word_right_ext(true);
    assert_eq!(buf.selected_text(), Some(" beta"));
    buf.delete_word_left();
    assert_eq!(buf.text(), "alpha\ngamma delta");
    buf.goto_line(2);
    assert_eq!(buf.line_col().0, 2);
    assert_eq!(buf.copy_text().as_deref(), Some("gamma delta"));
    assert_eq!(buf.cut().as_deref(), Some("gamma delta"));
    assert_eq!(buf.text(), "alpha\n");
    assert!(buf.undo());
    assert_eq!(buf.text(), "alpha\ngamma delta");
}
