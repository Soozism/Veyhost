//! Remote file tools (audit section 3 parity item 5): preview,
//! search, archive and disk-usage command builders + parsers.
//! Builders validate/shell-escape every value; commands are bounded.

use crate::{OpsError, Result, shell_escape};

fn require_absolute(path: &str) -> Result<()> {
    if path.starts_with('/') && !path.contains('\0') {
        Ok(())
    } else {
        Err(OpsError::InvalidValue {
            field: "path",
            value: path.to_string(),
            reason: "must be an absolute path",
        })
    }
}

pub fn build_preview_command(path: &str, max_bytes: u32) -> Result<String> {
    require_absolute(path)?;
    let max_bytes = max_bytes.clamp(1, 1024 * 1024);
    Ok(format!("head -c {max_bytes} -- {}", shell_escape(path)))
}

pub fn looks_like_text(bytes: &[u8]) -> bool {
    if bytes.contains(&0) || bytes.is_empty() {
        return false;
    }
    if std::str::from_utf8(bytes).is_ok() {
        return true;
    }
    let printable = bytes
        .iter()
        .filter(|b| b.is_ascii_graphic() || b.is_ascii_whitespace())
        .count();
    printable * 100 / bytes.len() >= 95
}

pub fn build_search_command(root: &str, query: &str, limit: u32) -> Result<String> {
    require_absolute(root)?;
    if query.trim().is_empty() || query.contains('\0') {
        return Err(OpsError::InvalidValue {
            field: "query",
            value: query.to_string(),
            reason: "must not be empty",
        });
    }
    let limit = limit.clamp(1, 1000);
    let pattern = format!(
        "*{}*",
        query
            .replace('\\', "\\\\")
            .replace('*', "\\*")
            .replace('?', "\\?")
            .replace('[', "\\[")
    );
    Ok(format!(
        "find {} -iname {} -print 2>/dev/null | head -n {limit}",
        shell_escape(root),
        shell_escape(&pattern)
    ))
}

pub fn parse_search_results(output: &str) -> Vec<String> {
    output
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with('/'))
        .map(str::to_string)
        .collect()
}

pub fn build_archive_command(path: &str, archive_path: &str) -> Result<String> {
    require_absolute(path)?;
    require_absolute(archive_path)?;
    if path == "/" {
        return Err(OpsError::InvalidValue {
            field: "path",
            value: path.to_string(),
            reason: "refusing to archive the filesystem root",
        });
    }
    let (parent, name) = path
        .trim_end_matches('/')
        .rsplit_once('/')
        .unwrap_or(("", path));
    let parent = if parent.is_empty() { "/" } else { parent };
    Ok(format!(
        "tar -czf {} -C {} {}",
        shell_escape(archive_path),
        shell_escape(parent),
        shell_escape(name)
    ))
}

pub fn build_extract_command(archive_path: &str, destination: &str) -> Result<String> {
    require_absolute(archive_path)?;
    require_absolute(destination)?;
    if archive_path.ends_with(".zip") {
        Ok(format!(
            "unzip -o {} -d {}",
            shell_escape(archive_path),
            shell_escape(destination)
        ))
    } else if archive_path.ends_with(".tar.gz") || archive_path.ends_with(".tgz") {
        Ok(format!(
            "tar -xzf {} -C {}",
            shell_escape(archive_path),
            shell_escape(destination)
        ))
    } else {
        Err(OpsError::InvalidValue {
            field: "archive_path",
            value: archive_path.to_string(),
            reason: "only .tar.gz/.tgz/.zip are supported",
        })
    }
}

pub fn build_disk_usage_command(path: &str, limit: u32) -> Result<String> {
    require_absolute(path)?;
    let limit = limit.clamp(1, 200);
    Ok(format!(
        "du -B1 -d 1 -- {} 2>/dev/null | sort -rn | head -n {limit}",
        shell_escape(path)
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskUsageEntry {
    pub bytes: u64,
    pub path: String,
}

pub fn parse_disk_usage(output: &str) -> Vec<DiskUsageEntry> {
    let mut entries: Vec<DiskUsageEntry> = output
        .lines()
        .filter_map(|line| {
            let (bytes, path) = line.split_once(char::is_whitespace)?;
            Some(DiskUsageEntry {
                bytes: bytes.trim().parse().ok()?,
                path: path.trim().to_string(),
            })
        })
        .collect();
    entries.sort_by_key(|entry| std::cmp::Reverse(entry.bytes));
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builders_escape_and_bound() {
        assert!(build_preview_command("relative/path", 10).is_err());
        let search = build_search_command("/var/log", "*.log", 50).unwrap();
        assert!(search.contains("\\*.log"), "{search}");
        assert!(build_archive_command("/", "/tmp/root.tar.gz").is_err());
        assert!(build_extract_command("/tmp/a.rar", "/tmp").is_err());
        assert!(
            build_extract_command("/tmp/a.zip", "/tmp/out")
                .unwrap()
                .starts_with("unzip")
        );
    }

    #[test]
    fn parsers() {
        assert!(looks_like_text(b"hello\nworld"));
        assert!(!looks_like_text(b"\x00\x01\x02"));
        assert_eq!(parse_search_results("/var/log/a.log\nnoise\n").len(), 1);
        let usage = parse_disk_usage("1024\t/var/log\n4096\t/var/lib\n");
        assert_eq!(usage[0].path, "/var/lib");
    }
}

/// Content search (issue #20): fixed-string grep, bounded, binary
/// files skipped (`-I`), line numbers on. The query is a fixed
/// string (`-F`), never a regex the caller did not ask for.
pub fn build_content_search_command(root: &str, query: &str, limit: u32) -> Result<String> {
    require_absolute(root)?;
    if query.trim().is_empty() || query.contains('\0') || query.contains('\n') {
        return Err(OpsError::InvalidValue {
            field: "query",
            value: query.to_string(),
            reason: "must be a single non-empty line",
        });
    }
    let limit = limit.clamp(1, 1000);
    Ok(format!(
        "grep -rInF --max-count=5 -e {} -- {} 2>/dev/null | head -n {limit}",
        shell_escape(query),
        shell_escape(root)
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentHit {
    pub path: String,
    pub line: u64,
    pub text: String,
}

/// Parse `grep -rn` output (`path:line:text`). Paths containing
/// `:<digits>:` are ambiguous in grep's own format; the first
/// numeric field wins, matching how editors jump to hits.
pub fn parse_content_hits(output: &str) -> Vec<ContentHit> {
    let mut hits = Vec::new();
    for line in output.lines() {
        let mut parts = line.splitn(3, ':');
        let (Some(path), Some(num), Some(text)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if !path.starts_with('/') {
            continue;
        }
        let Ok(line_no) = num.parse::<u64>() else {
            continue;
        };
        hits.push(ContentHit {
            path: path.to_string(),
            line: line_no,
            text: text.chars().take(300).collect(),
        });
    }
    hits
}

/// Config versioning (issue #20): snapshot a file beside itself as
/// `<path>.veyhost-<stamp>.bak` before an edit. The stamp is
/// caller-supplied (UTC `YYYYMMDDHHMMSS`) and strictly validated so
/// it can never become a path.
pub fn build_config_snapshot_command(path: &str, stamp: &str) -> Result<String> {
    require_absolute(path)?;
    if stamp.len() != 14 || !stamp.bytes().all(|b| b.is_ascii_digit()) {
        return Err(OpsError::InvalidValue {
            field: "stamp",
            value: stamp.to_string(),
            reason: "must be YYYYMMDDHHMMSS digits",
        });
    }
    let backup = format!("{path}.veyhost-{stamp}.bak");
    Ok(format!(
        "cp -a -- {} {}",
        shell_escape(path),
        shell_escape(&backup)
    ))
}

/// Unified diff of a snapshot against the current file. Exit code 1
/// (files differ) is success for a diff; the caller reads stdout.
pub fn build_config_diff_command(path: &str, snapshot: &str) -> Result<String> {
    require_absolute(path)?;
    require_absolute(snapshot)?;
    Ok(format!(
        "diff -u -- {} {} || test $? -eq 1",
        shell_escape(snapshot),
        shell_escape(path)
    ))
}

/// Restore a config snapshot over the current file, keeping a
/// pre-restore copy so restore itself is undoable.
pub fn build_config_restore_command(path: &str, snapshot: &str, stamp: &str) -> Result<String> {
    require_absolute(snapshot)?;
    let keep = build_config_snapshot_command(path, stamp)?;
    Ok(format!(
        "{keep} && cp -a -- {} {}",
        shell_escape(snapshot),
        shell_escape(path)
    ))
}

#[cfg(test)]
mod issue20_tests {
    use super::*;

    #[test]
    fn content_search_is_fixed_string_and_bounded() {
        let cmd = build_content_search_command("/etc", "a.*b; reboot", 50).unwrap();
        assert!(cmd.contains("grep -rInF"), "{cmd}");
        assert!(cmd.contains("'a.*b; reboot'"), "{cmd}");
        assert!(cmd.ends_with("head -n 50"), "{cmd}");
        assert!(build_content_search_command("etc", "x", 1).is_err());
        assert!(build_content_search_command("/etc", "a\nb", 1).is_err());
    }

    #[test]
    fn content_hits_parse() {
        let hits = parse_content_hits("/etc/nginx.conf:12: listen 80;\nnoise\n/etc/a:3:x:y\n");
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].line, 12);
        assert_eq!(hits[1].text, "x:y");
    }

    #[test]
    fn config_snapshot_diff_restore() {
        let snap = build_config_snapshot_command("/etc/app.conf", "20261230120000").unwrap();
        assert_eq!(
            snap,
            "cp -a -- '/etc/app.conf' '/etc/app.conf.veyhost-20261230120000.bak'"
        );
        assert!(build_config_snapshot_command("/etc/app.conf", "../evil").is_err());
        assert!(
            build_config_diff_command("/etc/app.conf", "/etc/app.conf.veyhost-1.bak")
                .unwrap()
                .starts_with("diff -u")
        );
        let restore = build_config_restore_command(
            "/etc/app.conf",
            "/etc/app.conf.veyhost-20261230110000.bak",
            "20261230120000",
        )
        .unwrap();
        assert!(restore.contains("&& cp -a"), "{restore}");
    }
}
