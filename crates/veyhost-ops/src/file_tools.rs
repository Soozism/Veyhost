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
