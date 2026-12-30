//! Windows executable resources (issue #68): embed the app icon
//! and a VERSIONINFO block (FileVersion/ProductVersion from the
//! workspace version) so Explorer, the taskbar and SmartScreen
//! show Veyhost's identity instead of a generic binary. No-op on
//! every other platform; the icon is packaging/icons/veyhost.ico.

#[cfg(windows)]
fn main() {
    use std::fmt::Write as _;
    use std::path::PathBuf;

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let packaged_icon = manifest_dir.join("../../packaging/icons/veyhost.ico");
    let icon_b64 = manifest_dir.join("assets/veyhost.ico.b64");
    println!("cargo:rerun-if-changed={}", packaged_icon.display());
    println!("cargo:rerun-if-changed={}", icon_b64.display());
    println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION");
    // Text-only checkouts (snapshot pushes) drop the binary .ico,
    // which used to warn on every Windows build and ship a generic
    // exe icon. The same icon is committed base64-encoded next to
    // this crate; decode it into OUT_DIR when the binary is absent
    // so the resource is always embedded, warning-free.
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let icon = if packaged_icon.exists() {
        packaged_icon
    } else {
        let encoded = std::fs::read_to_string(&icon_b64)
            .expect("assets/veyhost.ico.b64 must exist when packaging icon is absent");
        let decoded = decode_base64(&encoded);
        assert!(
            decoded.starts_with(&[0, 0, 1, 0]),
            "decoded icon is not an ICO file"
        );
        let path = out_dir.join("veyhost.ico");
        std::fs::write(&path, decoded).unwrap();
        path
    };

    // VERSIONINFO needs numeric x.y.z.w; strip any prerelease
    // suffix (issue #66), keep the full semver in the strings.
    let version = std::env::var("CARGO_PKG_VERSION").unwrap();
    let numeric: Vec<u64> = version
        .split(['-', '+'])
        .next()
        .unwrap()
        .split('.')
        .map(|part| part.parse().unwrap_or(0))
        .collect();
    let (major, minor, patch) = (
        numeric.first().copied().unwrap_or(0),
        numeric.get(1).copied().unwrap_or(0),
        numeric.get(2).copied().unwrap_or(0),
    );
    let icon_rc = icon.display().to_string().replace('\\', "/");

    let mut rc = String::new();
    let _ = writeln!(rc, "1 ICON \"{icon_rc}\"");
    let _ = writeln!(rc, "1 VERSIONINFO");
    let _ = writeln!(rc, " FILEVERSION {major},{minor},{patch},0");
    let _ = writeln!(rc, " PRODUCTVERSION {major},{minor},{patch},0");
    let _ = writeln!(rc, " FILEFLAGSMASK 0x3fL");
    let _ = writeln!(rc, " FILEFLAGS 0x0L");
    let _ = writeln!(rc, " FILEOS 0x40004L");
    let _ = writeln!(rc, " FILETYPE 0x1L");
    let _ = writeln!(rc, " FILESUBTYPE 0x0L");
    let _ = writeln!(rc, "BEGIN");
    let _ = writeln!(rc, "  BLOCK \"StringFileInfo\"");
    let _ = writeln!(rc, "  BEGIN");
    let _ = writeln!(rc, "    BLOCK \"040904B0\"");
    let _ = writeln!(rc, "    BEGIN");
    for (key, value) in [
        ("CompanyName", "Veyhost".to_string()),
        (
            "FileDescription",
            "SSH client with agentless server operations".to_string(),
        ),
        ("FileVersion", version.clone()),
        ("InternalName", "veyhost".to_string()),
        ("OriginalFilename", "veyhost.exe".to_string()),
        ("ProductName", "Veyhost".to_string()),
        ("ProductVersion", version.clone()),
    ] {
        let _ = writeln!(rc, "      VALUE \"{key}\", \"{value}\"");
    }
    let _ = writeln!(rc, "    END");
    let _ = writeln!(rc, "  END");
    let _ = writeln!(rc, "  BLOCK \"VarFileInfo\"");
    let _ = writeln!(rc, "  BEGIN");
    let _ = writeln!(rc, "    VALUE \"Translation\", 0x409, 1200");
    let _ = writeln!(rc, "  END");
    let _ = writeln!(rc, "END");

    let rc_path = out_dir.join("veyhost.rc");
    std::fs::write(&rc_path, rc).unwrap();
    embed_resource::compile(&rc_path, embed_resource::NONE)
        .manifest_optional()
        .unwrap();
}

#[cfg(not(windows))]
fn main() {}

/// Minimal base64 decoder for the committed icon (build scripts
/// stay dependency-free; input is our own asset, whitespace and
/// padding only).
#[cfg(windows)]
fn decode_base64(input: &str) -> Vec<u8> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some(u32::from(byte - b'A')),
            b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for byte in input.bytes() {
        if byte == b'=' {
            break;
        }
        let Some(v) = value(byte) else { continue };
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}
