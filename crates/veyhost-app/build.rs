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
    let icon = manifest_dir.join("../../packaging/icons/veyhost.ico");
    println!("cargo:rerun-if-changed={}", icon.display());
    println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION");
    if !icon.exists() {
        // Text-only checkouts can drop binary icons; packaging
        // regenerates them, but a plain `cargo build` must not fail.
        println!(
            "cargo:warning=icon not found at {}; building without exe resources",
            icon.display()
        );
        return;
    }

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

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let rc_path = out_dir.join("veyhost.rc");
    std::fs::write(&rc_path, rc).unwrap();
    embed_resource::compile(&rc_path, embed_resource::NONE)
        .manifest_optional()
        .unwrap();
}

#[cfg(not(windows))]
fn main() {}
