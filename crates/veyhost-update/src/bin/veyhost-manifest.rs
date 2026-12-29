//! Release tooling for the signed update manifest.
//!
//! ```text
//! veyhost-manifest keygen <private-key-file>
//!     Generate a release signing key. Writes the private key
//!     (base64, mode 0600 on Unix) to the file — keep it offline /
//!     in CI secrets, never in the repo — and prints the public key
//!     to pin into builds (`VEYHOST_UPDATE_PUBKEY`).
//!
//! veyhost-manifest sign <private-key-file> <manifest.json> <signed-out.json>
//!     Sign an unsigned manifest JSON document.
//!
//! veyhost-manifest verify <public-key-base64> <signed.json>
//!     Verify a signed manifest and print its version/artifacts.
//!
//! veyhost-manifest hash <file>
//!     Print `<sha256>  <size>  <file>` for building a manifest.
//! ```
//!
//! The release workflow (`.github/workflows/release.yml`) calls
//! `hash` + `sign` with the key from CI secrets; a self-hosted
//! channel does exactly the same on any static HTTPS host.

use std::path::Path;
use std::process::ExitCode;

use veyhost_update::{
    Manifest, SignedManifest, generate_signing_key, parse_public_key, public_key_base64,
    sha256_file, signing_key_base64, signing_key_from_base64,
};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("keygen") if args.len() == 2 => keygen(&args[1]),
        Some("sign") if args.len() == 4 => sign(&args[1], &args[2], &args[3]),
        Some("verify") if args.len() == 3 => verify(&args[1], &args[2]),
        Some("hash") if args.len() == 2 => hash(&args[1]),
        _ => Err("usage: veyhost-manifest keygen <private-key-file> | \
             sign <private-key-file> <manifest.json> <signed-out.json> | \
             verify <public-key-base64> <signed.json> | hash <file>"
            .to_string()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("veyhost-manifest: {message}");
            ExitCode::FAILURE
        }
    }
}

fn keygen(private_path: &str) -> Result<(), String> {
    if Path::new(private_path).exists() {
        return Err(format!(
            "{private_path} already exists; refusing to overwrite a signing key"
        ));
    }
    let key = generate_signing_key();
    std::fs::write(private_path, format!("{}\n", signing_key_base64(&key)))
        .map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(private_path, std::fs::Permissions::from_mode(0o600));
    }
    println!("private key written to {private_path} (keep offline / in CI secrets)");
    println!("public key (pin as VEYHOST_UPDATE_PUBKEY):");
    println!("{}", public_key_base64(&key.verifying_key()));
    Ok(())
}

fn sign(private_path: &str, manifest_path: &str, out_path: &str) -> Result<(), String> {
    // The key may come from a file or, in CI, the
    // VEYHOST_UPDATE_SIGNING_KEY environment variable (then pass
    // "-" as the path). It is never printed.
    let key_text = if private_path == "-" {
        std::env::var("VEYHOST_UPDATE_SIGNING_KEY")
            .map_err(|_| "VEYHOST_UPDATE_SIGNING_KEY is not set".to_string())?
    } else {
        std::fs::read_to_string(private_path).map_err(|e| e.to_string())?
    };
    let key = signing_key_from_base64(&key_text).map_err(|e| e.to_string())?;
    let manifest_text = std::fs::read_to_string(manifest_path).map_err(|e| e.to_string())?;
    let manifest: Manifest =
        serde_json::from_str(&manifest_text).map_err(|e| format!("manifest: {e}"))?;
    manifest.validate().map_err(|e| e.to_string())?;
    let signed = SignedManifest::sign(manifest, &key);
    let json = serde_json::to_string_pretty(&signed).map_err(|e| e.to_string())?;
    std::fs::write(out_path, format!("{json}\n")).map_err(|e| e.to_string())?;
    println!(
        "signed {} {} -> {out_path}",
        signed.manifest.channel, signed.manifest.version
    );
    Ok(())
}

fn verify(public_key: &str, signed_path: &str) -> Result<(), String> {
    let key = parse_public_key(public_key).map_err(|e| e.to_string())?;
    let text = std::fs::read_to_string(signed_path).map_err(|e| e.to_string())?;
    let signed: SignedManifest = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let manifest = signed.verify(&key).map_err(|e| e.to_string())?;
    println!(
        "OK {} {} released {}",
        manifest.channel, manifest.version, manifest.released_at
    );
    for (platform, artifact) in &manifest.artifacts {
        println!(
            "  {platform}: {} ({} bytes, {:?})",
            artifact.file_name, artifact.size, artifact.kind
        );
    }
    Ok(())
}

fn hash(path: &str) -> Result<(), String> {
    let digest = sha256_file(Path::new(path)).map_err(|e| e.to_string())?;
    let size = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
    println!("{digest}  {size}  {path}");
    Ok(())
}
