//! Stay-signed-in platform layer.
//!
//! The vault file carries a device-secret slot (created by
//! `veyhost-store` `enable_biometric`); the random device secret
//! itself lives only in the OS credential store — Windows
//! Credential Manager (DPAPI-protected, per Windows user) —
//! never in a plaintext file. With it, the app reopens unlocked
//! across restarts until the user explicitly locks/logs out,
//! which deletes both the slot and the stored secret.
//!
//! Platforms without a wired OS store refuse honestly instead
//! of falling back to a file: macOS Keychain / Linux Secret
//! Service integration is not wired yet, so there the master
//! password is asked on every launch, as before.

use std::path::Path;

use gpui::{Context, Window};

use crate::shell::Shell;

/// Credential target name, scoped to this vault file so several
/// data directories never share a secret. FNV-1a of the path:
/// an identifier, not a secret.
#[cfg(any(target_os = "windows", test))]
fn target_name(vault_path: &Path) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in vault_path.to_string_lossy().bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("Veyhost/vault-session/{hash:016x}")
}

/// `Ok(())` when this platform has a real OS credential store.
pub(crate) fn availability() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err(
            "Staying signed in needs an OS credential store, which is not wired \
             on this platform yet (Windows Credential Manager is). Your master \
             password is asked on each launch here."
                .into(),
        )
    }
}

#[cfg(target_os = "windows")]
mod windows_store {
    //! Minimal Credential Manager FFI (advapi32): no extra
    //! dependency for three calls. The blob is DPAPI-protected
    //! by Windows for the current user and persists across
    //! restarts (`CRED_PERSIST_LOCAL_MACHINE`).

    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    const CRED_TYPE_GENERIC: u32 = 1;
    const CRED_PERSIST_LOCAL_MACHINE: u32 = 2;

    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    struct CredentialW {
        flags: u32,
        cred_type: u32,
        target_name: *mut u16,
        comment: *mut u16,
        last_written: FileTime,
        credential_blob_size: u32,
        credential_blob: *mut u8,
        persist: u32,
        attribute_count: u32,
        attributes: *mut std::ffi::c_void,
        target_alias: *mut u16,
        user_name: *mut u16,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn CredWriteW(credential: *const CredentialW, flags: u32) -> i32;
        fn CredReadW(
            target_name: *const u16,
            cred_type: u32,
            flags: u32,
            credential: *mut *mut CredentialW,
        ) -> i32;
        fn CredDeleteW(target_name: *const u16, cred_type: u32, flags: u32) -> i32;
        fn CredFree(buffer: *mut std::ffi::c_void);
    }

    fn wide(text: &str) -> Vec<u16> {
        OsStr::new(text).encode_wide().chain([0]).collect()
    }

    fn last_error() -> String {
        std::io::Error::last_os_error().to_string()
    }

    pub fn store(target: &str, secret: &[u8]) -> Result<(), String> {
        let mut target_w = wide(target);
        let mut user_w = wide("veyhost");
        let mut blob = secret.to_vec();
        let credential = CredentialW {
            flags: 0,
            cred_type: CRED_TYPE_GENERIC,
            target_name: target_w.as_mut_ptr(),
            comment: std::ptr::null_mut(),
            last_written: FileTime { low: 0, high: 0 },
            credential_blob_size: blob.len() as u32,
            credential_blob: blob.as_mut_ptr(),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            attribute_count: 0,
            attributes: std::ptr::null_mut(),
            target_alias: std::ptr::null_mut(),
            user_name: user_w.as_mut_ptr(),
        };
        // SAFETY: all pointers reference live buffers for the
        // call; Windows copies what it stores.
        let ok = unsafe { CredWriteW(&credential, 0) };
        if ok == 0 {
            Err(format!(
                "Windows Credential Manager refused: {}",
                last_error()
            ))
        } else {
            Ok(())
        }
    }

    pub fn load(target: &str) -> Result<Vec<u8>, String> {
        let target_w = wide(target);
        let mut credential: *mut CredentialW = std::ptr::null_mut();
        // SAFETY: out-pointer is valid; the returned allocation
        // is freed with CredFree on every path below.
        let ok = unsafe { CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut credential) };
        if ok == 0 || credential.is_null() {
            return Err(format!(
                "no stored session in Windows Credential Manager: {}",
                last_error()
            ));
        }
        // SAFETY: CredReadW succeeded, so the struct and blob
        // are valid until CredFree.
        let secret = unsafe {
            let cred = &*credential;
            std::slice::from_raw_parts(cred.credential_blob, cred.credential_blob_size as usize)
                .to_vec()
        };
        unsafe { CredFree(credential.cast()) };
        Ok(secret)
    }

    pub fn delete(target: &str) -> Result<(), String> {
        let target_w = wide(target);
        // SAFETY: target_w is a live NUL-terminated wide string.
        let ok = unsafe { CredDeleteW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0) };
        // ERROR_NOT_FOUND (1168) just means already gone.
        if ok == 0 && std::io::Error::last_os_error().raw_os_error() != Some(1168) {
            Err(format!(
                "Windows Credential Manager delete failed: {}",
                last_error()
            ))
        } else {
            Ok(())
        }
    }
}

fn store_device_secret(vault_path: &Path, secret_b64: &str) -> Result<(), String> {
    availability()?;
    #[cfg(target_os = "windows")]
    {
        windows_store::store(&target_name(vault_path), secret_b64.as_bytes())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (vault_path, secret_b64);
        unreachable!("availability is Ok only with a real platform store")
    }
}

fn load_device_secret(vault_path: &Path) -> Result<String, String> {
    availability()?;
    #[cfg(target_os = "windows")]
    {
        let bytes = windows_store::load(&target_name(vault_path))?;
        String::from_utf8(bytes).map_err(|_| "stored session secret is damaged".to_string())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = vault_path;
        unreachable!("availability is Ok only with a real platform store")
    }
}

fn delete_device_secret(vault_path: &Path) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        windows_store::delete(&target_name(vault_path))
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = vault_path;
        Ok(())
    }
}

impl Shell {
    /// Turn stay-signed-in on for this device: fresh device
    /// secret into the OS store, slot into the vault file.
    /// On refusal the slot is rolled back — never a slot whose
    /// secret lives nowhere, never a secret in a plain file.
    pub(crate) fn persistent_session_enable(&mut self) -> Result<(), String> {
        availability()?;
        let Some(vault) = &mut self.vault else {
            return Err("Unlock your vault first".into());
        };
        if vault.biometric_enabled() {
            // Slot exists; only re-store if the OS entry is gone.
            if load_device_secret(&self.vault_path).is_ok() {
                self.biometric_slot_present = true;
                return Ok(());
            }
        }
        let device_secret = vault.enable_biometric();
        let encoded = veyhost_store::device_secret_to_b64(&device_secret);
        match store_device_secret(&self.vault_path, &encoded) {
            Ok(()) => {
                self.biometric_slot_present = true;
                self.save_vault();
                Ok(())
            }
            Err(reason) => {
                if let Some(vault) = &mut self.vault {
                    vault.disable_biometric();
                }
                Err(reason)
            }
        }
    }

    /// Turn stay-signed-in off: slot and OS entry both go.
    pub(crate) fn persistent_session_disable(&mut self) {
        if let Some(vault) = &mut self.vault {
            vault.disable_biometric();
        }
        self.biometric_slot_present = false;
        self.save_vault();
        let _ = delete_device_secret(&self.vault_path);
    }

    /// After a password/recovery unlock (or vault creation):
    /// if the user wants to stay signed in, arm the persistent
    /// session so the next launch opens unlocked.
    pub(crate) fn arm_persistent_session(&mut self) {
        if !self.stay_signed_in {
            return;
        }
        if let Err(reason) = self.persistent_session_enable() {
            // Not fatal: this session is unlocked either way.
            self.status_message = Some(format!(
                "Vault unlocked. Staying signed in is unavailable: {reason}"
            ));
        }
    }

    /// Startup / gate: reopen unlocked from the OS store.
    /// Returns true when the vault is now open.
    pub(crate) fn try_persistent_unlock(&mut self) -> bool {
        if !self.stay_signed_in || !self.biometric_slot_present || self.vault.is_some() {
            return false;
        }
        let Ok(encoded) = load_device_secret(&self.vault_path) else {
            return false;
        };
        let Ok(secret) = veyhost_store::device_secret_from_b64(&encoded) else {
            return false;
        };
        match veyhost_store::unlock_vault_with_biometric(&self.vault_path, &secret) {
            Ok(vault) => {
                self.vault = Some(Box::new(vault));
                true
            }
            Err(_) => false,
        }
    }

    /// Gate button (after auto-lock): unlock from the OS store
    /// without retyping the master password.
    pub(crate) fn biometric_unlock_attempt(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.try_persistent_unlock() {
            self.gate_error = None;
            self.status_message = Some("Vault unlocked".into());
            self.after_unlock(window, cx);
        } else {
            self.gate_error = Some(
                "The stored session could not unlock this vault. Use your master password.".into(),
            );
        }
    }

    /// Settings toggle for stay-signed-in.
    pub(crate) fn set_stay_signed_in(&mut self, on: bool) {
        self.stay_signed_in = on;
        self.save_appearance();
        if on {
            match self.persistent_session_enable() {
                Ok(()) => {
                    self.status_message =
                        Some("You will stay signed in on this device until you lock".into());
                }
                Err(reason) => self.status_message = Some(reason),
            }
        } else {
            self.persistent_session_disable();
            self.status_message =
                Some("Staying signed in is off; your master password will be asked".into());
        }
    }

    /// One-line status for the Settings vault card.
    pub(crate) fn biometric_status_line(&self) -> String {
        if self.stay_signed_in && self.biometric_slot_present {
            "Staying signed in on this device (secret in the OS credential store, \
             never a plain file). Locking the vault logs this device out."
                .into()
        } else if self.stay_signed_in {
            match availability() {
                Ok(()) => "Staying signed in will arm after this unlock.".into(),
                Err(reason) => reason,
            }
        } else {
            "Staying signed in is off on this device.".into()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(any(target_os = "windows", test))]
    fn target_name_is_scoped_and_stable() {
        let a = target_name(Path::new("/data/vault.json"));
        assert_eq!(a, target_name(Path::new("/data/vault.json")));
        assert_ne!(a, target_name(Path::new("/other/vault.json")));
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn platform_store_refuses_until_wired() {
        // No fake gate: without an OS store nothing is stored.
        assert!(availability().is_err());
        assert!(store_device_secret(Path::new("/x"), "AAAA").is_err());
        assert!(load_device_secret(Path::new("/x")).is_err());
        assert!(delete_device_secret(Path::new("/x")).is_ok());
    }
}
