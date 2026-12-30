//! Biometric unlock platform layer (issue #103).
//!
//! The cryptography is done: the vault file carries a
//! device-secret slot (`veyhost-store` `enable_biometric` /
//! `unlock_vault_with_biometric`), and the random device secret
//! must live in an OS credential store that releases it only
//! after a biometric prompt. What remains is exactly that OS
//! integration, which is platform API work with a real prompt to
//! test on real hardware:
//!
//! - Windows: Windows Hello (`UserConsentVerifier`) + a
//!   credential-locker/DPAPI entry bound to the Hello key.
//! - macOS: LocalAuthentication (`LAContext`) + a Keychain item
//!   with a `SecAccessControl` biometric ACL (needs the signed
//!   app + entitlement from issue #117 to behave in production).
//! - Linux: fprintd/polkit via D-Bus + Secret Service; coverage
//!   varies by distro, so this needs an owner decision on the
//!   supported stack.
//!
//! Until one of those lands, every entry point here refuses with
//! the reason instead of faking it: storing the device secret in
//! a plain keyring/file without a biometric gate would be weaker
//! than the master password, so the slot is never created. The
//! master-password and recovery paths are unaffected.

use crate::shell::Shell;

/// Why biometric unlock cannot run on this build/platform yet.
/// `Ok(())` only once a real prompt-backed store is wired.
pub(crate) fn availability() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        Err(
            "Biometric unlock is not wired yet on Windows: it needs Windows Hello \
             (UserConsentVerifier) plus a Hello-bound credential store, tested on \
             real hardware. Your master password and recovery key are unaffected."
                .into(),
        )
    }
    #[cfg(target_os = "macos")]
    {
        Err(
            "Biometric unlock is not wired yet on macOS: it needs Touch ID \
             (LocalAuthentication) plus a Keychain item with a biometric ACL, \
             which also depends on Developer ID signing (issue #117). Your master \
             password and recovery key are unaffected."
                .into(),
        )
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        Err(
            "Biometric unlock is not wired yet on Linux: it needs an fprintd/polkit \
             prompt plus a Secret Service entry, and the supported distro stack \
             needs an owner decision. Your master password and recovery key are \
             unaffected."
                .into(),
        )
    }
}

/// Store the device secret behind the biometric prompt. Refuses
/// until `availability` is `Ok`, so no slot is ever created that
/// a plain file/keyring read could open.
fn store_device_secret(_secret_b64: &str) -> Result<(), String> {
    availability()
}

/// Prompt and return the stored device secret (base64).
fn load_device_secret_after_prompt() -> Result<String, String> {
    availability()?;
    unreachable!("availability is Ok only with a real platform store")
}

fn delete_device_secret() -> Result<(), String> {
    // Deleting must always be possible, even if the platform
    // store later becomes unavailable: a missing entry is fine.
    Ok(())
}

impl Shell {
    /// Settings → Vault: enable biometric unlock. Creates the
    /// vault slot only after the platform store accepts the
    /// device secret; on refusal nothing is written.
    pub(crate) fn biometric_enable(&mut self) {
        if let Err(reason) = availability() {
            self.status_message = Some(reason);
            return;
        }
        let Some(vault) = &mut self.vault else {
            self.status_message = Some("Unlock your vault first".into());
            return;
        };
        let device_secret = vault.enable_biometric();
        let encoded = veyhost_store::device_secret_to_b64(&device_secret);
        match store_device_secret(&encoded) {
            Ok(()) => {
                self.biometric_slot_present = true;
                self.save_vault();
                self.status_message = Some("Biometric unlock enabled on this device".into());
            }
            Err(reason) => {
                // Roll the slot back: a slot whose secret was
                // never stored is dead weight, not a feature.
                if let Some(vault) = &mut self.vault {
                    vault.disable_biometric();
                }
                self.status_message = Some(reason);
            }
        }
    }

    /// Settings → Vault: remove the slot (always allowed) and
    /// the stored device secret.
    pub(crate) fn biometric_disable(&mut self) {
        if let Some(vault) = &mut self.vault {
            vault.disable_biometric();
        }
        self.biometric_slot_present = false;
        self.save_vault();
        let _ = delete_device_secret();
        self.status_message = Some("Biometric unlock removed from this device".into());
    }

    /// Gate button: prompt, then unlock with the device secret.
    pub(crate) fn biometric_unlock_attempt(&mut self) {
        match load_device_secret_after_prompt() {
            Ok(encoded) => {
                let secret = match veyhost_store::device_secret_from_b64(&encoded) {
                    Ok(secret) => secret,
                    Err(_) => {
                        self.gate_error = Some(
                            "The stored biometric secret is damaged. Use your master \
                             password, then re-enable biometric unlock in Settings."
                                .into(),
                        );
                        return;
                    }
                };
                match veyhost_store::unlock_vault_with_biometric(&self.vault_path, &secret) {
                    Ok(vault) => {
                        self.vault = Some(Box::new(vault));
                        self.status_message = Some("Vault unlocked".into());
                    }
                    Err(e) => self.gate_error = Some(e.to_string()),
                }
            }
            Err(reason) => self.gate_error = Some(reason),
        }
    }

    /// One-line status for the Settings vault card.
    pub(crate) fn biometric_status_line(&self) -> String {
        let enabled = self
            .vault
            .as_ref()
            .is_some_and(|vault| vault.biometric_enabled());
        if enabled {
            "Biometric unlock: enabled on this device.".into()
        } else {
            match availability() {
                Ok(()) => "Biometric unlock: available, not enabled.".into(),
                Err(reason) => reason,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_store_refuses_until_wired() {
        // The honest-blocker contract: no fake biometric gate.
        assert!(availability().is_err());
        assert!(store_device_secret("AAAA").is_err());
        assert!(load_device_secret_after_prompt().is_err());
        assert!(delete_device_secret().is_ok());
    }
}
