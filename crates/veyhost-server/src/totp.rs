//! TOTP two-factor authentication (issue #9).
//!
//! RFC 4226 HOTP / RFC 6238 TOTP with HMAC-SHA-1, 30-second
//! steps and 6-digit codes — the profile every authenticator app
//! speaks. SHA-1 is implemented here in ~50 lines instead of
//! adding a dependency for one HMAC: it is used only inside
//! HMAC (where SHA-1 collision attacks do not apply), and the
//! implementation is pinned by the RFC test vectors below.
//!
//! The server stores the shared secret (it must, to verify
//! codes); that secret protects the *account login* only and
//! reveals nothing about vault contents, which stay
//! zero-knowledge. Codes are single-use: the last accepted time
//! step is recorded and a code from that step or earlier is
//! refused, so a captured code cannot be replayed inside its
//! validity window.

/// Seconds per TOTP step (RFC 6238 default).
pub(crate) const STEP_SECS: i64 = 30;
/// Secret length: 160 bits, the RFC 4226 recommended size.
pub(crate) const SECRET_BYTES: usize = 20;

/// SHA-1 (FIPS 180-1). Only ever used inside HMAC below.
fn sha1(input: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = input.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a827999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; 20] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..20].copy_from_slice(&sha1(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + message.len());
    inner.extend(key_block.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(message);
    let inner_hash = sha1(&inner);
    let mut outer = Vec::with_capacity(64 + 20);
    outer.extend(key_block.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    sha1(&outer)
}

/// The 6-digit code for one time step.
pub(crate) fn code_for_step(secret: &[u8], step: i64) -> String {
    let mac = hmac_sha1(secret, &step.to_be_bytes());
    let offset = (mac[19] & 0x0f) as usize;
    let binary = (u32::from(mac[offset]) & 0x7f) << 24
        | u32::from(mac[offset + 1]) << 16
        | u32::from(mac[offset + 2]) << 8
        | u32::from(mac[offset + 3]);
    format!("{:06}", binary % 1_000_000)
}

/// Verify `code` at `now_unix`, tolerating one step of clock
/// skew either way. Returns the matched step so the caller can
/// record it and refuse replays; `last_used_step` is that
/// record (`None` before first use).
pub(crate) fn verify(
    secret: &[u8],
    code: &str,
    now_unix: i64,
    last_used_step: Option<i64>,
) -> Option<i64> {
    let code = code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let step = now_unix.div_euclid(STEP_SECS);
    for candidate in [step - 1, step, step + 1] {
        // Constant-time-ish compare: codes are short-lived and
        // login is rate-limited, but there is no reason to leak
        // a prefix oracle either.
        let expected = code_for_step(secret, candidate);
        let mut diff = 0u8;
        for (a, b) in expected.bytes().zip(code.bytes()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            if last_used_step.is_some_and(|last| candidate <= last) {
                return None;
            }
            return Some(candidate);
        }
    }
    None
}

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// RFC 4648 base32 without padding, as authenticator apps
/// expect in `otpauth://` URLs and manual-entry keys.
pub(crate) fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(5) {
        let mut buf = [0u8; 5];
        buf[..chunk.len()].copy_from_slice(chunk);
        let bits = u64::from_be_bytes([0, 0, 0, buf[0], buf[1], buf[2], buf[3], buf[4]]);
        let chars = (chunk.len() * 8).div_ceil(5);
        for i in 0..chars {
            let shift = 35 - i * 5;
            out.push(BASE32[((bits >> shift) & 0x1f) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_matches_fips_vectors() {
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            hex(&sha1(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn totp_matches_rfc6238_vectors() {
        // RFC 6238 Appendix B, SHA-1 secret "12345678901234567890".
        let secret = b"12345678901234567890";
        for (time, expected_8) in [
            (59i64, "94287082"),
            (1_111_111_109, "07081804"),
            (1_111_111_111, "14050471"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
        ] {
            let code = code_for_step(secret, time / STEP_SECS);
            assert_eq!(code, &expected_8[2..], "time {time}");
        }
    }

    #[test]
    fn verify_tolerates_skew_and_refuses_replay() {
        let secret = b"12345678901234567890";
        let now = 1_234_567_890;
        let code = code_for_step(secret, now / STEP_SECS);
        let step = verify(secret, &code, now, None).expect("valid code");
        // Same code again: replay refused.
        assert_eq!(verify(secret, &code, now, Some(step)), None);
        // Previous step's code inside the skew window works once.
        let prev = code_for_step(secret, now / STEP_SECS - 1);
        assert!(verify(secret, &prev, now, None).is_some());
        // Garbage shapes never verify.
        assert_eq!(verify(secret, "12345", now, None), None);
        assert_eq!(verify(secret, "abcdef", now, None), None);
        assert_eq!(verify(secret, "000000", now, None), None);
    }

    #[test]
    fn base32_matches_rfc4648() {
        assert_eq!(base32_encode(b""), "");
        assert_eq!(base32_encode(b"f"), "MY");
        assert_eq!(base32_encode(b"fo"), "MZXQ");
        assert_eq!(base32_encode(b"foo"), "MZXW6");
        assert_eq!(base32_encode(b"foob"), "MZXW6YQ");
        assert_eq!(base32_encode(b"fooba"), "MZXW6YTB");
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
    }
}
