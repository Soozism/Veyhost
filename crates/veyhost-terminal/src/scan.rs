//! Byte scanning helpers for the hot stream filters (OSC 133,
//! telnet, paste). A SWAR (SIMD-within-a-register) search over
//! 8-byte words: no dependency, and plain-data chunks — the
//! overwhelmingly common case — are skipped a word at a time
//! instead of byte by byte.

/// Index of the first occurrence of `needle`, if any.
pub(crate) fn find_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    find_byte2(haystack, needle, needle)
}

/// Index of the first occurrence of either needle, if any.
pub(crate) fn find_byte2(haystack: &[u8], a: u8, b: u8) -> Option<usize> {
    let broadcast_a = u64::from_ne_bytes([a; 8]);
    let broadcast_b = u64::from_ne_bytes([b; 8]);
    let mut i = 0;
    while i + 8 <= haystack.len() {
        // from_le_bytes: byte i+j occupies bits 8j..8j+8 on any
        // host, so trailing_zeros/8 is the first match offset.
        let word = u64::from_le_bytes(haystack[i..i + 8].try_into().expect("8 bytes"));
        let found = match_mask(word ^ broadcast_a) | match_mask(word ^ broadcast_b);
        if found != 0 {
            return Some(i + (found.trailing_zeros() / 8) as usize);
        }
        i += 8;
    }
    haystack[i..]
        .iter()
        .position(|&byte| byte == a || byte == b)
        .map(|offset| i + offset)
}

/// 0x80 in every byte lane of `x` that is zero (classic SWAR
/// zero-byte detection).
fn match_mask(x: u64) -> u64 {
    x.wrapping_sub(0x0101_0101_0101_0101) & !x & 0x8080_8080_8080_8080
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_matches_naive_scan() {
        // Deterministic pseudo-random buffers, needles planted at
        // every offset class (word boundaries and tails).
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for len in 0..130usize {
            let mut buf: Vec<u8> = (0..len).map(|_| (next() % 200) as u8).collect();
            for plant in [0usize, 1, 7, 8, 9, 15, 16, 63, 64, 129] {
                if plant >= len {
                    continue;
                }
                let mut planted = buf.clone();
                planted[plant] = 0x1b;
                let expected = planted.iter().position(|&b| b == 0x1b || b == 0x07);
                assert_eq!(find_byte2(&planted, 0x1b, 0x07), expected, "len={len}");
                assert_eq!(
                    find_byte(&planted, 0x1b),
                    planted.iter().position(|&b| b == 0x1b),
                    "len={len}"
                );
            }
            buf.clear();
            assert_eq!(find_byte(&buf, 0x1b), None);
        }
        assert_eq!(find_byte(b"hello", b'x'), None);
        assert_eq!(find_byte(b"", b'x'), None);
    }
}
