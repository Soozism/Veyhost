//! Host-key pin hostname normalisation (issue #81), split out of
//! `data.rs` so the vault-state file stays under its size cap
//! (issue #79 ratchet).

/// Canonical form of a hostname for host-key pinning (issue #81).
///
/// Pins used to be keyed by the raw hostname string, so the same
/// server reached as `Example.com`, `example.com.` (trailing root
/// dot), `[2001:db8::1]` or `2001:0db8:0000::1` got separate pins
/// — each one a fresh TOFU prompt, and a changed key on one
/// spelling did not warn on another. Normalising before lookup
/// *and* storage closes that: trim, strip IPv6 brackets, strip
/// trailing dots, lowercase, and canonicalise IP literals through
/// `IpAddr` (zone ids are kept, lowercased). Existing pins stored
/// un-normalised still match, because both sides are normalised
/// at lookup. (IDNA/punycode conversion is not done: a Unicode
/// name and its `xn--` form remain distinct pins — the safe
/// direction, an extra prompt rather than a missed warning.)
pub fn normalize_pin_hostname(hostname: &str) -> String {
    let mut host = hostname.trim();
    if host.starts_with('[') && host.ends_with(']') && host.len() > 2 {
        host = &host[1..host.len() - 1];
    }
    let host = host.trim_end_matches('.');
    let (addr, zone) = match host.split_once('%') {
        Some((addr, zone)) => (addr, Some(zone)),
        None => (host, None),
    };
    if let Ok(ip) = addr.parse::<std::net::IpAddr>() {
        return match zone {
            Some(zone) => format!("{ip}%{}", zone.to_lowercase()),
            None => ip.to_string(),
        };
    }
    host.to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::normalize_pin_hostname;

    #[test]
    fn spellings_collapse_to_one_pin() {
        assert_eq!(normalize_pin_hostname(" Example.COM. "), "example.com");
        assert_eq!(normalize_pin_hostname("example.com.."), "example.com");
        assert_eq!(normalize_pin_hostname("[2001:0db8:0000::1]"), "2001:db8::1");
        assert_eq!(normalize_pin_hostname("192.168.1.10"), "192.168.1.10");
        // Leading-zero IPv4 does not parse as an IP in Rust (some
        // resolvers read it as octal): a distinct pin spelling, an
        // extra prompt rather than a missed warning.
        assert_eq!(normalize_pin_hostname("192.168.001.010"), "192.168.001.010");
        assert_eq!(normalize_pin_hostname("fe80::1%ETH0"), "fe80::1%eth0");
    }
}
