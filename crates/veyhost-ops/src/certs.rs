//! TLS certificates, expiry warnings and SSH key rotation
//! (issue #23). Discovery is agentless: `openssl x509` already on
//! the server reads each certificate; nothing is issued or renewed
//! here (out of scope). Rotation is an ordered, confirm-gated plan
//! built on the authorized_keys commands from issue #21.

use crate::users::{build_add_authorized_key_command, build_remove_authorized_key_command};
use crate::{Result, normalize_script_line_endings, section, split_sections};
use std::borrow::Cow;

pub const CERTS_SCRIPT: &str = r#"echo '@@veyhost:certs@@'
if ! command -v openssl >/dev/null 2>&1; then echo 'VEYHOST_NO_OPENSSL';
else
for cert in /etc/letsencrypt/live/*/cert.pem /etc/ssl/certs/*.pem /etc/pki/tls/certs/*.crt /etc/nginx/ssl/*.crt /etc/caddy/*.crt; do
  [ -f "$cert" ] || continue
  echo "CERT $cert"
  openssl x509 -noout -subject -issuer -enddate -in "$cert" 2>/dev/null
done
fi
echo "@@veyhost:exit:certs:$?@@"
"#;

pub fn certs_script_bytes() -> Cow<'static, [u8]> {
    normalize_script_line_endings(CERTS_SCRIPT)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsCertificate {
    pub path: String,
    pub subject: String,
    pub issuer: String,
    /// Unix seconds; `None` when openssl's date did not parse.
    pub not_after_unix: Option<i64>,
    pub lets_encrypt: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiry {
    Expired,
    /// Expires within 14 days.
    Critical,
    /// Expires within 30 days.
    Warning,
    Ok,
    Unknown,
}

impl TlsCertificate {
    pub fn expiry(&self, now_unix: i64) -> Expiry {
        match self.not_after_unix {
            None => Expiry::Unknown,
            Some(end) if end <= now_unix => Expiry::Expired,
            Some(end) if end - now_unix <= 14 * 86_400 => Expiry::Critical,
            Some(end) if end - now_unix <= 30 * 86_400 => Expiry::Warning,
            Some(_) => Expiry::Ok,
        }
    }
    pub fn days_left(&self, now_unix: i64) -> Option<i64> {
        self.not_after_unix
            .map(|end| (end - now_unix).div_euclid(86_400))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CertsSnapshot {
    pub openssl_present: bool,
    pub certificates: Vec<TlsCertificate>,
}

pub fn parse_certs_output(output: &str) -> CertsSnapshot {
    let sections = split_sections(output);
    let Some(s) = section(&sections, "certs") else {
        return CertsSnapshot::default();
    };
    if s.body.contains("VEYHOST_NO_OPENSSL") {
        return CertsSnapshot::default();
    }
    let mut snap = CertsSnapshot {
        openssl_present: true,
        certificates: Vec::new(),
    };
    let mut current: Option<TlsCertificate> = None;
    for line in s.body.lines() {
        let line = line.trim();
        if let Some(path) = line.strip_prefix("CERT ") {
            if let Some(cert) = current.take() {
                snap.certificates.push(cert);
            }
            current = Some(TlsCertificate {
                path: path.trim().to_string(),
                subject: String::new(),
                issuer: String::new(),
                not_after_unix: None,
                lets_encrypt: path.contains("/letsencrypt/"),
            });
            continue;
        }
        let Some(cert) = current.as_mut() else {
            continue;
        };
        if let Some(v) = line.strip_prefix("subject=") {
            cert.subject = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("issuer=") {
            cert.issuer = v.trim().to_string();
            if cert.issuer.contains("Let's Encrypt") {
                cert.lets_encrypt = true;
            }
        } else if let Some(v) = line.strip_prefix("notAfter=") {
            cert.not_after_unix = parse_openssl_date(v.trim());
        }
    }
    if let Some(cert) = current.take() {
        snap.certificates.push(cert);
    }
    snap.certificates
        .sort_by_key(|c| c.not_after_unix.unwrap_or(i64::MAX));
    snap
}

/// Parse openssl's `notAfter` format: `Dec 30 12:00:00 2026 GMT`
/// (day may be space-padded). Pure civil-date math, no chrono dep.
pub fn parse_openssl_date(text: &str) -> Option<i64> {
    let f: Vec<&str> = text.split_whitespace().collect();
    if f.len() < 5 {
        return None;
    }
    let month = match f[0] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let day: i64 = f[1].parse().ok()?;
    let mut hms = f[2].split(':');
    let (h, m, s): (i64, i64, i64) = (
        hms.next()?.parse().ok()?,
        hms.next()?.parse().ok()?,
        hms.next()?.parse().ok()?,
    );
    let year: i64 = f[3].parse().ok()?;
    if f[4] != "GMT" && f[4] != "UTC" {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + h * 3600 + m * 60 + s)
}

/// Howard Hinnant's days-from-civil (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// One-click SSH key rotation plan (issue #23): install the new
/// key, prove login with it (the app reconnects), only then remove
/// the old key. Each step is a separate command so the UI can
/// confirm and verify between steps — removing the old key before
/// the new one is proven is how people lock themselves out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRotationPlan {
    pub install_new_key: String,
    pub remove_old_key: String,
}

pub fn plan_key_rotation(home: &str, old_key: &str, new_key: &str) -> Result<KeyRotationPlan> {
    Ok(KeyRotationPlan {
        install_new_key: build_add_authorized_key_command(home, new_key)?,
        remove_old_key: build_remove_authorized_key_command(home, old_key)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openssl_date_parses() {
        // 2026-12-30 12:00:00 UTC
        assert_eq!(
            parse_openssl_date("Dec 30 12:00:00 2026 GMT"),
            Some(1_798_632_000)
        );
        assert_eq!(parse_openssl_date("Jan  1 00:00:00 1970 GMT"), Some(0));
        assert_eq!(parse_openssl_date("garbage"), None);
    }

    #[test]
    fn certs_parse_and_classify() {
        let out = "@@veyhost:certs@@\nCERT /etc/letsencrypt/live/example.com/cert.pem\nsubject=CN = example.com\nissuer=C = US, O = Let's Encrypt, CN = R3\nnotAfter=Jan 10 12:00:00 2027 GMT\nCERT /etc/ssl/certs/ca.pem\nsubject=CN = CA\nissuer=CN = CA\nnotAfter=Dec 30 12:00:00 2030 GMT\n@@veyhost:exit:certs:0@@\n";
        let snap = parse_certs_output(out);
        assert!(snap.openssl_present);
        assert_eq!(snap.certificates.len(), 2);
        assert!(snap.certificates[0].lets_encrypt);
        let now = parse_openssl_date("Dec 30 12:00:00 2026 GMT").unwrap();
        assert_eq!(snap.certificates[0].expiry(now), Expiry::Critical);
        assert_eq!(snap.certificates[0].days_left(now), Some(11));
        assert_eq!(snap.certificates[1].expiry(now), Expiry::Ok);
    }

    #[test]
    fn rotation_plan_orders_install_before_remove() {
        let old =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl old";
        let new =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB new";
        let plan = plan_key_rotation("/home/sooz", old, new).unwrap();
        assert!(plan.install_new_key.contains("new"));
        assert!(plan.remove_old_key.contains("old"));
        assert!(plan_key_rotation("/home/sooz", old, "not a key").is_err());
    }
}
