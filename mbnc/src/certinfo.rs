//! What a certificate file says about itself: validity, names, issuer.

use anyhow::{Context, Result};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct CertInfo {
    /// Unix seconds.
    pub not_before: i64,
    /// Unix seconds.
    pub not_after: i64,
    pub issuer: String,
    pub self_signed: bool,
    /// DNS names and IP addresses from subjectAltName.
    pub names: Vec<String>,
}

/// Parse the first (leaf) certificate of a PEM file.
pub fn read(path: &Path) -> Result<CertInfo> {
    let der = CertificateDer::pem_file_iter(path)
        .with_context(|| format!("reading {}", path.display()))?
        .next()
        .with_context(|| format!("no certificate in {}", path.display()))?
        .with_context(|| format!("parsing {}", path.display()))?;
    parse(&der)
}

pub fn parse(der: &[u8]) -> Result<CertInfo> {
    let (_, cert) =
        x509_parser::parse_x509_certificate(der).map_err(|e| anyhow::anyhow!("parsing certificate: {e}"))?;
    let mut names = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for n in &san.value.general_names {
            match n {
                x509_parser::extensions::GeneralName::DNSName(d) => names.push(d.to_string()),
                x509_parser::extensions::GeneralName::IPAddress(b) => match b.len() {
                    4 => names.push(std::net::Ipv4Addr::from(<[u8; 4]>::try_from(*b).unwrap()).to_string()),
                    16 => names.push(std::net::Ipv6Addr::from(<[u8; 16]>::try_from(*b).unwrap()).to_string()),
                    _ => {}
                },
                _ => {}
            }
        }
    }
    Ok(CertInfo {
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
        issuer: cert.issuer().to_string(),
        self_signed: cert.issuer() == cert.subject(),
        names,
    })
}

pub fn now_secs() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

impl CertInfo {
    /// Whole days until expiry (negative once expired).
    pub fn days_left(&self) -> i64 {
        (self.not_after - now_secs()).div_euclid(86_400)
    }

    /// Does the certificate cover `name` (exactly, or by a `*.` wildcard)?
    pub fn covers(&self, name: &str) -> bool {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        self.names.iter().any(|n| {
            let n = n.to_ascii_lowercase();
            n == name || n.strip_prefix("*.").is_some_and(|base| name.split_once('.').is_some_and(|(_, r)| r == base))
        })
    }

    /// Renew once less than a third of the lifetime remains (30 days of a
    /// 90-day certificate; proportionally less for shorter-lived ones).
    pub fn wants_renewal(&self) -> bool {
        let lifetime = (self.not_after - self.not_before).max(1);
        self.not_after - now_secs() < lifetime / 3
    }

    /// Issued by a Let's Encrypt staging CA (untrusted).
    pub fn is_staging(&self) -> bool {
        self.issuer.contains("STAGING") || self.issuer.contains("Fake LE")
    }

    /// "until 2027-03-01 (84 days)".
    pub fn expiry_text(&self) -> String {
        let date = jiff::Timestamp::from_second(self.not_after)
            .map(|t| t.strftime("%Y-%m-%d").to_string())
            .unwrap_or_else(|_| "?".into());
        let d = self.days_left();
        if d < 0 {
            format!("expired on {date}")
        } else {
            format!("valid until {date} ({d} day{} left)", if d == 1 { "" } else { "s" })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert(names: &[&str], from: i64, to: i64) -> CertInfo {
        // rcgen takes dates; use midnight UTC of the given days.
        let ymd = |secs: i64| {
            let d = jiff::Timestamp::from_second(secs).unwrap().to_zoned_datetime(jiff::tz::TimeZone::UTC).date();
            rcgen::date_time_ymd(d.year().into(), d.month() as u8, d.day() as u8)
        };
        let mut p = rcgen::CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
        p.not_before = ymd(from);
        p.not_after = ymd(to);
        let k = rcgen::KeyPair::generate().unwrap();
        parse(p.self_signed(&k).unwrap().der()).unwrap()
    }

    #[test]
    fn names_and_renewal() {
        let now = now_secs();
        let day = 86_400;
        let c = cert(&["bnc.example.com", "*.example.org", "100.64.0.1"], now - 10 * day, now + 80 * day);
        assert!(c.self_signed);
        assert!(c.covers("bnc.example.com") && c.covers("BNC.example.com."));
        assert!(c.covers("x.example.org") && !c.covers("a.b.example.org") && !c.covers("example.org"));
        assert!(c.covers("100.64.0.1"));
        assert!(!c.wants_renewal());
        assert!((78..=80).contains(&c.days_left()));
        // 90-day cert with 20 days left: renew.
        assert!(cert(&["a.example"], now - 70 * day, now + 20 * day).wants_renewal());
        // 9-day cert with 5 days left: not yet; with 1 day left: renew.
        assert!(!cert(&["a.example"], now - 4 * day, now + 5 * day).wants_renewal());
        assert!(cert(&["a.example"], now - 5 * day, now + day).wants_renewal());
    }
}
