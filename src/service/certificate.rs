use crate::report::TlsCertificate;
use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use x509_parser::prelude::{
    ASN1Time, FromDer, GeneralName, SubjectAlternativeName, X509CertificateParser, X509Name,
    oid_registry, oid2abbrev,
};
use x509_parser::{nom::Parser, oid_registry::OID_X509_EXT_SUBJECT_ALT_NAME};

const MAX_DER_BYTES: usize = 32 * 1024;
const MAX_NAME_BYTES: usize = 512;
const MAX_SANS: usize = 32;

pub(super) fn describe(der: &[u8], sha256: String, verified: bool) -> TlsCertificate {
    let mut details = TlsCertificate {
        sha256,
        verified,
        subject: None,
        issuer: None,
        not_before: None,
        not_after: None,
        sans: Vec::new(),
    };
    if der.len() > MAX_DER_BYTES {
        return details;
    }
    let Ok(([], certificate)) = X509CertificateParser::new()
        .with_deep_parse_extensions(false)
        .parse(der)
    else {
        return details;
    };
    details.subject = name_text(certificate.subject());
    details.issuer = name_text(certificate.issuer());
    details.not_before = Some(utc_text(certificate.validity().not_before));
    details.not_after = Some(utc_text(certificate.validity().not_after));
    if let Ok(Some(extension)) = certificate.get_extension_unique(&OID_X509_EXT_SUBJECT_ALT_NAME)
        && let Ok(([], names)) = SubjectAlternativeName::from_der(extension.value)
    {
        details.sans = names
            .general_names
            .into_iter()
            .filter_map(san_text)
            .take(MAX_SANS)
            .collect();
    }
    details
}

fn name_text(name: &X509Name<'_>) -> Option<String> {
    let mut output = String::new();
    for attribute in name.iter_attributes() {
        let Ok(value) = attribute.as_str() else {
            continue;
        };
        if value.is_empty() || value.len() > MAX_NAME_BYTES {
            continue;
        }
        let oid = attribute.attr_type();
        let label = match oid2abbrev(oid, oid_registry()) {
            Ok(label) => Cow::Borrowed(label),
            Err(_) if oid.as_bytes().len() <= 32 => Cow::Owned(oid.to_id_string()),
            Err(_) => continue,
        };
        let mut escaped = String::new();
        for character in value.chars() {
            if matches!(character, ',' | '+' | '=' | '<' | '>' | ';') {
                escaped.push('\\');
            }
            escaped.extend(character.escape_default());
        }
        let separator = if output.is_empty() { "" } else { ", " };
        if output.len() + separator.len() + label.len() + 1 + escaped.len() <= MAX_NAME_BYTES {
            output.push_str(separator);
            output.push_str(&label);
            output.push('=');
            output.push_str(&escaped);
        }
    }
    (!output.is_empty()).then_some(output)
}

fn utc_text(timestamp: ASN1Time) -> String {
    let time = timestamp.to_datetime();
    let (year, month, day) = time.to_calendar_date();
    let (hour, minute, second) = time.to_hms();
    format!(
        "{year:04}-{:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z",
        u8::from(month)
    )
}

fn san_text(name: GeneralName<'_>) -> Option<String> {
    match name {
        GeneralName::DNSName(name) => {
            let domain = name.strip_suffix('.').unwrap_or(name);
            let length = domain.len();
            let domain = domain.strip_prefix("*.").unwrap_or(domain);
            if length > 253
                || !domain.split('.').all(|label| {
                    let label = label.as_bytes();
                    label.len() <= 63
                        && label.first().is_some_and(u8::is_ascii_alphanumeric)
                        && label.last().is_some_and(u8::is_ascii_alphanumeric)
                        && label
                            .iter()
                            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
                })
            {
                return None;
            }
            Some(format!("DNS:{name}"))
        }
        GeneralName::IPAddress(bytes) => {
            let address = match bytes {
                [a, b, c, d] => IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d)),
                _ => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?)),
            };
            Some(format!("IP:{address}"))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_certificate_keeps_handshake_metadata() {
        let details = describe(b"\x30\x05\x01", "test sha256".into(), true);
        assert_eq!(details.sha256, "test sha256");
        assert!(details.verified);
        assert!(details.subject.is_none());
        assert!(details.issuer.is_none());
        assert!(details.not_before.is_none());
        assert!(details.not_after.is_none());
        assert!(details.sans.is_empty());
    }
}
