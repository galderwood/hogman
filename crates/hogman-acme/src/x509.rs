//! Pure-Rust, `#![forbid(unsafe_code)]` ASN.1 DER inspection for X.509 leaf
//! certificates and PKCS#10 CSRs.
//!
//! Provides:
//! - Strict single-SAN extraction & validation for CSRs and issued leaf certs.
//! - RFC 9773 ARI `CertificateIdentifier` (`base64url(AKI).base64url(serial)`)
//!   extraction directly from the leaf `CertificateDer`.
//! - Validity window (`not_before`, `not_after`) and CA basic-constraints check.

use std::collections::HashSet;

use instant_acme::CertificateIdentifier;
use rustls_pki_types::{CertificateDer, Der};

use crate::fqdn::{ShareFqdn, validate_single_san};
use crate::{AcmeError, Result};

// Standard X.509 / PKCS#10 OIDs (DER value octets without tag/length).
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11]; // 2.5.29.17
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13]; // 2.5.29.19
const OID_AUTHORITY_KEY_IDENTIFIER: &[u8] = &[0x55, 0x1D, 0x23]; // 2.5.29.35
const OID_EXTENSION_REQUEST: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x0E]; // 1.2.840.113549.1.9.14

const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_CTX_0_PRIMITIVE: u8 = 0x80;
const TAG_CTX_2_PRIMITIVE: u8 = 0x82;
const TAG_CTX_0_CONSTRUCTED: u8 = 0xA0;
const TAG_CTX_3_CONSTRUCTED: u8 = 0xA3;

/// Parsed metadata from an X.509 leaf certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafCertInfo {
    /// DER value octets of the certificate `serialNumber` INTEGER (including leading sign byte).
    pub raw_serial: Vec<u8>,
    /// Optional DER value octets of the `AuthorityKeyIdentifier.keyIdentifier` OCTET STRING.
    pub authority_key_identifier: Option<Vec<u8>>,
    /// RFC 9773 `CertificateIdentifier` if `authority_key_identifier` is present.
    pub ari_cert_id: Option<String>,
    /// Extracted DNS SAN entries (`dNSName`).
    pub dns_sans: Vec<String>,
    /// True if any non-DNS `GeneralName` entry appeared in the SAN extension.
    pub has_non_dns_san: bool,
    /// True if `BasicConstraints.cA` is true.
    pub is_ca: bool,
    /// Certificate `notBefore` as Unix epoch seconds.
    pub not_before_unix: i64,
    /// Certificate `notAfter` as Unix epoch seconds.
    pub not_after_unix: i64,
}

impl LeafCertInfo {
    /// Builds an `instant_acme::CertificateIdentifier` if this certificate has an AKI extension.
    pub fn to_ari_certificate_identifier(&self) -> Option<CertificateIdentifier<'static>> {
        let aki = self.authority_key_identifier.as_deref()?;
        Some(
            CertificateIdentifier::new(Der::from_slice(aki), Der::from_slice(&self.raw_serial))
                .into_owned(),
        )
    }
}

/// Extracted SANs and subject public key bytes from a PKCS#10 CSR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsrSanInfo {
    pub dns_sans: Vec<String>,
    pub has_non_dns_san: bool,
    /// Raw public key bytes from the CSR's `SubjectPublicKeyInfo.subjectPublicKey` BIT STRING.
    pub subject_public_key_bytes: Vec<u8>,
}

/// Parses an X.509 v3 DER certificate and extracts serial, AKI, validity, CA flag, and SANs.
pub fn parse_leaf_cert(cert_der: &CertificateDer<'_>) -> Result<LeafCertInfo> {
    let mut outer = DerReader::new(cert_der.as_ref());
    let cert_seq = outer.read_tag(TAG_SEQUENCE)?;
    outer.expect_eof()?;

    let mut cert = DerReader::new(cert_seq);
    let tbs_bytes = cert.read_tag(TAG_SEQUENCE)?;
    // Skip signatureAlgorithm and signatureValue (still structurally check they exist).
    let _sig_alg = cert.read_tag(TAG_SEQUENCE)?;
    let _sig_val = cert.read_tlv()?;
    cert.expect_eof()?;

    let mut tbs = DerReader::new(tbs_bytes);
    // Optional explicit [0] version
    if tbs.peek_tag() == Some(TAG_CTX_0_CONSTRUCTED) {
        let _version = tbs.read_tag(TAG_CTX_0_CONSTRUCTED)?;
    }

    let raw_serial = tbs.read_tag(TAG_INTEGER)?.to_vec();
    if raw_serial.is_empty() {
        return Err(AcmeError::Protocol("certificate has empty serialNumber".into()));
    }

    // signature AlgorithmIdentifier
    let _tbs_sig = tbs.read_tag(TAG_SEQUENCE)?;
    // issuer Name
    let _issuer = tbs.read_tag(TAG_SEQUENCE)?;
    // validity SEQUENCE { notBefore, notAfter }
    let validity_bytes = tbs.read_tag(TAG_SEQUENCE)?;
    let (not_before_unix, not_after_unix) = parse_validity(validity_bytes)?;
    // subject Name
    let _subject = tbs.read_tag(TAG_SEQUENCE)?;
    // subjectPublicKeyInfo
    let _spki = tbs.read_tag(TAG_SEQUENCE)?;

    let mut authority_key_identifier = None;
    let mut dns_sans = Vec::new();
    let mut has_non_dns_san = false;
    let mut is_ca = false;

    let mut seen_extensions_block = false;
    let mut seen_oids = HashSet::new();

    while !tbs.is_eof() {
        let (tag, value) = tbs.read_tlv()?;
        if tag == TAG_CTX_3_CONSTRUCTED {
            if seen_extensions_block {
                return Err(AcmeError::Protocol(
                    "duplicate X.509 extensions block in certificate".into(),
                ));
            }
            seen_extensions_block = true;
            let mut ext_wrap = DerReader::new(value);
            let exts_seq = ext_wrap.read_tag(TAG_SEQUENCE)?;
            ext_wrap.expect_eof()?;
            parse_extensions(
                exts_seq,
                &mut seen_oids,
                &mut authority_key_identifier,
                &mut dns_sans,
                &mut has_non_dns_san,
                &mut is_ca,
            )?;
        }
    }

    let ari_cert_id = authority_key_identifier.as_deref().map(|aki| {
        CertificateIdentifier::new(Der::from_slice(aki), Der::from_slice(&raw_serial)).to_string()
    });

    Ok(LeafCertInfo {
        raw_serial,
        authority_key_identifier,
        ari_cert_id,
        dns_sans,
        has_non_dns_san,
        is_ca,
        not_before_unix,
        not_after_unix,
    })
}

/// Parses a PKCS#10 DER CSR and extracts its `SubjectAltName` extension entries.
pub fn parse_csr_sans(csr_der: &[u8]) -> Result<CsrSanInfo> {
    let mut outer = DerReader::new(csr_der);
    let csr_seq = outer.read_tag(TAG_SEQUENCE)?;
    outer.expect_eof()?;

    let mut csr = DerReader::new(csr_seq);
    let cri_bytes = csr.read_tag(TAG_SEQUENCE)?;
    let _sig_alg = csr.read_tag(TAG_SEQUENCE)?;
    let _sig = csr.read_tlv()?;
    csr.expect_eof()?;

    let mut cri = DerReader::new(cri_bytes);
    let _version = cri.read_tag(TAG_INTEGER)?;
    let _subject = cri.read_tag(TAG_SEQUENCE)?;
    let spki_bytes = cri.read_tag(TAG_SEQUENCE)?;
    let subject_public_key_bytes = parse_spki_bitstring(spki_bytes)?;

    let mut dns_sans = Vec::new();
    let mut has_non_dns_san = false;

    if !cri.is_eof() {
        let attrs_bytes = cri.read_tag(TAG_CTX_0_CONSTRUCTED)?;
        let mut attrs = DerReader::new(attrs_bytes);
        let mut seen_oids = HashSet::new();
        while !attrs.is_eof() {
            let attr_seq = attrs.read_tag(TAG_SEQUENCE)?;
            let mut attr = DerReader::new(attr_seq);
            let oid = attr.read_tag(TAG_OID)?;
            let values_set = attr.read_tag(TAG_SET)?;
            if oid == OID_EXTENSION_REQUEST {
                let mut set_reader = DerReader::new(values_set);
                while !set_reader.is_eof() {
                    let exts_seq = set_reader.read_tag(TAG_SEQUENCE)?;
                    let mut ignored_aki = None;
                    let mut ignored_ca = false;
                    parse_extensions(
                        exts_seq,
                        &mut seen_oids,
                        &mut ignored_aki,
                        &mut dns_sans,
                        &mut has_non_dns_san,
                        &mut ignored_ca,
                    )?;
                }
            }
        }
    }

    Ok(CsrSanInfo {
        dns_sans,
        has_non_dns_san,
        subject_public_key_bytes,
    })
}

fn parse_spki_bitstring(spki_bytes: &[u8]) -> Result<Vec<u8>> {
    let mut r = DerReader::new(spki_bytes);
    let _alg = r.read_tag(TAG_SEQUENCE)?;
    let bit_string = r.read_tag(0x03)?;
    r.expect_eof()?;
    if bit_string.is_empty() || bit_string[0] != 0 {
        return Err(AcmeError::Protocol(
            "invalid SubjectPublicKeyInfo BIT STRING".into(),
        ));
    }
    Ok(bit_string[1..].to_vec())
}

/// Verifies that a PKCS#10 CSR strictly carries only the single expected FQDN SAN.
pub fn verify_csr_single_san(csr_der: &[u8], expected: &ShareFqdn) -> Result<()> {
    let info = parse_csr_sans(csr_der)?;
    validate_single_san(expected, &info.dns_sans, info.has_non_dns_san)
        .map_err(|e| AcmeError::SingleSanViolation(e.to_string()))
}

/// Parses and verifies that an issued leaf certificate is NOT a CA cert and strictly
/// carries only the single expected FQDN SAN.
pub fn verify_leaf_cert_single_san(
    leaf_der: &CertificateDer<'_>,
    expected: &ShareFqdn,
) -> Result<LeafCertInfo> {
    let info = parse_leaf_cert(leaf_der)?;
    if info.is_ca {
        return Err(AcmeError::SingleSanViolation(
            "issued leaf certificate has BasicConstraints cA=true".into(),
        ));
    }
    validate_single_san(expected, &info.dns_sans, info.has_non_dns_san)
        .map_err(|e| AcmeError::SingleSanViolation(e.to_string()))?;
    Ok(info)
}

/// Parses a PEM certificate chain into DER certificates (leaf first).
pub fn parse_pem_cert_chain(cert_pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    if cert_pem.len() > crate::MAX_CERT_CHAIN_BYTES {
        return Err(AcmeError::Protocol(format!(
            "certificate PEM size ({} bytes) exceeds maximum allowed {} bytes",
            cert_pem.len(),
            crate::MAX_CERT_CHAIN_BYTES
        )));
    }
    let mut reader = std::io::BufReader::new(cert_pem.as_bytes());
    let mut certs = Vec::new();
    for item in rustls_pemfile::certs(&mut reader) {
        let cert = item.map_err(|e| AcmeError::Protocol(format!("invalid certificate PEM: {e}")))?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(AcmeError::Protocol(
            "certificate PEM contained zero certificates".into(),
        ));
    }
    Ok(certs)
}

/// Parses a PEM-encoded private key into `PrivateKeyDer`.
pub fn parse_pem_private_key(key_pem: &str) -> Result<rustls_pki_types::PrivateKeyDer<'static>> {
    let mut reader = std::io::BufReader::new(key_pem.as_bytes());
    rustls_pemfile::private_key(&mut reader)
        .map_err(|e| AcmeError::Protocol(format!("invalid private key PEM: {e}")))?
        .ok_or_else(|| AcmeError::Protocol("private key PEM contained no key".into()))
}

fn parse_extensions<'a>(
    exts_seq: &'a [u8],
    seen_oids: &mut HashSet<&'a [u8]>,
    aki_out: &mut Option<Vec<u8>>,
    dns_sans: &mut Vec<String>,
    has_non_dns_san: &mut bool,
    is_ca: &mut bool,
) -> Result<()> {
    let mut exts = DerReader::new(exts_seq);
    while !exts.is_eof() {
        let ext_bytes = exts.read_tag(TAG_SEQUENCE)?;
        let mut ext = DerReader::new(ext_bytes);
        let oid = ext.read_tag(TAG_OID)?;
        // Optional `critical BOOLEAN DEFAULT FALSE`
        if ext.peek_tag() == Some(TAG_BOOLEAN) {
            let _critical = ext.read_tag(TAG_BOOLEAN)?;
        }
        let extn_value = ext.read_tag(TAG_OCTET_STRING)?;
        ext.expect_eof()?;

        if oid == OID_SUBJECT_ALT_NAME {
            if !seen_oids.insert(oid) {
                return Err(AcmeError::Protocol(
                    "duplicate SubjectAltName extension in X.509 structure".into(),
                ));
            }
            parse_san_extension(extn_value, dns_sans, has_non_dns_san)?;
        } else if oid == OID_AUTHORITY_KEY_IDENTIFIER {
            if !seen_oids.insert(oid) {
                return Err(AcmeError::Protocol(
                    "duplicate AuthorityKeyIdentifier extension in X.509 structure".into(),
                ));
            }
            if let Some(kid) = parse_aki_extension(extn_value)? {
                *aki_out = Some(kid);
            }
        } else if oid == OID_BASIC_CONSTRAINTS {
            if !seen_oids.insert(oid) {
                return Err(AcmeError::Protocol(
                    "duplicate BasicConstraints extension in X.509 structure".into(),
                ));
            }
            *is_ca = parse_basic_constraints_is_ca(extn_value)?;
        }
    }
    Ok(())
}

fn parse_san_extension(
    extn_value: &[u8],
    dns_sans: &mut Vec<String>,
    has_non_dns_san: &mut bool,
) -> Result<()> {
    let mut outer = DerReader::new(extn_value);
    let seq = outer.read_tag(TAG_SEQUENCE)?;
    outer.expect_eof()?;

    let mut names = DerReader::new(seq);
    while !names.is_eof() {
        let (tag, value) = names.read_tlv()?;
        if tag == TAG_CTX_2_PRIMITIVE {
            let dns = std::str::from_utf8(value)
                .map_err(|_| AcmeError::Protocol("non-UTF8 dNSName in SAN extension".into()))?;
            dns_sans.push(dns.to_owned());
        } else {
            *has_non_dns_san = true;
        }
    }
    Ok(())
}

fn parse_aki_extension(extn_value: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut outer = DerReader::new(extn_value);
    let seq = outer.read_tag(TAG_SEQUENCE)?;
    outer.expect_eof()?;

    let mut fields = DerReader::new(seq);
    while !fields.is_eof() {
        let (tag, value) = fields.read_tlv()?;
        if tag == TAG_CTX_0_PRIMITIVE {
            return Ok(Some(value.to_vec()));
        }
    }
    Ok(None)
}

fn parse_basic_constraints_is_ca(extn_value: &[u8]) -> Result<bool> {
    let mut outer = DerReader::new(extn_value);
    let seq = outer.read_tag(TAG_SEQUENCE)?;
    outer.expect_eof()?;

    let mut fields = DerReader::new(seq);
    if fields.peek_tag() == Some(TAG_BOOLEAN) {
        let val = fields.read_tag(TAG_BOOLEAN)?;
        return Ok(val.first().copied().unwrap_or(0) != 0);
    }
    Ok(false)
}

fn parse_validity(validity_bytes: &[u8]) -> Result<(i64, i64)> {
    let mut r = DerReader::new(validity_bytes);
    let (t1, v1) = r.read_tlv()?;
    let (t2, v2) = r.read_tlv()?;
    r.expect_eof()?;
    let nb = parse_asn1_time(t1, v1)?;
    let na = parse_asn1_time(t2, v2)?;
    Ok((nb, na))
}

fn parse_asn1_time(tag: u8, bytes: &[u8]) -> Result<i64> {
    let s = std::str::from_utf8(bytes)
        .map_err(|_| AcmeError::Protocol("invalid UTF-8 in X.509 time".into()))?;
    if !s.is_ascii() {
        return Err(AcmeError::Protocol(format!(
            "non-ASCII characters in X.509 time {s:?}"
        )));
    }
    match tag {
        TAG_UTC_TIME => {
            // YYMMDDHHMMSSZ (13 bytes per DER)
            if s.len() != 13 || !s.ends_with('Z') {
                return Err(AcmeError::Protocol(format!("invalid UTCTime {s:?}")));
            }
            let yy = parse_digits(&s[0..2])?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            let month = parse_digits(&s[2..4])?;
            let day = parse_digits(&s[4..6])?;
            let hour = parse_digits(&s[6..8])?;
            let min = parse_digits(&s[8..10])?;
            let sec = parse_digits(&s[10..12])?;
            ymdhms_to_unix(year, month, day, hour, min, sec)
        }
        TAG_GENERALIZED_TIME => {
            // YYYYMMDDHHMMSSZ (15 bytes per DER)
            if s.len() != 15 || !s.ends_with('Z') {
                return Err(AcmeError::Protocol(format!("invalid GeneralizedTime {s:?}")));
            }
            let year = parse_digits(&s[0..4])?;
            let month = parse_digits(&s[4..6])?;
            let day = parse_digits(&s[6..8])?;
            let hour = parse_digits(&s[8..10])?;
            let min = parse_digits(&s[10..12])?;
            let sec = parse_digits(&s[12..14])?;
            ymdhms_to_unix(year, month, day, hour, min, sec)
        }
        other => Err(AcmeError::Protocol(format!(
            "unexpected ASN.1 time tag 0x{other:02x}"
        ))),
    }
}

fn parse_digits(s: &str) -> Result<i64> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AcmeError::Protocol(format!("non-digit time field {s:?}")));
    }
    s.parse::<i64>()
        .map_err(|_| AcmeError::Protocol(format!("invalid numeric time field {s:?}")))
}

/// Converts a validated UTC calendar timestamp to Unix epoch seconds using
/// Howard Hinnant's civil-from-days algorithm (exact for all Gregorian dates).
pub(crate) fn ymdhms_to_unix(
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    min: i64,
    sec: i64,
) -> Result<i64> {
    if !(1..=12).contains(&month)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return Err(AcmeError::Protocol("out-of-range calendar timestamp".into()));
    }
    let max_day = days_in_month(year, month);
    if !(1..=max_day).contains(&day) {
        return Err(AcmeError::Protocol("out-of-range calendar day".into()));
    }

    let y = year - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400; // [0, 399]
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    let days_since_epoch = era * 146_097 + doe - 719_468;

    let secs = days_since_epoch
        .checked_mul(86_400)
        .and_then(|d| d.checked_add(hour * 3_600 + min * 60 + sec))
        .ok_or_else(|| AcmeError::Protocol("timestamp overflow".into()))?;
    Ok(secs)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

struct DerReader<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.input.len()
    }

    fn expect_eof(&self) -> Result<()> {
        if self.is_eof() {
            Ok(())
        } else {
            Err(AcmeError::Protocol("trailing bytes in DER structure".into()))
        }
    }

    fn peek_tag(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn read_byte(&mut self) -> Result<u8> {
        let b = *self
            .input
            .get(self.pos)
            .ok_or_else(|| AcmeError::Protocol("unexpected EOF in DER structure".into()))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_tlv(&mut self) -> Result<(u8, &'a [u8])> {
        let tag = self.read_byte()?;
        if (tag & 0x1F) == 0x1F {
            return Err(AcmeError::Protocol(
                "high-tag-number DER tags are unsupported".into(),
            ));
        }

        let first_len = self.read_byte()?;
        let len: usize = if first_len < 0x80 {
            usize::from(first_len)
        } else {
            let num_octets = usize::from(first_len & 0x7F);
            if num_octets == 0 || num_octets > 4 {
                return Err(AcmeError::Protocol("invalid DER length encoding".into()));
            }
            let mut acc: usize = 0;
            for i in 0..num_octets {
                let b = self.read_byte()?;
                if i == 0 && b == 0 {
                    return Err(AcmeError::Protocol(
                        "non-minimal DER length encoding".into(),
                    ));
                }
                acc = (acc << 8) | usize::from(b);
            }
            if acc < 0x80 {
                return Err(AcmeError::Protocol(
                    "non-minimal long-form DER length".into(),
                ));
            }
            acc
        };

        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| AcmeError::Protocol("DER length overflow".into()))?;
        if end > self.input.len() {
            return Err(AcmeError::Protocol("DER element truncated".into()));
        }
        let value = &self.input[self.pos..end];
        self.pos = end;
        Ok((tag, value))
    }

    fn read_tag(&mut self, expected_tag: u8) -> Result<&'a [u8]> {
        let (tag, value) = self.read_tlv()?;
        if tag != expected_tag {
            return Err(AcmeError::Protocol(format!(
                "expected DER tag 0x{expected_tag:02x}, got 0x{tag:02x}"
            )));
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, IsCa, Issuer, KeyIdMethod, KeyPair,
        PKCS_ECDSA_P256_SHA256, SerialNumber,
    };

    use super::*;

    const APEX: &str = "hogmanpens.example";

    #[test]
    fn matches_rfc9773_and_instant_acme_cert_id_vector() {
        // Exact test vector from instant-acme 0.8.6 types.rs:
        // ca_key_id = [0xC0, 0xFF, 0xEE], ee_serial = [0xCA, 0xFE] => "wP_u.AMr-"
        let ca_key_id = vec![0xC0, 0xFF, 0xEE];
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_identifier_method = KeyIdMethod::PreSpecified(ca_key_id);
        let ca = Issuer::new(ca_params, ca_key);

        let ee_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let ee_serial = [0xCA, 0xFE];
        let mut ee_params =
            CertificateParams::new(vec!["app--pen.hogmanpens.example".to_owned()]).unwrap();
        ee_params.distinguished_name = DistinguishedName::new();
        ee_params.serial_number = Some(SerialNumber::from_slice(ee_serial.as_slice()));
        ee_params.use_authority_key_identifier_extension = true;
        let ee_cert = ee_params.signed_by(&ee_key, &ca).unwrap();

        let expected = ShareFqdn::parse("app--pen.hogmanpens.example", APEX).unwrap();
        let info = verify_leaf_cert_single_san(ee_cert.der(), &expected).unwrap();
        assert_eq!(info.ari_cert_id.as_deref(), Some("wP_u.AMr-"));
        assert_eq!(
            info.to_ari_certificate_identifier()
                .unwrap()
                .to_string(),
            "wP_u.AMr-"
        );
        assert_eq!(info.dns_sans, vec!["app--pen.hogmanpens.example"]);
        assert!(!info.is_ca);
        assert!(info.not_after_unix > info.not_before_unix);
    }

    #[test]
    fn csr_and_leaf_reject_multi_san_and_wildcards() {
        let expected = ShareFqdn::parse("app--pen.hogmanpens.example", APEX).unwrap();
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();

        // Single valid SAN CSR passes
        let mut ok_params = CertificateParams::new(vec![expected.as_str().to_owned()]).unwrap();
        ok_params.distinguished_name = DistinguishedName::new();
        let ok_csr = ok_params.serialize_request(&key).unwrap();
        verify_csr_single_san(ok_csr.der(), &expected).unwrap();

        // Multi-SAN CSR fails
        let mut multi_params = CertificateParams::new(vec![
            "app--pen.hogmanpens.example".to_owned(),
            "two--pen.hogmanpens.example".to_owned(),
        ])
        .unwrap();
        multi_params.distinguished_name = DistinguishedName::new();
        let multi_csr = multi_params.serialize_request(&key).unwrap();
        assert!(matches!(
            verify_csr_single_san(multi_csr.der(), &expected),
            Err(AcmeError::SingleSanViolation(_))
        ));

        // Wildcard leaf cert fails
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = Issuer::new(ca_params, ca_key);

        let mut wild_params =
            CertificateParams::new(vec!["*.hogmanpens.example".to_owned()]).unwrap();
        wild_params.distinguished_name = DistinguishedName::new();
        let wild_cert = wild_params.signed_by(&key, &ca).unwrap();
        assert!(matches!(
            verify_leaf_cert_single_san(wild_cert.der(), &expected),
            Err(AcmeError::SingleSanViolation(_))
        ));
    }

    #[test]
    fn ymdhms_known_epoch_timestamps() {
        assert_eq!(ymdhms_to_unix(1970, 1, 1, 0, 0, 0).unwrap(), 0);
        assert_eq!(ymdhms_to_unix(2025, 1, 2, 4, 0, 0).unwrap(), 1_735_790_400);
        assert_eq!(ymdhms_to_unix(2024, 2, 29, 12, 0, 0).unwrap(), 1_709_208_000);
        assert!(ymdhms_to_unix(2025, 2, 29, 0, 0, 0).is_err());
    }

    #[test]
    fn parse_asn1_time_rejects_multibyte_utf8_without_panic() {
        // "€€€€Z" is 13 UTF-8 bytes ending with 'Z', matching UTCTime length
        // while byte offsets 2/4/6/8/10/12 split multi-byte UTF-8 codepoints.
        assert_eq!("€€€€Z".len(), 13);
        assert!(matches!(
            parse_asn1_time(TAG_UTC_TIME, "€€€€Z".as_bytes()),
            Err(AcmeError::Protocol(_))
        ));

        // "20€€€€Z" is 15 UTF-8 bytes ending with 'Z', matching GeneralizedTime length.
        assert_eq!("20€€€€Z".len(), 15);
        assert!(matches!(
            parse_asn1_time(TAG_GENERALIZED_TIME, "20€€€€Z".as_bytes()),
            Err(AcmeError::Protocol(_))
        ));
    }

    fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(value.len() + 6);
        out.push(tag);
        if value.len() < 0x80 {
            out.push(value.len() as u8);
        } else if value.len() <= 0xFF {
            out.push(0x81);
            out.push(value.len() as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(value);
        out
    }

    fn der_extension(oid: &[u8], value: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&der_tlv(TAG_OID, oid));
        body.extend_from_slice(&der_tlv(TAG_OCTET_STRING, value));
        der_tlv(TAG_SEQUENCE, &body)
    }

    fn build_synthetic_leaf_cert(extensions: &[Vec<u8>]) -> CertificateDer<'static> {
        let mut tbs = Vec::new();
        // [0] EXPLICIT version = v3 (INTEGER 2)
        tbs.extend_from_slice(&der_tlv(TAG_CTX_0_CONSTRUCTED, &der_tlv(TAG_INTEGER, &[0x02])));
        // serialNumber = 0x01
        tbs.extend_from_slice(&der_tlv(TAG_INTEGER, &[0x01]));
        // signature AlgorithmIdentifier (empty SEQUENCE)
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &[]));
        // issuer Name (empty SEQUENCE)
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &[]));
        // validity SEQUENCE { UTCTime, UTCTime }
        let mut validity = Vec::new();
        validity.extend_from_slice(&der_tlv(TAG_UTC_TIME, b"250101000000Z"));
        validity.extend_from_slice(&der_tlv(TAG_UTC_TIME, b"260101000000Z"));
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &validity));
        // subject Name (empty SEQUENCE)
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &[]));
        // subjectPublicKeyInfo (empty SEQUENCE)
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &[]));
        // [3] EXPLICIT Extensions SEQUENCE
        let mut exts_body = Vec::new();
        for ext in extensions {
            exts_body.extend_from_slice(ext);
        }
        let exts_seq = der_tlv(TAG_SEQUENCE, &exts_body);
        tbs.extend_from_slice(&der_tlv(TAG_CTX_3_CONSTRUCTED, &exts_seq));

        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&der_tlv(TAG_SEQUENCE, &tbs));
        cert_body.extend_from_slice(&der_tlv(TAG_SEQUENCE, &[])); // signatureAlgorithm
        cert_body.extend_from_slice(&der_tlv(0x03, &[0x00])); // signatureValue BIT STRING
        CertificateDer::from(der_tlv(TAG_SEQUENCE, &cert_body))
    }

    #[test]
    fn duplicate_critical_x509_extensions_fail_closed() {
        let expected = ShareFqdn::parse("app--pen.hogmanpens.example", APEX).unwrap();
        let san_val = der_tlv(
            TAG_SEQUENCE,
            &der_tlv(TAG_CTX_2_PRIMITIVE, expected.as_str().as_bytes()),
        );
        let aki_val = der_tlv(TAG_SEQUENCE, &der_tlv(TAG_CTX_0_PRIMITIVE, &[0xAA, 0xBB]));
        let bc_ca_true = der_tlv(TAG_SEQUENCE, &der_tlv(TAG_BOOLEAN, &[0xFF]));
        let bc_ca_false = der_tlv(TAG_SEQUENCE, &[]);

        // Control: single BasicConstraints(cA=false) + single SAN + single AKI parses cleanly.
        let valid_cert = build_synthetic_leaf_cert(&[
            der_extension(OID_BASIC_CONSTRAINTS, &bc_ca_false),
            der_extension(OID_SUBJECT_ALT_NAME, &san_val),
            der_extension(OID_AUTHORITY_KEY_IDENTIFIER, &aki_val),
        ]);
        let info = verify_leaf_cert_single_san(&valid_cert, &expected).unwrap();
        assert!(!info.is_ca);

        // Duplicate BasicConstraints (cA=true then cA=false) MUST fail closed instead of
        // letting the second extension overwrite `is_ca` back to false.
        let dup_bc_cert = build_synthetic_leaf_cert(&[
            der_extension(OID_BASIC_CONSTRAINTS, &bc_ca_true),
            der_extension(OID_BASIC_CONSTRAINTS, &bc_ca_false),
            der_extension(OID_SUBJECT_ALT_NAME, &san_val),
        ]);
        assert!(matches!(
            parse_leaf_cert(&dup_bc_cert),
            Err(AcmeError::Protocol(_))
        ));
        assert!(matches!(
            verify_leaf_cert_single_san(&dup_bc_cert, &expected),
            Err(AcmeError::Protocol(_))
        ));

        // Duplicate SubjectAltName MUST fail closed.
        let dup_san_cert = build_synthetic_leaf_cert(&[
            der_extension(OID_SUBJECT_ALT_NAME, &san_val),
            der_extension(OID_SUBJECT_ALT_NAME, &san_val),
        ]);
        assert!(matches!(
            parse_leaf_cert(&dup_san_cert),
            Err(AcmeError::Protocol(_))
        ));

        // Duplicate AuthorityKeyIdentifier MUST fail closed.
        let dup_aki_cert = build_synthetic_leaf_cert(&[
            der_extension(OID_AUTHORITY_KEY_IDENTIFIER, &aki_val),
            der_extension(OID_AUTHORITY_KEY_IDENTIFIER, &aki_val),
            der_extension(OID_SUBJECT_ALT_NAME, &san_val),
        ]);
        assert!(matches!(
            parse_leaf_cert(&dup_aki_cert),
            Err(AcmeError::Protocol(_))
        ));
    }

    #[test]
    fn parse_pem_cert_chain_rejects_oversized_chain_over_1mib() {
        let oversized = "A".repeat(crate::MAX_CERT_CHAIN_BYTES + 1);
        assert!(matches!(
            parse_pem_cert_chain(&oversized),
            Err(AcmeError::Protocol(_))
        ));
    }
}
