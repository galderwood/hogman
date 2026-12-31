//! Pure-Rust, `#![forbid(unsafe_code)]` ASN.1 DER inspection for X.509 leaf
//! certificates and PKCS#10 CSRs backed by `x509-parser`.
//!
//! Provides:
//! - Strict single-SAN extraction & validation for CSRs and issued leaf certs.
//! - RFC 9773 ARI `CertificateIdentifier` (`base64url(AKI).base64url(serial)`)
//!   extraction directly from the leaf `CertificateDer`.
//! - Validity window (`not_before`, `not_after`) and CA basic-constraints check.

use instant_acme::CertificateIdentifier;
use rustls_pki_types::{CertificateDer, Der};
use x509_parser::certificate::X509Certificate;
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::cri_attributes::ParsedCriAttribute;
use x509_parser::extensions::{GeneralName, ParsedExtension, X509Extension};
use x509_parser::oid_registry::{
    OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER, OID_X509_EXT_BASIC_CONSTRAINTS,
    OID_X509_EXT_SUBJECT_ALT_NAME,
};
use x509_parser::prelude::FromDer;

use crate::fqdn::{ShareFqdn, validate_single_san};
use crate::{AcmeError, Result};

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

#[derive(Default)]
struct ExtractedExtensions {
    seen_san: bool,
    seen_aki: bool,
    seen_bc: bool,
    authority_key_identifier: Option<Vec<u8>>,
    dns_sans: Vec<String>,
    has_non_dns_san: bool,
    is_ca: bool,
}

impl ExtractedExtensions {
    fn visit<'a>(&mut self, exts: impl IntoIterator<Item = &'a X509Extension<'a>>) -> Result<()> {
        for ext in exts {
            if ext.oid == OID_X509_EXT_SUBJECT_ALT_NAME {
                if self.seen_san {
                    return Err(AcmeError::Protocol(
                        "duplicate SubjectAltName extension in X.509 structure".into(),
                    ));
                }
                self.seen_san = true;
                let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() else {
                    return Err(AcmeError::Protocol(
                        "malformed SubjectAltName extension in X.509 structure".into(),
                    ));
                };
                for name in &san.general_names {
                    if let GeneralName::DNSName(dns) = name {
                        self.dns_sans.push((*dns).to_owned());
                    } else {
                        self.has_non_dns_san = true;
                    }
                }
            } else if ext.oid == OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER {
                if self.seen_aki {
                    return Err(AcmeError::Protocol(
                        "duplicate AuthorityKeyIdentifier extension in X.509 structure".into(),
                    ));
                }
                self.seen_aki = true;
                let ParsedExtension::AuthorityKeyIdentifier(aki) = ext.parsed_extension() else {
                    return Err(AcmeError::Protocol(
                        "malformed AuthorityKeyIdentifier extension in X.509 structure".into(),
                    ));
                };
                if let Some(kid) = &aki.key_identifier {
                    self.authority_key_identifier = Some(kid.0.to_vec());
                }
            } else if ext.oid == OID_X509_EXT_BASIC_CONSTRAINTS {
                if self.seen_bc {
                    return Err(AcmeError::Protocol(
                        "duplicate BasicConstraints extension in X.509 structure".into(),
                    ));
                }
                self.seen_bc = true;
                let ParsedExtension::BasicConstraints(bc) = ext.parsed_extension() else {
                    return Err(AcmeError::Protocol(
                        "malformed BasicConstraints extension in X.509 structure".into(),
                    ));
                };
                self.is_ca = bc.ca;
            }
        }
        Ok(())
    }
}

/// Parses an X.509 v3 DER certificate and extracts serial, AKI, validity, CA flag, and SANs.
pub fn parse_leaf_cert(cert_der: &CertificateDer<'_>) -> Result<LeafCertInfo> {
    let (rem, cert) = X509Certificate::from_der(cert_der.as_ref())
        .map_err(|e| AcmeError::Protocol(format!("invalid X.509 DER certificate: {e}")))?;
    if !rem.is_empty() {
        return Err(AcmeError::Protocol(
            "trailing bytes in DER certificate".into(),
        ));
    }

    let raw_serial = cert.tbs_certificate.raw_serial().to_vec();
    if raw_serial.is_empty() {
        return Err(AcmeError::Protocol(
            "certificate has empty serialNumber".into(),
        ));
    }

    let mut exts = ExtractedExtensions::default();
    exts.visit(cert.extensions())?;

    let ari_cert_id = exts.authority_key_identifier.as_deref().map(|aki| {
        CertificateIdentifier::new(Der::from_slice(aki), Der::from_slice(&raw_serial)).to_string()
    });

    Ok(LeafCertInfo {
        raw_serial,
        authority_key_identifier: exts.authority_key_identifier,
        ari_cert_id,
        dns_sans: exts.dns_sans,
        has_non_dns_san: exts.has_non_dns_san,
        is_ca: exts.is_ca,
        not_before_unix: cert.validity().not_before.timestamp(),
        not_after_unix: cert.validity().not_after.timestamp(),
    })
}

/// Parses a PKCS#10 DER CSR and extracts its `SubjectAltName` extension entries.
pub fn parse_csr_sans(csr_der: &[u8]) -> Result<CsrSanInfo> {
    let (rem, csr) = X509CertificationRequest::from_der(csr_der)
        .map_err(|e| AcmeError::Protocol(format!("invalid PKCS#10 DER CSR: {e}")))?;
    if !rem.is_empty() {
        return Err(AcmeError::Protocol("trailing bytes in DER CSR".into()));
    }

    let spk = &csr.certification_request_info.subject_pki.subject_public_key;
    if spk.unused_bits != 0 {
        return Err(AcmeError::Protocol(
            "invalid SubjectPublicKeyInfo BIT STRING".into(),
        ));
    }

    let mut exts = ExtractedExtensions::default();
    for attr in csr.certification_request_info.attributes() {
        if let ParsedCriAttribute::ExtensionRequest(req) = attr.parsed_attribute() {
            exts.visit(&req.extensions)?;
        }
    }

    Ok(CsrSanInfo {
        dns_sans: exts.dns_sans,
        has_non_dns_san: exts.has_non_dns_san,
        subject_public_key_bytes: spk.data.to_vec(),
    })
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

#[cfg(test)]
mod tests {
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, IsCa, Issuer, KeyIdMethod, KeyPair,
        PKCS_ECDSA_P256_SHA256, SerialNumber,
    };

    use super::*;

    const APEX: &str = "hogmanpens.example";
    const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];
    const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
    const OID_AUTHORITY_KEY_IDENTIFIER: &[u8] = &[0x55, 0x1D, 0x23];
    const OID_ECDSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
    const TAG_BOOLEAN: u8 = 0x01;
    const TAG_INTEGER: u8 = 0x02;
    const TAG_OCTET_STRING: u8 = 0x04;
    const TAG_OID: u8 = 0x06;
    const TAG_UTC_TIME: u8 = 0x17;
    const TAG_GENERALIZED_TIME: u8 = 0x18;
    const TAG_SEQUENCE: u8 = 0x30;
    const TAG_CTX_0_PRIMITIVE: u8 = 0x80;
    const TAG_CTX_2_PRIMITIVE: u8 = 0x82;
    const TAG_CTX_0_CONSTRUCTED: u8 = 0xA0;
    const TAG_CTX_3_CONSTRUCTED: u8 = 0xA3;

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
        let cert = build_synthetic_leaf_cert_with_validity(
            der_tlv(TAG_UTC_TIME, b"700101000000Z"),
            der_tlv(TAG_UTC_TIME, b"250102040000Z"),
            &[],
        );
        let info = parse_leaf_cert(&cert).unwrap();
        assert_eq!(info.not_before_unix, 0);
        assert_eq!(info.not_after_unix, 1_735_790_400);

        let leap_cert = build_synthetic_leaf_cert_with_validity(
            der_tlv(TAG_UTC_TIME, b"240229120000Z"),
            der_tlv(TAG_GENERALIZED_TIME, b"20500101000000Z"),
            &[],
        );
        let leap_info = parse_leaf_cert(&leap_cert).unwrap();
        assert_eq!(leap_info.not_before_unix, 1_709_208_000);

        let bad_leap = build_synthetic_leaf_cert_with_validity(
            der_tlv(TAG_UTC_TIME, b"250229000000Z"),
            der_tlv(TAG_UTC_TIME, b"260101000000Z"),
            &[],
        );
        assert!(matches!(parse_leaf_cert(&bad_leap), Err(AcmeError::Protocol(_))));
    }

    #[test]
    fn parse_asn1_time_rejects_multibyte_utf8_without_panic() {
        // "€€€€Z" is 13 UTF-8 bytes ending with 'Z', matching UTCTime length
        // while byte offsets 2/4/6/8/10/12 split multi-byte UTF-8 codepoints.
        assert_eq!("€€€€Z".len(), 13);
        let bad_utc = build_synthetic_leaf_cert_with_validity(
            der_tlv(TAG_UTC_TIME, "€€€€Z".as_bytes()),
            der_tlv(TAG_UTC_TIME, b"260101000000Z"),
            &[],
        );
        assert!(matches!(parse_leaf_cert(&bad_utc), Err(AcmeError::Protocol(_))));

        // "20€€€€Z" is 15 UTF-8 bytes ending with 'Z', matching GeneralizedTime length.
        assert_eq!("20€€€€Z".len(), 15);
        let bad_gen = build_synthetic_leaf_cert_with_validity(
            der_tlv(TAG_GENERALIZED_TIME, "20€€€€Z".as_bytes()),
            der_tlv(TAG_UTC_TIME, b"260101000000Z"),
            &[],
        );
        assert!(matches!(parse_leaf_cert(&bad_gen), Err(AcmeError::Protocol(_))));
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
        build_synthetic_leaf_cert_with_validity(
            der_tlv(TAG_UTC_TIME, b"250101000000Z"),
            der_tlv(TAG_UTC_TIME, b"260101000000Z"),
            extensions,
        )
    }

    fn build_synthetic_leaf_cert_with_validity(
        not_before_tlv: Vec<u8>,
        not_after_tlv: Vec<u8>,
        extensions: &[Vec<u8>],
    ) -> CertificateDer<'static> {
        let alg_id = der_tlv(TAG_SEQUENCE, &der_tlv(TAG_OID, OID_ECDSA_SHA256));
        let mut spki_body = alg_id.clone();
        spki_body.extend_from_slice(&der_tlv(0x03, &[0x00, 0x04]));
        let spki = der_tlv(TAG_SEQUENCE, &spki_body);

        let mut tbs = Vec::new();
        // [0] EXPLICIT version = v3 (INTEGER 2)
        tbs.extend_from_slice(&der_tlv(TAG_CTX_0_CONSTRUCTED, &der_tlv(TAG_INTEGER, &[0x02])));
        // serialNumber = 0x01
        tbs.extend_from_slice(&der_tlv(TAG_INTEGER, &[0x01]));
        // signature AlgorithmIdentifier
        tbs.extend_from_slice(&alg_id);
        // issuer Name (empty SEQUENCE)
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &[]));
        // validity SEQUENCE { notBefore, notAfter }
        let mut validity = Vec::new();
        validity.extend_from_slice(&not_before_tlv);
        validity.extend_from_slice(&not_after_tlv);
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &validity));
        // subject Name (empty SEQUENCE)
        tbs.extend_from_slice(&der_tlv(TAG_SEQUENCE, &[]));
        // subjectPublicKeyInfo
        tbs.extend_from_slice(&spki);
        // [3] EXPLICIT Extensions SEQUENCE
        if !extensions.is_empty() {
            let mut exts_body = Vec::new();
            for ext in extensions {
                exts_body.extend_from_slice(ext);
            }
            let exts_seq = der_tlv(TAG_SEQUENCE, &exts_body);
            tbs.extend_from_slice(&der_tlv(TAG_CTX_3_CONSTRUCTED, &exts_seq));
        }

        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&der_tlv(TAG_SEQUENCE, &tbs));
        cert_body.extend_from_slice(&alg_id);
        cert_body.extend_from_slice(&der_tlv(0x03, &[0x00]));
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

        // Trailing DER bytes MUST fail closed.
        let mut trailing_bytes = valid_cert.as_ref().to_vec();
        trailing_bytes.push(0x00);
        assert!(matches!(
            parse_leaf_cert(&CertificateDer::from(trailing_bytes)),
            Err(AcmeError::Protocol(_))
        ));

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
