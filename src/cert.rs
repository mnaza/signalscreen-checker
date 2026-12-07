//! Extract hygiene-relevant facts from the signer's X.509 certificate.
use anyhow::Result;
use const_oid::AssociatedOid;
use der::{Decode, Encode, SliceReader};
use sha2::{Digest, Sha256};
use x509_cert::ext::pkix::ExtendedKeyUsage;
use x509_cert::Certificate;

#[derive(Debug, Clone, PartialEq)]
pub struct CertInfo {
    pub subject_o: Option<String>,
    pub subject_cn: Option<String>,
    pub issuer: String,
    /// Issuer organisation, which is the part a reader recognises. The full DN
    /// is kept too, because for a private CA the O is often the only clue.
    pub issuer_o: Option<String>,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub self_signed: bool,
    pub ev_hint: bool,
    /// The certificate carries the lifetime-signing EKU
    /// (`1.3.6.1.4.1.311.10.3.13`, `szOID_KP_LIFETIME_SIGNING`), which asks
    /// verifiers to let its signatures expire with it even when timestamped —
    /// the `WTD_LIFETIME_SIGNING_FLAG` semantics, opted into by the certificate.
    /// Rare, but a report that says "timestamped, so it stays valid" is wrong
    /// for exactly this certificate.
    pub lifetime_signing: bool,
    /// Uppercase hex, no separators. The serial identifies this exact
    /// certificate to the CA that issued it, which is what a revocation
    /// conversation needs.
    pub serial_hex: String,
    /// SHA-256 over the certificate DER. What Windows shows as the thumbprint,
    /// except Windows still shows SHA-1 there.
    pub thumbprint_sha256: String,
    pub key_algo: String,
    /// `None` when the key is a curve or algorithm this does not size.
    pub key_bits: Option<u32>,
}

// certificatePolicies extension OID.
const OID_CERT_POLICIES: &str = "2.5.29.32";
// DER body bytes (after tag+len) of EV code-signing policy OID 2.23.140.1.3.
const EV_OID_BODY: &[u8] = &[0x67, 0x81, 0x0c, 0x01, 0x03];
// szOID_KP_LIFETIME_SIGNING, an EKU rather than a policy.
const OID_KP_LIFETIME_SIGNING: &str = "1.3.6.1.4.1.311.10.3.13";

pub fn from_certificate(cert: &Certificate) -> Result<CertInfo> {
    let tbs = &cert.tbs_certificate;
    let subject = tbs.subject.to_string();
    let issuer = tbs.issuer.to_string();
    let subject_o = extract_rdn(&subject, "O");
    let self_signed = tbs.subject == tbs.issuer;
    let not_after_unix = tbs.validity.not_after.to_unix_duration().as_secs() as i64;
    let ev_hint = tbs.extensions.as_ref().is_some_and(|exts| {
        exts.iter().any(|e| {
            e.extn_id.to_string() == OID_CERT_POLICIES
                && contains_subslice(e.extn_value.as_bytes(), EV_OID_BODY)
        })
    });
    let lifetime_signing = tbs.extensions.as_ref().is_some_and(|exts| {
        exts.iter()
            .filter(|e| e.extn_id == ExtendedKeyUsage::OID)
            .filter_map(|e| ExtendedKeyUsage::from_der(e.extn_value.as_bytes()).ok())
            .any(|eku| {
                eku.0
                    .iter()
                    .any(|o| o.to_string() == OID_KP_LIFETIME_SIGNING)
            })
    });
    let spki = &tbs.subject_public_key_info;
    let (key_algo, key_bits) = describe_key(
        &spki.algorithm.oid.to_string(),
        spki.subject_public_key.raw_bytes(),
        spki.algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.to_der().ok()),
    );
    Ok(CertInfo {
        subject_o,
        subject_cn: extract_rdn(&subject, "CN"),
        issuer_o: extract_rdn(&issuer, "O"),
        issuer,
        not_before_unix: tbs.validity.not_before.to_unix_duration().as_secs() as i64,
        not_after_unix,
        self_signed,
        ev_hint,
        lifetime_signing,
        serial_hex: hex::encode_upper(tbs.serial_number.as_bytes()),
        thumbprint_sha256: hex::encode(Sha256::digest(cert.to_der()?)),
        key_algo,
        key_bits,
    })
}

/// Pull a single RDN value (e.g. "O") out of an RFC 4514 distinguished name.
///
/// Values may contain escaped commas — `O=DigiCert\, Inc.` is one field, not
/// two — so splitting on every comma returns `DigiCert\` and drops the rest.
/// That is a real issuer of a real timestamping certificate, so the naive
/// version was wrong on the page that displays it.
pub(crate) fn extract_rdn(dn: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut chars = dn.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            ',' => fields.push(std::mem::take(&mut current)),
            _ => current.push(c),
        }
    }
    fields.push(current);
    fields
        .into_iter()
        .find_map(|f| f.trim().strip_prefix(&prefix).map(|v| v.to_string()))
        .filter(|v| !v.is_empty())
}

// Named curves, by the OID that appears in the SPKI parameters.
const OID_RSA: &str = "1.2.840.113549.1.1.1";
const OID_EC: &str = "1.2.840.10045.2.1";
const CURVES: &[(&str, &str, u32)] = &[
    ("1.2.840.10045.3.1.7", "P-256", 256),
    ("1.3.132.0.34", "P-384", 384),
    ("1.3.132.0.35", "P-521", 521),
];

/// Name the key and size it where the size means something.
///
/// For RSA the strength is the modulus, so it is measured rather than assumed:
/// a certificate can carry any modulus the CA agreed to sign, and 1024-bit
/// keys are still out there. For EC the curve *is* the size.
fn describe_key(oid: &str, key_bits: &[u8], params_der: Option<Vec<u8>>) -> (String, Option<u32>) {
    match oid {
        OID_RSA => ("RSA".into(), rsa_modulus_bits(key_bits)),
        OID_EC => {
            let name = params_der
                .and_then(|d| {
                    let text = der::asn1::ObjectIdentifier::from_der(&d).ok()?.to_string();
                    CURVES.iter().find(|(o, _, _)| *o == text).copied()
                })
                .map(|(_, name, bits)| (format!("ECDSA {name}"), Some(bits)));
            name.unwrap_or_else(|| ("ECDSA".into(), None))
        }
        other => (other.to_string(), None),
    }
}

/// RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }.
/// The modulus is a positive INTEGER, so DER prefixes a zero byte whenever the
/// top bit is set; counting that byte reports a 2048-bit key as 2056.
fn rsa_modulus_bits(spki_key: &[u8]) -> Option<u32> {
    let mut outer = SliceReader::new(spki_key).ok()?;
    let seq: der::asn1::AnyRef = der::asn1::AnyRef::decode(&mut outer).ok()?;
    let mut inner = SliceReader::new(seq.value()).ok()?;
    let modulus: der::asn1::AnyRef = der::asn1::AnyRef::decode(&mut inner).ok()?;
    let bytes = modulus.value();
    let significant = bytes.iter().position(|b| *b != 0)?;
    let leading = bytes[significant];
    Some(((bytes.len() - significant) as u32 - 1) * 8 + (8 - leading.leading_zeros()))
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    needle.len() <= haystack.len() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaped_commas_in_a_dn_do_not_split_the_field() {
        // A real issuer: `O=DigiCert\, Inc.` is one field. Splitting on every
        // comma returned "DigiCert\" and lost the rest, on the value the report
        // shows to name the CA.
        let dn = r"C=US,O=DigiCert\, Inc.,CN=DigiCert Trusted G4 Code Signing RSA4096";
        assert_eq!(extract_rdn(dn, "O").as_deref(), Some("DigiCert, Inc."));
        assert_eq!(extract_rdn(dn, "C").as_deref(), Some("US"));
    }

    #[test]
    fn rsa_size_excludes_the_der_sign_padding() {
        // A positive INTEGER whose top bit is set gets a leading zero byte, so
        // counting bytes reports 2048 as 2056. Cross-checked against
        // `openssl x509 -text` on a real Dell signing certificate: 3072 bit.
        let two_k = [0x00u8]
            .iter()
            .chain([0xffu8; 256].iter())
            .copied()
            .collect::<Vec<_>>();
        let mut der = vec![0x30, 0x82];
        let body_len = 2 + two_k.len() + 3;
        der.extend_from_slice(&(body_len as u16).to_be_bytes());
        der.push(0x02);
        der.push(0x82);
        der.extend_from_slice(&(two_k.len() as u16).to_be_bytes());
        der.extend_from_slice(&two_k);
        der.extend_from_slice(&[0x02, 0x01, 0x03]);
        assert_eq!(rsa_modulus_bits(&der), Some(2048));
    }

    #[test]
    fn an_unknown_key_algorithm_is_named_not_guessed() {
        let (algo, bits) = describe_key("1.2.3.4", &[], None);
        assert_eq!(algo, "1.2.3.4");
        assert_eq!(bits, None);
    }

    #[test]
    fn extract_rdn_works() {
        assert_eq!(
            extract_rdn("O=Acme Corp,CN=Foo", "O"),
            Some("Acme Corp".to_string())
        );
        assert_eq!(extract_rdn("CN=Foo,C=US", "O"), None);
    }

    /// fixtures/lifetime-signing-leaf.der: openssl-generated, EKU
    /// `codeSigning, 1.3.6.1.4.1.311.10.3.13`. See fixtures/README.md.
    #[test]
    fn detects_the_lifetime_signing_eku() {
        let der = std::fs::read("fixtures/lifetime-signing-leaf.der").unwrap();
        let cert = Certificate::from_der(&der).unwrap();
        let info = from_certificate(&cert).unwrap();
        assert!(info.lifetime_signing);
        assert_eq!(info.subject_cn.as_deref(), Some("Lifetime Signing Test"));
    }

    #[test]
    fn parses_selfsigned_leaf() {
        let data = std::fs::read("fixtures/selfsigned-sha256.exe").unwrap();
        let sig = crate::pe::extract(&data).unwrap().unwrap();
        let leaf = sig.leaf_cert.unwrap();
        let info = from_certificate(&leaf).unwrap();
        assert!(info.self_signed);
        assert_eq!(info.subject_o.as_deref(), Some("SignalScreen Test"));
        assert_eq!(info.subject_cn.as_deref(), Some("SignalScreen Test CA"));
        assert!(!info.ev_hint);
        assert!(!info.lifetime_signing);
        assert_eq!(info.serial_hex, "7DBBBA8D14D4D4B24E9612D0CEA3B931");
        assert_eq!(info.key_algo, "RSA");
        assert_eq!(info.key_bits, Some(2048));
        assert_eq!(info.thumbprint_sha256.len(), 64);
        assert!(
            info.not_before_unix < info.not_after_unix,
            "validity runs backwards: {} .. {}",
            info.not_before_unix,
            info.not_after_unix
        );
    }
}
