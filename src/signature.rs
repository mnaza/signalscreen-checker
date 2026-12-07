//! Extract owned facts from a parsed Authenticode signature.
use crate::timestamp::{self, TimestampInfo};
use authenticode::AuthenticodeSignature;
use cms::signed_data::SignerIdentifier;
use x509_cert::Certificate;

/// Result of recomputing the file's Authenticode image hash and comparing it to
/// the digest the signature was made over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageHash {
    /// The recomputed hash equals the signed digest — the bytes match the signature.
    Match,
    /// The recomputed hash differs — the file was altered after it was signed.
    Mismatch,
    /// Could not recompute (digest algorithm not supported here, or the PE
    /// offsets could not be resolved). No claim either way — not a mismatch.
    Unverified,
}

/// Whether the outer SignerInfo really signed this SpcIndirectData. Without
/// it the image digest is just a field anyone can edit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OuterSig {
    /// `messageDigest` matches the SpcIndirectData and the leaf's key verifies
    /// the signature over the signed attributes.
    Verified,
    /// A definite no: the digest differs, or a supported signature does not
    /// verify under the leaf's key.
    Invalid,
    /// Could not be checked; the string says why, for the report.
    Unverified(String),
}

/// Owned summary of the signature (no borrows from the PE bytes).
#[derive(Debug, Clone)]
pub struct SignatureInfo {
    pub digest_algo_oid: String,
    /// Whether a timestamp attribute is present. Deliberately kept as OID
    /// presence rather than "the token parsed", because grading depends on it:
    /// a malformed token would otherwise cost a file forty points for a defect
    /// in this parser rather than a defect in the signature.
    pub has_timestamp: bool,
    /// The parsed detail, when it parses. `None` alongside `has_timestamp ==
    /// true` means a timestamp is there and could not be read — report the
    /// fact without the date.
    pub timestamp: Option<TimestampInfo>,
    /// The signer (leaf) certificate, selected by SignerInfo.sid — NOT by position
    /// in the chain bundle. `None` if it couldn't be matched (e.g. SubjectKeyId sid).
    pub leaf_cert: Option<Certificate>,
    /// The bundle certificate whose subject equals the leaf's issuer (and which
    /// is not the leaf itself). Needed to verify a CRL's signature.
    pub issuer_cert: Option<Certificate>,
    /// Whether the file's bytes match the digest the signature was made over.
    /// Set by `pe::extract` (which holds the PE); `from_authenticode` defaults it
    /// to `Unverified` because it only sees the signature, not the file.
    pub image_hash: ImageHash,
    /// Whether the signer signed the SpcIndirectData that carries that digest.
    pub outer_sig: OuterSig,
    /// Set by `pe::extract` when the signature only parsed after a repeated
    /// certificate was dropped (`der_repair`).
    pub repeated_certificate: bool,
    /// The SignedData certificates as they came (raw DER, wire order), for
    /// walking the signer's chain.
    pub cert_bag: Vec<Vec<u8>>,
}

// Timestamp markers found in the signer's unsigned attributes.
const OID_MS_TIMESTAMP: &str = "1.3.6.1.4.1.311.3.3.1"; // Microsoft RFC-3161 token
const OID_COUNTERSIGNATURE: &str = "1.2.840.113549.1.9.6"; // PKCS#9 legacy timestamp

/// `SignatureInfo` from a raw PKCS#7 Authenticode blob (a WIN_CERTIFICATE
/// payload) rather than a PE. The image hash stays `Unverified`: there is no
/// file to hash. Used by the timestamp fixtures, which are lifted blobs.
pub fn from_pkcs7_der(der: &[u8]) -> anyhow::Result<SignatureInfo> {
    let (sig, repaired) = crate::pe::authenticode_signature(der)
        .map_err(|e| anyhow::anyhow!("authenticode signature: {e:?}"))?;
    let mut info = from_authenticode(&sig, repaired.as_deref().unwrap_or(der));
    info.repeated_certificate = repaired.is_some();
    Ok(info)
}

/// `raw_pkcs7` is the blob `sig` was parsed from (after any `der_repair`, which
/// copies certificates verbatim): the outer certificates are sliced from it,
/// so a countersignature's signer is checked over its original bytes.
pub fn from_authenticode(sig: &AuthenticodeSignature, raw_pkcs7: &[u8]) -> SignatureInfo {
    let si = sig.signer_info();
    let digest_algo_oid = si.digest_alg.oid.to_string();

    let has_timestamp = si.unsigned_attrs.as_ref().is_some_and(|attrs| {
        attrs.iter().any(|a| {
            let oid = a.oid.to_string();
            oid == OID_MS_TIMESTAMP || oid == OID_COUNTERSIGNATURE
        })
    });

    let leaf_cert = match &si.sid {
        SignerIdentifier::IssuerAndSerialNumber(isn) => sig
            .certificates()
            .find(|c| {
                c.tbs_certificate.issuer == isn.issuer
                    && c.tbs_certificate.serial_number == isn.serial_number
            })
            .cloned(),
        SignerIdentifier::SubjectKeyIdentifier(_) => None,
    };

    let issuer_cert = leaf_cert
        .as_ref()
        .and_then(|leaf| pick_issuer(leaf, sig.certificates()));

    // A timestamp vouches for the outer signature value. That value only
    // means "this file" when the signer really signed this SpcIndirectData;
    // otherwise a genuine token rides along on a digest anyone can edit.
    let outer_sig = match leaf_cert.as_ref() {
        Some(leaf) => outer_signer(raw_pkcs7, leaf),
        None => OuterSig::Unverified("no signer certificate".into()),
    };
    let outer_ok = outer_sig == OuterSig::Verified;
    let timestamp = timestamp::from_unsigned_attrs(
        si.unsigned_attrs.as_ref(),
        si.signature.as_bytes(),
        &crate::tsa::signed_data_certs(raw_pkcs7),
        crate::tsa::pinned_roots(),
    )
    .map(|mut t| {
        t.verified &= outer_ok;
        t
    });

    SignatureInfo {
        digest_algo_oid,
        has_timestamp,
        timestamp,
        leaf_cert,
        issuer_cert,
        // Filled in by `pe::extract`, which has the PE bytes to hash.
        image_hash: ImageHash::Unverified,
        outer_sig,
        repeated_certificate: false,
        cert_bag: crate::tsa::signed_data_certs(raw_pkcs7)
            .iter()
            .map(|c| c.der().to_vec())
            .collect(),
    }
}

/// Whether the outer SignerInfo of the Authenticode blob `raw_pkcs7` is
/// genuine, over its bytes as they came:
/// - its one signed `messageDigest` equals the hash, under its
///   digestAlgorithm, of the SpcIndirectDataContent's *content octets*
///   (Authenticode hashes the SEQUENCE without its tag and length, unlike
///   RFC 5652; every real fixture in fixtures/ts agrees);
/// - `leaf`'s key verifies its signature over the signed attributes.
///
/// `authenticode` only checks that both attributes are present, so without
/// this the SpcIndirectData digest (and so the image hash) is unsigned.
/// Invalid only on a definite answer; a structure our raw reader cannot walk
/// or an algorithm outside `tsa::check_sig`'s set is Unverified.
fn outer_signer(raw_pkcs7: &[u8], leaf: &Certificate) -> OuterSig {
    use crate::tsa;
    let Some(parts) = outer_parts(raw_pkcs7) else {
        return OuterSig::Unverified("its SignerInfo could not be read".into());
    };
    let Some(computed) = tsa::digest(&parts.digest_alg, parts.spc_content) else {
        return OuterSig::Unverified(format!(
            "its digest algorithm {} is not one SignalScreen checks",
            parts.digest_alg
        ));
    };
    if computed != parts.message_digest {
        return OuterSig::Invalid;
    }
    match tsa::check_sig(
        &parts.sig_alg,
        Some(&parts.digest_alg),
        &leaf.tbs_certificate.subject_public_key_info,
        &parts.signed_attrs,
        &parts.signature,
    ) {
        Some(true) => OuterSig::Verified,
        Some(false) => OuterSig::Invalid,
        None => OuterSig::Unverified(format!(
            "its signature algorithm {} is not one SignalScreen checks",
            parts.sig_alg
        )),
    }
}

/// The pieces of the outer SignerInfo `outer_signer` checks, sliced from the
/// raw bytes.
struct OuterParts<'a> {
    spc_content: &'a [u8],
    digest_alg: String,
    sig_alg: String,
    message_digest: Vec<u8>,
    signed_attrs: Vec<u8>,
    signature: Vec<u8>,
}

fn outer_parts(raw_pkcs7: &[u8]) -> Option<OuterParts<'_>> {
    use crate::tsa::{self, raw_children};
    use der::{Decode, Encode};
    let sd = tsa::raw_signed_data(raw_pkcs7)?;

    // encapContentInfo ::= SEQUENCE { contentType, [0] EXPLICIT content }
    let encap = raw_children(sd.encap)?;
    let [_, explicit] = encap.as_slice() else {
        return None;
    };
    (explicit.first() == Some(&0xa0)).then_some(())?;
    let content = raw_children(explicit)?;
    let [spc] = content.as_slice() else {
        return None;
    };
    (spc.first() == Some(&0x30)).then_some(())?;
    let hdr = usize::try_from(
        der::Header::decode(&mut der::SliceReader::new(spc).ok()?)
            .ok()?
            .encoded_len()
            .ok()?,
    )
    .ok()?;
    let spc_content = spc.get(hdr..)?;

    let infos = raw_children(sd.signer_infos)?;
    let [si_der] = infos.as_slice() else {
        return None;
    };
    let si = cms::signed_data::SignerInfo::from_der(si_der).ok()?;
    let md = timestamp::single_attr(si.signed_attrs.as_ref()?, timestamp::OID_MESSAGE_DIGEST)?
        .decode_as::<der::asn1::OctetString>()
        .ok()?;
    Some(OuterParts {
        spc_content,
        digest_alg: si.digest_alg.oid.to_string(),
        sig_alg: si.signature_algorithm.oid.to_string(),
        message_digest: md.as_bytes().to_vec(),
        signed_attrs: timestamp::signed_attrs_as_signed(si_der)?,
        signature: si.signature.as_bytes().to_vec(),
    })
}

/// The bundle certificate that issued `leaf`: subject equals the leaf's issuer,
/// not the leaf itself. When several match, the one whose SubjectKeyIdentifier
/// equals the leaf's AuthorityKeyIdentifier wins; otherwise the first match.
fn pick_issuer<'a>(
    leaf: &Certificate,
    certs: impl Iterator<Item = &'a Certificate>,
) -> Option<Certificate> {
    use x509_cert::ext::pkix::{AuthorityKeyIdentifier, SubjectKeyIdentifier};
    let candidates: Vec<&Certificate> = certs
        .filter(|c| c.tbs_certificate.subject == leaf.tbs_certificate.issuer && *c != leaf)
        .collect();
    let aki = leaf
        .tbs_certificate
        .get::<AuthorityKeyIdentifier>()
        .ok()
        .flatten()
        .and_then(|(_, a)| a.key_identifier);
    if let Some(aki) = aki {
        let hit = candidates.iter().find(|c| {
            c.tbs_certificate
                .get::<SubjectKeyIdentifier>()
                .ok()
                .flatten()
                .is_some_and(|(_, s)| s.0.as_bytes() == aki.as_bytes())
        });
        if let Some(c) = hit {
            return Some((*c).clone());
        }
    }
    candidates.first().map(|c| (*c).clone())
}

#[cfg(test)]
mod issuer_tests {
    use super::*;
    use der::Decode;

    fn cert(name: &str) -> Certificate {
        let p = format!("{}/fixtures/crl/{name}", env!("CARGO_MANIFEST_DIR"));
        Certificate::from_der(&std::fs::read(p).unwrap()).unwrap()
    }

    #[test]
    fn issuer_is_chosen_by_key_identifier_not_order() {
        let (leaf, ca, twin) = (
            cert("leaf-revoked.der"),
            cert("ca.der"),
            cert("ca-twin.der"),
        );
        assert_eq!(
            pick_issuer(&leaf, [&twin, &ca].into_iter()),
            Some(ca.clone())
        );
        assert_eq!(pick_issuer(&leaf, [&ca, &twin].into_iter()), Some(ca));
    }
    #[test]
    fn falls_back_to_first_subject_match_without_a_key_id_hit() {
        let (leaf, other, twin) = (
            cert("leaf-revoked.der"),
            cert("other-ca.der"),
            cert("ca-twin.der"),
        );
        // other-ca has another subject and is ignored; twin matches by subject only.
        assert_eq!(pick_issuer(&leaf, [&other, &twin].into_iter()), Some(twin));
    }
    #[test]
    fn leaf_is_never_its_own_issuer() {
        let ca = cert("ca.der"); // self-signed: subject == issuer
        assert_eq!(pick_issuer(&ca, [&ca].into_iter()), None);
    }
}

#[cfg(test)]
mod outer_tests {
    use super::*;
    use der::Decode;

    fn fx(name: &str) -> Vec<u8> {
        let p = format!("{}/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
    }

    fn outer(blob: &[u8]) -> OuterSig {
        from_pkcs7_der(blob).unwrap().outer_sig
    }

    /// Offset of the outer SignerInfo inside `blob`, and its length.
    fn signer_info_at(blob: &[u8]) -> (usize, usize) {
        let sd = crate::tsa::raw_signed_data(blob).unwrap();
        let si = crate::tsa::raw_children(sd.signer_infos).unwrap()[0];
        (si.as_ptr() as usize - blob.as_ptr() as usize, si.len())
    }

    fn find_from(hay: &[u8], needle: &[u8], start: usize, end: usize) -> Option<usize> {
        hay[start..end]
            .windows(needle.len())
            .position(|w| w == needle)
            .map(|p| p + start)
    }

    #[test]
    fn genuine_signers_verify() {
        for name in [
            "ts/real-certum-countersig.p7",
            "ts/real-certum-rfc3161.p7",
            "ts/real-digicert-countersig.p7",
            "ts/real-digicert-rfc3161.p7",
            "ts/real-globalsign-countersig.p7",
            "ts/real-globalsign-rfc3161.p7",
            "ts/real-microsoft-rfc3161-2020.p7",
            "ts/real-microsoft-rfc3161.p7",
            "ts/real-sectigo-countersig.p7",
            "ts/real-sectigo-rfc3161.p7",
            "ts/real-sslcom-rfc3161.p7",
            "trusted-signing-dupcert.p7",
        ] {
            assert_eq!(outer(&fx(name)), OuterSig::Verified, "{name}");
        }
        let exe = crate::pe::extract(&fx("selfsigned-sha256.exe"))
            .unwrap()
            .unwrap();
        assert_eq!(exe.outer_sig, OuterSig::Verified);
    }

    #[test]
    fn a_flipped_signature_is_invalid() {
        assert_eq!(outer(&fx("ts/sig-flipped.p7")), OuterSig::Invalid);
    }

    #[test]
    fn an_edited_message_digest_is_invalid() {
        let mut blob = fx("ts/real-digicert-rfc3161.p7");
        let (at, len) = signer_info_at(&blob);
        // messageDigest attribute: OID 1.2.840.113549.1.9.4, then SET { OCTET STRING }.
        let oid = [
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04,
        ];
        let p = find_from(&blob, &oid, at, at + len).unwrap();
        let value = p + oid.len() + 4; // SET tag+len, OCTET STRING tag+len
        blob[value] ^= 1;
        assert_eq!(outer(&blob), OuterSig::Invalid);
    }

    /// Neither algorithm field is signed, so rewriting one must not reach Pass:
    /// it lands in Unverified, which the check grades Warn.
    #[test]
    fn a_rewritten_signature_algorithm_is_unverified() {
        let mut blob = fx("ts/real-digicert-rfc3161.p7");
        let si = from_pkcs7_der(&blob).unwrap();
        assert_eq!(si.outer_sig, OuterSig::Verified);
        let (at, len) = signer_info_at(&blob);
        let sig = cms::signed_data::SignerInfo::from_der(&blob[at..at + len])
            .unwrap()
            .signature;
        let sig_at = find_from(&blob, sig.as_bytes(), at, at + len).unwrap();
        // The last PKCS#1 OID before the signature value is signatureAlgorithm.
        let pkcs1 = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01];
        let p = (at..sig_at)
            .rev()
            .find(|&i| blob[i..].starts_with(&pkcs1))
            .unwrap();
        blob[p + pkcs1.len()] = 0x0a; // RSASSA-PSS
        assert!(matches!(outer(&blob), OuterSig::Unverified(_)));
    }

    #[test]
    fn a_rewritten_digest_algorithm_is_unverified() {
        let mut blob = fx("ts/real-digicert-rfc3161.p7");
        let (at, len) = signer_info_at(&blob);
        // The first SHA-2 OID in the SignerInfo is digestAlgorithm.
        let sha2 = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02];
        let p = find_from(&blob, &sha2, at, at + len).unwrap();
        blob[p + sha2.len()] = 0x04; // SHA-224, not supported here
                                     // `authenticode` insists SignedData.digestAlgorithms agrees; that set
                                     // is unsigned too, and its OID is the first SHA-2 one in the blob.
        let q = find_from(&blob, &sha2, 0, at).unwrap();
        blob[q + sha2.len()] = 0x04;
        assert!(matches!(outer(&blob), OuterSig::Unverified(_)));
    }
}
