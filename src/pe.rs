//! PE entry point: parse the file and extract the signer's signature facts.
use crate::signature::{self, ImageHash, SignatureInfo};
use anyhow::Result;
use authenticode::{
    AttributeCertificateAuthenticodeError, AttributeCertificateIterator, AuthenticodeSignature,
    PeTrait,
};
use object::read::pe::{PeFile32, PeFile64};
use sha1::Sha1;
use sha2::digest::Update;
use sha2::{Digest, Sha256, Sha384, Sha512};

/// Recompute the file's Authenticode image hash and compare it to the digest
/// embedded in the signature. A mismatch means the bytes were altered after
/// signing; a digest whose length we don't recognise, or an offset error, yields
/// `Unverified` — a fact stated without a false accusation, never a mismatch.
///
/// The hasher is chosen by the length of the embedded digest, not by an OID: that
/// length identifies the algorithm the image digest was actually computed with
/// (SHA-1/256/384/512 have distinct 20/32/48/64-byte outputs). Selecting by
/// `signer_info().digest_alg` instead would hash with the wrong algorithm — and
/// report a false mismatch — for a file whose SignerInfo digest differs from the
/// SpcIndirectDataContent digest, which the signature format does not forbid.
fn image_hash(pe: &dyn PeTrait, sig: &AuthenticodeSignature) -> ImageHash {
    let expected = sig.digest();
    let computed: Option<Vec<u8>> = match expected.len() {
        20 => hash_pe::<Sha1>(pe),
        32 => hash_pe::<Sha256>(pe),
        48 => hash_pe::<Sha384>(pe),
        64 => hash_pe::<Sha512>(pe),
        _ => return ImageHash::Unverified,
    };
    match computed {
        Some(bytes) if bytes.as_slice() == expected => ImageHash::Match,
        Some(_) => ImageHash::Mismatch,
        None => ImageHash::Unverified, // PeOffsetError: couldn't resolve the regions
    }
}

/// Run the Authenticode digest over the PE with hasher `D`, returning the hash
/// bytes, or `None` if the PE offsets couldn't be resolved.
fn hash_pe<D: Digest + Update>(pe: &dyn PeTrait) -> Option<Vec<u8>> {
    let mut hasher = D::new();
    authenticode::authenticode_digest(pe, &mut hasher).ok()?;
    Some(hasher.finalize().to_vec())
}

/// Parse a PKCS#7 Authenticode blob. If strict DER refuses it, retry once with
/// repeated certificates dropped (see `der_repair`); otherwise keep the error.
/// The repaired bytes, when that repair was needed, come back with it: they are
/// what the signature was parsed from.
pub(crate) fn authenticode_signature(
    der: &[u8],
) -> Result<(AuthenticodeSignature, Option<Vec<u8>>), authenticode::AuthenticodeSignatureParseError>
{
    match AuthenticodeSignature::from_bytes(der) {
        Ok(sig) => Ok((sig, None)),
        Err(e) => crate::der_repair::dedupe_certificates(der)
            .and_then(|fixed| {
                let sig = AuthenticodeSignature::from_bytes(&fixed).ok()?;
                Some((sig, Some(fixed)))
            })
            .ok_or(e),
    }
}

/// Parse PE bytes and return the signer's `SignatureInfo`, or `None` if the file
/// carries no embedded Authenticode signature. Errors only if the bytes are not a PE.
pub fn extract(data: &[u8]) -> Result<Option<SignatureInfo>> {
    // PE32+ and PE32 differ in the optional header, and the two `object` readers are
    // distinct types — but `authenticode` takes a trait object, so parsing is the only
    // place the width matters. Try 64-bit, fall back to 32-bit; a file that is neither
    // is genuinely not a PE. Handling only PeFile64 used to tell anyone with a 32-bit
    // installer that their executable was not an executable.
    let pe: Box<dyn PeTrait + '_> = match PeFile64::parse(data) {
        Ok(pe) => Box::new(pe),
        Err(e) => match PeFile32::parse(data) {
            Ok(pe) => Box::new(pe),
            Err(_) => return Err(anyhow::anyhow!("not a PE: {e}")),
        },
    };
    let Some(mut iter) = AttributeCertificateIterator::new(pe.as_ref())
        .map_err(|e| anyhow::anyhow!("cert table: {e:?}"))?
    else {
        return Ok(None);
    };
    // The signer's signature is the first attribute certificate (if any).
    match iter.next() {
        Some(cert) => {
            let cert = cert.map_err(|e| anyhow::anyhow!("attribute certificate: {e:?}"))?;
            // The revision/type checks stay with the crate; only a SignedData it
            // could not decode gets the repair retry.
            let (sig, repaired) = match cert.get_authenticode_signature() {
                Ok(sig) => (sig, None),
                Err(AttributeCertificateAuthenticodeError::InvalidSignature(e)) => {
                    authenticode_signature(cert.data).map_err(|_| {
                        anyhow::anyhow!("authenticode signature: InvalidSignature({e:?})")
                    })?
                }
                Err(e) => return Err(anyhow::anyhow!("authenticode signature: {e:?}")),
            };
            // The bytes `sig` came from: the repaired ones when the repair ran.
            let raw = repaired.as_deref().unwrap_or(cert.data);
            let mut info = signature::from_authenticode(&sig, raw);
            info.image_hash = image_hash(pe.as_ref(), &sig);
            info.repeated_certificate = repaired.is_some();
            Ok(Some(info))
        }
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsigned_has_no_signature() {
        let data = std::fs::read("fixtures/unsigned.exe").unwrap();
        assert!(extract(&data).unwrap().is_none());
    }

    #[test]
    fn pe32_is_parsed_not_rejected() {
        // A 32-bit PE is a PE. Before PE32 support this returned Err("not a PE"),
        // which told a user with a real signed 32-bit installer that their file
        // was not an executable.
        let data = std::fs::read("fixtures/unsigned-pe32.exe").unwrap();
        assert!(extract(&data).unwrap().is_none());
    }

    #[test]
    fn a_duplicated_certificate_in_the_signature_still_parses() {
        // Lifted from LocalSend 1.18.2 (Azure Trusted Signing): the leaf is in
        // the certificates SET twice. Windows accepts it; strict DER rejects a
        // SET OF with equal elements, which used to lose the whole report.
        let der = std::fs::read("fixtures/trusted-signing-dupcert.p7").unwrap();
        let (sig, repaired) = authenticode_signature(&der).expect("Windows accepts it, so must we");
        assert!(repaired.is_some(), "the report says so");
        assert_eq!(
            sig.certificates().count(),
            4,
            "only the duplicate is dropped"
        );
        let info = signature::from_authenticode(&sig, repaired.as_deref().unwrap());
        // Its RFC 3161 token still verifies, checked over the repaired blob.
        assert!(info.timestamp.as_ref().is_some_and(|t| t.verified));
        let leaf = info
            .leaf_cert
            .expect("the signer is still found by issuer and serial");
        assert!(leaf
            .tbs_certificate
            .subject
            .to_string()
            .contains("Tien Do Nam"));
    }

    #[test]
    fn garbage_is_still_rejected() {
        // The PE32 fallback must not turn "not a PE" into a silent None.
        assert!(extract(b"not an executable at all").is_err());
    }

    #[test]
    fn signed_fixture_parses() {
        let data = std::fs::read("fixtures/selfsigned-sha256.exe").unwrap();
        let info = extract(&data).unwrap().expect("should be signed");
        assert_eq!(info.digest_algo_oid, "2.16.840.1.101.3.4.2.1"); // SHA-256
        assert!(!info.has_timestamp); // signed without a timestamp
        assert!(info.leaf_cert.is_some());
    }

    #[test]
    fn signed_fixture_image_hash_matches() {
        let data = std::fs::read("fixtures/selfsigned-sha256.exe").unwrap();
        let info = extract(&data).unwrap().expect("should be signed");
        assert_eq!(info.image_hash, ImageHash::Match);
    }

    /// The transplant: change the file, then write its new hash into
    /// SpcIndirectData. The image hash now matches, but the signer never
    /// signed that SpcIndirectData, so the signature is an outright F.
    #[test]
    fn a_rewritten_spc_digest_is_caught_by_the_signer_check() {
        let mut data = std::fs::read("fixtures/selfsigned-sha256.exe").unwrap();
        let old = hash_pe::<Sha256>(&PeFile64::parse(data.as_slice()).unwrap()).unwrap();
        data[2] ^= 0xff;
        let new = hash_pe::<Sha256>(&PeFile64::parse(data.as_slice()).unwrap()).unwrap();
        let at = data.windows(32).position(|w| w == old.as_slice()).unwrap();
        data[at..at + 32].copy_from_slice(&new);

        let info = extract(&data).unwrap().unwrap();
        assert_eq!(info.image_hash, ImageHash::Match);
        assert_eq!(info.outer_sig, signature::OuterSig::Invalid);
        let r = crate::analyze("transplant.exe", &data, 0).unwrap();
        assert_eq!(r.grade, 'F');
        assert!(!r.signature.valid);
        assert_eq!(r.signature.signer_signature, "invalid");
        let c = r.checks.iter().find(|c| c.id == "signature").unwrap();
        assert_eq!(c.status, crate::checks::Status::Fail);
    }

    /// The algorithm fields are unsigned: rewriting signatureAlgorithm to
    /// something we do not check must land on Warn through `analyze`, not Pass.
    #[test]
    fn a_rewritten_signature_algorithm_warns_through_analyze() {
        let mut data = std::fs::read("fixtures/selfsigned-sha256.exe").unwrap();
        // The last PKCS#1 OID in the file is the SignerInfo's
        // signatureAlgorithm (no timestamp follows it in this fixture).
        let pkcs1 = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01];
        let p = (0..data.len() - pkcs1.len())
            .rev()
            .find(|&i| data[i..].starts_with(&pkcs1))
            .unwrap();
        data[p + pkcs1.len()] = 0x0a; // RSASSA-PSS
        let r = crate::analyze("rewritten.exe", &data, 0).unwrap();
        assert_eq!(r.signature.image_hash, "verified");
        assert_eq!(r.signature.signer_signature, "unverified");
        assert!(r.signature.valid);
        let c = r.checks.iter().find(|c| c.id == "signature").unwrap();
        assert_eq!(c.status, crate::checks::Status::Warn, "{}", c.detail);
        assert!(c.detail.contains("1.2.840.113549.1.1.10"), "{}", c.detail);
    }

    #[test]
    fn tampered_fixture_image_hash_mismatches() {
        // Flip a byte in the DOS header (offset 2 = e_cblp): the PE loader ignores
        // it so the file still parses, but it is inside the Authenticode-hashed
        // region, so the recomputed hash no longer matches the signed digest.
        let mut data = std::fs::read("fixtures/selfsigned-sha256.exe").unwrap();
        data[2] ^= 0xff;
        let info = extract(&data).unwrap().expect("still parses as signed");
        assert_eq!(info.image_hash, ImageHash::Mismatch);
    }
}
