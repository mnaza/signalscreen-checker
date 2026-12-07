//! SignalScreen signing-hygiene checker engine.
//!
//! Pipeline: pe -> signature -> cert -> checks -> score -> report, wired by `analyze()`.

pub mod cert;
pub mod chain;
pub mod checks;
mod codesign_roots;
mod der_repair;
pub mod fileinfo;
pub mod pe;
pub mod report;
pub mod revocation;
pub mod score;
pub mod signature;
pub mod timestamp;
pub mod tsa;

use anyhow::Result;
use base64::Engine;
use checks::Facts;
use der::Encode;
use report::{CertSummary, Report, SigSummary, TimestampFormat, TimestampSummary};
use revocation::Revocation;
use timestamp::TimestampKind;

/// Analyze PE bytes and produce a hygiene report. `now_unix` is injected for
/// deterministic expiry checks (tests pass a fixed value; the CLI passes real time).
pub fn analyze(name: &str, data: &[u8], now_unix: i64) -> Result<Report> {
    analyze_with(name, data, now_unix, &revocation::NoCrl)
}

/// `analyze`, with revocation checked against CRLs that `crls` supplies. The
/// checker does no I/O of its own.
pub fn analyze_with(
    name: &str,
    data: &[u8],
    now_unix: i64,
    crls: &dyn revocation::CrlSource,
) -> Result<Report> {
    let file = fileinfo::describe(name, data);
    let claimed_publisher = file.version.as_ref().and_then(|v| v.company_name.clone());
    let (facts, signature, certificate) = match pe::extract(data)? {
        None => (
            Facts {
                signed: false,
                signature_valid: false,
                digest_algo_oid: String::new(),
                has_timestamp: false,
                timestamp_kind: None,
                self_signed: false,
                not_after_unix: 0,
                now_unix,
                image_hash: signature::ImageHash::Unverified,
                outer_sig: signature::OuterSig::Unverified("unsigned".into()),
                chain: chain::Chain::Unknown("unsigned".into()),
                lifetime_signing: false,
                claimed_publisher,
                signer: None,
                repeated_certificate: false,
                revocation: Revocation::NotChecked {
                    why: "unsigned".into(),
                },
                signed_at_unix: None,
                timestamp_verified: false,
                timestamp_authority: None,
            },
            SigSummary {
                present: false,
                valid: false,
                image_hash: "none".into(),
                signer_signature: "none".into(),
                chain: "none".into(),
                digest_algo: "none".into(),
                timestamp_present: false,
                timestamp: None,
            },
            None,
        ),
        Some(si) => {
            let ci = si
                .leaf_cert
                .as_ref()
                .map(cert::from_certificate)
                .transpose()?;
            let self_signed = ci.as_ref().is_some_and(|c| c.self_signed);
            let not_after_unix = ci.as_ref().map_or(0, |c| c.not_after_unix);
            let lifetime_signing = ci.as_ref().is_some_and(|c| c.lifetime_signing);
            let signer = ci
                .as_ref()
                .and_then(|c| c.subject_o.clone().or_else(|| c.subject_cn.clone()));
            let revocation = match si.leaf_cert.as_ref() {
                Some(leaf) => revocation::check(leaf, si.issuer_cert.as_ref(), crls, now_unix),
                None => Revocation::NotChecked {
                    why: "no signer certificate".into(),
                },
            };
            // A verified timestamp vouches for the signature, and the signature
            // for these bytes only when the image hash was recomputed and
            // matches: an unhashable image (Unverified) ties it to nothing.
            let ts_verified = si.timestamp.as_ref().is_some_and(|t| t.verified)
                && si.image_hash == signature::ImageHash::Match;
            // A root disabled on some date still carries signatures made
            // before it, and only a verified timestamp shows when that was.
            let signed_at = match &si.timestamp {
                Some(t) if ts_verified => t.signed_at_unix,
                _ => now_unix,
            };
            let chain = match si.leaf_cert.as_ref() {
                Some(leaf) => {
                    let when = chain::When {
                        at: signed_at,
                        unverified: si
                            .timestamp
                            .as_ref()
                            .filter(|_| !ts_verified)
                            .map(|t| t.signed_at_unix),
                    };
                    chain::check(leaf, &si.cert_bag, when, crls)
                }
                None => chain::Chain::Unknown("no signer certificate".into()),
            };
            // "valid": a signer was resolved, the file's bytes match the signed
            // digest, the signer really signed that digest, and its certificate
            // was issued by the CA it names. A mismatch, an invalid signer or a
            // forged certificate makes the signature invalid; what could not be
            // checked does not (the checks grade it Warn).
            let valid = si.leaf_cert.is_some()
                && si.image_hash != signature::ImageHash::Mismatch
                && si.outer_sig != signature::OuterSig::Invalid
                && chain != chain::Chain::Forged;
            (
                Facts {
                    signed: true,
                    signature_valid: valid,
                    digest_algo_oid: si.digest_algo_oid.clone(),
                    has_timestamp: si.has_timestamp,
                    timestamp_kind: si.timestamp.as_ref().map(|t| t.kind),
                    self_signed,
                    not_after_unix,
                    now_unix,
                    image_hash: si.image_hash,
                    outer_sig: si.outer_sig.clone(),
                    chain: chain.clone(),
                    lifetime_signing,
                    claimed_publisher,
                    signer,
                    repeated_certificate: si.repeated_certificate,
                    revocation: revocation.clone(),
                    signed_at_unix: si.timestamp.as_ref().map(|t| t.signed_at_unix),
                    timestamp_verified: ts_verified,
                    timestamp_authority: si.timestamp.as_ref().and_then(|t| t.authority.clone()),
                },
                SigSummary {
                    present: true,
                    valid,
                    image_hash: image_hash_str(si.image_hash).into(),
                    signer_signature: match si.outer_sig {
                        signature::OuterSig::Verified => "verified",
                        signature::OuterSig::Invalid => "invalid",
                        signature::OuterSig::Unverified(_) => "unverified",
                    }
                    .into(),
                    chain: match &chain {
                        chain::Chain::Trusted => "trusted",
                        chain::Chain::Forged => "forged",
                        chain::Chain::Untrusted(_) => "untrusted",
                        chain::Chain::Unknown(_) => "unknown",
                    }
                    .into(),
                    digest_algo: oid_name(&si.digest_algo_oid),
                    timestamp_present: si.has_timestamp,
                    timestamp: si.timestamp.as_ref().map(|t| TimestampSummary {
                        signed_at_unix: t.signed_at_unix,
                        authority: t.authority.clone(),
                        verified: ts_verified,
                        kind: match t.kind {
                            TimestampKind::Rfc3161 => TimestampFormat::Rfc3161,
                            TimestampKind::Countersignature => TimestampFormat::Countersignature,
                        },
                    }),
                },
                ci.map(|c| CertSummary {
                    der_b64: si.leaf_cert.as_ref().and_then(cert_b64),
                    issuer_der_b64: si.issuer_cert.as_ref().and_then(cert_b64),
                    revocation: Some(revocation),
                    subject_o: c.subject_o,
                    subject_cn: c.subject_cn,
                    issuer_o: c.issuer_o,
                    issuer: c.issuer,
                    not_before_unix: c.not_before_unix,
                    not_after_unix: c.not_after_unix,
                    serial_hex: c.serial_hex,
                    thumbprint_sha256: c.thumbprint_sha256,
                    key_algo: c.key_algo,
                    key_bits: c.key_bits,
                    ev_hint: c.ev_hint,
                    lifetime_signing: c.lifetime_signing,
                    self_signed: c.self_signed,
                }),
            )
        }
    };

    let results = checks::run(&facts);
    let sc = score::score(&results);
    Ok(Report {
        grade: score::grade(sc),
        score: sc,
        file,
        signature,
        certificate,
        checks: results,
    })
}

/// Certificates larger than this are not embedded in the report: a real
/// signing certificate is a few KiB, and the report is stored and served.
const MAX_EMBEDDED_DER: usize = 16 * 1024;

/// Base64 of `der`, or None when it is over [`MAX_EMBEDDED_DER`].
fn capped_b64(der: &[u8]) -> Option<String> {
    (der.len() <= MAX_EMBEDDED_DER).then(|| base64::engine::general_purpose::STANDARD.encode(der))
}

fn cert_b64(c: &x509_cert::Certificate) -> Option<String> {
    capped_b64(&c.to_der().ok()?)
}

/// Re-run the revocation check on a stored report, from the certificates it
/// embeds (`der_b64`, `issuer_der_b64`) and its timestamp, against `src`.
/// Replaces the `revocation` check and `certificate.revocation`, and recomputes
/// score and grade. For reports made where no CRLs were available (the probe
/// worker). No-op without a certificate DER.
pub fn recheck_revocation(report: &mut Report, src: &dyn revocation::CrlSource, now_unix: i64) {
    fn decode(b64: &str) -> Option<x509_cert::Certificate> {
        use der::Decode;
        let der = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
        x509_cert::Certificate::from_der(&der).ok()
    }
    let Some(cert) = report.certificate.as_mut() else {
        return;
    };
    let Some(leaf) = cert.der_b64.as_deref().and_then(decode) else {
        return;
    };
    let issuer = cert.issuer_der_b64.as_deref().and_then(decode);
    let rev = revocation::check(&leaf, issuer.as_ref(), src, now_unix);
    let ts = report.signature.timestamp.as_ref();
    let result = checks::revocation_result(
        &rev,
        ts.map(|t| t.signed_at_unix),
        ts.is_some_and(|t| t.verified),
        ts.and_then(|t| t.authority.as_deref()),
    );
    cert.revocation = Some(rev);
    match report.checks.iter_mut().find(|c| c.id == "revocation") {
        Some(c) => *c = result,
        None => report.checks.push(result),
    }
    report.score = score::score(&report.checks);
    report.grade = score::grade(report.score);
}

/// The `image_hash` field value for the report's signature summary.
fn image_hash_str(h: signature::ImageHash) -> &'static str {
    match h {
        signature::ImageHash::Match => "verified",
        signature::ImageHash::Mismatch => "mismatch",
        signature::ImageHash::Unverified => "unverified",
    }
}

fn oid_name(oid: &str) -> String {
    match oid {
        "2.16.840.1.101.3.4.2.1" => "SHA-256".into(),
        "1.3.14.3.2.26" => "SHA-1".into(),
        other => other.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_over_16_kib_is_not_embedded() {
        assert!(capped_b64(&vec![0u8; 16 * 1024]).is_some());
        assert_eq!(capped_b64(&vec![0u8; 16 * 1024 + 1]), None);
    }
}
