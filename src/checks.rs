//! Run the hygiene checks over decoupled `Facts` (easy to unit-test without parsing).
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Status {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckResult {
    pub id: String,
    pub status: Status,
    pub detail: String,
}

/// Inputs the checks reason over — decoupled from the parsers.
#[derive(Debug, Clone)]
pub struct Facts {
    pub signed: bool,
    pub signature_valid: bool,
    pub digest_algo_oid: String,
    pub has_timestamp: bool,
    /// Which dialect carried it, when that could be read. The check says so,
    /// because the page below it does: a file countersigned the old way was
    /// being told it had an RFC 3161 token in one place and a PKCS#9
    /// countersignature in the next.
    pub timestamp_kind: Option<crate::timestamp::TimestampKind>,
    pub self_signed: bool,
    pub not_after_unix: i64,
    pub now_unix: i64,
    /// Whether the file's bytes match the digest the signature was made over.
    pub image_hash: crate::signature::ImageHash,
    /// Whether the signer really signed the SpcIndirectData holding that digest.
    pub outer_sig: crate::signature::OuterSig,
    /// Whether the signer certificate chains to a root Windows trusts for
    /// code signing.
    pub chain: crate::chain::Chain,
    /// The signing certificate carries the lifetime-signing EKU, so a
    /// timestamp does not carry the signature past the certificate's expiry.
    pub lifetime_signing: bool,
    /// CompanyName from the version resource: who the file says made it.
    pub claimed_publisher: Option<String>,
    /// The signing certificate's organisation (or CN): who actually signed it.
    pub signer: Option<String>,
    /// The signature lists a certificate twice and was read only after the
    /// repeat was dropped (`der_repair`).
    pub repeated_certificate: bool,
    /// What the signer certificate's CA says about it (`revocation::check`).
    pub revocation: crate::revocation::Revocation,
    /// When the signature was made, if a timestamp says. None is treated as
    /// "signed now": without a timestamp nothing shows the signature predates
    /// the revocation.
    pub signed_at_unix: Option<i64>,
    /// The timestamp's signature chained to a pinned TSA root. Only a verified
    /// time can turn a revoked signer from Fail into Warn.
    pub timestamp_verified: bool,
    /// Who issued the timestamp, from the verified TSA certificate.
    pub timestamp_authority: Option<String>,
}

/// YYYY-MM-DD (UTC) for a unix time. Howard Hinnant's civil-from-days.
pub(crate) fn ymd(unix: i64) -> String {
    let z = unix.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

const OID_SHA1: &str = "1.3.14.3.2.26";

/// Publishers whose names malware borrows. A file naming one of them in its
/// version info should be signed by it. Kept to the big names on purpose:
/// small vendors often put a brand in CompanyName that differs from the legal
/// name on their certificate, and that is not impersonation.
const BRANDS: &[&str] = &[
    "microsoft",
    "google",
    "mozilla",
    "adobe",
    "apple",
    "oracle",
    "intel",
    "nvidia",
];

/// The well-known publisher `name` refers to, matched on whole words.
fn brand(name: &str) -> Option<&'static str> {
    let lower = name.to_lowercase();
    let words: Vec<&str> = lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    BRANDS.iter().copied().find(|b| words.contains(b))
}

/// The file names a well-known publisher that did not sign it.
fn impersonation(f: &Facts) -> Option<String> {
    let claimed = f.claimed_publisher.as_deref()?;
    let signer = f.signer.as_deref()?;
    let b = brand(claimed)?;
    if brand(signer) == Some(b) {
        return None;
    }
    Some(format!(
        "The version info names {claimed} as the publisher, but the file is signed by {signer}. \
         Borrowing another company's name is how malware poses as trusted software."
    ))
}

/// The `revocation` check for a signed file. A revocation date is when the CA
/// says the certificate stopped being trustworthy; a signature timestamped
/// before it is still accepted by Windows, so it only warns, but only when the
/// timestamp is verified: an unverified time is the signer's claim. No
/// timestamp means "signed now". Shared by `run` and `crate::recheck_revocation`.
pub fn revocation_result(
    rev: &crate::revocation::Revocation,
    signed_at_unix: Option<i64>,
    verified: bool,
    authority: Option<&str>,
) -> CheckResult {
    use crate::revocation::Revocation;
    let r = |s: Status, d: String| CheckResult {
        id: "revocation".into(),
        status: s,
        detail: d,
    };
    match rev {
        Revocation::Good => r(
            Status::Pass,
            "Signing certificate is not on its CA's revocation list.".into(),
        ),
        // Reasons a signer controls (dropping the issuer, serving a bad CRL)
        // are not spelled out in the public detail; `certificate.revocation`
        // keeps the precise reason.
        Revocation::NotChecked { why }
            if matches!(
                why.as_str(),
                "issuer certificate not in signature"
                    | "issuer certificate not available"
                    | "CRL signature invalid"
            ) =>
        {
            r(Status::Pass, "Revocation could not be checked.".into())
        }
        Revocation::NotChecked { why } => r(
            Status::Pass,
            format!("Revocation could not be checked ({why})."),
        ),
        Revocation::Revoked { at_unix, reason } => {
            let when = match reason {
                Some(why) => format!("{} ({why})", ymd(*at_unix)),
                None => ymd(*at_unix),
            };
            let before = signed_at_unix.is_some_and(|t| t < *at_unix);
            if before && verified {
                let by = authority.map(|a| format!(" from {a}")).unwrap_or_default();
                r(
                    Status::Warn,
                    format!("Signing certificate was revoked by its CA on {when}. Windows still accepts this file because a verified timestamp{by} shows it was signed before that, but new signatures with this certificate are invalid."),
                )
            } else if before {
                r(
                    Status::Fail,
                    format!("Signing certificate was revoked by its CA on {when}. The signature's timestamp could not be verified, so nothing shows it was signed before that date, and Windows treats it as invalid."),
                )
            } else {
                r(
                    Status::Fail,
                    format!("Signing certificate was revoked by its CA on {when}. The signature has no timestamp from before that date, so Windows treats it as invalid."),
                )
            }
        }
    }
}

pub fn run(f: &Facts) -> Vec<CheckResult> {
    let r = |id: &str, s: Status, d: &str| CheckResult {
        id: id.into(),
        status: s,
        detail: d.into(),
    };
    let mut out = Vec::new();

    if !f.signed {
        out.push(r(
            "signature",
            Status::Fail,
            "No Authenticode signature present.",
        ));
        return out; // nothing else is meaningful on an unsigned file
    }
    // The strongest signal is whether the file's bytes still match the digest the
    // signature was made over. A mismatch means the file was altered after signing
    // — the signature is invalid, an outright F. When the hash could not be
    // recomputed, or the signer's own signature could not be checked, it is
    // Warn, not Pass: both are states anyone can reach by rewriting an unsigned
    // field (an algorithm OID, the PE layout), and a Pass there would let a
    // signature lifted from another file through.
    use crate::signature::{ImageHash, OuterSig};
    let mut signature = match (&f.image_hash, &f.outer_sig) {
        (ImageHash::Mismatch, _) => r(
            "signature",
            Status::Fail,
            "Signature is present but does not match the file — the bytes were altered after it was signed.",
        ),
        (_, OuterSig::Invalid) => r(
            "signature",
            Status::Fail,
            "Signature is present but the signer did not sign this content: its signature does not match the signed data.",
        ),
        _ if f.chain == crate::chain::Chain::Forged => r(
            "signature",
            Status::Fail,
            "Signature is present but its certificate was not issued by the CA it names: that CA's key does not verify it. The publisher name in it proves nothing.",
        ),
        _ if !f.signature_valid => r(
            "signature",
            Status::Fail,
            "Signature present but the signer certificate could not be resolved from the bundle.",
        ),
        (ImageHash::Unverified, _) => r(
            "signature",
            Status::Warn,
            "Authenticode signature is present, but SignalScreen could not recompute the file's hash (unsupported digest or PE layout), so nothing shows these bytes are the ones that were signed.",
        ),
        (ImageHash::Match, OuterSig::Unverified(why)) => r(
            "signature",
            Status::Warn,
            &format!(
                "Authenticode signature is present, but SignalScreen could not verify that the signer signed it: {why}."
            ),
        ),
        (ImageHash::Match, OuterSig::Verified) => r(
            "signature",
            Status::Pass,
            "Authenticode signature is present and the file matches its signed hash.",
        ),
    };
    if f.repeated_certificate && signature.status == Status::Pass {
        signature.detail.push_str(
            " It lists a certificate twice, as Azure Trusted Signing does. Windows accepts that; tools built on a strict DER parser reject the whole signature.",
        );
    }
    out.push(signature);
    if let Some(detail) = impersonation(f) {
        out.push(r("publisher", Status::Fail, &detail));
    }
    out.push(if f.has_timestamp {
        let v = if f.timestamp_verified {
            "verified"
        } else {
            "not verified"
        };
        let detail = match f.timestamp_kind {
            Some(crate::timestamp::TimestampKind::Rfc3161) => {
                format!("RFC-3161 timestamp present ({v}).")
            }
            Some(crate::timestamp::TimestampKind::Countersignature) => {
                format!("Timestamped with a PKCS#9 countersignature ({v}).")
            }
            // Present, unreadable. Still counts, and says nothing it cannot
            // support.
            None => "Timestamp present.".to_string(),
        };
        r("timestamp", Status::Pass, &detail)
    } else {
        r(
            "timestamp",
            Status::Fail,
            "No RFC-3161 timestamp; the signature stops validating once the certificate expires.",
        )
    });
    out.push(if f.digest_algo_oid == OID_SHA1 {
        r(
            "digest",
            Status::Fail,
            "SHA-1 digest is deprecated and distrusted; re-sign with SHA-256.",
        )
    } else {
        r("digest", Status::Pass, "Modern digest algorithm.")
    });
    use crate::chain::Chain;
    out.push(if f.self_signed {
        r(
            "chain",
            Status::Fail,
            "Certificate is self-signed (no issuing CA); it has no reputation.",
        )
    } else {
        match &f.chain {
            Chain::Trusted => r(
                "chain",
                Status::Pass,
                "Certificate chains to a root Windows trusts for code signing.",
            ),
            Chain::Forged => r(
                "chain",
                Status::Fail,
                "Certificate was not issued by the CA it names.",
            ),
            Chain::Untrusted(why) => r(
                "chain",
                Status::Fail,
                &format!(
                    "Certificate does not chain to a root Windows trusts for code signing: {why}."
                ),
            ),
            Chain::Unknown(why) => r(
                "chain",
                Status::Warn,
                &format!(
                    "SignalScreen could not confirm that the certificate chains to a root Windows trusts for code signing: {why}."
                ),
            ),
        }
    });
    out.push(revocation_result(
        &f.revocation,
        f.signed_at_unix,
        f.timestamp_verified,
        f.timestamp_authority.as_deref(),
    ));
    // A timestamped signature stays valid past the signing certificate's own
    // expiry — that is the whole point of timestamping, and Authenticode still
    // accepts it with no warning. So certificate expiry (past or upcoming) does
    // not lower the grade when the file is timestamped; the report still states
    // the fact under this check so nobody is surprised later. Grade the
    // signature that was made, not the calendar.
    //
    // The one certificate for which that reasoning is wrong is one that says
    // so itself: the lifetime-signing EKU asks verifiers to let its signatures
    // expire with it regardless of any timestamp. For that certificate the
    // timestamp buys nothing, and the check must not claim otherwise.
    let timestamp_carries = f.has_timestamp && !f.lifetime_signing;
    let days_left = (f.not_after_unix - f.now_unix) / 86_400;
    if days_left < 0 {
        out.push(if timestamp_carries {
            r(
                "expiry",
                Status::Pass,
                "Signing certificate has expired, but the signature is timestamped, so it stays valid.",
            )
        } else if f.has_timestamp {
            r(
                "expiry",
                Status::Fail,
                "Signing certificate has expired and carries the lifetime-signing EKU, so the timestamp does not keep the signature valid.",
            )
        } else {
            r("expiry", Status::Fail, "Signing certificate has expired.")
        });
    } else if days_left < 30 {
        out.push(if timestamp_carries {
            r(
                "expiry",
                Status::Pass,
                "Signing certificate expires within 30 days, but the signature is timestamped, so its validity is unaffected.",
            )
        } else if f.has_timestamp {
            r(
                "expiry",
                Status::Warn,
                "Signing certificate expires within 30 days and carries the lifetime-signing EKU: the timestamp will not keep the signature valid past that.",
            )
        } else {
            r(
                "expiry",
                Status::Warn,
                "Signing certificate expires within 30 days.",
            )
        });
    } else {
        out.push(r(
            "expiry",
            Status::Pass,
            "Certificate validity is healthy.",
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Facts {
        Facts {
            signed: true,
            signature_valid: true,
            digest_algo_oid: "2.16.840.1.101.3.4.2.1".into(),
            has_timestamp: true,
            timestamp_kind: Some(crate::timestamp::TimestampKind::Rfc3161),
            self_signed: false,
            not_after_unix: 10_000_000_000,
            now_unix: 0,
            image_hash: crate::signature::ImageHash::Match,
            outer_sig: crate::signature::OuterSig::Verified,
            chain: crate::chain::Chain::Trusted,
            lifetime_signing: false,
            claimed_publisher: None,
            signer: Some("Acme Software Ltd".into()),
            repeated_certificate: false,
            revocation: crate::revocation::Revocation::Good,
            signed_at_unix: None,
            timestamp_verified: false,
            timestamp_authority: None,
        }
    }

    /// Said, not scored: the repeat is harmless, but it is why other tools
    /// fail on these files, which is worth a line to the person who shipped it.
    #[test]
    fn a_repeated_certificate_is_mentioned_without_costing_points() {
        let mut f = base();
        f.repeated_certificate = true;
        let sig = run(&f).into_iter().find(|c| c.id == "signature").unwrap();
        assert_eq!(sig.status, Status::Pass);
        assert!(
            sig.detail.contains("lists a certificate twice"),
            "{}",
            sig.detail
        );
        assert!(
            sig.detail.contains("Azure Trusted Signing"),
            "{}",
            sig.detail
        );
        assert_eq!(
            crate::score::score(&run(&f)),
            crate::score::score(&run(&base()))
        );
        let plain = run(&base())
            .into_iter()
            .find(|c| c.id == "signature")
            .unwrap();
        assert!(!plain.detail.contains("twice"));
    }

    fn publisher(f: &Facts) -> Option<CheckResult> {
        run(f).into_iter().find(|c| c.id == "publisher")
    }

    /// The fake VisualStudioSetup.exe that was uploaded for a probe: the
    /// version info says Microsoft, the signature says a fishing-app company.
    #[test]
    fn a_microsoft_named_file_signed_by_someone_else_fails() {
        let mut f = base();
        f.claimed_publisher = Some("Microsoft Corporation".into());
        f.signer = Some("1090 Fishing Mapp Oy".into());
        let c = publisher(&f).expect("publisher check");
        assert_eq!(c.status, Status::Fail);
        assert!(c.detail.contains("Microsoft Corporation"), "{}", c.detail);
        assert!(c.detail.contains("1090 Fishing Mapp Oy"), "{}", c.detail);
    }

    #[test]
    fn the_real_publisher_signing_its_own_file_is_not_flagged() {
        let mut f = base();
        f.claimed_publisher = Some("Microsoft Corporation".into());
        f.signer = Some("Microsoft Corporation".into());
        assert_eq!(publisher(&f), None);
        f.claimed_publisher = Some("Google LLC".into());
        f.signer = Some("Google LLC".into());
        assert_eq!(publisher(&f), None);
    }

    /// Small vendors often put a brand or product name in CompanyName that
    /// differs from their legal name. Only names of the big publishers that
    /// malware imitates are checked.
    #[test]
    fn an_unknown_company_name_is_not_compared() {
        let mut f = base();
        f.claimed_publisher = Some("Widget Works".into());
        f.signer = Some("Acme Software Ltd".into());
        assert_eq!(publisher(&f), None);
    }

    #[test]
    fn a_brand_inside_another_word_is_not_a_claim() {
        let mut f = base();
        f.claimed_publisher = Some("Microsoftware Tools".into());
        assert_eq!(publisher(&f), None);
    }

    #[test]
    fn no_signer_or_no_version_info_means_no_publisher_check() {
        let mut f = base();
        f.claimed_publisher = Some("Microsoft Corporation".into());
        f.signer = None;
        assert_eq!(publisher(&f), None);
        let mut f = base();
        f.signed = false;
        f.claimed_publisher = Some("Microsoft Corporation".into());
        assert_eq!(publisher(&f), None);
    }

    /// A certificate carrying the lifetime-signing EKU (1.3.6.1.4.1.311.10.3.13)
    /// asks verifiers to let its signatures expire with it, timestamp or not.
    /// Before this check existed the report said "timestamped, so it stays
    /// valid" for such a file, which is exactly the claim the EKU negates.
    #[test]
    fn expired_cert_with_timestamp_but_lifetime_signing_still_fails() {
        let mut f = base();
        f.has_timestamp = true;
        f.lifetime_signing = true;
        f.not_after_unix = 1_000;
        f.now_unix = 1_000 + 100 * 86_400;
        let e = run(&f).into_iter().find(|c| c.id == "expiry").unwrap();
        assert_eq!(e.status, Status::Fail, "detail: {}", e.detail);
        assert!(e.detail.contains("lifetime"), "detail: {}", e.detail);
        assert!(
            !e.detail.contains("stays valid"),
            "must not repeat the claim the EKU negates: {}",
            e.detail
        );
    }

    #[test]
    fn expiring_cert_with_timestamp_but_lifetime_signing_warns() {
        let mut f = base();
        f.has_timestamp = true;
        f.lifetime_signing = true;
        f.not_after_unix = 1_000 + 10 * 86_400;
        f.now_unix = 1_000;
        let e = run(&f).into_iter().find(|c| c.id == "expiry").unwrap();
        assert_eq!(e.status, Status::Warn, "detail: {}", e.detail);
        assert!(e.detail.contains("lifetime"), "detail: {}", e.detail);
    }

    /// The EKU changes nothing while the certificate is in date: the signature
    /// is valid either way, and the report should not shout about a flag that
    /// has not bitten yet.
    #[test]
    fn lifetime_signing_alone_is_not_a_finding() {
        let mut f = base();
        f.lifetime_signing = true;
        let e = run(&f).into_iter().find(|c| c.id == "expiry").unwrap();
        assert_eq!(e.status, Status::Pass, "detail: {}", e.detail);
    }

    fn sig_check(f: &Facts) -> CheckResult {
        run(f).into_iter().find(|c| c.id == "signature").unwrap()
    }

    #[test]
    fn image_hash_mismatch_fails_the_signature() {
        let mut f = base();
        f.image_hash = crate::signature::ImageHash::Mismatch;
        f.signature_valid = false; // lib sets this when the hash mismatches
        let c = sig_check(&f);
        assert_eq!(c.status, Status::Fail);
        assert!(c.detail.contains("altered"), "detail: {}", c.detail);
    }

    #[test]
    fn image_hash_match_passes_and_says_so() {
        let c = sig_check(&base()); // base has Match
        assert_eq!(c.status, Status::Pass);
        assert!(
            c.detail.contains("matches its signed hash"),
            "detail: {}",
            c.detail
        );
    }

    /// An unhashable image is a downgrade anyone can reach with an odd PE
    /// layout, so it cannot Pass: Warn, and the grade drops to D at best.
    #[test]
    fn image_hash_unverified_warns() {
        let mut f = base();
        f.image_hash = crate::signature::ImageHash::Unverified;
        let c = sig_check(&f);
        assert_eq!(c.status, Status::Warn);
        assert!(
            c.detail.contains("could not recompute the file's hash"),
            "detail: {}",
            c.detail
        );
        assert!(crate::score::score(&run(&f)) <= 69);
    }

    #[test]
    fn an_invalid_outer_signer_fails_even_with_a_matching_hash() {
        let mut f = base();
        f.outer_sig = crate::signature::OuterSig::Invalid;
        f.signature_valid = false; // lib sets this for an invalid signer
        let c = sig_check(&f);
        assert_eq!(c.status, Status::Fail);
        assert_eq!(
            c.detail,
            "Signature is present but the signer did not sign this content: its signature does not match the signed data."
        );
    }

    #[test]
    fn an_unverified_outer_signer_warns_and_says_why() {
        let mut f = base();
        f.outer_sig = crate::signature::OuterSig::Unverified(
            "its signature algorithm 1.2.840.113549.1.1.10 is not one SignalScreen checks".into(),
        );
        let c = sig_check(&f);
        assert_eq!(c.status, Status::Warn);
        assert_eq!(
            c.detail,
            "Authenticode signature is present, but SignalScreen could not verify that the signer signed it: its signature algorithm 1.2.840.113549.1.1.10 is not one SignalScreen checks."
        );
        assert!(crate::score::score(&run(&f)) <= 69);
    }

    #[test]
    fn unsigned_short_circuits() {
        let mut f = base();
        f.signed = false;
        let res = run(&f);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].id, "signature");
        assert_eq!(res[0].status, Status::Fail);
    }

    #[test]
    fn missing_timestamp_fails_that_check() {
        let mut f = base();
        f.has_timestamp = false;
        let ts = run(&f).into_iter().find(|c| c.id == "timestamp").unwrap();
        assert_eq!(ts.status, Status::Fail);
    }

    #[test]
    fn sha1_fails_digest() {
        let mut f = base();
        f.digest_algo_oid = "1.3.14.3.2.26".into();
        let d = run(&f).into_iter().find(|c| c.id == "digest").unwrap();
        assert_eq!(d.status, Status::Fail);
    }

    #[test]
    fn expired_cert_with_timestamp_is_not_penalized() {
        // A timestamped signature stays valid past the signing cert's expiry —
        // that is the whole point of timestamping. So an expired cert must not
        // fail the expiry check when the file is timestamped; the report still
        // states the fact under the check.
        let mut f = base(); // has_timestamp = true
        f.not_after_unix = 1_000;
        f.now_unix = 1_000 + 100 * 86_400; // expired ~100 days ago
        let e = run(&f).into_iter().find(|c| c.id == "expiry").unwrap();
        assert_eq!(e.status, Status::Pass, "detail: {}", e.detail);
        assert!(
            e.detail.contains("expired"),
            "must still state the fact: {}",
            e.detail
        );
        assert!(
            e.detail.to_lowercase().contains("timestamp"),
            "must explain why it does not count: {}",
            e.detail
        );
    }

    #[test]
    fn expired_cert_without_timestamp_still_fails() {
        let mut f = base();
        f.has_timestamp = false;
        f.timestamp_kind = None;
        f.not_after_unix = 1_000;
        f.now_unix = 1_000 + 100 * 86_400; // expired ~100 days ago
        let e = run(&f).into_iter().find(|c| c.id == "expiry").unwrap();
        assert_eq!(e.status, Status::Fail);
    }

    #[test]
    fn timestamped_but_expired_still_grades_a() {
        // The Reddit thread's argument, end to end: an otherwise-clean file whose
        // signing cert has expired but which carries a valid timestamp keeps its
        // full score, because the signature is still valid.
        let mut f = base();
        f.not_after_unix = 1_000;
        f.now_unix = 1_000 + 100 * 86_400; // expired ~100 days ago
        let results = run(&f);
        assert_eq!(
            crate::score::score(&results),
            100,
            "expiry must cost nothing when the signature is timestamped"
        );
    }

    #[test]
    fn self_signed_adds_chain_fail() {
        let mut f = base();
        f.self_signed = true;
        assert!(run(&f)
            .iter()
            .any(|c| c.id == "chain" && c.status == Status::Fail));
    }

    #[test]
    fn the_check_names_the_dialect_it_actually_found() {
        // The page below this list says which dialect carried the time. When
        // this string was hardcoded to RFC-3161, a countersigned file was told
        // both things on one screen.
        let mut f = base();
        f.timestamp_kind = Some(crate::timestamp::TimestampKind::Countersignature);
        let out = run(&f);
        let ts = out.iter().find(|c| c.id == "timestamp").unwrap();
        assert!(ts.detail.contains("PKCS#9"), "said: {}", ts.detail);
        assert_eq!(ts.status, Status::Pass);

        // Present but unreadable: still a pass, and claims no dialect.
        f.timestamp_kind = None;
        let out = run(&f);
        let ts = out.iter().find(|c| c.id == "timestamp").unwrap();
        assert_eq!(ts.detail, "Timestamp present.");
        assert_eq!(ts.status, Status::Pass);
    }

    fn rev(f: &Facts) -> CheckResult {
        run(f).into_iter().find(|c| c.id == "revocation").unwrap()
    }
    fn revoked() -> crate::revocation::Revocation {
        crate::revocation::Revocation::Revoked {
            at_unix: 1_788_912_000,
            reason: Some("keyCompromise".into()),
        }
    }

    #[test]
    fn revoked_after_signing_fails() {
        for signed in [Some(1_788_912_000), None] {
            let mut f = base();
            f.revocation = revoked();
            f.signed_at_unix = signed;
            let c = rev(&f);
            assert_eq!(c.status, Status::Fail, "{signed:?}");
            assert!(c.detail.contains("revoked"), "{}", c.detail);
            assert!(c.detail.contains("2026-09-09"), "{}", c.detail);
            assert!(c.detail.contains("(keyCompromise)"), "{}", c.detail);
            assert_eq!(
                c.detail,
                "Signing certificate was revoked by its CA on 2026-09-09 (keyCompromise). The signature has no timestamp from before that date, so Windows treats it as invalid."
            );
        }
    }

    #[test]
    fn revoked_but_verified_timestamp_before_warns() {
        let mut f = base();
        f.revocation = revoked();
        f.signed_at_unix = Some(1_788_911_999);
        f.timestamp_verified = true;
        f.timestamp_authority = Some("DigiCert, Inc.".into());
        let c = rev(&f);
        assert_eq!(c.status, Status::Warn);
        assert_eq!(
            c.detail,
            "Signing certificate was revoked by its CA on 2026-09-09 (keyCompromise). Windows still accepts this file because a verified timestamp from DigiCert, Inc. shows it was signed before that, but new signatures with this certificate are invalid."
        );
        f.timestamp_authority = None;
        let c = rev(&f);
        assert_eq!(c.status, Status::Warn);
        assert_eq!(
            c.detail,
            "Signing certificate was revoked by its CA on 2026-09-09 (keyCompromise). Windows still accepts this file because a verified timestamp shows it was signed before that, but new signatures with this certificate are invalid."
        );
    }

    #[test]
    fn revoked_with_unverified_timestamp_before_fails() {
        let mut f = base();
        f.revocation = revoked();
        f.signed_at_unix = Some(1_788_911_999);
        f.timestamp_verified = false;
        let c = rev(&f);
        assert_eq!(c.status, Status::Fail);
        assert_eq!(
            c.detail,
            "Signing certificate was revoked by its CA on 2026-09-09 (keyCompromise). The signature's timestamp could not be verified, so nothing shows it was signed before that date, and Windows treats it as invalid."
        );
    }

    #[test]
    fn revoked_with_verified_timestamp_after_fails_with_existing_text() {
        let mut f = base();
        f.revocation = revoked();
        f.signed_at_unix = Some(1_788_912_000);
        f.timestamp_verified = true;
        let c = rev(&f);
        assert_eq!(c.status, Status::Fail);
        assert_eq!(
            c.detail,
            "Signing certificate was revoked by its CA on 2026-09-09 (keyCompromise). The signature has no timestamp from before that date, so Windows treats it as invalid."
        );
    }

    #[test]
    fn revoked_with_unverified_timestamp_after_fails_with_existing_text() {
        // An unverified time at or after the revocation proves nothing either
        // way; the text is the no-timestamp one, not the unverified one.
        for signed in [1_788_912_000, 1_788_912_001] {
            let mut f = base();
            f.revocation = revoked();
            f.signed_at_unix = Some(signed);
            f.timestamp_verified = false;
            let c = rev(&f);
            assert_eq!(c.status, Status::Fail);
            assert_eq!(
                c.detail,
                "Signing certificate was revoked by its CA on 2026-09-09 (keyCompromise). The signature has no timestamp from before that date, so Windows treats it as invalid."
            );
        }
    }

    #[test]
    fn the_timestamp_check_says_whether_it_was_verified() {
        let mut f = base();
        for (verified, kind, want) in [
            (
                true,
                Some(crate::timestamp::TimestampKind::Rfc3161),
                "RFC-3161 timestamp present (verified).",
            ),
            (
                false,
                Some(crate::timestamp::TimestampKind::Rfc3161),
                "RFC-3161 timestamp present (not verified).",
            ),
            (
                true,
                Some(crate::timestamp::TimestampKind::Countersignature),
                "Timestamped with a PKCS#9 countersignature (verified).",
            ),
            (
                false,
                Some(crate::timestamp::TimestampKind::Countersignature),
                "Timestamped with a PKCS#9 countersignature (not verified).",
            ),
            (false, None, "Timestamp present."),
        ] {
            f.timestamp_verified = verified;
            f.timestamp_kind = kind;
            let ts = run(&f).into_iter().find(|c| c.id == "timestamp").unwrap();
            assert_eq!(ts.detail, want);
        }
    }

    #[test]
    fn revoked_without_reason_omits_the_parenthetical() {
        let mut f = base();
        f.revocation = crate::revocation::Revocation::Revoked {
            at_unix: 1_788_912_000,
            reason: None,
        };
        let c = rev(&f);
        assert_eq!(
            c.detail,
            "Signing certificate was revoked by its CA on 2026-09-09. The signature has no timestamp from before that date, so Windows treats it as invalid."
        );
    }

    #[test]
    fn not_checked_passes_with_reason() {
        let mut f = base();
        f.revocation = crate::revocation::Revocation::NotChecked {
            why: "CRL not available".into(),
        };
        let c = rev(&f);
        assert_eq!(c.status, Status::Pass);
        assert_eq!(
            c.detail,
            "Revocation could not be checked (CRL not available)."
        );
    }

    #[test]
    fn not_checked_detail_does_not_name_evasion_reasons() {
        for why in [
            "issuer certificate not in signature",
            "issuer certificate not available",
            "CRL signature invalid",
        ] {
            let mut f = base();
            f.revocation = crate::revocation::Revocation::NotChecked { why: why.into() };
            let c = rev(&f);
            assert_eq!(c.status, Status::Pass);
            assert_eq!(c.detail, "Revocation could not be checked.", "{why}");
        }
    }

    #[test]
    fn good_passes() {
        let c = rev(&base());
        assert_eq!(c.status, Status::Pass);
        assert!(
            c.detail.contains("not on its CA's revocation list"),
            "{}",
            c.detail
        );
    }

    #[test]
    fn unsigned_has_no_revocation_check() {
        let mut f = base();
        f.signed = false;
        assert!(run(&f).iter().all(|c| c.id != "revocation"));
    }

    fn check<'a>(results: &'a [CheckResult], id: &str) -> Option<&'a CheckResult> {
        results.iter().find(|c| c.id == id)
    }

    #[test]
    fn a_trusted_chain_passes() {
        let out = run(&base());
        assert_eq!(check(&out, "chain").unwrap().status, Status::Pass);
        assert_eq!(crate::score::grade(crate::score::score(&out)), 'A');
    }

    #[test]
    fn a_forged_certificate_fails_the_signature() {
        let mut f = base();
        f.chain = crate::chain::Chain::Forged;
        let out = run(&f);
        let sig = check(&out, "signature").unwrap();
        assert_eq!(sig.status, Status::Fail);
        assert!(
            sig.detail.contains("not issued by the CA it names"),
            "{}",
            sig.detail
        );
        assert_eq!(crate::score::grade(crate::score::score(&out)), 'F');
    }

    #[test]
    fn an_untrusted_chain_fails_chain_and_says_why() {
        let mut f = base();
        f.chain = crate::chain::Chain::Untrusted(
            "it chains to CN=Corp Root, a root Windows does not trust for code signing".into(),
        );
        let out = run(&f);
        let c = check(&out, "chain").unwrap();
        assert_eq!(c.status, Status::Fail);
        assert!(c.detail.contains("CN=Corp Root"), "{}", c.detail);
        assert_eq!(check(&out, "signature").unwrap().status, Status::Pass);
        assert!(crate::score::score(&out) <= 60);
    }

    #[test]
    fn an_unknown_chain_warns_and_caps_at_d() {
        let mut f = base();
        f.chain = crate::chain::Chain::Unknown(
            "the issuer certificate CN=X is not in the signature".into(),
        );
        let out = run(&f);
        let c = check(&out, "chain").unwrap();
        assert_eq!(c.status, Status::Warn);
        assert!(c.detail.contains("CN=X"), "{}", c.detail);
        assert!(crate::score::score(&out) <= 69);
    }

    #[test]
    fn self_signed_keeps_its_own_chain_detail() {
        let mut f = base();
        f.self_signed = true;
        f.chain = crate::chain::Chain::Untrusted("x".into());
        let out = run(&f);
        let chains: Vec<_> = out.iter().filter(|c| c.id == "chain").collect();
        assert_eq!(chains.len(), 1);
        assert!(chains[0].detail.contains("self-signed"));
    }
}
