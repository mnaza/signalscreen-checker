//! Pure CRL evaluation: no network, no clock. The web layer fetches bytes.
use crate::tsa::{raw_tbs, verify_sig};
use const_oid::db::rfc5280::{
    ID_CE_AUTHORITY_KEY_IDENTIFIER, ID_CE_CRL_NUMBER, ID_CE_CRL_REASONS, ID_CE_DELTA_CRL_INDICATOR,
    ID_CE_INVALIDITY_DATE, ID_CE_ISSUING_DISTRIBUTION_POINT,
};
use der::{Decode, Encode};
use serde::{Deserialize, Serialize};
use x509_cert::crl::CertificateList;
use x509_cert::ext::pkix::crl::dp::IssuingDistributionPoint;
use x509_cert::ext::pkix::crl::CrlReason;
use x509_cert::ext::pkix::name::{DistributionPointName, GeneralName};
use x509_cert::ext::pkix::CrlDistributionPoints;
use x509_cert::Certificate;

/// A CRL is trusted for this long past its nextUpdate.
const STALE_GRACE_SECS: i64 = 7 * 86400;
/// Clock skew allowed before a CRL's thisUpdate counts as being in the future.
const FUTURE_SLACK_SECS: i64 = 86400;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Revocation {
    NotChecked {
        why: String,
    },
    Good,
    Revoked {
        at_unix: i64,
        reason: Option<String>,
    },
}

/// Supplies CRL bytes for a URL. The checker itself never touches the network.
pub trait CrlSource {
    fn crl(&self, url: &str) -> Option<Vec<u8>>;
    /// The DER certificate behind an AIA caIssuers URL. Default: none.
    fn ca_issuer(&self, _url: &str) -> Option<Vec<u8>> {
        None
    }
}

pub struct NoCrl;

impl CrlSource for NoCrl {
    fn crl(&self, _url: &str) -> Option<Vec<u8>> {
        None
    }
}

fn not_checked(why: &str) -> Revocation {
    Revocation::NotChecked { why: why.into() }
}

/// At most this many distinct CRL URLs are tried per certificate. Cache hits
/// cost a full CRL evaluation each, so a CDP repeating one URL thousands of
/// times would otherwise burn CPU per upload.
pub const MAX_CRL_URLS: usize = 4;

/// Distinct http(s) URIs from the CRL distribution points' fullName, in first
/// occurrence order, at most [`MAX_CRL_URLS`].
pub fn crl_urls(leaf: &Certificate) -> Vec<String> {
    let Ok(Some((_, cdp))) = leaf.tbs_certificate.get::<CrlDistributionPoints>() else {
        return Vec::new();
    };
    let mut urls = Vec::new();
    for dp in &cdp.0 {
        // A partitioned DP (reasons) or one for an indirect issuer (cRLIssuer)
        // would not hold the full list of this CA's revocations.
        if dp.reasons.is_some() || dp.crl_issuer.is_some() {
            continue;
        }
        if let Some(DistributionPointName::FullName(names)) = &dp.distribution_point {
            for n in names {
                if let GeneralName::UniformResourceIdentifier(u) = n {
                    let u = u.to_string();
                    let lower = u.to_ascii_lowercase();
                    if (lower.starts_with("http://") || lower.starts_with("https://"))
                        && !urls.contains(&u)
                    {
                        urls.push(u);
                        if urls.len() == MAX_CRL_URLS {
                            return urls;
                        }
                    }
                }
            }
        }
    }
    urls
}

pub fn next_update_unix(crl_der: &[u8]) -> Option<i64> {
    let crl = CertificateList::from_der(crl_der).ok()?;
    let t = crl.tbs_cert_list.next_update?;
    Some(t.to_unix_duration().as_secs() as i64)
}

fn reason_name(r: CrlReason) -> &'static str {
    match r {
        CrlReason::Unspecified => "unspecified",
        CrlReason::KeyCompromise => "keyCompromise",
        CrlReason::CaCompromise => "cACompromise",
        CrlReason::AffiliationChanged => "affiliationChanged",
        CrlReason::Superseded => "superseded",
        CrlReason::CessationOfOperation => "cessationOfOperation",
        CrlReason::CertificateHold => "certificateHold",
        CrlReason::RemoveFromCRL => "removeFromCRL",
        CrlReason::PrivilegeWithdrawn => "privilegeWithdrawn",
        CrlReason::AaCompromise => "aACompromise",
    }
}

/// RSA PKCS#1 v1.5 check of `sig` over `msg` with `issuer`'s key, for the
/// signature algorithm `oid`. `None` = unsupported algorithm; `Some(ok)` =
/// verified or not. A thin wrapper over [`verify_sig`] that keeps CRLs to the
/// RSA algorithms they were checked with before.
fn rsa_verify(oid: &str, issuer: &Certificate, msg: &[u8], sig: Option<&[u8]>) -> Option<bool> {
    if !matches!(
        oid,
        "1.2.840.113549.1.1.5"
            | "1.2.840.113549.1.1.11"
            | "1.2.840.113549.1.1.12"
            | "1.2.840.113549.1.1.13"
    ) {
        return None;
    }
    let key = &issuer.tbs_certificate.subject_public_key_info;
    Some(sig.is_some_and(|sig| verify_sig(oid, None, key, msg, sig)))
}

/// `None` = unsupported algorithm; `Some(ok)` = verified or not.
fn verify_crl(crl: &CertificateList, tbs: &[u8], issuer: &Certificate) -> Option<bool> {
    if crl.tbs_cert_list.signature != crl.signature_algorithm {
        return None;
    }
    let oid = crl.signature_algorithm.oid.to_string();
    rsa_verify(&oid, issuer, tbs, crl.signature.as_bytes())
}

/// Whether `issuer`'s key verifies the leaf's signature over the TBS bytes:
/// `None` when the leaf's algorithm is not one we verify. The TBS is
/// re-encoded from the parsed certificate, so a leaf whose original encoding
/// is not canonical DER reads `Some(false)` even against its real issuer;
/// callers keep such issuers as candidates for the CRL signature to decide.
fn signed_by(leaf: &Certificate, issuer: &Certificate) -> Option<bool> {
    if leaf.tbs_certificate.signature != leaf.signature_algorithm {
        return Some(false);
    }
    let der = leaf.to_der().ok()?;
    let oid = leaf.signature_algorithm.oid.to_string();
    rsa_verify(&oid, issuer, raw_tbs(&der), leaf.signature.as_bytes())
}

/// Certificates in an AIA caIssuers body: one DER certificate, or the
/// certificate set of a certs-only PKCS#7 (`.p7c`), at most
/// [`MAX_P7C_CERTS`] of them.
fn ca_issuer_certs(body: &[u8]) -> Vec<Certificate> {
    use cms::cert::CertificateChoices;
    use cms::content_info::ContentInfo;
    use cms::signed_data::SignedData;
    if let Ok(c) = Certificate::from_der(body) {
        return vec![c];
    }
    let Ok(ci) = ContentInfo::from_der(body) else {
        return Vec::new();
    };
    if ci.content_type != const_oid::db::rfc5911::ID_SIGNED_DATA {
        return Vec::new();
    }
    let Ok(sd) = ci.content.decode_as::<SignedData>() else {
        return Vec::new();
    };
    sd.certificates
        .iter()
        .flat_map(|set| set.0.iter())
        .filter_map(|c| match c {
            CertificateChoices::Certificate(c) => Some(c.clone()),
            _ => None,
        })
        .take(MAX_P7C_CERTS)
        .collect()
}

/// At most this many certificates are taken from one `.p7c` body.
const MAX_P7C_CERTS: usize = 4;

/// Whether an AIA caIssuers body holds a certificate (DER or `.p7c`): the
/// bodies the fetcher may cache.
pub fn is_ca_issuer_body(body: &[u8]) -> bool {
    !ca_issuer_certs(body).is_empty()
}

/// At most this many distinct caIssuers URLs are tried per certificate.
pub const MAX_AIA_URLS: usize = 2;

/// Distinct http(s) caIssuers URIs from the leaf's AuthorityInfoAccess, in
/// first occurrence order, at most [`MAX_AIA_URLS`].
pub fn ca_issuer_urls(leaf: &Certificate) -> Vec<String> {
    use const_oid::db::rfc5280::ID_AD_CA_ISSUERS;
    use x509_cert::ext::pkix::AuthorityInfoAccessSyntax;
    let Ok(Some((_, aia))) = leaf.tbs_certificate.get::<AuthorityInfoAccessSyntax>() else {
        return Vec::new();
    };
    let mut urls = Vec::new();
    for ad in &aia.0 {
        if ad.access_method != ID_AD_CA_ISSUERS {
            continue;
        }
        if let GeneralName::UniformResourceIdentifier(u) = &ad.access_location {
            let u = u.to_string();
            let lower = u.to_ascii_lowercase();
            if (lower.starts_with("http://") || lower.starts_with("https://")) && !urls.contains(&u)
            {
                urls.push(u);
                if urls.len() == MAX_AIA_URLS {
                    break;
                }
            }
        }
    }
    urls
}

/// Issuer candidates for `leaf`, best first. A bundled certificate that
/// verifies the leaf, or any bundled one when the leaf's algorithm is not one
/// we verify, is used alone. Otherwise the AIA caIssuers certificates are
/// fetched (a bundle can omit the intermediate or carry a same-name twin;
/// Windows rebuilds the chain via AIA either way): the first that verifies the
/// leaf is used alone, else every same-name certificate seen stays a
/// candidate, and the CRL signature decides which key is real.
fn issuer_candidates(
    leaf: &Certificate,
    bundled: Option<&Certificate>,
    src: &dyn CrlSource,
) -> Vec<Certificate> {
    let names = |c: &Certificate| c.tbs_certificate.subject == leaf.tbs_certificate.issuer;
    let mut unverified: Vec<Certificate> = Vec::new();
    if let Some(b) = bundled.filter(|b| names(b)) {
        if signed_by(leaf, b) != Some(false) {
            return vec![b.clone()];
        }
        unverified.push(b.clone());
    }
    for url in ca_issuer_urls(leaf) {
        let Some(body) = src.ca_issuer(&url) else {
            continue;
        };
        for cert in ca_issuer_certs(&body).into_iter().filter(names) {
            if signed_by(leaf, &cert) == Some(true) {
                return vec![cert];
            }
            if !unverified.contains(&cert) {
                unverified.push(cert);
            }
        }
    }
    unverified
}

/// True when the CRL is a delta, is scoped to a subset of certificates, or
/// carries a critical extension this evaluator does not understand. Reading such
/// a CRL as a full list could report a revoked certificate as Good.
fn crl_unsupported(crl: &CertificateList) -> bool {
    for x in crl.tbs_cert_list.crl_extensions.iter().flatten() {
        if x.extn_id == ID_CE_DELTA_CRL_INDICATOR {
            return true;
        }
        if x.extn_id == ID_CE_ISSUING_DISTRIBUTION_POINT {
            match IssuingDistributionPoint::from_der(x.extn_value.as_bytes()) {
                Ok(i)
                    if !(i.only_some_reasons.is_some()
                        || i.indirect_crl
                        || i.only_contains_ca_certs
                        || i.only_contains_attribute_certs) => {}
                _ => return true,
            }
        } else if x.critical
            && x.extn_id != ID_CE_CRL_NUMBER
            && x.extn_id != ID_CE_AUTHORITY_KEY_IDENTIFIER
        {
            return true;
        }
    }
    false
}

pub fn evaluate(
    leaf: &Certificate,
    issuer: Option<&Certificate>,
    crl_der: &[u8],
    now_unix: i64,
) -> Revocation {
    let Ok(crl) = CertificateList::from_der(crl_der) else {
        return not_checked("unreadable CRL");
    };
    let Some(issuer) = issuer else {
        return not_checked("issuer certificate not in signature");
    };
    if crl.tbs_cert_list.issuer != leaf.tbs_certificate.issuer {
        return not_checked("CRL is for another issuer");
    }
    match verify_crl(&crl, raw_tbs(crl_der), issuer) {
        None => return not_checked("unsupported CRL signature"),
        Some(false) => return not_checked("CRL signature invalid"),
        Some(true) => {}
    }
    if crl_unsupported(&crl) {
        return not_checked("unsupported CRL");
    }
    if crl.tbs_cert_list.this_update.to_unix_duration().as_secs() as i64
        > now_unix + FUTURE_SLACK_SECS
    {
        return not_checked("CRL not yet valid");
    }
    match crl.tbs_cert_list.next_update {
        Some(next) if now_unix <= next.to_unix_duration().as_secs() as i64 + STALE_GRACE_SECS => {}
        _ => return not_checked("stale CRL"),
    }
    let serial = &leaf.tbs_certificate.serial_number;
    for e in crl.tbs_cert_list.revoked_certificates.iter().flatten() {
        if &e.serial_number == serial {
            if e.crl_entry_extensions.iter().flatten().any(|x| {
                x.critical && x.extn_id != ID_CE_CRL_REASONS && x.extn_id != ID_CE_INVALIDITY_DATE
            }) {
                return not_checked("unsupported CRL");
            }
            let reason = e
                .crl_entry_extensions
                .iter()
                .flatten()
                .find(|x| x.extn_id == <CrlReason as const_oid::AssociatedOid>::OID)
                .and_then(|x| CrlReason::from_der(x.extn_value.as_bytes()).ok())
                .map(|r| reason_name(r).to_string());
            return Revocation::Revoked {
                at_unix: e.revocation_date.to_unix_duration().as_secs() as i64,
                reason,
            };
        }
    }
    Revocation::Good
}

/// Whether the CRL's issuingDistributionPoint allows it to be used from `url`.
/// No IDP, or one without a distributionPoint, covers everything. A fullName
/// must list `url` exactly; a relative name cannot be matched to a URL.
fn idp_allows_url(crl_der: &[u8], url: &str) -> bool {
    let Ok(crl) = CertificateList::from_der(crl_der) else {
        return false;
    };
    let Some(x) = crl
        .tbs_cert_list
        .crl_extensions
        .iter()
        .flatten()
        .find(|x| x.extn_id == ID_CE_ISSUING_DISTRIBUTION_POINT)
    else {
        return true;
    };
    let Ok(idp) = IssuingDistributionPoint::from_der(x.extn_value.as_bytes()) else {
        return false;
    };
    match idp.distribution_point {
        None => true,
        Some(DistributionPointName::FullName(names)) => names.iter().any(
            |n| matches!(n, GeneralName::UniformResourceIdentifier(u) if u.to_string() == url),
        ),
        Some(_) => false,
    }
}

/// For each issuer candidate ([`issuer_candidates`]: the bundled certificate,
/// or ones fetched from AIA), try each of the leaf's CRL URLs in order; keep
/// the first answer that is not
/// `NotChecked`, else the last reason. A CRL that names a distribution point
/// (RFC 5280 6.3.3(b)(2)(i)) is used only from a URL it names: otherwise a
/// validly signed partition CRL served at the leaf's URL would read as Good.
pub fn check(
    leaf: &Certificate,
    issuer: Option<&Certificate>,
    src: &dyn CrlSource,
    now_unix: i64,
) -> Revocation {
    let urls = crl_urls(leaf);
    if urls.is_empty() {
        return not_checked("no CRL distribution point");
    }
    let mut last = not_checked("issuer certificate not available");
    for issuer in issuer_candidates(leaf, issuer, src) {
        last = check_urls(leaf, &issuer, &urls, src, now_unix);
        if !matches!(last, Revocation::NotChecked { .. }) {
            break;
        }
    }
    last
}

/// [`check`] for one issuer candidate over the leaf's CRL `urls`.
fn check_urls(
    leaf: &Certificate,
    issuer: &Certificate,
    urls: &[String],
    src: &dyn CrlSource,
    now_unix: i64,
) -> Revocation {
    let mut last = not_checked("CRL not available");
    for url in urls {
        let Some(bytes) = src.crl(url) else { continue };
        let r = evaluate(leaf, Some(issuer), &bytes, now_unix);
        if matches!(r, Revocation::NotChecked { .. }) {
            last = r;
            continue;
        }
        if !idp_allows_url(&bytes, url) {
            last = not_checked("CRL is for another distribution point");
            continue;
        }
        return r;
    }
    last
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::Decode;
    use x509_cert::Certificate;

    const NOW: i64 = 1795305600;
    const CA: &[u8] = include_bytes!("../fixtures/crl/ca.der");
    const LEAF_REVOKED: &[u8] = include_bytes!("../fixtures/crl/leaf-revoked.der");
    const LEAF_GOOD: &[u8] = include_bytes!("../fixtures/crl/leaf-good.der");
    const CRL: &[u8] = include_bytes!("../fixtures/crl/ca.crl");
    const CRL_BADSIG: &[u8] = include_bytes!("../fixtures/crl/ca-badsig.crl");
    const CRL_OTHER: &[u8] = include_bytes!("../fixtures/crl/other.crl");

    fn c(d: &[u8]) -> Certificate {
        Certificate::from_der(d).unwrap()
    }
    fn nc(why: &str) -> Revocation {
        Revocation::NotChecked { why: why.into() }
    }

    #[test]
    fn revoked_serial_with_leading_zero_matches() {
        assert_eq!(
            evaluate(&c(LEAF_REVOKED), Some(&c(CA)), CRL, NOW),
            Revocation::Revoked {
                at_unix: 1788912000,
                reason: Some("keyCompromise".into())
            }
        );
    }
    #[test]
    fn good_serial_is_good() {
        assert_eq!(
            evaluate(&c(LEAF_GOOD), Some(&c(CA)), CRL, NOW),
            Revocation::Good
        );
    }
    #[test]
    fn bad_signature_is_not_checked() {
        assert_eq!(
            evaluate(&c(LEAF_REVOKED), Some(&c(CA)), CRL_BADSIG, NOW),
            nc("CRL signature invalid")
        );
    }
    #[test]
    fn crl_from_other_issuer_is_not_checked() {
        assert_eq!(
            evaluate(&c(LEAF_REVOKED), Some(&c(CA)), CRL_OTHER, NOW),
            nc("CRL is for another issuer")
        );
    }
    #[test]
    fn missing_issuer_is_not_checked() {
        assert_eq!(
            evaluate(&c(LEAF_REVOKED), None, CRL, NOW),
            nc("issuer certificate not in signature")
        );
    }
    #[test]
    fn stale_crl_is_not_checked() {
        let edge = 1795910400 + 7 * 86400; // nextUpdate + 7 days = 2026-12-06 (brief said 1796601600 = +8d)
        assert_eq!(
            evaluate(&c(LEAF_REVOKED), Some(&c(CA)), CRL, edge + 1),
            nc("stale CRL")
        );
        assert!(matches!(
            evaluate(&c(LEAF_REVOKED), Some(&c(CA)), CRL, edge),
            Revocation::Revoked { .. }
        ));
    }
    #[test]
    fn garbage_crl_is_not_checked() {
        assert_eq!(
            evaluate(&c(LEAF_REVOKED), Some(&c(CA)), b"xx", NOW),
            nc("unreadable CRL")
        );
    }
    #[test]
    fn cdp_urls_in_order() {
        assert_eq!(
            crl_urls(&c(LEAF_REVOKED)),
            vec![
                "http://crl.example-ca.test/ca.crl",
                "http://crl.sectigo.com/test.crl"
            ]
        );
    }
    #[test]
    fn next_update_is_read() {
        assert_eq!(next_update_unix(CRL), Some(1795910400));
    }

    fn crl_fx(name: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/fixtures/crl/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }
    fn eval_fx(name: &str) -> Revocation {
        evaluate(&c(LEAF_REVOKED), Some(&c(CA)), &crl_fx(name), NOW)
    }

    #[test]
    fn scoped_delta_and_unknown_critical_crls_are_unsupported() {
        for n in [
            "ca-delta.crl",
            "ca-idp-reasons.crl",
            "ca-idp-indirect.crl",
            "ca-idp-cacerts.crl",
            "ca-idp-attrcerts.crl",
            "ca-crit-unknown.crl",
            "ca-entry-crit.crl",
        ] {
            assert_eq!(eval_fx(n), nc("unsupported CRL"), "{n}");
        }
    }
    #[test]
    fn unscoped_issuing_distribution_point_is_accepted() {
        assert!(matches!(
            eval_fx("ca-idp-unscoped.crl"),
            Revocation::Revoked { .. }
        ));
    }
    #[test]
    fn entry_critical_extension_only_matters_for_the_matching_entry() {
        assert_eq!(
            evaluate(
                &c(LEAF_GOOD),
                Some(&c(CA)),
                &crl_fx("ca-entry-crit.crl"),
                NOW
            ),
            Revocation::Good
        );
    }
    #[test]
    fn signature_is_verified_over_the_original_tbs_bytes() {
        let raw = crl_fx("ca-explicit-false.crl");
        // Re-encoding drops the explicit DEFAULT, so the bytes differ...
        let parsed = CertificateList::from_der(&raw).unwrap();
        assert_ne!(
            parsed.tbs_cert_list.to_der().unwrap().len(),
            raw_tbs(&raw).len()
        );
        // ...and verification must still succeed.
        assert!(matches!(
            eval_fx("ca-explicit-false.crl"),
            Revocation::Revoked { .. }
        ));
    }
    #[test]
    fn raw_tbs_slice_is_the_tbs_tlv() {
        let t = raw_tbs(CRL);
        assert_eq!(
            t,
            CertificateList::from_der(CRL)
                .unwrap()
                .tbs_cert_list
                .to_der()
                .unwrap()
        );
    }
    #[test]
    fn mismatched_inner_and_outer_signature_algorithm_is_unsupported() {
        assert_eq!(eval_fx("ca-tbs-alg.crl"), nc("unsupported CRL signature"));
    }
    #[test]
    fn crl_without_next_update_is_stale() {
        assert_eq!(eval_fx("ca-no-next.crl"), nc("stale CRL"));
    }
    #[test]
    fn crl_from_the_future_is_not_yet_valid() {
        let this_update = 1793491200; // 2026-11-01
        assert_eq!(
            evaluate(&c(LEAF_REVOKED), Some(&c(CA)), CRL, this_update - 86400 - 1),
            nc("CRL not yet valid")
        );
        assert!(matches!(
            evaluate(&c(LEAF_REVOKED), Some(&c(CA)), CRL, this_update - 86400),
            Revocation::Revoked { .. }
        ));
    }
    #[test]
    fn cdp_with_reasons_or_crl_issuer_is_skipped() {
        use der::asn1::Ia5String;
        use x509_cert::ext::pkix::crl::dp::{DistributionPoint, Reasons};
        use x509_cert::ext::pkix::name::GeneralNames;
        let uri = |s: &str| -> GeneralNames {
            vec![GeneralName::UniformResourceIdentifier(
                Ia5String::new(s).unwrap(),
            )]
        };
        let dp = |s: &str, reasons, issuer| DistributionPoint {
            distribution_point: Some(DistributionPointName::FullName(uri(s))),
            reasons,
            crl_issuer: issuer,
        };
        let mut leaf = c(LEAF_REVOKED);
        let cdp = CrlDistributionPoints(vec![
            dp(
                "http://a.test/1.crl",
                Some(Reasons::KeyCompromise.into()),
                None,
            ),
            dp(
                "http://a.test/2.crl",
                None,
                Some(uri("http://issuer.test/")),
            ),
            dp("http://a.test/3.crl", None, None),
        ]);
        let ext = leaf.tbs_certificate.extensions.as_mut().unwrap();
        let e = ext
            .iter_mut()
            .find(|e| e.extn_id == <CrlDistributionPoints as const_oid::AssociatedOid>::OID)
            .unwrap();
        e.extn_value = der::asn1::OctetString::new(cdp.to_der().unwrap()).unwrap();
        assert_eq!(crl_urls(&leaf), vec!["http://a.test/3.crl"]);
    }

    fn leaf_with_cdp(urls: &[&str]) -> Certificate {
        use der::asn1::Ia5String;
        use x509_cert::ext::pkix::crl::dp::DistributionPoint;
        let cdp = CrlDistributionPoints(
            urls.iter()
                .map(|u| DistributionPoint {
                    distribution_point: Some(DistributionPointName::FullName(vec![
                        GeneralName::UniformResourceIdentifier(Ia5String::new(u).unwrap()),
                    ])),
                    reasons: None,
                    crl_issuer: None,
                })
                .collect(),
        );
        let mut leaf = c(LEAF_REVOKED);
        let ext = leaf.tbs_certificate.extensions.as_mut().unwrap();
        let e = ext
            .iter_mut()
            .find(|e| e.extn_id == <CrlDistributionPoints as const_oid::AssociatedOid>::OID)
            .unwrap();
        e.extn_value = der::asn1::OctetString::new(cdp.to_der().unwrap()).unwrap();
        leaf
    }

    #[test]
    fn repeated_cdp_urls_are_listed_once() {
        let leaf = leaf_with_cdp(&["http://a.test/1.crl"; 2000]);
        assert_eq!(crl_urls(&leaf), vec!["http://a.test/1.crl"]);
        let leaf = leaf_with_cdp(&["http://b.test/x", "http://a.test/y", "http://b.test/x"]);
        assert_eq!(crl_urls(&leaf), vec!["http://b.test/x", "http://a.test/y"]);
    }

    #[test]
    fn cdp_urls_are_capped() {
        let leaf = leaf_with_cdp(&[
            "http://a.test/1",
            "http://a.test/2",
            "http://a.test/1",
            "http://a.test/3",
            "http://a.test/4",
            "http://a.test/5",
            "http://a.test/6",
        ]);
        assert_eq!(
            crl_urls(&leaf),
            vec![
                "http://a.test/1",
                "http://a.test/2",
                "http://a.test/3",
                "http://a.test/4"
            ]
        );
    }

    #[test]
    fn check_asks_the_source_at_most_max_crl_urls_times() {
        struct Counting(std::cell::Cell<usize>);
        impl CrlSource for Counting {
            fn crl(&self, _url: &str) -> Option<Vec<u8>> {
                self.0.set(self.0.get() + 1);
                Some(CRL_BADSIG.to_vec())
            }
        }
        let urls: Vec<String> = (0..50)
            .map(|i| format!("http://a.test/{}", i % 10))
            .collect();
        let refs: Vec<&str> = urls.iter().map(String::as_str).collect();
        let mut leaf_urls = vec!["http://a.test/0"; 2000];
        leaf_urls.extend(refs);
        let leaf = leaf_with_cdp(&leaf_urls);
        let src = Counting(std::cell::Cell::new(0));
        // `check_urls`: the mutated leaf no longer verifies under CA.
        assert_eq!(
            check_urls(&leaf, &c(CA), &crl_urls(&leaf), &src, NOW),
            nc("CRL signature invalid")
        );
        assert_eq!(src.0.get(), 4);
    }

    const TWIN: &[u8] = include_bytes!("../fixtures/crl/ca-twin.der");
    const OTHER_CA: &[u8] = include_bytes!("../fixtures/crl/other-ca.der");
    const AIA: &str = "http://crt.example-ca.test/ca.cer";
    const CDP: &str = "http://crl.example-ca.test/ca.crl";

    /// Serves `ca.crl` at the leaf's first CDP and `ca_issuer` at any AIA URL,
    /// and records the AIA URLs asked for.
    struct Aia {
        ca_issuer: Option<&'static [u8]>,
        asked: std::cell::RefCell<Vec<String>>,
    }
    impl Aia {
        fn new(ca_issuer: Option<&'static [u8]>) -> Self {
            Aia {
                ca_issuer,
                asked: Default::default(),
            }
        }
    }
    impl CrlSource for Aia {
        fn crl(&self, url: &str) -> Option<Vec<u8>> {
            (url == CDP).then(|| CRL.to_vec())
        }
        fn ca_issuer(&self, url: &str) -> Option<Vec<u8>> {
            self.asked.borrow_mut().push(url.into());
            self.ca_issuer.map(<[u8]>::to_vec)
        }
    }
    fn revoked() -> Revocation {
        Revocation::Revoked {
            at_unix: 1788912000,
            reason: Some("keyCompromise".into()),
        }
    }

    #[test]
    fn signed_by_checks_the_leaf_signature_with_the_issuer_key() {
        let leaf = c(LEAF_REVOKED);
        assert_eq!(signed_by(&leaf, &c(CA)), Some(true));
        assert_eq!(signed_by(&leaf, &c(TWIN)), Some(false));
        assert_eq!(signed_by(&leaf, &c(OTHER_CA)), Some(false));
    }

    #[test]
    fn ca_issuer_urls_skip_ocsp_and_repeats() {
        assert_eq!(ca_issuer_urls(&c(LEAF_REVOKED)), vec![AIA]);
    }

    #[test]
    fn bundle_issuer_that_signed_the_leaf_needs_no_aia() {
        let src = Aia::new(None);
        assert_eq!(check(&c(LEAF_REVOKED), Some(&c(CA)), &src, NOW), revoked());
        assert!(src.asked.borrow().is_empty());
    }

    #[test]
    fn missing_issuer_is_fetched_from_aia_once() {
        let src = Aia::new(Some(CA));
        assert_eq!(check(&c(LEAF_REVOKED), None, &src, NOW), revoked());
        assert_eq!(*src.asked.borrow(), vec![AIA.to_string()]);
    }

    #[test]
    fn twin_in_bundle_is_replaced_by_the_aia_issuer() {
        let src = Aia::new(Some(CA));
        assert_eq!(
            check(&c(LEAF_REVOKED), Some(&c(TWIN)), &src, NOW),
            revoked()
        );
    }

    #[test]
    fn aia_issuer_that_did_not_sign_the_leaf_is_refused() {
        // A same-name twin is still tried, and its key fails on the CRL.
        assert_eq!(
            check(&c(LEAF_REVOKED), None, &Aia::new(Some(TWIN)), NOW),
            nc("CRL signature invalid")
        );
        for bad in [OTHER_CA, b"not a certificate".as_slice()] {
            assert_eq!(
                check(&c(LEAF_REVOKED), None, &Aia::new(Some(bad)), NOW),
                nc("issuer certificate not available")
            );
        }
        assert_eq!(
            check(&c(LEAF_REVOKED), Some(&c(TWIN)), &Aia::new(None), NOW),
            nc("CRL signature invalid")
        );
    }

    const LEAF_EXPLICIT: &[u8] = include_bytes!("../fixtures/crl/leaf-explicit-false.der");
    const CA_P7C: &[u8] = include_bytes!("../fixtures/crl/ca.p7c");

    /// Re-encoding drops the explicit DEFAULT, so the leaf signature cannot be
    /// verified from the parsed certificate; the CRL signature still decides.
    #[test]
    fn leaf_with_an_explicit_default_is_still_checked() {
        let leaf = c(LEAF_EXPLICIT);
        assert_eq!(signed_by(&leaf, &c(CA)), Some(false), "fixture premise");
        assert_eq!(check(&leaf, Some(&c(CA)), &Aia::new(None), NOW), revoked());
        assert_eq!(check(&leaf, None, &Aia::new(Some(CA)), NOW), revoked());
        assert_eq!(
            check(&leaf, Some(&c(TWIN)), &Aia::new(Some(CA)), NOW),
            revoked()
        );
    }

    #[test]
    fn aia_may_serve_a_certs_only_pkcs7() {
        assert!(is_ca_issuer_body(CA_P7C));
        assert!(is_ca_issuer_body(CA));
        assert!(!is_ca_issuer_body(CRL));
        let src = Aia::new(Some(CA_P7C));
        assert_eq!(check(&c(LEAF_REVOKED), None, &src, NOW), revoked());
    }

    #[test]
    fn unsupported_leaf_signature_trusts_the_bundle_without_aia() {
        let mut leaf = c(LEAF_REVOKED);
        let pss = const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
        leaf.signature_algorithm.oid = pss;
        leaf.tbs_certificate.signature.oid = pss;
        let src = Aia::new(Some(CA));
        assert_eq!(check(&leaf, Some(&c(CA)), &src, NOW), revoked());
        assert!(src.asked.borrow().is_empty());
    }

    #[test]
    fn no_cdp_means_no_aia_fetch() {
        let src = Aia::new(Some(CA));
        let leaf = leaf_with_cdp(&[]);
        assert_eq!(
            check(&leaf, None, &src, NOW),
            nc("no CRL distribution point")
        );
        assert!(src.asked.borrow().is_empty());
    }

    #[test]
    fn aia_urls_are_deduplicated_and_capped() {
        let mut leaf = c(LEAF_REVOKED);
        let uri =
            |s: &str| GeneralName::UniformResourceIdentifier(der::asn1::Ia5String::new(s).unwrap());
        let ad = |m, s: &str| x509_cert::ext::pkix::AccessDescription {
            access_method: m,
            access_location: uri(s),
        };
        use const_oid::db::rfc5280::{ID_AD_CA_ISSUERS, ID_AD_OCSP};
        let aia = x509_cert::ext::pkix::AuthorityInfoAccessSyntax(vec![
            ad(ID_AD_OCSP, "http://o.test/"),
            ad(ID_AD_CA_ISSUERS, "ldap://l.test/"),
            ad(ID_AD_CA_ISSUERS, "http://a.test/1"),
            ad(ID_AD_CA_ISSUERS, "http://a.test/1"),
            ad(ID_AD_CA_ISSUERS, "HTTPS://a.test/2"),
            ad(ID_AD_CA_ISSUERS, "http://a.test/3"),
        ]);
        let e = leaf
            .tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .iter_mut()
            .find(|e| {
                e.extn_id
                    == <x509_cert::ext::pkix::AuthorityInfoAccessSyntax as const_oid::AssociatedOid>::OID
            })
            .unwrap();
        e.extn_value = der::asn1::OctetString::new(aia.to_der().unwrap()).unwrap();
        assert_eq!(
            ca_issuer_urls(&leaf),
            vec!["http://a.test/1", "HTTPS://a.test/2"]
        );
    }
}
