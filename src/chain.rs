//! Whether the signer certificate chains to a root Windows trusts for code
//! signing (Microsoft Trusted Root Program, codeSigning EKU; see
//! `roots/codesign/update.py`).
//!
//! Every link is a signature over the certificate's raw TBS. Validity periods
//! are not checked: the `expiry` check owns the leaf's dates, and it is the
//! signatures that keep a forger out.
use crate::revocation::{ca_issuer_urls, CrlSource};
use crate::tsa::{check_sig, raw_tbs, RawCert};
use der::{Decode, Encode};
use x509_cert::Certificate;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Chain {
    /// A path reaches a pinned root.
    Trusted,
    /// A certificate on the way names a pinned root as its issuer, and that
    /// root's key does not verify it: the certificate was not issued by who
    /// it says.
    Forged,
    /// Every link checks, but the path ends where Windows does not trust code
    /// signing. The string says where.
    Untrusted(String),
    /// Could not decide: an issuer is missing, an algorithm is not one we
    /// verify, or a cap was hit. The string says which.
    Unknown(String),
}

/// A pinned root, with the dates the Trusted Root Program attached to it
/// (unix seconds).
pub struct Root {
    pub cert: Certificate,
    /// A leaf issued on or after this does not chain to it.
    pub cutoff: Option<i64>,
    /// A signature made on or after this does not chain to it.
    pub disallowed_after: Option<i64>,
}

/// Microsoft's disallowed list: a certificate is disallowed when the MD5 of
/// its subjectPublicKey bits is in `keys` or the SHA-384 of its raw TBS is in
/// `tbs` (the two kinds of entry in disallowedcert.stl; see
/// `roots/codesign/update.py`).
#[derive(Clone, Copy)]
pub struct Disallowed<'a> {
    pub keys: &'a [[u8; 16]],
    pub tbs: &'a [[u8; 48]],
}

impl Disallowed<'_> {
    pub const NONE: Disallowed<'static> = Disallowed {
        keys: &[],
        tbs: &[],
    };
    pub const MICROSOFT: Disallowed<'static> = Disallowed {
        keys: crate::codesign_roots::DISALLOWED_KEYS,
        tbs: crate::codesign_roots::DISALLOWED_TBS,
    };

    fn has(&self, raw_tbs: &[u8], cert: &Certificate) -> bool {
        use sha2::Digest as _;
        let key = cert
            .tbs_certificate
            .subject_public_key_info
            .subject_public_key
            .raw_bytes();
        let key: [u8; 16] = md5::Md5::digest(key).into();
        let tbs: [u8; 48] = sha2::Sha384::digest(raw_tbs).into();
        self.keys.contains(&key) || self.tbs.contains(&tbs)
    }
}

/// What a chain may end at.
pub struct Anchors<'a> {
    pub roots: &'a [Root],
    pub disallowed: Disallowed<'a>,
}

/// When the signature was made (unix seconds): `at` is the verified
/// timestamp, else now; `unverified` is a timestamp that is present but could
/// not be verified.
#[derive(Clone, Copy, Debug)]
pub struct When {
    pub at: i64,
    pub unverified: Option<i64>,
}

impl When {
    pub fn verified(at: i64) -> Self {
        When {
            at,
            unverified: None,
        }
    }
}

/// Links from the leaf to the root, the root's own included.
const MAX_LINKS: usize = 4;
/// Signature checks per walk; a bag of same-named certificates must not cost
/// (bag size)^links RSA operations.
const MAX_SIGNATURE_CHECKS: u32 = 16;
/// AIA caIssuers lookups per walk.
const MAX_AIA_LOOKUPS: usize = 2;
/// Certificates taken from one AIA body (a `.p7c` can carry several).
const MAX_AIA_CERTS: usize = 4;
const OID_EKU: &str = "2.5.29.37";
const OID_BASIC_CONSTRAINTS: &str = "2.5.29.19";

/// The pinned roots, parsed once.
pub fn pinned_roots() -> &'static [Root] {
    static ROOTS: std::sync::OnceLock<Vec<Root>> = std::sync::OnceLock::new();
    ROOTS.get_or_init(|| {
        crate::codesign_roots::ROOTS
            .iter()
            .filter_map(|(der, cutoff, disallowed_after)| {
                Some(Root {
                    cert: Certificate::from_der(der).ok()?,
                    cutoff: *cutoff,
                    disallowed_after: *disallowed_after,
                })
            })
            .collect()
    })
}

/// [`walk`] over a signature's certificate bag (raw DER, wire order) against
/// the pinned roots and Microsoft's disallowed list. The leaf's raw bytes are
/// taken from the bag.
pub fn check(leaf: &Certificate, bag_der: &[Vec<u8>], when: When, src: &dyn CrlSource) -> Chain {
    let bag: Vec<RawCert> = bag_der.iter().filter_map(|d| RawCert::parse(d)).collect();
    let Some(raw_leaf) = bag.iter().find(|c| c.cert() == leaf) else {
        return Chain::Unknown("the signer certificate is not in the signature".into());
    };
    let anchors = Anchors {
        roots: pinned_roots(),
        disallowed: Disallowed::MICROSOFT,
    };
    walk(raw_leaf, &bag, &anchors, when, src)
}

/// Whether `leaf` chains to one of the anchors' roots through CA
/// certificates from `bag` or, where none of those verifies, from the AIA
/// caIssuers that `src` supplies. A disallowed leaf is Untrusted outright; a
/// disallowed CA certificate or root ends its path as one that no longer
/// counts.
///
/// Precedence when no path is found: Forged (a pinned key refutes a
/// certificate that claims it; no cap or missing piece can undo that), then
/// Unknown, then Untrusted (a real path to a disabled root or a private one).
/// The leaf's EKU is judged only once a path is found, so a forger cannot
/// trade the Forged verdict for an EKU one.
pub fn walk(
    leaf: &RawCert,
    bag: &[RawCert],
    anchors: &Anchors,
    when: When,
    src: &dyn CrlSource,
) -> Chain {
    if anchors.disallowed.has(raw_tbs(leaf.der()), leaf.cert()) {
        return Chain::Untrusted("the signer certificate is on Microsoft's disallowed list".into());
    }
    let mut w = Walk {
        roots: anchors.roots,
        disallowed: anchors.disallowed,
        src,
        bag: bag
            .iter()
            .map(|c| (c.der().to_vec(), c.cert().clone()))
            .collect(),
        leaf_not_before: leaf
            .cert()
            .tbs_certificate
            .validity
            .not_before
            .to_unix_duration()
            .as_secs() as i64,
        when,
        checks_left: MAX_SIGNATURE_CHECKS,
        aia_left: MAX_AIA_LOOKUPS,
        path: vec![leaf.der().to_vec()],
        unknown: None,
        forged: false,
        distrusted: None,
        private_root: None,
        missing: None,
    };
    if w.reaches_root(leaf.der().to_vec(), leaf.cert().clone()) {
        return if for_code_signing(leaf.cert()) {
            Chain::Trusted
        } else {
            Chain::Untrusted("the certificate is not for code signing (EKU)".into())
        };
    }
    if w.forged {
        return Chain::Forged;
    }
    if let Some(why) = w.unknown {
        return Chain::Unknown(why);
    }
    if let Some(why) = w.distrusted {
        return Chain::Untrusted(why);
    }
    if let Some(name) = w.private_root {
        return Chain::Untrusted(format!(
            "it chains to {name}, a root Windows does not trust for code signing"
        ));
    }
    Chain::Unknown(match w.missing {
        Some(name) => format!("the issuer certificate {name} is not in the signature"),
        None => "no path to a root".into(),
    })
}

struct Walk<'r> {
    roots: &'r [Root],
    disallowed: Disallowed<'r>,
    src: &'r dyn CrlSource,
    /// Candidate intermediates: the signature's bag, then whatever AIA added.
    bag: Vec<(Vec<u8>, Certificate)>,
    leaf_not_before: i64,
    when: When,
    checks_left: u32,
    aia_left: usize,
    /// DER of the certificates from the leaf to the current one.
    path: Vec<Vec<u8>>,
    unknown: Option<String>,
    forged: bool,
    /// A real path ended at a pinned root that no longer counts for it.
    distrusted: Option<String>,
    private_root: Option<String>,
    missing: Option<String>,
}

/// What [`Walk::try_bag`] found.
struct BagTry {
    reached: bool,
    /// Some same-named CA certificate verified the one below it.
    verified: bool,
    /// Some same-named CA certificate was there at all.
    named: bool,
}

impl Walk<'_> {
    fn reaches_root(&mut self, der: Vec<u8>, cert: Certificate) -> bool {
        if self.path.len() > MAX_LINKS {
            self.unknown
                .get_or_insert("the chain is longer than four links".into());
            return false;
        }
        let issuer = cert.tbs_certificate.issuer.clone();
        let self_issued = cert.tbs_certificate.subject == issuer;
        let mut named = false;
        // Several pinned roots can share a name (a CA re-keyed under it). Any
        // that verifies settles it; refutations count only when none did.
        let (mut verified, mut refuted_claimed, mut refuted_other) = (false, false, false);
        for i in 0..self.roots.len() {
            if self.roots[i].cert.tbs_certificate.subject != issuer {
                continue;
            }
            named = true;
            let root = &self.roots[i];
            let (key, cutoff, disallowed) = (root.cert.clone(), root.cutoff, root.disallowed_after);
            match self.signed_by(&der, &cert, &key) {
                Some(true) => {
                    verified = true;
                    let name = key.tbs_certificate.subject.to_string();
                    let root_tbs = key.tbs_certificate.to_der().unwrap_or_default();
                    if self.disallowed.has(&root_tbs, &key) {
                        self.distrusted.get_or_insert(format!(
                            "its root {name} is on Microsoft's disallowed list"
                        ));
                    } else if let Some(d) = disallowed.filter(|d| self.when.at >= *d) {
                        let date = crate::checks::ymd(d);
                        if self.when.unverified.is_some_and(|t| t < d) {
                            self.unknown.get_or_insert(format!(
                                "its root {name} was disabled for code signing on {date}; \
                                 the timestamp dates the signature earlier but could not be verified"
                            ));
                        } else {
                            self.distrusted.get_or_insert(format!(
                                "its root {name} was disabled for code signing on {date}"
                            ));
                        }
                    } else if let Some(c) = cutoff.filter(|c| self.leaf_not_before >= *c) {
                        self.distrusted.get_or_insert(format!(
                            "its root {name} does not count for code-signing certificates issued after {}",
                            crate::checks::ymd(c)
                        ));
                    } else {
                        return true;
                    }
                }
                // A self-signed certificate under a pinned name verifies under
                // its own key and claims nothing about ours: an older root of
                // that CA, not a forgery.
                Some(false) if self_issued => refuted_other = true,
                Some(false) if claims_key(&cert, &key) => refuted_claimed = true,
                Some(false) => refuted_other = true,
                None => {}
            }
        }
        if !verified {
            // Refuted by a pinned key. That proves a forgery only when the
            // certificate claims that very key (or names none); a different
            // keyIdentifier is the same CA name on a key we do not pin.
            if refuted_claimed {
                self.forged = true;
            } else if refuted_other {
                self.unknown.get_or_insert(format!(
                    "it chains to {issuer} under a key SignalScreen does not pin"
                ));
            }
        }
        if self_issued {
            // A self-issued certificate that is not a pinned root ends the
            // walk: nothing above it can make it trusted.
            if !named {
                self.private_root.get_or_insert(issuer.to_string());
            }
            return false;
        }
        let mut t = self.try_bag(&der, &cert);
        if t.reached {
            return true;
        }
        // Windows rebuilds a chain from AIA when the signature's own
        // certificates do not get there; so do we, when nothing in the bag
        // even verified this certificate.
        if !t.verified && self.aia_left > 0 {
            let before = self.bag.len();
            self.fetch_aia(&cert);
            if self.bag.len() > before {
                let again = self.try_bag(&der, &cert);
                if again.reached {
                    return true;
                }
                t.named |= again.named;
            }
        }
        if !named && !t.named {
            self.missing.get_or_insert(issuer.to_string());
        }
        false
    }

    /// Tries each CA certificate in the bag named as `cert`'s issuer.
    fn try_bag(&mut self, der: &[u8], cert: &Certificate) -> BagTry {
        let issuer = &cert.tbs_certificate.issuer;
        let mut t = BagTry {
            reached: false,
            verified: false,
            named: false,
        };
        let mut i = 0;
        while i < self.bag.len() {
            let (next_der, next) = self.bag[i].clone();
            i += 1;
            if &next.tbs_certificate.subject != issuer
                || self.path.contains(&next_der)
                || !is_ca(&next)
            {
                continue;
            }
            t.named = true;
            if self.signed_by(der, cert, &next) != Some(true) {
                continue;
            }
            t.verified = true;
            if self.disallowed.has(raw_tbs(&next_der), &next) {
                self.distrusted.get_or_insert(format!(
                    "{} on its chain is on Microsoft's disallowed list",
                    next.tbs_certificate.subject
                ));
                continue;
            }
            self.path.push(next_der.clone());
            if self.reaches_root(next_der, next) {
                t.reached = true;
                return t;
            }
            self.path.pop();
        }
        t
    }

    /// Adds the certificates behind `cert`'s AIA caIssuers URLs to the bag,
    /// as the bytes came: a re-encoding could change the TBS a pinned key is
    /// then checked over.
    fn fetch_aia(&mut self, cert: &Certificate) {
        for url in ca_issuer_urls(cert) {
            if self.aia_left == 0 {
                return;
            }
            self.aia_left -= 1;
            let Some(body) = self.src.ca_issuer(&url) else {
                continue;
            };
            let found: Vec<(Vec<u8>, Certificate)> = match Certificate::from_der(&body) {
                Ok(c) => vec![(body.clone(), c)],
                Err(_) => crate::tsa::signed_data_certs(&body)
                    .iter()
                    .take(MAX_AIA_CERTS)
                    .map(|c| (c.der().to_vec(), c.cert().clone()))
                    .collect(),
            };
            for (der, c) in found {
                if !self.bag.iter().any(|(d, _)| d == &der) {
                    self.bag.push((der, c));
                }
            }
        }
    }

    /// Whether `issuer`'s key verifies `cert` over its raw TBS. `None`, and
    /// the walk becomes Unknown, for what we cannot check: an algorithm we do
    /// not verify, inner and outer algorithm fields that differ, or a spent
    /// check budget.
    fn signed_by(&mut self, der: &[u8], cert: &Certificate, issuer: &Certificate) -> Option<bool> {
        if self.checks_left == 0 {
            self.unknown
                .get_or_insert("too many candidate issuers".into());
            return None;
        }
        self.checks_left -= 1;
        if cert.tbs_certificate.signature != cert.signature_algorithm {
            self.unknown
                .get_or_insert("a certificate's two signature algorithm fields differ".into());
            return None;
        }
        let sig = cert.signature.as_bytes()?;
        let r = check_sig(
            &cert.signature_algorithm.oid.to_string(),
            None,
            &issuer.tbs_certificate.subject_public_key_info,
            raw_tbs(der),
            sig,
        );
        if r.is_none() {
            self.unknown.get_or_insert(format!(
                "its certificate signature algorithm {} is not one SignalScreen checks",
                cert.signature_algorithm.oid
            ));
        }
        r
    }
}

/// Whether `cert` claims to be issued under `root`'s key: its AKI
/// keyIdentifier equals the root's key identifier, or it has none (then the
/// name is its only claim, and it names this root). A root without an SKI is
/// identified the RFC 5280 way, by the SHA-1 of its subjectPublicKey.
fn claims_key(cert: &Certificate, root: &Certificate) -> bool {
    use sha1::Digest;
    use x509_cert::ext::pkix::{AuthorityKeyIdentifier, SubjectKeyIdentifier};
    let Some(aki) = cert
        .tbs_certificate
        .get::<AuthorityKeyIdentifier>()
        .ok()
        .flatten()
        .and_then(|(_, a)| a.key_identifier)
    else {
        return true;
    };
    let spki = &root.tbs_certificate.subject_public_key_info;
    let ski = match root.tbs_certificate.get::<SubjectKeyIdentifier>() {
        Ok(Some((_, s))) => s.0.as_bytes().to_vec(),
        _ => sha1::Sha1::digest(spki.subject_public_key.raw_bytes()).to_vec(),
    };
    aki.as_bytes() == ski.as_slice()
}

fn extension<'c>(cert: &'c Certificate, oid: &str) -> Option<&'c [u8]> {
    cert.tbs_certificate
        .extensions
        .as_ref()?
        .iter()
        .find(|e| e.extn_id.to_string() == oid)
        .map(|e| e.extn_value.as_bytes())
}

/// No EKU (any purpose), anyExtendedKeyUsage, or codeSigning. The OIDs are
/// compared as raw TLVs: Trusted Signing leaves carry a private OID too long
/// for `const_oid`, which would fail the whole extension's parse.
fn for_code_signing(cert: &Certificate) -> bool {
    const CODE_SIGNING: &[u8] = &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03];
    const ANY_EKU: &[u8] = &[0x06, 0x04, 0x55, 0x1d, 0x25, 0x00];
    let Some(v) = extension(cert, OID_EKU) else {
        return true;
    };
    crate::tsa::raw_children(v)
        .unwrap_or_default()
        .iter()
        .any(|o| *o == CODE_SIGNING || *o == ANY_EKU)
}

fn is_ca(cert: &Certificate) -> bool {
    use x509_cert::ext::pkix::BasicConstraints;
    extension(cert, OID_BASIC_CONSTRAINTS)
        .and_then(|v| BasicConstraints::from_der(v).ok())
        .is_some_and(|bc| bc.ca)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::revocation::NoCrl;

    /// 2026-11-23.
    const NOW: i64 = 1_795_392_000;

    fn fx(name: &str) -> Vec<u8> {
        let p = format!("{}/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
    }

    fn chain_of_p7(name: &str) -> Chain {
        let blob = fx(name);
        let si = crate::signature::from_pkcs7_der(&blob).unwrap();
        check(
            si.leaf_cert.as_ref().unwrap(),
            &si.cert_bag,
            When::verified(NOW),
            &NoCrl,
        )
    }

    #[test]
    fn real_signers_chain_to_a_pinned_root() {
        assert!(pinned_roots().len() > 100, "{}", pinned_roots().len());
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
            assert_eq!(chain_of_p7(name), Chain::Trusted, "{name}");
        }
    }

    fn raw(name: &str) -> Vec<u8> {
        fx(&format!("chain/{name}.der"))
    }

    fn cert(name: &str) -> Certificate {
        Certificate::from_der(&raw(name)).unwrap()
    }

    /// `walk` with `leaf` and `bag` named by fixture, against `roots`.
    fn walk_names(leaf: &str, bag: &[&str], roots: &[Root], src: &dyn CrlSource) -> Chain {
        walk_full(leaf, bag, &anchors(roots), When::verified(NOW), src)
    }

    fn anchors(roots: &[Root]) -> Anchors<'_> {
        Anchors {
            roots,
            disallowed: Disallowed::NONE,
        }
    }

    fn walk_full(
        leaf: &str,
        bag: &[&str],
        anchors: &Anchors,
        when: When,
        src: &dyn CrlSource,
    ) -> Chain {
        let leaf_der = raw(leaf);
        let bag_der: Vec<Vec<u8>> = bag.iter().map(|n| raw(n)).collect();
        let bag: Vec<RawCert> = bag_der.iter().map(|d| RawCert::parse(d).unwrap()).collect();
        walk(
            &RawCert::parse(&leaf_der).unwrap(),
            &bag,
            anchors,
            when,
            src,
        )
    }

    fn test_root(cutoff: Option<i64>) -> Vec<Root> {
        vec![Root {
            cert: cert("root"),
            cutoff,
            disallowed_after: None,
        }]
    }

    #[test]
    fn a_private_root_is_untrusted_and_named() {
        let c = walk_names("leaf", &["leaf", "int", "root"], pinned_roots(), &NoCrl);
        let Chain::Untrusted(why) = c else {
            panic!("{c:?}")
        };
        assert!(why.contains("Test Code Signing Root"), "{why}");
    }

    #[test]
    fn a_pinned_root_is_trusted_until_its_cutoff() {
        let bag = ["leaf", "int"];
        assert_eq!(
            walk_names("leaf", &bag, &test_root(None), &NoCrl),
            Chain::Trusted
        );
        let issued = cert("leaf")
            .tbs_certificate
            .validity
            .not_before
            .to_unix_duration()
            .as_secs() as i64;
        assert_eq!(
            walk_names("leaf", &bag, &test_root(Some(issued + 1)), &NoCrl),
            Chain::Trusted
        );
        assert!(matches!(
            walk_names("leaf", &bag, &test_root(Some(issued)), &NoCrl),
            Chain::Untrusted(_)
        ));
    }

    #[test]
    fn a_certificate_naming_a_pinned_root_it_was_not_issued_by_is_forged() {
        assert_eq!(
            walk_names(
                "forged-leaf",
                &["forged-leaf", "forged-int"],
                pinned_roots(),
                &NoCrl
            ),
            Chain::Forged
        );
    }

    #[test]
    fn a_missing_issuer_is_unknown_without_aia_and_fetched_with_it() {
        let c = walk_names("leaf", &["leaf"], &test_root(None), &NoCrl);
        assert!(
            matches!(&c, Chain::Unknown(w) if w.contains("Test Code Signing CA")),
            "{c:?}"
        );

        struct Aia(Vec<u8>, std::cell::Cell<u32>);
        impl CrlSource for Aia {
            fn crl(&self, _: &str) -> Option<Vec<u8>> {
                None
            }
            fn ca_issuer(&self, url: &str) -> Option<Vec<u8>> {
                self.1.set(self.1.get() + 1);
                (url == "http://pki.example.test/int.cer").then(|| self.0.clone())
            }
        }
        let src = Aia(raw("int"), Default::default());
        assert_eq!(
            walk_names("leaf", &["leaf"], &test_root(None), &src),
            Chain::Trusted
        );
        assert_eq!(src.1.get(), 1);
    }

    #[test]
    fn a_leaf_not_for_code_signing_is_untrusted() {
        let c = walk_names("leaf-serverauth", &["int"], &test_root(None), &NoCrl);
        assert!(
            matches!(&c, Chain::Untrusted(w) if w.contains("EKU")),
            "{c:?}"
        );
    }

    #[test]
    fn an_unsupported_curve_on_the_way_is_unknown_not_forged() {
        let c = walk_names("p521-leaf", &["p521-int"], &test_root(None), &NoCrl);
        assert!(
            matches!(&c, Chain::Unknown(w) if w.contains("not one SignalScreen checks")),
            "{c:?}"
        );
    }

    #[test]
    fn same_named_decoys_do_not_cost_more_than_the_cap() {
        // Twenty copies of the leaf's issuer, each a dead end, would be twenty
        // RSA checks; the walk stops at the cap and says so.
        let int = raw("int");
        let mut bag_der = vec![raw("leaf")];
        bag_der.extend(std::iter::repeat_n(int, 20));
        let bag: Vec<RawCert> = bag_der.iter().map(|d| RawCert::parse(d).unwrap()).collect();
        let c = walk(
            &bag[0],
            &bag,
            &anchors(pinned_roots()),
            When::verified(NOW),
            &NoCrl,
        );
        assert!(
            matches!(&c, Chain::Unknown(w) if w.contains("too many")),
            "{c:?}"
        );
    }

    #[test]
    fn a_forged_leaf_cannot_trade_forged_for_an_eku_verdict() {
        assert_eq!(
            walk_names(
                "forged-leaf-serverauth",
                &["forged-int"],
                pinned_roots(),
                &NoCrl
            ),
            Chain::Forged
        );
    }

    #[test]
    fn forged_outranks_a_spent_check_budget() {
        let mut bag = vec!["forged-int"];
        bag.extend(std::iter::repeat_n("int", 20));
        assert_eq!(
            walk_names("forged-leaf", &bag, pinned_roots(), &NoCrl),
            Chain::Forged
        );
    }

    #[test]
    fn a_pinned_name_on_a_key_the_certificate_does_not_claim_is_unknown_not_forged() {
        let c = walk_names("rekeyed-leaf", &["rekeyed-int"], pinned_roots(), &NoCrl);
        assert!(
            matches!(&c, Chain::Unknown(w) if w.contains("does not pin")),
            "{c:?}"
        );
    }

    #[test]
    fn a_disabled_root_carries_only_signatures_made_before_it() {
        let root = |d| {
            vec![Root {
                cert: cert("root"),
                cutoff: None,
                disallowed_after: Some(d),
            }]
        };
        let leaf_der = raw("leaf");
        let bag_der = [raw("int")];
        let bag: Vec<RawCert> = bag_der.iter().map(|d| RawCert::parse(d).unwrap()).collect();
        let leaf = RawCert::parse(&leaf_der).unwrap();
        assert_eq!(
            walk(
                &leaf,
                &bag,
                &anchors(&root(NOW + 1)),
                When::verified(NOW),
                &NoCrl
            ),
            Chain::Trusted
        );
        let c = walk(
            &leaf,
            &bag,
            &anchors(&root(NOW)),
            When::verified(NOW),
            &NoCrl,
        );
        assert!(
            matches!(&c, Chain::Untrusted(w) if w.contains("disabled")),
            "{c:?}"
        );
    }

    struct Aia(&'static str, Vec<u8>);
    impl CrlSource for Aia {
        fn crl(&self, _: &str) -> Option<Vec<u8>> {
            None
        }
        fn ca_issuer(&self, url: &str) -> Option<Vec<u8>> {
            (url == self.0).then(|| self.1.clone())
        }
    }

    #[test]
    fn aia_may_serve_a_p7c() {
        let src = Aia("http://pki.example.test/int.cer", fx("chain/int.p7c"));
        assert_eq!(
            walk_names("leaf", &["leaf"], &test_root(None), &src),
            Chain::Trusted
        );
    }

    #[test]
    fn a_stale_same_named_issuer_in_the_bag_does_not_stop_aia() {
        let src = Aia("http://pki.example.test/int.cer", raw("int"));
        assert_eq!(
            walk_names("leaf", &["int-twin"], &test_root(None), &src),
            Chain::Trusted
        );
        let c = walk_names("leaf", &["int-twin"], &test_root(None), &NoCrl);
        assert!(matches!(c, Chain::Unknown(_)), "{c:?}");
    }

    fn chain_with(leaf: &str, bag: &[&str], roots: Vec<Root>) -> Chain {
        walk_names(leaf, bag, &roots, &NoCrl)
    }

    fn pinned(name: &str, disallowed_after: Option<i64>) -> Root {
        Root {
            cert: cert(name),
            cutoff: None,
            disallowed_after,
        }
    }

    #[test]
    fn a_same_named_root_that_verifies_but_is_disabled_makes_it_untrusted_not_forged() {
        // Live key first: it refutes `int`; the disabled older key verifies it.
        for roots in [
            vec![pinned("root-twin", None), pinned("root", Some(NOW))],
            vec![pinned("root", Some(NOW)), pinned("root-twin", None)],
        ] {
            let c = chain_with("leaf", &["int"], roots);
            assert!(
                matches!(&c, Chain::Untrusted(w) if w.contains("disabled")),
                "{c:?}"
            );
        }
    }

    #[test]
    fn an_older_root_in_the_bag_under_a_pinned_name_is_not_forged() {
        let c = chain_with(
            "leaf-old",
            &["int-old", "root-twin"],
            vec![pinned("root", None)],
        );
        assert!(matches!(c, Chain::Unknown(_)), "{c:?}");
    }

    fn key_md5(name: &str) -> [u8; 16] {
        use md5::Digest;
        let c = cert(name);
        md5::Md5::digest(
            c.tbs_certificate
                .subject_public_key_info
                .subject_public_key
                .raw_bytes(),
        )
        .into()
    }

    fn tbs_sha384(name: &str) -> [u8; 48] {
        use sha2::Digest;
        sha2::Sha384::digest(raw_tbs(&raw(name))).into()
    }

    #[test]
    fn the_sunburst_signer_is_on_microsofts_disallowed_list() {
        let der = fx("chain/solarwinds-sunburst.der");
        let leaf = Certificate::from_der(&der).unwrap();
        let c = check(&leaf, &[der], When::verified(NOW), &NoCrl);
        assert!(
            matches!(&c, Chain::Untrusted(w) if w.contains("disallowed")),
            "{c:?}"
        );
    }

    #[test]
    fn a_disallowed_key_or_certificate_anywhere_on_the_path_makes_it_untrusted() {
        let roots = test_root(None);
        let (leaf, int, root) = (key_md5("leaf"), key_md5("int"), key_md5("root"));
        let int_tbs = tbs_sha384("int");
        for (case, disallowed) in [
            (
                "leaf key",
                Disallowed {
                    keys: &[leaf],
                    tbs: &[],
                },
            ),
            (
                "intermediate key",
                Disallowed {
                    keys: &[int],
                    tbs: &[],
                },
            ),
            (
                "intermediate certificate",
                Disallowed {
                    keys: &[],
                    tbs: &[int_tbs],
                },
            ),
            (
                "root key",
                Disallowed {
                    keys: &[root],
                    tbs: &[],
                },
            ),
        ] {
            let anchors = Anchors {
                roots: &roots,
                disallowed,
            };
            let c = walk_full("leaf", &["int"], &anchors, When::verified(NOW), &NoCrl);
            assert!(
                matches!(&c, Chain::Untrusted(w) if w.contains("disallowed list")),
                "{case}: {c:?}"
            );
        }
        let anchors = Anchors {
            roots: &roots,
            disallowed: Disallowed {
                keys: &[key_md5("forged-int")],
                tbs: &[],
            },
        };
        assert_eq!(
            walk_full("leaf", &["int"], &anchors, When::verified(NOW), &NoCrl),
            Chain::Trusted
        );
    }

    #[test]
    fn an_unverified_timestamp_before_a_disable_date_is_unknown_not_untrusted() {
        let roots = vec![pinned("root", Some(NOW))];
        let at = |unverified| When {
            at: NOW,
            unverified,
        };
        let c = walk_full(
            "leaf",
            &["int"],
            &anchors(&roots),
            at(Some(NOW - 1)),
            &NoCrl,
        );
        assert!(
            matches!(&c, Chain::Unknown(w) if w.contains("could not be verified")),
            "{c:?}"
        );
        for later in [Some(NOW), None] {
            let c = walk_full("leaf", &["int"], &anchors(&roots), at(later), &NoCrl);
            assert!(
                matches!(&c, Chain::Untrusted(w) if w.contains("disabled")),
                "{later:?}: {c:?}"
            );
        }
    }
}
