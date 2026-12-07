//! Verifying a timestamping authority: raw DER slices, signature primitives and
//! the chain from a TSA signer certificate to the pinned TSA roots.
//!
//! Signatures are checked over the bytes as they came, never over a `to_der()`
//! re-encoding: a CA that encoded a certificate non-canonically signed those
//! bytes, and re-encoding would reject a genuine certificate.
use der::{Decode, Encode};
use x509_cert::spki::SubjectPublicKeyInfoOwned;
use x509_cert::Certificate;

/// A certificate as its original TLV plus its parse. Built only through
/// [`RawCert::parse`], so the two always describe the same certificate.
pub struct RawCert<'a> {
    der: &'a [u8],
    cert: Certificate,
}

impl<'a> RawCert<'a> {
    /// `der` must be exactly one Certificate TLV.
    pub fn parse(der: &'a [u8]) -> Option<RawCert<'a>> {
        let cert = Certificate::from_der(der).ok()?;
        Some(RawCert { der, cert })
    }

    /// The certificate exactly as it came.
    pub fn der(&self) -> &'a [u8] {
        self.der
    }

    pub fn cert(&self) -> &Certificate {
        &self.cert
    }
}

/// The header of the TLV at the start of `b`: (header, header length, total
/// length). `None` when it is not DER or runs past the end of `b`.
fn tlv(b: &[u8]) -> Option<(der::Header, usize, usize)> {
    let mut r = der::SliceReader::new(b).ok()?;
    let h = der::Header::decode(&mut r).ok()?;
    let hdr = usize::try_from(h.encoded_len().ok()?).ok()?;
    let total = hdr.checked_add(usize::try_from(h.length).ok()?)?;
    (total <= b.len()).then_some((h, hdr, total))
}

/// The TLVs inside the constructed TLV at the start of `der`, as raw slices.
/// Bytes after that TLV (alignment padding) are ignored; its content must split
/// exactly into TLVs, or the answer is `None`.
pub fn raw_children(der: &[u8]) -> Option<Vec<&[u8]>> {
    let (h, hdr, total) = tlv(der)?;
    if !h.tag.is_constructed() {
        return None;
    }
    let mut content = &der[hdr..total];
    let mut out = Vec::new();
    while !content.is_empty() {
        let (_, _, len) = tlv(content)?;
        out.push(&content[..len]);
        content = &content[len..];
    }
    Some(out)
}

/// The parts of a `ContentInfo { SignedData }` this module needs, as slices
/// of the original bytes.
pub struct RawSignedData<'a> {
    /// `encapContentInfo`, the whole SEQUENCE.
    pub encap: &'a [u8],
    /// The `[0] certificates` TLV, when present.
    pub certificates: Option<&'a [u8]>,
    /// The `signerInfos` SET.
    pub signer_infos: &'a [u8],
}

/// Slice `ContentInfo { contentType, [0] { SignedData } }` without decoding
/// it: SignedData is `{ version, digestAlgorithms, encapContentInfo, [0]
/// certificates OPTIONAL, [1] crls OPTIONAL, signerInfos }`. Bytes after the
/// ContentInfo (alignment padding) are ignored. `None` on any other shape.
pub fn raw_signed_data(ci: &[u8]) -> Option<RawSignedData<'_>> {
    let top = raw_children(ci)?;
    let [_, explicit] = top.as_slice() else {
        return None;
    };
    if explicit.first() != Some(&0xa0) {
        return None;
    }
    let inner = raw_children(explicit)?;
    let [sd] = inner.as_slice() else {
        return None;
    };
    if sd.first() != Some(&0x30) {
        return None;
    }
    let kids = raw_children(sd)?;
    if kids.len() < 4 {
        return None;
    }
    let (encap, signer_infos) = (kids[2], kids[kids.len() - 1]);
    if encap.first() != Some(&0x30) || signer_infos.first() != Some(&0x31) {
        return None;
    }
    let middle = &kids[3..kids.len() - 1];
    if middle
        .iter()
        .any(|t| !matches!(t.first(), Some(0xa0) | Some(0xa1)))
    {
        return None;
    }
    Some(RawSignedData {
        encap,
        certificates: middle.iter().find(|t| t.first() == Some(&0xa0)).copied(),
        signer_infos,
    })
}

/// The X.509 certificates in a `[0] certificates` TLV, each sliced from the
/// original bytes. Other choices (attribute certificates, `[3] other`) and
/// entries that do not parse are skipped: they cannot be a signer or issuer.
pub fn cert_bag(certificates: &[u8]) -> Vec<RawCert<'_>> {
    raw_children(certificates)
        .unwrap_or_default()
        .into_iter()
        .filter(|t| t.first() == Some(&0x30))
        .filter_map(RawCert::parse)
        .collect()
}

/// The certificates of a `ContentInfo { SignedData }`; empty when it has none
/// or is not one.
pub fn signed_data_certs(ci: &[u8]) -> Vec<RawCert<'_>> {
    raw_signed_data(ci)
        .and_then(|sd| sd.certificates)
        .map(cert_bag)
        .unwrap_or_default()
}

/// The certificates a SignerInfo's `sid` names, from `bag`, in wire order: by
/// issuer and serial number, or by SubjectKeyIdentifier. Normally one; anyone
/// can add more to a bag, so the caller tries each and keeps the one whose key
/// verifies.
pub fn find_signers<'b, 'a>(
    sid: &cms::signed_data::SignerIdentifier,
    bag: &'b [RawCert<'a>],
) -> Vec<&'b RawCert<'a>> {
    use cms::signed_data::SignerIdentifier;
    use x509_cert::ext::pkix::SubjectKeyIdentifier;
    bag.iter()
        .filter(|c| {
            let tbs = &c.cert.tbs_certificate;
            match sid {
                SignerIdentifier::IssuerAndSerialNumber(ias) => {
                    tbs.issuer == ias.issuer && tbs.serial_number == ias.serial_number
                }
                SignerIdentifier::SubjectKeyIdentifier(ski) => tbs
                    .get::<SubjectKeyIdentifier>()
                    .ok()
                    .flatten()
                    .is_some_and(|(_, s)| s.0.as_bytes() == ski.0.as_bytes()),
            }
        })
        .collect()
}

/// The first child of the outer SEQUENCE, as a raw slice: the TBSCertificate
/// (or TBSCertList) exactly as signed. `to_der()` would re-encode it and drop,
/// for one, explicitly encoded DEFAULT values. Empty when `der` is not a
/// SEQUENCE.
pub fn raw_tbs(cert_der: &[u8]) -> &[u8] {
    if cert_der.first() != Some(&0x30) {
        return &[];
    }
    raw_children(cert_der)
        .and_then(|kids| kids.first().copied())
        .unwrap_or(&[])
}

const OID_RSA: &str = "1.2.840.113549.1.1.1";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_P256: &str = "1.2.840.10045.3.1.7";
const OID_P384: &str = "1.3.132.0.34";

#[derive(Clone, Copy, PartialEq)]
enum Hash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn from_oid(oid: &str) -> Option<Hash> {
        match oid {
            "1.3.14.3.2.26" => Some(Hash::Sha1),
            "2.16.840.1.101.3.4.2.1" => Some(Hash::Sha256),
            "2.16.840.1.101.3.4.2.2" => Some(Hash::Sha384),
            "2.16.840.1.101.3.4.2.3" => Some(Hash::Sha512),
            _ => None,
        }
    }

    fn digest(self, msg: &[u8]) -> Vec<u8> {
        use sha2::Digest;
        match self {
            Hash::Sha1 => sha1::Sha1::digest(msg).to_vec(),
            Hash::Sha256 => sha2::Sha256::digest(msg).to_vec(),
            Hash::Sha384 => sha2::Sha384::digest(msg).to_vec(),
            Hash::Sha512 => sha2::Sha512::digest(msg).to_vec(),
        }
    }
}

/// The hash of `msg` under the digest algorithm `oid` (SHA-1/256/384/512);
/// `None` for any other algorithm.
pub fn digest(oid: &str, msg: &[u8]) -> Option<Vec<u8>> {
    Hash::from_oid(oid).map(|h| h.digest(msg))
}

/// Whether `sig` is a valid signature over `msg` by `key`, for the signature
/// algorithm `alg_oid`. Accepted: RSA PKCS#1 v1.5 with SHA-1/256/384/512 and
/// ECDSA P-256/P-384 with SHA-256/384/512, either as a combined OID
/// (sha256WithRSAEncryption, ecdsa-with-SHA256, …) or as the bare key
/// algorithm (rsaEncryption, id-ecPublicKey) plus `digest_oid`, the way a
/// SignerInfo may name them. Anything else (MD5, RSA-PSS, ECDSA with SHA-1, a
/// key of the wrong type or curve) is false.
pub fn verify_sig(
    alg_oid: &str,
    digest_oid: Option<&str>,
    key: &SubjectPublicKeyInfoOwned,
    msg: &[u8],
    sig: &[u8],
) -> bool {
    check_sig(alg_oid, digest_oid, key, msg, sig) == Some(true)
}

/// `verify_sig` that tells the two ways of not verifying apart:
/// - `None`: outside the supported set (algorithm, hash, ECDSA with SHA-1,
///   a curve other than P-256/P-384), so nothing is known;
/// - `Some(false)`: supported and checked, and it does not verify, which
///   includes a key whose type does not match the algorithm.
pub fn check_sig(
    alg_oid: &str,
    digest_oid: Option<&str>,
    key: &SubjectPublicKeyInfoOwned,
    msg: &[u8],
    sig: &[u8],
) -> Option<bool> {
    let (rsa, hash) = match alg_oid {
        "1.2.840.113549.1.1.5" => (true, Hash::Sha1),
        "1.2.840.113549.1.1.11" => (true, Hash::Sha256),
        "1.2.840.113549.1.1.12" => (true, Hash::Sha384),
        "1.2.840.113549.1.1.13" => (true, Hash::Sha512),
        "1.2.840.10045.4.3.2" => (false, Hash::Sha256),
        "1.2.840.10045.4.3.3" => (false, Hash::Sha384),
        "1.2.840.10045.4.3.4" => (false, Hash::Sha512),
        OID_RSA | OID_EC_PUBLIC_KEY => (alg_oid == OID_RSA, digest_oid.and_then(Hash::from_oid)?),
        _ => return None,
    };
    // A combined OID names its own hash. If the SignerInfo's digestAlgorithm
    // names another, which one Windows uses is not something to guess at:
    // not checkable, rather than a wrong signature.
    if digest_oid.is_some_and(|d| Hash::from_oid(d) != Some(hash)) {
        return None;
    }
    if rsa {
        rsa_ok(key, hash, msg, sig)
    } else if hash == Hash::Sha1 {
        None
    } else {
        ecdsa_ok(key, hash, msg, sig)
    }
}

/// `None` when the key cannot be read (a malformed key, an exponent past
/// 2^33-1, a modulus under 1024 bits, which Windows refuses too);
/// `Some(false)` when the key is not RSA. Keys up to 16384 bits are read, as
/// Windows reads them, and SPKI parameters may be absent instead of NULL. A
/// signature shorter than the modulus is left-padded: it is the same integer,
/// some signers just drop the leading zero bytes.
fn rsa_ok(key: &SubjectPublicKeyInfoOwned, hash: Hash, msg: &[u8], sig: &[u8]) -> Option<bool> {
    use rsa::pkcs1::der::Decode as _;
    use rsa::pkcs1v15::{Signature, VerifyingKey};
    use rsa::signature::Verifier;
    use rsa::traits::PublicKeyParts;
    use rsa::{BoxedUint, PublicKey};
    fn go<D>(key: PublicKey, msg: &[u8], sig: &[u8]) -> bool
    where
        D: rsa::sha2::digest::Digest + rsa::pkcs8::AssociatedOid,
    {
        let Ok(sig) = Signature::try_from(sig) else {
            return false;
        };
        VerifyingKey::<D>::new(key).verify(msg, &sig).is_ok()
    }
    fn uint(b: &[u8]) -> Option<BoxedUint> {
        BoxedUint::from_be_slice(b, u32::try_from(b.len()).ok()?.checked_mul(8)?).ok()
    }
    if key.algorithm.oid.to_string() != OID_RSA {
        return Some(false);
    }
    let pk = rsa::pkcs1::RsaPublicKeyRef::from_der(key.subject_public_key.as_bytes()?).ok()?;
    let key = PublicKey::new_with_size_limits(
        uint(pk.modulus.as_bytes())?,
        uint(pk.public_exponent.as_bytes())?,
        PublicKey::MIN_SIZE..=16384,
    )
    .ok()?;
    let size = key.size();
    if sig.len() > size {
        return Some(false);
    }
    let mut padded = vec![0u8; size - sig.len()];
    padded.extend_from_slice(sig);
    Some(match hash {
        Hash::Sha1 => go::<sha1_rsa::Sha1>(key, msg, &padded),
        Hash::Sha256 => go::<rsa::sha2::Sha256>(key, msg, &padded),
        Hash::Sha384 => go::<rsa::sha2::Sha384>(key, msg, &padded),
        Hash::Sha512 => go::<rsa::sha2::Sha512>(key, msg, &padded),
    })
}

/// ECDSA over the prehash, so that any of SHA-256/384/512 goes with either
/// curve (the hash is truncated or left-padded to the field size, as ECDSA
/// specifies). High-S signatures are accepted, as Windows accepts them.
/// `None` for a curve other than P-256/P-384, explicit parameters included
/// (not checkable here); `Some(false)` for a key that is not an EC key or
/// whose point or signature does not parse.
fn ecdsa_ok(key: &SubjectPublicKeyInfoOwned, hash: Hash, msg: &[u8], sig: &[u8]) -> Option<bool> {
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    if key.algorithm.oid.to_string() != OID_EC_PUBLIC_KEY {
        return Some(false);
    }
    // Explicit curve parameters, or none at all: not a named curve we carry.
    let curve = key
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.decode_as::<der::asn1::ObjectIdentifier>().ok())?;
    let Some(point) = key.subject_public_key.as_bytes() else {
        return Some(false);
    };
    let prehash = hash.digest(msg);
    match curve.to_string().as_str() {
        OID_P256 => {
            let (Ok(vk), Ok(s)) = (
                p256::ecdsa::VerifyingKey::from_sec1_bytes(point),
                p256::ecdsa::Signature::from_der(sig),
            ) else {
                return Some(false);
            };
            Some(vk.verify_prehash(&prehash, &s).is_ok())
        }
        OID_P384 => {
            let (Ok(vk), Ok(s)) = (
                p384::ecdsa::VerifyingKey::from_sec1_bytes(point),
                p384::ecdsa::Signature::from_der(sig),
            ) else {
                return Some(false);
            };
            Some(vk.verify_prehash(&prehash, &s).is_ok())
        }
        _ => None,
    }
}

/// `checker/roots/tsa/*.der`. Only roots, never intermediates; see the README
/// there for where each came from.
const PINNED_ROOTS: &[&[u8]] = &[
    include_bytes!("../roots/tsa/certum-trusted-network-ca.der"),
    include_bytes!("../roots/tsa/digicert-assured-id-root-ca.der"),
    include_bytes!("../roots/tsa/digicert-trusted-root-g4.der"),
    include_bytes!("../roots/tsa/globalsign-root-r6.der"),
    include_bytes!("../roots/tsa/globalsign-timestamping-root-r45.der"),
    include_bytes!("../roots/tsa/microsoft-identity-verification-root-2020.der"),
    include_bytes!("../roots/tsa/microsoft-root-certificate-authority-2010.der"),
    include_bytes!("../roots/tsa/sectigo-public-time-stamping-root-r46.der"),
    include_bytes!("../roots/tsa/sslcom-root-certification-authority-rsa.der"),
    include_bytes!("../roots/tsa/usertrust-rsa-certification-authority.der"),
];

/// The pinned TSA roots, parsed once. A test checks that every file parses and
/// that the list matches the directory.
pub fn pinned_roots() -> &'static [Certificate] {
    static ROOTS: std::sync::OnceLock<Vec<Certificate>> = std::sync::OnceLock::new();
    ROOTS.get_or_init(|| {
        PINNED_ROOTS
            .iter()
            .filter_map(|der| Certificate::from_der(der).ok())
            .collect()
    })
}

/// Links from the signer certificate to the root, the root's own included.
const MAX_LINKS: usize = 4;
/// Signature checks one `chain_ok` call may make. A real chain needs a handful;
/// the cap keeps a bag stuffed with same-named certificates from costing
/// (bag size)^4 RSA operations.
const MAX_SIGNATURE_CHECKS: u32 = 16;
const OID_EKU: &str = "2.5.29.37";
const OID_BASIC_CONSTRAINTS: &str = "2.5.29.19";
const OID_KEY_USAGE: &str = "2.5.29.15";
const OID_KP_TIME_STAMPING: &str = "1.3.6.1.5.5.7.3.8";

/// Whether `signer` is a TSA certificate that chains to one of `roots` at
/// `at_unix`:
/// - the signer has the EKU id-kp-timeStamping;
/// - every certificate on the path, the root's included, is valid at `at_unix`
///   (the token time, not now: an old timestamp stays good after its
///   certificates expire);
/// - each certificate verifies, over its raw TBS, under the key of the next
///   one, which is a bag certificate whose subject equals its issuer and which
///   is a CA (basicConstraints cA), or a root in `roots`, which ends the walk;
/// - an issuer, bag certificate or root, with a keyUsage has keyCertSign, and
///   one with a pathLenConstraint has no more than that many intermediates
///   below it, self-issued ones (key rollovers) not counted (RFC 5280 6.1.4);
/// - a bag intermediate with an EKU lists timeStamping or
///   anyExtendedKeyUsage: Windows takes the intersection of the EKUs along the
///   path, so a code-signing-only CA cannot vouch for a TSA. A root's own EKU
///   extension is not read: Windows takes a root's purposes from its CTL entry,
///   and the pinned ones are there for timestamping;
/// - at most [`MAX_LINKS`] links, no certificate twice on one path.
///
/// Name constraints are not checked: no pinned root or real TSA intermediate
/// carries them, and a CA's own name constraints would only narrow what an
/// already mis-issuing CA may name.
///
/// Where several certificates could be the issuer (a self-signed root and a
/// cross certificate of the same name, say), each is tried in turn.
pub fn chain_ok(signer: &RawCert, bag: &[RawCert], at_unix: i64, roots: &[Certificate]) -> bool {
    if !has_eku(&signer.cert, OID_KP_TIME_STAMPING) || !valid_at(&signer.cert, at_unix) {
        return false;
    }
    let mut walk = Walk {
        bag,
        roots,
        at_unix,
        checks_left: MAX_SIGNATURE_CHECKS,
        path: vec![signer.der],
        intermediates: 0,
    };
    walk.reaches_root(signer)
}

struct Walk<'a, 'b> {
    bag: &'b [RawCert<'a>],
    roots: &'b [Certificate],
    at_unix: i64,
    checks_left: u32,
    /// The certificates from the signer to the current one, as DER.
    path: Vec<&'a [u8]>,
    /// The non-self-issued intermediates on `path`, which pathLenConstraint
    /// counts.
    intermediates: usize,
}

impl<'a, 'b> Walk<'a, 'b> {
    /// Whether `cert`, the last on the path, reaches a root.
    fn reaches_root(&mut self, cert: &RawCert) -> bool {
        // The link from `cert` to its issuer would be number `path.len()`.
        if self.path.len() > MAX_LINKS {
            return false;
        }
        let issuer = &cert.cert.tbs_certificate.issuer;
        for root in self.roots {
            if &root.tbs_certificate.subject == issuer
                && valid_at(root, self.at_unix)
                && may_issue(root, self.intermediates)
                && self.signed_by(cert, root)
            {
                return true;
            }
        }
        for next in self.bag {
            if &next.cert.tbs_certificate.subject != issuer
                || self.path.contains(&next.der)
                || !is_ca(&next.cert)
                || !may_issue(&next.cert, self.intermediates)
                || !for_time_stamping(&next.cert)
                || !valid_at(&next.cert, self.at_unix)
                || !self.signed_by(cert, &next.cert)
            {
                continue;
            }
            let counted = usize::from(!self_issued(&next.cert));
            self.path.push(next.der);
            self.intermediates += counted;
            if self.reaches_root(next) {
                return true;
            }
            self.intermediates -= counted;
            self.path.pop();
        }
        false
    }

    /// Whether `issuer`'s key verifies `cert` over its original TBS bytes.
    fn signed_by(&mut self, cert: &RawCert, issuer: &Certificate) -> bool {
        if self.checks_left == 0 {
            return false;
        }
        self.checks_left -= 1;
        let c = &cert.cert;
        if c.tbs_certificate.signature != c.signature_algorithm {
            return false;
        }
        let Some(sig) = c.signature.as_bytes() else {
            return false;
        };
        verify_sig(
            &c.signature_algorithm.oid.to_string(),
            None,
            &issuer.tbs_certificate.subject_public_key_info,
            raw_tbs(cert.der),
            sig,
        )
    }
}

fn valid_at(cert: &Certificate, at_unix: i64) -> bool {
    let v = &cert.tbs_certificate.validity;
    let secs = |t: &x509_cert::time::Time| t.to_unix_duration().as_secs() as i64;
    secs(&v.not_before) <= at_unix && at_unix <= secs(&v.not_after)
}

fn extension<'c>(cert: &'c Certificate, oid: &str) -> Option<&'c [u8]> {
    cert.tbs_certificate
        .extensions
        .as_ref()?
        .iter()
        .find(|e| e.extn_id.to_string() == oid)
        .map(|e| e.extn_value.as_bytes())
}

fn has_eku(cert: &Certificate, purpose: &str) -> bool {
    use x509_cert::ext::pkix::ExtendedKeyUsage;
    extension(cert, OID_EKU)
        .and_then(|v| ExtendedKeyUsage::from_der(v).ok())
        .is_some_and(|eku| eku.0.iter().any(|o| o.to_string() == purpose))
}

fn is_ca(cert: &Certificate) -> bool {
    use x509_cert::ext::pkix::BasicConstraints;
    extension(cert, OID_BASIC_CONSTRAINTS)
        .and_then(|v| BasicConstraints::from_der(v).ok())
        .is_some_and(|bc| bc.ca)
}

fn self_issued(cert: &Certificate) -> bool {
    cert.tbs_certificate.subject == cert.tbs_certificate.issuer
}

/// Whether `issuer`'s keyUsage and pathLenConstraint let it sign a
/// certificate with `below` counted intermediates under it. An extension that
/// is present but does not parse fails.
fn may_issue(issuer: &Certificate, below: usize) -> bool {
    use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages};
    let cert_sign = match extension(issuer, OID_KEY_USAGE) {
        None => true,
        Some(v) => KeyUsage::from_der(v).is_ok_and(|ku| ku.0.contains(KeyUsages::KeyCertSign)),
    };
    let path_len = match extension(issuer, OID_BASIC_CONSTRAINTS) {
        None => true,
        Some(v) => BasicConstraints::from_der(v).is_ok_and(|bc| {
            bc.path_len_constraint
                .is_none_or(|n| below <= usize::from(n))
        }),
    };
    cert_sign && path_len
}

/// No EKU, timeStamping or anyExtendedKeyUsage. Compared as raw TLVs, like
/// `chain::for_code_signing`, so a private OID too long for `const_oid` does
/// not fail the whole list.
fn for_time_stamping(cert: &Certificate) -> bool {
    const TIME_STAMPING: &[u8] = &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08];
    const ANY_EKU: &[u8] = &[0x06, 0x04, 0x55, 0x1d, 0x25, 0x00];
    let Some(v) = extension(cert, OID_EKU) else {
        return true;
    };
    raw_children(v)
        .unwrap_or_default()
        .iter()
        .any(|o| *o == TIME_STAMPING || *o == ANY_EKU)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cms::cert::x509::attr::Attribute;
    use cms::content_info::ContentInfo;
    use cms::signed_data::{SignedData, SignerIdentifier, SignerInfo};

    const TS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/ts/");

    fn read(name: &str) -> Vec<u8> {
        std::fs::read(format!("{TS}{name}")).unwrap_or_else(|e| panic!("{name}: {e}"))
    }

    fn cert(name: &str) -> Certificate {
        Certificate::from_der(&read(name)).unwrap()
    }

    /// The bytes of a timestamp, enough to walk its chain: `src` is the
    /// ContentInfo whose certificate bag holds the TSA signer (the token for
    /// RFC 3161, the outer blob for a countersignature), `sid` names the
    /// signer, `at` is genTime / signingTime.
    struct Ts {
        src: Vec<u8>,
        sid: SignerIdentifier,
        at: i64,
    }

    impl Ts {
        fn bag(&self) -> Vec<RawCert<'_>> {
            bag_of(&self.src)
        }

        fn signer<'a>(&self, bag: &[RawCert<'a>]) -> RawCert<'a> {
            let SignerIdentifier::IssuerAndSerialNumber(ias) = &self.sid else {
                panic!("sid is not issuerAndSerialNumber");
            };
            let c = bag
                .iter()
                .find(|c| {
                    c.cert.tbs_certificate.issuer == ias.issuer
                        && c.cert.tbs_certificate.serial_number == ias.serial_number
                })
                .expect("signer certificate in the bag");
            RawCert::parse(c.der).unwrap()
        }
    }

    /// The outer blob, without the WIN_CERTIFICATE alignment padding.
    fn first_tlv(b: &[u8]) -> &[u8] {
        let mut r = der::SliceReader::new(b).unwrap();
        let h = der::Header::decode(&mut r).unwrap();
        let len = usize::try_from((h.encoded_len().unwrap() + h.length).unwrap()).unwrap();
        &b[..len]
    }

    /// Certificates (tag SEQUENCE) of a ContentInfo { SignedData }, sliced
    /// from the original bytes; [1]/[2] attribute certificates are skipped.
    fn bag_of(ci: &[u8]) -> Vec<RawCert<'_>> {
        let explicit = raw_children(ci).unwrap()[1];
        let sd = raw_children(explicit).unwrap()[0];
        let Some(certs) = raw_children(sd).unwrap().into_iter().find(|t| t[0] == 0xa0) else {
            return Vec::new();
        };
        raw_children(certs)
            .unwrap()
            .into_iter()
            .filter(|t| t[0] == 0x30)
            .map(|der| RawCert::parse(der).unwrap())
            .collect()
    }

    fn outer_attr(p7: &[u8], oid: &str) -> Vec<u8> {
        let (sig, _) = crate::pe::authenticode_signature(p7).unwrap();
        let attrs = sig.signer_info().unsigned_attrs.as_ref().unwrap();
        let a: &Attribute = attrs
            .iter()
            .find(|a| a.oid.to_string() == oid)
            .unwrap_or_else(|| panic!("no {oid} attribute"));
        a.values.get(0).unwrap().to_der().unwrap()
    }

    /// Parse the token's SignedData, with the same retry `timestamp.rs` uses
    /// for attribute certificates `cms` cannot decode. Only the signer's sid is
    /// taken from it; the certificates are sliced from the original bytes.
    fn token_sd(token: &[u8]) -> SignedData {
        let parse = |b: &[u8]| -> Option<SignedData> {
            let ci = ContentInfo::from_der(b).ok()?;
            SignedData::from_der(&ci.content.to_der().ok()?).ok()
        };
        parse(token)
            .or_else(|| parse(&crate::der_repair::drop_attribute_certificates(token)?))
            .expect("token SignedData")
    }

    fn rfc3161(name: &str) -> Ts {
        let token = outer_attr(&read(name), crate::timestamp::OID_MS_TIMESTAMP);
        let sd = token_sd(&token);
        let sid = sd.signer_infos.0.get(0).unwrap().sid.clone();
        let at = crate::timestamp::from_rfc3161_token(&token)
            .unwrap()
            .signed_at_unix;
        Ts {
            src: token,
            sid,
            at,
        }
    }

    fn countersig(name: &str) -> Ts {
        let p7 = read(name);
        let cs = outer_attr(&p7, crate::timestamp::OID_COUNTERSIGNATURE);
        let sid = SignerInfo::from_der(&cs).unwrap().sid;
        let at = crate::timestamp::from_countersignature(&cs)
            .unwrap()
            .signed_at_unix;
        Ts {
            src: first_tlv(&p7).to_vec(),
            sid,
            at,
        }
    }

    fn check(ts: &Ts, roots: &[Certificate]) -> bool {
        let bag = ts.bag();
        let signer = ts.signer(&bag);
        chain_ok(&signer, &bag, ts.at, roots)
    }

    fn raw(der: &[u8]) -> RawCert<'_> {
        RawCert::parse(der).unwrap()
    }

    #[test]
    fn raw_tbs_keeps_original_bytes() {
        let der = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/fixtures/crl/leaf-explicit-false.der"
        ))
        .unwrap();
        let leaf = Certificate::from_der(&der).unwrap();
        let ca = Certificate::from_der(
            &std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/crl/ca.der")).unwrap(),
        )
        .unwrap();
        let reencoded = leaf.to_der().unwrap();
        assert!(!raw_tbs(&der).is_empty());
        assert_ne!(raw_tbs(&der), raw_tbs(&reencoded));
        let key = &ca.tbs_certificate.subject_public_key_info;
        let alg = leaf.signature_algorithm.oid.to_string();
        let sig = leaf.signature.as_bytes().unwrap();
        assert!(verify_sig(&alg, None, key, raw_tbs(&der), sig));
        assert!(!verify_sig(&alg, None, key, raw_tbs(&reencoded), sig));
    }

    #[test]
    fn raw_children_splits_a_constructed_tlv() {
        // SEQUENCE { INTEGER 1, SEQUENCE { NULL } }, then trailing padding.
        let b = [
            0x30, 0x07, 0x02, 0x01, 0x01, 0x30, 0x02, 0x05, 0x00, 0x00, 0x00,
        ];
        let kids = raw_children(&b).unwrap();
        assert_eq!(kids, vec![&b[2..5], &b[5..9]]);
        // Primitive, truncated, or content that does not split into TLVs.
        assert_eq!(raw_children(&[0x02, 0x01, 0x01]), None);
        assert_eq!(raw_children(&[0x30, 0x05, 0x02, 0x01]), None);
        assert_eq!(raw_children(&[0x30, 0x02, 0x02, 0x05]), None);
        assert_eq!(raw_tbs(&[0x02, 0x01, 0x01]), &[] as &[u8]);
    }

    #[test]
    fn pinned_roots_cover_every_der_file() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/roots/tsa");
        let files = std::fs::read_dir(dir)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .path()
                    .extension()
                    .is_some_and(|x| x == "der")
            })
            .count();
        assert_eq!(pinned_roots().len(), files);
        let ctnca2 = "Certum Trusted Network CA 2";
        assert!(pinned_roots().iter().all(|r| !r
            .tbs_certificate
            .subject
            .to_string()
            .contains(ctnca2)));
    }

    #[test]
    fn real_chains_reach_a_pinned_root() {
        for ca in [
            "digicert",
            "microsoft",
            "sectigo",
            "certum",
            "globalsign",
            "sslcom",
        ] {
            let ts = rfc3161(&format!("real-{ca}-rfc3161.p7"));
            assert!(check(&ts, pinned_roots()), "{ca} rfc3161");
        }
        let ts = rfc3161("real-microsoft-rfc3161-2020.p7");
        assert!(check(&ts, pinned_roots()), "microsoft 2020 rfc3161");
        for ca in ["digicert", "sectigo", "certum", "globalsign"] {
            let ts = countersig(&format!("real-{ca}-countersig.p7"));
            assert!(check(&ts, pinned_roots()), "{ca} countersig");
        }
    }

    #[test]
    fn real_chain_is_rejected_out_of_its_time() {
        // The Microsoft 2020 TSA signer has expired by now: valid at genTime only.
        let ts = rfc3161("real-microsoft-rfc3161-2020.p7");
        let bag = ts.bag();
        let signer = ts.signer(&bag);
        assert!(chain_ok(&signer, &bag, ts.at, pinned_roots()));
        assert!(!chain_ok(&signer, &bag, 1_795_000_000, pinned_roots()));
    }

    #[test]
    fn test_pki_chain_needs_its_own_root() {
        let ts = rfc3161("test-good.p7");
        assert!(check(&ts, &[cert("test-tsa-root.der")]));
        assert!(!check(&ts, pinned_roots()));
    }

    #[test]
    fn missing_eku_fails() {
        let ts = rfc3161("test-no-eku.p7");
        assert!(!check(&ts, &[cert("test-tsa-root.der")]));
    }

    #[test]
    fn expired_at_token_time_fails() {
        let ts = rfc3161("test-expired.p7");
        assert!(!check(&ts, &[cert("test-tsa-root.der")]));
    }

    #[test]
    fn ecdsa_chain_verifies() {
        let ts = rfc3161("test-ecdsa.p7");
        assert!(check(&ts, &[cert("test-ecdsa-root.der")]));
        assert!(!check(&ts, &[cert("test-tsa-root.der")]));

        // The self-signed P-256 root, as both alg forms.
        let der = read("test-ecdsa-root.der");
        let root = Certificate::from_der(&der).unwrap();
        let key = &root.tbs_certificate.subject_public_key_info;
        let sig = root.signature.as_bytes().unwrap();
        assert_eq!(
            root.signature_algorithm.oid.to_string(),
            "1.2.840.10045.4.3.2"
        );
        assert!(verify_sig(
            "1.2.840.10045.4.3.2",
            None,
            key,
            raw_tbs(&der),
            sig
        ));
        let ec_pub = "1.2.840.10045.2.1";
        let sha256 = Some("2.16.840.1.101.3.4.2.1");
        assert!(verify_sig(ec_pub, sha256, key, raw_tbs(&der), sig));
        assert!(!verify_sig(ec_pub, None, key, raw_tbs(&der), sig));
        assert!(!verify_sig(
            "1.2.840.10045.4.3.3",
            None,
            key,
            raw_tbs(&der),
            sig
        ));
        // ecdsa-with-SHA1 is not in the accepted set.
        assert!(!verify_sig(
            "1.2.840.10045.4.1",
            None,
            key,
            raw_tbs(&der),
            sig
        ));
    }

    #[test]
    fn chain_walk_terminates_on_a_loop() {
        let (a, b) = (read("loop-a.der"), read("loop-b.der"));
        let bag = [raw(&a), raw(&b)];
        let at = 1_790_000_000; // 2026-09

        // The cycle is real: both are CAs and each verifies the other, so
        // every edge A -> B -> A -> ... passes the per-link checks. With A
        // pinned as an anchor, A -> B -> A(root) chains: the walk does reach
        // B and does accept A as B's issuer.
        assert!(is_ca(&raw(&a).cert) && is_ca(&raw(&b).cert));
        assert!(chain_ok(&raw(&a), &bag, at, &[cert("loop-a.der")]));
        // Without an anchor, only the no-revisit rule and the link limit
        // stop A -> B -> A -> B -> ...
        assert!(!chain_ok(&raw(&a), &bag, at, &[]));
        assert!(!chain_ok(&raw(&a), &bag, at, pinned_roots()));
        // Repeats in the bag do not get around the no-revisit rule.
        let bag = [raw(&a), raw(&b), raw(&b), raw(&a)];
        assert!(!chain_ok(&raw(&a), &bag, at, &[]));
    }

    #[test]
    fn issuer_must_be_a_ca() {
        let (tsa, int_ca, int_leaf) = (
            read("ca-flag-tsa.der"),
            read("ca-flag-int-ca.der"),
            read("ca-flag-int-leaf.der"),
        );
        let roots = [cert("ca-flag-root.der")];
        let at = 1_790_000_000;
        assert!(chain_ok(&raw(&tsa), &[raw(&int_ca)], at, &roots));
        // Same subject and key, but an end-entity certificate: not an issuer.
        assert!(!chain_ok(&raw(&tsa), &[raw(&int_leaf)], at, &roots));
        // With both in the bag, the walk finds the path through the CA.
        assert!(chain_ok(
            &raw(&tsa),
            &[raw(&int_leaf), raw(&int_ca)],
            at,
            &roots
        ));
    }

    #[test]
    fn walk_tries_every_candidate_issuer() {
        // Two CA certificates named like the TSA's issuer, both with its key:
        // the first leads nowhere, the second to the root.
        let (tsa, dead, int_ca) = (
            read("ca-flag-tsa.der"),
            read("ca-flag-int-dead.der"),
            read("ca-flag-int-ca.der"),
        );
        let roots = [cert("ca-flag-root.der")];
        let at = 1_790_000_000;
        assert!(!chain_ok(&raw(&tsa), &[raw(&dead)], at, &roots));
        assert!(chain_ok(
            &raw(&tsa),
            &[raw(&dead), raw(&int_ca)],
            at,
            &roots
        ));
    }

    #[test]
    fn chain_longer_than_four_links_fails() {
        // long-root -> 1 -> 2 -> 3 -> 4 -> TSA.
        let names = ["long-1.der", "long-2.der", "long-3.der", "long-4.der"];
        let ders: Vec<Vec<u8>> = names.iter().map(|n| read(n)).collect();
        let bag: Vec<RawCert> = ders.iter().map(|d| raw(d)).collect();
        let tsa = read("long-tsa.der");
        let at = 1_790_000_000;
        // Five links to the root: one too many.
        assert!(!chain_ok(&raw(&tsa), &bag, at, &[cert("long-root.der")]));
        // Four links, ending under long-1 as the trust anchor: accepted.
        assert!(chain_ok(&raw(&tsa), &bag[1..], at, &[cert("long-1.der")]));
    }

    #[test]
    fn cross_signed_path_within_four_links() {
        // DigiCert: signer -> TimeStamping CA -> Trusted Root G4 (pinned).
        // Pinning only Assured ID makes it signer -> CA -> G4 cross -> Assured ID:
        // three links, still fine.
        let ts = rfc3161("real-digicert-rfc3161.p7");
        let assured: Vec<Certificate> = pinned_roots()
            .iter()
            .filter(|r| r.tbs_certificate.subject.to_string().contains("Assured ID"))
            .cloned()
            .collect();
        assert_eq!(assured.len(), 1);
        assert!(check(&ts, &assured));
    }

    /// The `cons-*.der` fixtures (make-constraints.sh), with `at` in their
    /// validity.
    fn cons(tsa: &str, bag: &[&str], root: &str) -> bool {
        let ders: Vec<Vec<u8>> = bag.iter().map(|n| read(&format!("cons-{n}.der"))).collect();
        let bag: Vec<RawCert> = ders.iter().map(|d| raw(d)).collect();
        let tsa = read(&format!("cons-{tsa}.der"));
        chain_ok(
            &raw(&tsa),
            &bag,
            1_790_000_000,
            &[cert(&format!("cons-{root}.der"))],
        )
    }

    #[test]
    fn an_intermediate_eku_must_allow_time_stamping() {
        assert!(cons("tsa-upper", &["upper"], "root"));
        // A code-signing-only CA cannot vouch for a TSA, as on Windows.
        assert!(!cons("tsa-upper", &["upper-cs"], "root"));
        assert!(cons("tsa-upper", &["upper-any"], "root"));
        // The walk moves on to the next same-named candidate.
        assert!(cons("tsa-upper", &["upper-cs", "upper"], "root"));
        // The EKU of a CA higher up restricts too.
        assert!(cons("tsa-lower", &["lower", "upper"], "root"));
        assert!(!cons("tsa-lower", &["lower", "upper-cs"], "root"));
    }

    #[test]
    fn path_len_counts_the_intermediates_below() {
        assert!(cons("tsa-upper", &["upper-pl0"], "root"));
        assert!(!cons("tsa-lower", &["lower", "upper-pl0"], "root"));
        assert!(cons("tsa-lower", &["lower", "upper-pl1"], "root"));
        assert!(cons("tsa-lower", &["lower", "upper"], "root"));
        // A root's pathLen counts as well.
        assert!(!cons("tsa-upper", &["upper"], "root-pl0"));
        // A self-issued certificate (a key rollover) does not count.
        assert!(cons("tsa-roll", &["roll", "upper-pl0"], "root"));
    }

    #[test]
    fn every_pinned_root_may_issue() {
        for r in pinned_roots() {
            assert!(may_issue(r, 0), "{}", r.tbs_certificate.subject);
        }
    }

    #[test]
    fn an_issuer_with_key_usage_must_allow_cert_sign() {
        assert!(!cons("tsa-upper", &["upper-noks"], "root"));
        assert!(!cons("tsa-upper", &["upper"], "root-noks"));
        assert!(cons("tsa-upper", &["upper-noks", "upper"], "root"));
    }

    #[test]
    fn verify_sig_rejects_unsupported_and_mismatched() {
        let leaf_der = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/fixtures/crl/leaf-good.der"
        ))
        .unwrap();
        let leaf = Certificate::from_der(&leaf_der).unwrap();
        let ca = Certificate::from_der(
            &std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/crl/ca.der")).unwrap(),
        )
        .unwrap();
        let key = &ca.tbs_certificate.subject_public_key_info;
        let tbs = raw_tbs(&leaf_der);
        let sig = leaf.signature.as_bytes().unwrap();
        let alg = leaf.signature_algorithm.oid.to_string();
        assert_eq!(alg, "1.2.840.113549.1.1.11");
        assert!(verify_sig(&alg, None, key, tbs, sig));
        // Bare rsaEncryption needs the digest algorithm, and the right one.
        assert!(verify_sig(
            "1.2.840.113549.1.1.1",
            Some("2.16.840.1.101.3.4.2.1"),
            key,
            tbs,
            sig
        ));
        assert!(!verify_sig("1.2.840.113549.1.1.1", None, key, tbs, sig));
        assert!(!verify_sig(
            "1.2.840.113549.1.1.1",
            Some("1.3.14.3.2.26"),
            key,
            tbs,
            sig
        ));
        // MD5, RSA-PSS: not verified.
        assert!(!verify_sig("1.2.840.113549.1.1.4", None, key, tbs, sig));
        assert!(!verify_sig("1.2.840.113549.1.1.10", None, key, tbs, sig));
        // Wrong hash, wrong key type.
        assert!(!verify_sig("1.2.840.113549.1.1.12", None, key, tbs, sig));
        let ec = cert("test-ecdsa-root.der");
        let ec_key = &ec.tbs_certificate.subject_public_key_info;
        assert!(!verify_sig(&alg, None, ec_key, tbs, sig));
        assert!(!verify_sig("1.2.840.10045.4.3.2", None, key, tbs, sig));
    }

    /// `check_sig` tells "cannot check" (None) from "checked, wrong" (false):
    /// the outer signer of a file is Fail only on the second.
    #[test]
    fn check_sig_separates_unsupported_from_invalid() {
        let leaf_der = read("../crl/leaf-good.der");
        let leaf = Certificate::from_der(&leaf_der).unwrap();
        let ca = cert("../crl/ca.der");
        let key = &ca.tbs_certificate.subject_public_key_info;
        let tbs = raw_tbs(&leaf_der);
        let sig = leaf.signature.as_bytes().unwrap();
        let sha256_rsa = "1.2.840.113549.1.1.11";
        assert_eq!(check_sig(sha256_rsa, None, key, tbs, sig), Some(true));
        // Supported and wrong: a flipped byte, the wrong hash, the wrong key type.
        let mut bad = sig.to_vec();
        bad[10] ^= 1;
        assert_eq!(check_sig(sha256_rsa, None, key, tbs, &bad), Some(false));
        assert_eq!(
            check_sig("1.2.840.113549.1.1.12", None, key, tbs, sig),
            Some(false)
        );
        let ec = cert("test-ecdsa-root.der");
        let ec_key = &ec.tbs_certificate.subject_public_key_info;
        assert_eq!(check_sig(sha256_rsa, None, ec_key, tbs, sig), Some(false));
        assert_eq!(
            check_sig("1.2.840.10045.4.3.2", None, key, tbs, sig),
            Some(false)
        );
        // Outside the supported set: MD5, RSA-PSS, a bare key algorithm with
        // no or an unknown digest, ECDSA with SHA-1, a curve we do not carry.
        for (alg, dig) in [
            ("1.2.840.113549.1.1.4", None),
            ("1.2.840.113549.1.1.10", None),
            ("1.2.840.113549.1.1.1", None),
            ("1.2.840.113549.1.1.1", Some("2.16.840.1.101.3.4.2.4")),
            ("1.2.840.10045.4.1", None),
        ] {
            assert_eq!(check_sig(alg, dig, key, tbs, sig), None, "{alg}");
        }
        let mut p521 = ec_key.clone();
        p521.algorithm.parameters = Some(
            der::Any::encode_from(&der::asn1::ObjectIdentifier::new_unwrap("1.3.132.0.35"))
                .unwrap(),
        );
        assert_eq!(
            check_sig("1.2.840.10045.4.3.4", None, &p521, tbs, sig),
            None
        );
        // Explicit curve parameters (a SEQUENCE, not a named-curve OID).
        let mut explicit = ec_key.clone();
        explicit.algorithm.parameters =
            Some(der::Any::new(der::Tag::Sequence, vec![0x02, 0x01, 0x01]).unwrap());
        assert_eq!(
            check_sig("1.2.840.10045.4.3.2", None, &explicit, tbs, sig),
            None
        );
        // A combined OID whose hash disagrees with the digest algorithm.
        assert_eq!(
            check_sig(sha256_rsa, Some("2.16.840.1.101.3.4.2.2"), key, tbs, sig),
            None
        );
        assert_eq!(
            check_sig(sha256_rsa, Some("2.16.840.1.101.3.4.2.1"), key, tbs, sig),
            Some(true)
        );
    }

    /// An RSA SPKI with the given modulus and exponent (big-endian, no sign
    /// byte), built by hand so that the key need not be a real one.
    fn rsa_spki(n: &[u8], e: &[u8]) -> SubjectPublicKeyInfoOwned {
        fn tlv(tag: u8, v: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            match v.len() {
                n if n < 0x80 => out.push(n as u8),
                n if n < 0x100 => out.extend([0x81, n as u8]),
                n => out.extend([0x82, (n >> 8) as u8, n as u8]),
            }
            out.extend_from_slice(v);
            out
        }
        let int = |b: &[u8]| {
            let sign: &[u8] = if b[0] & 0x80 != 0 { &[0] } else { &[] };
            tlv(0x02, &[sign, b].concat())
        };
        let pkcs1 = tlv(0x30, &[int(n), int(e)].concat());
        SubjectPublicKeyInfoOwned {
            algorithm: x509_cert::spki::AlgorithmIdentifierOwned {
                oid: OID_RSA.parse().unwrap(),
                parameters: None,
            },
            subject_public_key: der::asn1::BitString::from_bytes(&pkcs1).unwrap(),
        }
    }

    /// Key sizes: up to 16384 bits is read (as Windows reads it), so a
    /// wrong signature under such a key is `Some(false)`. Under 1024 bits,
    /// or with an exponent past 2^33-1, the key is not read: `None`.
    #[test]
    fn rsa_ok_reads_keys_from_1024_to_16384_bits() {
        let odd = |bytes: usize| {
            let mut n = vec![0xC5u8; bytes];
            n[bytes - 1] = 0x01;
            n
        };
        let e = [0x01, 0x00, 0x01];
        for bits in [1024, 16384] {
            let n = odd(bits / 8);
            let sig = vec![0x02u8; bits / 8];
            assert_eq!(
                rsa_ok(&rsa_spki(&n, &e), Hash::Sha256, b"m", &sig),
                Some(false),
                "{bits}"
            );
        }
        let n = odd(16384 / 8 + 1);
        assert_eq!(rsa_ok(&rsa_spki(&n, &e), Hash::Sha256, b"m", &[2]), None);
        let n = odd(512 / 8);
        assert_eq!(rsa_ok(&rsa_spki(&n, &e), Hash::Sha256, b"m", &[2]), None);
        let n = odd(2048 / 8);
        let big_e = [0x02, 0x00, 0x00, 0x00, 0x01];
        assert_eq!(
            rsa_ok(&rsa_spki(&n, &big_e), Hash::Sha256, b"m", &[2]),
            None
        );
    }

    /// RSA keys and signatures Windows accepts must never read as a wrong
    /// signature: over 4096 bits, SPKI parameters absent instead of NULL, a
    /// signature shorter than the modulus.
    #[test]
    fn check_sig_takes_the_rsa_shapes_windows_takes() {
        let sha256_rsa = "1.2.840.113549.1.1.11";
        let big_der = read("rsa8192-selfsigned.der");
        let big = Certificate::from_der(&big_der).unwrap();
        let big_key = &big.tbs_certificate.subject_public_key_info;
        let big_sig = big.signature.as_bytes().unwrap();
        assert_eq!(
            check_sig(sha256_rsa, None, big_key, raw_tbs(&big_der), big_sig),
            Some(true)
        );

        let cert = cert("shortsig-cert.der");
        let key = &cert.tbs_certificate.subject_public_key_info;
        let msg = read("shortsig-msg.bin");
        let sig = read("shortsig-sig.bin");
        assert_eq!(sig[0], 0);
        assert_eq!(check_sig(sha256_rsa, None, key, &msg, &sig), Some(true));
        assert_eq!(
            check_sig(sha256_rsa, None, key, &msg, &sig[1..]),
            Some(true)
        );
        let mut no_params = key.clone();
        no_params.algorithm.parameters = None;
        assert_eq!(
            check_sig(sha256_rsa, None, &no_params, &msg, &sig),
            Some(true)
        );
        // Longer than the modulus is not a shape, just wrong.
        let mut long = sig.clone();
        long.insert(0, 1);
        assert_eq!(check_sig(sha256_rsa, None, key, &msg, &long), Some(false));
    }
}
