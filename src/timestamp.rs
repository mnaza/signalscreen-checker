//! When a signature was countersigned, and by whom.
//!
//! Until now the report only said whether a timestamp existed. That answers the
//! grading question — a signature without one stops verifying the day the
//! certificate expires — but it is the wrong answer to the question a person
//! actually has, which is "will this still be trusted next year".
//!
//! Two dialects are in the wild and roughly half the corpus uses each. The
//! modern one is an RFC 3161 token in a Microsoft-specific unsigned attribute;
//! the legacy one is a PKCS#9 countersignature carrying a `signingTime`
//! attribute. Signing tools pick one and never mention it, so anything that
//! handles only the modern form silently reports "no timestamp" on a correctly
//! timestamped binary — a false accusation, which is worse than saying nothing.
use crate::cert::extract_rdn;
use crate::tsa::{self, raw_children, RawCert};
use anyhow::{anyhow, Result};
use cms::content_info::ContentInfo;
use cms::signed_data::{SignedData, SignerIdentifier, SignerInfo, SignerInfos};
use der::asn1::{ObjectIdentifier, OctetString, OctetStringRef};
use der::{Decode, Encode, Reader, SliceReader, Tag};
use x509_cert::attr::{Attribute, Attributes};
use x509_cert::spki::AlgorithmIdentifierOwned;
use x509_cert::Certificate;

/// Microsoft RFC 3161 timestamp token, carried as an unsigned attribute.
pub const OID_MS_TIMESTAMP: &str = "1.3.6.1.4.1.311.3.3.1";
/// PKCS#9 countersignature, the older dialect.
pub const OID_COUNTERSIGNATURE: &str = "1.2.840.113549.1.9.6";
/// PKCS#9 signingTime, inside the countersignature's signed attributes.
const OID_SIGNING_TIME: &str = "1.2.840.113549.1.9.5";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimestampKind {
    /// RFC 3161 token. Carries its own signed time and its own certificate.
    Rfc3161,
    /// PKCS#9 countersignature. Older, and the time is an attribute rather than
    /// a signed statement about a hash.
    Countersignature,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TimestampInfo {
    pub signed_at_unix: i64,
    /// The timestamping authority, as its organisation name where it has one.
    /// `None` when the structure carries no usable identity, which happens and
    /// is not an error.
    pub authority: Option<String>,
    pub kind: TimestampKind,
    /// Whether the timestamp was verified: bound to this signature, signed by
    /// its TSA certificate, and that certificate chains to a pinned TSA root at
    /// the token time. Only a verified time may be relied on.
    pub verified: bool,
}

/// The timestamp of the outer SignerInfo, from its unsigned attributes, and
/// whether it verifies (see [`verify_rfc3161`], [`verify_countersignature`]).
///
/// `outer_sig` is the outer SignerInfo's `signature` (content octets), which a
/// timestamp must be bound to; `outer_bag` the outer certificates, where a
/// countersignature's signer is found; `roots` the trust anchors.
///
/// Selection: the first attribute value that verifies; otherwise the first that
/// parses, with `verified == false`. A verified token is a real TSA statement
/// about this exact signature wherever it sits, so a forged or broken attribute
/// in front of it must not hide it. One that does not parse is skipped.
///
/// `None` means no timestamp attribute parsed; a malformed token is reported as
/// absent rather than failing the whole analysis, because one unparseable
/// countersignature should not cost a user their report.
pub fn from_unsigned_attrs(
    attrs: Option<&Attributes>,
    outer_sig: &[u8],
    outer_bag: &[RawCert],
    roots: &[Certificate],
) -> Option<TimestampInfo> {
    select(attrs?.iter(), outer_sig, outer_bag, roots)
}

/// How many parsed attribute values get the full verification. Each costs up
/// to 17 signature checks, and anyone can append unsigned attributes to a
/// signed file without breaking its signature, so the number is capped. Real
/// files carry one or two, so four leaves headroom; a value past the cap only
/// ever reads unverified.
const MAX_VERIFY_ATTEMPTS: usize = 4;

fn select<'x>(
    attrs: impl IntoIterator<Item = &'x Attribute>,
    outer_sig: &[u8],
    outer_bag: &[RawCert],
    roots: &[Certificate],
) -> Option<TimestampInfo> {
    let mut fallback = None;
    let mut attempts = 0;
    for a in attrs {
        let oid = a.oid.to_string();
        let kind = if oid == OID_MS_TIMESTAMP {
            TimestampKind::Rfc3161
        } else if oid == OID_COUNTERSIGNATURE {
            TimestampKind::Countersignature
        } else {
            continue;
        };
        for value in a.values.iter() {
            // The value's own bytes: `Any` keeps the content as it came and DER
            // leaves one way to write the header.
            let Ok(value) = value.to_der() else {
                continue;
            };
            let parsed = match kind {
                TimestampKind::Rfc3161 => from_rfc3161_token(&value),
                TimestampKind::Countersignature => from_countersignature(&value),
            };
            let Ok(mut info) = parsed else {
                continue;
            };
            if attempts < MAX_VERIFY_ATTEMPTS {
                attempts += 1;
                let at = info.signed_at_unix;
                info.verified = match kind {
                    // The name shown is the verified signer's, not whichever
                    // certificate with its sid the parse saw first.
                    TimestampKind::Rfc3161 => verify_rfc3161(&value, outer_sig, at, roots)
                        .map(|signer| info.authority = org_of(&signer.tbs_certificate.subject))
                        .is_some(),
                    TimestampKind::Countersignature => {
                        verify_countersignature(&value, outer_sig, outer_bag, at, roots)
                    }
                };
                if info.verified {
                    return Some(info);
                }
            }
            fallback.get_or_insert(info);
        }
    }
    fallback
}

const OID_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
pub(crate) const OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const OID_CT_TSTINFO: &str = "1.2.840.113549.1.9.16.1.4";

/// `Some(())` when `ok`, so a chain of checks can use `?`.
fn ensure(ok: bool) -> Option<()> {
    ok.then_some(())
}

/// Whether the RFC 3161 token `token` (the attribute value, a ContentInfo)
/// verifies, every check over slices of `token` as it came (never a
/// re-encoding, and never the `der_repair` copy the time was parsed from):
/// - binding: TSTInfo `messageImprint` equals the hash of `outer_sig` under
///   the imprint's own algorithm;
/// - integrity: the eContentType and the signed `contentType` are
///   id-ct-TSTInfo, and the signed `messageDigest` is the hash of the TSTInfo;
/// - the signer, found by `sid` in the token's own certificates, signed the
///   signed attributes and chains to `roots` at genTime, which must be `at_unix`
///   (the time reported).
///
/// ESS signing-certificate attributes are not checked: genuine Sectigo tokens
/// fail them.
///
/// Returns the signer certificate that verified, `None` when not verified.
pub fn verify_rfc3161(
    token: &[u8],
    outer_sig: &[u8],
    at_unix: i64,
    roots: &[Certificate],
) -> Option<Certificate> {
    rfc3161_checks(token, outer_sig, at_unix, roots)
}

fn rfc3161_checks(
    token: &[u8],
    outer_sig: &[u8],
    at_unix: i64,
    roots: &[Certificate],
) -> Option<Certificate> {
    let sd = tsa::raw_signed_data(token)?;

    // encapContentInfo ::= SEQUENCE { eContentType, [0] EXPLICIT OCTET STRING }
    let encap = raw_children(sd.encap)?;
    let [content_type, explicit] = encap.as_slice() else {
        return None;
    };
    ensure(ObjectIdentifier::from_der(content_type).ok()?.to_string() == OID_CT_TSTINFO)?;
    ensure(explicit.first() == Some(&0xa0))?;
    let octets = raw_children(explicit)?;
    let [octets] = octets.as_slice() else {
        return None;
    };
    let tstinfo = OctetStringRef::from_der(octets).ok()?.as_bytes();

    // Binding to this file's signature, and the time.
    let (imprint_alg, imprint) = message_imprint(tstinfo)?;
    ensure(tsa::digest(&imprint_alg, outer_sig)? == imprint)?;
    ensure(gen_time_from_tstinfo(tstinfo).ok()? == at_unix)?;

    // The one SignerInfo, and what it signed.
    let infos = raw_children(sd.signer_infos)?;
    let [si_der] = infos.as_slice() else {
        return None;
    };
    let si = SignerInfo::from_der(si_der).ok()?;
    let attrs = si.signed_attrs.as_ref()?;
    let ct = single_attr(attrs, OID_CONTENT_TYPE)?;
    ensure(ct.decode_as::<ObjectIdentifier>().ok()?.to_string() == OID_CT_TSTINFO)?;
    let md = single_attr(attrs, OID_MESSAGE_DIGEST)?
        .decode_as::<OctetString>()
        .ok()?;
    ensure(tsa::digest(&si.digest_alg.oid.to_string(), tstinfo)? == md.as_bytes())?;

    let bag = sd.certificates.map(tsa::cert_bag).unwrap_or_default();
    signer_checks(&si, si_der, &bag, at_unix, roots).map(|c| c.cert().clone())
}

/// TSTInfo ::= SEQUENCE { version, policy, messageImprint SEQUENCE {
/// hashAlgorithm, hashedMessage }, ... }: (hash algorithm OID, hash).
fn message_imprint(tstinfo: &[u8]) -> Option<(String, &[u8])> {
    let fields = raw_children(tstinfo)?;
    let imprint = *fields.get(2)?;
    ensure(imprint.first() == Some(&0x30))?;
    let parts = raw_children(imprint)?;
    let [alg, hash] = parts.as_slice() else {
        return None;
    };
    let alg = AlgorithmIdentifierOwned::from_der(alg).ok()?;
    let hash = OctetStringRef::from_der(hash).ok()?.as_bytes();
    Some((alg.oid.to_string(), hash))
}

/// Whether the PKCS#9 countersignature `cs` (the attribute value, a
/// SignerInfo) verifies, over slices of `cs` as it came:
/// - binding: the signed `messageDigest` equals the hash of `outer_sig` under
///   the countersignature's own digestAlgorithm;
/// - it carries exactly one `signingTime`, and it is `at_unix`;
/// - the signer, found by `sid` in `outer_bag` (the outer PKCS#7
///   certificates), signed the signed attributes and chains to `roots` at
///   `at_unix`.
pub fn verify_countersignature(
    cs: &[u8],
    outer_sig: &[u8],
    outer_bag: &[RawCert],
    at_unix: i64,
    roots: &[Certificate],
) -> bool {
    countersignature_checks(cs, outer_sig, outer_bag, at_unix, roots).is_some()
}

fn countersignature_checks(
    cs: &[u8],
    outer_sig: &[u8],
    outer_bag: &[RawCert],
    at_unix: i64,
    roots: &[Certificate],
) -> Option<()> {
    let si = SignerInfo::from_der(cs).ok()?;
    let attrs = si.signed_attrs.as_ref()?;
    let md = single_attr(attrs, OID_MESSAGE_DIGEST)?
        .decode_as::<OctetString>()
        .ok()?;
    ensure(tsa::digest(&si.digest_alg.oid.to_string(), outer_sig)? == md.as_bytes())?;
    let time = single_attr(attrs, OID_SIGNING_TIME)?.to_der().ok()?;
    ensure(parse_asn1_time(&time).ok()? == at_unix)?;
    signer_checks(&si, cs, outer_bag, at_unix, roots).map(|_| ())
}

/// The value of the one attribute `oid` in `attrs`, which must hold exactly
/// one value; `None` when it is absent, repeated or multi-valued.
pub(crate) fn single_attr<'s>(attrs: &'s Attributes, oid: &str) -> Option<&'s der::Any> {
    let mut found = attrs.iter().filter(|a| a.oid.to_string() == oid);
    let (Some(a), None) = (found.next(), found.next()) else {
        return None;
    };
    let mut values = a.values.iter();
    match (values.next(), values.next()) {
        (Some(v), None) => Some(v),
        _ => None,
    }
}

/// Signer candidates (certificates matching the sid) tried per SignerInfo. A
/// genuine bag has one; the cap bounds what padding the bag can cost.
const MAX_SIGNER_CANDIDATES: usize = 4;

/// The certificate in `bag` named by `si.sid` whose key verifies `si`'s
/// signature over the signed attributes and which chains to `roots` at
/// `at_unix`. Each certificate matching the sid is tried in wire order, so a
/// look-alike cannot shadow the genuine one. `si_der` is the SignerInfo as it
/// came, `si` its parse.
fn signer_checks<'b, 'a>(
    si: &SignerInfo,
    si_der: &[u8],
    bag: &'b [RawCert<'a>],
    at_unix: i64,
    roots: &[Certificate],
) -> Option<&'b RawCert<'a>> {
    let signed = signed_attrs_as_signed(si_der)?;
    let alg = si.signature_algorithm.oid.to_string();
    let digest = si.digest_alg.oid.to_string();
    tsa::find_signers(&si.sid, bag)
        .into_iter()
        .take(MAX_SIGNER_CANDIDATES)
        .find(|signer| {
            tsa::verify_sig(
                &alg,
                Some(&digest),
                &signer.cert().tbs_certificate.subject_public_key_info,
                &signed,
                si.signature.as_bytes(),
            ) && tsa::chain_ok(signer, bag, at_unix, roots)
        })
}

/// The bytes a SignerInfo's signature covers: its `[0] IMPLICIT signedAttrs`
/// exactly as they came, with the tag swapped for SET (0x31), per RFC 5652
/// 5.4. SignerInfo ::= SEQUENCE { version, sid, digestAlgorithm, [0]
/// signedAttrs, ... }.
pub(crate) fn signed_attrs_as_signed(si_der: &[u8]) -> Option<Vec<u8>> {
    let fields = raw_children(si_der)?;
    let attrs = *fields.get(3)?;
    ensure(attrs.first() == Some(&0xa0))?;
    let mut signed = attrs.to_vec();
    signed[0] = 0x31;
    Some(signed)
}

/// Parse the Microsoft attribute value: a ContentInfo wrapping SignedData whose
/// encapsulated content is a TSTInfo.
pub fn from_rfc3161_token(der: &[u8]) -> Result<TimestampInfo> {
    let sd = match token_signed_data(der) {
        Ok(sd) => sd,
        // A certificate choice `cms` cannot decode; see `der_repair`.
        Err(e) => crate::der_repair::drop_attribute_certificates(der)
            .and_then(|fixed| token_signed_data(&fixed).ok())
            .ok_or(e)?,
    };
    let econtent = sd
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or_else(|| anyhow!("timestamp token has no encapsulated content"))?;
    // `econtent.value()` has already stripped the OCTET STRING wrapper, so these
    // bytes are the TSTInfo SEQUENCE itself.
    let signed_at_unix = gen_time_from_tstinfo(econtent.value())?;
    Ok(TimestampInfo {
        signed_at_unix,
        authority: tsa_from_token(&sd),
        kind: TimestampKind::Rfc3161,
        verified: false,
    })
}

fn token_signed_data(der: &[u8]) -> Result<SignedData> {
    let ci = ContentInfo::from_der(der)?;
    Ok(SignedData::from_der(&ci.content.to_der()?)?)
}

/// Parse the PKCS#9 countersignature: a SignerInfo whose signed attributes
/// carry `signingTime`.
pub fn from_countersignature(der: &[u8]) -> Result<TimestampInfo> {
    let cs = SignerInfo::from_der(der)?;
    let attrs = cs
        .signed_attrs
        .as_ref()
        .ok_or_else(|| anyhow!("countersignature has no signed attributes"))?;
    let mut signed_at_unix = None;
    for a in attrs.iter() {
        if a.oid.to_string() == OID_SIGNING_TIME {
            let v = a
                .values
                .get(0)
                .ok_or_else(|| anyhow!("signingTime attribute is empty"))?
                .to_der()?;
            signed_at_unix = Some(parse_asn1_time(&v)?);
        }
    }
    let signed_at_unix =
        signed_at_unix.ok_or_else(|| anyhow!("countersignature carries no signingTime"))?;
    Ok(TimestampInfo {
        signed_at_unix,
        authority: org_from_sid(&cs.sid),
        kind: TimestampKind::Countersignature,
        verified: false,
    })
}

/// TSTInfo ::= SEQUENCE { version, policy, messageImprint, serialNumber,
/// genTime, ... }. Walk to the first GeneralizedTime rather than decoding the
/// whole structure: the fields before it are fixed, the ones after are five
/// optionals, and none of them is wanted here.
fn gen_time_from_tstinfo(der: &[u8]) -> Result<i64> {
    let mut outer = SliceReader::new(der)?;
    let seq: der::asn1::AnyRef = der::asn1::AnyRef::decode(&mut outer)?;
    let mut r = SliceReader::new(seq.value())?;
    while !r.is_finished() {
        let header = r.peek_header()?;
        let field: der::asn1::AnyRef = der::asn1::AnyRef::decode(&mut r)?;
        if header.tag == Tag::GeneralizedTime {
            return parse_generalized(field.value());
        }
    }
    Err(anyhow!("TSTInfo has no genTime"))
}

/// The token is signed by the authority, so its own signer certificate names
/// it. Selected through SignerInfo.sid for the same reason the main signature
/// is: the bag holds the chain, and its first entry is usually a CA.
fn tsa_from_token(sd: &SignedData) -> Option<String> {
    let sid = &first_signer(&sd.signer_infos)?.sid;
    let certs = sd.certificates.as_ref()?;
    for choice in certs.0.iter() {
        if let cms::cert::CertificateChoices::Certificate(c) = choice {
            if let SignerIdentifier::IssuerAndSerialNumber(ias) = sid {
                if c.tbs_certificate.issuer == ias.issuer
                    && c.tbs_certificate.serial_number == ias.serial_number
                {
                    return org_of(&c.tbs_certificate.subject);
                }
            }
        }
    }
    // A SubjectKeyIdentifier sid, or a token that ships no certificates. Both
    // are legal; the time is still good, so report it without a name.
    None
}

/// The organisation name of `name`, else its common name.
fn org_of(name: &x509_cert::name::Name) -> Option<String> {
    let name = name.to_string();
    extract_rdn(&name, "O").or_else(|| extract_rdn(&name, "CN"))
}

fn first_signer(infos: &SignerInfos) -> Option<&SignerInfo> {
    infos.0.iter().next()
}

/// The countersignature does not carry the authority's certificate, only a
/// reference to it. The issuer DN is the closest usable identity.
fn org_from_sid(sid: &SignerIdentifier) -> Option<String> {
    match sid {
        SignerIdentifier::IssuerAndSerialNumber(ias) => org_of(&ias.issuer),
        _ => None,
    }
}

/// `signingTime` is UTCTime on older signatures and GeneralizedTime on newer
/// ones. Both appear in the corpus.
fn parse_asn1_time(der: &[u8]) -> Result<i64> {
    let mut r = SliceReader::new(der)?;
    let header = r.peek_header()?;
    let any: der::asn1::AnyRef = der::asn1::AnyRef::decode(&mut r)?;
    match header.tag {
        Tag::UtcTime => parse_utc(any.value()),
        Tag::GeneralizedTime => parse_generalized(any.value()),
        other => Err(anyhow!("unexpected time tag {other:?}")),
    }
}

/// `YYMMDDHHMMSSZ`. The two-digit year follows RFC 5280: 00–49 is 20xx,
/// 50–99 is 19xx. Getting this wrong puts a 2024 signature in 1924, which
/// then reads as an expired certificate rather than a parsing bug.
fn parse_utc(bytes: &[u8]) -> Result<i64> {
    let s = std::str::from_utf8(bytes)?;
    if s.len() < 13 {
        return Err(anyhow!("UTCTime too short: {s}"));
    }
    let yy: i64 = s[0..2].parse()?;
    let year = if yy <= 49 { 2000 + yy } else { 1900 + yy };
    to_unix(year, &s[2..])
}

/// `YYYYMMDDHHMMSSZ`.
fn parse_generalized(bytes: &[u8]) -> Result<i64> {
    let s = std::str::from_utf8(bytes)?;
    if s.len() < 15 {
        return Err(anyhow!("GeneralizedTime too short: {s}"));
    }
    let year: i64 = s[0..4].parse()?;
    to_unix(year, &s[4..])
}

/// `rest` is `MMDDHHMMSS` with an optional trailing `Z`. Fractional seconds and
/// numeric offsets are legal ASN.1 and absent from every timestamp token seen;
/// they are rejected rather than guessed at.
fn to_unix(year: i64, rest: &str) -> Result<i64> {
    if rest.len() < 10 {
        return Err(anyhow!("truncated time: {rest}"));
    }
    let month: i64 = rest[0..2].parse()?;
    let day: i64 = rest[2..4].parse()?;
    let hour: i64 = rest[4..6].parse()?;
    let minute: i64 = rest[6..8].parse()?;
    let second: i64 = rest[8..10].parse()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(anyhow!("implausible date {year}-{month}-{day}"));
    }
    Ok(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

/// Days since 1970-01-01. Howard Hinnant's civil-date algorithm, which is exact
/// over the whole proleptic Gregorian range and needs no dependency.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    // Both fixtures are the timestamp attribute lifted out of a real signed
    // binary, so the parser is pinned against what signing tools actually emit
    // rather than against something hand-built to parse.
    const RFC3161: &[u8] = include_bytes!("../fixtures/ts-rfc3161.der");
    const COUNTERSIG: &[u8] = include_bytes!("../fixtures/ts-countersig.der");

    #[test]
    fn rfc3161_token_yields_time_and_authority() {
        let info = from_rfc3161_token(RFC3161).expect("parse token");
        // genTime 20260218003552Z
        assert_eq!(info.signed_at_unix, 1_771_374_952);
        assert_eq!(info.kind, TimestampKind::Rfc3161);
        assert_eq!(info.authority.as_deref(), Some("DigiCert, Inc."));
        assert!(!info.verified);
    }

    #[test]
    fn countersignature_yields_time_and_authority() {
        let info = from_countersignature(COUNTERSIG).expect("parse countersignature");
        // signingTime 240326121312Z, UTCTime with a two-digit year
        assert_eq!(info.signed_at_unix, 1_711_455_192);
        assert_eq!(info.kind, TimestampKind::Countersignature);
        assert_eq!(info.authority.as_deref(), Some("DigiCert, Inc."));
    }

    #[test]
    fn utctime_pivots_at_fifty() {
        // The RFC 5280 rule, and the reason it matters: 49 must not become 1949.
        assert_eq!(
            parse_utc(b"490101000000Z").unwrap(),
            to_unix(2049, "0101000000").unwrap()
        );
        assert_eq!(
            parse_utc(b"500101000000Z").unwrap(),
            to_unix(1950, "0101000000").unwrap()
        );
    }

    #[test]
    fn epoch_is_zero_and_a_known_date_is_right() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(parse_generalized(b"19700101000000Z").unwrap(), 0);
        // 2000-03-01, the day after the leap day the century rule nearly eats.
        assert_eq!(parse_generalized(b"20000301000000Z").unwrap(), 951_868_800);
    }

    #[test]
    fn a_token_carrying_an_attribute_certificate_still_parses() {
        // Microsoft Time-Stamp PCA 2010 tokens put a [1] (v1 attribute
        // certificate) entry next to the X.509 certificates; cms 0.2 has no
        // such choice. From Windows11InstallationAssistant.exe.
        let p7 = include_bytes!("../fixtures/ts/real-microsoft-rfc3161.p7");
        let info = crate::signature::from_pkcs7_der(p7).unwrap();
        let ts = info.timestamp.expect("timestamp parsed");
        // genTime 20250926070939.289Z
        assert_eq!(ts.signed_at_unix, 1_758_870_579);
        assert_eq!(ts.authority.as_deref(), Some("Microsoft Corporation"));
    }

    // ---- verification (fixtures/ts, see its README) ----

    fn fixture(name: &str) -> Vec<u8> {
        let p = format!("{}/fixtures/ts/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
    }

    fn timestamp_of(name: &str) -> TimestampInfo {
        crate::signature::from_pkcs7_der(&fixture(name))
            .unwrap()
            .timestamp
            .unwrap_or_else(|| panic!("{name}: no timestamp"))
    }

    /// The outer signer's unsigned attribute with `oid`.
    fn attr_of(p7: &[u8], oid: &str) -> Attribute {
        let (sig, _) = crate::pe::authenticode_signature(p7).unwrap();
        sig.signer_info()
            .unsigned_attrs
            .as_ref()
            .unwrap()
            .iter()
            .find(|a| a.oid.to_string() == oid)
            .unwrap_or_else(|| panic!("no {oid} attribute"))
            .clone()
    }

    /// The outer SignerInfo's signature value (content octets).
    fn outer_sig(p7: &[u8]) -> Vec<u8> {
        let (sig, _) = crate::pe::authenticode_signature(p7).unwrap();
        sig.signer_info().signature.as_bytes().to_vec()
    }

    #[test]
    fn real_fixtures_verify() {
        use TimestampKind::*;
        let digicert = Some("DigiCert, Inc.");
        let asseco = Some("Asseco Data Systems S.A.");
        let globalsign = Some("GlobalSign nv-sa");
        let microsoft = Some("Microsoft Corporation");
        let sectigo = Some("Sectigo Limited");
        for (name, at, authority, kind) in [
            (
                "real-certum-countersig.p7",
                1_793_102_892,
                asseco,
                Countersignature,
            ),
            ("real-certum-rfc3161.p7", 1_792_405_695, asseco, Rfc3161),
            (
                "real-digicert-countersig.p7",
                1_711_455_192,
                digicert,
                Countersignature,
            ),
            ("real-digicert-rfc3161.p7", 1_771_374_952, digicert, Rfc3161),
            (
                "real-globalsign-countersig.p7",
                1_786_045_502,
                globalsign,
                Countersignature,
            ),
            (
                "real-globalsign-rfc3161.p7",
                1_794_445_809,
                globalsign,
                Rfc3161,
            ),
            (
                "real-microsoft-rfc3161-2020.p7",
                1_790_628_385,
                microsoft,
                Rfc3161,
            ),
            (
                "real-microsoft-rfc3161.p7",
                1_758_870_579,
                microsoft,
                Rfc3161,
            ),
            (
                "real-sectigo-countersig.p7",
                1_786_687_147,
                sectigo,
                Countersignature,
            ),
            ("real-sectigo-rfc3161.p7", 1_794_599_414, sectigo, Rfc3161),
            (
                "real-sslcom-rfc3161.p7",
                1_795_105_833,
                Some("SSL Corp"),
                Rfc3161,
            ),
        ] {
            let ts = timestamp_of(name);
            assert!(ts.verified, "{name}: not verified");
            assert_eq!(ts.signed_at_unix, at, "{name}");
            assert_eq!(ts.authority.as_deref(), authority, "{name}");
            assert_eq!(ts.kind, kind, "{name}");
        }
    }

    #[test]
    fn attacks_do_not_verify() {
        for name in [
            "forged-own-tsa.p7",
            "moved-token.p7",
            "sig-flipped.p7",
            "tstinfo-flipped.p7",
        ] {
            let ts = timestamp_of(name);
            assert!(!ts.verified, "{name}: verified");
        }
    }

    #[test]
    fn forged_token_fails_only_on_its_root() {
        // Anchored at the fake "DigiCert Trusted Root G4" it ships in its own
        // bag, the forged token verifies: binding and signature hold, and it
        // is the pinned root key alone that rejects it.
        let p7 = fixture("forged-own-tsa.p7");
        let token = attr_of(&p7, OID_MS_TIMESTAMP);
        let value = token.values.get(0).unwrap().to_der().unwrap();
        let fake_root: Vec<Certificate> = tsa::signed_data_certs(&value)
            .iter()
            .filter(|c| c.cert().tbs_certificate.subject == c.cert().tbs_certificate.issuer)
            .map(|c| c.cert().clone())
            .collect();
        assert_eq!(fake_root.len(), 1);
        let sig = outer_sig(&p7);
        assert!(select([&token], &sig, &[], &fake_root).unwrap().verified);
        assert!(
            !select([&token], &sig, &[], tsa::pinned_roots())
                .unwrap()
                .verified
        );
    }

    #[test]
    fn test_pki_tokens_verify_only_when_sound() {
        let rsa_root = [Certificate::from_der(&fixture("test-tsa-root.der")).unwrap()];
        let ec_root = [Certificate::from_der(&fixture("test-ecdsa-root.der")).unwrap()];
        for (name, roots, ok) in [
            ("test-good.p7", &rsa_root, true),
            ("test-ecdsa.p7", &ec_root, true),
            ("test-good.p7", &ec_root, false),
            ("test-no-eku.p7", &rsa_root, false),
            ("test-expired.p7", &rsa_root, false),
        ] {
            let p7 = fixture(name);
            let token = attr_of(&p7, OID_MS_TIMESTAMP);
            let ts = select([&token], &outer_sig(&p7), &[], roots).unwrap();
            assert_eq!(ts.verified, ok, "{name}");
        }
        // Through the production path the pinned roots apply: unverified.
        assert!(!timestamp_of("test-good.p7").verified);
    }

    /// A TLV with a DER length.
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let n = content.len();
        if n < 0x80 {
            out.push(n as u8);
        } else {
            let bytes = n.to_be_bytes();
            let skip = bytes.iter().take_while(|&&x| x == 0).count();
            out.push(0x80 | (bytes.len() - skip) as u8);
            out.extend_from_slice(&bytes[skip..]);
        }
        out.extend_from_slice(content);
        out
    }

    /// `token` (ContentInfo { SignedData }) with `extra` inserted into its
    /// certificates at wire position `at`; every other byte as it was.
    fn splice_cert(token: &[u8], extra: &[u8], at: usize) -> Vec<u8> {
        let top = raw_children(token).unwrap();
        let sd = raw_children(top[1]).unwrap()[0];
        let kids = raw_children(sd).unwrap();
        let mut sd_content = Vec::new();
        for k in &kids {
            if k[0] == 0xa0 {
                let mut certs: Vec<&[u8]> = raw_children(k).unwrap();
                certs.insert(at, extra);
                sd_content.extend(tlv(0xa0, &certs.concat()));
            } else {
                sd_content.extend_from_slice(k);
            }
        }
        let explicit = tlv(0xa0, &tlv(0x30, &sd_content));
        tlv(0x30, &[top[0], &explicit[..]].concat())
    }

    #[test]
    fn authority_comes_from_the_certificate_that_verified() {
        // A junk certificate with the signer's issuer and serial but another
        // subject (and a now-wrong signature), spliced into a genuine token.
        // `cms` sorts the bag into DER order, the wire order is untouched, so
        // a name taken from "the first match" could come from the junk one.
        use std::str::FromStr;
        let p7 = fixture("real-digicert-rfc3161.p7");
        let attr = attr_of(&p7, OID_MS_TIMESTAMP);
        let token = attr.values.get(0).unwrap().to_der().unwrap();
        let bag = tsa::signed_data_certs(&token);
        let sd = token_signed_data(&token).unwrap();
        let sid = &sd.signer_infos.0.get(0).unwrap().sid;
        let SignerIdentifier::IssuerAndSerialNumber(ias) = sid else {
            panic!("sid")
        };
        let pos = bag
            .iter()
            .position(|c| {
                c.cert().tbs_certificate.issuer == ias.issuer
                    && c.cert().tbs_certificate.serial_number == ias.serial_number
            })
            .unwrap();
        let mut junk = bag[pos].cert().clone();
        junk.tbs_certificate.subject = x509_cert::name::Name::from_str("O=Anything").unwrap();
        let junk = junk.to_der().unwrap();
        let sig = outer_sig(&p7);
        let roots = tsa::pinned_roots();
        // After the genuine signer on the wire, and before it.
        for at in [pos + 1, pos] {
            let spliced = splice_cert(&token, &junk, at);
            // Precondition: in the parsed (DER-sorted) bag the junk comes first.
            let parsed = token_signed_data(&spliced).unwrap();
            let first = parsed
                .certificates
                .unwrap()
                .0
                .iter()
                .find_map(|c| match c {
                    cms::cert::CertificateChoices::Certificate(c)
                        if c.tbs_certificate.serial_number == ias.serial_number =>
                    {
                        Some(c.tbs_certificate.subject.to_string())
                    }
                    _ => None,
                })
                .unwrap();
            assert_eq!(first, "O=Anything");
            let attr = Attribute {
                oid: attr.oid,
                values: vec![der::Any::from_der(&spliced).unwrap()]
                    .try_into()
                    .unwrap(),
            };
            let ts = select([&attr], &sig, &[], roots).unwrap();
            assert!(ts.verified, "junk at {at}");
            assert_eq!(
                ts.authority.as_deref(),
                Some("DigiCert, Inc."),
                "junk at {at}"
            );
        }
    }

    #[test]
    fn real_timestamps_need_their_roots_and_bag() {
        // The same genuine attributes, with nothing to anchor them: unverified.
        let p7 = fixture("real-digicert-rfc3161.p7");
        let token = attr_of(&p7, OID_MS_TIMESTAMP);
        let ts = select([&token], &outer_sig(&p7), &[], &[]).unwrap();
        assert!(!ts.verified);
        // A countersignature's signer is in the outer bag; without it, no.
        let p7 = fixture("real-sectigo-countersig.p7");
        let cs = attr_of(&p7, OID_COUNTERSIGNATURE);
        let ts = select([&cs], &outer_sig(&p7), &[], crate::tsa::pinned_roots()).unwrap();
        assert!(!ts.verified);
    }

    #[test]
    fn second_attribute_verifies_when_first_does_not() {
        // forged-own-tsa.p7 is real-digicert-rfc3161.p7 with the token
        // swapped, so the genuine token binds to its outer signature.
        let p7 = fixture("forged-own-tsa.p7");
        let forged = attr_of(&p7, OID_MS_TIMESTAMP);
        let real = attr_of(&fixture("real-digicert-rfc3161.p7"), OID_MS_TIMESTAMP);
        let sig = outer_sig(&p7);
        let bag = crate::tsa::signed_data_certs(&p7);
        let roots = crate::tsa::pinned_roots();
        // The forged one parses (so it would be the fallback) and is first.
        let alone = select([&forged], &sig, &bag, roots).unwrap();
        assert!(!alone.verified);
        let ts = select([&forged, &real], &sig, &bag, roots).unwrap();
        assert!(ts.verified);
        assert_eq!(ts.authority.as_deref(), Some("DigiCert, Inc."));
        // The same through a real attribute set, in whatever order DER sorts.
        let attrs = Attributes::try_from(vec![forged, real]).unwrap();
        let ts = from_unsigned_attrs(Some(&attrs), &sig, &bag, roots).unwrap();
        assert!(ts.verified);
    }

    #[test]
    fn only_the_first_four_parsed_values_are_verified() {
        let p7 = fixture("forged-own-tsa.p7");
        let forged = attr_of(&p7, OID_MS_TIMESTAMP);
        let real = attr_of(&fixture("real-digicert-rfc3161.p7"), OID_MS_TIMESTAMP);
        let sig = outer_sig(&p7);
        let bag = crate::tsa::signed_data_certs(&p7);
        let roots = crate::tsa::pinned_roots();
        let three = [&forged, &forged, &forged, &real];
        assert!(select(three, &sig, &bag, roots).unwrap().verified);
        let four = [&forged, &forged, &forged, &forged, &real];
        assert!(!select(four, &sig, &bag, roots).unwrap().verified);
    }

    #[test]
    fn broken_first_attribute_does_not_stop_the_search() {
        let p7 = fixture("real-digicert-rfc3161.p7");
        let real = attr_of(&p7, OID_MS_TIMESTAMP);
        let empty = Attribute {
            oid: real.oid,
            values: Default::default(),
        };
        let garbage = Attribute {
            oid: real.oid,
            values: vec![der::Any::new(Tag::Sequence, vec![0x05, 0x00]).unwrap()]
                .try_into()
                .unwrap(),
        };
        let sig = outer_sig(&p7);
        let bag = crate::tsa::signed_data_certs(&p7);
        let roots = crate::tsa::pinned_roots();
        let ts = select([&empty, &garbage, &real], &sig, &bag, roots).unwrap();
        assert!(ts.verified);
        // An empty SET sorts before the token, so a parsed set has it first too.
        let attrs = Attributes::try_from(vec![real, empty.clone()]).unwrap();
        assert_eq!(attrs.iter().next(), Some(&empty));
        let ts = from_unsigned_attrs(Some(&attrs), &sig, &bag, roots).unwrap();
        assert!(ts.verified);
    }

    #[test]
    fn lone_attribute_values_without_an_outer_signature_do_not_verify() {
        // ts-rfc3161.der / ts-countersig.der are attribute values without the
        // signature they were bound to: they parse, and cannot verify.
        let roots = crate::tsa::pinned_roots();
        for (oid, value) in [
            (OID_MS_TIMESTAMP, RFC3161),
            (OID_COUNTERSIGNATURE, COUNTERSIG),
        ] {
            let attr = Attribute {
                oid: oid.parse().unwrap(),
                values: vec![der::Any::from_der(value).unwrap()].try_into().unwrap(),
            };
            let ts = select([&attr], &[], &[], roots).expect("parses");
            assert!(!ts.verified, "{oid}");
        }
    }

    #[test]
    fn a_malformed_token_is_absent_rather_than_fatal() {
        assert!(from_rfc3161_token(b"not der at all").is_err());
        assert!(from_countersignature(&[0x30, 0x00]).is_err());
    }
}
