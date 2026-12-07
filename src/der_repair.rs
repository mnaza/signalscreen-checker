//! Byte-level repair of a PKCS#7 blob that strict DER rejects but Windows accepts.
//!
//! Some signers (Azure Trusted Signing, seen on LocalSend 1.18.2) put the same
//! certificate into `SignedData.certificates` twice. DER forbids equal elements
//! in a SET OF, so `der` refuses the whole SignedData and the file would get no
//! report at all. Dropping the repeat changes nothing that is signed: the
//! certificates set sits outside both the signed attributes and the image hash.

/// One TLV: tag byte, header length, content length. Low tag numbers and
/// definite lengths only — which is all DER allows here.
fn tlv(b: &[u8]) -> Option<(u8, usize, usize)> {
    let tag = *b.first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let first = *b.get(1)? as usize;
    let (hdr, len) = if first < 0x80 {
        (2, first)
    } else {
        let n = first & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *b.get(2 + i)? as usize;
        }
        (2 + n, len)
    };
    (b.len() >= hdr + len).then_some((tag, hdr, len))
}

/// The TLVs laid end to end in `b`, as whole slices.
fn children(mut b: &[u8]) -> Option<Vec<&[u8]>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let (_, hdr, len) = tlv(b)?;
        out.push(&b[..hdr + len]);
        b = &b[hdr + len..];
    }
    Some(out)
}

fn encode(tag: u8, content: &[u8]) -> Vec<u8> {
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

/// `ContentInfo { OID, [0] { SignedData { …, [0] certificates, … } } }` with
/// repeated certificates dropped, first occurrence kept. `None` when the blob
/// does not have that shape or holds no repeat, so callers keep the original
/// error.
pub fn dedupe_certificates(p7: &[u8]) -> Option<Vec<u8>> {
    filter_certificates(p7, |cert, kept| !kept.contains(&cert))
}

/// The same ContentInfo with every `CertificateChoices` entry that `cms` 0.2
/// cannot decode dropped: it knows an X.509 certificate and `[3] other`, but
/// not `[0]` extendedCertificate or the `[1]`/`[2]` attribute certificates.
/// Microsoft Time-Stamp PCA 2010 tokens carry a `[1]`. The certificates set is
/// outside what the token signs, so the time and the signature are unchanged.
/// `None` when nothing was dropped.
pub fn drop_attribute_certificates(p7: &[u8]) -> Option<Vec<u8>> {
    filter_certificates(p7, |cert, _| {
        matches!(cert.first(), Some(0x30) | Some(0xa3))
    })
}

/// Rebuild the ContentInfo keeping the certificates for which `keep(cert,
/// kept_so_far)` holds. `None` when the shape is wrong or nothing was dropped.
fn filter_certificates(
    p7: &[u8],
    mut keep: impl FnMut(&[u8], &[&[u8]]) -> bool,
) -> Option<Vec<u8>> {
    let (0x30, hdr, len) = tlv(p7)? else {
        return None;
    };
    let ci = children(&p7[hdr..hdr + len])?;
    let [oid, explicit] = ci.as_slice() else {
        return None;
    };
    let (0xa0, ehdr, elen) = tlv(explicit)? else {
        return None;
    };
    let (0x30, shdr, slen) = tlv(&explicit[ehdr..ehdr + elen])? else {
        return None;
    };
    let sd_bytes = &explicit[ehdr + shdr..ehdr + shdr + slen];

    let mut removed = false;
    let mut sd = Vec::new();
    for field in children(sd_bytes)? {
        let (tag, fhdr, flen) = tlv(field)?;
        if tag != 0xa0 {
            sd.extend_from_slice(field);
            continue;
        }
        let mut kept: Vec<&[u8]> = Vec::new();
        for cert in children(&field[fhdr..fhdr + flen])? {
            if keep(cert, &kept) {
                kept.push(cert);
            } else {
                removed = true;
            }
        }
        sd.extend(encode(0xa0, &kept.concat()));
    }
    if !removed {
        return None;
    }
    let explicit = encode(0xa0, &encode(0x30, &sd));
    Some(encode(0x30, &[*oid, explicit.as_slice()].concat()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_round_trip_across_the_long_form_boundary() {
        for n in [0usize, 0x7f, 0x80, 0xff, 0x100, 0x1_0000] {
            let content = vec![0u8; n];
            let enc = encode(0x30, &content);
            assert_eq!(tlv(&enc), Some((0x30, enc.len() - n, n)), "{n}");
        }
    }

    #[test]
    fn a_blob_without_repeats_is_left_alone() {
        let set = encode(0xa0, &[encode(0x02, &[1]), encode(0x02, &[2])].concat());
        let sd = encode(0x30, &[encode(0x02, &[1]), set].concat());
        let p7 = encode(0x30, &[encode(0x06, &[1]), encode(0xa0, &sd)].concat());
        assert_eq!(dedupe_certificates(&p7), None);
    }

    #[test]
    fn only_the_repeat_is_dropped() {
        let (a, b) = (encode(0x02, &[1]), encode(0x02, &[2]));
        let wrap = |certs: &[&Vec<u8>]| {
            let set = encode(
                0xa0,
                &certs
                    .iter()
                    .map(|c| c.as_slice())
                    .collect::<Vec<_>>()
                    .concat(),
            );
            let sd = encode(0x30, &[encode(0x02, &[1]), set, encode(0x31, &[])].concat());
            encode(0x30, &[encode(0x06, &[1]), encode(0xa0, &sd)].concat())
        };
        assert_eq!(
            dedupe_certificates(&wrap(&[&a, &b, &a])),
            Some(wrap(&[&a, &b]))
        );
    }

    #[test]
    fn attribute_certificates_are_dropped_and_x509_and_other_kept() {
        let (x509, v1attr, other) = (encode(0x30, &[1]), encode(0xa1, &[2]), encode(0xa3, &[3]));
        let wrap = |certs: &[&Vec<u8>]| {
            let set = encode(
                0xa0,
                &certs
                    .iter()
                    .map(|c| c.as_slice())
                    .collect::<Vec<_>>()
                    .concat(),
            );
            let sd = encode(0x30, &[encode(0x02, &[1]), set, encode(0x31, &[])].concat());
            encode(0x30, &[encode(0x06, &[1]), encode(0xa0, &sd)].concat())
        };
        assert_eq!(
            drop_attribute_certificates(&wrap(&[&x509, &v1attr, &other])),
            Some(wrap(&[&x509, &other]))
        );
        assert_eq!(drop_attribute_certificates(&wrap(&[&x509, &other])), None);
    }
}
