//! Sanity check on the timestamp fixtures (fixtures/ts): every blob, real or
//! tampered, is a PKCS#7 the parser reads, with a timestamp it can date. The
//! tampered ones must fail verification, not parsing, or they test nothing.
use signalscreen_checker::signature::from_pkcs7_der;

#[test]
fn every_fixture_parses_and_has_a_time() {
    let dir = format!("{}/fixtures/ts", env!("CARGO_MANIFEST_DIR"));
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "p7"))
        .collect();
    names.sort();
    // 11 real blobs + 4 attacks + 4 test-PKI blobs.
    assert!(names.len() >= 19, "only {} fixtures", names.len());
    for p in &names {
        let bytes = std::fs::read(p).unwrap();
        let info = from_pkcs7_der(&bytes)
            .unwrap_or_else(|e| panic!("{}: does not parse: {e}", p.display()));
        assert!(
            info.timestamp.is_some(),
            "{}: no timestamp parsed",
            p.display()
        );
    }
}

mod outer_signer {
    use der::asn1::OctetString;
    use der::{Decode, Encode};
    use signalscreen_checker::signature::from_pkcs7_der;
    use signalscreen_checker::tsa::{self, raw_children};

    fn base() -> Vec<u8> {
        let p = format!(
            "{}/fixtures/ts/real-digicert-rfc3161.p7",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read(p).unwrap()
    }

    /// Where `inner` (a subslice of `outer`) starts in `outer`.
    fn offset(outer: &[u8], inner: &[u8]) -> usize {
        inner.as_ptr() as usize - outer.as_ptr() as usize
    }

    /// The SpcIndirectDataContent SEQUENCE: encapContentInfo -> [0] -> SEQUENCE.
    fn spc(p7: &[u8]) -> &[u8] {
        let sd = tsa::raw_signed_data(p7).unwrap();
        let encap = raw_children(sd.encap).unwrap();
        raw_children(encap[1]).unwrap()[0]
    }

    /// The hash value inside SpcIndirectDataContent's DigestInfo
    /// (SpcIndirectDataContent ::= SEQUENCE { data, messageDigest DigestInfo }).
    fn file_digest_range(p7: &[u8]) -> std::ops::Range<usize> {
        let digest_info = raw_children(spc(p7)).unwrap()[1];
        let octets = raw_children(digest_info).unwrap()[1];
        let value = OctetString::from_der(octets).unwrap();
        let len = value.as_bytes().len();
        let end = offset(p7, octets) + octets.len();
        end - len..end
    }

    /// The content octets of the outer SignerInfo's signed `messageDigest`.
    fn message_digest_range(p7: &[u8]) -> std::ops::Range<usize> {
        let sd = tsa::raw_signed_data(p7).unwrap();
        let si = raw_children(sd.signer_infos).unwrap()[0];
        let attrs = raw_children(si).unwrap()[3];
        for a in raw_children(attrs).unwrap() {
            let kids = raw_children(a).unwrap();
            let oid = der::asn1::ObjectIdentifier::from_der(kids[0]).unwrap();
            if oid.to_string() == "1.2.840.113549.1.9.4" {
                let v = raw_children(kids[1]).unwrap()[0];
                let n = OctetString::from_der(v).unwrap().as_bytes().len();
                let end = offset(p7, v) + v.len();
                return end - n..end;
            }
        }
        panic!("no messageDigest");
    }

    /// SHA-256 of the content octets of the TLV `t` (no tag, no length).
    fn content_hash(t: &[u8]) -> Vec<u8> {
        use sha2::Digest;
        let mut r = der::SliceReader::new(t).unwrap();
        let h = der::Header::decode(&mut r).unwrap();
        let hdr = usize::try_from(h.encoded_len().unwrap()).unwrap();
        sha2::Sha256::digest(&t[hdr..]).to_vec()
    }

    #[test]
    fn the_genuine_blob_verifies() {
        let p7 = base();
        // Authenticode's messageDigest is over SpcIndirectDataContent's
        // content octets, not its tag and length.
        assert_eq!(content_hash(spc(&p7)), p7[message_digest_range(&p7)]);
        let info = from_pkcs7_der(&p7).unwrap();
        assert!(info.timestamp.unwrap().verified);
    }

    #[test]
    fn a_changed_file_digest_is_not_verified() {
        // A genuine token kept on a signature whose SpcIndirectData now names
        // another file: the signed messageDigest no longer matches.
        let mut p7 = base();
        let r = file_digest_range(&p7);
        p7[r.end - 1] ^= 0x01;
        let info = from_pkcs7_der(&p7).unwrap();
        let ts = info.timestamp.unwrap();
        assert!(!ts.verified, "{ts:?}");
    }

    #[test]
    fn a_changed_file_digest_with_a_matching_message_digest_is_not_verified() {
        // The same, with messageDigest rewritten to match: now the signer's
        // signature over the signed attributes breaks.
        let mut p7 = base();
        let r = file_digest_range(&p7);
        p7[r.end - 1] ^= 0x01;
        let new_md = content_hash(spc(&p7));
        let m = message_digest_range(&p7);
        assert_eq!(m.len(), new_md.len());
        p7[m].copy_from_slice(&new_md);
        let info = from_pkcs7_der(&p7).unwrap();
        let ts = info.timestamp.unwrap();
        assert!(!ts.verified, "{ts:?}");
    }
}
