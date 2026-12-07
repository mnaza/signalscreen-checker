use der::Decode;
use signalscreen_checker::revocation::{self, CrlSource, NoCrl, Revocation};
use signalscreen_checker::{analyze, analyze_with};
use x509_cert::Certificate;

#[test]
fn unsigned_file_grades_f() {
    let data = std::fs::read("fixtures/unsigned.exe").unwrap();
    let r = analyze("unsigned.exe", &data, 0).unwrap();
    assert_eq!(r.grade, 'F');
    assert!(!r.signature.present);
}

#[test]
fn selfsigned_no_timestamp_is_penalized() {
    let data = std::fs::read("fixtures/selfsigned-sha256.exe").unwrap();
    let r = analyze("selfsigned-sha256.exe", &data, 0).unwrap();
    assert!(r.signature.present);
    assert_eq!(r.signature.digest_algo, "SHA-256");
    // self-signed (-40) + no timestamp (-40) => 20 => F
    assert!(r.score <= 60, "score was {}", r.score);
    assert!(r.checks.iter().any(|c| c.id == "chain"));
    let cert = r.certificate.expect("cert summary");
    assert_eq!(cert.subject_o.as_deref(), Some("SignalScreen Test"));
}

#[test]
fn intact_signed_file_reports_a_verified_image_hash() {
    let data = std::fs::read("fixtures/selfsigned-sha256.exe").unwrap();
    let r = analyze("selfsigned-sha256.exe", &data, 0).unwrap();
    assert_eq!(r.signature.image_hash, "verified");
    let sig = r.checks.iter().find(|c| c.id == "signature").unwrap();
    assert_eq!(format!("{:?}", sig.status), "Pass");
}

#[test]
fn tampered_signed_file_grades_f() {
    // Alter a byte in the Authenticode-hashed region (DOS header, loader-ignored):
    // the file still parses as a signed PE, but the bytes no longer match the
    // signed digest, so the signature is invalid — an outright F.
    let mut data = std::fs::read("fixtures/selfsigned-sha256.exe").unwrap();
    data[2] ^= 0xff;
    let r = analyze("tampered.exe", &data, 0).unwrap();
    assert_eq!(r.grade, 'F');
    assert_eq!(r.signature.image_hash, "mismatch");
    assert!(!r.signature.valid);
    let sig = r.checks.iter().find(|c| c.id == "signature").unwrap();
    assert_eq!(format!("{:?}", sig.status), "Fail");
}

#[test]
fn a_file_impersonating_another_publisher_is_refused_a_probe() {
    let data = std::fs::read("fixtures/selfsigned-sha256.exe").unwrap();
    let mut r = analyze("setup.exe", &data, 1_700_000_000).unwrap();
    assert_eq!(r.probe_refusal(), None, "an ordinary file is probed");
    r.checks.push(signalscreen_checker::checks::CheckResult {
        id: "publisher".into(),
        status: signalscreen_checker::checks::Status::Fail,
        detail: "names Microsoft Corporation, signed by 1090 Fishing Mapp Oy".into(),
    });
    let why = r.probe_refusal().expect("refused");
    assert!(why.contains("Microsoft Corporation"), "{why}");
    assert!(why.contains("does not run live probes"), "{why}");
}

#[test]
fn analyze_with_no_cdp_is_neutral() {
    let data = std::fs::read("fixtures/selfsigned-sha256.exe").unwrap();
    let a = analyze("s.exe", &data, 0).unwrap();
    let b = analyze_with("s.exe", &data, 0, &NoCrl).unwrap();
    assert_eq!((a.score, a.grade), (b.score, b.grade));
    let c = b.checks.iter().find(|c| c.id == "revocation").unwrap();
    assert_eq!(format!("{:?}", c.status), "Pass");
    assert!(
        c.detail.contains("no CRL distribution point"),
        "{}",
        c.detail
    );
    let cert = b.certificate.unwrap();
    assert!(cert.der_b64.is_some());
    assert_eq!(
        cert.revocation,
        Some(Revocation::NotChecked {
            why: "no CRL distribution point".into()
        })
    );
}

#[test]
fn unsigned_file_has_no_revocation_check() {
    let data = std::fs::read("fixtures/unsigned.exe").unwrap();
    let r = analyze("unsigned.exe", &data, 0).unwrap();
    assert!(r.checks.iter().all(|c| c.id != "revocation"));
}

const NOW: i64 = 1795305600;

fn fx(name: &str) -> Vec<u8> {
    std::fs::read(format!("fixtures/crl/{name}")).unwrap()
}
fn cert(name: &str) -> Certificate {
    Certificate::from_der(&fx(name)).unwrap()
}

struct Fake(Vec<(&'static str, Vec<u8>)>);
impl CrlSource for Fake {
    fn crl(&self, url: &str) -> Option<Vec<u8>> {
        self.0
            .iter()
            .find(|(u, _)| *u == url)
            .map(|(_, b)| b.clone())
    }
}

const URL1: &str = "http://crl.example-ca.test/ca.crl";
const URL2: &str = "http://crl.sectigo.com/test.crl";

#[test]
fn second_cdp_url_is_used_when_first_fails() {
    let src = Fake(vec![(URL2, fx("ca.crl"))]);
    let r = revocation::check(&cert("leaf-revoked.der"), Some(&cert("ca.der")), &src, NOW);
    assert!(matches!(r, Revocation::Revoked { .. }), "{r:?}");
}

#[test]
fn check_reasons_for_missing_crl_and_missing_cdp() {
    let r = revocation::check(
        &cert("leaf-revoked.der"),
        Some(&cert("ca.der")),
        &NoCrl,
        NOW,
    );
    assert_eq!(
        r,
        Revocation::NotChecked {
            why: "CRL not available".into()
        }
    );
    let r = revocation::check(&cert("ca.der"), None, &NoCrl, NOW);
    assert_eq!(
        r,
        Revocation::NotChecked {
            why: "no CRL distribution point".into()
        }
    );
}

#[test]
fn check_keeps_last_reason_when_every_url_is_unusable() {
    let src = Fake(vec![(URL1, fx("ca-badsig.crl")), (URL2, b"junk".to_vec())]);
    let r = revocation::check(&cert("leaf-revoked.der"), Some(&cert("ca.der")), &src, NOW);
    assert_eq!(
        r,
        Revocation::NotChecked {
            why: "unreadable CRL".into()
        }
    );
}

#[test]
fn a_crl_for_another_distribution_point_is_not_trusted_for_this_one() {
    // Validly signed partition CRL served at the leaf's URL: not a Good.
    let src = Fake(vec![(URL1, fx("ca-idp-other-url.crl"))]);
    let r = revocation::check(&cert("leaf-good.der"), Some(&cert("ca.der")), &src, NOW);
    assert_eq!(
        r,
        Revocation::NotChecked {
            why: "CRL is for another distribution point".into()
        }
    );
    // ...and the next URL is still tried.
    let src = Fake(vec![
        (URL1, fx("ca-idp-other-url.crl")),
        (URL2, fx("ca.crl")),
    ]);
    let r = revocation::check(&cert("leaf-revoked.der"), Some(&cert("ca.der")), &src, NOW);
    assert!(matches!(r, Revocation::Revoked { .. }), "{r:?}");
}

#[test]
fn a_crl_whose_distribution_point_matches_its_url_is_used() {
    let src = Fake(vec![(URL1, fx("ca-idp-url.crl"))]);
    let r = revocation::check(&cert("leaf-revoked.der"), Some(&cert("ca.der")), &src, NOW);
    assert!(matches!(r, Revocation::Revoked { .. }), "{r:?}");
}

#[test]
fn a_crl_with_a_relative_distribution_point_name_is_not_trusted() {
    let src = Fake(vec![(URL1, fx("ca-idp-relative.crl"))]);
    let r = revocation::check(&cert("leaf-good.der"), Some(&cert("ca.der")), &src, NOW);
    assert_eq!(
        r,
        Revocation::NotChecked {
            why: "CRL is for another distribution point".into()
        }
    );
}

#[test]
fn publisher_message_wins_over_revocation() {
    let data = std::fs::read("fixtures/selfsigned-sha256.exe").unwrap();
    let mut r = analyze("setup.exe", &data, 1_700_000_000).unwrap();
    for (id, detail) in [
        ("revocation", "revoked thing"),
        ("publisher", "names Microsoft"),
    ] {
        r.checks.push(signalscreen_checker::checks::CheckResult {
            id: id.into(),
            status: signalscreen_checker::checks::Status::Fail,
            detail: detail.into(),
        });
    }
    let why = r.probe_refusal().unwrap();
    assert!(why.contains("names Microsoft"), "{why}");
    assert!(why.contains("another publisher"), "{why}");
}

mod recheck {
    use base64::Engine;
    use signalscreen_checker::report::{Report, TimestampFormat, TimestampSummary};
    use signalscreen_checker::revocation::{CrlSource, Revocation};
    use signalscreen_checker::{analyze, recheck_revocation};

    const NOW: i64 = 1795305600;

    struct Fixed;
    impl CrlSource for Fixed {
        fn crl(&self, _url: &str) -> Option<Vec<u8>> {
            Some(std::fs::read("fixtures/crl/ca.crl").unwrap())
        }
    }

    fn b64(path: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(std::fs::read(path).unwrap())
    }

    /// A stored report whose signer is `leaf` (fixtures/crl), issued by ca.der.
    fn stored(leaf: &str) -> Report {
        let data = std::fs::read("fixtures/selfsigned-sha256.exe").unwrap();
        let mut r = analyze("s.exe", &data, NOW).unwrap();
        let cert = r.certificate.as_mut().unwrap();
        cert.der_b64 = Some(b64(&format!("fixtures/crl/{leaf}")));
        cert.issuer_der_b64 = Some(b64("fixtures/crl/ca.der"));
        r
    }

    fn rev(r: &Report) -> &signalscreen_checker::checks::CheckResult {
        r.checks.iter().find(|c| c.id == "revocation").unwrap()
    }

    #[test]
    fn a_self_signed_signer_has_no_separate_issuer_embedded() {
        let data = std::fs::read("fixtures/selfsigned-sha256.exe").unwrap();
        let r = analyze("s.exe", &data, NOW).unwrap();
        let cert = r.certificate.unwrap();
        // pick_issuer never returns the leaf itself.
        assert!(cert.der_b64.is_some());
        assert_eq!(cert.issuer_der_b64, None);
    }

    #[test]
    fn a_revoked_signer_fails_grades_f_and_is_refused_a_probe() {
        let mut r = stored("leaf-revoked.der");
        assert_eq!(r.probe_refusal(), None);
        recheck_revocation(&mut r, &Fixed, NOW);
        assert_eq!(format!("{:?}", rev(&r).status), "Fail");
        assert_eq!(
            rev(&r).detail,
            "Signing certificate was revoked by its CA on 2026-09-09 (keyCompromise). The signature has no timestamp from before that date, so Windows treats it as invalid."
        );
        assert_eq!((r.score, r.grade), (0, 'F'));
        assert_eq!(
            r.certificate.as_ref().unwrap().revocation,
            Some(Revocation::Revoked {
                at_unix: 1788912000,
                reason: Some("keyCompromise".into())
            })
        );
        let why = r.probe_refusal().expect("refused");
        assert!(why.contains("revoked certificate"), "{why}");
        assert_eq!(r.checks.iter().filter(|c| c.id == "revocation").count(), 1);
    }

    /// Fixed, plus ca.der at any AIA caIssuers URL.
    struct WithAia;
    impl CrlSource for WithAia {
        fn crl(&self, url: &str) -> Option<Vec<u8>> {
            Fixed.crl(url)
        }
        fn ca_issuer(&self, _url: &str) -> Option<Vec<u8>> {
            Some(std::fs::read("fixtures/crl/ca.der").unwrap())
        }
    }

    #[test]
    fn a_stripped_or_twin_issuer_is_found_through_aia_and_still_refused() {
        for bundled in [None, Some(b64("fixtures/crl/ca-twin.der"))] {
            let mut r = stored("leaf-revoked.der");
            r.certificate.as_mut().unwrap().issuer_der_b64 = bundled;
            recheck_revocation(&mut r, &Fixed, NOW);
            assert_eq!(rev(&r).detail, "Revocation could not be checked.");
            assert_eq!(r.probe_refusal(), None);
            recheck_revocation(&mut r, &WithAia, NOW);
            assert_eq!(format!("{:?}", rev(&r).status), "Fail");
            assert!(r.probe_refusal().is_some());
        }
    }

    #[test]
    fn the_signing_time_comes_from_the_report_timestamp() {
        let mut r = stored("leaf-revoked.der");
        r.signature.timestamp = Some(TimestampSummary {
            signed_at_unix: 1788911999,
            authority: None,
            kind: TimestampFormat::Rfc3161,
            verified: true,
        });
        let before = r.score;
        recheck_revocation(&mut r, &Fixed, NOW);
        assert_eq!(format!("{:?}", rev(&r).status), "Warn");
        assert_eq!(r.score, before - 10);
        assert_eq!(r.probe_refusal(), None);
    }

    /// selfsigned-sha256.exe carrying another file's genuine signature
    /// (fixtures/ts/real-digicert-rfc3161.p7) in place of its own: the
    /// signature and its timestamp are intact, but they are for other bytes.
    fn grafted() -> Vec<u8> {
        let mut pe = std::fs::read("fixtures/selfsigned-sha256.exe").unwrap();
        let p7 = std::fs::read("fixtures/ts/real-digicert-rfc3161.p7").unwrap();
        let u32_at = |b: &[u8], i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        let opt = u32_at(&pe, 0x3c) as usize + 24;
        assert_eq!(&pe[opt..opt + 2], &[0x0b, 0x02], "PE32+");
        let dir = opt + 112 + 4 * 8; // IMAGE_DIRECTORY_ENTRY_SECURITY
        let at = u32_at(&pe, dir) as usize;
        assert_eq!(at + u32_at(&pe, dir + 4) as usize, pe.len(), "table at end");
        pe.truncate(at);
        let mut entry = p7;
        entry.resize(entry.len().next_multiple_of(8), 0);
        let len = u32::try_from(entry.len() + 8).unwrap();
        pe.extend_from_slice(&len.to_le_bytes());
        pe.extend_from_slice(&0x0200u16.to_le_bytes()); // WIN_CERT_REVISION_2_0
        pe.extend_from_slice(&0x0002u16.to_le_bytes()); // WIN_CERT_TYPE_PKCS_SIGNED_DATA
        pe.extend_from_slice(&entry);
        pe[dir + 4..dir + 8].copy_from_slice(&len.to_le_bytes());
        pe
    }

    #[test]
    fn a_revoked_signer_with_a_mismatched_image_hash_fails() {
        // The token verifies and predates the revocation, but it vouches for
        // a signature over other bytes: nothing shows *this* file was signed
        // before the revocation.
        let mut r = analyze("g.exe", &grafted(), NOW).unwrap();
        assert_eq!(r.signature.image_hash, "mismatch");
        let ts = r.signature.timestamp.as_ref().expect("timestamp parsed");
        assert!(ts.signed_at_unix < 1788912000);
        assert!(!ts.verified, "{ts:?}");
        let cert = r.certificate.as_mut().unwrap();
        cert.der_b64 = Some(b64("fixtures/crl/leaf-revoked.der"));
        cert.issuer_der_b64 = Some(b64("fixtures/crl/ca.der"));
        recheck_revocation(&mut r, &Fixed, NOW);
        assert_eq!(format!("{:?}", rev(&r).status), "Fail");
        assert!(r.probe_refusal().is_some());
    }

    #[test]
    fn a_revoked_signer_with_an_unhashable_image_fails() {
        // The same graft, with the last section's raw range run past EOF so
        // the image hash cannot be computed: nothing ties the signature to
        // these bytes, so its timestamp vouches for nothing here.
        let mut pe = grafted();
        let u16_at = |b: &[u8], i: usize| u16::from_le_bytes(b[i..i + 2].try_into().unwrap());
        let coff = u32::from_le_bytes(pe[0x3c..0x40].try_into().unwrap()) as usize + 4;
        let sections = coff + 20 + u16_at(&pe, coff + 16) as usize;
        let last = sections + 40 * (u16_at(&pe, coff + 2) as usize - 1);
        pe[last + 16..last + 20].copy_from_slice(&0x7fff_0000u32.to_le_bytes()); // SizeOfRawData
        let mut r = analyze("g.exe", &pe, NOW).unwrap();
        assert_eq!(r.signature.image_hash, "unverified");
        let ts = r.signature.timestamp.as_ref().expect("timestamp parsed");
        assert!(ts.signed_at_unix < 1788912000);
        assert!(!ts.verified, "{ts:?}");
        let cert = r.certificate.as_mut().unwrap();
        cert.der_b64 = Some(b64("fixtures/crl/leaf-revoked.der"));
        cert.issuer_der_b64 = Some(b64("fixtures/crl/ca.der"));
        recheck_revocation(&mut r, &Fixed, NOW);
        assert_eq!(format!("{:?}", rev(&r).status), "Fail");
        assert!(r.probe_refusal().is_some());
    }

    #[test]
    fn old_report_without_verified_is_refused() {
        let mut r = stored("leaf-revoked.der");
        let mut v: serde_json::Value = serde_json::from_str(&r.to_json()).unwrap();
        v["signature"]["timestamp"] =
            serde_json::json!({"signed_at_unix": 1788911999, "kind": "rfc3161"});
        r = serde_json::from_value(v).unwrap();
        recheck_revocation(&mut r, &Fixed, NOW);
        assert_eq!(format!("{:?}", rev(&r).status), "Fail");
        assert!(r.probe_refusal().is_some());
    }

    #[test]
    fn a_good_signer_passes_and_keeps_its_score() {
        let mut r = stored("leaf-good.der");
        let before = (r.score, r.grade);
        recheck_revocation(&mut r, &Fixed, NOW);
        assert_eq!(format!("{:?}", rev(&r).status), "Pass");
        assert_eq!(
            r.certificate.as_ref().unwrap().revocation,
            Some(Revocation::Good)
        );
        assert_eq!((r.score, r.grade), before);
        assert_eq!(r.probe_refusal(), None);
    }

    #[test]
    fn a_report_without_certificate_der_is_left_alone() {
        let mut r = stored("leaf-revoked.der");
        r.certificate.as_mut().unwrap().der_b64 = None;
        let before = r.to_json();
        recheck_revocation(&mut r, &Fixed, NOW);
        assert_eq!(r.to_json(), before);

        let data = std::fs::read("fixtures/unsigned.exe").unwrap();
        let mut u = analyze("u.exe", &data, NOW).unwrap();
        let before = u.to_json();
        recheck_revocation(&mut u, &Fixed, NOW);
        assert_eq!(u.to_json(), before);
    }
}

#[test]
fn a_self_signed_file_reports_an_untrusted_chain() {
    let data = std::fs::read("fixtures/selfsigned-sha256.exe").unwrap();
    let r = analyze("selfsigned-sha256.exe", &data, 0).unwrap();
    assert_eq!(r.signature.chain, "untrusted");
    assert!(r.signature.valid);
}
