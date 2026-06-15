use signalscreen_checker::analyze;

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
