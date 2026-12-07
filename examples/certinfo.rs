// Prints the extracted certificate facts. Run: cargo run --example certinfo -- <file>
fn main() {
    let path = std::env::args().nth(1).expect("usage: certinfo <file>");
    let data = std::fs::read(&path).unwrap();
    let si = signalscreen_checker::pe::extract(&data)
        .unwrap()
        .expect("signed");
    if let Some(ts) = &si.timestamp {
        println!(
            "timestamp   {:?} at {} by {:?}",
            ts.kind, ts.signed_at_unix, ts.authority
        );
    }
    let c = signalscreen_checker::cert::from_certificate(si.leaf_cert.as_ref().unwrap()).unwrap();
    println!("subject_o   {:?}", c.subject_o);
    println!("subject_cn  {:?}", c.subject_cn);
    println!("issuer_o    {:?}", c.issuer_o);
    println!("serial      {}", c.serial_hex);
    println!("thumbprint  {}", c.thumbprint_sha256);
    println!("not_before  {}", c.not_before_unix);
    println!("not_after   {}", c.not_after_unix);
    println!("key         {} {:?}", c.key_algo, c.key_bits);
}
