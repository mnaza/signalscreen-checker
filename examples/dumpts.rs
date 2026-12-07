// One-off: writes the timestamp attribute value to a file so tests can pin the
// parser against real DER without committing a 50 MB driver.
use authenticode::AttributeCertificateIterator;
use der::Encode;
use object::read::pe::PeFile64;

fn main() {
    let mut a = std::env::args().skip(1);
    let path = a.next().expect("usage: dumpts <exe> <out.der>");
    let out = a.next().expect("out path");
    let data = std::fs::read(&path).unwrap();
    let pe = PeFile64::parse(&*data).unwrap();
    let iter = AttributeCertificateIterator::new(&pe).unwrap().unwrap();
    for cert in iter {
        let sig = cert.unwrap().get_authenticode_signature().unwrap();
        for at in sig.signer_info().unsigned_attrs.as_ref().unwrap().iter() {
            let oid = at.oid.to_string();
            if oid == "1.3.6.1.4.1.311.3.3.1" || oid == "1.2.840.113549.1.9.6" {
                let b = at.values.get(0).unwrap().to_der().unwrap();
                std::fs::write(&out, &b).unwrap();
                println!("{oid} -> {out} ({} bytes)", b.len());
                return;
            }
        }
    }
}
