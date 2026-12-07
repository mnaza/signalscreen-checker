// Writes the raw PKCS#7 SignedData of a PE's first WIN_CERTIFICATE to a file,
// so tests can pin timestamp verification against a real signature without
// committing the installer it came from.
use authenticode::{AttributeCertificateIterator, PeTrait};
use object::read::pe::{PeFile32, PeFile64};

fn main() {
    let mut a = std::env::args().skip(1);
    let path = a.next().expect("usage: dumpp7 <exe> <out.p7>");
    let out = a.next().expect("usage: dumpp7 <exe> <out.p7>");
    let data = std::fs::read(&path).unwrap();
    let pe: Box<dyn PeTrait + '_> = match PeFile64::parse(&*data) {
        Ok(pe) => Box::new(pe),
        Err(_) => Box::new(PeFile32::parse(&*data).expect("not a PE")),
    };
    let mut iter = AttributeCertificateIterator::new(pe.as_ref())
        .expect("certificate table")
        .expect("no certificate table: unsigned");
    let cert = iter.next().expect("empty certificate table").unwrap();
    std::fs::write(&out, cert.data).unwrap();
    println!("{path} -> {out} ({} bytes)", cert.data.len());
}
