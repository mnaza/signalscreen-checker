use der::Encode;
fn main() {
    let mut a = std::env::args().skip(1);
    let (path, out) = (a.next().unwrap(), a.next().unwrap());
    let data = std::fs::read(&path).unwrap();
    let si = signalscreen_checker::pe::extract(&data).unwrap().unwrap();
    std::fs::write(out, si.leaf_cert.unwrap().to_der().unwrap()).unwrap();
}
