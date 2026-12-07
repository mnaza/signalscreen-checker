//! File facts beyond the signature: hashes, PE header facts, and (Task 5) the
//! version resource. Never fails: a fact that cannot be read is left empty.
use crate::report::{FileInfo, VersionInfo};
use md5::Md5;
use object::pe;
use object::read::pe::{
    ImageNtHeaders, ImageOptionalHeader, PeFile, PeFile32, PeFile64, ResourceNameOrId,
};
use object::LittleEndian as LE;
use sha1::Sha1;
use sha2::{Digest, Sha256};

pub fn describe(name: &str, data: &[u8]) -> FileInfo {
    let mut fi = FileInfo {
        name: name.into(),
        sha256: hex::encode(Sha256::digest(data)),
        size_bytes: data.len() as u64,
        sha1: hex::encode(Sha1::digest(data)),
        md5: hex::encode(Md5::digest(data)),
        ..Default::default()
    };
    if let Ok(pe) = PeFile64::parse(data) {
        headers(&pe, data, &mut fi);
    } else if let Ok(pe) = PeFile32::parse(data) {
        headers(&pe, data, &mut fi);
    }
    fi
}

/// The SHA-256 Authenticode digest of the image, whether or not it is signed:
/// what a signature covers, so re-signing leaves it unchanged. Empty when the
/// regions cannot be resolved.
fn content_hash(pe: &dyn authenticode::PeTrait) -> String {
    let mut h = Sha256::new();
    match authenticode::authenticode_digest(pe, &mut h) {
        Ok(()) => hex::encode(h.finalize()),
        Err(_) => String::new(),
    }
}

fn headers<Pe: ImageNtHeaders>(pe: &PeFile<'_, Pe>, data: &[u8], fi: &mut FileInfo)
where
    for<'a> PeFile<'a, Pe>: authenticode::PeTrait,
{
    fi.content_sha256 = content_hash(pe);
    let fh = pe.nt_headers().file_header();
    fi.machine = machine_name(fh.machine.get(LE));
    fi.pe_kind = if fh.characteristics.get(LE) & pe::IMAGE_FILE_DLL != 0 {
        "DLL"
    } else {
        "EXE"
    }
    .into();
    fi.subsystem = subsystem_name(pe.nt_headers().optional_header().subsystem());
    let ts = fh.time_date_stamp.get(LE);
    fi.compiled_at_unix = (ts != 0).then_some(i64::from(ts));
    fi.version = version_resource(pe, data);
}

const RT_VERSION: u16 = 16;
/// Cap on nodes visited, so a crafted resource cannot make us spin.
const MAX_NODES: usize = 512;

fn version_resource<Pe: ImageNtHeaders>(pe: &PeFile<'_, Pe>, data: &[u8]) -> Option<VersionInfo> {
    let sections = pe.section_table();
    let dir = pe
        .data_directories()
        .resource_directory(data, &sections)
        .ok()??;
    let root = dir.root().ok()?;
    // type -> name -> language -> data: the first entry at each level below RT_VERSION.
    let ty = root
        .entries
        .iter()
        .find(|e| matches!(e.name_or_id(), ResourceNameOrId::Id(RT_VERSION)))?;
    let names = ty.data(dir).ok()?.table()?;
    let langs = names.entries.first()?.data(dir).ok()?.table()?;
    let entry = langs.entries.first()?.data(dir).ok()?.data()?;
    let blob = sections.pe_data_at(data, entry.offset_to_data.get(LE))?;
    let size = (entry.size.get(LE) as usize).min(blob.len());
    parse_version_blob(&blob[..size])
}

fn u16le(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(o)?, *b.get(o.checked_add(1)?)?]))
}

fn align4(x: usize) -> usize {
    x.saturating_add(3) & !3
}

/// A NUL-terminated UTF-16 key in b[start..end]; returns it and the offset after the NUL.
fn key_at(b: &[u8], start: usize, end: usize) -> Option<(String, usize)> {
    let mut units = Vec::new();
    let mut o = start;
    while o + 1 < end {
        let u = u16le(b, o)?;
        o += 2;
        if u == 0 {
            return Some((String::from_utf16_lossy(&units), o));
        }
        if units.len() >= 64 {
            return None;
        }
        units.push(u);
    }
    None
}

/// One node at `off`: (key, value bytes, first-child offset, end). None when
/// the header is short, the length is zero/too small, or it runs past `b`.
fn node(b: &[u8], off: usize) -> Option<(String, &[u8], usize, usize)> {
    let len = u16le(b, off)? as usize;
    let val_len = u16le(b, off + 2)? as usize;
    let is_text = u16le(b, off + 4)? == 1;
    if len < 6 {
        return None;
    }
    let end = off.checked_add(len)?;
    if end > b.len() {
        return None;
    }
    let (key, after_key) = key_at(b, off + 6, end)?;
    let v_start = align4(after_key).min(end);
    let v_len = if is_text {
        val_len.saturating_mul(2)
    } else {
        val_len
    };
    let v_end = v_start.saturating_add(v_len).min(end);
    Some((key, &b[v_start..v_end], align4(v_end).min(end), end))
}

fn text(v: &[u8]) -> String {
    let units: Vec<u16> = v
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&u| u != 0)
        .take(1024)
        .collect();
    String::from_utf16_lossy(&units).trim().to_string()
}

fn set_field(vi: &mut VersionInfo, name: &str, v: String) -> bool {
    if v.is_empty() {
        return false;
    }
    let slot = match name {
        "CompanyName" => &mut vi.company_name,
        "ProductName" => &mut vi.product_name,
        "FileDescription" => &mut vi.file_description,
        "FileVersion" => &mut vi.file_version,
        "ProductVersion" => &mut vi.product_version,
        "OriginalFilename" => &mut vi.original_filename,
        "InternalName" => &mut vi.internal_name,
        "LegalCopyright" => &mut vi.legal_copyright,
        _ => return false,
    };
    if slot.is_none() {
        *slot = Some(v);
    }
    true
}

/// Parse a VS_VERSIONINFO blob: VS_VERSION_INFO -> StringFileInfo ->
/// StringTable(s) -> String(s). Stops at the first malformed node and keeps
/// what it has; never panics; bounded by MAX_NODES.
pub fn parse_version_blob(b: &[u8]) -> Option<VersionInfo> {
    let (key, _, mut c, end) = node(b, 0)?;
    if key != "VS_VERSION_INFO" {
        return None;
    }
    let mut vi = VersionInfo::default();
    let mut found = false;
    let mut budget = MAX_NODES;
    while c + 6 <= end && budget > 0 {
        let Some((k, _, mut t, t_end)) = node(b, c) else {
            break;
        };
        budget -= 1;
        if k == "StringFileInfo" {
            while t + 6 <= t_end && budget > 0 {
                let Some((_, _, mut s, s_end)) = node(b, t) else {
                    break;
                };
                budget -= 1;
                while s + 6 <= s_end && budget > 0 {
                    let Some((name, val, _, e)) = node(b, s) else {
                        break;
                    };
                    budget -= 1;
                    found |= set_field(&mut vi, &name, text(val));
                    s = align4(e);
                }
                t = align4(s_end);
            }
        }
        c = align4(t_end);
    }
    found.then_some(vi)
}

fn machine_name(m: u16) -> String {
    match m {
        pe::IMAGE_FILE_MACHINE_AMD64 => "x86-64".into(),
        pe::IMAGE_FILE_MACHINE_I386 => "x86".into(),
        pe::IMAGE_FILE_MACHINE_ARM64 => "ARM64".into(),
        pe::IMAGE_FILE_MACHINE_ARMNT => "ARM".into(),
        other => format!("0x{other:04x}"),
    }
}

fn subsystem_name(s: u16) -> String {
    match s {
        pe::IMAGE_SUBSYSTEM_WINDOWS_GUI => "GUI".into(),
        pe::IMAGE_SUBSYSTEM_WINDOWS_CUI => "Console".into(),
        pe::IMAGE_SUBSYSTEM_EFI_APPLICATION => "EFI".into(),
        other => format!("0x{other:x}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!("{}/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    #[test]
    fn the_content_hash_ignores_the_signature_but_not_the_code() {
        let signed = fixture("selfsigned-sha256.exe");
        let base = describe("a.exe", &signed);
        assert_eq!(base.content_sha256.len(), 64, "a PE gets a content hash");

        // A different signature blob over the same image: the last byte of the
        // file sits in the attribute certificate table, outside the image hash.
        let mut resigned = signed.clone();
        *resigned.last_mut().unwrap() ^= 0xff;
        let r = describe("a.exe", &resigned);
        assert_ne!(r.sha256, base.sha256);
        assert_eq!(r.content_sha256, base.content_sha256);

        // A changed byte in the image is different content.
        let mut patched = signed.clone();
        patched[2] ^= 0xff;
        assert_ne!(
            describe("a.exe", &patched).content_sha256,
            base.content_sha256
        );

        assert!(describe("x.bin", b"not a pe").content_sha256.is_empty());
    }

    #[test]
    fn describes_a_64_bit_console_exe() {
        let fi = describe("unsigned.exe", &fixture("unsigned.exe"));
        assert_eq!(fi.size_bytes, 112666);
        assert_eq!(fi.machine, "x86-64");
        assert_eq!(fi.pe_kind, "EXE");
        assert_eq!(fi.subsystem, "Console");
        assert_eq!((fi.sha256.len(), fi.sha1.len(), fi.md5.len()), (64, 40, 32));
        assert!(fi.version.is_none(), "fixture has no version resource");
    }

    #[test]
    fn reads_the_version_resource_of_a_real_dll() {
        let fi = describe("zlib1.dll", &fixture("zlib1.dll"));
        let v = fi
            .version
            .expect("zlib1.dll ships a VS_VERSIONINFO resource");
        assert_eq!(v.product_name.as_deref(), Some("zlib"));
        assert_eq!(v.file_version.as_deref(), Some("1.3.1"));
        assert_eq!(v.original_filename.as_deref(), Some("zlib1.dll"));
    }

    #[test]
    fn describes_a_32_bit_exe() {
        let fi = describe("unsigned-pe32.exe", &fixture("unsigned-pe32.exe"));
        assert_eq!(fi.size_bytes, 98511);
        assert_eq!(fi.machine, "x86");
        assert_eq!(fi.pe_kind, "EXE");
    }

    #[test]
    fn non_pe_bytes_get_hashes_but_no_pe_facts() {
        let fi = describe("x.bin", b"hello");
        assert_eq!(fi.size_bytes, 5);
        assert_eq!(fi.md5, "5d41402abc4b2a76b9719d911017c592");
        assert!(fi.machine.is_empty() && fi.pe_kind.is_empty());
    }

    #[test]
    fn old_report_json_without_details_still_parses() {
        let fi: crate::report::FileInfo =
            serde_json::from_str(r#"{"name":"a.exe","sha256":"ab"}"#).unwrap();
        assert_eq!(fi.size_bytes, 0);
        assert!(fi.version.is_none());
    }

    /// One VS_VERSIONINFO-style node: header, UTF-16 key, value, children, each
    /// 4-byte aligned. `text` nodes count their value length in UTF-16 units.
    fn node_bytes(key: &str, value: &[u8], text: bool, children: &[Vec<u8>]) -> Vec<u8> {
        let mut b = vec![0u8; 6];
        for u in key.encode_utf16().chain([0]) {
            b.extend_from_slice(&u.to_le_bytes());
        }
        while !b.len().is_multiple_of(4) {
            b.push(0);
        }
        b.extend_from_slice(value);
        while !b.len().is_multiple_of(4) {
            b.push(0);
        }
        for c in children {
            b.extend_from_slice(c);
            while !b.len().is_multiple_of(4) {
                b.push(0);
            }
        }
        let len = b.len() as u16;
        let vlen = if text {
            (value.len() / 2) as u16
        } else {
            value.len() as u16
        };
        b[0..2].copy_from_slice(&len.to_le_bytes());
        b[2..4].copy_from_slice(&vlen.to_le_bytes());
        b[4..6].copy_from_slice(&u16::from(text).to_le_bytes());
        b
    }

    fn utf16z(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain([0])
            .flat_map(|u| u.to_le_bytes())
            .collect()
    }

    fn sample_blob() -> Vec<u8> {
        let s = |k: &str, v: &str| node_bytes(k, &utf16z(v), true, &[]);
        let table = node_bytes(
            "040904b0",
            &[],
            true,
            &[
                s("CompanyName", "Acme <b>Corp</b>"),
                s("ProductName", "Widget"),
                s("FileVersion", "1.2.3.4"),
            ],
        );
        let sfi = node_bytes("StringFileInfo", &[], true, &[table]);
        let vfi = node_bytes("VarFileInfo", &[], true, &[]);
        node_bytes("VS_VERSION_INFO", &[0u8; 52], false, &[sfi, vfi])
    }

    #[test]
    fn parses_strings_from_a_version_blob() {
        let v = parse_version_blob(&sample_blob()).expect("version info");
        assert_eq!(v.company_name.as_deref(), Some("Acme <b>Corp</b>"));
        assert_eq!(v.product_name.as_deref(), Some("Widget"));
        assert_eq!(v.file_version.as_deref(), Some("1.2.3.4"));
        assert_eq!(v.legal_copyright, None);
    }

    #[test]
    fn a_blob_with_the_wrong_root_key_is_none() {
        assert!(parse_version_blob(&node_bytes("NOPE", &[], false, &[])).is_none());
    }

    #[test]
    fn truncated_and_garbage_blobs_never_panic() {
        let blob = sample_blob();
        for n in 0..blob.len() {
            let _ = parse_version_blob(&blob[..n]);
        }
        let mut x: u32 = 0x9e37_79b9;
        for _ in 0..2000 {
            let g: Vec<u8> = (0..96)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    x as u8
                })
                .collect();
            let _ = parse_version_blob(&g);
        }
        // Lengths that point past the end, and a zero-length child.
        let mut bad = blob.clone();
        bad[0..2].copy_from_slice(&u16::MAX.to_le_bytes());
        let _ = parse_version_blob(&bad);
        let mut zero = blob;
        let child = 40; // inside StringFileInfo's children region
        zero[child..child + 2].copy_from_slice(&0u16.to_le_bytes());
        let _ = parse_version_blob(&zero);
    }
}
