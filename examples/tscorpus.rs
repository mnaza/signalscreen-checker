//! Timestamp verification over a corpus of signed files, by hand:
//!
//! ```bash
//! cargo run --release --example tscorpus -- ~/Downloads/*.exe ~/Downloads/*.msi
//! ```
//!
//! One line per file: `file, kind, authority, verified`, then a summary by
//! authority. Files are only read and parsed, never run. A file that is not a
//! PE (an .msi, for one) or carries no signature or timestamp says so.
use signalscreen_checker::pe;
use signalscreen_checker::timestamp::TimestampKind;
use std::collections::BTreeMap;

fn main() {
    // (authority, kind) -> (verified, not verified)
    let mut summary: BTreeMap<(String, &str), (u32, u32)> = BTreeMap::new();
    let mut other: BTreeMap<&str, u32> = BTreeMap::new();
    for path in std::env::args().skip(1) {
        let name = std::path::Path::new(&path)
            .file_name()
            .map_or(path.clone(), |n| n.to_string_lossy().into_owned());
        let line = match std::fs::read(&path) {
            Err(e) => {
                *other.entry("unreadable").or_default() += 1;
                format!("unreadable: {e}")
            }
            Ok(data) => match pe::extract(&data) {
                Err(_) => {
                    *other.entry("not a PE").or_default() += 1;
                    "not a PE".into()
                }
                Ok(None) => {
                    *other.entry("unsigned").or_default() += 1;
                    "unsigned".into()
                }
                Ok(Some(sig)) => match (&sig.timestamp, sig.has_timestamp) {
                    (None, false) => {
                        *other.entry("signed, no timestamp").or_default() += 1;
                        "signed, no timestamp".into()
                    }
                    (None, true) => {
                        *other.entry("timestamp did not parse").or_default() += 1;
                        "timestamp did not parse".into()
                    }
                    (Some(ts), _) => {
                        let kind = match ts.kind {
                            TimestampKind::Rfc3161 => "rfc3161",
                            TimestampKind::Countersignature => "countersig",
                        };
                        let authority = ts.authority.clone().unwrap_or_else(|| "?".into());
                        let e = summary.entry((authority.clone(), kind)).or_default();
                        if ts.verified {
                            e.0 += 1;
                        } else {
                            e.1 += 1;
                        }
                        format!("{kind}, {authority}, verified={}", ts.verified)
                    }
                },
            },
        };
        println!("{name}, {line}");
    }
    println!("\n| authority | kind | verified | not verified |\n|---|---|---|---|");
    for ((authority, kind), (yes, no)) in &summary {
        println!("| {authority} | {kind} | {yes} | {no} |");
    }
    for (what, n) in &other {
        println!("| ({what}) | | | {n} |");
    }
}
