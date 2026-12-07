//! The report: canonical JSON (the contract every surface consumes) + human render.
use crate::checks::CheckResult;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub struct Report {
    pub grade: char,
    pub score: u32,
    pub file: FileInfo,
    pub signature: SigSummary,
    pub certificate: Option<CertSummary>,
    pub checks: Vec<CheckResult>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct FileInfo {
    pub name: String,
    pub sha256: String,
    #[serde(default)]
    pub size_bytes: u64,
    /// SHA-256 Authenticode digest of the image: every byte except the
    /// checksum, the certificate-table entry and the signature itself. Two
    /// files with the same value are the same program, however each is
    /// signed. Empty when the file is not a PE.
    #[serde(default)]
    pub content_sha256: String,
    #[serde(default)]
    pub sha1: String,
    #[serde(default)]
    pub md5: String,
    /// "x86-64", "x86", "ARM64", "ARM", or "0x…" for anything else.
    #[serde(default)]
    pub machine: String,
    /// "EXE" or "DLL".
    #[serde(default)]
    pub pe_kind: String,
    /// "GUI", "Console", "EFI", or "0x…".
    #[serde(default)]
    pub subsystem: String,
    /// COFF TimeDateStamp. None when zero. Reproducible builds store a hash
    /// here, so treat it as a claim, not a fact.
    #[serde(default)]
    pub compiled_at_unix: Option<i64>,
    /// Strings from the VS_VERSIONINFO resource, when present.
    #[serde(default)]
    pub version: Option<VersionInfo>,
}

/// The StringFileInfo table of a VS_VERSIONINFO resource. Every value is
/// whatever the file's author wrote — untrusted text.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct VersionInfo {
    #[serde(default)]
    pub company_name: Option<String>,
    #[serde(default)]
    pub product_name: Option<String>,
    #[serde(default)]
    pub file_description: Option<String>,
    #[serde(default)]
    pub file_version: Option<String>,
    #[serde(default)]
    pub product_version: Option<String>,
    #[serde(default)]
    pub original_filename: Option<String>,
    #[serde(default)]
    pub internal_name: Option<String>,
    #[serde(default)]
    pub legal_copyright: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SigSummary {
    pub present: bool,
    /// `true` when a signer was resolved and the file's bytes match the signed
    /// digest (i.e. `image_hash` is not `mismatch`).
    pub valid: bool,
    /// Result of recomputing the Authenticode image hash: `verified` (bytes match
    /// the signed digest), `mismatch` (altered after signing), `unverified` (digest
    /// algorithm not recomputed here), or `none` (unsigned). Reports sealed/shared
    /// before this field existed deserialize to `unverified` (we genuinely didn't
    /// check their image hash) rather than a value outside the documented set.
    #[serde(default = "image_hash_default")]
    pub image_hash: String,
    /// Whether the signer signed the content that carries the image digest:
    /// `verified`, `invalid`, `unverified`, `none` (unsigned), or `unchecked`
    /// for reports made before the check existed.
    #[serde(default = "signer_signature_default")]
    pub signer_signature: String,
    /// Whether the signer certificate chains to a root Windows trusts for code
    /// signing: `trusted`, `forged` (not issued by the CA it names),
    /// `untrusted`, `unknown`, `none` (unsigned), or `unchecked` for reports
    /// made before the check existed.
    #[serde(default = "signer_signature_default")]
    pub chain: String,
    pub digest_algo: String,
    pub timestamp_present: bool,
    /// Present only when the token parsed. `timestamp_present` without this
    /// means there is one and it could not be read — a distinction worth
    /// keeping, because collapsing them would report a hardening failure where
    /// there is only a parsing one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<TimestampSummary>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TimestampSummary {
    pub signed_at_unix: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority: Option<String>,
    pub kind: TimestampFormat,
    /// The timestamp's signature chained to a pinned TSA root. Reports made
    /// before this field existed deserialize to false: nothing verified them.
    #[serde(default)]
    pub verified: bool,
}

/// Which dialect carried the time. Kept in the contract because the two are not
/// equivalent: an RFC 3161 token is a signed statement about a hash, while a
/// countersignature carries the time as an attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TimestampFormat {
    Rfc3161,
    Countersignature,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CertSummary {
    pub subject_o: Option<String>,
    pub subject_cn: Option<String>,
    pub issuer: String,
    pub issuer_o: Option<String>,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub ev_hint: bool,
    /// Carries the lifetime-signing EKU; see `checks::Facts::lifetime_signing`.
    #[serde(default)]
    pub lifetime_signing: bool,
    pub self_signed: bool,
    pub serial_hex: String,
    pub thumbprint_sha256: String,
    pub key_algo: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_bits: Option<u32>,
    /// The signer certificate's DER, base64. Lets a later surface re-check
    /// revocation without the file.
    #[serde(default)]
    pub der_b64: Option<String>,
    /// The issuer certificate's DER, base64, when the signature carries it.
    /// Omitted, like `der_b64`, over 16 KiB.
    #[serde(default)]
    pub issuer_der_b64: Option<String>,
    /// None for reports made before the check existed.
    #[serde(default)]
    pub revocation: Option<crate::revocation::Revocation>,
}

/// Default `image_hash` for reports serialized before the field existed: we did
/// not verify their image hash, so `unverified` is the honest value.
fn image_hash_default() -> String {
    "unverified".into()
}

fn signer_signature_default() -> String {
    "unchecked".into()
}

impl Report {
    /// Why this file gets no live probe, if it does not: a file that names
    /// another publisher than its signer would be using the probe to test
    /// whether SmartScreen lets an impersonation through. Shared by the web
    /// (uploads) and the probe worker (downloads), which sees the bytes it runs.
    pub fn probe_refusal(&self) -> Option<String> {
        let publisher = self
            .checks
            .iter()
            .find(|c| c.id == "publisher" && c.status == crate::checks::Status::Fail);
        if let Some(c) = publisher {
            return Some(format!(
                "{} SignalScreen does not run live probes on files that present themselves as another publisher's software.",
                c.detail
            ));
        }
        let revoked = self
            .checks
            .iter()
            .find(|c| c.id == "revocation" && c.status == crate::checks::Status::Fail);
        revoked.map(|c| {
            format!(
                "{} SignalScreen does not run live probes on files signed with a revoked certificate.",
                c.detail
            )
        })
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap()
    }

    pub fn to_human(&self) -> String {
        let mut s = format!(
            "Signing hygiene: {} ({}/100)\n  file: {}\n",
            self.grade, self.score, self.file.name
        );
        for c in &self.checks {
            s.push_str(&format!("  [{:?}] {}: {}\n", c.status, c.id, c.detail));
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::{CheckResult, Status};

    fn report_with(status: Status) -> Report {
        Report {
            grade: 'A',
            score: 100,
            file: FileInfo::default(),
            signature: SigSummary {
                present: true,
                valid: true,
                image_hash: "verified".into(),
                signer_signature: "verified".into(),
                chain: "trusted".into(),
                digest_algo: "SHA-256".into(),
                timestamp_present: false,
                timestamp: None,
            },
            certificate: None,
            checks: vec![CheckResult {
                id: "revocation".into(),
                status,
                detail: "x".into(),
            }],
        }
    }

    #[test]
    fn probe_refusal_refuses_revoked_signer() {
        let msg = report_with(Status::Fail).probe_refusal().expect("refused");
        assert!(msg.contains("revoked certificate"), "{msg}");
        assert_eq!(report_with(Status::Warn).probe_refusal(), None);
        assert_eq!(report_with(Status::Pass).probe_refusal(), None);
    }

    #[test]
    fn old_sig_summary_without_signer_signature_reads_unchecked() {
        let s: SigSummary = serde_json::from_str(
            r#"{"present":true,"valid":true,"image_hash":"verified","digest_algo":"SHA-256","timestamp_present":false}"#,
        )
        .unwrap();
        assert_eq!(s.signer_signature, "unchecked");
        assert_eq!(s.chain, "unchecked");
    }

    #[test]
    fn old_timestamp_summary_without_verified_deserializes() {
        let t: TimestampSummary =
            serde_json::from_str(r#"{"signed_at_unix":1,"kind":"rfc3161"}"#).unwrap();
        assert!(!t.verified);
    }

    #[test]
    fn old_report_without_revocation_deserializes() {
        let c: CertSummary = serde_json::from_str(
            r#"{"subject_o":null,"subject_cn":null,"issuer":"CN=x","issuer_o":null,
                "not_before_unix":0,"not_after_unix":1,"ev_hint":false,"self_signed":false,
                "serial_hex":"01","thumbprint_sha256":"ab","key_algo":"RSA"}"#,
        )
        .unwrap();
        assert_eq!(c.der_b64, None);
        assert_eq!(c.issuer_der_b64, None);
        assert_eq!(c.revocation, None);
    }
}
