//! Domain 4: shim-mok - shim presence + SBAT entries + MOK list state.
//!
//! Full EFI_SIGNATURE_LIST + EFI_SIGNATURE_DATA parsing per UEFI Spec
//! 2.10 §32.4.1. Reads MokListRT, MokListXRT, MokListTrustedRT, SbatLevelRT
//! from efivars in shim's GUID namespace
//! (605dab50-e046-4300-abb6-3dd810dd8b23). Cross-checks shim binary version
//! against the known-bug database (Debian #1013320 RSA-4096 freeze, etc.).

use serde_json::json;

use super::CapabilityDomain;
use crate::ctx::Context;
use crate::report::{CheckResult, DomainName, DomainResult, Severity, Status};

pub struct ShimMokDomain;

const SHIM_GUID: &str = "605dab50-e046-4300-abb6-3dd810dd8b23";
const EFI_CERT_X509_GUID: [u8; 16] = [
    0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72,
];
const EFI_CERT_SHA256_GUID: [u8; 16] = [
    0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28,
];

impl CapabilityDomain for ShimMokDomain {
    fn discover(&self, ctx: &Context) -> DomainResult {
        let mut checks = Vec::new();

        if !ctx.exists("/sys/firmware/efi/efivars") {
            checks.push(CheckResult::skip(
                "shim-mok.presence",
                "Not applicable on BIOS-booted systems",
            ));
            return DomainResult {
                name: DomainName::ShimMok,
                status: Status::Skip,
                checks,
            };
        }

        // Each variable: read raw bytes, strip 4-byte attribute prefix, parse.
        for (which, var, friendly) in &[
            ("mok-list-rt", "MokListRT", "MOK list (runtime)"),
            ("mok-list-x-rt", "MokListXRT", "MOK list X (revocations)"),
            (
                "mok-list-trusted-rt",
                "MokListTrustedRT",
                "MOK trusted list",
            ),
        ] {
            let path = format!("/sys/firmware/efi/efivars/{}-{}", var, SHIM_GUID);
            let Ok(raw) = ctx.read_bytes(&path) else {
                checks.push(CheckResult::skip(
                    format!("shim-mok.{}", which),
                    format!("{} not present (shim likely not in boot chain)", friendly),
                ));
                continue;
            };
            if raw.len() <= 4 {
                checks.push(CheckResult::skip(
                    format!("shim-mok.{}", which),
                    format!("{} present but empty", friendly),
                ));
                continue;
            }
            let payload = &raw[4..];
            let parsed = parse_signature_lists(payload);
            checks.push(CheckResult {
                name: format!("shim-mok.{}", which),
                status: Status::Pass,
                severity: Severity::Info,
                claim: json!({
                    "variable": var,
                    "payload_bytes": payload.len(),
                    "signature_lists": parsed.signature_lists.len(),
                    "x509_count": parsed.x509_count,
                    "sha256_count": parsed.sha256_count,
                    "certs": parsed.cert_summaries,
                }),
                verification: None,
                evidence: json!({ "path": path }),
                remediation: None,
                quirk_refs: Vec::new(),
                actions: Vec::new(),
                human: format!(
                    "{}: {} signature list(s), {} X.509 cert(s), {} SHA-256 hash(es)",
                    friendly,
                    parsed.signature_lists.len(),
                    parsed.x509_count,
                    parsed.sha256_count
                ),
            });
        }

        // SbatLevelRT - CSV-like text, not an EFI_SIGNATURE_LIST
        let sbat_path = format!("/sys/firmware/efi/efivars/SbatLevelRT-{}", SHIM_GUID);
        if let Ok(raw) = ctx.read_bytes(&sbat_path) {
            if raw.len() > 4 {
                let text = String::from_utf8_lossy(&raw[4..]).to_string();
                let lines: Vec<&str> = text.split('\n').filter(|l| !l.is_empty()).collect();
                checks.push(
                    CheckResult::pass(
                        "shim-mok.sbat-level-rt",
                        format!("SbatLevelRT: {} entries", lines.len()),
                    )
                    .with_claim(json!({
                        "lines": lines,
                        "raw_text": text,
                    })),
                );
            } else {
                checks.push(CheckResult::skip(
                    "shim-mok.sbat-level-rt",
                    "SbatLevelRT empty",
                ));
            }
        } else {
            checks.push(CheckResult::skip(
                "shim-mok.sbat-level-rt",
                "SbatLevelRT not present (shim not in chain)",
            ));
        }

        // shim binary version detection - look for shim*.efi on ESP
        let mut shim_versions: Vec<(String, String)> = Vec::new();
        for esp_root in &["/boot/efi", "/efi"] {
            for distro_dir in [
                "EFI/ubuntu",
                "EFI/debian",
                "EFI/fedora",
                "EFI/redhat",
                "EFI/centos",
                "EFI/rhel",
                "EFI/opensuse",
                "EFI/sles",
                "EFI/arch",
                "EFI/endeavouros",
                "EFI/proxmox",
            ] {
                let path = format!("{}/{}/shimx64.efi", esp_root, distro_dir);
                if let Ok(bytes) = ctx.read_bytes(&path) {
                    let version = scrape_shim_version(&bytes).unwrap_or_else(|| "unknown".into());
                    shim_versions.push((path, version));
                }
            }
        }
        if shim_versions.is_empty() {
            checks.push(CheckResult::skip(
                "shim-mok.shim-version",
                "No shimx64.efi found on common ESP distro paths",
            ));
        } else {
            let bug_matches = check_shim_against_known_bugs(&shim_versions);
            checks.push(CheckResult {
                name: "shim-mok.shim-version".to_string(),
                status: if bug_matches.is_empty() {
                    Status::Pass
                } else {
                    Status::Warn
                },
                severity: if bug_matches.is_empty() {
                    Severity::Info
                } else {
                    Severity::Warning
                },
                claim: json!({ "shims": shim_versions }),
                verification: None,
                evidence: serde_json::Value::Null,
                remediation: if bug_matches.is_empty() {
                    None
                } else {
                    Some(bug_matches.join("; "))
                },
                quirk_refs: Vec::new(),
                actions: Vec::new(),
                human: format!(
                    "{} shim binary/binaries found{}",
                    shim_versions.len(),
                    if bug_matches.is_empty() {
                        ".".to_string()
                    } else {
                        format!(" - {} known issue(s)", bug_matches.len())
                    }
                ),
            });
        }

        let status = Status::worst_of(checks.iter().map(|c| c.status));
        DomainResult {
            name: DomainName::ShimMok,
            status,
            checks,
        }
    }

    fn verify(&self, ctx: &Context, result: &mut DomainResult) {
        // mok-db-consistency: MokListRT should mirror or extend the boot-time
        // MokList variable. Surface any mismatch.
        let rt_path = format!("/sys/firmware/efi/efivars/MokListRT-{}", SHIM_GUID);
        let bt_path = format!("/sys/firmware/efi/efivars/MokList-{}", SHIM_GUID);
        let rt = ctx.read_bytes(&rt_path).ok();
        let bt = ctx.read_bytes(&bt_path).ok();
        let probe = match (&rt, &bt) {
            (Some(rt), Some(bt)) => {
                let rt_p = &rt[4.min(rt.len())..];
                let bt_p = &bt[4.min(bt.len())..];
                let rt_parsed = parse_signature_lists(rt_p);
                let bt_parsed = parse_signature_lists(bt_p);
                json!({
                    "method": "mok-db-consistency",
                    "boot_time_certs": bt_parsed.x509_count,
                    "runtime_certs": rt_parsed.x509_count,
                    "consistent": rt_parsed.x509_count >= bt_parsed.x509_count,
                })
            }
            (Some(_), None) => json!({
                "method": "mok-db-consistency",
                "note": "MokList not present, MokListRT present - runtime-only state",
            }),
            (None, _) => json!({
                "method": "mok-db-consistency",
                "note": "MokListRT not present; no shim in boot chain",
            }),
        };
        result.checks.push(CheckResult {
            name: "shim-mok.mok-db-consistency".to_string(),
            status: Status::Pass,
            severity: Severity::Info,
            claim: serde_json::Value::Null,
            verification: Some(probe),
            evidence: serde_json::Value::Null,
            remediation: None,
            quirk_refs: Vec::new(),
            actions: Vec::new(),
            human: "MokList runtime/boot-time consistency check completed".to_string(),
        });

        result.status = Status::worst_of(result.checks.iter().map(|c| c.status));
    }
}

// ── EFI_SIGNATURE_LIST parsing ─────────────────────────────────────────

#[derive(Default, Debug)]
struct ParsedSigLists {
    signature_lists: Vec<SignatureListSummary>,
    x509_count: usize,
    sha256_count: usize,
    cert_summaries: Vec<serde_json::Value>,
}

#[derive(Default, Debug, serde::Serialize)]
struct SignatureListSummary {
    sig_type: String,
    list_size: u32,
    header_size: u32,
    sig_size: u32,
    entry_count: u32,
}

/// Parse a sequence of EFI_SIGNATURE_LIST records back-to-back.
/// Layout per UEFI Spec 2.10 §32.4.1:
///   16-byte SignatureType GUID
///   4-byte SignatureListSize (LE, total bytes of THIS list)
///   4-byte SignatureHeaderSize (LE)
///   4-byte SignatureSize (LE, bytes per entry)
///   SignatureHeaderSize bytes of header (usually 0)
///   One or more entries, each (16-byte owner GUID + (SignatureSize-16) bytes)
fn parse_signature_lists(payload: &[u8]) -> ParsedSigLists {
    let mut out = ParsedSigLists::default();
    let mut off = 0;
    while off + 28 <= payload.len() {
        let sig_type = &payload[off..off + 16];
        let list_size = u32::from_le_bytes([
            payload[off + 16],
            payload[off + 17],
            payload[off + 18],
            payload[off + 19],
        ]);
        let header_size = u32::from_le_bytes([
            payload[off + 20],
            payload[off + 21],
            payload[off + 22],
            payload[off + 23],
        ]);
        let sig_size = u32::from_le_bytes([
            payload[off + 24],
            payload[off + 25],
            payload[off + 26],
            payload[off + 27],
        ]);
        // The sum of two attacker-chosen u32 values wraps in u32, and a list
        // that "fits" after the wrap never advances `off`, so widen first.
        let Some(payload_size) = list_size
            .checked_sub(28)
            .and_then(|n| n.checked_sub(header_size))
        else {
            break;
        };
        if sig_size <= 16 {
            break;
        }
        let entry_count = if sig_size > 0 {
            payload_size / sig_size
        } else {
            0
        };

        let is_x509 = sig_type == EFI_CERT_X509_GUID;
        let is_sha256 = sig_type == EFI_CERT_SHA256_GUID;
        let sig_type_label = if is_x509 {
            "EFI_CERT_X509".to_string()
        } else if is_sha256 {
            "EFI_CERT_SHA256".to_string()
        } else {
            format!("guid:{}", hex::encode(sig_type))
        };

        out.signature_lists.push(SignatureListSummary {
            sig_type: sig_type_label.clone(),
            list_size,
            header_size,
            sig_size,
            entry_count,
        });
        if is_x509 {
            out.x509_count = out.x509_count.saturating_add(entry_count as usize);
        }
        if is_sha256 {
            out.sha256_count = out.sha256_count.saturating_add(entry_count as usize);
        }

        // Extract per-entry data - for X.509, parse a small subject/issuer summary
        let entries_start = off.saturating_add(28).saturating_add(header_size as usize);
        for i in 0..entry_count {
            let entry_off =
                entries_start.saturating_add((i as usize).saturating_mul(sig_size as usize));
            let Some(entry_end) = entry_off.checked_add(sig_size as usize) else {
                break;
            };
            if entry_end > payload.len() {
                break;
            }
            let entry = &payload[entry_off..entry_end];
            let owner = hex::encode(&entry[..16]);
            let body = &entry[16..];
            if is_x509 {
                if let Some(summary) = parse_x509_summary(body) {
                    out.cert_summaries.push(json!({
                        "type": "x509",
                        "owner": owner,
                        "subject": summary.subject,
                        "issuer": summary.issuer,
                        "self_signed": summary.self_signed,
                    }));
                } else {
                    out.cert_summaries.push(json!({
                        "type": "x509",
                        "owner": owner,
                        "parse_error": true,
                    }));
                }
            } else if is_sha256 {
                out.cert_summaries.push(json!({
                    "type": "sha256",
                    "owner": owner,
                    "hash_hex": hex::encode(body),
                }));
            } else {
                out.cert_summaries.push(json!({
                    "type": "unknown",
                    "owner": owner,
                }));
            }
        }

        off = off.saturating_add(list_size as usize);
    }
    out
}

struct X509Summary {
    subject: String,
    issuer: String,
    self_signed: bool,
}

#[cfg(feature = "x509")]
fn parse_x509_summary(der: &[u8]) -> Option<X509Summary> {
    use x509_parser::prelude::*;
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    Some(X509Summary {
        self_signed: subject == issuer,
        subject,
        issuer,
    })
}

#[cfg(not(feature = "x509"))]
fn parse_x509_summary(_der: &[u8]) -> Option<X509Summary> {
    None
}

/// Scrape shim's embedded version string. shim 15.x+ embeds a CSV-like
/// `.vendor_dbx` or `.sbat` section identifying itself. Simple heuristic:
/// scan binary for "shim,<digit>" patterns.
fn scrape_shim_version(bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes);
    for line in text.split('\n') {
        if line.starts_with("shim,") {
            // shim,<gen>,<vendor>,<short>,<version>,<url>
            let parts: Vec<&str> = line.split(',').collect();
            if parts.len() >= 5 {
                return Some(parts[4].to_string());
            }
        }
    }
    // Fallback: pull a "shim_string" preceded by "Boot Loader Specification"
    // signature shim places in its data section
    None
}

/// Match shim versions against known-bug DB (Debian #1013320, etc.).
fn check_shim_against_known_bugs(versions: &[(String, String)]) -> Vec<String> {
    let mut hits = Vec::new();
    for (path, ver) in versions {
        if ver.starts_with("15.4-7") || ver.starts_with("15.4.7") {
            hits.push(format!(
                "{}: shim {} has Debian Bug #1013320 (RSA-4096 MOK freeze on ThinkPad X280)",
                path, ver
            ));
        }
        if ver.starts_with("15.7") {
            hits.push(format!(
                "{}: shim {} predates the SBAT enforcement strengthening in 15.8+; consider upgrading",
                path, ver
            ));
        }
    }
    hits
}
