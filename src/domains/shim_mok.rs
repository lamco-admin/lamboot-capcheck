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

        let scan = find_shim_copies(ctx);
        if !scan.copies.is_empty() {
            checks.push(shim_version_check(&scan.copies));
        } else if let Some(path) = scan.unreadable.first() {
            checks.push(CheckResult::skip(
                "shim-mok.shim-version",
                format!(
                    "Can't read {path} (permission denied). Run as root to find the shim version"
                ),
            ));
        } else {
            checks.push(CheckResult::skip(
                "shim-mok.shim-version",
                "No shim binary found under EFI/ on the ESP",
            ));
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

/// One distinct shim binary and every ESP path that holds it.
pub(crate) struct ShimCopy {
    pub(crate) paths: Vec<String>,
    /// From the `$Version: x $` marker the shim build embeds; `None` when the
    /// binary has no marker.
    pub(crate) version: Option<String>,
}

pub(crate) struct ShimScan {
    pub(crate) copies: Vec<ShimCopy>,
    /// ESP locations that exist but this process isn't allowed to read.
    pub(crate) unreadable: Vec<String>,
}

/// Binaries larger than this aren't shims, and reading them whole costs memory.
const MAX_SHIM_BYTES: u64 = 16 * 1024 * 1024;

/// Find shim binaries in every vendor directory under `EFI/` of each ESP
/// mount point, whatever the directory is called. A file named `shim*.efi`
/// counts; so does a removable-media loader in `EFI/BOOT` whose content is a
/// shim, since distributions often install shim there under the fallback name.
/// Byte-identical files are one copy with several paths.
pub(crate) fn find_shim_copies(ctx: &Context) -> ShimScan {
    use sha2::{Digest, Sha256};

    let mut found: Vec<(String, String, Option<String>)> = Vec::new();
    let mut unreadable = Vec::new();
    for root in ["/boot/efi/EFI", "/efi/EFI", "/boot/EFI"] {
        let vendors = match std::fs::read_dir(ctx.path(root)) {
            Ok(vendors) => vendors,
            Err(e) => {
                if e.kind() == std::io::ErrorKind::PermissionDenied || ctx.denied(root) {
                    unreadable.push(root.to_string());
                }
                continue;
            }
        };
        for vendor in vendors.flatten() {
            if !vendor.path().is_dir() {
                continue;
            }
            let vendor_name = vendor.file_name().to_string_lossy().to_string();
            let is_fallback_dir = vendor_name.eq_ignore_ascii_case("BOOT");
            let Ok(files) = std::fs::read_dir(vendor.path()) else {
                continue;
            };
            for file in files.flatten() {
                let name = file.file_name().to_string_lossy().to_string();
                let lower = name.to_ascii_lowercase();
                if !lower.ends_with(".efi") {
                    continue;
                }
                let named_shim = lower.starts_with("shim");
                if !(named_shim || is_fallback_dir && lower.starts_with("boot")) {
                    continue;
                }
                if file.metadata().map_or(true, |m| m.len() > MAX_SHIM_BYTES) {
                    continue;
                }
                let bytes = match std::fs::read(file.path()) {
                    Ok(bytes) => bytes,
                    Err(e) => {
                        if e.kind() == std::io::ErrorKind::PermissionDenied {
                            unreadable.push(format!("{root}/{vendor_name}/{name}"));
                        }
                        continue;
                    }
                };
                let version = embedded_shim_version(&bytes);
                if !named_shim && version.is_none() && !has_shim_sbat_line(&bytes) {
                    continue;
                }
                let digest = hex::encode(Sha256::digest(&bytes));
                found.push((digest, format!("{root}/{vendor_name}/{name}"), version));
            }
        }
    }
    found.sort();
    let mut copies: Vec<(String, ShimCopy)> = Vec::new();
    for (digest, path, version) in found {
        match copies.iter_mut().find(|(d, _)| *d == digest) {
            Some((_, copy)) => copy.paths.push(path),
            None => copies.push((
                digest,
                ShimCopy {
                    paths: vec![path],
                    version,
                },
            )),
        }
    }
    ShimScan {
        copies: copies.into_iter().map(|(_, copy)| copy).collect(),
        unreadable,
    }
}

/// The version shim's build embeds as `$Version: 15.8 $`. The SBAT line
/// `shim,4,UEFI shim,shim,1,...` is not it: its fields are the component's
/// SBAT generation (4) and the generation of the UEFI shim entry (1).
fn embedded_shim_version(bytes: &[u8]) -> Option<String> {
    const MARKER: &[u8] = b"$Version: ";
    let start = bytes.windows(MARKER.len()).position(|w| w == MARKER)? + MARKER.len();
    let tail = &bytes[start..];
    let end = tail.iter().take(40).position(|&b| b == b' ' || b == 0)?;
    let version = std::str::from_utf8(&tail[..end]).ok()?;
    let plausible = !version.is_empty()
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'~' | b'+' | b'_' | b'-'));
    plausible.then(|| version.to_string())
}

fn has_shim_sbat_line(bytes: &[u8]) -> bool {
    bytes
        .windows(6)
        .enumerate()
        .any(|(i, w)| w == b"shim,4" && (i == 0 || matches!(bytes[i - 1], b'\n' | 0)))
}

fn shim_version_check(copies: &[ShimCopy]) -> CheckResult {
    let files: usize = copies.iter().map(|c| c.paths.len()).sum();
    let shims: Vec<(String, String)> = copies
        .iter()
        .map(|c| {
            (
                c.paths.join(", "),
                c.version.clone().unwrap_or_else(|| "unknown".to_string()),
            )
        })
        .collect();

    let mut notes = Vec::new();
    let mut advice = Vec::new();
    for copy in copies {
        let Some(version) = &copy.version else {
            notes.push(format!(
                "{}: no version marker in the binary",
                copy.paths.join(", ")
            ));
            continue;
        };
        for quirk in crate::quirks::quirks_db().all() {
            let Some(pattern) = &quirk.matchspec.shim_binary_version_pattern else {
                continue;
            };
            let in_range = regex::Regex::new(pattern).is_ok_and(|re| re.is_match(version));
            if in_range {
                notes.push(format!(
                    "shim {version} ({}) is in the range of quirk {}; the binary carries the \
                     upstream version, not the distribution's package revision, so it can't \
                     show whether this build has the bug",
                    copy.paths.join(", "),
                    quirk.id
                ));
                advice.push(quirk.remediation.workaround.clone());
            }
        }
    }
    advice.sort();
    advice.dedup();

    let decided = notes.is_empty();
    let mut human = format!(
        "{} distinct shim binar{} ({} file{})",
        copies.len(),
        if copies.len() == 1 { "y" } else { "ies" },
        files,
        if files == 1 { "" } else { "s" }
    );
    if decided {
        human.push('.');
    } else {
        human.push_str(". ");
        human.push_str(&notes.join("; "));
    }
    CheckResult {
        name: "shim-mok.shim-version".to_string(),
        status: if decided { Status::Pass } else { Status::Info },
        severity: Severity::Info,
        claim: json!({ "shims": shims }),
        verification: None,
        evidence: serde_json::Value::Null,
        remediation: (!advice.is_empty()).then(|| advice.join("; ")),
        quirk_refs: Vec::new(),
        actions: Vec::new(),
        human,
    }
}
