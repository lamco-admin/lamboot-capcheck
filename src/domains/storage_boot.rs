//! Domain 7: storage-boot - partition tables + ESP + BLS entries + PE32+ loaders.

use std::path::PathBuf;

use serde_json::json;

use super::CapabilityDomain;
use crate::ctx::Context;
use crate::report::{CheckResult, DomainName, DomainResult, Status};

pub struct StorageBootDomain;

impl CapabilityDomain for StorageBootDomain {
    fn discover(&self, ctx: &Context) -> DomainResult {
        let mut checks = Vec::new();

        // Locate ESP - search common mountpoints in order.
        let esp_candidates = ["/boot/efi", "/efi", "/boot"];
        let mut esp_mount: Option<&str> = None;
        for c in &esp_candidates {
            if ctx.exists(format!("{}/EFI", c)) {
                esp_mount = Some(c);
                break;
            }
        }

        if let Some(mount) = esp_mount {
            checks.push(
                CheckResult::pass(
                    "storage-boot.esp-location",
                    format!("ESP mounted at {}", mount),
                )
                .with_claim(json!({ "esp_mount": mount })),
            );

            // Enumerate EFI/*/ subdirs
            let efi_dir = ctx.path(format!("{}/EFI", mount));
            let mut subdirs = Vec::new();
            if let Ok(rd) = std::fs::read_dir(&efi_dir) {
                for e in rd.flatten() {
                    if e.file_type().is_ok_and(|t| t.is_dir())
                        && let Some(n) = e.file_name().to_str()
                    {
                        subdirs.push(n.to_string());
                    }
                }
            }
            subdirs.sort();
            checks.push(
                CheckResult::pass(
                    "storage-boot.esp-vendors",
                    format!("EFI vendor dirs on ESP: {}", subdirs.join(", ")),
                )
                .with_claim(json!({ "vendors": subdirs })),
            );

            // BLS entries
            let bls_dir = ctx.path(format!("{}/loader/entries", mount));
            let mut bls_entries: Vec<String> = Vec::new();
            if let Ok(rd) = std::fs::read_dir(&bls_dir) {
                for e in rd.flatten() {
                    if let Some(n) = e.file_name().to_str()
                        && n.ends_with(".conf")
                    {
                        bls_entries.push(n.to_string());
                    }
                }
            }
            bls_entries.sort();
            checks.push(
                CheckResult::pass(
                    "storage-boot.bls-entries",
                    format!("{} BLS Type-1 entries", bls_entries.len()),
                )
                .with_claim(json!({ "entries": bls_entries })),
            );
        } else {
            let unreadable = esp_candidates
                .iter()
                .find(|c| ctx.denied(format!("{}/EFI", c)));
            checks.push(CheckResult::skip(
                "storage-boot.esp-location",
                match unreadable {
                    Some(mount) => format!(
                        "Can't read the ESP at {mount} (permission denied). Run as root to check it"
                    ),
                    None => "No ESP candidate found (/boot/efi, /efi, /boot)".to_string(),
                },
            ));
        }

        // Partition table discovery
        let mut disks = Vec::new();
        if let Ok(rd) = std::fs::read_dir(ctx.path("/sys/block")) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if name.starts_with("loop")
                    || name.starts_with("ram")
                    || name.starts_with("zram")
                    || name.starts_with("dm-")
                {
                    continue;
                }
                disks.push(name);
            }
        }
        disks.sort();
        checks.push(
            CheckResult::pass(
                "storage-boot.disks",
                format!("Block devices: {}", disks.join(", ")),
            )
            .with_claim(json!({ "disks": disks })),
        );

        let status = Status::worst_of(checks.iter().map(|c| c.status));
        DomainResult {
            name: DomainName::StorageBoot,
            status,
            checks,
        }
    }

    fn verify(&self, ctx: &Context, result: &mut DomainResult) {
        // VERIFY: for each *.efi on the ESP, validate PE32+ header.
        let esp_candidates = ["/boot/efi", "/efi", "/boot"];
        let mut esp_mount: Option<String> = None;
        for c in &esp_candidates {
            if ctx.exists(format!("{}/EFI", c)) {
                esp_mount = Some((*c).to_string());
                break;
            }
        }
        let Some(mount) = esp_mount else {
            return;
        };

        let efi_dir = ctx.path(format!("{}/EFI", mount));
        let mut efi_files: Vec<PathBuf> = Vec::new();
        collect_efi_files(&efi_dir, &mut efi_files, 4);

        let mut valid_count = 0usize;
        let mut invalid: Vec<String> = Vec::new();
        for p in &efi_files {
            if let Ok(bytes) = std::fs::read(p) {
                if pe32plus_valid(&bytes) {
                    valid_count += 1;
                } else {
                    invalid.push(p.display().to_string());
                }
            }
        }

        let total = efi_files.len();
        let status = if invalid.is_empty() && total > 0 {
            Status::Pass
        } else if invalid.is_empty() {
            Status::Info
        } else {
            Status::Warn
        };
        result.checks.push(CheckResult {
            name: "storage-boot.esp-loader-pe".to_string(),
            status,
            severity: crate::report::Severity::Info,
            claim: json!({ "total_efi_files": total, "valid": valid_count, "invalid_count": invalid.len() }),
            verification: Some(json!({
                "method": "pe32plus-header-check",
                "valid": valid_count,
                "invalid": invalid,
            })),
            evidence: serde_json::Value::Null,
            remediation: if invalid.is_empty() {
                None
            } else {
                Some("Invalid PE32+ binaries on ESP - investigate via `objdump -h`".to_string())
            },
            quirk_refs: Vec::new(),
            actions: Vec::new(),
            human: format!(
                "{}/{} *.efi files on ESP have valid PE32+ headers",
                valid_count, total
            ),
        });

        result.checks.push(crate::verify::esp_free_space::run(ctx));
        result.checks.push(crate::verify::lvm_thin_root::run(ctx));
        result.status = Status::worst_of(result.checks.iter().map(|c| c.status));
    }
}

fn collect_efi_files(dir: &PathBuf, out: &mut Vec<PathBuf>, depth: usize) {
    if depth == 0 {
        return;
    }
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                collect_efi_files(&p, out, depth - 1);
            } else if p
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("efi"))
            {
                out.push(p);
            }
        }
    }
}

fn pe32plus_valid(bytes: &[u8]) -> bool {
    if bytes.len() < 0x40 {
        return false;
    }
    // MZ header
    if bytes[0] != b'M' || bytes[1] != b'Z' {
        return false;
    }
    let pe_off = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    if pe_off + 4 + 20 > bytes.len() {
        return false;
    }
    if &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return false;
    }
    // COFF header machine field at pe_off+4
    let machine = u16::from_le_bytes([bytes[pe_off + 4], bytes[pe_off + 5]]);
    // 0x8664 = AMD64, 0xAA64 = AArch64
    matches!(machine, 0x8664 | 0xAA64 | 0x014C | 0x01C2 | 0x01C4)
}
