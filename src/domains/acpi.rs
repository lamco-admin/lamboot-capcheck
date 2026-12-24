//! Domain 8: ACPI - full table list + header parse + checksum verify +
//! IOMMU consistency probe.
//!
//! Per ACPI Spec 6.5 §5.2. Each ACPI table starts with a 36-byte common
//! header (Signature, Length, Revision, Checksum, OEMID, OEMTableID,
//! OEMRevision, CreatorID, CreatorRevision). We parse that and key-table
//! bodies for FADT/MADT/MCFG/DMAR.

use serde_json::json;
use std::path::PathBuf;

use super::CapabilityDomain;
use crate::ctx::Context;
use crate::report::{CheckResult, DomainName, DomainResult, RemediationAction, Severity, Status};

pub struct AcpiDomain;

const ACPI_DENIED: &str =
    "Can't read /sys/firmware/acpi/tables (permission denied). Run as root to check the tables";

impl CapabilityDomain for AcpiDomain {
    fn discover(&self, ctx: &Context) -> DomainResult {
        let mut checks = Vec::new();
        let tables = enumerate_tables(ctx);

        if tables.is_empty() {
            checks.push(CheckResult::skip(
                "acpi.table-list",
                if ctx.denied("/sys/firmware/acpi/tables") {
                    ACPI_DENIED
                } else {
                    "No ACPI tables exposed via /sys/firmware/acpi/tables/"
                },
            ));
            return DomainResult {
                name: DomainName::Acpi,
                status: Status::Skip,
                checks,
            };
        }

        let names: Vec<String> = tables.iter().map(|t| t.name.clone()).collect();
        checks.push(
            CheckResult::pass(
                "acpi.table-list",
                format!("{} ACPI tables: {}", tables.len(), names.join(", ")),
            )
            .with_claim(json!({ "tables": names })),
        );

        // Parse key-table headers
        for tbl in &tables {
            let lname = tbl.name.to_ascii_lowercase();
            // Only parse the well-known short-signature tables
            if !matches!(
                lname.as_str(),
                "apic" | "facp" | "mcfg" | "dmar" | "ivrs" | "tpm2" | "hpet" | "ssdt"
            ) {
                continue;
            }
            let Ok(bytes) = std::fs::read(&tbl.path) else {
                continue;
            };
            if let Some(header) = parse_acpi_header(&bytes) {
                let body_summary = match tbl.name.as_str() {
                    "FACP" => parse_fadt(&bytes),
                    "APIC" => parse_madt(&bytes),
                    "MCFG" => parse_mcfg(&bytes),
                    "DMAR" => parse_dmar(&bytes),
                    "TPM2" => parse_tpm2(&bytes),
                    _ => serde_json::Value::Null,
                };
                checks.push(
                    CheckResult::pass(
                        format!("acpi.{}-header", tbl.name.to_ascii_lowercase()),
                        format!(
                            "{}: rev={}, length={}, OEM=\"{} / {}\"",
                            tbl.name,
                            header.revision,
                            header.length,
                            header.oem_id,
                            header.oem_table_id
                        ),
                    )
                    .with_claim(json!({
                        "header": header,
                        "body": body_summary,
                    })),
                );
            }
        }

        let status = Status::worst_of(checks.iter().map(|c| c.status));
        DomainResult {
            name: DomainName::Acpi,
            status,
            checks,
        }
    }

    fn verify(&self, ctx: &Context, result: &mut DomainResult) {
        // Checksum every table
        let tables = enumerate_tables(ctx);
        let mut good: Vec<String> = Vec::new();
        let mut bad: Vec<String> = Vec::new();
        let mut denied_tables = 0usize;
        for tbl in &tables {
            if !has_checksum_field(&tbl.name) {
                continue;
            }
            let read = std::fs::read(&tbl.path);
            if read
                .as_ref()
                .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
            {
                denied_tables += 1;
            }
            if let Ok(bytes) = read {
                let sum: u32 = bytes.iter().map(|b| u32::from(*b)).sum();
                if (sum & 0xFF) == 0 {
                    good.push(tbl.name.clone());
                } else {
                    bad.push(format!("{}: {:#x}", tbl.name, sum & 0xFF));
                }
            }
        }
        let checksum_status = if bad.is_empty() {
            if good.is_empty() {
                Status::Skip
            } else {
                Status::Pass
            }
        } else {
            Status::Fail
        };
        result.checks.push(CheckResult {
            name: "acpi.checksums".to_string(),
            status: checksum_status,
            severity: if bad.is_empty() {
                Severity::Info
            } else {
                Severity::Error
            },
            claim: json!({ "good": good.len(), "bad": bad.len() }),
            verification: Some(json!({
                "method": "8bit-sum-to-zero",
                "tables_good": good,
                "tables_bad": bad,
            })),
            evidence: serde_json::Value::Null,
            remediation: if bad.is_empty() {
                None
            } else {
                Some(
                    "ACPI table(s) failed 8-bit-sum-to-zero checksum. Firmware bug or kernel partial-read issue. Investigate with `acpidump | iasl -d`."
                        .to_string(),
                )
            },
            quirk_refs: Vec::new(),
            actions: if bad.is_empty() {
                Vec::new()
            } else {
                // FACS-only failures are almost always benign (kernel exposes the
                // runtime-mutated copy in sysfs). For any other table, point the
                // operator at the diagnostic walkthrough - there's no command
                // that can fix a firmware-side checksum bug.
                let only_facs = bad.iter().all(|s| s.starts_with("FACS:"));
                if only_facs {
                    vec![RemediationAction::open_url(
                        "FACS checksum mismatch is benign on most kernels (sysfs exposes runtime copy)",
                        "https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/remediation.md#acpi-checksums-facs",
                    )]
                } else {
                    vec![RemediationAction::open_url(
                        "Investigate failing ACPI tables with acpidump + iasl",
                        "https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/remediation.md#acpi-checksums",
                    )]
                }
            },
            human: if bad.is_empty() {
                if good.is_empty()
                    && (denied_tables > 0 || ctx.denied("/sys/firmware/acpi/tables"))
                {
                    ACPI_DENIED.to_string()
                } else {
                    format!("{} ACPI tables passed checksum; 0 failed", good.len())
                }
            } else {
                format!(
                    "{} ACPI tables passed checksum; {} failed: {}",
                    good.len(),
                    bad.len(),
                    bad.join(", ")
                )
            },
        });

        // IOMMU groups probe - cross-check ACPI claim vs kernel reality.
        let has_dmar = tables.iter().any(|t| t.name == "DMAR");
        let has_ivrs = tables.iter().any(|t| t.name == "IVRS");
        let iommu_claimed = has_dmar || has_ivrs;
        let iommu_kernel_groups: Vec<String> = std::fs::read_dir(ctx.path("/sys/class/iommu"))
            .map(|rd| {
                rd.flatten()
                    .filter_map(|e| e.file_name().to_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let iommu_kernel_active = !iommu_kernel_groups.is_empty();

        let (status, narrative) = match (iommu_claimed, iommu_kernel_active) {
            (true, true) => (Status::Pass, "ACPI claims IOMMU (DMAR/IVRS) AND kernel populated /sys/class/iommu/. Working.".to_string()),
            (true, false) => (
                Status::Fail,
                format!(
                    "ACPI claims IOMMU (DMAR={}, IVRS={}) but kernel /sys/class/iommu/ is empty. IOMMU advertised but not functional - likely needs `intel_iommu=on` / `amd_iommu=on` on the kernel cmdline.",
                    has_dmar, has_ivrs
                ),
            ),
            (false, true) => (
                Status::Warn,
                "Kernel /sys/class/iommu/ populated but ACPI lacks DMAR/IVRS. Unusual; possibly virtual IOMMU.".to_string(),
            ),
            (false, false) => (Status::Info, "No IOMMU claimed and none active. Bare metal without VT-d/AMD-Vi, or VM without virtual IOMMU.".to_string()),
        };
        result.checks.push(
            CheckResult {
                name: "acpi.iommu-groups".to_string(),
                status,
                severity: match status {
                    Status::Fail => Severity::Warning,
                    Status::Warn => Severity::Info,
                    _ => Severity::Info,
                },
                claim: json!({
                    "has_dmar": has_dmar,
                    "has_ivrs": has_ivrs,
                    "kernel_iommu_groups": iommu_kernel_groups,
                }),
                verification: Some(json!({
                    "method": "iommu-groups",
                    "iommu_claimed": iommu_claimed,
                    "iommu_kernel_active": iommu_kernel_active,
                })),
                evidence: serde_json::Value::Null,
                remediation: if matches!(status, Status::Fail) {
                    Some("Add `intel_iommu=on iommu=pt` (Intel) or `amd_iommu=on iommu=pt` (AMD) to kernel cmdline; reboot.".to_string())
                } else {
                    None
                },
                quirk_refs: Vec::new(),
            actions: Vec::new(),
                human: narrative,
            },
        );

        result.status = Status::worst_of(result.checks.iter().map(|c| c.status));
    }
}

#[derive(Debug)]
struct AcpiTable {
    name: String,
    path: PathBuf,
}

/// Whether an ACPI table carries the standard header's checksum byte. FACS
/// does not: its header is signature, length and hardware signature (ACPI
/// 6.5 §5.2.10), and the OS writes its waking vector and global lock, so its
/// bytes never summed to zero by design. Summing it reported a firmware bug
/// on every healthy machine. Linux names repeated tables `SSDT1`, `SSDT2`.
fn has_checksum_field(table_name: &str) -> bool {
    !table_name.starts_with("FACS")
}

fn enumerate_tables(ctx: &Context) -> Vec<AcpiTable> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(ctx.path("/sys/firmware/acpi/tables")) {
        for e in rd.flatten() {
            if let Some(name) = e.file_name().to_str()
                && e.file_type().is_ok_and(|t| t.is_file())
            {
                out.push(AcpiTable {
                    name: name.to_string(),
                    path: e.path(),
                });
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

#[derive(Debug, serde::Serialize)]
struct AcpiHeader {
    signature: String,
    length: u32,
    revision: u8,
    oem_id: String,
    oem_table_id: String,
    oem_revision: u32,
    creator_id: String,
    creator_revision: u32,
}

fn parse_acpi_header(bytes: &[u8]) -> Option<AcpiHeader> {
    if bytes.len() < 36 {
        return None;
    }
    Some(AcpiHeader {
        signature: String::from_utf8_lossy(&bytes[0..4]).to_string(),
        length: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        revision: bytes[8],
        oem_id: String::from_utf8_lossy(&bytes[10..16]).trim().to_string(),
        oem_table_id: String::from_utf8_lossy(&bytes[16..24]).trim().to_string(),
        oem_revision: u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]),
        creator_id: String::from_utf8_lossy(&bytes[28..32]).trim().to_string(),
        creator_revision: u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]),
    })
}

fn parse_fadt(bytes: &[u8]) -> serde_json::Value {
    // FADT body starts at offset 36. We care about: FACS pointer, DSDT pointer,
    // preferred PM profile, SCI_INT, SMI_CMD, ACPI_ENABLE/DISABLE, IAPC_BOOT_ARCH.
    if bytes.len() < 109 {
        return serde_json::Value::Null;
    }
    let facs = u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
    let dsdt = u32::from_le_bytes([bytes[40], bytes[41], bytes[42], bytes[43]]);
    let pm_profile = bytes[45];
    let sci_int = u16::from_le_bytes([bytes[46], bytes[47]]);
    let iapc_boot_arch = u16::from_le_bytes([
        bytes[109.min(bytes.len() - 1)],
        bytes[(110).min(bytes.len() - 1)],
    ]);
    let pm_profile_name = match pm_profile {
        0 => "Unspecified",
        1 => "Desktop",
        2 => "Mobile",
        3 => "Workstation",
        4 => "Enterprise Server",
        5 => "SOHO Server",
        6 => "Appliance PC",
        7 => "Performance Server",
        8 => "Tablet",
        _ => "Reserved",
    };
    json!({
        "facs_addr": format!("{:#x}", facs),
        "dsdt_addr": format!("{:#x}", dsdt),
        "pm_profile": pm_profile,
        "pm_profile_name": pm_profile_name,
        "sci_int": sci_int,
        "iapc_boot_arch": iapc_boot_arch,
    })
}

fn parse_madt(bytes: &[u8]) -> serde_json::Value {
    // MADT body: LAPIC address (4) + flags (4) + variable structures.
    if bytes.len() < 44 {
        return serde_json::Value::Null;
    }
    let lapic_addr = u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
    let flags = u32::from_le_bytes([bytes[40], bytes[41], bytes[42], bytes[43]]);

    // Iterate sub-structures (each: Type/Length/...)
    let mut structures = serde_json::Map::new();
    let mut off = 44;
    while off + 2 <= bytes.len() {
        let stype = bytes[off];
        let slen = bytes[off + 1] as usize;
        if slen == 0 || off + slen > bytes.len() {
            break;
        }
        let key = match stype {
            0x00 => "lapic",
            0x01 => "ioapic",
            0x02 => "interrupt_source_override",
            0x03 => "nmi_source",
            0x04 => "lapic_nmi",
            0x09 => "x2apic",
            0x0B => "gicc",
            0x0C => "gicd",
            0x0F => "gic_msi_frame",
            _ => "other",
        };
        *structures.entry(key.to_string()).or_insert(json!(0)) = json!(
            structures
                .get(key)
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(0)
                + 1
        );
        off += slen;
    }
    json!({
        "lapic_addr": format!("{:#x}", lapic_addr),
        "pcat_compat_flag": (flags & 1) == 1,
        "structures_count": structures,
    })
}

fn parse_mcfg(bytes: &[u8]) -> serde_json::Value {
    // MCFG body: 8 reserved bytes after header, then N * 16-byte Configuration Space entries
    if bytes.len() < 36 + 8 {
        return serde_json::Value::Null;
    }
    let mut entries = Vec::new();
    let mut off = 44;
    while off + 16 <= bytes.len() {
        let base = u64::from_le_bytes([
            bytes[off],
            bytes[off + 1],
            bytes[off + 2],
            bytes[off + 3],
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ]);
        let pci_seg = u16::from_le_bytes([bytes[off + 8], bytes[off + 9]]);
        let start_bus = bytes[off + 10];
        let end_bus = bytes[off + 11];
        entries.push(json!({
            "base_address": format!("{:#x}", base),
            "pci_segment": pci_seg,
            "start_bus": start_bus,
            "end_bus": end_bus,
        }));
        off += 16;
    }
    json!({ "configuration_spaces": entries })
}

fn parse_dmar(bytes: &[u8]) -> serde_json::Value {
    // DMAR body: 1-byte host_addr_width + 1-byte flags + 10 reserved + remarks
    if bytes.len() < 36 + 12 {
        return serde_json::Value::Null;
    }
    let host_addr_width = bytes[36];
    let flags = bytes[37];
    let intr_remap_supported = (flags & 0x01) != 0;
    let x2apic_opt_out = (flags & 0x02) != 0;

    // Walk DMAR remarks (DRHD, RMRR, ATSR, RHSA, ANDD)
    let mut counts = serde_json::Map::new();
    let mut off = 48;
    while off + 4 <= bytes.len() {
        let stype = u16::from_le_bytes([bytes[off], bytes[off + 1]]);
        let slen = u16::from_le_bytes([bytes[off + 2], bytes[off + 3]]) as usize;
        if slen == 0 || off + slen > bytes.len() {
            break;
        }
        let key = match stype {
            0 => "drhd",
            1 => "rmrr",
            2 => "atsr",
            3 => "rhsa",
            4 => "andd",
            _ => "other",
        };
        *counts.entry(key.to_string()).or_insert(json!(0)) = json!(
            counts
                .get(key)
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(0)
                + 1
        );
        off += slen;
    }
    json!({
        "host_addr_width": host_addr_width,
        "intr_remap_supported": intr_remap_supported,
        "x2apic_opt_out": x2apic_opt_out,
        "remarks": counts,
    })
}

fn parse_tpm2(bytes: &[u8]) -> serde_json::Value {
    // TPM2 ACPI table: platform_class(2), reserved(2), control_area_addr(8),
    // start_method(4), ...
    if bytes.len() < 36 + 16 {
        return serde_json::Value::Null;
    }
    let platform_class = u16::from_le_bytes([bytes[36], bytes[37]]);
    let control_area = u64::from_le_bytes([
        bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
    ]);
    let start_method = u32::from_le_bytes([bytes[48], bytes[49], bytes[50], bytes[51]]);
    json!({
        "platform_class": platform_class,
        "control_area_addr": format!("{:#x}", control_area),
        "start_method": start_method,
    })
}

#[cfg(test)]
mod tests {
    use super::has_checksum_field;

    #[test]
    fn facs_is_not_checksummed() {
        assert!(!has_checksum_field("FACS"));
        assert!(has_checksum_field("FACP"));
        assert!(has_checksum_field("DSDT"));
        assert!(has_checksum_field("SSDT1"));
    }
}
