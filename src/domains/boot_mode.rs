//! Domain 6: boot-mode - UEFI vs BIOS + UEFI Boot#### entries.

use serde_json::json;

use super::CapabilityDomain;
use crate::ctx::Context;
use crate::report::{BootMode, CheckResult, DomainName, DomainResult, Severity, Status};

pub struct BootModeDomain;

impl CapabilityDomain for BootModeDomain {
    fn discover(&self, ctx: &Context) -> DomainResult {
        let mut checks = Vec::new();

        let efi_present = ctx.exists("/sys/firmware/efi");
        let efivars_present = ctx.exists("/sys/firmware/efi/efivars");
        let mode = if efi_present {
            BootMode::Uefi
        } else {
            BootMode::Bios
        };

        checks.push(CheckResult {
            name: "boot-mode.firmware-type".to_string(),
            status: Status::Pass,
            severity: Severity::Info,
            claim: json!({
                "mode": format!("{:?}", mode).to_lowercase(),
                "efi_present": efi_present,
                "efivars_present": efivars_present,
            }),
            verification: None,
            evidence: json!({
                "files_read": ["/sys/firmware/efi", "/sys/firmware/efi/efivars"],
            }),
            remediation: None,
            quirk_refs: Vec::new(),
            actions: Vec::new(),
            human: match mode {
                BootMode::Uefi => "System is UEFI-booted (efivarfs present).".to_string(),
                BootMode::Bios => "System is BIOS-booted (no /sys/firmware/efi).".to_string(),
                BootMode::Unknown => "Unable to determine boot mode.".to_string(),
            },
        });

        // Boot#### enumeration (only meaningful in UEFI mode)
        if mode == BootMode::Uefi {
            let boot_current =
                read_boot_numbers(ctx, "BootCurrent-8be4df61-93ca-11d2-aa0d-00e098032b8c");
            let boot_order =
                read_boot_numbers(ctx, "BootOrder-8be4df61-93ca-11d2-aa0d-00e098032b8c");
            checks.push(
                CheckResult::pass(
                    "boot-mode.boot-current",
                    format!(
                        "BootCurrent: {}",
                        boot_current
                            .clone()
                            .unwrap_or_else(|| "<unread>".to_string())
                    ),
                )
                .with_claim(json!({
                    "boot_current_hex": boot_current,
                    "boot_order_hex": boot_order,
                })),
            );

            // Enumerate Boot#### entries by scanning the efivars dir
            let efivars_dir = ctx.path("/sys/firmware/efi/efivars");
            let mut entries = Vec::new();
            if let Ok(rd) = std::fs::read_dir(&efivars_dir) {
                for e in rd.flatten() {
                    let name = e.file_name().to_string_lossy().to_string();
                    if name.starts_with("Boot")
                        && name.len() > 4
                        && name.as_bytes()[4..8].iter().all(u8::is_ascii_hexdigit)
                    {
                        entries.push(name);
                    }
                }
            }
            entries.sort();
            checks.push(
                CheckResult::pass(
                    "boot-mode.boot-entries",
                    format!("{} Boot#### entries discovered", entries.len()),
                )
                .with_claim(json!({ "entries": entries.iter().take(20).collect::<Vec<_>>() })),
            );
        } else {
            checks.push(CheckResult::skip(
                "boot-mode.boot-current",
                "BootCurrent not applicable on BIOS-booted systems",
            ));
            checks.push(CheckResult::skip(
                "boot-mode.boot-entries",
                "Boot#### entries not applicable on BIOS-booted systems",
            ));
        }

        let status = Status::worst_of(checks.iter().map(|c| c.status));
        DomainResult {
            name: DomainName::BootMode,
            status,
            checks,
        }
    }

    fn verify(&self, ctx: &Context, result: &mut DomainResult) {
        result.checks.push(crate::verify::bls::run(ctx));
        result.checks.push(crate::verify::cmdline_drift::run(ctx));
        result.status = Status::worst_of(result.checks.iter().map(|c| c.status));
    }
}

/// Read a variable holding little-endian u16 entry numbers (BootCurrent,
/// BootOrder) and print them as efibootmgr does: four upper-case hex digits
/// per entry, comma separated. The value follows the 4-byte attribute prefix;
/// a trailing odd byte is dropped, since it can't be an entry number.
fn read_boot_numbers(ctx: &Context, name: &str) -> Option<String> {
    let bytes = ctx
        .read_bytes(format!("/sys/firmware/efi/efivars/{}", name))
        .ok()?;
    let value = bytes.get(4..).unwrap_or_default();
    if value.len() < 2 {
        return Some("<empty>".to_string());
    }
    let numbers: Vec<String> = value
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| format!("{:04X}", u16::from_le_bytes(*pair)))
        .collect();
    Some(numbers.join(","))
}
