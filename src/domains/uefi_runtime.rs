//! Domain 2: uefi-runtime — EFI System Table revision + Runtime Services
//! revision + (opt-in --invasive) NVRAM round-trip.

use serde_json::json;

use super::CapabilityDomain;
use crate::ctx::Context;
use crate::report::{CheckResult, DomainName, DomainResult, Status};

pub struct UefiRuntimeDomain;

impl CapabilityDomain for UefiRuntimeDomain {
    fn discover(&self, ctx: &Context) -> DomainResult {
        let mut checks = Vec::new();

        if !ctx.exists("/sys/firmware/efi") {
            checks.push(CheckResult::skip(
                "uefi-runtime.system-table",
                "Not applicable on BIOS-booted systems",
            ));
            return DomainResult {
                name: DomainName::UefiRuntime,
                status: Status::Skip,
                checks,
            };
        }

        let systab = ctx.read_to_string("/sys/firmware/efi/systab").ok();
        checks.push(
            CheckResult::pass(
                "uefi-runtime.system-table",
                if systab.is_some() {
                    "EFI System Table info present in /sys/firmware/efi/systab".to_string()
                } else {
                    "EFI System Table info not exposed by kernel (older Linux); efi runtime services still expected to work".to_string()
                },
            )
            .with_claim(json!({
                "systab_excerpt": systab.as_ref().map(|s| s.lines().take(8).collect::<Vec<_>>().join("\n")),
            })),
        );

        let mut count = 0;
        if let Ok(rd) = std::fs::read_dir(ctx.path("/sys/firmware/efi/efivars")) {
            count = rd.flatten().count();
        }
        checks.push(
            CheckResult::pass(
                "uefi-runtime.variable-count",
                format!("{} UEFI variables visible via efivarfs", count),
            )
            .with_claim(json!({ "variable_count": count })),
        );

        let status = Status::worst_of(checks.iter().map(|c| c.status));
        DomainResult {
            name: DomainName::UefiRuntime,
            status,
            checks,
        }
    }

    fn verify(&self, ctx: &Context, result: &mut DomainResult) {
        result
            .checks
            .push(crate::verify::nvram_round_trip::run(ctx));
        result.status = Status::worst_of(result.checks.iter().map(|c| c.status));
    }
}
