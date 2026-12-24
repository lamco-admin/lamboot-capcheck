//! Domain 1: firmware-id - SMBIOS Type 0/1 + cross-source consistency.

use serde_json::json;

use super::CapabilityDomain;
use crate::ctx::Context;
use crate::report::{CheckResult, DomainName, DomainResult, Status};

pub struct FirmwareIdDomain;

impl CapabilityDomain for FirmwareIdDomain {
    fn discover(&self, ctx: &Context) -> DomainResult {
        let mut checks = Vec::new();

        // smbios-type-0 (BIOS info)
        let bios_vendor = ctx.read_trim("/sys/class/dmi/id/bios_vendor").ok();
        let bios_version = ctx.read_trim("/sys/class/dmi/id/bios_version").ok();
        let bios_date = ctx.read_trim("/sys/class/dmi/id/bios_date").ok();
        if bios_vendor.is_some() || bios_version.is_some() {
            checks.push(
                CheckResult::pass(
                    "firmware-id.smbios-type-0",
                    format!(
                        "BIOS vendor: {} - version: {} - date: {}",
                        bios_vendor
                            .clone()
                            .unwrap_or_else(|| "<unknown>".to_string()),
                        bios_version
                            .clone()
                            .unwrap_or_else(|| "<unknown>".to_string()),
                        bios_date.clone().unwrap_or_else(|| "<unknown>".to_string()),
                    ),
                )
                .with_claim(json!({
                    "bios_vendor": bios_vendor,
                    "bios_version": bios_version,
                    "bios_date": bios_date,
                })),
            );
        } else {
            checks.push(CheckResult::skip(
                "firmware-id.smbios-type-0",
                "No SMBIOS Type 0 readable via /sys/class/dmi/id/ (no DMI subsystem)",
            ));
        }

        // smbios-type-1 (System info)
        let sys_vendor = ctx.read_trim("/sys/class/dmi/id/sys_vendor").ok();
        let product_name = ctx.read_trim("/sys/class/dmi/id/product_name").ok();
        let product_version = ctx.read_trim("/sys/class/dmi/id/product_version").ok();
        let product_serial = ctx.read_trim("/sys/class/dmi/id/product_serial").ok();
        let product_uuid = ctx.read_trim("/sys/class/dmi/id/product_uuid").ok();
        let chassis_type = ctx.read_trim("/sys/class/dmi/id/chassis_type").ok();
        if sys_vendor.is_some() || product_name.is_some() {
            checks.push(
                CheckResult::pass(
                    "firmware-id.smbios-type-1",
                    format!(
                        "System: {} / {} (chassis {})",
                        sys_vendor
                            .clone()
                            .unwrap_or_else(|| "<unknown>".to_string()),
                        product_name
                            .clone()
                            .unwrap_or_else(|| "<unknown>".to_string()),
                        chassis_type.clone().unwrap_or_else(|| "?".to_string()),
                    ),
                )
                .with_claim(json!({
                    "sys_vendor": sys_vendor,
                    "product_name": product_name,
                    "product_version": product_version,
                    "product_serial": product_serial,
                    "product_uuid": product_uuid,
                    "chassis_type": chassis_type,
                })),
            );
        } else {
            checks.push(CheckResult::skip(
                "firmware-id.smbios-type-1",
                "No SMBIOS Type 1 readable",
            ));
        }

        // smbios-board (Type 2)
        let board_vendor = ctx.read_trim("/sys/class/dmi/id/board_vendor").ok();
        let board_name = ctx.read_trim("/sys/class/dmi/id/board_name").ok();
        if board_vendor.is_some() || board_name.is_some() {
            checks.push(
                CheckResult::pass(
                    "firmware-id.smbios-type-2",
                    format!(
                        "Board: {} / {}",
                        board_vendor
                            .clone()
                            .unwrap_or_else(|| "<unknown>".to_string()),
                        board_name
                            .clone()
                            .unwrap_or_else(|| "<unknown>".to_string()),
                    ),
                )
                .with_claim(json!({
                    "board_vendor": board_vendor,
                    "board_name": board_name,
                })),
            );
        }

        // smbios-consistency - cross-check sysfs DMI vs raw DMI table
        // (placeholder: real impl uses smbios-lib to parse /sys/firmware/dmi/tables/DMI
        // and compares to the /sys/class/dmi/id text mirrors)
        let raw_dmi_present = ctx.exists("/sys/firmware/dmi/tables/DMI");
        let dmi_id_present = ctx.exists("/sys/class/dmi/id");
        // A snapshot bundle keeps the sysfs mirrors but never the raw table, so
        // a replay would always look asymmetric.
        let raw_table_not_captured =
            !raw_dmi_present && dmi_id_present && ctx.mode == crate::ctx::ContextMode::Offline;
        let consistency_status = match (raw_dmi_present, dmi_id_present) {
            (true, true) => Status::Pass,
            (false, false) => Status::Skip,
            _ if raw_table_not_captured => Status::Skip,
            _ => Status::Warn,
        };
        checks.push(CheckResult {
            name: "firmware-id.smbios-consistency".to_string(),
            status: consistency_status,
            severity: crate::report::Severity::Info,
            claim: json!({
                "raw_dmi_present": raw_dmi_present,
                "dmi_id_present": dmi_id_present,
            }),
            verification: None,
            evidence: serde_json::Value::Null,
            remediation: None,
            quirk_refs: Vec::new(),
            actions: Vec::new(),
            human: match consistency_status {
                Status::Pass => "Raw DMI table and sysfs DMI mirrors both present.".into(),
                Status::Skip if raw_table_not_captured => "The raw DMI table isn't part of an offline bundle or target root, so it isn't compared with the sysfs DMI mirrors.".into(),
                Status::Skip => "No DMI subsystem on this system (likely non-x86 platform).".into(),
                _ => "DMI source asymmetry: raw=true, sysfs=false or vice versa.".into(),
            },
        });

        let status = Status::worst_of(checks.iter().map(|c| c.status));
        DomainResult {
            name: DomainName::FirmwareId,
            status,
            checks,
        }
    }

    fn verify(&self, _ctx: &Context, _result: &mut DomainResult) {
        // firmware-id is read-only; discovery + cross-check is verification enough.
    }
}
