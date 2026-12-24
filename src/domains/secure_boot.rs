//! Domain 3: secure-boot - SB state + key hierarchy + dbx presence + cert chain.

use serde_json::json;

use super::CapabilityDomain;
use crate::ctx::Context;
use crate::report::{CheckResult, DomainName, DomainResult, Status};

pub struct SecureBootDomain;

/// EFI_GLOBAL_VARIABLE GUID (8BE4DF61-93CA-11D2-AA0D-00E098032B8C) - covers
/// SecureBoot, SetupMode, PK, KEK.
const GLOBAL_GUID: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";

/// EFI_IMAGE_SECURITY_DATABASE GUID (d719b2cb-3d3a-4596-a3bc-dad00e67656f) -
/// covers db, dbx, dbt, dbr per UEFI Spec 2.10 §32.4.
const IMAGE_SECURITY_DATABASE_GUID: &str = "d719b2cb-3d3a-4596-a3bc-dad00e67656f";

fn efivar_path(var: &str) -> String {
    let guid = match var {
        "PK" | "KEK" | "SecureBoot" | "SetupMode" | "BootCurrent" | "BootOrder" => GLOBAL_GUID,
        "db" | "dbx" | "dbt" | "dbr" => IMAGE_SECURITY_DATABASE_GUID,
        _ => GLOBAL_GUID,
    };
    format!("/sys/firmware/efi/efivars/{}-{}", var, guid)
}

impl CapabilityDomain for SecureBootDomain {
    fn discover(&self, ctx: &Context) -> DomainResult {
        let mut checks = Vec::new();

        if !ctx.exists("/sys/firmware/efi/efivars") {
            checks.push(CheckResult::skip(
                "secure-boot.state",
                "Secure Boot is not applicable on BIOS-booted systems",
            ));
            return DomainResult {
                name: DomainName::SecureBoot,
                status: Status::Skip,
                checks,
            };
        }

        // SecureBoot, SetupMode (5-byte reads: 4-byte attr + 1-byte value)
        let sb_state = read_byte_var(ctx, "SecureBoot");
        let setup_mode = read_byte_var(ctx, "SetupMode");
        let deployed_mode = read_byte_var(ctx, "DeployedMode");
        let audit_mode = read_byte_var(ctx, "AuditMode");

        let sb_enabled = sb_state.unwrap_or(0) == 1;
        let in_setup = setup_mode.unwrap_or(1) == 1;

        let state_status = if sb_state.is_some() {
            Status::Pass
        } else {
            Status::Skip
        };
        let narrative = if sb_state.is_none() {
            "SecureBoot variable not readable (likely permissions or non-standard firmware)."
                .to_string()
        } else if sb_enabled && !in_setup {
            "Secure Boot is ENABLED, system is in deployed mode (not setup mode).".to_string()
        } else if sb_enabled && in_setup {
            "Secure Boot is ENABLED but the platform is in setup mode (no Platform Key is enrolled)."
                .to_string()
        } else if setup_mode == Some(1) {
            "Secure Boot is DISABLED and the platform is in setup mode (no Platform Key is enrolled)."
                .to_string()
        } else {
            "Secure Boot is DISABLED.".to_string()
        };
        checks.push(CheckResult {
            name: "secure-boot.state".to_string(),
            status: state_status,
            severity: crate::report::Severity::Info,
            claim: json!({
                "secure_boot": sb_enabled,
                "setup_mode": in_setup,
                "deployed_mode": deployed_mode.map(|v| v == 1),
                "audit_mode": audit_mode.map(|v| v == 1),
            }),
            verification: None,
            evidence: json!({
                "files_read": [
                    format!("/sys/firmware/efi/efivars/SecureBoot-{}", GLOBAL_GUID),
                    format!("/sys/firmware/efi/efivars/SetupMode-{}", GLOBAL_GUID),
                ],
                "raw_secure_boot_byte": sb_state,
                "raw_setup_mode_byte": setup_mode,
            }),
            remediation: None,
            quirk_refs: Vec::new(),
            actions: Vec::new(),
            human: narrative,
        });

        // PK presence (file existence + size)
        for (which, var, friendly) in &[
            ("pk-present", "PK", "Platform Key"),
            ("kek-present", "KEK", "Key Exchange Key"),
            ("db-present", "db", "signature database"),
            (
                "dbx-present",
                "dbx",
                "signature exclusion database (revocations)",
            ),
        ] {
            let path = efivar_path(var);
            let exists = ctx.exists(&path);
            let bytes = ctx.read_bytes(&path).ok();
            let size = bytes.as_ref().map_or(0, std::vec::Vec::len);
            let status = if exists && size > 4 {
                Status::Pass
            } else if exists {
                Status::Warn
            } else if sb_enabled {
                Status::Fail
            } else {
                Status::Info
            };
            let actions = if status == Status::Fail || status == Status::Warn {
                // SB key/db restoration is firmware-only - no command can do it.
                // Point the operator at firmware setup with a vendor-neutral hint.
                vec![crate::report::RemediationAction::firmware_setup(
                    format!("Restore Secure Boot {} via firmware setup", friendly),
                    "Reboot → enter UEFI Setup → Security/Boot → Secure Boot → \"Restore Factory Keys\" or \"Reset to Defaults\"",
                )]
            } else {
                Vec::new()
            };
            checks.push(CheckResult {
                name: format!("secure-boot.{}", which),
                status,
                severity: crate::report::Severity::Info,
                claim: json!({
                    "variable": var,
                    "exists": exists,
                    "payload_bytes": size.saturating_sub(4),
                }),
                verification: None,
                evidence: json!({ "path": path }),
                remediation: None,
                quirk_refs: Vec::new(),
                actions,
                human: if exists && size > 4 {
                    format!(
                        "{} present ({} bytes after attribute prefix)",
                        friendly,
                        size - 4
                    )
                } else if exists {
                    format!("{} variable exists but is empty", friendly)
                } else {
                    format!("{} variable absent", friendly)
                },
            });
        }

        let status = Status::worst_of(checks.iter().map(|c| c.status));
        DomainResult {
            name: DomainName::SecureBoot,
            status,
            checks,
        }
    }

    fn verify(&self, ctx: &Context, result: &mut DomainResult) {
        // VERIFY: pick a cert from db and try to parse it as X.509 via x509-parser.
        // If we can't parse anything, the discovery's "db is present" is misleading.
        let path = efivar_path("db");
        let bytes = match ctx.read_bytes(&path) {
            Ok(b) => b,
            Err(_) => return,
        };
        if bytes.len() < 4 + 28 {
            return; // not enough for even one EFI_SIGNATURE_LIST header
        }
        let payload = &bytes[4..];

        // EFI_SIGNATURE_LIST + EFI_SIGNATURE_DATA parsing (minimal):
        //  - 16-byte SignatureType GUID
        //  - 4-byte SignatureListSize (LE)
        //  - 4-byte SignatureHeaderSize (LE)
        //  - 4-byte SignatureSize (LE)
        //  - SignatureHeaderSize bytes of header (usually 0)
        //  - one or more SignatureData entries, each (16-byte owner GUID + (SignatureSize - 16) bytes data)
        // SignatureType for X.509 = EFI_CERT_X509_GUID (a5c059a1-94e4-4aa7-87b5-ab155c2bf072)

        let sig_list_size =
            u32::from_le_bytes([payload[16], payload[17], payload[18], payload[19]]) as usize;
        let sig_header_size =
            u32::from_le_bytes([payload[20], payload[21], payload[22], payload[23]]) as usize;
        let sig_size =
            u32::from_le_bytes([payload[24], payload[25], payload[26], payload[27]]) as usize;
        let data_offset = sig_header_size.saturating_add(28 + 16); // skip header + owner GUID of first entry
        if data_offset >= payload.len() || sig_size <= 16 {
            return;
        }
        let cert_bytes_end =
            std::cmp::min(data_offset.saturating_add(sig_size - 16), payload.len());
        if cert_bytes_end <= data_offset {
            return;
        }
        let cert_der = &payload[data_offset..cert_bytes_end];

        let (status, narrative, verification_json) = parse_first_cert(cert_der, sig_list_size);
        result.checks.push(CheckResult {
            name: "secure-boot.cert-chain".to_string(),
            status,
            severity: if status == Status::Pass {
                crate::report::Severity::Info
            } else {
                crate::report::Severity::Warning
            },
            claim: json!({
                "first_cert_der_len": cert_der.len(),
                "sig_list_size": sig_list_size,
            }),
            verification: Some(verification_json),
            evidence: json!({ "first_16_cert_bytes_hex": hex::encode(&cert_der[..std::cmp::min(16, cert_der.len())]) }),
            remediation: None,
            quirk_refs: Vec::new(),
            actions: Vec::new(),
            human: narrative,
        });

        // Add sbat-in-efi probe (catches old binaries that future dbx revokes)
        result.checks.push(crate::verify::sbat_in_efi::run(ctx));

        // Update the domain status with the new check
        result.status = Status::worst_of(result.checks.iter().map(|c| c.status));
    }
}

fn read_byte_var(ctx: &Context, name: &str) -> Option<u8> {
    let path = format!("/sys/firmware/efi/efivars/{}-{}", name, GLOBAL_GUID);
    let bytes = ctx.read_bytes(&path).ok()?;
    if bytes.len() < 5 {
        return None;
    }
    Some(bytes[4])
}

#[cfg(feature = "x509")]
fn parse_first_cert(cert_der: &[u8], sig_list_size: usize) -> (Status, String, serde_json::Value) {
    use x509_parser::prelude::*;
    match X509Certificate::from_der(cert_der) {
        Ok((_, cert)) => {
            let subject = cert.subject().to_string();
            let issuer = cert.issuer().to_string();
            let self_signed = subject == issuer;
            (
                Status::Pass,
                format!(
                    "Sampled db cert parsed: subject={}, issuer={}, self-signed={}",
                    subject, issuer, self_signed
                ),
                json!({
                    "method": "x509-parser-walk",
                    "result": "parsed",
                    "subject": subject,
                    "issuer": issuer,
                    "self_signed": self_signed,
                    "sig_list_size": sig_list_size,
                }),
            )
        }
        Err(e) => (
            Status::Fail,
            format!("Sampled db cert failed to parse: {}", e),
            json!({
                "method": "x509-parser-walk",
                "result": "parse_error",
                "error": e.to_string(),
            }),
        ),
    }
}

#[cfg(not(feature = "x509"))]
fn parse_first_cert(cert_der: &[u8], sig_list_size: usize) -> (Status, String, serde_json::Value) {
    let _ = (cert_der, sig_list_size);
    (
        Status::Skip,
        "Cert chain validation skipped (x509 feature disabled at build)".to_string(),
        json!({ "method": "x509-parser-walk", "result": "feature-disabled" }),
    )
}
