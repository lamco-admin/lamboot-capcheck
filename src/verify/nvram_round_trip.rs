//! Verification probe: nvram-round-trip.
//!
//! Opt-in via `--invasive`. Writes a small UEFI variable in the
//! lamboot-capcheck vendor GUID, reads it back, verifies the bytes match,
//! and deletes it. If any step fails, returns FAIL with the failing step
//! recorded. Without --invasive, returns Skip (no write attempted).
//!
//! ## Why opt-in?
//! Even though writing-and-deleting a single 64-byte variable is generally
//! safe, some UEFI implementations have buggy NVRAM allocation that triggers
//! when the variable namespace grows or shrinks. The Lenovo ThinkPad
//! "deleting variables bricks the firmware" CVE is the canonical horror story.

use std::fs;

use crate::ctx::Context;
use crate::report::CheckResult;

const VENDOR_GUID: &str = "6c8f9bea-87f8-4d6a-9c2d-39bbb7e60a91";
const VAR_NAME: &str = "LambootCapcheckRoundTrip";

pub fn run(ctx: &Context) -> CheckResult {
    if !ctx.invasive {
        return CheckResult::skip(
            "uefi-runtime.nvram-round-trip",
            "Skipped (pass --invasive to opt in to the NVRAM write probe)",
        );
    }
    if !ctx.exists("/sys/firmware/efi/efivars") {
        return CheckResult::skip("uefi-runtime.nvram-round-trip", "Not applicable on BIOS");
    }

    let var_path = ctx.path(format!(
        "/sys/firmware/efi/efivars/{}-{}",
        VAR_NAME, VENDOR_GUID
    ));

    // EFI variable attributes: NON_VOLATILE | BOOTSERVICE_ACCESS | RUNTIME_ACCESS = 0x07
    let mut payload = vec![0x07, 0x00, 0x00, 0x00];
    let test_bytes: Vec<u8> = (0u8..32).collect();
    payload.extend_from_slice(&test_bytes);

    // Write
    if let Err(e) = fs::write(&var_path, &payload) {
        return CheckResult::fail(
            "uefi-runtime.nvram-round-trip",
            format!("write step failed: {} (need CAP_SYS_ADMIN?)", e),
        )
        .with_verification(serde_json::json!({"step": "write", "error": e.to_string()}));
    }

    // Read back
    let read_back = match fs::read(&var_path) {
        Ok(b) => b,
        Err(e) => {
            // Try to delete anyway
            let _ = fs::remove_file(&var_path);
            return CheckResult::fail(
                "uefi-runtime.nvram-round-trip",
                format!("read-back step failed: {}", e),
            )
            .with_verification(serde_json::json!({"step": "read_back", "error": e.to_string()}));
        }
    };

    // Delete
    if let Err(e) = fs::remove_file(&var_path) {
        return CheckResult::fail(
            "uefi-runtime.nvram-round-trip",
            format!("delete step failed: {} - variable LEFT IN PLACE", e),
        )
        .with_verification(serde_json::json!({"step": "delete", "error": e.to_string()}));
    }

    // Verify bytes
    if read_back.len() != payload.len() || read_back[4..] != payload[4..] {
        return CheckResult::fail(
            "uefi-runtime.nvram-round-trip",
            "round-trip mismatch: bytes read != bytes written",
        )
        .with_verification(serde_json::json!({
            "step": "verify",
            "wrote_bytes": payload.len(),
            "read_bytes": read_back.len(),
        }));
    }

    CheckResult::pass(
        "uefi-runtime.nvram-round-trip",
        format!(
            "Successfully wrote, read, and deleted a {}-byte test variable",
            test_bytes.len()
        ),
    )
    .with_verification(serde_json::json!({
        "var_name": VAR_NAME,
        "vendor_guid": VENDOR_GUID,
        "payload_bytes": test_bytes.len(),
        "round_trip_ok": true,
    }))
}
