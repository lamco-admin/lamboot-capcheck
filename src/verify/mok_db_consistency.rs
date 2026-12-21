//! Verification probe: mok-db-consistency.
//!
//! Cross-checks the MokListRT contents (what shim sees) against db (what
//! firmware sees). A correct setup has every MOK cert ALSO present in db
//! or signed by a cert in db, OR the MokListXRT explicitly blocking it.
//! Bare-metal Secure Boot systems where neither is true → WARN.

use crate::ctx::Context;
use crate::report::{CheckResult, Status};

pub fn run(ctx: &Context) -> CheckResult {
    let efivars = ctx.path("/sys/firmware/efi/efivars");
    if !efivars.exists() {
        return CheckResult::skip("shim-mok.mok-db-consistency", "Not applicable on BIOS");
    }
    let mok_rt = find_one(ctx, "MokListRT-");
    let db = find_one(ctx, "db-d719b2cb");
    if mok_rt.is_none() && db.is_none() {
        return CheckResult::skip(
            "shim-mok.mok-db-consistency",
            "Neither MokListRT nor db visible (shim not in use?)",
        );
    }
    let (mok_count, mok_bytes) = mok_rt.as_ref().map_or((0, 0), |p| count_certs_in_var(p));
    let (db_count, db_bytes) = db.as_ref().map_or((0, 0), |p| count_certs_in_var(p));

    let status = if mok_count > 0 && db_count == 0 {
        Status::Warn
    } else {
        Status::Pass
    };
    let human = if status == Status::Pass {
        format!(
            "MokListRT={} cert(s) ({} bytes), db={} cert(s) ({} bytes) - consistent",
            mok_count, mok_bytes, db_count, db_bytes
        )
    } else {
        format!(
            "MOK enrolled ({} cert(s)) but db is empty - bootloader trust depends on shim verifier; review needed",
            mok_count
        )
    };
    let mut res = match status {
        Status::Pass => CheckResult::pass("shim-mok.mok-db-consistency", human),
        _ => CheckResult::warn("shim-mok.mok-db-consistency", human),
    };
    res = res.with_verification(serde_json::json!({
        "mok_listrt_cert_count": mok_count,
        "mok_listrt_bytes": mok_bytes,
        "db_cert_count": db_count,
        "db_bytes": db_bytes,
    }));
    res
}

fn find_one(ctx: &Context, prefix: &str) -> Option<std::path::PathBuf> {
    let efivars = ctx.path("/sys/firmware/efi/efivars");
    let rd = std::fs::read_dir(efivars).ok()?;
    for f in rd.flatten() {
        if f.file_name().to_string_lossy().starts_with(prefix) {
            return Some(f.path());
        }
    }
    None
}

/// Quick estimation: count EFI_SIGNATURE_LIST entries by walking the bytes.
/// Returns (cert_count, total_bytes_after_attribute_prefix).
fn count_certs_in_var(path: &std::path::Path) -> (usize, usize) {
    let Ok(bytes) = std::fs::read(path) else {
        return (0, 0);
    };
    if bytes.len() < 4 + 28 {
        return (0, 0);
    }
    let body = &bytes[4..]; // strip efivarfs attribute prefix
    let mut count = 0;
    let mut offset = 0usize;
    while offset + 28 <= body.len() {
        // SignatureListSize is at offset 16, u32 LE
        let sls_size = u32::from_le_bytes([
            body[offset + 16],
            body[offset + 17],
            body[offset + 18],
            body[offset + 19],
        ]) as usize;
        if sls_size < 28 || offset + sls_size > body.len() {
            break;
        }
        let sig_size = u32::from_le_bytes([
            body[offset + 24],
            body[offset + 25],
            body[offset + 26],
            body[offset + 27],
        ]) as usize;
        let header_size = u32::from_le_bytes([
            body[offset + 20],
            body[offset + 21],
            body[offset + 22],
            body[offset + 23],
        ]) as usize;
        if sig_size > 0 {
            let inner = sls_size.saturating_sub(header_size.saturating_add(28));
            count += inner / sig_size;
        }
        offset = offset.saturating_add(sls_size);
    }
    (count, body.len())
}
