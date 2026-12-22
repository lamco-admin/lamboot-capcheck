//! Verification probe: storage-boot.lvm-thin-root.
//!
//! Determines whether the root LV is thin-provisioned. Parses
//! `lvs --noheadings --options lv_full_name,segtype` for the LV named in
//! `/proc/cmdline`'s `root=/dev/mapper/<VG>-<LV>` (or `root=/dev/<VG>/<LV>`)
//! parameter. If the segtype is "thin", returns a Warn with the claim
//! marking the system as affected by the lvm-thin-pool-not-supported-v1
//! quirk. Returns Skip if root isn't LVM-managed.

use crate::ctx::{Context, ContextMode};
use crate::report::CheckResult;

pub fn run(ctx: &Context) -> CheckResult {
    // `lvs` queries the machine running capcheck, not the inspected root, so
    // offline it would describe an unrelated volume group.
    if ctx.mode == ContextMode::Offline {
        return CheckResult::skip(
            "storage-boot.lvm-thin-root",
            "LVM is not queried for an offline bundle or target root",
        );
    }
    let Ok(cmdline) = ctx.read_to_string("/proc/cmdline") else {
        return CheckResult::skip("storage-boot.lvm-thin-root", "Cannot read /proc/cmdline");
    };

    let Some(lv_id) = extract_root_lv_id(&cmdline) else {
        return CheckResult::skip("storage-boot.lvm-thin-root", "Root device is not on LVM");
    };

    // A name from the command line that starts with `-` would be read by lvs
    // as an option.
    let segtype = if lv_id.starts_with('-') {
        None
    } else {
        lookup_segtype(&lv_id)
    };
    let Some(segtype) = segtype else {
        return CheckResult::skip(
            "storage-boot.lvm-thin-root",
            format!("Could not query lvs for {} (lvs missing or not LVM)", lv_id),
        );
    };

    let is_thin = segtype.contains("thin");
    let human = if is_thin {
        format!(
            "Root LV {} is on a THIN pool (segtype={}). LamBoot v1 cannot read this; use a non-thin /boot LV.",
            lv_id, segtype
        )
    } else {
        format!(
            "Root LV {} is on a regular (non-thin) pool (segtype={}).",
            lv_id, segtype
        )
    };
    let mut res = if is_thin {
        CheckResult::warn("storage-boot.lvm-thin-root", human)
    } else {
        CheckResult::pass("storage-boot.lvm-thin-root", human)
    };
    res = res.with_verification(serde_json::json!({
        "lv_id": lv_id,
        "segtype": segtype,
        "is_thin": is_thin,
    }));
    if is_thin {
        res = res.with_remediation(
            "Move /boot off the thin pool, or use a separate non-thin /boot LV. See https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/remediation.md#lvm-thin-migration.",
        );
    }
    res
}

/// Extract `<VG>/<LV>` from a kernel cmdline `root=` parameter.
/// Handles both `root=/dev/mapper/<VG>-<LV>` (LVM device-mapper convention)
/// and `root=/dev/<VG>/<LV>`.
fn extract_root_lv_id(cmdline: &str) -> Option<String> {
    for tok in cmdline.split_whitespace() {
        let Some(rest) = tok.strip_prefix("root=") else {
            continue;
        };
        if let Some(stripped) = rest.strip_prefix("/dev/mapper/") {
            // device-mapper escapes "-" in VG/LV names by doubling: vg-with--dash → "vg-with-dash".
            // Use a forgiving split: split on single "-" boundary (not "--").
            return dm_split(stripped);
        }
        if let Some(stripped) = rest.strip_prefix("/dev/") {
            let parts: Vec<&str> = stripped.splitn(2, '/').collect();
            if parts.len() == 2 {
                return Some(format!("{}/{}", parts[0], parts[1]));
            }
        }
    }
    None
}

/// Split a device-mapper name "vg-lv" into "vg/lv", accounting for the
/// double-dash escape (vg--with--dashes-lv => "vg-with-dashes/lv").
/// Heuristic: scan for the FIRST single "-" that isn't part of "--".
fn dm_split(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'-' {
            let prev = if i == 0 { 0u8 } else { bytes[i - 1] };
            let next = if i + 1 < bytes.len() {
                bytes[i + 1]
            } else {
                0u8
            };
            if prev != b'-' && next != b'-' {
                // single-dash boundary
                let vg = unescape_dm(&s[..i]);
                let lv = unescape_dm(&s[i + 1..]);
                return Some(format!("{}/{}", vg, lv));
            }
            // double-dash; skip both
            if next == b'-' {
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    None
}

fn unescape_dm(s: &str) -> String {
    s.replace("--", "-")
}

fn lookup_segtype(lv_id: &str) -> Option<String> {
    let out = std::process::Command::new("lvs")
        .arg("--noheadings")
        .arg("--options")
        .arg("segtype")
        .arg(lv_id)
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let first = text.trim().lines().next()?.trim();
    if first.is_empty() {
        None
    } else {
        Some(first.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_simple_dm_root() {
        let lv = extract_root_lv_id("BOOT_IMAGE=/x root=/dev/mapper/pve-root ro").unwrap();
        assert_eq!(lv, "pve/root");
    }

    #[test]
    fn extract_dm_with_dashed_vg() {
        let lv = extract_root_lv_id("root=/dev/mapper/my--vg-rootlv").unwrap();
        assert_eq!(lv, "my-vg/rootlv");
    }

    #[test]
    fn extract_vg_path() {
        let lv = extract_root_lv_id("root=/dev/pve/root").unwrap();
        assert_eq!(lv, "pve/root");
    }

    #[test]
    fn no_lvm_root_returns_none() {
        assert!(extract_root_lv_id("root=ZFS=rpool/ROOT/pve-1").is_none());
        assert!(extract_root_lv_id("root=UUID=abc").is_none());
    }
}
