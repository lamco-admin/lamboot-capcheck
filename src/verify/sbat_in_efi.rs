//! Verification probe: sbat-in-efi-binaries.
//!
//! Modern shim/grub/sd-boot embed an SBAT (Secure Boot Advanced Targeting)
//! section. This probe scans EFI binaries on the ESP for the literal
//! `.sbat` section marker. Missing SBAT → WARN: the binary is older than
//! shim-15.7 and may be revoked by a future dbx update.

use std::path::PathBuf;

use crate::ctx::Context;
use crate::report::{CheckResult, RemediationAction, Status};

pub fn run(ctx: &Context) -> CheckResult {
    let mut found = Vec::new();
    let mut without_sbat = Vec::new();
    let mut with_sbat = Vec::new();

    for root in ["/boot/efi/EFI", "/boot/EFI", "/efi/EFI"] {
        scan(&ctx.path(root), &mut found);
    }

    if found.is_empty() {
        let unreadable = ["/boot/efi/EFI", "/boot/EFI", "/efi/EFI"]
            .into_iter()
            .find(|root| ctx.denied(root));
        return CheckResult::skip(
            "secure-boot.sbat-in-efi-binaries",
            match unreadable {
                Some(root) => {
                    format!(
                        "Can't read {root} (permission denied). Run as root to check the binaries"
                    )
                }
                None => "No EFI binaries found on the ESP".to_string(),
            },
        );
    }

    for path in &found {
        if has_sbat(path) {
            with_sbat.push(path.display().to_string());
        } else {
            without_sbat.push(path.display().to_string());
        }
    }

    let status = if without_sbat.is_empty() {
        Status::Pass
    } else {
        Status::Warn
    };
    let human = if status == Status::Pass {
        format!("All {} EFI binaries have SBAT", with_sbat.len())
    } else {
        format!(
            "{}/{} EFI binaries lack SBAT (may be revoked by future dbx updates): {}",
            without_sbat.len(),
            found.len(),
            without_sbat
                .iter()
                .take(3)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    let mut res = match status {
        Status::Pass => CheckResult::pass("secure-boot.sbat-in-efi-binaries", human),
        _ => CheckResult::warn("secure-boot.sbat-in-efi-binaries", human),
    };
    res = res.with_verification(serde_json::json!({
        "binaries_with_sbat": with_sbat,
        "binaries_without_sbat": without_sbat,
        "total_scanned": found.len(),
    }));

    if status == Status::Warn {
        // Attach distro-aware reinstall hints. Only the distro's shim package
        // can fix system-shim SBAT gaps; for vendor-private EFI binaries (e.g.
        // /EFI/LamBoot/modules/*.efi) the build pipeline is at fault and there's
        // no distro action.
        if ctx.is_distro_family(&["debian", "ubuntu"]) {
            res = res.with_action(RemediationAction::pkg_install(
                "Reinstall shim-signed to refresh SBAT-bearing binaries on the ESP",
                vec![
                    "apt-get".into(),
                    "install".into(),
                    "--reinstall".into(),
                    "-y".into(),
                    "shim-signed".into(),
                ],
                vec!["debian".into(), "ubuntu".into()],
                true,
            ));
        } else if ctx.is_distro_family(&["fedora", "rhel"]) {
            res = res.with_action(RemediationAction::pkg_install(
                "Reinstall shim-x64 to refresh SBAT-bearing binaries on the ESP",
                vec![
                    "dnf".into(),
                    "reinstall".into(),
                    "-y".into(),
                    "shim-x64".into(),
                ],
                vec!["fedora".into(), "rhel".into()],
                true,
            ));
        } else if ctx.is_distro_family(&["arch"]) {
            // Arch ships shim via shim-signed AUR or rEFInd; no canonical pkg path.
            res = res.with_action(RemediationAction::open_url(
                "Arch: update shim-signed (AUR) and re-run mkinitcpio + grub-install",
                "https://wiki.archlinux.org/title/Unified_Extensible_Firmware_Interface/Secure_Boot",
            ));
        } else if ctx.is_distro_family(&[
            "opensuse",
            "suse",
            "opensuse-tumbleweed",
            "opensuse-leap",
            "sles",
        ]) {
            res = res.with_action(RemediationAction::pkg_install(
                "Reinstall shim to refresh SBAT-bearing binaries on the ESP",
                vec![
                    "zypper".into(),
                    "install".into(),
                    "-y".into(),
                    "--force".into(),
                    "shim".into(),
                ],
                vec!["opensuse".into(), "suse".into()],
                true,
            ));
        } else {
            res = res.with_action(RemediationAction::open_url(
                "Update shim from your distro's signed package to refresh SBAT",
                "https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/remediation.md#sbat-in-efi-binaries",
            ));
        }
    }
    res
}

fn scan(root: &std::path::Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(root) else {
        return;
    };
    for f in rd.flatten() {
        let p = f.path();
        if p.is_dir() {
            scan(&p, out);
        } else if matches!(p.extension().and_then(|s| s.to_str()), Some("efi" | "EFI")) {
            out.push(p);
        }
    }
}

fn has_sbat(path: &std::path::Path) -> bool {
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    // The PE32+ section name table contains literal 8-byte section names.
    // Look for either ".sbat\0\0\0" anywhere (a fast first-pass) or the
    // ".sbat" string in the binary.
    bytes.windows(5).any(|w| w == b".sbat")
}
