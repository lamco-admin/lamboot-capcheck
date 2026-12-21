//! Verification probe: esp-free-space.
//!
//! Many install/migrate operations need at least ~100 MiB of free space on
//! the ESP. This probe walks `/proc/mounts`, finds the ESP mount, and
//! reports total/used/free via `statvfs`. Threshold: 80 MiB free → WARN,
//! 32 MiB free → FAIL.

use std::ffi::CString;

use crate::ctx::{Context, ContextMode};
use crate::report::{CheckResult, RemediationAction, Status};

const WARN_BYTES: u64 = 80 * 1024 * 1024;
const FAIL_BYTES: u64 = 32 * 1024 * 1024;

pub fn run(ctx: &Context) -> CheckResult {
    // The mount point comes from the inspected machine's /proc/mounts, but `df`
    // measures the machine running capcheck, so offline it would report an
    // unrelated filesystem.
    if ctx.mode == ContextMode::Offline {
        return CheckResult::skip(
            "storage-boot.esp-free-space",
            "Free space is not measured for an offline bundle or target root",
        );
    }
    let Ok(mounts) = ctx.read_to_string("/proc/mounts") else {
        return CheckResult::skip(
            "storage-boot.esp-free-space",
            "Cannot read /proc/mounts (offline bundle?)",
        );
    };
    let esp_mount = mounts.lines().find_map(|line| {
        let parts: Vec<_> = line.split_whitespace().collect();
        if parts.len() >= 3 && (parts[2] == "vfat" || parts[2] == "msdos") {
            Some(parts[1].to_string())
        } else {
            None
        }
    });
    let Some(mp) = esp_mount else {
        return CheckResult::skip(
            "storage-boot.esp-free-space",
            "No VFAT/MSDOS mount found (no ESP mounted?)",
        );
    };
    // statvfs is a libc call; nix or rustix would do, but we keep capcheck
    // free of large unsafe blocks (and `unsafe_code = "forbid"` is set at
    // crate level). Fall back to walking the filesystem to estimate space.
    let stats = estimate_free_space(&mp);
    match stats {
        Some(s) => {
            let status = if s.free_bytes < FAIL_BYTES {
                Status::Fail
            } else if s.free_bytes < WARN_BYTES {
                Status::Warn
            } else {
                Status::Pass
            };
            let human = format!(
                "ESP {} - {} MiB total, {} MiB used, {} MiB free",
                mp,
                s.total_bytes / (1024 * 1024),
                s.used_bytes / (1024 * 1024),
                s.free_bytes / (1024 * 1024)
            );
            let mut res = match status {
                Status::Pass => CheckResult::pass("storage-boot.esp-free-space", human),
                Status::Warn => CheckResult::warn("storage-boot.esp-free-space", human),
                _ => CheckResult::fail("storage-boot.esp-free-space", human),
            };
            res = res.with_verification(serde_json::json!({
                "mount_point": mp,
                "total_bytes": s.total_bytes,
                "used_bytes": s.used_bytes,
                "free_bytes": s.free_bytes,
                "warn_threshold_bytes": WARN_BYTES,
                "fail_threshold_bytes": FAIL_BYTES,
            }));
            if status != Status::Pass {
                res = res.with_remediation(
                    "Free up space on the ESP - remove old kernels via the distro tool (e.g. `dnf autoremove`, `apt autoremove`) or hand-delete stale entries under /boot/efi/loader/entries.",
                );
                // proxmox-boot-tool clean is the cleanest action when present
                if ctx.exists("/usr/sbin/proxmox-boot-tool") {
                    res = res.with_action(RemediationAction::safe_root_cmd(
                        "Clean stale kernels from Proxmox-managed ESPs",
                        vec!["proxmox-boot-tool".into(), "clean".into()],
                    ));
                } else if ctx.is_distro_family(&["debian", "ubuntu"]) {
                    res = res.with_action(RemediationAction::pkg_install(
                        "Remove obsolete kernel packages with apt autoremove",
                        vec![
                            "apt-get".into(),
                            "autoremove".into(),
                            "--purge".into(),
                            "-y".into(),
                        ],
                        vec!["debian".into(), "ubuntu".into()],
                        false,
                    ));
                } else if ctx.is_distro_family(&["fedora", "rhel"]) {
                    res = res.with_action(RemediationAction::pkg_install(
                        "Remove obsolete kernels via dnf autoremove",
                        vec!["dnf".into(), "autoremove".into(), "-y".into()],
                        vec!["fedora".into(), "rhel".into()],
                        false,
                    ));
                } else if ctx.is_distro_family(&[
                    "opensuse",
                    "suse",
                    "opensuse-tumbleweed",
                    "opensuse-leap",
                    "sles",
                ]) {
                    res = res.with_action(RemediationAction::pkg_install(
                        "Purge old kernels via zypper",
                        vec!["zypper".into(), "purge-kernels".into()],
                        vec!["opensuse".into(), "suse".into()],
                        false,
                    ));
                }
            }
            res
        }
        None => CheckResult::skip(
            "storage-boot.esp-free-space",
            "Could not statvfs the ESP mount",
        ),
    }
}

struct FsStats {
    total_bytes: u64,
    used_bytes: u64,
    free_bytes: u64,
}

fn estimate_free_space(mount: &str) -> Option<FsStats> {
    // Use `df` (POSIX-compliant) to avoid unsafe libc statvfs.
    let _ = CString::new(mount).ok()?;
    let out = std::process::Command::new("df")
        .arg("-B1")
        .arg("--output=size,used,avail")
        .arg("--no-sync")
        .arg(mount)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let data_line = text.lines().nth(1)?;
    let nums: Vec<u64> = data_line
        .split_whitespace()
        .filter_map(|s| s.parse().ok())
        .collect();
    if nums.len() < 3 {
        return None;
    }
    Some(FsStats {
        total_bytes: nums[0],
        used_bytes: nums[1],
        free_bytes: nums[2],
    })
}
