//! Verification probe: kernel-cmdline-drift.
//!
//! Compares the kernel cmdline the running kernel was booted with
//! (`/proc/cmdline`) against the cmdline values stored in BLS entries
//! and /etc/kernel/cmdline. A mismatch is a Warn - the next reboot
//! will use a different kernel cmdline than the one currently running.
//! Parameter order and the loader's own `BOOT_IMAGE=` and `initrd=` aren't
//! differences.

use crate::ctx::Context;
use crate::report::{CheckResult, RemediationAction, Status};

pub fn run(ctx: &Context) -> CheckResult {
    let live = match ctx.read_trim("/proc/cmdline") {
        Ok(s) => s,
        Err(_) => {
            return CheckResult::skip(
                "boot-mode.kernel-cmdline-drift",
                "Cannot read /proc/cmdline",
            );
        }
    };

    let mut sources = Vec::new();
    let mut drifted = Vec::new();

    // /etc/kernel/cmdline (used by sd-stub kernel-install)
    if let Ok(text) = ctx.read_to_string("/etc/kernel/cmdline") {
        let normalized = normalize(&text);
        sources.push(("/etc/kernel/cmdline".to_string(), normalized.clone()));
        if normalized != normalize(&live) {
            drifted.push("/etc/kernel/cmdline".to_string());
        }
    }

    // BLS entries on ESP
    for dir in [
        "/boot/efi/loader/entries",
        "/boot/loader/entries",
        "/efi/loader/entries",
    ] {
        let Ok(rd) = std::fs::read_dir(ctx.path(dir)) else {
            continue;
        };
        for f in rd.flatten() {
            let p = f.path();
            if p.extension().and_then(|s| s.to_str()) != Some("conf") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&p) else {
                continue;
            };
            for line in text.lines() {
                let line = line.trim();
                if let Some(rest) = line.strip_prefix("options ") {
                    let normalized = normalize(rest);
                    sources.push((p.display().to_string(), normalized.clone()));
                    if normalized != normalize(&live) {
                        drifted.push(p.display().to_string());
                    }
                }
            }
        }
    }

    if sources.is_empty() {
        return CheckResult::skip(
            "boot-mode.kernel-cmdline-drift",
            "No BLS entries or /etc/kernel/cmdline to compare against",
        );
    }

    let status = if drifted.is_empty() {
        Status::Pass
    } else {
        Status::Warn
    };
    let human = if drifted.is_empty() {
        format!("All {} source(s) match /proc/cmdline", sources.len())
    } else {
        format!(
            "{}/{} cmdline source(s) drift from /proc/cmdline (next reboot will differ): {}",
            drifted.len(),
            sources.len(),
            drifted.join(", ")
        )
    };
    let mut res = match status {
        Status::Pass => CheckResult::pass("boot-mode.kernel-cmdline-drift", human),
        _ => CheckResult::warn("boot-mode.kernel-cmdline-drift", human),
    };
    res = res.with_verification(serde_json::json!({
        "live_cmdline": live,
        "sources": sources.into_iter().map(|(p, s)| serde_json::json!({"path": p, "cmdline": s})).collect::<Vec<_>>(),
        "drifted_sources": drifted,
    }));
    if status == Status::Warn {
        // proxmox-boot-tool refresh is idempotent and the right move on
        // Proxmox systems where the BLS entries on each ESP fall behind.
        if ctx.exists("/usr/sbin/proxmox-boot-tool") {
            res = res.with_action(RemediationAction::safe_root_cmd(
                "Refresh proxmox-boot-tool managed ESPs to match /etc/kernel/cmdline",
                vec!["proxmox-boot-tool".into(), "refresh".into()],
            ));
        } else if ctx.exists("/usr/sbin/update-grub") || ctx.exists("/usr/bin/update-grub") {
            res = res.with_action(RemediationAction::safe_root_cmd(
                "Regenerate /boot/grub/grub.cfg from the current /etc/default/grub",
                vec!["update-grub".into()],
            ));
        } else if ctx.is_distro_family(&["fedora", "rhel"]) {
            res = res.with_action(RemediationAction::safe_root_cmd(
                "Regenerate GRUB config (Red Hat path)",
                vec![
                    "grub2-mkconfig".into(),
                    "-o".into(),
                    "/boot/grub2/grub.cfg".into(),
                ],
            ));
        } else if ctx.is_distro_family(&[
            "opensuse",
            "suse",
            "opensuse-tumbleweed",
            "opensuse-leap",
            "sles",
        ]) {
            // openSUSE's `update-bootloader` is the canonical wrapper that
            // updates GRUB config + reinstalls the bootloader as configured.
            res = res.with_action(RemediationAction::safe_root_cmd(
                "Regenerate bootloader config (openSUSE)",
                vec!["update-bootloader".into(), "--refresh".into()],
            ));
        }
    }
    res
}

/// The bootloader adds `BOOT_IMAGE=` and `initrd=` to the live line, so the
/// sources never carry them. The rest is compared without regard to order
/// between different keys; the values of one repeated key keep their order,
/// because the kernel uses the last `console=` as the primary one.
fn normalize(cmdline: &str) -> String {
    let mut toks: Vec<_> = cmdline
        .split_whitespace()
        .filter(|t| !t.starts_with("BOOT_IMAGE=") && !t.starts_with("initrd="))
        .collect();
    toks.sort_by_key(|t| t.split_once('=').map_or(*t, |(key, _)| key));
    toks.join(" ")
}
