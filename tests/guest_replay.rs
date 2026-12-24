//! Replays the snapshots of four lab guests (QEMU with OVMF or SeaBIOS) through
//! the audit and checks the values the live runs recorded. The fixtures are
//! scrubbed copies; `tests/fixtures/guests/README.md` says what was changed.

#![expect(clippy::unwrap_used)]

use std::path::PathBuf;

use lamboot_capcheck::report::BootMode;
use lamboot_capcheck::{CapcheckReport, CheckResult, Context, Status, audit};

fn replay(fixture: &str) -> CapcheckReport {
    let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), "tests/fixtures/guests", fixture]
        .iter()
        .collect();
    audit(&Context::from_offline_bundle(path).unwrap()).unwrap()
}

fn check(report: &CapcheckReport, name: &str) -> CheckResult {
    report
        .domains
        .iter()
        .flat_map(|d| &d.checks)
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("no check named {name}"))
        .clone()
}

fn drifted(c: &CheckResult) -> Vec<String> {
    c.verification.as_ref().unwrap()["drifted_sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect()
}

#[test]
fn debian_guest_with_secure_boot_and_three_copies_of_one_shim() {
    let r = replay("debian-secure-boot");
    assert_eq!(r.system.boot_mode, BootMode::Uefi);
    assert_eq!(r.system.hostname.as_deref(), Some("debian-guest"));
    assert_eq!(r.system.os_release_id.as_deref(), Some("debian"));

    let c = check(&r, "boot-mode.boot-current");
    assert_eq!(c.human, "BootCurrent: 0004");
    assert_eq!(c.claim["boot_order_hex"], "0004,0003,0002,0000,0001");

    let c = check(&r, "secure-boot.state");
    assert_eq!(c.status, Status::Pass);
    assert_eq!(
        c.human,
        "Secure Boot is ENABLED, system is in deployed mode (not setup mode)."
    );
    assert_eq!(c.claim["setup_mode"], false);
    for name in ["pk", "kek", "db", "dbx"] {
        assert_eq!(
            check(&r, &format!("secure-boot.{name}-present")).status,
            Status::Pass
        );
    }

    let c = check(&r, "shim-mok.shim-version");
    assert_eq!(c.human, "1 distinct shim binary (3 files).");
    let shims = c.claim["shims"].as_array().unwrap();
    assert_eq!(shims.len(), 1);
    assert_eq!(shims[0][1], "16.1");
    for path in [
        "BOOT/BOOTX64.EFI",
        "LamBoot/shimx64.efi",
        "debian/shimx64.efi",
    ] {
        assert!(shims[0][0].as_str().unwrap().contains(path), "{path}");
    }

    let c = check(&r, "boot-mode.kernel-cmdline-drift");
    assert_eq!(c.status, Status::Pass, "{}", c.human);
    assert_eq!(c.human, "All 6 source(s) match /proc/cmdline");

    assert!(
        r.quirks_matched
            .iter()
            .any(|q| q.id == "qemu-q35-shpchp-error-16-benign")
    );
    let c = check(&r, "tpm.get-capability");
    assert_eq!(c.status, Status::Skip);
    assert!(c.human.contains("offline-bundle"), "{}", c.human);
}

#[test]
fn fedora_guest_in_setup_mode_with_reordered_kernel_parameters() {
    let r = replay("fedora-setup-mode");
    assert_eq!(r.system.os_release_id.as_deref(), Some("fedora"));

    let c = check(&r, "secure-boot.state");
    assert_eq!(c.claim["secure_boot"], false);
    assert_eq!(c.claim["setup_mode"], true);
    assert_eq!(
        c.human,
        "Secure Boot is DISABLED and the platform is in setup mode (no Platform Key is enrolled)."
    );
    for name in ["pk", "kek", "db", "dbx"] {
        let c = check(&r, &format!("secure-boot.{name}-present"));
        assert_eq!(c.status, Status::Info, "{}", c.name);
        assert!(c.human.ends_with("variable absent"), "{}", c.human);
    }

    let c = check(&r, "boot-mode.boot-current");
    assert_eq!(c.human, "BootCurrent: 0004");
    assert_eq!(c.claim["boot_order_hex"], "0004,0003,0000,0001");

    let c = check(&r, "shim-mok.shim-version");
    assert_eq!(c.claim["shims"][0][1], "16.1");

    // The live line starts with BOOT_IMAGE= and has the parameters in another
    // order than the three sources.
    let c = check(&r, "boot-mode.kernel-cmdline-drift");
    assert_eq!(c.status, Status::Pass, "{}", c.human);
    assert_eq!(c.human, "All 3 source(s) match /proc/cmdline");
    let live = c.verification.as_ref().unwrap()["live_cmdline"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(live.starts_with("BOOT_IMAGE="), "{live}");
}

#[test]
fn bios_guest_skips_what_only_exists_under_uefi() {
    let r = replay("bios-boot");
    assert_eq!(r.system.boot_mode, BootMode::Bios);
    assert_eq!(
        check(&r, "boot-mode.firmware-type").human,
        "System is BIOS-booted (no /sys/firmware/efi)."
    );
    for name in [
        "secure-boot.state",
        "shim-mok.presence",
        "boot-mode.boot-current",
        "boot-mode.boot-entries",
        "network-boot.capability",
    ] {
        let c = check(&r, name);
        assert_eq!(c.status, Status::Skip, "{name}: {}", c.human);
        assert!(c.human.contains("BIOS"), "{name}: {}", c.human);
    }
    assert_eq!(r.summary.checks_error, 0);
    assert_eq!(r.summary.checks_fail, 0);
}

#[test]
fn fedora_guest_with_two_distinct_shims_and_one_running_entry() {
    let r = replay("fedora-two-shims");
    let c = check(&r, "shim-mok.shim-version");
    assert_eq!(c.human, "2 distinct shim binaries (5 files).");
    let shims = c.claim["shims"].as_array().unwrap();
    assert_eq!(shims.len(), 2);
    assert!(shims.iter().all(|s| s[1] == "15.8"));
    let paths: Vec<_> = shims.iter().map(|s| s[0].as_str().unwrap()).collect();
    assert!(
        paths.iter().any(|p| p.contains("shimia32.efi")),
        "{paths:?}"
    );
    assert!(paths.iter().any(|p| p.contains("shimx64.efi")), "{paths:?}");

    // The live line carries systemd.machine_id= and only the running kernel's
    // entry has it, so the other three entries and /etc/kernel/cmdline differ.
    let c = check(&r, "boot-mode.kernel-cmdline-drift");
    assert_eq!(c.status, Status::Warn, "{}", c.human);
    assert!(
        c.human.starts_with("4/5 cmdline source(s) drift"),
        "{}",
        c.human
    );
    assert!(drifted(&c).iter().all(|p| !p.contains("7.2.11-100")));
}
