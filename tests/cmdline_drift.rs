//! `boot-mode.kernel-cmdline-drift` compares what the kernel was started with
//! against what the next boot would use. The command lines below are the real
//! ones from a Fedora and a Debian guest; the root UUIDs and the machine ID are
//! replaced with fixed placeholders.

#![expect(clippy::unwrap_used)]

mod efi_fixture;

use std::path::Path;

use lamboot_capcheck::verify::cmdline_drift;
use lamboot_capcheck::{CheckResult, Context, Status};

const FEDORA_ROOT: &str = "root=UUID=00000000-0000-4000-8000-00000000f045";
const DEBIAN_ROOT: &str = "root=UUID=00000000-0000-4000-8000-00000000d013";
const MACHINE_ID: &str = "00000000000000000000000000000001";

/// What GRUB passes on Fedora: the entry's parameters in another order, with
/// the `BOOT_IMAGE=` it adds in front.
fn fedora_live() -> String {
    format!(
        "BOOT_IMAGE=(hd0,gpt2)/vmlinuz-7.2.11-300.fc45.x86_64 {FEDORA_ROOT} ro rootflags=subvol=root rhgb quiet"
    )
}

fn fedora_source() -> String {
    format!("quiet rhgb ro {FEDORA_ROOT} rootflags=subvol=root")
}

fn machine(
    live: &str,
    etc_kernel_cmdline: Option<&str>,
    entries: &[(&str, &str)],
) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let r = dir.path();
    efi_fixture::write_file(r, "proc/cmdline", format!("{live}\n").as_bytes());
    if let Some(text) = etc_kernel_cmdline {
        efi_fixture::write_file(r, "etc/kernel/cmdline", format!("{text}\n").as_bytes());
    }
    for (name, options) in entries {
        let conf = format!("title Entry\nversion 1\noptions {options}\n");
        efi_fixture::write_file(
            r,
            &format!("boot/loader/entries/{name}.conf"),
            conf.as_bytes(),
        );
    }
    dir
}

fn run(root: &Path) -> CheckResult {
    cmdline_drift::run(&Context::from_target_root(root).unwrap())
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
fn fedora_order_and_boot_image_are_not_drift() {
    let source = fedora_source();
    let dir = machine(
        &fedora_live(),
        Some(&source),
        &[
            (&format!("{MACHINE_ID}-7.2.11-300.fc45.x86_64"), &source),
            (&format!("{MACHINE_ID}-0-rescue"), &source),
        ],
    );
    let c = run(dir.path());
    assert_eq!(c.status, Status::Pass, "{}", c.human);
    assert!(c.human.starts_with("All 3 source(s) match"), "{}", c.human);
}

#[test]
fn an_initrd_entry_the_bootloader_adds_is_not_drift() {
    let source = format!("{FEDORA_ROOT} ro quiet");
    let live = format!("initrd=\\initramfs-7.2.11.img {FEDORA_ROOT} ro quiet");
    let dir = machine(&live, Some(&source), &[]);
    assert_eq!(run(dir.path()).status, Status::Pass);
}

#[test]
fn debian_entries_that_match_still_pass() {
    let line = format!("{DEBIAN_ROOT} rw");
    let dir = machine(
        &line,
        None,
        &[
            ("debian-6.19.10+deb14-amd64", &line),
            ("debian-7.3.6+deb14-amd64", &line),
        ],
    );
    let c = run(dir.path());
    assert_eq!(c.status, Status::Pass, "{}", c.human);
}

fn warns_for(live: &str, source: &str) {
    let dir = machine(live, Some(source), &[]);
    let c = run(dir.path());
    assert_eq!(c.status, Status::Warn, "{live} vs {source}: {}", c.human);
    assert_eq!(drifted(&c), ["/etc/kernel/cmdline"]);
}

#[test]
fn a_parameter_missing_from_the_source_is_drift() {
    let live = fedora_live();
    warns_for(
        &live,
        &format!("quiet ro {FEDORA_ROOT} rootflags=subvol=root"),
    );
}

#[test]
fn a_parameter_only_in_the_source_is_drift() {
    let live = fedora_live();
    warns_for(&live, &format!("{} audit=1", fedora_source()));
}

#[test]
fn a_changed_value_is_drift() {
    let live = fedora_live();
    warns_for(
        &live,
        &format!("quiet rhgb ro {FEDORA_ROOT} rootflags=subvol=home"),
    );
}

#[test]
fn a_repeated_key_with_a_different_value_is_drift() {
    let live = format!("{FEDORA_ROOT} ro console=tty0 console=ttyS0");
    warns_for(&live, &format!("{FEDORA_ROOT} ro console=ttyS0"));
}

#[test]
fn a_repeated_key_in_a_different_order_is_drift() {
    // The last console= is the primary one, so the order changes the next boot.
    let live = format!("{FEDORA_ROOT} ro console=tty0 console=ttyS0");
    warns_for(
        &live,
        &format!("{FEDORA_ROOT} ro console=ttyS0 console=tty0"),
    );
}

#[test]
fn the_running_entry_matches_and_the_others_drift() {
    // Fedora 43 guest: Only the running kernel's entry carries the
    // systemd.machine_id it was started with.
    let live = format!(
        "{FEDORA_ROOT} ro rootflags=subvol=root rhgb quiet systemd.machine_id={MACHINE_ID}"
    );
    let plain = fedora_source();
    let running = format!("{plain} systemd.machine_id={MACHINE_ID}");
    let tuned = format!("$tuned_params {plain}");
    let dir = machine(
        &live,
        Some(&plain),
        &[
            (&format!("{MACHINE_ID}-7.2.11-100.fc43.x86_64"), &running),
            (&format!("{MACHINE_ID}-0-rescue"), &plain),
            (&format!("{MACHINE_ID}-6.19.9-200.fc43.x86_64"), &tuned),
        ],
    );
    let c = run(dir.path());
    assert_eq!(c.status, Status::Warn, "{}", c.human);
    assert!(
        c.human.starts_with("3/4 cmdline source(s) drift"),
        "{}",
        c.human
    );
    assert!(
        !drifted(&c).iter().any(|p| p.contains("7.2.11-100")),
        "{:?}",
        drifted(&c)
    );
}
