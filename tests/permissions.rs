//! A run without root can't read the ESP or the ACPI tables, and the checks
//! must say that, not that the files don't exist.

#![expect(clippy::unwrap_used)]

mod efi_fixture;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use lamboot_capcheck::ctx::ContextMode;
use lamboot_capcheck::domains::CapabilityDomain;
use lamboot_capcheck::domains::tpm2::Tpm2Domain;
use lamboot_capcheck::{CheckResult, Context, Status, audit};

/// Restores the modes so the temporary directory can be removed.
struct Unreadable(Vec<PathBuf>);

impl Drop for Unreadable {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755));
        }
    }
}

fn find(root: &Path, name: &str) -> CheckResult {
    let ctx = Context::from_target_root(root).unwrap();
    audit(&ctx)
        .unwrap()
        .domains
        .into_iter()
        .flat_map(|d| d.checks)
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("no check named {name}"))
}

/// A machine with an ESP and ACPI tables whose directories the caller can't
/// open. None when this process can open them anyway (it runs as root).
fn root_with_unreadable_dirs() -> Option<(tempfile::TempDir, Unreadable)> {
    let dir = tempfile::tempdir().unwrap();
    let r = dir.path();
    efi_fixture::write_efivar(r, "SecureBoot", efi_fixture::EFI_GLOBAL_GUID, &[1]);
    efi_fixture::write_file(
        r,
        "boot/efi/EFI/debian/shimx64.efi",
        &efi_fixture::fake_shim("15.8", ""),
    );
    efi_fixture::write_file(r, "sys/firmware/acpi/tables/APIC", &[0u8; 44]);
    let locked = vec![r.join("boot/efi"), r.join("sys/firmware/acpi/tables")];
    let guard = Unreadable(locked.clone());
    for path in &locked {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
    }
    if std::fs::read_dir(&locked[0]).is_ok() {
        return None;
    }
    Some((dir, guard))
}

fn says_permission_denied(c: &CheckResult, not_found_wording: &str) {
    assert!(
        c.human.contains("permission denied"),
        "{}: {}",
        c.name,
        c.human
    );
    assert!(
        !c.human.contains(not_found_wording),
        "{}: {}",
        c.name,
        c.human
    );
    assert_eq!(c.status, Status::Skip, "{}", c.name);
}

#[test]
fn an_unreadable_esp_is_not_reported_as_missing() {
    let Some((dir, _guard)) = root_with_unreadable_dirs() else {
        return;
    };
    says_permission_denied(
        &find(dir.path(), "storage-boot.esp-location"),
        "No ESP candidate",
    );
    says_permission_denied(&find(dir.path(), "shim-mok.shim-version"), "No shim");
    let ctx = Context::from_target_root(dir.path()).unwrap();
    says_permission_denied(
        &lamboot_capcheck::verify::sbat_in_efi::run(&ctx),
        "No EFI binaries",
    );
}

#[test]
fn unreadable_acpi_tables_are_not_reported_as_absent_or_clean() {
    let Some((dir, _guard)) = root_with_unreadable_dirs() else {
        return;
    };
    says_permission_denied(&find(dir.path(), "acpi.table-list"), "No ACPI tables");
    says_permission_denied(&find(dir.path(), "acpi.checksums"), "0 ACPI tables passed");
}

#[test]
fn acpi_tables_that_can_be_listed_but_not_read_are_not_reported_as_clean() {
    // /sys/firmware/acpi/tables lists for everyone and holds root-only files.
    let dir = tempfile::tempdir().unwrap();
    let table = efi_fixture::write_file(dir.path(), "sys/firmware/acpi/tables/APIC", &[0u8; 44]);
    let _guard = Unreadable(vec![table.clone()]);
    std::fs::set_permissions(&table, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&table).is_ok() {
        return;
    }
    says_permission_denied(&find(dir.path(), "acpi.checksums"), "0 ACPI tables passed");
}

#[test]
fn a_machine_with_no_esp_still_says_so() {
    let dir = tempfile::tempdir().unwrap();
    efi_fixture::write_efivar(dir.path(), "SecureBoot", efi_fixture::EFI_GLOBAL_GUID, &[1]);
    let c = find(dir.path(), "storage-boot.esp-location");
    assert!(c.human.contains("No ESP candidate found"), "{}", c.human);
    let c = find(dir.path(), "shim-mok.shim-version");
    assert!(c.human.contains("No shim"), "{}", c.human);
}

/// The TPM probe only runs against a live system, so the context is switched
/// to running mode over a directory that stands in for `/`.
fn tpm_checks_on_unreadable_device() -> Option<Vec<CheckResult>> {
    let dir = tempfile::tempdir().unwrap();
    let device = efi_fixture::write_file(dir.path(), "dev/tpmrm0", &[]);
    std::fs::set_permissions(&device, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&device)
        .is_ok()
    {
        return None;
    }
    let mut ctx = Context::from_target_root(dir.path()).unwrap();
    ctx.mode = ContextMode::Running;
    let mut result = Tpm2Domain.discover(&ctx);
    Tpm2Domain.verify(&ctx, &mut result);
    std::fs::set_permissions(&device, std::fs::Permissions::from_mode(0o600)).unwrap();
    Some(result.checks)
}

#[test]
fn a_tpm_device_the_caller_cant_open_is_a_skip_not_an_error() {
    let Some(checks) = tpm_checks_on_unreadable_device() else {
        return;
    };
    let c = checks
        .iter()
        .find(|c| c.name == "tpm.get-capability")
        .unwrap();
    assert_eq!(c.status, Status::Skip, "{}", c.human);
    assert!(
        c.human
            .starts_with("Can't read /dev/tpmrm0 (permission denied)."),
        "{}",
        c.human
    );
    assert!(c.human.contains("Run as root"), "{}", c.human);
    assert!(
        checks.iter().all(|c| c.status != Status::Error),
        "{checks:?}"
    );
}
