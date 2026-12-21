//! `snapshot` copies an explicit allow list of inputs into a private bundle,
//! and the bundle replays through `--offline-bundle`.

#![expect(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use lamboot_capcheck::{Context, snapshot};

const GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
const SECURITY_DB: &str = "d719b2cb-3d3a-4596-a3bc-dad00e67656f";

fn plant(root: &Path, rel: &str, contents: &[u8]) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, contents).unwrap();
}

/// A machine with the inputs the checks read, plus the ones a snapshot must
/// not take: the Windows product key table and a vendor EFI variable.
fn machine() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let r = dir.path();
    plant(r, "sys/class/dmi/id/sys_vendor", b"Dell Inc.\n");
    plant(
        r,
        "sys/class/dmi/id/product_uuid",
        b"4c4c4544-0058-4b10-8039-b7c04f513432\n",
    );
    plant(r, "proc/sys/kernel/osrelease", b"6.12.0\n");
    plant(r, "proc/cmdline", b"ro quiet\n");
    plant(r, "etc/os-release", b"ID=debian\n");
    plant(r, "sys/firmware/efi/systab", b"ACPI20=0x1\n");
    for name in [
        format!("SecureBoot-{GLOBAL}"),
        format!("Boot0001-{GLOBAL}"),
        format!("db-{SECURITY_DB}"),
        "BitLockerRecoveryKey-00000000-0000-0000-0000-000000000000".to_string(),
        format!("DellServiceTag-{GLOBAL}"),
    ] {
        plant(
            r,
            &format!("sys/firmware/efi/efivars/{name}"),
            b"\x07\0\0\0\x01",
        );
    }
    for table in ["FACP", "APIC", "SSDT2", "MSDM", "SLIC", "OEM1"] {
        plant(r, &format!("sys/firmware/acpi/tables/{table}"), &[0u8; 40]);
    }
    plant(
        r,
        "sys/devices/virtual/net/eno1/address",
        b"b0:26:28:aa:bb:cc\n",
    );
    plant(r, "sys/devices/virtual/net/eno1/type", b"1\n");
    plant(r, "sys/devices/virtual/net/eno1/operstate", b"up\n");
    plant(
        r,
        "sys/devices/virtual/net/eno1/notes",
        b"not on the list\n",
    );
    plant(r, "sys/devices/virtual/net/lo/type", b"772\n");
    std::fs::create_dir_all(r.join("sys/class/net")).unwrap();
    symlink(
        "../../devices/virtual/net/eno1",
        r.join("sys/class/net/eno1"),
    )
    .unwrap();
    symlink("../../devices/virtual/net/lo", r.join("sys/class/net/lo")).unwrap();
    std::fs::create_dir_all(r.join("sys/devices/virtual/net/eno1/device")).unwrap();
    symlink(
        "../../../bus/pci/drivers/e1000e",
        r.join("sys/devices/virtual/net/eno1/device/driver"),
    )
    .unwrap();
    std::fs::create_dir_all(r.join("sys/block/sda")).unwrap();
    plant(r, "sys/class/tpm/tpm0/tpm_version_major", b"2\n");
    plant(r, "sys/class/tpm/tpm0/ppi", b"not on the list\n");
    dir
}

fn capture_machine() -> (tempfile::TempDir, tempfile::TempDir) {
    let host = machine();
    let out = tempfile::tempdir().unwrap();
    let ctx = Context::from_target_root(host.path()).unwrap();
    snapshot::capture(&ctx, out.path().join("bundle")).unwrap();
    (host, out)
}

#[test]
fn directory_contents_are_captured() {
    let (_host, out) = capture_machine();
    let b = out.path().join("bundle");
    for rel in [
        "etc/os-release".to_string(),
        "sys/firmware/efi/systab".to_string(),
        format!("sys/firmware/efi/efivars/SecureBoot-{GLOBAL}"),
        format!("sys/firmware/efi/efivars/Boot0001-{GLOBAL}"),
        format!("sys/firmware/efi/efivars/db-{SECURITY_DB}"),
        "sys/firmware/acpi/tables/FACP".to_string(),
        "sys/firmware/acpi/tables/APIC".to_string(),
        "sys/firmware/acpi/tables/SSDT2".to_string(),
        "sys/class/net/eno1/address".to_string(),
        "sys/class/net/eno1/type".to_string(),
        "sys/class/tpm/tpm0/tpm_version_major".to_string(),
        "sys/block/sda".to_string(),
    ] {
        assert!(b.join(&rel).exists(), "bundle lacks {rel}");
    }
}

#[test]
fn the_product_key_table_and_vendor_variables_stay_out() {
    let (_host, out) = capture_machine();
    let b = out.path().join("bundle");
    for rel in [
        "sys/firmware/acpi/tables/MSDM".to_string(),
        "sys/firmware/acpi/tables/SLIC".to_string(),
        "sys/firmware/acpi/tables/OEM1".to_string(),
        "sys/firmware/efi/efivars/BitLockerRecoveryKey-00000000-0000-0000-0000-000000000000"
            .to_string(),
        format!("sys/firmware/efi/efivars/DellServiceTag-{GLOBAL}"),
        "sys/class/net/eno1/notes".to_string(),
        "sys/class/net/lo".to_string(),
        "sys/class/tpm/tpm0/ppi".to_string(),
    ] {
        assert!(!b.join(&rel).exists(), "bundle holds {rel}");
    }
}

#[test]
fn the_bundle_is_private() {
    let (_host, out) = capture_machine();
    let b = out.path().join("bundle");
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&b), 0o700);
    assert_eq!(mode(&b.join("sys/firmware/efi")), 0o700);
    assert_eq!(mode(&b.join("etc/os-release")), 0o600);
    assert_eq!(mode(&b.join("manifest.json")), 0o600);
}

#[test]
fn a_bundle_replays_with_its_network_device_and_driver() {
    let (_host, out) = capture_machine();
    let ctx = Context::from_offline_bundle(out.path().join("bundle")).unwrap();
    let report = lamboot_capcheck::audit(&ctx).unwrap();
    let json = serde_json::to_string(&report).unwrap();
    assert!(
        json.contains("eno1"),
        "replayed bundle lost the network device"
    );
    assert!(json.contains("e1000e"), "replayed bundle lost the driver");
    assert!(json.contains("\"os_release_id\":\"debian\""));
}

#[test]
fn nothing_to_capture_is_an_error() {
    let empty = tempfile::tempdir().unwrap();
    let out = tempfile::tempdir().unwrap();
    let ctx = Context::from_target_root(empty.path()).unwrap();
    assert!(snapshot::capture(&ctx, out.path().join("bundle")).is_err());
}

#[test]
fn the_evidence_bundle_collects_the_fadt_and_madt_by_their_sysfs_names() {
    let host = machine();
    let out = tempfile::tempdir().unwrap();
    let ctx = Context::from_target_root(host.path()).unwrap();
    lamboot_capcheck::evidence_bundle::build(&ctx, out.path().join("evidence")).unwrap();
    let acpi = out.path().join("evidence/acpi");
    assert!(acpi.join("FACP.bin").exists(), "the FADT was left out");
    assert!(acpi.join("APIC.bin").exists(), "the MADT was left out");
    let manifest = std::fs::read_to_string(out.path().join("evidence/manifest.json")).unwrap();
    assert!(manifest.contains("acpi/FACP.bin") && manifest.contains("acpi/APIC.bin"));
}
