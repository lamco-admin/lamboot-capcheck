//! The values the boot-mode, network-boot and shim-mok checks print must agree
//! with what efibootmgr and strings show for the same files. The inputs are
//! hand-built in the layouts the firmware and the shim build produce.

#![expect(clippy::unwrap_used)]

mod efi_fixture;

use efi_fixture::{
    EFI_GLOBAL_GUID, ipv4_node, ipv6_node, le16, load_option, mac_node, uri_node,
    write_boot_option, write_efivar, write_net_device,
};
use lamboot_capcheck::{CheckResult, Context, DomainName, audit};

fn check(root: &std::path::Path, name: &str) -> CheckResult {
    let ctx = Context::from_target_root(root).unwrap();
    let report = audit(&ctx).unwrap();
    report
        .domains
        .into_iter()
        .flat_map(|d| d.checks)
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("no check named {name}"))
}

#[test]
fn boot_current_and_boot_order_print_entry_numbers_as_efibootmgr_does() {
    let dir = tempfile::tempdir().unwrap();
    write_efivar(dir.path(), "BootCurrent", EFI_GLOBAL_GUID, &le16(&[1]));
    write_efivar(
        dir.path(),
        "BootOrder",
        EFI_GLOBAL_GUID,
        &le16(&[1, 8, 2, 0x0a, 0x1f0]),
    );
    let c = check(dir.path(), "boot-mode.boot-current");
    assert_eq!(c.claim["boot_current_hex"], "0001");
    assert_eq!(c.claim["boot_order_hex"], "0001,0008,0002,000A,01F0");
    assert_eq!(c.human, "BootCurrent: 0001");
}

#[test]
fn a_boot_order_with_a_stray_byte_keeps_the_whole_entries() {
    let dir = tempfile::tempdir().unwrap();
    let mut order = le16(&[3, 4]);
    order.push(0xff);
    write_efivar(dir.path(), "BootOrder", EFI_GLOBAL_GUID, &order);
    let c = check(dir.path(), "boot-mode.boot-current");
    assert_eq!(c.claim["boot_order_hex"], "0003,0004");
}

#[test]
fn a_missing_boot_current_stays_null() {
    let dir = tempfile::tempdir().unwrap();
    write_efivar(dir.path(), "BootOrder", EFI_GLOBAL_GUID, &le16(&[1]));
    let c = check(dir.path(), "boot-mode.boot-current");
    assert!(c.claim["boot_current_hex"].is_null());
    assert_eq!(c.human, "BootCurrent: <unread>");
}
