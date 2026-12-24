//! The values the boot-mode, network-boot and shim-mok checks print must agree
//! with what efibootmgr and strings show for the same files. The inputs are
//! hand-built in the layouts the firmware and the shim build produce.

#![expect(clippy::unwrap_used)]

mod efi_fixture;

use efi_fixture::{
    EFI_GLOBAL_GUID, ipv4_node, ipv6_node, le16, load_option, mac_node, uri_node,
    write_boot_option, write_efivar, write_net_device,
};
use lamboot_capcheck::{CheckResult, Context, audit};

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

const MAC: [u8; 6] = [0xbc, 0x24, 0x11, 0x15, 0x73, 0xd6];

/// The four network entries EDK II creates, plus a disk entry that must not
/// count, and the interface they belong to.
fn network_boot_host() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let r = dir.path();
    write_net_device(r, "ens18", "bc:24:11:15:73:d6");
    write_efivar(r, "BootCurrent", EFI_GLOBAL_GUID, &le16(&[1]));
    let entries: [(u16, &str, Vec<Vec<u8>>); 5] = [
        (
            1,
            "LamBoot",
            vec![efi_fixture::file_node("\\EFI\\LamBoot\\shimx64.efi")],
        ),
        (
            4,
            "UEFI PXEv4 (MAC:BC24111573D6)",
            vec![mac_node(MAC), ipv4_node()],
        ),
        (
            5,
            "UEFI PXEv6 (MAC:BC24111573D6)",
            vec![mac_node(MAC), ipv6_node()],
        ),
        (
            6,
            "UEFI HTTPv4 (MAC:BC24111573D6)",
            vec![mac_node(MAC), ipv4_node(), uri_node("")],
        ),
        (
            7,
            "UEFI HTTPv6 (MAC:BC24111573D6)",
            vec![mac_node(MAC), ipv6_node(), uri_node("")],
        ),
    ];
    for (number, description, path) in entries {
        write_boot_option(r, number, &load_option(description, &path, &[]));
    }
    dir
}

#[test]
fn network_boot_counts_the_pxe_and_http_entries_in_the_firmware() {
    let dir = network_boot_host();
    let c = check(dir.path(), "network-boot.capability");
    assert_eq!(c.human, "PXEv4=1 PXEv6=1 HTTPv4=1 HTTPv6=1");
    assert_eq!(c.claim["pxev4_entries"], 1);
    assert_eq!(c.claim["pxev6_entries"], 1);
    assert_eq!(c.claim["httpv4_entries"], 1);
    assert_eq!(c.claim["httpv6_entries"], 1);
}

#[test]
fn network_boot_ties_each_entry_to_the_interface_with_its_mac() {
    let dir = network_boot_host();
    let c = check(dir.path(), "network-boot.capability");
    let mut got: Vec<&str> = c.claim["mac_correlations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    got.sort_unstable();
    assert_eq!(
        got,
        [
            "Boot0004 \u{2194} ens18",
            "Boot0005 \u{2194} ens18",
            "Boot0006 \u{2194} ens18",
            "Boot0007 \u{2194} ens18",
        ]
    );
}

#[test]
fn network_boot_matches_the_description_without_regard_to_case() {
    let dir = tempfile::tempdir().unwrap();
    let option = load_option("uefi pxev4 (mac:bc24111573d6)", &[], &[]);
    write_boot_option(dir.path(), 2, &option);
    let c = check(dir.path(), "network-boot.capability");
    assert_eq!(c.human, "PXEv4=1 PXEv6=0 HTTPv4=0 HTTPv6=0");
}

#[test]
fn network_boot_survives_load_options_that_lie_about_their_lengths() {
    let dir = tempfile::tempdir().unwrap();
    let r = dir.path();
    write_boot_option(r, 0, &[]);
    write_boot_option(r, 1, &[1, 0, 0, 0, 0xff]);
    // The file path list claims 60000 bytes and the description never ends.
    let mut lying = vec![1, 0, 0, 0, 0x60, 0xea];
    lying.extend_from_slice(&[b'P', 0, b'X', 0, b'E', 0]);
    write_boot_option(r, 2, &lying);
    // A device path node whose length runs past the list, and one shorter than a header.
    let mut bad_nodes = load_option("UEFI PXEv4", &[], &[]);
    bad_nodes.truncate(bad_nodes.len() - 4);
    bad_nodes.extend_from_slice(&[3, 0x0b, 0xff, 0xff]);
    write_boot_option(r, 3, &bad_nodes);
    write_boot_option(
        r,
        4,
        &load_option("UEFI PXEv6", &[vec![3, 0x0c, 2, 0]], &[]),
    );
    let c = check(r, "network-boot.capability");
    assert_eq!(c.human, "PXEv4=1 PXEv6=1 HTTPv4=0 HTTPv6=0");
}

fn shim_root(files: &[(&str, Vec<u8>)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    write_efivar(dir.path(), "SecureBoot", EFI_GLOBAL_GUID, &[1]);
    for (rel, bytes) in files {
        efi_fixture::write_file(dir.path(), rel, bytes);
    }
    dir
}

/// LamBoot's own loader in the removable-media path: SBAT, but not a shim.
fn lamboot_loader() -> Vec<u8> {
    let mut bytes = b"MZ\0\0".to_vec();
    bytes.extend_from_slice(b"\0lamboot,1,Lamco Development,lamboot,0.11.14,https://example.org\n");
    bytes
}

#[test]
fn the_shim_version_is_the_version_marker_not_the_sbat_generation() {
    let shim = efi_fixture::fake_shim("15.8", "");
    let root = shim_root(&[("boot/efi/EFI/debian/shimx64.efi", shim)]);
    let c = check(root.path(), "shim-mok.shim-version");
    assert_eq!(
        c.claim["shims"],
        serde_json::json!([["/boot/efi/EFI/debian/shimx64.efi", "15.8"]])
    );
    assert_eq!(c.status, lamboot_capcheck::Status::Pass);
}

#[test]
fn identical_copies_in_two_vendor_directories_are_listed_once_with_both_paths() {
    let shim = efi_fixture::fake_shim("15.8", "");
    let root = shim_root(&[
        ("boot/efi/EFI/debian/shimx64.efi", shim.clone()),
        ("boot/efi/EFI/LamBoot/shimx64.efi", shim),
        ("boot/efi/EFI/BOOT/BOOTX64.EFI", lamboot_loader()),
    ]);
    let c = check(root.path(), "shim-mok.shim-version");
    assert_eq!(
        c.claim["shims"],
        serde_json::json!([[
            "/boot/efi/EFI/LamBoot/shimx64.efi, /boot/efi/EFI/debian/shimx64.efi",
            "15.8"
        ]])
    );
    assert!(
        c.human.starts_with("1 distinct shim binary (2 files)"),
        "{}",
        c.human
    );
}

#[test]
fn copies_that_differ_are_each_reported_with_their_own_version() {
    let root = shim_root(&[
        (
            "boot/efi/EFI/debian/shimx64.efi",
            efi_fixture::fake_shim("15.8", ""),
        ),
        (
            "boot/efi/EFI/opensuse-leap/shim.efi",
            efi_fixture::fake_shim("16.0", ""),
        ),
        // The removable-media fallback is often a shim under another name.
        (
            "boot/efi/EFI/BOOT/BOOTX64.EFI",
            efi_fixture::fake_shim("15.8", "fallback"),
        ),
    ]);
    let c = check(root.path(), "shim-mok.shim-version");
    let shims = c.claim["shims"].as_array().unwrap();
    assert_eq!(shims.len(), 3, "{shims:?}");
    let versions: Vec<&str> = shims.iter().map(|s| s[1].as_str().unwrap()).collect();
    assert_eq!(versions.iter().filter(|v| **v == "15.8").count(), 2);
    assert!(versions.contains(&"16.0"));
}

#[test]
fn a_shim_in_the_affected_range_is_info_and_says_what_the_binary_cannot_tell() {
    let root = shim_root(&[(
        "boot/efi/EFI/debian/shimx64.efi",
        efi_fixture::fake_shim("15.4", ""),
    )]);
    let c = check(root.path(), "shim-mok.shim-version");
    assert_eq!(c.status, lamboot_capcheck::Status::Info);
    let text = format!("{} {}", c.human, c.remediation.unwrap_or_default());
    assert!(text.contains("shim-15-4-7-rsa4096-known-issue"), "{text}");
    assert!(text.contains("package revision"), "{text}");
    assert!(!text.contains("has Debian Bug"), "{text}");
}

#[test]
fn a_shim_without_a_version_marker_is_info_not_pass() {
    let mut bytes = b"MZ\0\0".to_vec();
    bytes.extend_from_slice(b"\0shim,4,UEFI shim,shim,1,https://github.com/rhboot/shim\n");
    let root = shim_root(&[("boot/efi/EFI/debian/shimx64.efi", bytes)]);
    let c = check(root.path(), "shim-mok.shim-version");
    assert_eq!(c.status, lamboot_capcheck::Status::Info);
    assert_eq!(c.claim["shims"][0][1], "unknown");
}

#[test]
fn the_shim_quirk_matches_the_version_actually_found() {
    let ctx = |version| {
        let root = shim_root(&[(
            "boot/efi/EFI/ubuntu/shimx64.efi",
            efi_fixture::fake_shim(version, ""),
        )]);
        let ctx = Context::from_target_root(root.path()).unwrap();
        let report = audit(&ctx).unwrap();
        report
            .quirks_matched
            .iter()
            .any(|q| q.id == "shim-15-4-7-rsa4096-known-issue")
    };
    assert!(ctx("15.4"));
    assert!(ctx("15.7"));
    assert!(!ctx("15.8"));
    assert!(!ctx("16.0"));
}

fn secure_boot_state(secure_boot: u8, setup_mode: u8) -> CheckResult {
    let dir = tempfile::tempdir().unwrap();
    write_efivar(dir.path(), "SecureBoot", EFI_GLOBAL_GUID, &[secure_boot]);
    write_efivar(dir.path(), "SetupMode", EFI_GLOBAL_GUID, &[setup_mode]);
    check(dir.path(), "secure-boot.state")
}

#[test]
fn disabled_secure_boot_in_setup_mode_says_so() {
    let c = secure_boot_state(0, 1);
    assert_eq!(
        c.human,
        "Secure Boot is DISABLED and the platform is in setup mode (no Platform Key is enrolled)."
    );
    assert_eq!(c.claim["secure_boot"], false);
    assert_eq!(c.claim["setup_mode"], true);
}

#[test]
fn enabled_secure_boot_in_setup_mode_uses_the_same_wording() {
    let c = secure_boot_state(1, 1);
    assert_eq!(
        c.human,
        "Secure Boot is ENABLED but the platform is in setup mode (no Platform Key is enrolled)."
    );
}

#[test]
fn the_other_two_secure_boot_states_keep_their_text() {
    assert_eq!(
        secure_boot_state(1, 0).human,
        "Secure Boot is ENABLED, system is in deployed mode (not setup mode)."
    );
    assert_eq!(secure_boot_state(0, 0).human, "Secure Boot is DISABLED.");
}
