//! The JSON report's field names and types are a contract: lamboot-install,
//! the doctor bridge and lamboot-migrate read them by name. This flattens a
//! report to (path, type) pairs and compares them with the list recorded from
//! the 0.1.5 build, so a fix that changes a value can't quietly rename or
//! retype a field.
//!
//! To re-record after an intended schema change:
//! `CAPCHECK_RECORD_SHAPE=1 cargo test --test report_shape`.

#![expect(clippy::unwrap_used)]

mod efi_fixture;

use std::collections::BTreeSet;

use efi_fixture::{
    EFI_GLOBAL_GUID, fake_shim, ipv4_node, le16, load_option, mac_node, write_boot_option,
    write_efivar, write_file, write_net_device,
};
use lamboot_capcheck::{Context, audit};
use serde_json::Value;

/// Paths that exist only where the 0.1.5 build had an empty array because the
/// check could never find anything (network-boot.capability, dossier 28 N2).
const NEW_WHERE_AN_EMPTY_ARRAY_WAS: &[&str] =
    &["$.domains[].checks[].claim.mac_correlations[]\tstring"];

const RECORDED: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/report-shape.txt"
);

fn flatten(value: &Value, path: &str, out: &mut BTreeSet<String>) {
    let kind = match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    };
    out.insert(format!("{path}\t{kind}"));
    match value {
        Value::Array(items) => {
            for item in items {
                flatten(item, &format!("{path}[]"), out);
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                flatten(item, &format!("{path}.{key}"), out);
            }
        }
        _ => {}
    }
}

fn shape_of(report: &lamboot_capcheck::CapcheckReport) -> BTreeSet<String> {
    let mut json = serde_json::to_value(report).unwrap();
    // The timestamp's value varies; its type doesn't.
    json["generated_at"] = Value::String(String::new());
    let mut out = BTreeSet::new();
    flatten(&json, "$", &mut out);
    out
}

/// A host with the firmware variables, a network device, PXE and HTTP boot
/// entries and a shim on the ESP, so every check that reports a claim runs.
fn uefi_host() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let r = dir.path();
    write_file(r, "sys/class/dmi/id/sys_vendor", b"QEMU\n");
    write_file(
        r,
        "sys/class/dmi/id/product_name",
        b"Standard PC (Q35 + ICH9, 2009)\n",
    );
    write_file(r, "proc/cmdline", b"root=/dev/sda2 ro quiet\n");
    write_file(r, "proc/sys/kernel/hostname", b"testhost\n");
    write_net_device(r, "ens18", "bc:24:11:15:73:d6");
    write_efivar(r, "BootCurrent", EFI_GLOBAL_GUID, &le16(&[1]));
    write_efivar(r, "BootOrder", EFI_GLOBAL_GUID, &le16(&[1, 8, 2]));
    let pxe = load_option(
        "UEFI PXEv4 (MAC:BC24111573D6)",
        &[mac_node([0xbc, 0x24, 0x11, 0x15, 0x73, 0xd6]), ipv4_node()],
        &[],
    );
    write_boot_option(r, 4, &pxe);
    write_file(r, "boot/efi/EFI/debian/shimx64.efi", &fake_shim("15.8", ""));
    dir
}

fn recorded_section(name: &str) -> BTreeSet<String> {
    let text = std::fs::read_to_string(RECORDED).unwrap();
    let mut lines = text.lines();
    let header = format!("## {name}");
    let mut out = BTreeSet::new();
    for line in lines.by_ref() {
        if line == header {
            break;
        }
    }
    for line in lines {
        if line.starts_with("## ") {
            break;
        }
        if !line.is_empty() {
            out.insert(line.to_string());
        }
    }
    out
}

fn check_or_record(inputs: &[(&str, BTreeSet<String>)]) {
    if std::env::var_os("CAPCHECK_RECORD_SHAPE").is_some() {
        let mut text = String::new();
        for (name, shape) in inputs {
            text.push_str("## ");
            text.push_str(name);
            text.push('\n');
            for line in shape {
                text.push_str(line);
                text.push('\n');
            }
        }
        std::fs::write(RECORDED, text).unwrap();
        return;
    }
    for (name, shape) in inputs {
        let recorded = recorded_section(name);
        let missing: Vec<_> = recorded.difference(shape).collect();
        let added: Vec<_> = shape
            .difference(&recorded)
            .filter(|line| !NEW_WHERE_AN_EMPTY_ARRAY_WAS.contains(&line.as_str()))
            .collect();
        assert!(
            missing.is_empty() && added.is_empty(),
            "{name}: fields removed or retyped: {missing:?}; fields added: {added:?}"
        );
    }
}

#[test]
fn report_field_names_and_types_match_the_0_1_5_build() {
    let host = uefi_host();
    let ctx = Context::from_target_root(host.path()).unwrap();
    let uefi = shape_of(&audit(&ctx).unwrap());

    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/uefi-q35-typical"
    );
    let ctx = Context::from_offline_bundle(fixture).unwrap();
    let q35 = shape_of(&audit(&ctx).unwrap());

    check_or_record(&[("uefi-host", uefi), ("uefi-q35-typical", q35)]);
}
