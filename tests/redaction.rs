//! Redaction over a realistic report. A synthetic target root plants invented
//! identifiers where a real host keeps them, the audit runs over it, and every
//! output format is checked for leaks.

#![expect(clippy::unwrap_used, clippy::expect_used)]

use lamboot_capcheck::cli::OutputFormat;
use lamboot_capcheck::output::{FormatterOptions, pick_with};
use lamboot_capcheck::{CapcheckReport, Context, audit};

const FORMATS: [OutputFormat; 6] = [
    OutputFormat::Human,
    OutputFormat::Json,
    OutputFormat::JunitXml,
    OutputFormat::Markdown,
    OutputFormat::Csv,
    OutputFormat::Sarif,
];

fn plant(root: &std::path::Path, rel: &str, contents: &[u8]) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, contents).unwrap();
}

fn realistic_root() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let r = dir.path();
    plant(r, "sys/class/dmi/id/sys_vendor", b"Dell Inc.\n");
    plant(r, "sys/class/dmi/id/product_name", b"PowerEdge R740\n");
    plant(r, "sys/class/dmi/id/product_serial", b"7XK9Q42\n");
    plant(
        r,
        "sys/class/dmi/id/product_uuid",
        b"4c4c4544-0058-4b10-8039-b7c04f513432\n",
    );
    plant(r, "sys/class/dmi/id/board_serial", b".7XK9Q42.CNIVC0098.\n");
    plant(r, "sys/class/dmi/id/bios_vendor", b"Dell Inc.\n");
    plant(r, "sys/class/dmi/id/bios_version", b"2.21\n");
    plant(r, "sys/class/dmi/id/chassis_type", b"23\n");
    plant(
        r,
        "proc/sys/kernel/hostname",
        b"payroll-db01.corp.example.com\n",
    );
    plant(r, "proc/sys/kernel/osrelease", b"6.12.0\n");
    plant(
        r,
        "proc/cmdline",
        b"BOOT_IMAGE=/vmlinuz root=/dev/mapper/vg-root ro rd.luks.key=/etc/keys/SECRETKEY \
          ip=10.1.2.3::10.1.2.1:255.255.255.0:payroll-db01 cryptpass=hunter2 \
          rd.luks.uuid=9f1c2b3a-1111-2222-3333-444455556666\n",
    );
    plant(
        r,
        "etc/kernel/cmdline",
        b"root=/dev/mapper/vg-root ro netconsole=@192.168.7.9/eth0 password=S3cret!\n",
    );
    plant(r, "etc/os-release", b"ID=debian\n");
    plant(r, "sys/class/net/eno1/address", b"b0:26:28:aa:bb:cc\n");
    plant(r, "sys/class/net/eno1/type", b"1\n");
    dir
}

fn render(report: &CapcheckReport, format: OutputFormat, redact: bool) -> String {
    pick_with(
        format,
        FormatterOptions {
            ansi: false,
            redact,
        },
    )
    .format(report)
    .unwrap()
}

fn audit_realistic() -> (tempfile::TempDir, CapcheckReport) {
    let dir = realistic_root();
    let ctx = Context::from_target_root(dir.path()).unwrap();
    let report = audit(&ctx).unwrap();
    (dir, report)
}

#[test]
fn the_fixture_leaks_the_mac_and_addresses_without_redaction() {
    let (_dir, report) = audit_realistic();
    let json = render(&report, OutputFormat::Json, false);
    for planted in ["b0:26:28:aa:bb:cc", "192.168.7.9", "10.1.2.3"] {
        assert!(json.contains(planted), "fixture lost {planted}");
    }
}

#[test]
fn redact_scrubs_the_mac_and_addresses_in_every_format() {
    let (_dir, report) = audit_realistic();
    for format in FORMATS {
        let text = render(&report, format, true);
        for planted in [
            "b0:26:28:aa:bb:cc",
            "B0:26:28:AA:BB:CC",
            "192.168.7.9",
            "10.1.2.3",
            "4c4c4544-0058-4b10-8039-b7c04f513432",
            "9f1c2b3a-1111-2222-3333-444455556666",
        ] {
            assert!(!text.contains(planted), "{format:?} leaks {planted}");
        }
    }
}

#[test]
fn redacted_json_keeps_the_fields_lamboot_install_reads() {
    let (_dir, report) = audit_realistic();
    let plain: serde_json::Value =
        serde_json::from_str(&render(&report, OutputFormat::Json, false)).unwrap();
    let redacted: serde_json::Value =
        serde_json::from_str(&render(&report, OutputFormat::Json, true)).unwrap();
    for pointer in [
        "/schema_version",
        "/capcheck_version",
        "/quirks_matched",
        "/summary/checks_fail",
        "/summary/exit_code",
    ] {
        assert_eq!(
            plain.pointer(pointer),
            redacted.pointer(pointer),
            "{pointer}"
        );
    }
    let state = |v: &serde_json::Value| {
        v["domains"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|d| d["checks"].as_array().unwrap())
            .find(|c| c["name"] == "secure-boot.state")
            .map(|c| c["claim"]["deployed_mode"].clone())
    };
    assert_eq!(state(&plain), state(&redacted));
}
