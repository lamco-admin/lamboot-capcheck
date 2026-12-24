//! Integration tests: replay captured fixtures through capcheck and assert
//! schema-v1 invariants of the resulting report.
//!
//! These tests are the regression net for "did we accidentally break the
//! report format?" - they run against deterministic checked-in inputs.

use lamboot_capcheck::{Context, audit};

#[test]
fn uefi_q35_fixture_audits_cleanly() {
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/uefi-q35-typical"
    );
    let ctx = Context::from_offline_bundle(fixture).expect("from_offline_bundle");
    let r = audit(&ctx).expect("audit");
    assert_eq!(r.schema_version, 1);
    assert!(!r.domains.is_empty());

    // System summary should reflect QEMU
    assert_eq!(r.system.manufacturer.as_deref(), Some("QEMU"));
    assert!(
        r.system.product.as_deref().unwrap_or("").contains("Q35"),
        "expected Q35 product, got {:?}",
        r.system.product
    );

    // CPU domain should have read /proc/cpuinfo
    let cpu = r
        .domains
        .iter()
        .find(|d| d.name == lamboot_capcheck::DomainName::CpuPlatform)
        .expect("cpu-platform domain present");
    assert!(
        cpu.checks.iter().any(|c| c.name == "cpu-platform.identity"),
        "cpu-platform.identity check missing"
    );

    // Quirks DB matched at least the qemu-q35 shpchp benign quirk
    assert!(
        r.quirks_matched
            .iter()
            .any(|q| q.id == "qemu-q35-shpchp-error-16-benign"),
        "expected qemu-q35-shpchp-error-16-benign quirk to match"
    );
}

#[test]
fn bios_legacy_fixture_marks_efi_skipped() {
    let fixture = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/bios-legacy");
    let ctx = Context::from_offline_bundle(fixture).expect("from_offline_bundle");
    let r = audit(&ctx).expect("audit");
    assert_eq!(r.schema_version, 1);

    // Boot mode domain should report BIOS or skip EFI-only entries
    let bm = r
        .domains
        .iter()
        .find(|d| d.name == lamboot_capcheck::DomainName::BootMode)
        .expect("boot-mode present");
    assert!(
        bm.checks
            .iter()
            .any(|c| c.name == "boot-mode.firmware-type"),
        "boot-mode.firmware-type missing"
    );

    // Secure boot probes should all skip without /sys/firmware/efi
    let sb = r
        .domains
        .iter()
        .find(|d| d.name == lamboot_capcheck::DomainName::SecureBoot)
        .expect("secure-boot present");
    assert!(
        sb.checks
            .iter()
            .all(|c| c.status == lamboot_capcheck::Status::Skip),
        "expected every secure-boot check to be Skip on BIOS fixture"
    );
}

#[test]
fn json_round_trip_preserves_schema() {
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/uefi-q35-typical"
    );
    let ctx = Context::from_offline_bundle(fixture).expect("from_offline_bundle");
    let r = audit(&ctx).expect("audit");
    let json = serde_json::to_string(&r).expect("serialize");
    let parsed: lamboot_capcheck::CapcheckReport =
        serde_json::from_str(&json).expect("round-trip parse");
    assert_eq!(parsed.schema_version, r.schema_version);
    assert_eq!(parsed.domains.len(), r.domains.len());
    assert_eq!(parsed.quirks_matched.len(), r.quirks_matched.len());
}

#[test]
fn quirks_db_validates() {
    let db = lamboot_capcheck::quirks::quirks_db();
    db.validate().expect("compiled-in quirks DB must validate");
    assert!(db.len() >= 10, "expected at least 10 quirks after v0.7.3");
}

#[test]
fn redaction_scrubs_mac_uuid_serial() {
    let r = lamboot_capcheck::redact::Redactor::new(true);
    let text = "MAC=ff:ee:dd:cc:bb:aa UUID=01234567-89ab-cdef-0123-456789abcdef SERIAL=ABCDEF1234567890 IP=192.168.1.1";
    let out = r.redact(text);
    assert!(out.contains("[REDACTED-MAC]"));
    assert!(out.contains("[REDACTED-UUID]"));
    assert!(out.contains("[REDACTED-SERIAL]"));
    assert!(out.contains("[REDACTED-IPV4]"));
}

#[test]
fn baseline_diff_detects_regression() {
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/uefi-q35-typical"
    );
    let ctx = Context::from_offline_bundle(fixture).expect("from_offline_bundle");
    let mut a = audit(&ctx).expect("audit");
    let mut b = audit(&ctx).expect("audit");
    // Mutate b to introduce a fake regression
    if let Some(d) = b.domains.first_mut()
        && let Some(c) = d.checks.first_mut()
    {
        c.status = lamboot_capcheck::Status::Fail;
    }
    // Recompute summary so the count reflects the mutation
    b.summary =
        lamboot_capcheck::report::ReportSummary::from_results(&b.domains, &b.quirks_matched);
    a.summary =
        lamboot_capcheck::report::ReportSummary::from_results(&a.domains, &a.quirks_matched);

    let diff = lamboot_capcheck::baseline::diff(&a, &b);
    assert!(
        matches!(
            diff.overall,
            lamboot_capcheck::baseline::DiffVerdict::Regressed
                | lamboot_capcheck::baseline::DiffVerdict::Mixed
        ),
        "expected regression in diff, got {:?}",
        diff.overall
    );
    assert!(
        !diff.regressions.is_empty(),
        "expected at least one regression entry"
    );
}

#[test]
fn output_formatters_all_produce_output() {
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/uefi-q35-typical"
    );
    let ctx = Context::from_offline_bundle(fixture).expect("from_offline_bundle");
    let r = audit(&ctx).expect("audit");

    use lamboot_capcheck::cli::OutputFormat;
    use lamboot_capcheck::output::pick;

    for f in [
        OutputFormat::Human,
        OutputFormat::Json,
        OutputFormat::JunitXml,
        OutputFormat::Markdown,
        OutputFormat::Csv,
        OutputFormat::Sarif,
    ] {
        let fmt = pick(f, false);
        let text = fmt.format(&r).expect("formatter produces text");
        assert!(!text.is_empty(), "formatter {:?} produced empty output", f);
    }
}

#[test]
fn a_replayed_bundle_does_not_warn_about_dmi_sources() {
    // A bundle holds the sysfs DMI files and never the raw SMBIOS table, so
    // comparing the two says nothing about the machine the bundle came from.
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/uefi-q35-typical"
    );
    let ctx = Context::from_offline_bundle(fixture).expect("from_offline_bundle");
    let r = audit(&ctx).expect("audit");
    let check = r
        .domains
        .iter()
        .flat_map(|d| &d.checks)
        .find(|c| c.name == "firmware-id.smbios-consistency")
        .expect("smbios-consistency present");
    assert_eq!(
        check.status,
        lamboot_capcheck::Status::Skip,
        "{}",
        check.human
    );
    assert!(
        check.human.contains("offline") && !check.human.contains("asymmetry"),
        "{}",
        check.human
    );
}
