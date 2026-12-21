//! Deterministic-logic tests: the quirks database, the quirk-matching engine,
//! os-release/distro-family parsing, path resolution, and a verify check's
//! offline behavior. The hardware-probing domains are exercised separately by
//! `fixture_replay.rs` (they cannot be unit-tested against real firmware).

#![expect(clippy::unwrap_used, clippy::expect_used)]

use lamboot_capcheck::quirks::quirks_db;
use lamboot_capcheck::verify;
use lamboot_capcheck::{Context, Status};

/// Build a temporary target-root populated with `(relative_path, contents)`.
fn root_with(files: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (rel, content) in files {
        let path = dir.path().join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
    dir
}

// ── Quirks database ───────────────────────────────────────────────────────

#[test]
fn quirks_db_validates_and_is_non_empty() {
    let db = quirks_db();
    db.validate().expect("embedded quirks DB must validate");
    assert!(!db.is_empty());
    assert_eq!(db.len(), db.all().len());
}

#[test]
fn every_quirk_is_well_formed() {
    const SEVERITIES: &[&str] = &["critical", "major", "minor", "low", "info"];
    for q in quirks_db().all() {
        assert!(!q.id.is_empty(), "quirk has empty id");
        assert!(q.schema_version >= 1, "{}: schema_version unset", q.id);
        assert!(
            SEVERITIES.contains(&q.severity.as_str()),
            "{}: unexpected severity {:?}",
            q.id,
            q.severity
        );
        assert!(!q.summary.title.is_empty(), "{}: empty summary title", q.id);
    }
}

#[test]
fn quirk_ids_are_unique() {
    let mut ids: Vec<&str> = quirks_db().all().iter().map(|q| q.id.as_str()).collect();
    let total = ids.len();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), total, "duplicate quirk ids present");
}

// ── Matching engine ───────────────────────────────────────────────────────

#[test]
fn qemu_q35_quirk_matches_a_qemu_q35_fixture() {
    let root = root_with(&[
        ("sys/class/dmi/id/sys_vendor", "QEMU\n"),
        (
            "sys/class/dmi/id/product_name",
            "Standard PC (Q35 + ICH9, 2009)\n",
        ),
    ]);
    let ctx = Context::from_target_root(root.path()).unwrap();
    let matched = quirks_db().match_running_system(&ctx);
    assert!(
        matched
            .iter()
            .any(|r| r.id == "qemu-q35-shpchp-error-16-benign"),
        "expected the QEMU q35 quirk to match; got {:?}",
        matched.iter().map(|r| &r.id).collect::<Vec<_>>()
    );
}

#[test]
fn non_matching_fixture_does_not_match_qemu_quirk() {
    let root = root_with(&[
        ("sys/class/dmi/id/sys_vendor", "Dell Inc.\n"),
        ("sys/class/dmi/id/product_name", "Latitude 7420\n"),
    ]);
    let ctx = Context::from_target_root(root.path()).unwrap();
    let matched = quirks_db().match_running_system(&ctx);
    assert!(
        !matched
            .iter()
            .any(|r| r.id == "qemu-q35-shpchp-error-16-benign"),
    );
}

// ── os-release / distro family ────────────────────────────────────────────

#[test]
fn os_release_fields_parse() {
    let root = root_with(&[(
        "etc/os-release",
        "ID=ubuntu\nID_LIKE=debian\nVERSION_CODENAME=noble\n",
    )]);
    let ctx = Context::from_target_root(root.path()).unwrap();
    assert_eq!(ctx.os_release_id().as_deref(), Some("ubuntu"));
    assert_eq!(ctx.os_release_codename().as_deref(), Some("noble"));
    assert_eq!(ctx.os_release_id_like(), vec!["debian".to_string()]);
}

#[test]
fn os_release_strips_surrounding_quotes() {
    let root = root_with(&[("etc/os-release", "ID=\"fedora\"\n")]);
    let ctx = Context::from_target_root(root.path()).unwrap();
    assert_eq!(ctx.os_release_id().as_deref(), Some("fedora"));
}

#[test]
fn distro_family_matches_via_id_and_id_like() {
    let root = root_with(&[("etc/os-release", "ID=ubuntu\nID_LIKE=debian\n")]);
    let ctx = Context::from_target_root(root.path()).unwrap();
    assert!(ctx.is_distro_family(&["ubuntu"]), "direct ID match");
    assert!(ctx.is_distro_family(&["debian"]), "ID_LIKE match");
    assert!(!ctx.is_distro_family(&["fedora"]), "unrelated family");
}

#[test]
fn missing_os_release_yields_none() {
    let root = root_with(&[]);
    let ctx = Context::from_target_root(root.path()).unwrap();
    assert!(ctx.os_release_id().is_none());
    assert_eq!(ctx.os_release_id_like(), [] as [String; 0]);
}

// ── Context path handling ─────────────────────────────────────────────────

#[test]
fn path_resolution_is_rooted_and_slash_insensitive() {
    let root = root_with(&[("sys/firmware/efi/x", "1")]);
    let ctx = Context::from_target_root(root.path()).unwrap();
    assert_eq!(ctx.path("/sys/firmware"), ctx.path("sys/firmware"));
    assert!(ctx.exists("/sys/firmware/efi"));
    assert!(!ctx.exists("/sys/firmware/bios"));
}

// ── A verify check, offline ───────────────────────────────────────────────

/// A root whose mounts say `/usr` is vfat and whose command line puts the root
/// on LVM. `/usr` and `lvs` both exist on the machine running the tests, so a
/// probe that reaches for them reports that machine instead of the root.
fn root_that_names_host_resources() -> tempfile::TempDir {
    root_with(&[
        ("proc/mounts", "/dev/sda1 /usr vfat rw 0 0\n"),
        ("proc/cmdline", "root=/dev/mapper/vg-root ro\n"),
    ])
}

#[test]
fn esp_free_space_does_not_measure_the_analyzing_host_offline() {
    let root = root_that_names_host_resources();
    let ctx = Context::from_target_root(root.path()).unwrap();
    let result = verify::esp_free_space::run(&ctx);
    assert_eq!(result.status, Status::Skip, "{}", result.human);
    assert!(result.verification.is_none());
}

#[test]
fn lvm_thin_root_does_not_query_the_analyzing_host_offline() {
    let root = root_that_names_host_resources();
    let ctx = Context::from_offline_bundle(root.path()).unwrap();
    let result = verify::lvm_thin_root::run(&ctx);
    assert_eq!(result.status, Status::Skip, "{}", result.human);
    assert!(result.human.contains("offline"), "{}", result.human);
}

#[test]
fn esp_free_space_skips_without_proc_mounts() {
    let root = root_with(&[]);
    let ctx = Context::from_target_root(root.path()).unwrap();
    let result = verify::esp_free_space::run(&ctx);
    assert_eq!(result.status, Status::Skip);
    assert_eq!(result.name, "storage-boot.esp-free-space");
}
