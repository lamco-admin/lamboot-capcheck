//! Behavior of the command line itself: output plumbing and exit codes.

#![expect(clippy::unwrap_used)]

use std::process::{Command, Output, Stdio};

fn capcheck() -> Command {
    Command::new(env!("CARGO_BIN_EXE_lamboot-capcheck"))
}

#[test]
fn a_closed_stdout_is_not_a_panic() {
    // A pipe with no reader fails every write with EPIPE, as `| head` does.
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let out = capcheck()
        .args(["quirks", "--list"])
        .stdout(writer)
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert_ne!(out.status.code(), Some(101), "{stderr}");
}

fn run(args: &[&str]) -> Output {
    capcheck().args(args).output().unwrap()
}

fn code(args: &[&str]) -> i32 {
    run(args).status.code().unwrap()
}

/// A root whose audit fails (a bad ACPI checksum), so its exit code is 8.
fn failing_root() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let table = dir.path().join("sys/firmware/acpi/tables/APIC");
    std::fs::create_dir_all(table.parent().unwrap()).unwrap();
    std::fs::write(table, [1u8; 40]).unwrap();
    dir
}

#[test]
fn a_missing_target_root_is_an_unavailable_input() {
    assert_eq!(
        code(&["--target-root", "/nonexistent-capcheck-root", "audit"]),
        7
    );
}

#[test]
fn an_offline_bundle_that_is_not_a_directory_is_an_unavailable_input() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let path = file.path().to_str().unwrap();
    assert_eq!(code(&["--offline-bundle", path, "audit"]), 7);
}

#[test]
fn an_unknown_check_is_an_error_not_a_pass() {
    let root = failing_root();
    let path = root.path().to_str().unwrap();
    assert_eq!(
        code(&["--target-root", path, "check", "secure-boot.nonesuch"]),
        1
    );
}

#[test]
fn report_exits_with_the_audit_result() {
    let root = failing_root();
    let path = root.path().to_str().unwrap();
    assert_eq!(
        code(&["--target-root", path, "audit"]),
        8,
        "fixture must fail the audit"
    );
    assert_eq!(code(&["--target-root", path, "report"]), 8);
}

#[test]
fn a_report_that_cannot_be_written_is_an_error() {
    let root = failing_root();
    let path = root.path().to_str().unwrap();
    let out = run(&[
        "--target-root",
        path,
        "--output",
        "/nonexistent-capcheck-dir/report.txt",
        "audit",
    ]);
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn a_usage_error_does_not_look_like_a_warning() {
    assert_eq!(code(&["--no-such-flag"]), 1);
    assert_eq!(code(&["--help"]), 0);
}

/// A root whose audit only warns (a boot entry naming a kernel that isn't
/// there), so its exit code is 2.
fn warning_root() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let entry = dir.path().join("boot/efi/loader/entries/a.conf");
    std::fs::create_dir_all(entry.parent().unwrap()).unwrap();
    std::fs::write(entry, "title x\nlinux /vmlinuz-x\ninitrd /initrd-x\n").unwrap();
    std::fs::create_dir_all(dir.path().join("sys/firmware/efi/efivars")).unwrap();
    dir
}

/// A failing audit on a machine that also matches a critical quirk, so the
/// report's own code (4) is lower than the one `--exit-on-fail` asks for (8).
fn failing_root_with_critical_quirk() -> tempfile::TempDir {
    let dir = failing_root();
    let dmi = dir.path().join("sys/class/dmi/id");
    std::fs::create_dir_all(&dmi).unwrap();
    std::fs::write(dmi.join("sys_vendor"), "LENOVO\n").unwrap();
    std::fs::write(dmi.join("product_name"), "80Q6\n").unwrap();
    dir
}

fn report_exit_code(root: &std::path::Path, flags: &[&str]) -> (i32, i64) {
    let mut args = vec!["--target-root", root.to_str().unwrap(), "--json"];
    args.extend_from_slice(flags);
    args.push("audit");
    let out = run(&args);
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    (
        out.status.code().unwrap(),
        json["summary"]["exit_code"].as_i64().unwrap(),
    )
}

#[test]
fn the_reports_exit_code_is_the_process_exit_code_in_every_mode() {
    let warn = warning_root();
    let fail = failing_root();
    let quirk = failing_root_with_critical_quirk();
    for root in [&warn, &fail, &quirk] {
        for flags in [
            vec![],
            vec!["--strict"],
            vec!["--exit-on-fail"],
            vec!["--strict", "--exit-on-fail"],
        ] {
            let (process, reported) = report_exit_code(root.path(), &flags);
            assert_eq!(
                i64::from(process),
                reported,
                "{:?} with {flags:?}",
                root.path()
            );
        }
    }
}

#[test]
fn strict_turns_a_warning_into_the_failure_exit_code() {
    let warn = warning_root();
    assert_eq!(report_exit_code(warn.path(), &[]), (2, 2));
    assert_eq!(report_exit_code(warn.path(), &["--strict"]), (8, 8));
}

#[test]
fn a_warning_exits_2_unless_strict_and_a_failure_exits_8() {
    let warn = warning_root();
    let fail = failing_root();
    for (flags, warned) in [
        (vec![], 2),
        (vec!["--strict"], 8),
        (vec!["--exit-on-fail"], 2),
        (vec!["--strict", "--exit-on-fail"], 8),
    ] {
        assert_eq!(report_exit_code(warn.path(), &flags).0, warned, "{flags:?}");
        assert_eq!(report_exit_code(fail.path(), &flags).0, 8, "{flags:?}");
    }
}

#[test]
fn the_audit_help_says_a_warning_exits_2() {
    let help = String::from_utf8(run(&["help", "audit"]).stdout).unwrap();
    assert!(
        help.contains("A warning exits 2 with or without --exit-on-fail"),
        "{help}"
    );
    assert!(help.contains("a warning exits 8 instead of 2"), "{help}");
}

#[test]
fn exit_on_fail_is_reflected_in_the_report_when_it_overrides_a_quirk() {
    let quirk = failing_root_with_critical_quirk();
    assert_eq!(report_exit_code(quirk.path(), &[]), (4, 4));
    assert_eq!(report_exit_code(quirk.path(), &["--exit-on-fail"]), (8, 8));
}

/// Save a baseline of `root` and rewrite its schema version.
fn baseline_with_schema(root: &std::path::Path, schema: u64) -> tempfile::NamedTempFile {
    let file = tempfile::NamedTempFile::new().unwrap();
    let path = file.path().to_str().unwrap();
    let saved = run(&[
        "--target-root",
        root.to_str().unwrap(),
        "baseline",
        "save",
        path,
    ]);
    assert!(saved.status.code().is_some(), "{saved:?}");
    let mut json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(file.path()).unwrap()).unwrap();
    json["schema_version"] = schema.into();
    std::fs::write(file.path(), serde_json::to_vec(&json).unwrap()).unwrap();
    file
}

#[test]
fn diffing_a_baseline_with_an_unknown_schema_exits_7() {
    let root = warning_root();
    let current = baseline_with_schema(root.path(), 1);
    let unknown = baseline_with_schema(root.path(), 99);
    let root_arg = root.path().to_str().unwrap();

    let against_live = run(&[
        "--target-root",
        root_arg,
        "baseline",
        "diff",
        unknown.path().to_str().unwrap(),
    ]);
    assert_eq!(against_live.status.code(), Some(7));
    let diff: serde_json::Value = serde_json::from_slice(&against_live.stdout).unwrap();
    assert_eq!(diff["schema_check"]["compatible"], false);

    let pair = run(&[
        "baseline",
        "diff",
        current.path().to_str().unwrap(),
        unknown.path().to_str().unwrap(),
    ]);
    assert_eq!(pair.status.code(), Some(7));
}

#[test]
fn diffing_baselines_of_the_same_schema_still_exits_0() {
    let root = warning_root();
    let a = baseline_with_schema(root.path(), 1);
    let b = baseline_with_schema(root.path(), 1);
    let pair = run(&[
        "baseline",
        "diff",
        a.path().to_str().unwrap(),
        b.path().to_str().unwrap(),
    ]);
    assert_eq!(pair.status.code(), Some(0));
}
