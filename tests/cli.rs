//! Behavior of the command line itself: output plumbing and exit codes.

#![expect(clippy::unwrap_used, clippy::expect_used)]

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
