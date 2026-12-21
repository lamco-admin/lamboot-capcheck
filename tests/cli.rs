//! Behavior of the command line itself: output plumbing and exit codes.

#![expect(clippy::unwrap_used, clippy::expect_used)]

use std::process::{Command, Stdio};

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
