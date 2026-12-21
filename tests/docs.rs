//! The documentation must describe what the tool does. These checks catch the
//! drift that left the README with a domain name and commands the tool rejects.

#![expect(clippy::unwrap_used, clippy::expect_used)]

use std::process::Command;

use lamboot_capcheck::DomainName;

const README: &str = include_str!("../README.md");
const MANUAL: &str = include_str!("../man/lamboot-capcheck.1");
const MANIFEST: &str = include_str!("../Cargo.toml");

#[test]
fn every_domain_the_readme_lists_is_a_domain_name() {
    let section = README
        .split("## What it audits")
        .nth(1)
        .unwrap()
        .split("plus standalone")
        .next()
        .unwrap();
    let names: Vec<&str> = section.split('`').skip(1).step_by(2).collect();
    assert_eq!(names.len(), 12, "{names:?}");
    for name in names {
        assert!(
            DomainName::from_cli_name(name).is_some(),
            "{name} is not a domain"
        );
    }
}

#[test]
fn the_readme_commands_are_ones_the_tool_accepts() {
    for rejected in ["baseline-save", "baseline-diff", "evidence-bundle out/"] {
        assert!(
            !README.contains(rejected),
            "README still shows `{rejected}`"
        );
    }
}

#[test]
fn no_text_promises_a_tarball_bundle() {
    let help = Command::new(env!("CARGO_BIN_EXE_lamboot-capcheck"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&help.stdout).contains("tarball"));
    assert!(!MANUAL.contains("tarball"));
}

#[test]
fn options_that_do_nothing_say_so() {
    let help = Command::new(env!("CARGO_BIN_EXE_lamboot-capcheck"))
        .arg("--help")
        .output()
        .unwrap();
    let help = String::from_utf8_lossy(&help.stdout).to_string();
    for flag in ["--timeout", "--schema-version", "--lamboot"] {
        let entry = help
            .split(flag)
            .nth(1)
            .unwrap_or_else(|| panic!("{flag} missing from --help"))
            .split("\n  -")
            .next()
            .unwrap();
        assert!(
            entry.contains("Accepted for compatibility"),
            "{flag}: {entry}"
        );
        assert!(MANUAL.contains("Accepted for compatibility"));
    }
}

#[test]
fn the_unused_smbios_dependency_is_gone() {
    assert!(!MANIFEST.lines().any(|l| l.starts_with("smbios-lib")));
    assert!(!MANIFEST.contains("dep:smbios-lib"));
}
