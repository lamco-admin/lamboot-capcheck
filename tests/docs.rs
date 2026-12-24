//! The documentation must describe what the tool does. These checks catch the
//! drift that left the README with a domain name and commands the tool rejects.

#![expect(clippy::unwrap_used)]

use std::process::Command;

use clap::Parser;
use lamboot_capcheck::DomainName;
use lamboot_capcheck::cli::{Cli, parse_commands};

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

const BASE: &str = "https://github.com/lamco-admin/lamboot-capcheck/blob/main/";

/// Every file the shipped output strings, help and manual come from.
fn shipped_text_files() -> Vec<std::path::PathBuf> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = vec![root.join("README.md"), root.join("man/lamboot-capcheck.1")];
    for dir in [
        "src",
        "src/bin",
        "src/domains",
        "src/verify",
        "src/output",
        "src/quirks",
        "src/lamboot",
        "quirks.d",
        "docs",
    ] {
        if let Ok(entries) = std::fs::read_dir(root.join(dir)) {
            files.extend(entries.flatten().map(|e| e.path()).filter(|p| p.is_file()));
        }
    }
    files
}

#[test]
fn nothing_shipped_points_at_lamboot_dev() {
    for file in shipped_text_files() {
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(
            !text.contains("lamboot.dev"),
            "{} still links to lamboot.dev",
            file.display()
        );
    }
}

/// `https://github.com/.../blob/main/docs/x.md#anchor` must name a heading in
/// the file the link points to.
fn assert_link_resolves(link: &str) {
    let rest = link
        .strip_prefix(BASE)
        .unwrap_or_else(|| panic!("{link} is not under {BASE}"));
    let (path, anchor) = rest.split_once('#').unwrap_or((rest, ""));
    let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
    let text = std::fs::read_to_string(&file).unwrap_or_else(|_| panic!("{link}: no file {path}"));
    if anchor.is_empty() {
        return;
    }
    let found = text
        .lines()
        .filter_map(|l| {
            l.trim_start_matches('#')
                .strip_prefix(' ')
                .filter(|_| l.starts_with('#'))
        })
        .any(|h| {
            let slug: String = h
                .to_lowercase()
                .chars()
                .filter(|c| c.is_alphanumeric() || *c == '-' || *c == ' ')
                .map(|c| if c == ' ' { '-' } else { c })
                .collect();
            slug == anchor
        });
    assert!(found, "{link}: no heading for #{anchor}");
}

#[test]
fn every_documentation_link_names_a_page_and_heading_in_this_repository() {
    let mut links = Vec::new();
    for name in lamboot_capcheck::help::all_check_names() {
        let help = lamboot_capcheck::help::detail_help(name).unwrap();
        links.extend(
            help.lines()
                .filter_map(|l| l.trim().strip_prefix("docs:").map(|u| u.trim().to_string())),
        );
    }
    for q in lamboot_capcheck::quirks::quirks_db().all() {
        // Some quirks cite an upstream bug report instead of a page of ours.
        if q.doc_url.starts_with(BASE) {
            links.push(q.doc_url.clone());
        }
    }
    for file in shipped_text_files() {
        let text = std::fs::read_to_string(&file).unwrap();
        links.extend(
            text.split(|c: char| c.is_whitespace() || matches!(c, '"' | ')' | '`'))
                .filter(|w| w.starts_with(BASE))
                .map(|w| w.trim_end_matches(['.', ',']).to_string()),
        );
    }
    assert!(links.len() > 40, "found only {} links", links.len());
    for link in links {
        assert_link_resolves(&link);
    }
}

/// The command lines a document shows as examples: lines that start with the
/// program name, minus a trailing `# comment`. Lines with placeholders or a
/// pipe are descriptions, not commands to type.
fn example_commands(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.trim().trim_start_matches("$ "))
        .filter(|l| l.starts_with("lamboot-capcheck "))
        .map(|l| l.split(" #").next().unwrap().trim().to_string())
        .filter(|l| !l.contains(['<', '>', '[', ']', '|', '{']))
        .collect()
}

fn rejection(source: &str, command: &str) -> Option<String> {
    let cli = match Cli::try_parse_from(command.split_whitespace()) {
        Ok(cli) => cli,
        Err(e) => return Some(format!("{source}: `{command}` is rejected: {e}")),
    };
    parse_commands(&cli.tokens)
        .err()
        .map(|e| format!("{source}: `{command}` is rejected: {e}"))
}

#[test]
fn every_example_command_in_the_documents_parses() {
    let mut seen = 0;
    let mut rejected = Vec::new();
    for (source, text) in [
        ("README.md", README.to_string()),
        (
            "docs/commands.md",
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/commands.md"))
                .unwrap(),
        ),
    ] {
        for command in example_commands(&text) {
            rejected.extend(rejection(source, &command));
            seen += 1;
        }
    }
    for name in lamboot_capcheck::help::all_check_names() {
        let help = lamboot_capcheck::help::detail_help(name).unwrap();
        for command in example_commands(&help) {
            rejected.extend(rejection(&format!("help {name}"), &command));
            seen += 1;
        }
    }
    assert!(rejected.is_empty(), "{}", rejected.join("\n"));
    assert!(seen > 15, "found only {seen} example commands");
}

#[test]
fn no_text_promises_a_dbx_age_limit() {
    for file in shipped_text_files() {
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(
            !text.contains("dbx older than"),
            "{} describes a dbx age check the tool doesn't have",
            file.display()
        );
    }
    assert!(
        !lamboot_capcheck::help::detail_help("secure-boot")
            .unwrap()
            .contains("--strict"),
        "secure-boot has no option of its own"
    );
}

#[test]
fn help_offers_only_the_names_it_answers() {
    // `help secure-boot.state` has no entry: help covers commands and domains.
    assert!(lamboot_capcheck::help::detail_help("secure-boot.state").is_none());
    let long_help = Command::new(env!("CARGO_BIN_EXE_lamboot-capcheck"))
        .arg("--help")
        .output()
        .unwrap();
    let texts = [
        String::from_utf8_lossy(&long_help.stdout).to_string(),
        lamboot_capcheck::help::full_help(),
        lamboot_capcheck::help::detail_help("help").unwrap(),
        MANUAL.to_string(),
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/commands.md")).unwrap(),
    ];
    for text in texts {
        for promise in [
            "domain / check",
            "or named check",
            "OR_CHECK",
            "domain and check",
            "domain, or check",
        ] {
            assert!(!text.contains(promise), "help text still says `{promise}`");
        }
    }
}

#[test]
fn every_document_says_evidence_bundle_is_not_redacted() {
    // The evidence goes to a shim reviewer as it is, so --redact doesn't touch
    // it, and report.json inside holds the host name.
    let help = Command::new(env!("CARGO_BIN_EXE_lamboot-capcheck"))
        .arg("--help")
        .output()
        .unwrap();
    let help = String::from_utf8_lossy(&help.stdout).to_string();
    let redact_entry = help
        .split("--redact")
        .nth(1)
        .unwrap()
        .split("\n  -")
        .next()
        .unwrap();
    assert!(
        redact_entry.contains("evidence-bundle"),
        "--redact in --help: {redact_entry}"
    );
    let manual_entry = MANUAL
        .split(".B \\-\\-redact\nRedact")
        .nth(1)
        .unwrap()
        .split(".TP")
        .next()
        .unwrap();
    assert!(
        manual_entry.contains("evidence\\-bundle"),
        "--redact in the man page: {manual_entry}"
    );
    for (source, text) in [
        ("README", README.to_string()),
        (
            "man page",
            MANUAL
                .split(".B evidence\\-bundle")
                .nth(1)
                .unwrap()
                .split(".TP")
                .next()
                .unwrap()
                .replace('\n', " "),
        ),
        (
            "help evidence-bundle",
            lamboot_capcheck::help::detail_help("evidence-bundle").unwrap(),
        ),
    ] {
        assert!(
            text.contains("isn't redacted"),
            "{source} doesn't say the evidence bundle isn't redacted"
        );
    }
}
