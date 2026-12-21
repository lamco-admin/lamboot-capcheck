//! PII redaction utilities
//!
//! The redactor scrubs the identifiers a support report can carry:
//! - MAC addresses (colon, hyphen, dotted and compact forms)
//! - UUIDs and 32-digit machine ids
//! - IPv4 and IPv6 addresses, including compressed IPv6
//! - Serial numbers, found by field name, by a `serial` label in text and by
//!   the shape of disk ids (`nvme-Model_SERIAL`, `wwn-0x...`)
//! - The host name, wherever it recurs in the text
//! - Email addresses and Windows product keys
//! - Secrets on a kernel command line (`cryptpass=`, `rd.luks.key=`,
//!   `password=`) and credentials inside URLs
//!
//! Redaction replaces matched substrings with the literal `[REDACTED-MAC]`,
//! `[REDACTED-UUID]`, etc., preserving the surrounding human-readable text.

use std::net::Ipv6Addr;
use std::sync::OnceLock;

use regex::{Captures, Regex};

use crate::report::CapcheckReport;

/// Text that fills a serial or host name field when the firmware has nothing
/// to say. These identify no one, and hiding them would hide the finding.
const PLACEHOLDERS: &[&str] = &[
    "not specified",
    "to be filled by o.e.m.",
    "default string",
    "system serial number",
    "chassis serial number",
    "none",
    "unknown",
    "n/a",
    "not applicable",
    "localhost",
    "localhost.localdomain",
    "(none)",
];

/// GUIDs that name UEFI variable namespaces and signature types. Every machine
/// carries them, so they identify nobody, and a variable path is unreadable
/// without them.
const WELL_KNOWN_GUIDS: &[&str] = &[
    "8be4df61-93ca-11d2-aa0d-00e098032b8c",
    "d719b2cb-3d3a-4596-a3bc-dad00e67656f",
    "605dab50-e046-4300-abb6-3dd810dd8b23",
    "a5c059a1-94e4-4aa7-87b5-ab155c2bf072",
    "6c8f9bea-87f8-4d6a-9c2d-39bbb7e60a91",
];

#[derive(Default)]
pub struct Redactor {
    enabled: bool,
    hostnames: Option<Regex>,
    identifiers: Option<Regex>,
}

impl Redactor {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            hostnames: None,
            identifiers: None,
        }
    }

    /// Also scrub these exact values wherever they appear. A report names the
    /// host and its serials in dedicated fields, and the same text recurs in
    /// free-form lines (a command line, a disk path) no pattern would flag.
    pub fn with_known_values(mut self, hostnames: &[String], identifiers: &[String]) -> Self {
        self.hostnames = literal_alternation(hostnames);
        self.identifiers = literal_alternation(identifiers);
        self
    }

    pub fn redact(&self, s: &str) -> String {
        if !self.enabled {
            return s.to_string();
        }
        let mut out = s.to_string();
        if let Some(re) = &self.hostnames {
            out = re.replace_all(&out, "[REDACTED-HOSTNAME]").into_owned();
        }
        if let Some(re) = &self.identifiers {
            out = re.replace_all(&out, "[REDACTED-SERIAL]").into_owned();
        }
        for step in steps() {
            out = step.apply(&out);
        }
        out
    }

    /// Redact a JSON value in-place (clones strings; numbers/bools untouched).
    pub fn redact_json(&self, v: serde_json::Value) -> serde_json::Value {
        if !self.enabled {
            return v;
        }
        match v {
            serde_json::Value::String(s) => serde_json::Value::String(self.redact(&s)),
            serde_json::Value::Array(arr) => {
                serde_json::Value::Array(arr.into_iter().map(|x| self.redact_json(x)).collect())
            }
            serde_json::Value::Object(map) => {
                let mut new = serde_json::Map::new();
                for (k, val) in map {
                    new.insert(k, self.redact_json(val));
                }
                serde_json::Value::Object(new)
            }
            other => other,
        }
    }
}

fn literal_alternation(values: &[String]) -> Option<Regex> {
    let mut parts: Vec<String> = values
        .iter()
        .map(|v| v.trim_matches(|c: char| !c.is_alphanumeric()))
        .filter(|v| v.chars().count() >= 4)
        .filter(|v| !PLACEHOLDERS.contains(&v.to_lowercase().as_str()))
        .filter(|v| !v.contains("REDACTED"))
        .map(regex::escape)
        .collect();
    parts.sort_unstable();
    parts.dedup();
    if parts.is_empty() {
        return None;
    }
    // Longest first, so a full host name wins over its short label.
    parts.sort_by_key(|p| std::cmp::Reverse(p.len()));
    Regex::new(&format!(r"(?i)\b(?:{})\b", parts.join("|"))).ok()
}

/// What a field name says about its value, for fields that hold nothing but
/// an identifier.
fn sensitive_kind(key: &str) -> Option<&'static str> {
    let key = key.to_ascii_lowercase();
    let has = |needle: &str| key.contains(needle);
    if has("password") || has("passphrase") || has("secret") || has("token") {
        return Some("[REDACTED-SECRET]");
    }
    if has("serial") || has("asset_tag") || has("service_tag") || has("product_key") {
        return Some("[REDACTED-SERIAL]");
    }
    if has("uuid") || has("machine_id") {
        return Some("[REDACTED-UUID]");
    }
    if has("hostname") || has("host_name") {
        return Some("[REDACTED-HOSTNAME]");
    }
    let mac_token = key
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|t| matches!(t, "mac" | "macs" | "hwaddr"));
    if mac_token || has("macaddr") {
        return Some("[REDACTED-MAC]");
    }
    None
}

/// Report fields that carry structure rather than identity. Consumers such as
/// lamboot-install read them, and the report must deserialize again, so
/// redaction leaves them alone. Positions are dotted paths with array indexes
/// left out.
const STRUCTURAL_PATHS: &[&str] = &[
    "schema_version",
    "capcheck_version",
    "lamboot_tools_umbrella_version",
    "generated_at",
    "system.boot_mode",
    "domains.name",
    "domains.status",
    "domains.checks.name",
    "domains.checks.status",
    "domains.checks.severity",
    "domains.checks.quirk_refs",
    "domains.checks.actions.kind",
    "domains.checks.actions.risk",
    "quirks_matched.id",
    "quirks_matched.severity",
];

/// Scrub a whole report in one pass, before any formatter sees it, so every
/// output format (human, JSON, JUnit, Markdown, CSV, SARIF) carries the same
/// redacted values.
///
/// If the report cannot be round-tripped through JSON the free text is dropped
/// instead of passed through; a redaction request never yields identifiers.
pub fn redact_report(report: &CapcheckReport) -> CapcheckReport {
    let scrubbed = serde_json::to_value(report).ok().and_then(|value| {
        let mut hostnames = Vec::new();
        let mut identifiers = Vec::new();
        collect_known_values(&value, "", &mut hostnames, &mut identifiers);
        let redactor = Redactor::new(true).with_known_values(&hostnames, &identifiers);
        serde_json::from_value::<CapcheckReport>(scrub_value(&redactor, value, "")).ok()
    });
    scrubbed.unwrap_or_else(|| CapcheckReport {
        domains: Vec::new(),
        quirks_matched: Vec::new(),
        command: None,
        system: crate::report::SystemSummary {
            manufacturer: None,
            product: None,
            bios_vendor: None,
            bios_version: None,
            bios_date: None,
            hostname: None,
            host_uuid: None,
            boot_mode: report.system.boot_mode,
            hypervisor: None,
            kernel_release: None,
            os_release_id: None,
            os_release_id_like: Vec::new(),
            os_release_codename: None,
        },
        ..report.clone()
    })
}

fn child_path(path: &str, key: &str) -> String {
    if path.is_empty() {
        key.to_string()
    } else {
        format!("{path}.{key}")
    }
}

/// Gather the host name and the values of identifier fields, so the same text
/// can be found again in lines that name no field.
fn collect_known_values(
    value: &serde_json::Value,
    path: &str,
    hostnames: &mut Vec<String>,
    identifiers: &mut Vec<String>,
) {
    use serde_json::Value;
    match value {
        Value::Object(map) => {
            for (key, item) in map {
                let kind = sensitive_kind(key);
                if kind == Some("[REDACTED-HOSTNAME]") {
                    collect_strings(item, &mut |name| {
                        let label = name.split('.').next().unwrap_or(name);
                        hostnames.push(name.to_string());
                        hostnames.push(label.to_string());
                    });
                } else if matches!(kind, Some("[REDACTED-SERIAL]" | "[REDACTED-UUID]")) {
                    collect_strings(item, &mut |id| identifiers.push(id.to_string()));
                } else {
                    collect_known_values(item, &child_path(path, key), hostnames, identifiers);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_known_values(item, path, hostnames, identifiers);
            }
        }
        _ => {}
    }
}

fn collect_strings(value: &serde_json::Value, found: &mut dyn FnMut(&str)) {
    use serde_json::Value;
    match value {
        Value::String(s) => found(s),
        Value::Array(items) => items.iter().for_each(|item| collect_strings(item, found)),
        Value::Object(map) => map.values().for_each(|item| collect_strings(item, found)),
        _ => {}
    }
}

fn scrub_value(redactor: &Redactor, value: serde_json::Value, path: &str) -> serde_json::Value {
    use serde_json::Value;
    match value {
        Value::String(s) if STRUCTURAL_PATHS.contains(&path) => Value::String(s),
        Value::String(s) => Value::String(redactor.redact(&s)),
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item| scrub_value(redactor, item, path))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, item)| {
                    let scrubbed = match sensitive_kind(&key) {
                        Some(label) => blank_strings(item, label),
                        None => scrub_value(redactor, item, &child_path(path, &key)),
                    };
                    (key, scrubbed)
                })
                .collect(),
        ),
        other => other,
    }
}

fn blank_strings(value: serde_json::Value, label: &str) -> serde_json::Value {
    use serde_json::Value;
    match value {
        Value::String(_) => Value::String(label.to_string()),
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item| blank_strings(item, label))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, item)| (key, blank_strings(item, label)))
                .collect(),
        ),
        other => other,
    }
}

/// The patterns below are string literals, so a failure to compile is a typo and
/// shows up the first time the tests run `steps()`, never on user input.
#[expect(
    clippy::expect_used,
    reason = "the only argument is a literal pattern checked by the tests"
)]
fn literal(pattern: &str) -> Regex {
    Regex::new(pattern).expect("redaction pattern is a valid regex")
}

enum Step {
    Plain(Regex, &'static str),
    Filtered(Regex, fn(&str, &Captures<'_>) -> Option<String>),
    Ipv6(Regex),
}

impl Step {
    fn apply(&self, text: &str) -> String {
        match self {
            Self::Plain(re, replacement) => re.replace_all(text, *replacement).into_owned(),
            Self::Filtered(re, decide) => re
                .replace_all(text, |caps: &Captures<'_>| {
                    decide(text, caps).unwrap_or_else(|| caps[0].to_string())
                })
                .into_owned(),
            Self::Ipv6(re) => re
                .replace_all(text, |caps: &Captures<'_>| redact_ipv6_token(text, caps))
                .into_owned(),
        }
    }
}

/// A word that proves the text before a dotted number is a version, not an
/// address ("BIOS 1.2.3.4", "version: 2.0.1.7").
fn follows_version_word(text: &str, start: usize) -> bool {
    let before = text[..start].trim_end_matches([' ', ':', '=', '\t']);
    let word = before
        .rsplit(|c: char| !c.is_ascii_alphanumeric())
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        word.as_str(),
        "bios" | "version" | "ver" | "firmware" | "fw" | "rev" | "revision" | "release" | "ucode"
    )
}

fn redact_ipv4(text: &str, caps: &Captures<'_>) -> Option<String> {
    let whole = caps.get(0)?;
    if follows_version_word(text, whole.start()) {
        return None;
    }
    Some("[REDACTED-IPV4]".to_string())
}

fn redact_compact_mac(text: &str, caps: &Captures<'_>) -> Option<String> {
    let whole = caps.get(0)?;
    // The last group of a GUID is twelve hex digits too.
    let in_guid = text[..whole.start()].ends_with('-') || text[whole.end()..].starts_with('-');
    // Twelve decimal digits is a byte count or a timestamp far more often
    // than a MAC address.
    (!in_guid && whole.as_str().bytes().any(|b| b.is_ascii_alphabetic()))
        .then(|| "[REDACTED-MAC]".to_string())
}

fn redact_uuid(_text: &str, caps: &Captures<'_>) -> Option<String> {
    let guid = caps[0].to_ascii_lowercase();
    (!WELL_KNOWN_GUIDS.contains(&guid.as_str())).then(|| "[REDACTED-UUID]".to_string())
}

fn redact_serial_label(_text: &str, caps: &Captures<'_>) -> Option<String> {
    let value = &caps[3];
    if PLACEHOLDERS.contains(&value.to_lowercase().as_str()) {
        return None;
    }
    // "serial console" and "serial port" are prose; a serial number has a digit.
    value
        .bytes()
        .any(|b| b.is_ascii_digit())
        .then(|| format!("{}{}[REDACTED-SERIAL]", &caps[1], &caps[2]))
}

fn redact_long_identifier(_text: &str, caps: &Captures<'_>) -> Option<String> {
    // A run of digits is a size or a count, not a serial number.
    caps[0]
        .bytes()
        .any(|b| b.is_ascii_alphabetic())
        .then(|| "[REDACTED-SERIAL]".to_string())
}

fn redact_ipv6_token(text: &str, caps: &Captures<'_>) -> String {
    let whole = &caps[0];
    let Some(m) = caps.get(0) else {
        return whole.to_string();
    };
    let glued_to_word = text[..m.start()]
        .chars()
        .next_back()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
    if glued_to_word || whole.matches(':').count() < 2 {
        return whole.to_string();
    }
    let (address, zone) = match whole.split_once('%') {
        Some((a, z)) => (a, Some(z)),
        None => (whole, None),
    };
    // Trailing punctuation belongs to the sentence ("reachable at fe80::1.").
    let trimmed = address.trim_end_matches('.');
    let tail = &address[trimmed.len()..];
    match trimmed.parse::<Ipv6Addr>() {
        Ok(ip) if !ip.is_loopback() && !ip.is_unspecified() => {
            let zone_tail = zone.map_or_else(String::new, |z| format!("%{z}"));
            format!("[REDACTED-IPV6]{zone_tail}{tail}")
        }
        _ => whole.to_string(),
    }
}

fn steps() -> &'static [Step] {
    static CELL: OnceLock<Vec<Step>> = OnceLock::new();
    CELL.get_or_init(|| {
        vec![
            Step::Plain(
                literal(r"(?i)\b([a-z][a-z0-9+.\-]*://)[^/\s:@]+:[^/\s@]+@"),
                "${1}[REDACTED-CREDENTIALS]@",
            ),
            // Kernel command line and similar `name=value` secrets.
            Step::Plain(
                literal(
                    r#"(?i)\b((?:[a-z0-9_.\-]*?(?:pass(?:word|wd|phrase)?|pwd|secret|token|crypt[a-z0-9]*|credentials?|auth[a-z0-9]*)|(?:[a-z0-9_.\-]*[._\-])?key(?:file|path)?))=("[^"]*"|'[^']*'|\S+)"#,
                ),
                "${1}=[REDACTED-SECRET]",
            ),
            Step::Plain(
                literal(r#"(?i)\b((?:systemd\.)?hostname)=("[^"]*"|\S+)"#),
                "${1}=[REDACTED-HOSTNAME]",
            ),
            Step::Plain(
                literal(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}"),
                "[REDACTED-EMAIL]",
            ),
            Step::Plain(
                literal(r"\b[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}\b"),
                "[REDACTED-PRODUCT-KEY]",
            ),
            Step::Filtered(
                literal(
                    r"(?i)\b(serial(?:[ _\-]?(?:number|no\.?|num))?|service[ _\-]?tag|asset[ _\-]?tag|s/n)([ \t]*[:=#]?[ \t]*\x22?)([A-Za-z0-9][A-Za-z0-9._\-]{3,})",
                ),
                redact_serial_label,
            ),
            // by-id disk names end in the drive's serial number.
            Step::Plain(
                literal(
                    r"(?i)\b((?:nvme|ata|scsi|usb|mmc)-[A-Za-z0-9._+\-]*?_)[A-Za-z0-9]{6,}((?:-part\d+|_\d+)?)\b",
                ),
                "${1}[REDACTED-SERIAL]${2}",
            ),
            Step::Plain(
                literal(r"(?i)\b(wwn-0x|eui\.|naa\.)[0-9a-f]{8,}\b"),
                "${1}[REDACTED-SERIAL]",
            ),
            Step::Plain(
                literal(r"(?i)\bvirtio-[a-z0-9]{4,}\b"),
                "virtio-[REDACTED-SERIAL]",
            ),
            Step::Plain(
                literal(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b"),
                "[REDACTED-MAC]",
            ),
            Step::Plain(
                literal(r"\b[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\b"),
                "[REDACTED-MAC]",
            ),
            Step::Filtered(literal(r"\b[0-9a-fA-F]{12}\b"), redact_compact_mac),
            Step::Filtered(
                literal(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"),
                redact_uuid,
            ),
            Step::Plain(literal(r"\b[0-9a-fA-F]{32}\b"), "[REDACTED-ID]"),
            Step::Ipv6(literal(r"[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*(?:%[A-Za-z0-9_\-]+)?")),
            Step::Filtered(
                literal(r"\b(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?:\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)){3}\b"),
                redact_ipv4,
            ),
            Step::Filtered(literal(r"\b[A-Z0-9]{12,}\b"), redact_long_identifier),
        ]
    })
    .as_slice()
}

pub fn redact_string(s: &str) -> String {
    Redactor::new(true).redact(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The patterns are compiled on first use with an expect, so a typo in one
    // would abort at runtime. Compiling every step is the check that the
    // literals are valid.
    #[test]
    fn every_redaction_pattern_compiles() {
        assert!(!steps().is_empty());
    }

    #[test]
    fn each_kind_of_identifier_is_redacted() {
        let cases = [
            ("00:1A:2B:3C:4D:5E", "[REDACTED-MAC]"),
            ("b02628aabbcc", "[REDACTED-MAC]"),
            ("b026.28aa.bbcc", "[REDACTED-MAC]"),
            ("123e4567-e89b-12d3-a456-426614174000", "[REDACTED-UUID]"),
            ("192.168.1.20", "[REDACTED-IPV4]"),
            ("fe80:0:0:0:1:2:3:4", "[REDACTED-IPV6]"),
            ("fe80::b226:28ff:feaa:bbcc", "[REDACTED-IPV6]"),
            ("2001:db8::17", "[REDACTED-IPV6]"),
            ("fe80::1%eth0", "[REDACTED-IPV6]%eth0"),
            ("ABCDEFGHIJKL1234", "[REDACTED-SERIAL]"),
            ("serial 7XK9Q42", "serial [REDACTED-SERIAL]"),
            ("Service Tag: 7XK9Q42", "Service Tag: [REDACTED-SERIAL]"),
            (
                "nvme-Samsung_SSD_980_S64DNF0R123456",
                "nvme-Samsung_SSD_980_[REDACTED-SERIAL]",
            ),
            (
                "nvme-Samsung_SSD_980_S64DNF0R123456-part2",
                "nvme-Samsung_SSD_980_[REDACTED-SERIAL]-part2",
            ),
            ("wwn-0x5002538e4012abcd", "wwn-0x[REDACTED-SERIAL]"),
            ("admin@example.com", "[REDACTED-EMAIL]"),
            ("0123456789abcdef0123456789abcdef", "[REDACTED-ID]"),
            ("VK7JG-NPHTM-C97JM-9MPGT-3V66T", "[REDACTED-PRODUCT-KEY]"),
            ("cryptpass=hunter2", "cryptpass=[REDACTED-SECRET]"),
            ("password=S3cret!", "password=[REDACTED-SECRET]"),
            (
                "rd.luks.key=/etc/keys/SECRETKEY",
                "rd.luks.key=[REDACTED-SECRET]",
            ),
            (
                "https://bob:pw@host/x",
                "https://[REDACTED-CREDENTIALS]@host/x",
            ),
            ("hostname=payroll01", "hostname=[REDACTED-HOSTNAME]"),
        ];
        for (input, want) in cases {
            assert_eq!(redact_string(input), want, "{input}");
        }
    }

    #[test]
    fn ordinary_text_is_left_alone() {
        for text in [
            "BIOS 1.2.3.4",
            "version: 2.0.1.7",
            "serial console enabled",
            "107374182400 bytes free",
            "vconsole.keymap=us quiet splash",
            "root=/dev/sda2 ro",
            "sha256:3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7081920",
            "::1 localhost",
            "12:34:56 booted",
            "Serial Number: Not Specified",
        ] {
            assert_eq!(redact_string(text), text);
        }
    }

    #[test]
    fn a_sentence_ending_after_an_address_keeps_its_period() {
        assert_eq!(
            redact_string("reachable at fe80::1234."),
            "reachable at [REDACTED-IPV6]."
        );
    }

    #[test]
    fn redaction_is_idempotent() {
        let text = "ip=10.1.2.3 mac b0:26:28:aa:bb:cc cryptpass=x serial 7XK9Q42 fe80::1234";
        let once = redact_string(text);
        assert_eq!(redact_string(&once), once);
    }

    #[test]
    fn known_values_are_found_in_free_text() {
        let redactor = Redactor::new(true).with_known_values(
            &[
                "payroll-db01.corp.example.com".to_string(),
                "payroll-db01".to_string(),
            ],
            &["7XK9Q42".to_string(), "Default string".to_string()],
        );
        assert_eq!(
            redactor.redact("ip=::::PAYROLL-DB01:eno1 on payroll-db01.corp.example.com tag 7XK9Q42, Default string"),
            "ip=::::[REDACTED-HOSTNAME]:eno1 on [REDACTED-HOSTNAME] tag [REDACTED-SERIAL], Default string"
        );
    }

    #[test]
    fn every_compiled_in_quirk_id_survives_redaction() {
        for q in crate::quirks::quirks_db().all() {
            assert_eq!(redact_string(&q.id), q.id);
        }
    }
}
