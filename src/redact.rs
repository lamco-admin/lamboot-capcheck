//! PII redaction utilities
//!
//! The redactor scrubs four kinds of identifiers:
//! - MAC addresses (xx:xx:xx:xx:xx:xx and xx-xx-xx-xx-xx-xx)
//! - UUIDs (8-4-4-4-12 hex)
//! - Serial numbers and host UUIDs (16+ alphanumeric runs that look serial-ish)
//! - IPv4 / IPv6 (best-effort)
//!
//! Redaction replaces matched substrings with the literal `[REDACTED-MAC]`,
//! `[REDACTED-UUID]`, etc., preserving the surrounding human-readable text.

use regex::Regex;
use std::sync::OnceLock;

use crate::report::CapcheckReport;

pub struct Redactor {
    enabled: bool,
}

impl Redactor {
    pub fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    pub fn redact(&self, s: &str) -> String {
        if !self.enabled {
            return s.to_string();
        }
        let mut out = s.to_string();
        for (re, replacement) in patterns() {
            out = re.replace_all(&out, *replacement).to_string();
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
    let redactor = Redactor::new(true);
    let scrubbed = serde_json::to_value(report)
        .ok()
        .map(|value| scrub_value(&redactor, value, ""))
        .and_then(|value| serde_json::from_value::<CapcheckReport>(value).ok());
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
                    let child = if path.is_empty() {
                        key.clone()
                    } else {
                        format!("{path}.{key}")
                    };
                    (key, scrub_value(redactor, item, &child))
                })
                .collect(),
        ),
        other => other,
    }
}

/// The patterns below are string literals, so a failure to compile is a typo and
/// shows up the first time the tests run `patterns()`, never on user input.
#[expect(
    clippy::expect_used,
    reason = "the only argument is a literal pattern checked by the tests"
)]
fn literal(pattern: &str) -> Regex {
    Regex::new(pattern).expect("redaction pattern is a valid regex")
}

fn patterns() -> &'static [(Regex, &'static str)] {
    static CELL: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    CELL.get_or_init(|| {
        vec![
            (
                literal(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b"),
                "[REDACTED-MAC]",
            ),
            (
                literal(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"),
                "[REDACTED-UUID]",
            ),
            (
                literal(r"\b(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?:\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)){3}\b"),
                "[REDACTED-IPV4]",
            ),
            (
                literal(r"\b(?:[0-9a-fA-F]{1,4}:){5,7}[0-9a-fA-F]{1,4}\b"),
                "[REDACTED-IPV6]",
            ),
            // Serial-numberish runs: 12+ uppercase-alphanumeric chars not separated by space
            (
                literal(r"\b[A-Z0-9]{12,}\b"),
                "[REDACTED-SERIAL]",
            ),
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
    // would abort at runtime. This is the check that the literals are valid.
    #[test]
    fn every_redaction_pattern_compiles_and_matches_its_kind() {
        let samples = [
            "00:1A:2B:3C:4D:5E",
            "123e4567-e89b-12d3-a456-426614174000",
            "192.168.1.20",
            "fe80:0:0:0:1:2:3:4",
            "ABCDEF123456",
        ];
        let patterns = patterns();
        assert_eq!(patterns.len(), samples.len());
        for ((regex, _), sample) in patterns.iter().zip(samples) {
            assert!(regex.is_match(sample), "{sample} should match {regex}");
        }
    }
}
