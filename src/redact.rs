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
