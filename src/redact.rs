//! PII redaction utilities per SDS-8 §18.3.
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

fn patterns() -> &'static [(Regex, &'static str)] {
    static CELL: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    CELL.get_or_init(|| {
        vec![
            (
                Regex::new(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b").unwrap(),
                "[REDACTED-MAC]",
            ),
            (
                Regex::new(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b").unwrap(),
                "[REDACTED-UUID]",
            ),
            (
                Regex::new(r"\b(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?:\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)){3}\b").unwrap(),
                "[REDACTED-IPV4]",
            ),
            (
                Regex::new(r"\b(?:[0-9a-fA-F]{1,4}:){5,7}[0-9a-fA-F]{1,4}\b").unwrap(),
                "[REDACTED-IPV6]",
            ),
            // Serial-numberish runs: 12+ uppercase-alphanumeric chars not separated by space
            (
                Regex::new(r"\b[A-Z0-9]{12,}\b").unwrap(),
                "[REDACTED-SERIAL]",
            ),
        ]
    })
    .as_slice()
}

pub fn redact_string(s: &str) -> String {
    Redactor::new(true).redact(s)
}
