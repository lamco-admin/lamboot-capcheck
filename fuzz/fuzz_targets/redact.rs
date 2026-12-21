#![no_main]
//! Redaction runs over every line of text and every JSON value in a shared
//! report, so it sees whatever the machine contained. Beyond not panicking,
//! an identifier placed after arbitrary text must never survive: a pattern
//! that an earlier match, a quote or a half-written token can hide would leak.

use lamboot_capcheck::CapcheckReport;
use lamboot_capcheck::redact::{Redactor, redact_report, redact_string};
use libfuzzer_sys::fuzz_target;

const PLANTED: [&str; 2] = ["00:1a:2b:3c:4d:5e", "fe80::b226:28ff:feaa:bbcc"];

/// The input may already contain a planted string glued into a longer word,
/// where it is not an identifier, so compare against redacting the input alone.
fn assert_planted_gone(prefix: &str) {
    let alone = redact_string(prefix);
    let text = format!("{prefix}\n{}\n{}", PLANTED[0], PLANTED[1]);
    let redacted = redact_string(&text);
    for planted in PLANTED {
        assert!(
            redacted.matches(planted).count() <= alone.matches(planted).count(),
            "{planted} survived after {prefix:?}"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let redactor = Redactor::new(true);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = redact_string(text);
        let _ = redactor.redact(text);
        assert_planted_gone(text);
    }
    let lossy = String::from_utf8_lossy(data);
    let _ = redactor.redact(&lossy);
    assert_planted_gone(&lossy);
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
        let _ = redactor.redact_json(value);
    }
    if let Ok(report) = serde_json::from_slice::<CapcheckReport>(data) {
        let redacted = redact_report(&report);
        let _ = serde_json::to_string(&redacted);
    }
});
