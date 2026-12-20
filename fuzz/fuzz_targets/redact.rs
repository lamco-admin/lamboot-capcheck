#![no_main]
//! Redaction runs over every line of text and every JSON value in a shared
//! report, so it sees whatever the machine contained.

use lamboot_capcheck::redact::{Redactor, redact_string};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let redactor = Redactor::new(true);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = redact_string(text);
        let _ = redactor.redact(text);
    }
    let lossy = String::from_utf8_lossy(data);
    let _ = redactor.redact(&lossy);
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
        let _ = redactor.redact_json(value);
    }
});
