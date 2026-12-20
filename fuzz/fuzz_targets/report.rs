#![no_main]
//! A saved baseline is a JSON report that anyone can hand over, and `diff` and
//! every output format run on whatever it parses to. The input is two reports
//! split at the first NUL byte; with no NUL, the one report is diffed with itself.

use lamboot_capcheck::{
    baseline,
    cli::OutputFormat,
    output::{self, FormatterOptions},
    report::CapcheckReport,
};
use libfuzzer_sys::fuzz_target;

const FORMATS: [OutputFormat; 6] = [
    OutputFormat::Human,
    OutputFormat::Json,
    OutputFormat::JunitXml,
    OutputFormat::Markdown,
    OutputFormat::Csv,
    OutputFormat::Sarif,
];

fuzz_target!(|data: &[u8]| {
    let (first, second) = match data.iter().position(|&b| b == 0) {
        Some(at) => (&data[..at], Some(&data[at + 1..])),
        None => (data, None),
    };
    let Ok(a) = serde_json::from_slice::<CapcheckReport>(first) else {
        return;
    };
    let b = second
        .and_then(|bytes| serde_json::from_slice::<CapcheckReport>(bytes).ok())
        .unwrap_or_else(|| a.clone());

    let _ = baseline::diff(&a, &b);
    let _ = baseline::diff(&b, &a);

    for format in FORMATS {
        for redact in [false, true] {
            for ansi in [false, true] {
                let formatter = output::pick_with(format, FormatterOptions { ansi, redact });
                let _ = formatter.format(&a);
            }
        }
    }
});
