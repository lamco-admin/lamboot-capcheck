//! CSV formatter - one row per check, flat columns suitable for
//! spreadsheet pivots. Header line is emitted unconditionally.

use std::fmt::Write;

use super::Formatter;
use crate::report::{CapcheckReport, Status};

pub struct CsvFormatter;

impl Formatter for CsvFormatter {
    fn format(&self, report: &CapcheckReport) -> Result<String, String> {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "domain,check,status,severity,human,remediation,quirk_refs"
        );
        for d in &report.domains {
            for c in &d.checks {
                let _ = writeln!(
                    out,
                    "{},{},{},{:?},{},{},{}",
                    csv_field(&d.name.to_string()),
                    csv_field(&c.name),
                    status_word(c.status),
                    c.severity,
                    csv_field(&c.human),
                    csv_field(c.remediation.as_deref().unwrap_or("")),
                    csv_field(&c.quirk_refs.join(";")),
                );
            }
        }
        // Quirks: one row per matched quirk
        for q in &report.quirks_matched {
            let _ = writeln!(
                out,
                "{},{},MATCH,{},{},{},",
                csv_field("quirks"),
                csv_field(&q.id),
                csv_field(&q.severity),
                csv_field(&q.one_line),
                csv_field(&q.remediation_short),
            );
        }
        Ok(out)
    }
}

fn csv_field(s: &str) -> String {
    let needs_quote = s.contains(',') || s.contains('"') || s.contains('\n');
    let escaped = s.replace('"', "\"\"");
    if needs_quote {
        format!("\"{}\"", escaped)
    } else {
        escaped
    }
}

fn status_word(s: Status) -> &'static str {
    match s {
        Status::Pass => "PASS",
        Status::Warn => "WARN",
        Status::Fail => "FAIL",
        Status::Info => "INFO",
        Status::Skip => "SKIP",
        Status::Error => "ERROR",
    }
}
