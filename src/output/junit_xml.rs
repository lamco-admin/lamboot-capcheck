//! JUnit XML formatter — per the de-facto schema accepted by GitLab CI,
//! Jenkins, GitHub Actions, and others. One <testsuite> per domain; one
//! <testcase> per check; status renders as <skipped/>, <failure/>, or
//! <error/> children.

use std::fmt::Write;

use super::Formatter;
use crate::report::{CapcheckReport, DomainResult, Status};

pub struct JunitXmlFormatter;

impl Formatter for JunitXmlFormatter {
    fn format(&self, report: &CapcheckReport) -> Result<String, String> {
        let mut out = String::new();
        let _ = writeln!(out, r#"<?xml version="1.0" encoding="UTF-8"?>"#);
        let total_tests: u32 = report.summary.checks_total;
        let total_failures: u32 = report.summary.checks_fail;
        let total_errors: u32 = report.summary.checks_error;
        let total_skipped: u32 = report.summary.checks_skip;
        let _ = writeln!(
            out,
            r#"<testsuites name="lamboot-capcheck" tests="{}" failures="{}" errors="{}" skipped="{}">"#,
            total_tests, total_failures, total_errors, total_skipped
        );
        for d in &report.domains {
            render_suite(&mut out, d);
        }
        // Quirks suite (one testcase per matched quirk)
        if !report.quirks_matched.is_empty() {
            let _ = writeln!(
                out,
                r#"  <testsuite name="quirks" tests="{}" failures="0" errors="0">"#,
                report.quirks_matched.len()
            );
            for q in &report.quirks_matched {
                let _ = writeln!(
                    out,
                    r#"    <testcase classname="quirks" name="{}">"#,
                    xml_escape(&q.id)
                );
                let _ = writeln!(
                    out,
                    r"      <system-out>{}</system-out>",
                    xml_escape(&format!("{} — {}", q.severity, q.one_line))
                );
                let _ = writeln!(out, "    </testcase>");
            }
            let _ = writeln!(out, "  </testsuite>");
        }
        let _ = writeln!(out, "</testsuites>");
        Ok(out)
    }
}

fn render_suite(out: &mut String, d: &DomainResult) {
    let mut tests = 0u32;
    let mut failures = 0u32;
    let mut errors = 0u32;
    let mut skipped = 0u32;
    for c in &d.checks {
        tests += 1;
        match c.status {
            Status::Fail => failures += 1,
            Status::Error => errors += 1,
            Status::Skip => skipped += 1,
            _ => {}
        }
    }
    let _ = writeln!(
        out,
        r#"  <testsuite name="{}" tests="{}" failures="{}" errors="{}" skipped="{}">"#,
        xml_escape(&d.name.to_string()),
        tests,
        failures,
        errors,
        skipped
    );
    for c in &d.checks {
        let _ = writeln!(
            out,
            r#"    <testcase classname="{}" name="{}">"#,
            xml_escape(&d.name.to_string()),
            xml_escape(&c.name)
        );
        match c.status {
            Status::Fail => {
                let _ = writeln!(
                    out,
                    r#"      <failure message="{}" type="capcheck.fail">{}</failure>"#,
                    xml_escape(&c.human),
                    xml_escape(&human_with_remediation(c))
                );
            }
            Status::Error => {
                let _ = writeln!(
                    out,
                    r#"      <error message="{}" type="capcheck.error">{}</error>"#,
                    xml_escape(&c.human),
                    xml_escape(&human_with_remediation(c))
                );
            }
            Status::Skip => {
                let _ = writeln!(
                    out,
                    r#"      <skipped message="{}"/>"#,
                    xml_escape(&c.human)
                );
            }
            Status::Warn => {
                // No standard "warning" element; emit as system-out.
                let _ = writeln!(
                    out,
                    r"      <system-out>WARN: {}</system-out>",
                    xml_escape(&human_with_remediation(c))
                );
            }
            _ => {
                let _ = writeln!(
                    out,
                    r"      <system-out>{}</system-out>",
                    xml_escape(&c.human)
                );
            }
        }
        let _ = writeln!(out, "    </testcase>");
    }
    let _ = writeln!(out, "  </testsuite>");
}

fn human_with_remediation(c: &crate::report::CheckResult) -> String {
    match &c.remediation {
        Some(r) => format!("{}\nRemediation: {}", c.human, r),
        None => c.human.clone(),
    }
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if (c as u32) < 0x20 && c != '\n' && c != '\t' && c != '\r' => {
                // strip control chars XML disallows
            }
            c => out.push(c),
        }
    }
    out
}
