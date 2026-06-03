//! Markdown formatter — for GitHub issue bodies, PR comments, and human
//! review. PII redaction is ON by default for this format (per SDS-8 §18.3)
//! because Markdown is the format most likely to end up pasted into a
//! public bug tracker; callers wanting raw values must pass --no-redact.

use std::fmt::Write;

use super::Formatter;
use crate::redact::Redactor;
use crate::report::{CapcheckReport, CheckResult, DomainResult, Status};

pub struct MarkdownFormatter {
    pub redact: bool,
}

impl Default for MarkdownFormatter {
    fn default() -> Self {
        Self { redact: true }
    }
}

impl Formatter for MarkdownFormatter {
    fn format(&self, report: &CapcheckReport) -> Result<String, String> {
        let r = Redactor::new(self.redact);
        let mut out = String::new();
        let _ = writeln!(
            out,
            "# lamboot-capcheck {} — Capability Report",
            report.capcheck_version
        );
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "**Generated:** {}  ",
            report.generated_at.format("%Y-%m-%dT%H:%M:%SZ")
        );
        let _ = writeln!(
            out,
            "**System:** {} {} (BIOS {} {})  ",
            r.redact(report.system.manufacturer.as_deref().unwrap_or("?")),
            r.redact(report.system.product.as_deref().unwrap_or("?")),
            r.redact(report.system.bios_vendor.as_deref().unwrap_or("?")),
            r.redact(report.system.bios_version.as_deref().unwrap_or("?"))
        );
        let _ = writeln!(out, "**Boot mode:** {:?}  ", report.system.boot_mode);
        if let Some(h) = &report.system.hypervisor {
            let _ = writeln!(out, "**Hypervisor:** {}  ", h);
        }
        if self.redact {
            let _ = writeln!(out, "**Redaction:** ON (serials, MACs, UUIDs scrubbed)");
        }

        let _ = writeln!(out);
        let _ = writeln!(out, "## Summary");
        let _ = writeln!(out);
        let s = &report.summary;
        let _ = writeln!(out, "| Status | Count |");
        let _ = writeln!(out, "| ------ | ----- |");
        let _ = writeln!(out, "| PASS  | {} |", s.checks_pass);
        let _ = writeln!(out, "| WARN  | {} |", s.checks_warn);
        let _ = writeln!(out, "| FAIL  | {} |", s.checks_fail);
        let _ = writeln!(out, "| INFO  | {} |", s.checks_info);
        let _ = writeln!(out, "| SKIP  | {} |", s.checks_skip);
        let _ = writeln!(out, "| ERROR | {} |", s.checks_error);
        let _ = writeln!(out, "| Quirks matched | {} |", s.quirks_matched);
        let _ = writeln!(
            out,
            "| Verification probes run | {} |",
            s.verification_probes_run
        );
        let _ = writeln!(out, "| Exit code | {} |", s.exit_code);

        // Quirks
        if !report.quirks_matched.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "## Quirks Matched");
            let _ = writeln!(out);
            for q in &report.quirks_matched {
                let _ = writeln!(out, "### `{}`  [{}]", q.id, q.severity);
                let _ = writeln!(out);
                let _ = writeln!(out, "{}", r.redact(&q.one_line));
                let _ = writeln!(out);
                let _ = writeln!(
                    out,
                    "**Action:** {}",
                    if q.remediation_short.is_empty() {
                        "(see docs)".to_string()
                    } else {
                        r.redact(&q.remediation_short)
                    }
                );
                if !q.doc_url.is_empty() {
                    let _ = writeln!(out, "[Reference]({})", q.doc_url);
                }
                let _ = writeln!(out);
            }
        }

        let _ = writeln!(out);
        let _ = writeln!(out, "## Domains");
        for d in &report.domains {
            render_domain(&mut out, d, &r);
        }

        Ok(out)
    }
}

fn render_domain(out: &mut String, d: &DomainResult, r: &Redactor) {
    let _ = writeln!(out);
    let _ = writeln!(out, "### {} — {}", d.name, status_badge(d.status));
    let _ = writeln!(out);
    let _ = writeln!(out, "| Check | Status | Detail |");
    let _ = writeln!(out, "| ----- | ------ | ------ |");
    for c in &d.checks {
        render_check_row(out, c, r);
    }
}

fn render_check_row(out: &mut String, c: &CheckResult, r: &Redactor) {
    let detail = r.redact(&c.human).replace('|', r"\|").replace('\n', " ");
    let _ = writeln!(
        out,
        "| `{}` | {} | {} |",
        c.name,
        status_badge(c.status),
        detail
    );
    if let Some(rem) = &c.remediation {
        let rem = r.redact(rem).replace('|', r"\|").replace('\n', " ");
        let _ = writeln!(out, "| | | → {} |", rem);
    }
}

fn status_badge(s: Status) -> &'static str {
    match s {
        Status::Pass => "✅ PASS",
        Status::Warn => "⚠️ WARN",
        Status::Fail => "❌ FAIL",
        Status::Info => "ℹ️ INFO",
        Status::Skip => "⏭️ SKIP",
        Status::Error => "🛑 ERROR",
    }
}
