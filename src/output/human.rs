//! Human-readable tabular output with optional ANSI color.

use std::fmt::Write;

use super::Formatter;
use crate::report::{CapcheckReport, CheckResult, DomainResult, Status};

pub struct HumanFormatter {
    ansi: bool,
}

impl HumanFormatter {
    pub fn new(ansi: bool) -> Self {
        Self { ansi }
    }

    fn color(&self, s: &str, code: &str) -> String {
        if self.ansi {
            format!("\x1b[{}m{}\x1b[0m", code, s)
        } else {
            s.to_string()
        }
    }

    fn status_glyph(&self, s: Status) -> String {
        match s {
            Status::Pass => self.color("✓ PASS", "32"), // green
            Status::Warn => self.color("⚠ WARN", "33"), // yellow
            Status::Fail => self.color("✗ FAIL", "31"), // red
            Status::Info => self.color("i INFO", "36"), // cyan
            Status::Skip => self.color("- SKIP", "90"), // gray
            Status::Error => self.color("E ERR ", "31"),
        }
    }
}

impl Formatter for HumanFormatter {
    fn format(&self, report: &CapcheckReport) -> Result<String, String> {
        let mut out = String::new();

        // Header
        let _ = writeln!(out, "{}", "═".repeat(72));
        let _ = writeln!(
            out,
            " lamboot-capcheck {} - Capability Report",
            report.capcheck_version
        );
        if let (Some(mfg), Some(prod)) = (
            report.system.manufacturer.as_deref(),
            report.system.product.as_deref(),
        ) {
            let _ = writeln!(out, " System: {} {}", mfg, prod);
        }
        if let Some(bv) = &report.system.bios_version {
            let _ = writeln!(
                out,
                " BIOS:   {} {} ({})",
                report.system.bios_vendor.as_deref().unwrap_or(""),
                bv,
                report.system.bios_date.as_deref().unwrap_or("")
            );
        }
        let _ = writeln!(
            out,
            " Boot:   {:?}, Hypervisor: {}",
            report.system.boot_mode,
            report
                .system
                .hypervisor
                .as_deref()
                .unwrap_or("none/bare-metal")
        );
        let _ = writeln!(
            out,
            " Time:   {}",
            report.generated_at.format("%Y-%m-%dT%H:%M:%SZ")
        );
        let _ = writeln!(out, "{}", "═".repeat(72));

        // Domains
        for d in &report.domains {
            render_domain(&mut out, d, self);
        }

        // Quirks
        if !report.quirks_matched.is_empty() {
            let _ = writeln!(
                out,
                "\n{} {} quirk(s) matched:",
                self.color("⚠", "33"),
                report.quirks_matched.len()
            );
            for q in &report.quirks_matched {
                let _ = writeln!(out, "  [{}]  {}", q.severity, q.id);
                let _ = writeln!(out, "        {}", q.one_line);
                let _ = writeln!(
                    out,
                    "        Action: {}",
                    if q.remediation_short.is_empty() {
                        "(see docs)"
                    } else {
                        q.remediation_short.as_str()
                    }
                );
            }
        }

        // Summary
        let s = &report.summary;
        let _ = writeln!(out, "\n{}", "─".repeat(72));
        let _ = writeln!(
            out,
            " PASS: {}  WARN: {}  FAIL: {}  INFO: {}  SKIP: {}  ERROR: {}",
            s.checks_pass,
            s.checks_warn,
            s.checks_fail,
            s.checks_info,
            s.checks_skip,
            s.checks_error
        );
        let _ = writeln!(
            out,
            " Verification probes run: {}  Quirks matched: {}  Exit: {}",
            s.verification_probes_run, s.quirks_matched, s.exit_code
        );

        Ok(out)
    }
}

fn render_domain(out: &mut String, d: &DomainResult, fmt: &HumanFormatter) {
    let _ = writeln!(
        out,
        "\nDOMAIN: {:<24} {}",
        d.name.to_string(),
        fmt.status_glyph(d.status)
    );
    for c in &d.checks {
        render_check(out, c, fmt);
    }
}

fn render_check(out: &mut String, c: &CheckResult, fmt: &HumanFormatter) {
    let _ = writeln!(
        out,
        "  {}  {:<40} - {}",
        fmt.status_glyph(c.status),
        c.name,
        c.human
    );
    if let Some(r) = &c.remediation {
        let _ = writeln!(out, "        → {}", r);
    }
}
