//! Layer 2 LamBoot integration. Feature-gated by `lamboot-integration`.
//!
//! This layer adds LamBoot-specific value to a generic capcheck report:
//!   - `assess`: derive a Ready/Caveats/Blockers verdict from quirks + status
//!   - `quirks_mirror`: diff capcheck's quirks DB against lamboot-core's
//!     `firmware_quirks` table - surface drift between the two registries
//!   - `install_hints`: recommend lamboot-install flags based on report

pub mod install_hints;
pub mod quirks_mirror;

use crate::ctx::Context;
use crate::report::CapcheckReport;

/// LamBoot-specific readiness verdict produced from a finished CapcheckReport.
#[derive(Debug, Clone, serde::Serialize)]
pub struct LambootReadiness {
    pub verdict: Verdict,
    pub blockers: Vec<String>,
    pub caveats: Vec<String>,
    pub recommendations: Vec<String>,
    pub install_flags: Vec<String>,
    pub quirks_mirror_diff: quirks_mirror::Diff,
}

#[derive(Debug, Clone, Copy, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Ready,
    Caveats,
    Blockers,
}

pub fn assess(ctx: &Context, report: &CapcheckReport) -> LambootReadiness {
    let mut blockers = Vec::new();
    let mut caveats = Vec::new();
    let mut recommendations = Vec::new();

    for q in &report.quirks_matched {
        match q.severity.as_str() {
            "critical" => blockers.push(format!("{}: {}", q.id, q.one_line)),
            "high" | "major" => caveats.push(format!("{}: {}", q.id, q.one_line)),
            _ => {}
        }
        if !q.remediation_short.is_empty() {
            recommendations.push(q.remediation_short.clone());
        }
    }

    // Add report-status-driven blockers/caveats
    for d in &report.domains {
        for c in &d.checks {
            match c.status {
                crate::report::Status::Fail => {
                    blockers.push(format!("[{}/{}] {}", d.name, c.name, c.human));
                }
                crate::report::Status::Warn => {
                    caveats.push(format!("[{}/{}] {}", d.name, c.name, c.human));
                }
                _ => {}
            }
        }
    }

    let install_flags = install_hints::derive(report);
    let quirks_mirror_diff = quirks_mirror::diff_against_core(ctx);

    let verdict = if !blockers.is_empty() {
        Verdict::Blockers
    } else if !caveats.is_empty() {
        Verdict::Caveats
    } else {
        Verdict::Ready
    };

    LambootReadiness {
        verdict,
        blockers,
        caveats,
        recommendations,
        install_flags,
        quirks_mirror_diff,
    }
}
