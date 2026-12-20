//! Baseline save / diff
//!
//! A baseline is a serialized `CapcheckReport` plus a manifest with the
//! schema version and timestamp. Diff produces a structured `DiffReport`
//! enumerating regressions (Pass → Warn/Fail), improvements (Fail → Pass),
//! and informational changes (claim text differs but status is unchanged).

use std::collections::HashMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::Result;
use crate::report::{CapcheckReport, CheckResult, DomainResult, Status};

/// Save a report as a baseline JSON file.
pub fn save(report: &CapcheckReport, path: impl AsRef<Path>) -> Result<()> {
    let text = serde_json::to_string_pretty(report).map_err(|e| {
        crate::error::CapcheckError::Internal {
            detail: e.to_string(),
        }
    })?;
    std::fs::write(path.as_ref(), text).map_err(|source| crate::error::CapcheckError::Io {
        path: path.as_ref().to_path_buf(),
        source,
    })?;
    Ok(())
}

/// Load a saved baseline.
pub fn load(path: impl AsRef<Path>) -> Result<CapcheckReport> {
    let text = std::fs::read_to_string(path.as_ref()).map_err(|source| {
        crate::error::CapcheckError::Io {
            path: path.as_ref().to_path_buf(),
            source,
        }
    })?;
    serde_json::from_str::<CapcheckReport>(&text).map_err(|e| {
        crate::error::CapcheckError::Internal {
            detail: format!("failed to parse baseline JSON: {}", e),
        }
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffReport {
    pub schema_check: SchemaCheck,
    pub regressions: Vec<CheckDelta>,
    pub improvements: Vec<CheckDelta>,
    pub claim_changes: Vec<CheckDelta>,
    pub new_checks: Vec<String>,
    pub removed_checks: Vec<String>,
    pub quirk_delta: QuirkDelta,
    pub overall: DiffVerdict,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchemaCheck {
    pub a_schema: u32,
    pub b_schema: u32,
    pub compatible: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckDelta {
    pub check: String,
    pub a_status: Status,
    pub b_status: Status,
    pub a_human: String,
    pub b_human: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuirkDelta {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub still_matched: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DiffVerdict {
    Unchanged,
    Improved,
    Regressed,
    Mixed,
}

/// Diff two reports. `a` is the older/baseline, `b` is the newer.
pub fn diff(a: &CapcheckReport, b: &CapcheckReport) -> DiffReport {
    let map_a = build_check_map(&a.domains);
    let map_b = build_check_map(&b.domains);

    let mut regressions = Vec::new();
    let mut improvements = Vec::new();
    let mut claim_changes = Vec::new();
    let mut new_checks = Vec::new();
    let mut removed_checks = Vec::new();

    let all_keys: std::collections::HashSet<&String> = map_a.keys().chain(map_b.keys()).collect();

    for k in all_keys {
        match (map_a.get(k), map_b.get(k)) {
            (Some(a_c), Some(b_c)) => {
                if a_c.status != b_c.status {
                    let delta = CheckDelta {
                        check: k.clone(),
                        a_status: a_c.status,
                        b_status: b_c.status,
                        a_human: a_c.human.clone(),
                        b_human: b_c.human.clone(),
                    };
                    if is_worse(a_c.status, b_c.status) {
                        regressions.push(delta);
                    } else {
                        improvements.push(delta);
                    }
                } else if a_c.human != b_c.human || a_c.claim != b_c.claim {
                    claim_changes.push(CheckDelta {
                        check: k.clone(),
                        a_status: a_c.status,
                        b_status: b_c.status,
                        a_human: a_c.human.clone(),
                        b_human: b_c.human.clone(),
                    });
                }
            }
            (None, Some(_)) => new_checks.push(k.clone()),
            (Some(_), None) => removed_checks.push(k.clone()),
            // The key came from one of the two maps, so this can't happen.
            (None, None) => {}
        }
    }

    regressions.sort_by(|x, y| x.check.cmp(&y.check));
    improvements.sort_by(|x, y| x.check.cmp(&y.check));
    claim_changes.sort_by(|x, y| x.check.cmp(&y.check));
    new_checks.sort();
    removed_checks.sort();

    let quirk_delta = build_quirk_delta(a, b);

    let overall = match (regressions.is_empty(), improvements.is_empty()) {
        (true, true) => DiffVerdict::Unchanged,
        (true, false) => DiffVerdict::Improved,
        (false, true) => DiffVerdict::Regressed,
        (false, false) => DiffVerdict::Mixed,
    };

    DiffReport {
        schema_check: SchemaCheck {
            a_schema: a.schema_version,
            b_schema: b.schema_version,
            compatible: a.schema_version == b.schema_version,
        },
        regressions,
        improvements,
        claim_changes,
        new_checks,
        removed_checks,
        quirk_delta,
        overall,
    }
}

fn build_check_map(domains: &[DomainResult]) -> HashMap<String, &CheckResult> {
    let mut m = HashMap::new();
    for d in domains {
        for c in &d.checks {
            m.insert(format!("{}/{}", d.name, c.name), c);
        }
    }
    m
}

fn build_quirk_delta(a: &CapcheckReport, b: &CapcheckReport) -> QuirkDelta {
    let set_a: std::collections::BTreeSet<_> =
        a.quirks_matched.iter().map(|q| q.id.clone()).collect();
    let set_b: std::collections::BTreeSet<_> =
        b.quirks_matched.iter().map(|q| q.id.clone()).collect();
    QuirkDelta {
        added: set_b.difference(&set_a).cloned().collect(),
        removed: set_a.difference(&set_b).cloned().collect(),
        still_matched: set_a.intersection(&set_b).cloned().collect(),
    }
}

fn is_worse(a: Status, b: Status) -> bool {
    rank(b) > rank(a)
}

fn rank(s: Status) -> u8 {
    match s {
        Status::Skip => 0,
        Status::Info => 1,
        Status::Pass => 2,
        Status::Warn => 3,
        Status::Fail => 4,
        Status::Error => 5,
    }
}
