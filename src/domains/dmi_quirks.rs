//! Domain 12: dmi-quirks - match DMI fingerprint against compiled-in quirks DB.

use serde_json::json;

use super::CapabilityDomain;
use crate::ctx::Context;
use crate::quirks::quirks_db;
use crate::report::{CheckResult, DomainName, DomainResult, Status};

pub struct DmiQuirksDomain;

impl CapabilityDomain for DmiQuirksDomain {
    fn discover(&self, ctx: &Context) -> DomainResult {
        let db = quirks_db();
        let matches = db.match_running_system(ctx);
        let mut checks = Vec::new();

        if matches.is_empty() {
            checks.push(
                CheckResult::pass(
                    "dmi-quirks.match",
                    format!("No quirks matched ({} quirks in DB)", db.len()),
                )
                .with_claim(json!({ "matched": 0, "db_size": db.len() })),
            );
        } else {
            let matched_ids: Vec<&str> = matches.iter().map(|m| m.id.as_str()).collect();
            checks.push(CheckResult {
                name: "dmi-quirks.match".to_string(),
                status: Status::Warn,
                severity: crate::report::Severity::Warning,
                claim: json!({
                    "matched": matches.len(),
                    "ids": matched_ids,
                }),
                verification: None,
                evidence: serde_json::Value::Null,
                remediation: Some(format!(
                    "See lamboot-capcheck quirks --list for full remediation details on: {}",
                    matched_ids.join(", ")
                )),
                quirk_refs: matched_ids.iter().map(|s| (*s).to_string()).collect(),
                actions: Vec::new(),
                human: format!(
                    "{} known quirk(s) matched this system: {}",
                    matches.len(),
                    matched_ids.join(", ")
                ),
            });
        }

        let status = Status::worst_of(checks.iter().map(|c| c.status));
        DomainResult {
            name: DomainName::DmiQuirks,
            status,
            checks,
        }
    }

    fn verify(&self, _ctx: &Context, _result: &mut DomainResult) {
        // Quirks DB matching IS verification. No additional probe.
    }
}
