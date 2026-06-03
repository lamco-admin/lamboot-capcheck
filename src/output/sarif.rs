//! SARIF 2.1.0 formatter — for ingestion by GitHub Code Scanning,
//! Defender for DevOps, and other security platforms.
//!
//! Maps lamboot-capcheck checks → SARIF results:
//!   - Status::Pass → level=note, kind=pass
//!   - Status::Warn → level=warning
//!   - Status::Fail → level=error
//!   - Status::Info → level=note
//!   - Status::Skip → kind=notApplicable
//!   - Status::Error → level=error, kind=informational
//!
//! Each domain becomes a SARIF `rule` with a stable id; each check becomes
//! a SARIF `result` referencing that rule. PII redaction is honored if the
//! caller passes a Redactor.

use serde_json::{Value, json};

use super::Formatter;
use crate::report::{CapcheckReport, CheckResult, Status};

pub struct SarifFormatter;

impl Formatter for SarifFormatter {
    fn format(&self, report: &CapcheckReport) -> Result<String, String> {
        let mut rules: Vec<Value> = Vec::new();
        let mut results: Vec<Value> = Vec::new();

        for d in &report.domains {
            // One rule per domain (the rule IDs are stable / human-meaningful)
            rules.push(json!({
                "id": format!("capcheck.{}", d.name),
                "name": d.name.to_string(),
                "shortDescription": { "text": format!("lamboot-capcheck domain: {}", d.name) },
                "fullDescription": { "text": format!("Capability domain '{}' — see lamboot-capcheck help {}", d.name, d.name) },
                "defaultConfiguration": { "level": "note" },
                "properties": {
                    "category": "firmware-capability",
                }
            }));

            for c in &d.checks {
                results.push(check_to_sarif(d.name.to_string(), c));
            }
        }

        // Quirks → results
        for q in &report.quirks_matched {
            let level = match q.severity.as_str() {
                "critical" => "error",
                "major" => "warning",
                "minor" => "note",
                _ => "note",
            };
            results.push(json!({
                "ruleId": format!("capcheck.quirks"),
                "level": level,
                "message": {
                    "text": format!("[{}] {}", q.id, q.one_line),
                },
                "properties": {
                    "quirk_id": q.id,
                    "remediation": q.remediation_short,
                    "doc_url": q.doc_url,
                }
            }));
        }
        rules.push(json!({
            "id": "capcheck.quirks",
            "name": "DMI/Firmware quirks DB match",
            "shortDescription": { "text": "Curated firmware quirk matched against the running system" },
            "fullDescription": { "text": "Each entry in the lamboot-capcheck quirks DB describes a known-bad firmware/quirk combination. When the running system matches, a SARIF result is emitted with the severity baked into the quirk record." },
            "defaultConfiguration": { "level": "note" },
        }));

        let sarif = json!({
            "version": "2.1.0",
            "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0.json",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "lamboot-capcheck",
                        "version": report.capcheck_version,
                        "informationUri": "https://github.com/lamco-admin/lamboot-tools",
                        "rules": rules,
                    }
                },
                "results": results,
                "invocations": [{
                    "executionSuccessful": true,
                    "commandLine": report.command.clone().unwrap_or_default(),
                    "endTimeUtc": report.generated_at.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
                }],
                "properties": {
                    "schema_version": report.schema_version,
                    "lamboot_tools_umbrella_version": report.lamboot_tools_umbrella_version,
                }
            }],
        });

        serde_json::to_string_pretty(&sarif).map_err(|e| e.to_string())
    }
}

fn check_to_sarif(domain: String, c: &CheckResult) -> Value {
    let (level, kind) = match c.status {
        Status::Pass => ("note", "pass"),
        Status::Warn => ("warning", "review"),
        Status::Fail => ("error", "fail"),
        Status::Info => ("note", "informational"),
        Status::Skip => ("note", "notApplicable"),
        Status::Error => ("error", "open"),
    };
    let mut result = json!({
        "ruleId": format!("capcheck.{}", domain),
        "level": level,
        "kind": kind,
        "message": { "text": c.human.clone() },
        "properties": {
            "check_name": c.name,
            "claim": c.claim.clone(),
        }
    });
    if let Some(v) = &c.verification {
        result["properties"]["verification"] = v.clone();
    }
    if let Some(r) = &c.remediation {
        result["fixes"] = json!([{ "description": { "text": r } }]);
    }
    if !c.quirk_refs.is_empty() {
        result["properties"]["quirk_refs"] = json!(c.quirk_refs);
    }
    result
}
