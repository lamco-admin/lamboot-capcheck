//! JSON output — schema v1, serde-derived.

use super::Formatter;
use crate::report::CapcheckReport;

pub struct JsonFormatter {
    pub pretty: bool,
}

impl Default for JsonFormatter {
    fn default() -> Self {
        Self { pretty: true }
    }
}

impl Formatter for JsonFormatter {
    fn format(&self, report: &CapcheckReport) -> Result<String, String> {
        let res = if self.pretty {
            serde_json::to_string_pretty(report)
        } else {
            serde_json::to_string(report)
        };
        res.map_err(|e| format!("JSON serialization failed: {}", e))
    }
}
